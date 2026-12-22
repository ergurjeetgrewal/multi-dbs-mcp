from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import threading
from typing import Any, Literal, cast

from mcp.server.elicitation import AcceptedElicitation
from mcp.server.mcpserver import Context, MCPServer
from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from db_mcp import __version__
from db_mcp.admin.app import create_admin_app
from db_mcp.auth.db import AuthDatabase
from db_mcp.auth.request_context import ClientIpMiddleware
from db_mcp.auth.settings import load_auth_settings, load_dotenv_auth
from db_mcp.config import ConfigError
from db_mcp.service import DatabaseService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("db_mcp.server")

load_dotenv_auth()

DEFAULT_HOST = os.environ.get("DB_MCP_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("DB_MCP_PORT", "8000"))
STREAMABLE_HTTP_PATH = "/mcp"
SSE_PATH = "/sse"

TransportName = Literal["stdio", "sse", "streamable-http"]


def _default_transport() -> TransportName:
    value = os.environ.get("DB_MCP_TRANSPORT", "stdio").strip().lower()
    if value in ("stdio", "sse", "streamable-http"):
        return cast(TransportName, value)
    return "stdio"


def _public_base_url(host: str, port: int) -> str:
    display_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    return f"http://{display_host}:{port}"


mcp = MCPServer(
    "multi-dbs-mcp",
    instructions=(
        "Database MCP. Multi-infra: list_infras, then resolve_connection, "
        "then execute_sql on connection_ref for reads. "
        "Writes (INSERT/UPDATE/DELETE): never use execute_sql. "
        "Flow: submit_sql_for_review → approve_review (human popup) → "
        "execute_approved_sql (second human popup before run). "
        "CALL/EXEC: never use execute_sql. Allowlisted procedures only via "
        "submit_procedure_for_review → approve_procedure → execute_approved_procedure. "
        "Unknown procedures stay denied; manage allowlist in Admin Policy. "
        "Performance: start_query_session (optional client_key) before compare runs, "
        "pass session_id/client_key on executes, then end_query_session and "
        "get_query_performance / compare_query_performance. "
        "Use classify_sql / explain_sql / search_audit as helpers. "
        "Use get_admin_url when the user needs the local Admin UI link/port. "
        "Direct infras: resolve with infra_id only. "
        "Catalog infras: resolve with infra_id + target_id. "
        "Never ask for or print passwords. HTTP: open local mode — no OAuth/login."
    ),
    version=__version__,
)
_service: DatabaseService | None = None
_auth_db: AuthDatabase | None = None
_http_wired = False
_admin_sidecar_started = False


def get_service() -> DatabaseService:
    global _service
    if _service is None:
        _service = DatabaseService(auth_db=_auth_db)
    return _service


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str)


@mcp.tool(description="List database engines this MCP supports.")
def list_engines() -> str:
    return _json(get_service().list_engines())


@mcp.tool(
    description=(
        "Return the local Admin UI URL and whether it is reachable. "
        "Use this when the user asks where Admin is or which port it uses."
    )
)
def get_admin_url() -> str:
    from db_mcp.admin.env_setup import read_admin_url

    info = read_admin_url()
    return _json(
        {
            "ok": True,
            "admin_url": info["url"],
            "host": info["host"],
            "port": info["port"],
            "reachable": info["reachable"] == "true",
            "source": info["source"],
        }
    )


@mcp.tool(description="List configured database infras plus policy/limits/review/hardening. No secrets.")
def list_infras() -> str:
    try:
        return _json(get_service().list_infras())
    except ConfigError as exc:
        return _json({"ok": False, "error": {"code": "CONFIG_ERROR", "message": str(exc)}})


@mcp.tool(description="Get safe metadata for one infra_id.")
def get_infra(infra_id: str) -> str:
    try:
        return _json(get_service().get_infra(infra_id))
    except ConfigError as exc:
        return _json({"ok": False, "error": {"code": "CONFIG_ERROR", "message": str(exc)}})


@mcp.tool(description="Resolve a concrete DB connection and return connection_ref (no passwords).")
def resolve_connection(
    infra_id: str,
    target_id: str | None = None,
    use_ro_server: bool = True,
    database: str | None = None,
) -> str:
    try:
        return _json(
            get_service().resolve_connection(
                infra_id,
                target_id=target_id,
                use_ro_server=use_ro_server,
                database=database,
            )
        )
    except ConfigError as exc:
        return _json(
            {
                "ok": False,
                "infra_id": infra_id,
                "error": {"code": "CONFIG_ERROR", "message": str(exc)},
            }
        )


@mcp.tool(description="Search catalog targets for a catalog-resolver infra. Never returns password columns.")
def lookup_targets(
    infra_id: str,
    query: str | None = None,
    target_id: str | None = None,
    limit: int = 25,
) -> str:
    try:
        return _json(
            get_service().lookup_targets(
                infra_id, query=query, target_id=target_id, limit=limit
            )
        )
    except ConfigError as exc:
        return _json(
            {
                "ok": False,
                "infra_id": infra_id,
                "error": {"code": "CONFIG_ERROR", "message": str(exc)},
            }
        )


@mcp.tool(description="Run SELECT 1 on a previously resolved connection_ref.")
def ping_connection(connection_ref: str, timeout_ms: int | None = None) -> str:
    return _json(get_service().ping_connection(connection_ref, timeout_ms=timeout_ms))


@mcp.tool(description="Classify SQL without executing (read/write/ddl/admin/unknown).")
def classify_sql(sql: str) -> str:
    return _json(get_service().classify_sql(sql))


@mcp.tool(description="Run EXPLAIN / estimated plan without executing the full query.")
def explain_sql(
    connection_ref: str,
    sql: str,
    timeout_ms: int | None = None,
) -> str:
    return _json(get_service().explain_sql(connection_ref, sql, timeout_ms=timeout_ms))


@mcp.tool(
    description=(
        "Execute SQL on connection_ref (read fast path). Writes return REVIEW_REQUIRED. "
        "CALL/EXEC returns PROCEDURE_PATH_REQUIRED. Optional session_id/client_key attach timings."
    )
)
def execute_sql(
    connection_ref: str,
    sql: str,
    timeout_ms: int | None = None,
    max_rows: int | None = None,
    params: list[Any] | None = None,
    session_id: str | None = None,
    client_key: str | None = None,
) -> str:
    return _json(
        get_service().execute_sql(
            connection_ref,
            sql,
            timeout_ms=timeout_ms,
            max_rows=max_rows,
            params=params,
            session_id=session_id,
            client_key=client_key,
        )
    )


@mcp.tool(
    description=(
        "Start a query performance session. Pass distinct client_key for concurrent clients. "
        "Returns SESSION_ALREADY_OPEN if that client already has an open session."
    )
)
def start_query_session(
    label: str | None = None,
    client_key: str | None = None,
) -> str:
    return _json(get_service().start_query_session(label=label, client_key=client_key))


@mcp.tool(description="Close a query session and persist total duration / run totals.")
def end_query_session(session_id: str) -> str:
    return _json(get_service().end_query_session(session_id))


@mcp.tool(
    description=(
        "Fetch performance for one session_id (runs + totals), or list recent sessions "
        "(optionally filtered by client_key)."
    )
)
def get_query_performance(
    session_id: str | None = None,
    client_key: str | None = None,
    limit: int = 100,
) -> str:
    return _json(
        get_service().get_query_performance(
            session_id=session_id, client_key=client_key, limit=limit
        )
    )


@mcp.tool(
    description=(
        "Compare timings across session_ids, fingerprints, and/or run_ids "
        "(e.g. two sprocs or alternate queries)."
    )
)
def compare_query_performance(
    session_ids: list[str] | None = None,
    fingerprints: list[str] | None = None,
    run_ids: list[str] | None = None,
) -> str:
    return _json(
        get_service().compare_query_performance(
            session_ids=session_ids,
            fingerprints=fingerprints,
            run_ids=run_ids,
        )
    )


class HumanWriteApproval(BaseModel):
    """Cursor elicitation form — human must explicitly approve the write."""

    approve: bool = Field(description="Check to approve this write. Leave unchecked to cancel.")


def _format_write_approval_message(*, step: str, preview: dict[str, Any]) -> str:
    """Readable multi-line text for Cursor's elicitation popup (full SQL + params)."""
    reasons = preview.get("reasons") or []
    if isinstance(reasons, list) and reasons:
        reason_block = "\n".join(f"  • {r}" for r in reasons)
    else:
        reason_block = "  • (none)"
    sql = str(preview.get("sql_preview") or "(no SQL preview)").strip()
    params = str(preview.get("params_preview") or "(none)").strip()
    return "\n".join(
        [
            step,
            "",
            "Target",
            f"  Infra:       {preview.get('infra_id') or '—'}",
            f"  Environment: {preview.get('environment') or '—'}",
            f"  Database:    {preview.get('database') or '—'}",
            f"  Host:        {preview.get('host') or '—'}",
            f"  Engine:      {preview.get('engine') or '—'}",
            f"  Role:        {preview.get('role') or '—'}",
            "",
            "Review",
            f"  Review ID:   {preview.get('review_id') or '—'}",
            f"  Verdict:     {preview.get('verdict') or '—'}",
            f"  SQL class:   {preview.get('sql_class') or '—'}",
            f"  Fingerprint: {preview.get('fingerprint') or '—'}",
            "",
            "Reasons",
            reason_block,
            "",
            "SQL to run (full statement)",
            sql,
            "",
            "Bound params",
            params,
            "",
            "Check Approve only if you intend this write to proceed.",
        ]
    )


async def _elicit_write_approval(ctx: Context, *, message: str) -> dict[str, Any] | None:
    """Show a human popup. Returns None if approved, else an error payload."""
    try:
        result = await ctx.elicit(message=message, schema=HumanWriteApproval)
    except Exception as exc:
        logger.warning("write elicitation failed: %s", exc)
        return {
            "ok": False,
            "denied": True,
            "error": {
                "code": "HUMAN_APPROVAL_UNAVAILABLE",
                "message": f"Human approval popup failed ({exc}). Cannot run write without confirmation.",
            },
        }
    if isinstance(result, AcceptedElicitation) and result.data.approve:
        return None
    return {
        "ok": False,
        "denied": True,
        "error": {
            "code": "HUMAN_DENIED",
            "message": "Human declined or cancelled write approval.",
        },
    }


@mcp.tool(description="Safety-review SQL and return review_id + verdict (no execute). Bind params here — execute_approved_sql must reuse the same values.")
def submit_sql_for_review(
    connection_ref: str,
    sql: str,
    idempotency_key: str | None = None,
    run_explain: bool = False,
    timeout_ms: int | None = None,
    params: list[Any] | None = None,
) -> str:
    return _json(
        get_service().submit_sql_for_review(
            connection_ref,
            sql,
            idempotency_key=idempotency_key,
            run_explain=run_explain,
            timeout_ms=timeout_ms,
            params=params,
        )
    )


@mcp.tool(
    description=(
        "Request human approval for a needs_approval review (Cursor popup). "
        "Returns approval_token only after the human accepts."
    )
)
async def approve_review(review_id: str, ctx: Context) -> str:
    preview = get_service().get_review(review_id)
    if not preview.get("ok"):
        return _json(preview)
    if preview.get("verdict") == "deny":
        return _json(
            {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "error": {"code": "REVIEW_DENIED", "message": "Review verdict is deny"},
            }
        )
    message = _format_write_approval_message(
        step="Approve this write review (step 1 of 2)",
        preview=preview,
    )
    denied = await _elicit_write_approval(ctx, message=message)
    if denied is not None:
        return _json({**denied, "review_id": review_id})
    return _json(get_service().approve_review(review_id))


@mcp.tool(
    description=(
        "Execute a reviewed write once. Shows a human confirmation popup before running "
        "INSERT/UPDATE/DELETE. Requires approval_token when approval_required."
    )
)
async def execute_approved_sql(
    review_id: str,
    ctx: Context,
    approval_token: str | None = None,
    timeout_ms: int | None = None,
    max_rows: int | None = None,
    params: list[Any] | None = None,
    session_id: str | None = None,
    client_key: str | None = None,
) -> str:
    preview = get_service().get_review(review_id)
    if not preview.get("ok"):
        return _json(preview)
    if preview.get("sql_class") == "write" or preview.get("approval_required"):
        message = _format_write_approval_message(
            step="Confirm execute write (step 2 of 2) — this will run against the database",
            preview=preview,
        )
        denied = await _elicit_write_approval(ctx, message=message)
        if denied is not None:
            return _json({**denied, "review_id": review_id})
    return _json(
        get_service().execute_approved_sql(
            review_id,
            approval_token=approval_token,
            timeout_ms=timeout_ms,
            max_rows=max_rows,
            params=params,
            session_id=session_id,
            client_key=client_key,
        )
    )


@mcp.tool(
    description=(
        "Review an allowlisted CALL/EXEC: pattern + scale check, return review_id. "
        "Unknown procedures denied. Does not execute."
    )
)
def submit_procedure_for_review(
    connection_ref: str,
    sql: str,
    idempotency_key: str | None = None,
    timeout_ms: int | None = None,
) -> str:
    return _json(
        get_service().submit_procedure_for_review(
            connection_ref,
            sql,
            idempotency_key=idempotency_key,
            timeout_ms=timeout_ms,
        )
    )


@mcp.tool(
    description=(
        "Human approval popup for a procedure review. Returns approval_token after accept."
    )
)
async def approve_procedure(review_id: str, ctx: Context) -> str:
    preview = get_service().get_review(review_id)
    if not preview.get("ok"):
        return _json(preview)
    if preview.get("verdict") == "deny":
        return _json(
            {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "error": {"code": "REVIEW_DENIED", "message": "Review verdict is deny"},
            }
        )
    message = _format_write_approval_message(
        step="Approve this stored procedure call (step 1 of 2)",
        preview=preview,
    )
    denied = await _elicit_write_approval(ctx, message=message)
    if denied is not None:
        return _json({**denied, "review_id": review_id})
    return _json(get_service().approve_procedure(review_id))


@mcp.tool(
    description=(
        "Execute an approved CALL/EXEC once (second human popup). "
        "Requires approval_token when approval_required."
    )
)
async def execute_approved_procedure(
    review_id: str,
    ctx: Context,
    approval_token: str | None = None,
    timeout_ms: int | None = None,
    max_rows: int | None = None,
    params: list[Any] | None = None,
    session_id: str | None = None,
    client_key: str | None = None,
) -> str:
    preview = get_service().get_review(review_id)
    if not preview.get("ok"):
        return _json(preview)
    message = _format_write_approval_message(
        step="Confirm execute procedure (step 2 of 2) — this will run against the database",
        preview=preview,
    )
    denied = await _elicit_write_approval(ctx, message=message)
    if denied is not None:
        return _json({**denied, "review_id": review_id})
    return _json(
        get_service().execute_approved_procedure(
            review_id,
            approval_token=approval_token,
            timeout_ms=timeout_ms,
            max_rows=max_rows,
            params=params,
            session_id=session_id,
            client_key=client_key,
        )
    )


@mcp.tool(description="Search immutable audit log by fingerprint, infra_id, and/or session_id.")
def search_audit(
    fingerprint: str | None = None,
    infra_id: str | None = None,
    session_id: str | None = None,
    limit: int = 50,
) -> str:
    return _json(
        get_service().search_audit(
            fingerprint=fingerprint,
            infra_id=infra_id,
            session_id=session_id,
            limit=limit,
        )
    )


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="multi-dbs-mcp",
        description="Multi-database MCP (open local mode + /admin UI).",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http", "sse"),
        default=_default_transport(),
        help="MCP transport (default: env DB_MCP_TRANSPORT or stdio)",
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help="Bind host for HTTP/SSE (default: env DB_MCP_HOST or 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help="Bind port for HTTP/SSE (default: env DB_MCP_PORT or 8000)",
    )
    return parser.parse_args(argv)


def _enable_control_plane() -> None:
    """SQLite control DB + service (no OAuth)."""
    global _auth_db, _service
    local = load_auth_settings()
    if local.infra_source == "db":
        local.require_creds_key()
    auth_db = AuthDatabase(local)
    auth_db.migrate_control_db()
    _auth_db = auth_db
    _service = DatabaseService(auth_db=_auth_db)


def _wire_http_apps() -> None:
    """Mount open Admin UI + IP middleware on MCPServer HTTP apps (once).

    mcp 2.x passes transport kwargs into streamable_http_app()/sse_app();
    forward them so DNS-rebinding allowlists and paths stay correct.
    """
    global _http_wired
    if _http_wired:
        return
    from starlette.routing import Route

    admin_app = create_admin_app(on_policy_reload=lambda: get_service().reload_policy())
    original_http = mcp.streamable_http_app
    original_sse = mcp.sse_app

    async def root_redirect(_: Request) -> Response:
        return RedirectResponse("/admin", status_code=302)

    def streamable_http_app(**kwargs):
        app = original_http(**kwargs)
        app.add_middleware(ClientIpMiddleware)
        for route in admin_app.routes:
            app.routes.append(route)
        app.routes.insert(0, Route("/", root_redirect, methods=["GET"]))
        return app

    def sse_app(**kwargs):
        app = original_sse(**kwargs)
        app.add_middleware(ClientIpMiddleware)
        for route in admin_app.routes:
            app.routes.append(route)
        app.routes.insert(0, Route("/", root_redirect, methods=["GET"]))
        return app

    mcp.streamable_http_app = streamable_http_app  # type: ignore[method-assign]
    mcp.sse_app = sse_app  # type: ignore[method-assign]
    _http_wired = True


def _start_admin_sidecar(host: str, preferred_port: int) -> int | None:
    """
    Expose Admin UI while MCP runs over stdio.

    Uses DB_MCP_PORT from .env (default 8000). If that port is taken, picks a
    free ephemeral port and writes DB_MCP_PORT back into .env.
    """
    global _admin_sidecar_started
    if _admin_sidecar_started:
        return preferred_port
    if os.environ.get("DB_MCP_ADMIN_SIDECAR", "1").strip().lower() in (
        "0",
        "false",
        "no",
        "off",
    ):
        logger.info("admin sidecar disabled (DB_MCP_ADMIN_SIDECAR=0)")
        return None

    import uvicorn

    from db_mcp.admin.env_setup import (
        admin_ui_url,
        allocate_listen_port,
        persist_admin_url,
        upsert_env_value,
    )

    port = allocate_listen_port(host, preferred_port)
    if port != preferred_port:
        upsert_env_value("DB_MCP_PORT", str(port))
        os.environ["DB_MCP_PORT"] = str(port)
        logger.warning(
            "preferred Admin port %s busy — using %s and updated .env DB_MCP_PORT",
            preferred_port,
            port,
        )

    admin_app = create_admin_app(on_policy_reload=lambda: get_service().reload_policy())
    url = admin_ui_url(host, port)
    url_path = persist_admin_url(host, port)

    def _run() -> None:
        try:
            uvicorn.run(admin_app, host=host, port=port, log_level="warning")
        except OSError as exc:
            logger.warning(
                "admin sidecar could not bind %s:%s (%s) — Admin UI unavailable this session",
                host,
                port,
                exc,
            )

    thread = threading.Thread(target=_run, name="multi-dbs-mcp-admin-sidecar", daemon=True)
    thread.start()
    _admin_sidecar_started = True
    # Distinct marker so IDE MCP logs / grepping can find the final URL.
    logger.info("Admin UI: %s (sidecar, open, no login)", url)
    logger.info("MULTI_DBS_MCP_ADMIN_URL=%s", url)
    logger.info("Admin URL also saved at %s", url_path)
    print(f"MULTI_DBS_MCP_ADMIN_URL={url}", file=sys.stderr, flush=True)
    return port


def main(argv: list[str] | None = None) -> None:
    global _auth_db, _service
    args = _parse_args(argv)
    http_mode = args.transport in ("streamable-http", "sse")
    try:
        _enable_control_plane()
    except Exception as exc:
        logger.error("control plane setup failed: %s", exc)
        raise SystemExit(f"multi-dbs-mcp control plane error: {exc}") from exc

    if http_mode:
        _wire_http_apps()
    else:
        # Cursor stdio: still expose Admin for credential entry.
        _start_admin_sidecar(args.host, args.port)

    logger.info(
        "starting multi-dbs-mcp version=%s transport=%s host=%s port=%s auth=off sqlite=%s",
        __version__,
        args.transport,
        args.host,
        args.port,
        load_auth_settings().sqlite_file,
    )
    try:
        svc = get_service()
        logger.info("loaded %s infra(s): %s", len(svc.infras), ", ".join(sorted(svc.infras)))
    except ConfigError as exc:
        logger.error("config error: %s", exc)
        raise SystemExit(f"multi-dbs-mcp config error: {exc}") from exc
    if http_mode:
        path = STREAMABLE_HTTP_PATH if args.transport == "streamable-http" else SSE_PATH
        base = _public_base_url(args.host, args.port)
        from db_mcp.admin.env_setup import persist_admin_url

        admin = f"{base}/admin"
        persist_admin_url(args.host, args.port)
        logger.info("MCP endpoint: %s%s", base, path)
        logger.info("Admin UI: %s (open, no login)", admin)
        logger.info("MULTI_DBS_MCP_ADMIN_URL=%s", admin)
        print(f"MULTI_DBS_MCP_ADMIN_URL={admin}", file=sys.stderr, flush=True)
    try:
        if args.transport == "stdio":
            mcp.run(transport="stdio")
        elif args.transport == "streamable-http":
            mcp.run(
                transport="streamable-http",
                host=args.host,
                port=args.port,
                streamable_http_path=STREAMABLE_HTTP_PATH,
            )
        else:
            mcp.run(
                transport="sse",
                host=args.host,
                port=args.port,
                sse_path=SSE_PATH,
            )
    except KeyboardInterrupt:
        logger.info("shutting down")
        raise SystemExit(0) from None
    except SystemExit:
        raise
    except BaseException as exc:
        if type(exc).__name__ == "CancelledError":
            logger.info("shutting down")
            raise SystemExit(0) from None
        raise


if __name__ == "__main__":
    main()
