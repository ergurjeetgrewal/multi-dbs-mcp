from __future__ import annotations

import logging
import time
from typing import Any

from db_mcp.auth.db import AuthDatabase
from db_mcp.auth.request_context import current_request_meta
from db_mcp.config import ConfigError, load_config
from db_mcp.config.policy_overrides import load_effective_policy_blocks
from db_mcp.db.adapters import adapter_for
from db_mcp.db.explain import evaluate_explain_against_limits, run_explain
from db_mcp.models import Infra, ResolvedConnection
from db_mcp.resolve import lookup_catalog_targets, resolve_infra
from db_mcp.resolve.refs import ConnectionRefStore
from db_mcp.safety.classify import classify_sql
from db_mcp.safety.guards import (
    LimitsConfig,
    RateLimiter,
    apply_max_rows_ceiling,
    apply_timeout_ceiling,
    evaluate_shape_guards,
    should_run_explain_gate,
)
from db_mcp.safety.hardening import (
    CircuitBreaker,
    HardeningConfig,
    evaluate_procedure_allowlist,
    extract_procedure_name,
    redact_result,
)
from db_mcp.safety.policy import PolicyConfig, enforce_resolve_ro_server, evaluate_execute_policy
from db_mcp.safety.review import (
    ReviewConfig,
    ReviewDecision,
    ReviewError,
    ReviewStore,
    build_review_record,
    review_sql,
    sql_fingerprint,
)
from db_mcp.safety.scrub import safe_error_message
from db_mcp.service.sessions import SessionError, SessionRegistry

logger = logging.getLogger("db_mcp")


class DatabaseService:
    def __init__(
        self,
        infras: dict[str, Infra] | None = None,
        refs: ConnectionRefStore | None = None,
        policy: PolicyConfig | None = None,
        limits: LimitsConfig | None = None,
        review: ReviewConfig | None = None,
        hardening: HardeningConfig | None = None,
        reviews: ReviewStore | None = None,
        auth_db: AuthDatabase | None = None,
        sessions: SessionRegistry | None = None,
    ) -> None:
        self._auth_db = auth_db
        if any(x is None for x in (infras, policy, limits, review, hardening)):
            app = load_config(auth_db=self._auth_db)
            self._infras = infras if infras is not None else app.infras
            self._policy = policy if policy is not None else app.policy
            self._limits = limits if limits is not None else app.limits
            self._review = review if review is not None else app.review
            self._hardening = hardening if hardening is not None else app.hardening
        else:
            self._infras = infras  # type: ignore[assignment]
            self._policy = policy  # type: ignore[assignment]
            self._limits = limits  # type: ignore[assignment]
            self._review = review  # type: ignore[assignment]
            self._hardening = hardening  # type: ignore[assignment]
        self._refs = refs or ConnectionRefStore()
        self._rate = RateLimiter()
        self._reviews = reviews or ReviewStore(ttl_seconds=self._review.ttl_seconds)
        self._circuit = CircuitBreaker()
        self._sessions = sessions
        self._attach_session_id: str | None = None
        self._attach_client_key: str | None = None

    def _get_auth_db(self) -> AuthDatabase:
        if self._auth_db is None:
            self._auth_db = AuthDatabase()
        return self._auth_db

    def _get_sessions(self) -> SessionRegistry:
        if self._sessions is None:
            self._sessions = SessionRegistry(self._get_auth_db())
        return self._sessions

    def set_attach_context(
        self,
        *,
        session_id: str | None = None,
        client_key: str | None = None,
    ) -> None:
        self._attach_session_id = session_id
        self._attach_client_key = client_key

    def clear_attach_context(self) -> None:
        self._attach_session_id = None
        self._attach_client_key = None

    def reload_policy(self) -> dict[str, Any]:
        policy, limits_cfg, review_cfg, hardening_cfg, _defaults, path, overrides = (
            load_effective_policy_blocks(auth_db=self._get_auth_db())
        )
        self._policy = policy
        self._limits = limits_cfg
        self._review = review_cfg
        self._hardening = hardening_cfg
        logger.info("policy reloaded path=%s override_keys=%s", path, list(overrides.keys()))
        return {
            "ok": True,
            "yaml_path": path,
            "override_keys": list(overrides.keys()),
            "policy": self._policy.public_dict(),
            "limits": self._limits.public_dict(),
            "review": self._review.public_dict(),
            "hardening": self._hardening.public_dict(),
        }

    @property
    def infras(self) -> dict[str, Infra]:
        return self._infras

    @property
    def policy(self) -> PolicyConfig:
        return self._policy

    @property
    def limits(self) -> LimitsConfig:
        return self._limits

    @property
    def review(self) -> ReviewConfig:
        return self._review

    @property
    def hardening(self) -> HardeningConfig:
        return self._hardening

    def list_engines(self) -> dict[str, Any]:
        return {
            "engines": [
                {"id": "mysql", "name": "MySQL", "status": "supported"},
                {"id": "postgres", "name": "PostgreSQL", "status": "supported"},
                {"id": "sqlserver", "name": "Microsoft SQL Server", "status": "supported"},
            ]
        }

    def list_infras(self) -> dict[str, Any]:
        items = [i.public_dict() for i in sorted(self._infras.values(), key=lambda x: x.id)]
        return {
            "infras": items,
            "count": len(items),
            "policy": self._policy.public_dict(),
            "limits": self._limits.public_dict(),
            "review": self._review.public_dict(),
            "hardening": self._hardening.public_dict(),
        }

    def get_infra(self, infra_id: str) -> dict[str, Any]:
        return {
            "infra": self._require_infra(infra_id).public_dict(),
            "policy": self._policy.public_dict(),
            "limits": self._limits.public_dict(),
            "review": self._review.public_dict(),
            "hardening": self._hardening.public_dict(),
        }

    def search_audit(
        self,
        *,
        fingerprint: str | None = None,
        infra_id: str | None = None,
        session_id: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        if not self._hardening.audit.enabled:
            return {
                "ok": False,
                "error": {"code": "AUDIT_DISABLED", "message": "hardening.audit.enabled is false"},
            }
        try:
            events = self._get_auth_db().search_audit(
                fingerprint=fingerprint,
                infra_id=infra_id,
                session_id=session_id,
                limit=limit,
            )
        except Exception as exc:
            return {
                "ok": False,
                "error": {"code": "AUDIT_SEARCH_FAILED", "message": safe_error_message(exc)},
            }
        return {"ok": True, "count": len(events), "events": events}

    def classify_sql(self, sql: str) -> dict[str, Any]:
        result = classify_sql(sql)
        return {
            "ok": True,
            "sql_class": result.sql_class,
            "statements": list(result.statements),
            "reason": result.reason,
        }

    def resolve_connection(
        self,
        infra_id: str,
        *,
        target_id: str | int | None = None,
        use_ro_server: bool = True,
        database: str | None = None,
    ) -> dict[str, Any]:
        infra = self._require_infra(infra_id)
        try:
            effective_ro = enforce_resolve_ro_server(
                infra, use_ro_server=use_ro_server, policy=self._policy
            )
            resolved = resolve_infra(
                infra, target_id=target_id, use_ro_server=effective_ro, database_override=database
            )
            ref = self._refs.put(resolved)
            logger.info(
                "resolved infra_id=%s ref=%s host=%s database=%s target_id=%s role=%s ro=%s",
                infra_id,
                ref,
                resolved.host,
                resolved.database,
                resolved.target_id,
                resolved.role,
                resolved.used_ro_server,
            )
            return {"ok": True, **resolved.public_dict(connection_ref=ref)}
        except ConfigError as exc:
            return {"ok": False, "infra_id": infra_id, "error": {"code": "RESOLVE_FAILED", "message": str(exc)}}
        except Exception as exc:
            secrets = (infra.password,) if infra.password else ()
            return {
                "ok": False,
                "infra_id": infra_id,
                "error": {"code": "RESOLVE_FAILED", "message": safe_error_message(exc, secrets)},
            }

    def lookup_targets(
        self,
        infra_id: str,
        *,
        query: str | None = None,
        target_id: str | int | None = None,
        limit: int = 25,
    ) -> dict[str, Any]:
        infra = self._require_infra(infra_id)
        if infra.resolver != "catalog":
            return {
                "ok": False,
                "error": {
                    "code": "NOT_CATALOG",
                    "message": f"Infra '{infra_id}' is direct; lookup_targets is for catalog infras",
                },
            }
        try:
            data = lookup_catalog_targets(infra, query=query, target_id=target_id, limit=limit)
            return {"ok": True, **data}
        except Exception as exc:
            secrets = (infra.password,) if infra.password else ()
            return {
                "ok": False,
                "infra_id": infra_id,
                "error": {"code": "LOOKUP_FAILED", "message": safe_error_message(exc, secrets)},
            }

    def ping_connection(self, connection_ref: str, *, timeout_ms: int | None = None) -> dict[str, Any]:
        try:
            resolved = self._refs.get(connection_ref)
        except ConfigError as exc:
            return {
                "ok": False,
                "connection_ref": connection_ref,
                "error": {"code": "INVALID_REF", "message": str(exc)},
            }
        timeout = self._resolve_timeout(resolved, timeout_ms)
        started = time.perf_counter()
        try:
            adapter_for(resolved).ping(resolved, timeout_ms=timeout)
            duration_ms = int((time.perf_counter() - started) * 1000)
            return {
                "ok": True,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "duration_ms": duration_ms,
            }
        except Exception as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            return {
                "ok": False,
                "connection_ref": connection_ref,
                **{k: v for k, v in resolved.public_dict().items() if k != "connection_ref"},
                "duration_ms": duration_ms,
                "error": {
                    "code": "PING_FAILED",
                    "message": safe_error_message(exc, resolved.secret_values()),
                },
            }

    def explain_sql(
        self, connection_ref: str, sql: str, *, timeout_ms: int | None = None
    ) -> dict[str, Any]:
        try:
            resolved = self._refs.get(connection_ref)
        except ConfigError as exc:
            return {
                "ok": False,
                "connection_ref": connection_ref,
                "error": {"code": "INVALID_REF", "message": str(exc)},
            }
        classification = classify_sql(sql)
        timeout = self._resolve_timeout(resolved, timeout_ms)
        expl = run_explain(resolved, sql.strip(), timeout_ms=timeout)
        return {
            "ok": expl.ok,
            "connection_ref": connection_ref,
            **resolved.public_dict(),
            "sql_class": classification.sql_class,
            "explain": {
                "engine": expl.engine,
                "summary": expl.summary,
                "raw_preview": expl.raw_preview,
                "error": expl.error,
            },
        }

    def start_query_session(
        self, *, label: str | None = None, client_key: str | None = None
    ) -> dict[str, Any]:
        try:
            return self._get_sessions().start(label=label, client_key=client_key)
        except SessionError as exc:
            return {
                "ok": False,
                "error": {"code": exc.code, "message": exc.message},
                **exc.details,
            }

    def end_query_session(self, session_id: str) -> dict[str, Any]:
        try:
            return self._get_sessions().end(session_id)
        except SessionError as exc:
            return {"ok": False, "error": {"code": exc.code, "message": exc.message}, **exc.details}

    def get_query_performance(
        self,
        *,
        session_id: str | None = None,
        client_key: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        db = self._get_auth_db()
        if session_id:
            session = db.get_query_session(session_id)
            if session is None:
                return {
                    "ok": False,
                    "error": {
                        "code": "SESSION_NOT_FOUND",
                        "message": f"Unknown session_id '{session_id}'",
                    },
                }
            runs = db.list_query_runs(session_id, limit=limit, order_by_duration=True)
            return {"ok": True, "session": session, "runs": runs, "count": len(runs)}
        sessions = db.list_query_sessions(client_key=client_key, limit=min(limit, 50))
        return {"ok": True, "sessions": sessions, "count": len(sessions)}

    def compare_query_performance(
        self,
        *,
        session_ids: list[str] | None = None,
        fingerprints: list[str] | None = None,
        run_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        db = self._get_auth_db()
        items: list[dict[str, Any]] = []
        if session_ids:
            for sid in session_ids:
                session = db.get_query_session(sid)
                runs = db.list_query_runs(sid, limit=200, order_by_duration=True) if session else []
                items.append(
                    {
                        "kind": "session",
                        "session_id": sid,
                        "session": session,
                        "total_duration_ms": (session or {}).get("total_duration_ms"),
                        "run_count": (session or {}).get("run_count"),
                        "runs": runs,
                    }
                )
        if fingerprints:
            runs = db.list_query_runs_by_fingerprints(fingerprints, limit=100)
            by_fp: dict[str, list[dict[str, Any]]] = {}
            for r in runs:
                fp = str(r.get("fingerprint") or "")
                by_fp.setdefault(fp, []).append(r)
            for fp in fingerprints:
                group = by_fp.get(fp, [])
                durations = [int(x.get("duration_ms") or 0) for x in group]
                items.append(
                    {
                        "kind": "fingerprint",
                        "fingerprint": fp,
                        "run_count": len(group),
                        "min_duration_ms": min(durations) if durations else None,
                        "max_duration_ms": max(durations) if durations else None,
                        "avg_duration_ms": (
                            int(sum(durations) / len(durations)) if durations else None
                        ),
                        "runs": group,
                    }
                )
        if run_ids:
            runs = db.list_query_runs_by_ids(run_ids)
            items.append({"kind": "runs", "runs": runs, "count": len(runs)})
        if not items:
            return {
                "ok": False,
                "error": {
                    "code": "COMPARE_EMPTY",
                    "message": "Provide session_ids, fingerprints, and/or run_ids",
                },
            }
        return {"ok": True, "comparisons": items, "count": len(items)}

    def execute_sql(
        self,
        connection_ref: str,
        sql: str,
        *,
        timeout_ms: int | None = None,
        max_rows: int | None = None,
        params: list[Any] | None = None,
        session_id: str | None = None,
        client_key: str | None = None,
    ) -> dict[str, Any]:
        try:
            resolved = self._refs.get(connection_ref)
        except ConfigError as exc:
            return {
                "ok": False,
                "connection_ref": connection_ref,
                "error": {"code": "INVALID_REF", "message": str(exc)},
            }
        if not sql or not sql.strip():
            return {
                "ok": False,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "sql_class": "unknown",
                "error": {"code": "INVALID_SQL", "message": "sql must be non-empty"},
            }
        sql_text = sql.strip()
        classification = classify_sql(sql_text)
        fingerprint = sql_fingerprint(sql_text)
        rate_key = f"infra:{resolved.infra_id}"
        timeout = self._resolve_timeout(resolved, timeout_ms)
        rows_cap = self._resolve_max_rows(resolved, max_rows)
        applied = {"timeout_ms": timeout, "max_rows": rows_cap}
        attach_sid = self._resolve_attach(session_id=session_id, client_key=client_key)
        circuit_ok, circuit_msg = self._circuit.check(self._hardening.circuit_breaker)
        if not circuit_ok:
            self._audit_and_session(
                action="execute_sql",
                ok=False,
                connection_ref=connection_ref,
                resolved=resolved,
                sql_class=classification.sql_class,
                fingerprint=fingerprint,
                duration_ms=0,
                error_code="CIRCUIT_OPEN",
                sql_text=sql_text,
                sql_params=params,
                session_id=attach_sid,
            )
            return {
                "ok": False,
                "denied": True,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "sql_class": classification.sql_class,
                "error": {"code": "CIRCUIT_OPEN", "message": circuit_msg},
                "session_id": attach_sid,
            }
        decision = evaluate_execute_policy(
            sql_class=classification.sql_class, infra_role=resolved.role, policy=self._policy
        )
        if not decision.allowed:
            message = decision.message
            code = decision.code
            if classification.sql_class == "write" and self._review.enabled and self._review.require_review_for_writes:
                if extract_procedure_name(sql_text):
                    code = "PROCEDURE_PATH_REQUIRED"
                    message = (
                        f"{decision.message}. CALL/EXEC must use: "
                        "submit_procedure_for_review → approve_procedure → execute_approved_procedure "
                        "(procedure must be allowlisted)."
                    )
                else:
                    code = "REVIEW_REQUIRED"
                    message = (
                        f"{decision.message}. Writes require review: "
                        "submit_sql_for_review → (approve_review if needed) → execute_approved_sql"
                    )
            self._audit_and_session(
                action="execute_sql",
                ok=False,
                connection_ref=connection_ref,
                resolved=resolved,
                sql_class=classification.sql_class,
                fingerprint=fingerprint,
                duration_ms=0,
                error_code=code,
                sql_text=sql_text,
                sql_params=params,
                session_id=attach_sid,
            )
            return {
                "ok": False,
                "denied": True,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "sql_class": classification.sql_class,
                "statement_classes": list(classification.statements),
                "applied_limits": applied,
                "rate": self._rate.snapshot(
                    rate_key, per_minute=self._limits.rate_limit_per_minute
                ),
                "error": {"code": code, "message": message},
                "session_id": attach_sid,
            }
        allow = evaluate_procedure_allowlist(sql_text, cfg=self._hardening.allowlists)
        if not allow.allowed:
            self._audit_and_session(
                action="execute_sql",
                ok=False,
                connection_ref=connection_ref,
                resolved=resolved,
                sql_class=classification.sql_class,
                fingerprint=fingerprint,
                duration_ms=0,
                error_code=allow.code,
                sql_text=sql_text,
                sql_params=params,
                session_id=attach_sid,
            )
            return {
                "ok": False,
                "denied": True,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "sql_class": classification.sql_class,
                "error": {"code": allow.code, "message": allow.message},
                "procedure": allow.procedure,
                "session_id": attach_sid,
            }
        if extract_procedure_name(sql_text):
            self._audit_and_session(
                action="execute_sql",
                ok=False,
                connection_ref=connection_ref,
                resolved=resolved,
                sql_class=classification.sql_class,
                fingerprint=fingerprint,
                duration_ms=0,
                error_code="PROCEDURE_PATH_REQUIRED",
                sql_text=sql_text,
                sql_params=params,
                session_id=attach_sid,
            )
            return {
                "ok": False,
                "denied": True,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "sql_class": classification.sql_class,
                "procedure": extract_procedure_name(sql_text),
                "error": {
                    "code": "PROCEDURE_PATH_REQUIRED",
                    "message": (
                        "CALL/EXEC is blocked on execute_sql. Use submit_procedure_for_review → "
                        "approve_procedure → execute_approved_procedure."
                    ),
                },
                "session_id": attach_sid,
            }
        shape = evaluate_shape_guards(
            sql_text, sql_class=classification.sql_class, limits=self._limits
        )
        if not shape.allowed:
            self._audit_and_session(
                action="execute_sql",
                ok=False,
                connection_ref=connection_ref,
                resolved=resolved,
                sql_class=classification.sql_class,
                fingerprint=fingerprint,
                duration_ms=0,
                error_code=shape.code,
                sql_text=sql_text,
                sql_params=params,
                session_id=attach_sid,
            )
            return {
                "ok": False,
                "denied": True,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "sql_class": classification.sql_class,
                "statement_classes": list(classification.statements),
                "applied_limits": applied,
                "rate": self._rate.snapshot(
                    rate_key, per_minute=self._limits.rate_limit_per_minute
                ),
                "error": {"code": shape.code, "message": shape.message},
                "limits": shape.details,
                "session_id": attach_sid,
            }
        rate = self._rate.check(rate_key, per_minute=self._limits.rate_limit_per_minute)
        if not rate.allowed:
            self._audit_and_session(
                action="execute_sql",
                ok=False,
                connection_ref=connection_ref,
                resolved=resolved,
                sql_class=classification.sql_class,
                fingerprint=fingerprint,
                duration_ms=0,
                error_code=rate.code,
                sql_text=sql_text,
                sql_params=params,
                session_id=attach_sid,
            )
            return {
                "ok": False,
                "denied": True,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "sql_class": classification.sql_class,
                "applied_limits": applied,
                "rate": rate.details,
                "error": {"code": rate.code, "message": rate.message},
                "limits": rate.details,
                "session_id": attach_sid,
            }
        if should_run_explain_gate(
            sql_text, sql_class=classification.sql_class, limits=self._limits
        ):
            expl = run_explain(resolved, sql_text, timeout_ms=timeout)
            cost_decision = evaluate_explain_against_limits(expl, self._limits.explain_gate)
            if not cost_decision.allowed:
                self._audit_and_session(
                    action="execute_sql",
                    ok=False,
                    connection_ref=connection_ref,
                    resolved=resolved,
                    sql_class=classification.sql_class,
                    fingerprint=fingerprint,
                    duration_ms=0,
                    error_code=cost_decision.code,
                    sql_text=sql_text,
                    sql_params=params,
                    session_id=attach_sid,
                )
                return {
                    "ok": False,
                    "denied": True,
                    "connection_ref": connection_ref,
                    **resolved.public_dict(),
                    "sql_class": classification.sql_class,
                    "applied_limits": applied,
                    "rate": rate.details,
                    "error": {"code": cost_decision.code, "message": cost_decision.message},
                    "explain": {
                        "summary": expl.summary,
                        "raw_preview": expl.raw_preview,
                        "error": expl.error,
                    },
                    "session_id": attach_sid,
                }
        started = time.perf_counter()
        try:
            result = adapter_for(resolved).execute(
                resolved, sql_text, timeout_ms=timeout, max_rows=rows_cap, params=params
            )
            duration_ms = int((time.perf_counter() - started) * 1000)
            cols, rows, redacted = redact_result(
                result.columns, result.rows, cfg=self._hardening.redaction
            )
            self._circuit.record_success(self._hardening.circuit_breaker)
            self._audit_and_session(
                action="execute_sql",
                ok=True,
                connection_ref=connection_ref,
                resolved=resolved,
                sql_class=classification.sql_class,
                fingerprint=fingerprint,
                duration_ms=duration_ms,
                row_count=result.row_count,
                sql_text=sql_text,
                sql_params=params,
                session_id=attach_sid,
            )
            out: dict[str, Any] = {
                "ok": True,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "sql_class": classification.sql_class,
                "statement_classes": list(classification.statements),
                "columns": cols,
                "rows": rows,
                "row_count": result.row_count,
                "truncated": result.truncated,
                "redacted": redacted,
                "duration_ms": duration_ms,
                "applied_limits": applied,
                "rate": rate.details,
                "fingerprint": fingerprint,
                "session_id": attach_sid,
            }
            if result.rows_affected is not None:
                out["rows_affected"] = result.rows_affected
            return out
        except Exception as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            self._circuit.record_failure(self._hardening.circuit_breaker)
            self._audit_and_session(
                action="execute_sql",
                ok=False,
                connection_ref=connection_ref,
                resolved=resolved,
                sql_class=classification.sql_class,
                fingerprint=fingerprint,
                duration_ms=duration_ms,
                error_code="QUERY_FAILED",
                sql_text=sql_text,
                sql_params=params,
                session_id=attach_sid,
            )
            return {
                "ok": False,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "sql_class": classification.sql_class,
                "duration_ms": duration_ms,
                "applied_limits": applied,
                "rate": rate.details,
                "fingerprint": fingerprint,
                "session_id": attach_sid,
                "error": {
                    "code": "QUERY_FAILED",
                    "message": safe_error_message(exc, resolved.secret_values()),
                },
            }

    def submit_sql_for_review(
        self,
        connection_ref: str,
        sql: str,
        *,
        idempotency_key: str | None = None,
        run_explain: bool = False,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        if not self._review.enabled:
            return {
                "ok": False,
                "error": {"code": "REVIEW_DISABLED", "message": "review.enabled is false in config"},
            }
        try:
            resolved = self._refs.get(connection_ref)
        except ConfigError as exc:
            return {
                "ok": False,
                "connection_ref": connection_ref,
                "error": {"code": "INVALID_REF", "message": str(exc)},
            }
        if not sql or not sql.strip():
            return {
                "ok": False,
                "connection_ref": connection_ref,
                "error": {"code": "INVALID_SQL", "message": "sql must be non-empty"},
            }
        sql_text = sql.strip()
        if extract_procedure_name(sql_text):
            return {
                "ok": False,
                "connection_ref": connection_ref,
                "error": {
                    "code": "PROCEDURE_PATH_REQUIRED",
                    "message": (
                        "CALL/EXEC must use submit_procedure_for_review, not submit_sql_for_review."
                    ),
                },
            }
        decision = review_sql(sql_text, environment=resolved.environment, review_cfg=self._review)
        explain_summary = None
        if run_explain and decision.verdict != "deny":
            timeout = self._resolve_timeout(resolved, timeout_ms)
            expl = run_explain(resolved, sql_text, timeout_ms=timeout)
            explain_summary = expl.summary if expl.ok else {"error": expl.error}
        record = build_review_record(
            connection_ref=connection_ref,
            resolved=resolved,
            sql=sql_text,
            decision=decision,
            review_cfg=self._review,
            idempotency_key=idempotency_key,
            explain_summary=explain_summary,
        )
        stored = self._reviews.put(record)
        return {
            "ok": True,
            "denied": stored.verdict == "deny",
            **stored.public_dict(),
            "approval_message": stored.approval_message(),
            "next_step": (
                "denied"
                if stored.verdict == "deny"
                else "approve_review"
                if stored.approval_required
                else "execute_approved_sql"
            ),
        }

    def get_review(self, review_id: str) -> dict[str, Any]:
        if not self._review.enabled:
            return {
                "ok": False,
                "error": {"code": "REVIEW_DISABLED", "message": "review.enabled is false in config"},
            }
        try:
            rec = self._reviews.get(review_id)
        except ReviewError as exc:
            return {
                "ok": False,
                "review_id": review_id,
                "error": {"code": "INVALID_REVIEW", "message": str(exc)},
            }
        return {"ok": True, **rec.public_dict(), "approval_message": rec.approval_message()}

    def approve_review(self, review_id: str) -> dict[str, Any]:
        if not self._review.enabled:
            return {
                "ok": False,
                "error": {"code": "REVIEW_DISABLED", "message": "review.enabled is false in config"},
            }
        try:
            rec = self._reviews.approve(review_id)
        except ReviewError as exc:
            return {
                "ok": False,
                "review_id": review_id,
                "error": {"code": "APPROVE_FAILED", "message": str(exc)},
            }
        return {
            "ok": True,
            "review_id": rec.review_id,
            "approval_token": rec.approval_token,
            "verdict": rec.verdict,
            "approval_required": rec.approval_required,
            "sql_preview": rec.public_dict()["sql_preview"],
            "message": "Approved. Call execute_approved_sql with review_id and approval_token.",
        }

    def execute_approved_sql(
        self,
        review_id: str,
        *,
        approval_token: str | None = None,
        timeout_ms: int | None = None,
        max_rows: int | None = None,
        params: list[Any] | None = None,
        session_id: str | None = None,
        client_key: str | None = None,
    ) -> dict[str, Any]:
        if not self._review.enabled:
            return {
                "ok": False,
                "error": {"code": "REVIEW_DISABLED", "message": "review.enabled is false in config"},
            }
        try:
            rec = self._reviews.get(review_id)
        except ReviewError as exc:
            return {
                "ok": False,
                "review_id": review_id,
                "error": {"code": "INVALID_REVIEW", "message": str(exc)},
            }
        if extract_procedure_name(rec.sql):
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "error": {
                    "code": "PROCEDURE_PATH_REQUIRED",
                    "message": "This review is a CALL/EXEC; use execute_approved_procedure.",
                },
            }
        if rec.verdict == "deny":
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                **rec.public_dict(),
                "error": {"code": "REVIEW_DENIED", "message": "Review verdict is deny; cannot execute"},
            }
        if rec.consumed:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "error": {
                    "code": "REVIEW_CONSUMED",
                    "message": "This review_id was already executed once",
                },
            }
        if rec.approval_required:
            if not approval_token or approval_token != rec.approval_token:
                return {
                    "ok": False,
                    "denied": True,
                    "review_id": review_id,
                    "error": {
                        "code": "APPROVAL_REQUIRED",
                        "message": "Valid approval_token required. Call approve_review first.",
                    },
                }
        try:
            resolved = self._refs.get(rec.connection_ref)
        except ConfigError as exc:
            return {
                "ok": False,
                "review_id": review_id,
                "error": {"code": "INVALID_REF", "message": str(exc)},
            }
        attach_sid = self._resolve_attach(session_id=session_id, client_key=client_key)
        if rec.sql_class == "write" and resolved.role != "write":
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                **resolved.public_dict(),
                "sql_class": rec.sql_class,
                "error": {
                    "code": "POLICY_DENIED",
                    "message": f"Approved write still requires infra role=write (got role={resolved.role})",
                },
            }
        if rec.sql_class == "write" and not (
            self._policy.allow_writes or self._review.allow_writes_via_approval
        ):
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "error": {
                    "code": "POLICY_DENIED",
                    "message": "Writes blocked: allow_writes and allow_writes_via_approval are false",
                },
            }
        circuit_ok, circuit_msg = self._circuit.check(self._hardening.circuit_breaker)
        if not circuit_ok:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "error": {"code": "CIRCUIT_OPEN", "message": circuit_msg},
            }
        allow = evaluate_procedure_allowlist(rec.sql, cfg=self._hardening.allowlists)
        if not allow.allowed:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "error": {"code": allow.code, "message": allow.message},
                "procedure": allow.procedure,
            }
        rate_key = f"infra:{resolved.infra_id}"
        timeout = self._resolve_timeout(resolved, timeout_ms)
        rows_cap = self._resolve_max_rows(resolved, max_rows)
        applied = {"timeout_ms": timeout, "max_rows": rows_cap}
        shape = evaluate_shape_guards(rec.sql, sql_class=rec.sql_class, limits=self._limits)
        if not shape.allowed:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                **resolved.public_dict(),
                "sql_class": rec.sql_class,
                "applied_limits": applied,
                "error": {"code": shape.code, "message": shape.message},
                "limits": shape.details,
            }
        rate = self._rate.check(rate_key, per_minute=self._limits.rate_limit_per_minute)
        if not rate.allowed:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                **resolved.public_dict(),
                "sql_class": rec.sql_class,
                "applied_limits": applied,
                "rate": rate.details,
                "error": {"code": rate.code, "message": rate.message},
            }
        started = time.perf_counter()
        try:
            result = adapter_for(resolved).execute(
                resolved, rec.sql, timeout_ms=timeout, max_rows=rows_cap, params=params
            )
            self._reviews.mark_consumed(review_id)
            duration_ms = int((time.perf_counter() - started) * 1000)
            cols, rows, redacted = redact_result(
                result.columns, result.rows, cfg=self._hardening.redaction
            )
            self._circuit.record_success(self._hardening.circuit_breaker)
            self._audit_and_session(
                action="execute_approved_sql",
                ok=True,
                connection_ref=rec.connection_ref,
                resolved=resolved,
                sql_class=rec.sql_class,
                fingerprint=rec.fingerprint,
                duration_ms=duration_ms,
                row_count=result.row_count,
                review_id=review_id,
                sql_text=rec.sql,
                sql_params=params,
                session_id=attach_sid,
            )
            out: dict[str, Any] = {
                "ok": True,
                "review_id": review_id,
                "connection_ref": rec.connection_ref,
                **resolved.public_dict(),
                "sql_class": rec.sql_class,
                "columns": cols,
                "rows": rows,
                "row_count": result.row_count,
                "truncated": result.truncated,
                "redacted": redacted,
                "duration_ms": duration_ms,
                "applied_limits": applied,
                "rate": rate.details,
                "fingerprint": rec.fingerprint,
                "session_id": attach_sid,
            }
            if result.rows_affected is not None:
                out["rows_affected"] = result.rows_affected
            return out
        except Exception as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            self._circuit.record_failure(self._hardening.circuit_breaker)
            self._audit_and_session(
                action="execute_approved_sql",
                ok=False,
                connection_ref=rec.connection_ref,
                resolved=resolved,
                sql_class=rec.sql_class,
                fingerprint=rec.fingerprint,
                duration_ms=duration_ms,
                review_id=review_id,
                error_code="QUERY_FAILED",
                sql_text=rec.sql,
                sql_params=params,
                session_id=attach_sid,
            )
            return {
                "ok": False,
                "review_id": review_id,
                "connection_ref": rec.connection_ref,
                **resolved.public_dict(),
                "sql_class": rec.sql_class,
                "duration_ms": duration_ms,
                "applied_limits": applied,
                "session_id": attach_sid,
                "error": {
                    "code": "QUERY_FAILED",
                    "message": safe_error_message(exc, resolved.secret_values()),
                },
            }

    def submit_procedure_for_review(
        self,
        connection_ref: str,
        sql: str,
        *,
        idempotency_key: str | None = None,
        timeout_ms: int | None = None,
    ) -> dict[str, Any]:
        if not self._review.enabled:
            return {
                "ok": False,
                "error": {"code": "REVIEW_DISABLED", "message": "review.enabled is false in config"},
            }
        try:
            resolved = self._refs.get(connection_ref)
        except ConfigError as exc:
            return {
                "ok": False,
                "connection_ref": connection_ref,
                "error": {"code": "INVALID_REF", "message": str(exc)},
            }
        if not sql or not sql.strip():
            return {
                "ok": False,
                "connection_ref": connection_ref,
                "error": {"code": "INVALID_SQL", "message": "sql must be non-empty"},
            }
        sql_text = sql.strip()
        proc = extract_procedure_name(sql_text)
        if not proc:
            return {
                "ok": False,
                "connection_ref": connection_ref,
                "error": {
                    "code": "NOT_A_PROCEDURE",
                    "message": "SQL must be a CALL/EXEC/EXECUTE procedure invocation",
                },
            }
        allow = evaluate_procedure_allowlist(sql_text, cfg=self._hardening.allowlists)
        if not allow.allowed:
            return {
                "ok": False,
                "denied": True,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "procedure": proc,
                "error": {"code": allow.code, "message": allow.message},
            }
        classification = classify_sql(sql_text)
        shape = evaluate_shape_guards(
            sql_text, sql_class=classification.sql_class, limits=self._limits
        )
        if not shape.allowed:
            return {
                "ok": False,
                "denied": True,
                "connection_ref": connection_ref,
                **resolved.public_dict(),
                "procedure": proc,
                "error": {"code": shape.code, "message": shape.message},
                "limits": shape.details,
            }
        decision = review_sql(sql_text, environment=resolved.environment, review_cfg=self._review)
        if decision.verdict == "allow":
            decision = ReviewDecision(
                "needs_approval",
                decision.reasons + ("procedure call requires human approval",),
                decision.sql_class,
            )
        explain_summary: dict[str, Any] | None = None
        scale_ok = True
        scale_message = "scale check skipped"
        if self._hardening.procedures.require_scale_check and decision.verdict != "deny":
            timeout = self._resolve_timeout(resolved, timeout_ms)
            expl = run_explain(resolved, sql_text, timeout_ms=timeout)
            explain_summary = {
                "engine": expl.engine,
                "summary": expl.summary,
                "error": expl.error,
                "ok": expl.ok,
            }
            if expl.ok:
                cost = evaluate_explain_against_limits(expl, self._limits.explain_gate)
                if not cost.allowed:
                    scale_ok = False
                    scale_message = cost.message
                    decision = ReviewDecision(
                        "deny",
                        decision.reasons + (f"scale check failed: {cost.message}",),
                        decision.sql_class,
                    )
                else:
                    scale_message = cost.message
            else:
                scale_message = f"explain advisory: {expl.error or expl.summary}"
                explain_summary["advisory"] = True
        record = build_review_record(
            connection_ref=connection_ref,
            resolved=resolved,
            sql=sql_text,
            decision=decision,
            review_cfg=self._review,
            idempotency_key=idempotency_key,
            explain_summary=explain_summary,
        )
        stored = self._reviews.put(record)
        return {
            "ok": True,
            "denied": stored.verdict == "deny",
            "procedure": proc,
            "scale_ok": scale_ok,
            "scale_message": scale_message,
            **stored.public_dict(),
            "approval_message": stored.approval_message(),
            "next_step": (
                "denied"
                if stored.verdict == "deny"
                else "approve_procedure"
                if stored.approval_required
                else "execute_approved_procedure"
            ),
        }

    def approve_procedure(self, review_id: str) -> dict[str, Any]:
        out = self.approve_review(review_id)
        if out.get("ok"):
            out["message"] = (
                "Approved. Call execute_approved_procedure with review_id and approval_token."
            )
        return out

    def execute_approved_procedure(
        self,
        review_id: str,
        *,
        approval_token: str | None = None,
        timeout_ms: int | None = None,
        max_rows: int | None = None,
        params: list[Any] | None = None,
        session_id: str | None = None,
        client_key: str | None = None,
    ) -> dict[str, Any]:
        if not self._review.enabled:
            return {
                "ok": False,
                "error": {"code": "REVIEW_DISABLED", "message": "review.enabled is false in config"},
            }
        try:
            rec = self._reviews.get(review_id)
        except ReviewError as exc:
            return {
                "ok": False,
                "review_id": review_id,
                "error": {"code": "INVALID_REVIEW", "message": str(exc)},
            }
        proc = extract_procedure_name(rec.sql)
        if not proc:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "error": {
                    "code": "NOT_A_PROCEDURE",
                    "message": "Review is not a CALL/EXEC; use execute_approved_sql",
                },
            }
        if rec.verdict == "deny":
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                **rec.public_dict(),
                "procedure": proc,
                "error": {"code": "REVIEW_DENIED", "message": "Review verdict is deny; cannot execute"},
            }
        if rec.consumed:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "procedure": proc,
                "error": {
                    "code": "REVIEW_CONSUMED",
                    "message": "This review_id was already executed once",
                },
            }
        if rec.approval_required:
            if not approval_token or approval_token != rec.approval_token:
                return {
                    "ok": False,
                    "denied": True,
                    "review_id": review_id,
                    "procedure": proc,
                    "error": {
                        "code": "APPROVAL_REQUIRED",
                        "message": "Valid approval_token required. Call approve_procedure first.",
                    },
                }
        try:
            resolved = self._refs.get(rec.connection_ref)
        except ConfigError as exc:
            return {
                "ok": False,
                "review_id": review_id,
                "error": {"code": "INVALID_REF", "message": str(exc)},
            }
        attach_sid = self._resolve_attach(session_id=session_id, client_key=client_key)
        if resolved.role != "write":
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                **resolved.public_dict(),
                "procedure": proc,
                "error": {
                    "code": "POLICY_DENIED",
                    "message": f"Procedure execute requires infra role=write (got role={resolved.role})",
                },
            }
        if not (self._policy.allow_writes or self._review.allow_writes_via_approval):
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "procedure": proc,
                "error": {
                    "code": "POLICY_DENIED",
                    "message": "Writes blocked: allow_writes and allow_writes_via_approval are false",
                },
            }
        allow = evaluate_procedure_allowlist(rec.sql, cfg=self._hardening.allowlists)
        if not allow.allowed:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "procedure": proc,
                "error": {"code": allow.code, "message": allow.message},
            }
        circuit_ok, circuit_msg = self._circuit.check(self._hardening.circuit_breaker)
        if not circuit_ok:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "procedure": proc,
                "error": {"code": "CIRCUIT_OPEN", "message": circuit_msg},
            }
        rate_key = f"infra:{resolved.infra_id}"
        timeout = self._resolve_timeout(resolved, timeout_ms)
        rows_cap = self._resolve_max_rows(resolved, max_rows)
        applied = {"timeout_ms": timeout, "max_rows": rows_cap}
        shape = evaluate_shape_guards(rec.sql, sql_class=rec.sql_class, limits=self._limits)
        if not shape.allowed:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "procedure": proc,
                **resolved.public_dict(),
                "applied_limits": applied,
                "error": {"code": shape.code, "message": shape.message},
            }
        rate = self._rate.check(rate_key, per_minute=self._limits.rate_limit_per_minute)
        if not rate.allowed:
            return {
                "ok": False,
                "denied": True,
                "review_id": review_id,
                "procedure": proc,
                **resolved.public_dict(),
                "applied_limits": applied,
                "rate": rate.details,
                "error": {"code": rate.code, "message": rate.message},
            }
        started = time.perf_counter()
        try:
            result = adapter_for(resolved).execute(
                resolved, rec.sql, timeout_ms=timeout, max_rows=rows_cap, params=params
            )
            self._reviews.mark_consumed(review_id)
            duration_ms = int((time.perf_counter() - started) * 1000)
            cols, rows, redacted = redact_result(
                result.columns, result.rows, cfg=self._hardening.redaction
            )
            self._circuit.record_success(self._hardening.circuit_breaker)
            self._audit_and_session(
                action="execute_approved_procedure",
                ok=True,
                connection_ref=rec.connection_ref,
                resolved=resolved,
                sql_class=rec.sql_class,
                fingerprint=rec.fingerprint,
                duration_ms=duration_ms,
                row_count=result.row_count,
                review_id=review_id,
                sql_text=rec.sql,
                sql_params=params,
                session_id=attach_sid,
            )
            out: dict[str, Any] = {
                "ok": True,
                "review_id": review_id,
                "procedure": proc,
                "connection_ref": rec.connection_ref,
                **resolved.public_dict(),
                "sql_class": rec.sql_class,
                "columns": cols,
                "rows": rows,
                "row_count": result.row_count,
                "truncated": result.truncated,
                "redacted": redacted,
                "duration_ms": duration_ms,
                "applied_limits": applied,
                "rate": rate.details,
                "fingerprint": rec.fingerprint,
                "session_id": attach_sid,
            }
            if result.rows_affected is not None:
                out["rows_affected"] = result.rows_affected
            return out
        except Exception as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            self._circuit.record_failure(self._hardening.circuit_breaker)
            self._audit_and_session(
                action="execute_approved_procedure",
                ok=False,
                connection_ref=rec.connection_ref,
                resolved=resolved,
                sql_class=rec.sql_class,
                fingerprint=rec.fingerprint,
                duration_ms=duration_ms,
                review_id=review_id,
                error_code="QUERY_FAILED",
                sql_text=rec.sql,
                sql_params=params,
                session_id=attach_sid,
            )
            return {
                "ok": False,
                "review_id": review_id,
                "procedure": proc,
                "connection_ref": rec.connection_ref,
                **resolved.public_dict(),
                "sql_class": rec.sql_class,
                "duration_ms": duration_ms,
                "applied_limits": applied,
                "session_id": attach_sid,
                "error": {
                    "code": "QUERY_FAILED",
                    "message": safe_error_message(exc, resolved.secret_values()),
                },
            }

    def _resolve_attach(
        self, *, session_id: str | None = None, client_key: str | None = None
    ) -> str | None:
        sid = session_id if session_id is not None else self._attach_session_id
        ckey = client_key if client_key is not None else self._attach_client_key
        return self._get_sessions().resolve_attach(session_id=sid, client_key=ckey)

    def _audit_and_session(
        self,
        *,
        action: str,
        ok: bool,
        connection_ref: str,
        resolved: ResolvedConnection,
        sql_class: str,
        fingerprint: str,
        duration_ms: int,
        row_count: int | None = None,
        review_id: str | None = None,
        error_code: str | None = None,
        sql_text: str | None = None,
        sql_params: list[Any] | None = None,
        session_id: str | None = None,
    ) -> None:
        event_id = self._audit_event(
            action=action,
            ok=ok,
            connection_ref=connection_ref,
            resolved=resolved,
            sql_class=sql_class,
            fingerprint=fingerprint,
            duration_ms=duration_ms,
            row_count=row_count,
            review_id=review_id,
            error_code=error_code,
            sql_text=sql_text,
            sql_params=sql_params,
            session_id=session_id,
        )
        if session_id:
            try:
                self._get_sessions().record_run(
                    session_id,
                    action=action,
                    ok=ok,
                    infra_id=resolved.infra_id,
                    sql_class=sql_class,
                    fingerprint=fingerprint,
                    duration_ms=duration_ms,
                    row_count=row_count,
                    error_code=error_code,
                    sql_text=sql_text,
                    audit_event_id=str(event_id) if event_id else None,
                )
            except Exception as exc:
                logger.warning("query run insert failed session=%s: %s", session_id, exc)

    def _audit_event(
        self,
        *,
        action: str,
        ok: bool,
        connection_ref: str,
        resolved: ResolvedConnection,
        sql_class: str,
        fingerprint: str,
        duration_ms: int,
        row_count: int | None = None,
        review_id: str | None = None,
        error_code: str | None = None,
        sql_text: str | None = None,
        sql_params: list[Any] | None = None,
        session_id: str | None = None,
    ) -> Any | None:
        if not self._hardening.audit.enabled:
            return None
        meta = current_request_meta()
        try:
            return self._get_auth_db().insert_audit_event(
                {
                    "user_id": None,
                    "user_email": "user",
                    "action": action,
                    "ok": ok,
                    "connection_ref": connection_ref,
                    "infra_id": resolved.infra_id,
                    "environment": resolved.environment,
                    "role": resolved.role,
                    "engine": resolved.engine,
                    "host": resolved.host,
                    "database_name": resolved.database,
                    "sql_class": sql_class,
                    "fingerprint": fingerprint,
                    "duration_ms": duration_ms,
                    "row_count": row_count,
                    "review_id": review_id,
                    "error_code": error_code,
                    "sql_text": sql_text,
                    "sql_params": sql_params,
                    "client_ip": meta.client_ip if meta else None,
                    "user_agent": meta.user_agent if meta else None,
                    "session_id": session_id,
                }
            )
        except Exception as exc:
            logger.warning("audit insert failed action=%s: %s", action, exc)
            return None

    def _require_infra(self, infra_id: str) -> Infra:
        infra = self._infras.get(infra_id)
        if infra is None:
            known = ", ".join(sorted(self._infras)) or "(none)"
            raise ConfigError(f"Unknown infra_id '{infra_id}'. Known: {known}")
        return infra

    def _resolve_timeout(self, resolved: ResolvedConnection, timeout_ms: int | None) -> int:
        requested = resolved.limits.timeout_ms if timeout_ms is None else int(timeout_ms)
        return apply_timeout_ceiling(
            requested,
            limits=self._limits,
            environment=resolved.environment,
            infra_default=resolved.limits.timeout_ms,
        )

    def _resolve_max_rows(self, resolved: ResolvedConnection, max_rows: int | None) -> int:
        return apply_max_rows_ceiling(
            max_rows,
            limits=self._limits,
            environment=resolved.environment,
            infra_default=resolved.limits.max_rows,
            server_ceiling=resolved.limits.server_max_rows,
        )
