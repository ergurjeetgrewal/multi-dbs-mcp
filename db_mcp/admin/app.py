from __future__ import annotations

import json
import os
import logging
from html import escape
from collections.abc import Callable
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from db_mcp.admin.infra_store import InfraStore
from db_mcp.admin.security import (
    csrf_token_for_request,
    ensure_csrf_cookie,
    forbidden_html,
    validate_mutating_request,
)
from db_mcp.admin.ui import ADMIN_PREFIX, shell
from db_mcp.auth.db import AuthDatabase
from db_mcp.auth.settings import load_auth_settings, load_dotenv_auth
from db_mcp.config.policy_overrides import (
    curated_overrides_from_form,
    load_effective_policy_blocks,
    validate_policy_overrides,
)

logger = logging.getLogger("db_mcp.admin.app")


def create_admin_app(
    *,
    prefix: str = ADMIN_PREFIX,
    on_policy_reload: Callable[[], dict[str, Any]] | None = None,
) -> Starlette:
    """Open admin UI (no login). Mounted at /admin on the MCP HTTP process."""
    load_dotenv_auth()
    settings = load_auth_settings()
    auth_db = AuthDatabase(settings)
    auth_db.migrate_control_db()
    store = InfraStore(auth_db, settings)
    p = prefix.rstrip("/")

    def _page(
        request: Request,
        title: str,
        body: str,
        active: str,
        *,
        csrf: str | None = None,
    ) -> HTMLResponse:
        token = csrf if csrf is not None else csrf_token_for_request(request)
        resp = HTMLResponse(shell(title, body, email="user", active=active, prefix=p))
        ensure_csrf_cookie(resp, token)
        return resp

    async def _reject_if_unsafe(request: Request, form: Any) -> HTMLResponse | None:
        err = validate_mutating_request(request, str(form.get("csrf") or ""))
        if err:
            return forbidden_html(err)
        return None

    def _opts(choices: list[str], current: Any) -> str:
        cur = str(current or choices[0])
        return "".join(
            f'<option value="{c}" {"selected" if c == cur else ""}>{c}</option>' for c in choices
        )

    async def health(_: Request) -> Response:
        return HTMLResponse('{"ok":true,"service":"multi-dbs-mcp-admin"}', media_type="application/json")

    async def dashboard(request: Request) -> Response:
        infras = store.list_rows()
        audit_n = auth_db.count_audit()
        open_sessions = auth_db.count_query_sessions(status="open")
        recent = auth_db.search_audit(limit=8)
        tr = "".join(
            f"<tr><td><a href='{p}/audit/{escape(str(r.get('id')))}'>{escape(str(r.get('ts') or ''))}</a></td>"
            f"<td>{escape(str(r.get('user_email') or '—'))}</td>"
            f"<td><a href='{p}/audit/{escape(str(r.get('id')))}'>{escape(str(r.get('action') or ''))}</a></td>"
            f"<td>{'ok' if r.get('ok') else 'fail'}</td>"
            f"<td>{escape(str(r.get('infra_id') or '—'))}</td></tr>"
            for r in recent
        ) or "<tr><td colspan='5' class='hint'>No audit events yet.</td></tr>"
        body = f"""
        <div class="stats">
          <div class="stat"><div class="n">{len(infras)}</div><div class="l">Infras</div></div>
          <div class="stat"><div class="n">{audit_n}</div><div class="l">Audit events</div></div>
          <div class="stat"><div class="n">{open_sessions}</div><div class="l">Open sessions</div></div>
        </div>
        <div class="card">
          <h2>Recent audit</h2>
          <table>
            <thead><tr><th>when</th><th>user</th><th>action</th><th>ok</th><th>infra</th></tr></thead>
            <tbody>{tr}</tbody>
          </table>
          <p><a href="{p}/audit">Open audit browser →</a>
             · <a href="{p}/performance">Performance →</a>
             · <a href="{p}/policy">Policy →</a></p>
        </div>"""
        return _page(request, "Dashboard", body, "dash")

    # ---- Infras ----

    async def list_infras(request: Request) -> Response:
        rows = store.list_rows()
        tr = "".join(
            f"<tr><td><a href='{p}/infras/{escape(r.infra_id)}'>{escape(r.infra_id)}</a></td>"
            f"<td>{escape(r.engine)}</td><td>{escape(r.resolver)}</td><td>{escape(r.role)}</td>"
            f"<td>{escape(r.host)} / {escape(r.database_name)}</td>"
            f"<td>{'<span class=\"badge ok\">set</span>' if r.password_set else '<span class=\"badge muted\">—</span>'}</td>"
            f"<td>{'<span class=\"badge ok\">yes</span>' if r.is_enabled else '<span class=\"badge danger\">no</span>'}</td></tr>"
            for r in rows
        ) or "<tr><td colspan='7' class='hint'>No infras yet. Import or create one.</td></tr>"
        body = f"""
        <div class="card">
          <h1>Infra connections</h1>
          <p class="hint">Passwords are encrypted at rest. Forms never show the secret — only whether it is set.</p>
          <p><a class="btn" href="{p}/infras/new">Add infra</a></p>
          <table>
            <thead><tr><th>id</th><th>engine</th><th>resolver</th><th>role</th><th>host / db</th><th>password</th><th>enabled</th></tr></thead>
            <tbody>{tr}</tbody>
          </table>
        </div>"""
        return _page(request, "Infras", body, "infras")

    def _infra_form(
        *,
        action: str,
        values: dict[str, Any],
        password_set: bool = False,
        is_new: bool = False,
        error: str | None = None,
        csrf: str = "",
    ) -> str:
        err = f'<p class="err">{escape(error)}</p>' if error else ""
        pwd_hint = (
            '<p class="hint">Password is <span class="badge ok">set</span>. Leave blank to keep it; enter a new value to rotate.</p>'
            if password_set and not is_new
            else '<p class="hint">Required for auth=password on create.</p>'
        )
        cat = values.get("catalog_json") or ""
        if isinstance(cat, dict):
            cat = json.dumps(cat, indent=2)
        enabled_checked = "checked" if values.get("is_enabled", True) else ""
        return f"""
        <div class="card">
          <h1>{"New infra" if is_new else "Edit " + escape(str(values.get("infra_id") or ""))}</h1>
          {err}
          <form method="post" action="{escape(action)}">
            <input type="hidden" name="csrf" value="{escape(csrf)}"/>
            <div class="row">
              <div>
                <label>infra_id</label>
                <input name="infra_id" required value="{escape(str(values.get("infra_id") or ""))}" {"readonly" if not is_new else ""}/>
              </div>
              <div>
                <label>display_name</label>
                <input name="display_name" value="{escape(str(values.get("display_name") or ""))}"/>
              </div>
            </div>
            <div class="row">
              <div>
                <label>engine</label>
                <select name="engine">{_opts(["mysql", "postgres", "sqlserver"], values.get("engine"))}</select>
              </div>
              <div>
                <label>resolver</label>
                <select name="resolver">{_opts(["direct", "catalog"], values.get("resolver"))}</select>
              </div>
            </div>
            <div class="row">
              <div>
                <label>environment</label>
                <input name="environment" required value="{escape(str(values.get("environment") or "review"))}"/>
              </div>
              <div>
                <label>role</label>
                <select name="role">{_opts(["read", "write"], values.get("role"))}</select>
              </div>
            </div>
            <div class="row">
              <div>
                <label>auth_mode</label>
                <select name="auth_mode">{_opts(["password", "windows"], values.get("auth_mode"))}</select>
              </div>
              <div>
                <label>host</label>
                <input name="host" required value="{escape(str(values.get("host") or ""))}"/>
              </div>
            </div>
            <div class="row">
              <div>
                <label>port</label>
                <input name="port" type="number" value="{escape(str(values.get("port") or ""))}"/>
              </div>
              <div>
                <label>database_name</label>
                <input name="database_name" required value="{escape(str(values.get("database_name") or ""))}"/>
              </div>
            </div>
            <div class="row">
              <div>
                <label>username</label>
                <input name="username" value="{escape(str(values.get("username") or ""))}"/>
              </div>
              <div>
                <label>password</label>
                {pwd_hint}
                <input name="password" type="password" autocomplete="new-password" placeholder="{"(unchanged)" if password_set else ""}"/>
              </div>
            </div>
            <label>catalog_json (optional, for resolver=catalog)</label>
            <textarea name="catalog_json" rows="8">{escape(str(cat))}</textarea>
            <label><input type="checkbox" name="is_enabled" value="1" {enabled_checked}/> enabled</label>
            <button type="submit">Save</button>
            <a class="btn secondary" href="{p}/infras">Cancel</a>
          </form>
        </div>"""

    async def _parse_infra_form(form: Any) -> dict[str, Any]:
        catalog_raw = str(form.get("catalog_json") or "").strip()
        catalog = None
        if catalog_raw:
            catalog = json.loads(catalog_raw)
        port_raw = str(form.get("port") or "").strip()
        return {
            "infra_id": str(form.get("infra_id") or "").strip(),
            "display_name": str(form.get("display_name") or "").strip() or None,
            "engine": str(form.get("engine") or ""),
            "resolver": str(form.get("resolver") or ""),
            "environment": str(form.get("environment") or ""),
            "role": str(form.get("role") or ""),
            "auth_mode": str(form.get("auth_mode") or ""),
            "host": str(form.get("host") or "").strip(),
            "port": int(port_raw) if port_raw else None,
            "database_name": str(form.get("database_name") or "").strip(),
            "username": str(form.get("username") or "").strip() or None,
            "password": str(form.get("password") or ""),
            "catalog": catalog,
            "is_enabled": form.get("is_enabled") == "1",
        }

    async def new_get(request: Request) -> Response:
        token = csrf_token_for_request(request)
        body = _infra_form(
            action=f"{p}/infras/new",
            values={"is_enabled": True},
            is_new=True,
            csrf=token,
        )
        return _page(request, "New infra", body, "infras", csrf=token)

    async def new_post(request: Request) -> Response:
        form = await request.form()
        rejected = await _reject_if_unsafe(request, form)
        if rejected is not None:
            return rejected
        try:
            data = await _parse_infra_form(form)
            pwd = data.pop("password") or None
            catalog = data.pop("catalog")
            store.upsert(
                **data,
                catalog=catalog,
                password=pwd,
                updated_by_admin_id=None,
                keep_password_if_blank=False,
            )
            auth_db.insert_audit_event(
                {
                    "user_email": "user",
                    "action": "infra_create",
                    "ok": True,
                    "infra_id": data["infra_id"],
                }
            )
            return RedirectResponse(f"{p}/infras", status_code=302)
        except Exception as exc:
            token = csrf_token_for_request(request)
            body = _infra_form(
                action=f"{p}/infras/new",
                values={k: form.get(k) for k in form},
                is_new=True,
                error=str(exc),
                csrf=token,
            )
            resp = HTMLResponse(
                shell("New infra", body, email="user", active="infras"),
                status_code=400,
            )
            ensure_csrf_cookie(resp, token)
            return resp

    async def edit_get(request: Request) -> Response:
        infra_id = request.path_params["infra_id"]
        row = store.get_by_infra_id(infra_id)
        if row is None:
            return HTMLResponse(
                shell("Missing", "<p class='err'>Not found</p>", email="user", active="infras"),
                404,
            )
        values = {
            "infra_id": row.infra_id,
            "display_name": row.display_name,
            "engine": row.engine,
            "resolver": row.resolver,
            "environment": row.environment,
            "role": row.role,
            "auth_mode": row.auth_mode,
            "host": row.host,
            "port": row.port,
            "database_name": row.database_name,
            "username": row.username,
            "catalog_json": row.catalog_json,
            "is_enabled": row.is_enabled,
        }
        csrf = csrf_token_for_request(request)
        body = _infra_form(
            action=f"{p}/infras/{infra_id}",
            values=values,
            password_set=row.password_set,
            is_new=False,
            csrf=csrf,
        )
        toggle_label = "Disable" if row.is_enabled else "Enable"
        body += f"""
        <form method="post" action="{p}/infras/{escape(infra_id)}/disable">
          <input type="hidden" name="csrf" value="{escape(csrf)}"/>
          <button class="btn danger" type="submit">{toggle_label}</button>
        </form>"""
        return _page(request, "Edit infra", body, "infras", csrf=csrf)

    async def edit_post(request: Request) -> Response:
        infra_id = request.path_params["infra_id"]
        form = await request.form()
        rejected = await _reject_if_unsafe(request, form)
        if rejected is not None:
            return rejected
        try:
            data = await _parse_infra_form(form)
            data["infra_id"] = infra_id
            pwd = data.pop("password") or None
            catalog = data.pop("catalog")
            store.upsert(
                **data,
                catalog=catalog,
                password=pwd if pwd else None,
                updated_by_admin_id=None,
                keep_password_if_blank=True,
            )
            auth_db.insert_audit_event(
                {
                    "user_email": "user",
                    "action": "infra_update",
                    "ok": True,
                    "infra_id": infra_id,
                }
            )
            return RedirectResponse(f"{p}/infras", status_code=302)
        except Exception as exc:
            row = store.get_by_infra_id(infra_id)
            values = {k: form.get(k) for k in form}
            token = csrf_token_for_request(request)
            body = _infra_form(
                action=f"{p}/infras/{infra_id}",
                values=values,
                password_set=bool(row and row.password_set),
                error=str(exc),
                csrf=token,
            )
            resp = HTMLResponse(
                shell("Edit infra", body, email="user", active="infras"),
                status_code=400,
            )
            ensure_csrf_cookie(resp, token)
            return resp

    async def toggle_enable(request: Request) -> Response:
        form = await request.form()
        rejected = await _reject_if_unsafe(request, form)
        if rejected is not None:
            return rejected
        infra_id = request.path_params["infra_id"]
        row = store.get_by_infra_id(infra_id)
        if row is None:
            return RedirectResponse(f"{p}/infras", status_code=302)
        store.set_enabled(
            infra_id, not row.is_enabled, updated_by_admin_id=None
        )
        return RedirectResponse(f"{p}/infras/{infra_id}", status_code=302)

    # ---- Audit ----

    async def audit_list(request: Request) -> Response:
        q = request.query_params
        action = (q.get("action") or "").strip() or None
        infra = (q.get("infra") or "").strip() or None
        fingerprint = (q.get("fingerprint") or "").strip() or None
        try:
            page = max(1, int(q.get("page") or "1"))
        except ValueError:
            page = 1
        try:
            per_page = int(q.get("per_page") or "25")
        except ValueError:
            per_page = 25
        if per_page not in (10, 25, 50, 100):
            per_page = 25

        total = auth_db.count_audit(
            action=action,
            infra_id=infra,
            fingerprint=fingerprint,
        )
        total_pages = max(1, (total + per_page - 1) // per_page)
        if page > total_pages:
            page = total_pages
        offset = (page - 1) * per_page
        rows = auth_db.search_audit(
            action=action,
            infra_id=infra,
            fingerprint=fingerprint,
            limit=per_page,
            offset=offset,
        )
        tr = "".join(
            f"<tr><td><a href='{p}/audit/{escape(str(r.get('id')))}'>{escape(str(r.get('ts') or ''))}</a></td>"
            f"<td>{escape(str(r.get('user_email') or '—'))}</td>"
            f"<td><a href='{p}/audit/{escape(str(r.get('id')))}'>{escape(str(r.get('action') or ''))}</a></td>"
            f"<td>{'<span class=\"badge ok\">ok</span>' if r.get('ok') else '<span class=\"badge danger\">fail</span>'}</td>"
            f"<td>{escape(str(r.get('infra_id') or '—'))}</td>"
            f"<td>{escape(str(r.get('client_ip') or '—'))}</td>"
            f"<td><code>{escape(str(r.get('sql_preview') or r.get('fingerprint') or '—')[:48])}</code></td>"
            f"<td>{escape(str(r.get('error_code') or '—'))}</td></tr>"
            for r in rows
        ) or "<tr><td colspan='8' class='hint'>No matching events.</td></tr>"

        qs: list[str] = []
        if action:
            qs.append(f"action={escape(action)}")
        if infra:
            qs.append(f"infra={escape(infra)}")
        if fingerprint:
            qs.append(f"fingerprint={escape(fingerprint)}")
        qs.append(f"per_page={per_page}")
        base = "&".join(qs)

        def page_href(page_num: int) -> str:
            return f"{p}/audit?page={page_num}&{base}"

        # Window of page numbers around current
        window = 2
        start_p = max(1, page - window)
        end_p = min(total_pages, page + window)
        page_links: list[str] = []
        if start_p > 1:
            page_links.append(f'<a href="{page_href(1)}">1</a>')
            if start_p > 2:
                page_links.append("<span>…</span>")
        for page_i in range(start_p, end_p + 1):
            if page_i == page:
                page_links.append(f'<span class="current">{page_i}</span>')
            else:
                page_links.append(f'<a href="{page_href(page_i)}">{page_i}</a>')
        if end_p < total_pages:
            if end_p < total_pages - 1:
                page_links.append("<span>…</span>")
            page_links.append(f'<a href="{page_href(total_pages)}">{total_pages}</a>')

        from_n = 0 if total == 0 else offset + 1
        to_n = offset + len(rows)
        prev_disabled = ' aria-disabled="true"' if page <= 1 else ""
        next_disabled = ' aria-disabled="true"' if page >= total_pages else ""
        prev_href = page_href(page - 1) if page > 1 else "#"
        next_href = page_href(page + 1) if page < total_pages else "#"
        per_opts = "".join(
            f'<option value="{n}" {"selected" if n == per_page else ""}>{n}</option>'
            for n in (10, 25, 50, 100)
        )
        pager = f"""
        <div class="pager">
          <a class="btn ghost" href="{prev_href}"{prev_disabled}>← Prev</a>
          <div class="pages">{"".join(page_links)}</div>
          <a class="btn ghost" href="{next_href}"{next_disabled}>Next →</a>
          <span>Showing {from_n}–{to_n} of {total}</span>
        </div>"""

        body = f"""
        <div class="card">
          <h1>Audit</h1>
          <p class="hint">Click a row for full SQL, client IP, and metadata. Database passwords are never logged.</p>
          <form class="filters" method="get" action="{p}/audit">
            <div><label>action</label><input name="action" value="{escape(action or "")}"/></div>
            <div><label>infra</label><input name="infra" value="{escape(infra or "")}"/></div>
            <div><label>fingerprint</label><input name="fingerprint" value="{escape(fingerprint or "")}"/></div>
            <div><label>per page</label><select name="per_page">{per_opts}</select></div>
            <input type="hidden" name="page" value="1"/>
            <div><button type="submit">Filter</button></div>
          </form>
          <table>
            <thead><tr><th>when</th><th>user</th><th>action</th><th>ok</th><th>infra</th><th>client ip</th><th>sql / fp</th><th>error</th></tr></thead>
            <tbody>{tr}</tbody>
          </table>
          {pager}
        </div>"""
        return _page(request, "Audit", body, "audit")

    async def audit_detail(request: Request) -> Response:
        eid = request.path_params["event_id"]
        row = auth_db.get_audit_by_id(eid)
        if row is None:
            return HTMLResponse(
                shell("Missing", "<p class='err'>Audit event not found</p>", email="user", active="audit"),
                404,
            )
        params_raw = row.get("sql_params")
        if params_raw is None:
            params_html = "—"
        else:
            params_html = escape(json.dumps(params_raw, indent=2, default=str))
        sql_raw = row.get("sql_text")
        sql_html = escape(sql_raw) if sql_raw else "<span class='hint'>(none)</span>"
        ok_badge = (
            '<span class="badge ok">ok</span>' if row.get("ok") else '<span class="badge danger">fail</span>'
        )
        body = f"""
        <div class="card">
          <h1>Audit detail</h1>
          <p><a href="{p}/audit">← Back to list</a></p>
          <table>
            <tr><th>when</th><td>{escape(str(row.get("ts") or ""))}</td></tr>
            <tr><th>action</th><td>{escape(str(row.get("action") or ""))} {ok_badge}</td></tr>
            <tr><th>user</th><td>{escape(str(row.get("user_email") or "—"))}</td></tr>
            <tr><th>client_ip</th><td>{escape(str(row.get("client_ip") or "—"))}</td></tr>
            <tr><th>user_agent</th><td>{escape(str(row.get("user_agent") or "—"))}</td></tr>
            <tr><th>infra</th><td>{escape(str(row.get("infra_id") or "—"))}</td></tr>
            <tr><th>connection_ref</th><td><code>{escape(str(row.get("connection_ref") or "—"))}</code></td></tr>
            <tr><th>environment / role</th><td>{escape(str(row.get("environment") or "—"))} / {escape(str(row.get("role") or "—"))}</td></tr>
            <tr><th>engine</th><td>{escape(str(row.get("engine") or "—"))}</td></tr>
            <tr><th>db host / database</th><td>{escape(str(row.get("host") or "—"))} / {escape(str(row.get("database_name") or "—"))}</td></tr>
            <tr><th>sql_class</th><td>{escape(str(row.get("sql_class") or "—"))}</td></tr>
            <tr><th>fingerprint</th><td><code>{escape(str(row.get("fingerprint") or "—"))}</code></td></tr>
            <tr><th>duration_ms</th><td>{escape(str(row.get("duration_ms") if row.get("duration_ms") is not None else "—"))}</td></tr>
            <tr><th>row_count</th><td>{escape(str(row.get("row_count") if row.get("row_count") is not None else "—"))}</td></tr>
            <tr><th>review_id</th><td>{escape(str(row.get("review_id") or "—"))}</td></tr>
            <tr><th>error_code</th><td>{escape(str(row.get("error_code") or "—"))}</td></tr>
          </table>
          <h2>SQL</h2>
          <pre style="white-space:pre-wrap;background:#f4f6fa;padding:14px;border-radius:10px;border:1px solid var(--line);overflow:auto">{sql_html}</pre>
          <h2>Params</h2>
          <pre style="white-space:pre-wrap;background:#f4f6fa;padding:14px;border-radius:10px;border:1px solid var(--line);overflow:auto">{params_html}</pre>
        </div>"""
        return _page(request, "Audit detail", body, "audit")

    # ---- Performance ----

    async def performance_list(request: Request) -> Response:
        client_key = (request.query_params.get("client_key") or "").strip() or None
        status = (request.query_params.get("status") or "").strip() or None
        rows = auth_db.list_query_sessions(client_key=client_key, status=status, limit=100)
        tr = "".join(
            f"<tr><td><a href='{p}/performance/{escape(str(r.get('id')))}'>"
            f"<code>{escape(str(r.get('id') or ''))}</code></a></td>"
            f"<td>{escape(str(r.get('client_key') or '—'))}</td>"
            f"<td>{escape(str(r.get('label') or '—'))}</td>"
            f"<td><span class='badge {'ok' if r.get('status')=='open' else 'muted'}'>"
            f"{escape(str(r.get('status') or ''))}</span></td>"
            f"<td>{escape(str(r.get('run_count') or 0))}</td>"
            f"<td>{escape(str(r.get('total_duration_ms') or 0))}</td>"
            f"<td>{escape(str(r.get('started_at') or ''))}</td></tr>"
            for r in rows
        ) or "<tr><td colspan='7' class='hint'>No query sessions yet. Use start_query_session via MCP.</td></tr>"
        body = f"""
        <div class="card">
          <h1>Performance</h1>
          <p class="hint">MCP query sessions with per-run timings. Open a session before compare runs.</p>
          <form class="filters" method="get" action="{p}/performance">
            <div><label>client_key</label><input name="client_key" value="{escape(client_key or '')}"/></div>
            <div><label>status</label>
              <select name="status">
                <option value="" {"selected" if not status else ""}>any</option>
                <option value="open" {"selected" if status=="open" else ""}>open</option>
                <option value="closed" {"selected" if status=="closed" else ""}>closed</option>
              </select>
            </div>
            <div><button type="submit">Filter</button></div>
          </form>
          <table>
            <thead><tr><th>session</th><th>client</th><th>label</th><th>status</th>
            <th>runs</th><th>total ms</th><th>started</th></tr></thead>
            <tbody>{tr}</tbody>
          </table>
        </div>"""
        return _page(request, "Performance", body, "perf")

    async def performance_detail(request: Request) -> Response:
        sid = request.path_params["session_id"]
        session = auth_db.get_query_session(sid)
        if session is None:
            return HTMLResponse(
                shell("Missing", "<p class='err'>Session not found</p>", email="user", active="perf", prefix=p),
                404,
            )
        runs = auth_db.list_query_runs(sid, limit=500, order_by_duration=True)
        tr = "".join(
            f"<tr><td>{escape(str(r.get('ts') or ''))}</td>"
            f"<td>{escape(str(r.get('action') or ''))}</td>"
            f"<td>{'ok' if r.get('ok') else 'fail'}</td>"
            f"<td>{escape(str(r.get('duration_ms') if r.get('duration_ms') is not None else '—'))}</td>"
            f"<td>{escape(str(r.get('row_count') if r.get('row_count') is not None else '—'))}</td>"
            f"<td>{escape(str(r.get('infra_id') or '—'))}</td>"
            f"<td>{escape(str(r.get('procedure_name') or '—'))}</td>"
            f"<td><code>{escape(str(r.get('fingerprint') or '—'))}</code></td>"
            f"<td>{escape(str(r.get('sql_preview') or '—'))}</td>"
            f"<td>{('<a href=\"' + p + '/audit/' + escape(str(r.get('audit_event_id'))) + '\">audit</a>') if r.get('audit_event_id') else '—'}</td></tr>"
            for r in runs
        ) or "<tr><td colspan='10' class='hint'>No runs in this session.</td></tr>"
        body = f"""
        <div class="card">
          <h1>Session detail</h1>
          <p><a href="{p}/performance">← Back</a></p>
          <table>
            <tr><th>id</th><td><code>{escape(str(session.get('id') or ''))}</code></td></tr>
            <tr><th>client_key</th><td>{escape(str(session.get('client_key') or ''))}</td></tr>
            <tr><th>label</th><td>{escape(str(session.get('label') or '—'))}</td></tr>
            <tr><th>status</th><td>{escape(str(session.get('status') or ''))}</td></tr>
            <tr><th>runs</th><td>{escape(str(session.get('run_count') or 0))}
              (ok {escape(str(session.get('ok_count') or 0))} / fail {escape(str(session.get('fail_count') or 0))})</td></tr>
            <tr><th>total_duration_ms</th><td>{escape(str(session.get('total_duration_ms') or 0))}</td></tr>
            <tr><th>started</th><td>{escape(str(session.get('started_at') or ''))}</td></tr>
            <tr><th>ended</th><td>{escape(str(session.get('ended_at') or '—'))}</td></tr>
          </table>
          <h2>Runs (by duration)</h2>
          <table>
            <thead><tr><th>when</th><th>action</th><th>ok</th><th>ms</th><th>rows</th>
            <th>infra</th><th>proc</th><th>fp</th><th>sql</th><th>audit</th></tr></thead>
            <tbody>{tr}</tbody>
          </table>
        </div>"""
        return _page(request, "Session detail", body, "perf")

    # ---- Policy ----

    def _policy_form_values() -> dict[str, Any]:
        _policy, limits_cfg, review_cfg, hardening_cfg, defaults, yaml_path, overrides = (
            load_effective_policy_blocks(auth_db=auth_db)
        )
        procs = list(hardening_cfg.allowlists.procedures)
        max_rows = defaults.get("max_rows", 100) if isinstance(defaults, dict) else 100
        return {
            "yaml_path": yaml_path,
            "has_overrides": bool(overrides),
            "allow_writes": _policy.allow_writes,
            "allow_writes_via_approval": review_cfg.allow_writes_via_approval,
            "rate_limit_per_minute": limits_cfg.rate_limit_per_minute,
            "max_rows": max_rows,
            "max_total_cost": limits_cfg.explain_gate.max_total_cost,
            "max_estimated_rows": limits_cfg.explain_gate.max_estimated_rows,
            "allowlists_enabled": hardening_cfg.allowlists.enabled,
            "deny_unknown_procedures": hardening_cfg.allowlists.deny_unknown_procedures,
            "procedures": "\n".join(procs),
            "require_scale_check": hardening_cfg.procedures.require_scale_check,
        }

    async def policy_get(request: Request) -> Response:
        vals = _policy_form_values()
        csrf = csrf_token_for_request(request)
        flash = request.query_params.get("saved")
        flash_html = (
            '<p class="ok">Policy overrides saved and reloaded into the running server.</p>'
            if flash == "1"
            else (
                '<p class="ok">Policy overrides saved. Restart MCP if Admin runs standalone.</p>'
                if flash == "2"
                else ""
            )
        )
        err = request.query_params.get("err")
        err_html = f'<p class="err">{escape(err)}</p>' if err else ""
        body = f"""
        <div class="card">
          <h1>Policy</h1>
          <p class="hint">Curated overrides stored in the local control DB (merged over YAML defaults).
          Bootstrap YAML: <code>{escape(str(vals['yaml_path'] or '—'))}</code>
          {" · <span class='badge ok'>overrides active</span>" if vals["has_overrides"] else " · <span class='badge muted'>defaults only</span>"}</p>
          {flash_html}{err_html}
          <form method="post" action="{p}/policy">
            <input type="hidden" name="csrf" value="{escape(csrf)}"/>
            <h2>Writes</h2>
            <div class="row">
              <div><label><input type="checkbox" name="allow_writes" {"checked" if vals["allow_writes"] else ""}/> allow_writes</label></div>
              <div><label><input type="checkbox" name="allow_writes_via_approval" {"checked" if vals["allow_writes_via_approval"] else ""}/> allow_writes_via_approval</label></div>
            </div>
            <h2>Limits</h2>
            <div class="row">
              <div><label>rate_limit_per_minute</label>
                <input name="rate_limit_per_minute" type="number" value="{escape(str(vals['rate_limit_per_minute']))}"/></div>
              <div><label>defaults.max_rows</label>
                <input name="max_rows" type="number" value="{escape(str(vals['max_rows']))}"/></div>
            </div>
            <div class="row">
              <div><label>explain max_total_cost</label>
                <input name="max_total_cost" type="number" step="any" value="{escape(str(vals['max_total_cost']))}"/></div>
              <div><label>explain max_estimated_rows</label>
                <input name="max_estimated_rows" type="number" value="{escape(str(vals['max_estimated_rows']))}"/></div>
            </div>
            <h2>Procedure allowlist</h2>
            <div class="row">
              <div><label><input type="checkbox" name="allowlists_enabled" {"checked" if vals["allowlists_enabled"] else ""}/> allowlists.enabled</label></div>
              <div><label><input type="checkbox" name="deny_unknown_procedures" {"checked" if vals["deny_unknown_procedures"] else ""}/> deny_unknown_procedures</label></div>
            </div>
            <label>procedures (one name per line)</label>
            <textarea name="procedures" rows="8" placeholder="usp_my_proc">{escape(str(vals['procedures']))}</textarea>
            <label><input type="checkbox" name="require_scale_check" {"checked" if vals["require_scale_check"] else ""}/> require_scale_check on procedure path</label>
            <div><button type="submit">Save overrides</button></div>
          </form>
        </div>"""
        return _page(request, "Policy", body, "policy", csrf=csrf)

    async def policy_post(request: Request) -> Response:
        form = await request.form()
        bad = await _reject_if_unsafe(request, form)
        if bad is not None:
            return bad
        overrides = curated_overrides_from_form(dict(form))
        errors = validate_policy_overrides(overrides)
        if errors:
            from urllib.parse import quote

            return RedirectResponse(
                f"{p}/policy?err={quote(', '.join(errors), safe='')}",
                status_code=303,
            )
        auth_db.upsert_policy_overrides(overrides)
        try:
            auth_db.insert_audit_event(
                {
                    "action": "policy_update",
                    "ok": True,
                    "infra_id": None,
                    "sql_class": None,
                    "fingerprint": None,
                    "duration_ms": 0,
                    "sql_text": json.dumps(overrides),
                }
            )
        except Exception as exc:
            logger.warning("policy_update audit failed: %s", exc)
        reloaded = False
        if on_policy_reload is not None:
            try:
                on_policy_reload()
                reloaded = True
            except Exception as exc:
                logger.warning("policy reload callback failed: %s", exc)
        return RedirectResponse(
            f"{p}/policy?saved={'1' if reloaded else '2'}",
            status_code=303,
        )

    routes = [
        Route(f"{p}/health", health, methods=["GET"]),
        Route(f"{p}", dashboard, methods=["GET"]),
        Route(f"{p}/", dashboard, methods=["GET"]),
        Route(f"{p}/infras", list_infras, methods=["GET"]),
        Route(f"{p}/infras/new", new_get, methods=["GET"]),
        Route(f"{p}/infras/new", new_post, methods=["POST"]),
        Route(f"{p}/infras/{{infra_id}}", edit_get, methods=["GET"]),
        Route(f"{p}/infras/{{infra_id}}", edit_post, methods=["POST"]),
        Route(f"{p}/infras/{{infra_id}}/disable", toggle_enable, methods=["POST"]),
        Route(f"{p}/performance", performance_list, methods=["GET"]),
        Route(f"{p}/performance/{{session_id}}", performance_detail, methods=["GET"]),
        Route(f"{p}/policy", policy_get, methods=["GET"]),
        Route(f"{p}/policy", policy_post, methods=["POST"]),
        Route(f"{p}/audit", audit_list, methods=["GET"]),
        Route(f"{p}/audit/{{event_id}}", audit_detail, methods=["GET"]),
    ]
    return Starlette(routes=routes)


def main() -> None:
    """Standalone serve is deprecated — prefer MCP process which mounts /admin."""
    load_dotenv_auth()
    settings = load_auth_settings()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        AuthDatabase(settings).migrate_control_db()
    except Exception as exc:
        logger.error("control DB migrate failed: %s", exc)
        raise SystemExit(f"multi-dbs-mcp-admin migrate error: {exc}") from exc
    app = create_admin_app()
    host = os.environ.get("DB_MCP_HOST", "127.0.0.1")
    port = int(os.environ.get("DB_MCP_PORT", "8000"))
    logger.info("admin UI http://%s:%s/admin (open, no login)", host, port)
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
