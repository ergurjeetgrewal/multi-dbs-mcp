"""In-process registry for multi-client query performance sessions."""

from __future__ import annotations

import secrets
import threading
import uuid
from typing import Any

from db_mcp.auth.db import AuthDatabase
from db_mcp.safety.hardening import extract_procedure_name
from db_mcp.safety.review import sql_preview


class SessionError(Exception):
    def __init__(self, code: str, message: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}


def new_session_id() -> str:
    return "qs_" + secrets.token_urlsafe(12)


class SessionRegistry:
    """One open session per client_key; durable rows in SQLite."""

    def __init__(self, auth_db: AuthDatabase) -> None:
        self._db = auth_db
        self._lock = threading.Lock()
        self._active: dict[str, str] = {}  # client_key -> session_id
        self._hydrate()

    def _hydrate(self) -> None:
        open_rows = self._db.list_query_sessions(status="open", limit=500)
        with self._lock:
            self._active.clear()
            for row in open_rows:
                key = str(row.get("client_key") or "default")
                # Prefer most recent if duplicates somehow exist.
                if key not in self._active:
                    self._active[key] = str(row["id"])

    def start(self, *, label: str | None = None, client_key: str | None = None) -> dict[str, Any]:
        key = (client_key or "default").strip() or "default"
        with self._lock:
            existing_id = self._active.get(key)
            if existing_id:
                existing = self._db.get_query_session(existing_id)
                if existing and existing.get("status") == "open":
                    raise SessionError(
                        "SESSION_ALREADY_OPEN",
                        f"Client '{key}' already has an open session",
                        details={"session_id": existing_id, "client_key": key, "session": existing},
                    )
            # Also check durable store (process restart edge).
            durable = self._db.find_open_session_for_client(key)
            if durable:
                self._active[key] = str(durable["id"])
                raise SessionError(
                    "SESSION_ALREADY_OPEN",
                    f"Client '{key}' already has an open session",
                    details={"session_id": durable["id"], "client_key": key, "session": durable},
                )
            session_id = new_session_id()
            self._db.insert_query_session(
                {
                    "id": session_id,
                    "client_key": key,
                    "label": label,
                    "status": "open",
                }
            )
            self._active[key] = session_id
        row = self._db.get_query_session(session_id)
        return {"ok": True, "session_id": session_id, "client_key": key, "session": row}

    def end(self, session_id: str) -> dict[str, Any]:
        row = self._db.get_query_session(session_id)
        if row is None:
            raise SessionError("SESSION_NOT_FOUND", f"Unknown session_id '{session_id}'")
        if row.get("status") != "open":
            return {"ok": True, "session_id": session_id, "already_closed": True, "session": row}
        runs = self._db.list_query_runs(session_id, limit=1000)
        total_ms = sum(int(r.get("duration_ms") or 0) for r in runs)
        ok_count = sum(1 for r in runs if r.get("ok"))
        fail_count = len(runs) - ok_count
        self._db.close_query_session(
            session_id,
            total_duration_ms=total_ms,
            run_count=len(runs),
            ok_count=ok_count,
            fail_count=fail_count,
        )
        key = str(row.get("client_key") or "default")
        with self._lock:
            if self._active.get(key) == session_id:
                del self._active[key]
        closed = self._db.get_query_session(session_id)
        return {"ok": True, "session_id": session_id, "session": closed, "runs": runs}

    def resolve_attach(
        self,
        *,
        session_id: str | None = None,
        client_key: str | None = None,
    ) -> str | None:
        if session_id:
            row = self._db.get_query_session(session_id)
            if row and row.get("status") == "open":
                return session_id
            return None
        if client_key:
            key = client_key.strip() or "default"
            with self._lock:
                sid = self._active.get(key)
            if sid:
                row = self._db.get_query_session(sid)
                if row and row.get("status") == "open":
                    return sid
            durable = self._db.find_open_session_for_client(key)
            if durable:
                with self._lock:
                    self._active[key] = str(durable["id"])
                return str(durable["id"])
        return None

    def record_run(
        self,
        session_id: str,
        *,
        action: str,
        ok: bool,
        infra_id: str | None,
        sql_class: str | None,
        fingerprint: str | None,
        duration_ms: int,
        row_count: int | None = None,
        error_code: str | None = None,
        sql_text: str | None = None,
        audit_event_id: str | None = None,
    ) -> str | None:
        row = self._db.get_query_session(session_id)
        if row is None or row.get("status") != "open":
            return None
        proc = extract_procedure_name(sql_text or "") if sql_text else None
        run_id = self._db.insert_query_run(
            {
                "id": str(uuid.uuid4()),
                "session_id": session_id,
                "audit_event_id": audit_event_id,
                "action": action,
                "ok": ok,
                "infra_id": infra_id,
                "sql_class": sql_class,
                "fingerprint": fingerprint,
                "duration_ms": duration_ms,
                "row_count": row_count,
                "error_code": error_code,
                "sql_preview": sql_preview(sql_text) if sql_text else None,
                "procedure_name": proc,
            }
        )
        self._db.bump_query_session_counters(session_id, duration_ms=duration_ms, ok=ok)
        return run_id
