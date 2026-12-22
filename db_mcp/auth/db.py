from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from db_mcp.auth.settings import AuthSettingsLocal, load_auth_settings
from db_mcp.auth.sqlite_conn import SqliteConnection

logger = logging.getLogger("db_mcp.auth.db")

AUDIT_EVENTS_DDL = """
CREATE TABLE IF NOT EXISTS audit_events (
  id              TEXT PRIMARY KEY,
  ts              TEXT NOT NULL DEFAULT (datetime('now')),
  user_id         TEXT,
  user_email      TEXT,
  action          TEXT NOT NULL,
  ok              INTEGER NOT NULL,
  connection_ref  TEXT,
  infra_id        TEXT,
  environment     TEXT,
  role            TEXT,
  engine          TEXT,
  host            TEXT,
  database_name   TEXT,
  sql_class       TEXT,
  fingerprint     TEXT,
  duration_ms     INTEGER,
  row_count       INTEGER,
  review_id       TEXT,
  error_code      TEXT,
  sql_text        TEXT,
  sql_params      TEXT,
  client_ip       TEXT,
  user_agent      TEXT,
  session_id      TEXT
)
"""

INFRA_CONNECTIONS_DDL = """
CREATE TABLE IF NOT EXISTS infra_connections (
  id                  TEXT PRIMARY KEY,
  infra_id            TEXT NOT NULL UNIQUE,
  display_name        TEXT,
  engine              TEXT NOT NULL,
  resolver            TEXT NOT NULL,
  environment         TEXT NOT NULL,
  role                TEXT NOT NULL,
  auth_mode           TEXT NOT NULL,
  host                TEXT NOT NULL,
  port                INTEGER,
  database_name       TEXT NOT NULL,
  username            TEXT,
  password_ciphertext TEXT,
  catalog_json        TEXT,
  limits_json         TEXT,
  is_enabled          INTEGER NOT NULL DEFAULT 1,
  created_at          TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at          TEXT NOT NULL DEFAULT (datetime('now')),
  updated_by_admin_id TEXT
)
"""

QUERY_SESSIONS_DDL = """
CREATE TABLE IF NOT EXISTS query_sessions (
  id                  TEXT PRIMARY KEY,
  client_key          TEXT NOT NULL,
  label               TEXT,
  status              TEXT NOT NULL,
  started_at          TEXT NOT NULL DEFAULT (datetime('now')),
  ended_at            TEXT,
  total_duration_ms   INTEGER NOT NULL DEFAULT 0,
  run_count           INTEGER NOT NULL DEFAULT 0,
  ok_count            INTEGER NOT NULL DEFAULT 0,
  fail_count          INTEGER NOT NULL DEFAULT 0,
  meta_json           TEXT
)
"""

QUERY_RUNS_DDL = """
CREATE TABLE IF NOT EXISTS query_runs (
  id                  TEXT PRIMARY KEY,
  session_id          TEXT NOT NULL,
  audit_event_id      TEXT,
  ts                  TEXT NOT NULL DEFAULT (datetime('now')),
  action              TEXT NOT NULL,
  ok                  INTEGER NOT NULL,
  infra_id            TEXT,
  sql_class           TEXT,
  fingerprint         TEXT,
  duration_ms         INTEGER,
  row_count           INTEGER,
  error_code          TEXT,
  sql_preview         TEXT,
  procedure_name      TEXT
)
"""

POLICY_OVERRIDES_DDL = """
CREATE TABLE IF NOT EXISTS policy_overrides (
  id                  TEXT PRIMARY KEY,
  overrides_json      TEXT NOT NULL,
  updated_at          TEXT NOT NULL DEFAULT (datetime('now'))
)
"""

SCHEMA_SQL = f"""
{AUDIT_EVENTS_DDL};

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_fingerprint ON audit_events(fingerprint);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id);

{INFRA_CONNECTIONS_DDL};

CREATE INDEX IF NOT EXISTS idx_infra_enabled ON infra_connections(is_enabled);

{QUERY_SESSIONS_DDL};

CREATE INDEX IF NOT EXISTS idx_query_sessions_client ON query_sessions(client_key);
CREATE INDEX IF NOT EXISTS idx_query_sessions_status ON query_sessions(status);

{QUERY_RUNS_DDL};

CREATE INDEX IF NOT EXISTS idx_query_runs_session ON query_runs(session_id);
CREATE INDEX IF NOT EXISTS idx_query_runs_ts ON query_runs(ts DESC);

{POLICY_OVERRIDES_DDL};
"""


def _column_names(cur: Any, table: str) -> set[str]:
    cur.execute(f"PRAGMA table_info({table})")
    rows = cur.fetchall() or []
    names: set[str] = set()
    for row in rows:
        if isinstance(row, dict):
            names.add(str(row.get("name") or ""))
        else:
            names.add(str(row[1]))
    return {n for n in names if n}


def _ensure_column(cur: Any, table: str, column: str, col_ddl: str) -> None:
    if column in _column_names(cur, table):
        return
    cur.execute(f"ALTER TABLE {table} ADD COLUMN {col_ddl}")
    logger.info("added column %s.%s", table, column)


def _table_sql(cur: Any, table: str) -> str | None:
    cur.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = %s",
        (table,),
    )
    row = cur.fetchone()
    if not row:
        return None
    return str(row.get("sql") or "")


def _rebuild_table_without_fks(cur: Any, table: str, create_ddl: str) -> None:
    """Recreate a table if its CREATE still references dropped identity tables."""
    existing = _table_sql(cur, table)
    if not existing:
        return
    lowered = existing.lower()
    if "references" not in lowered and "users" not in lowered and "admin_accounts" not in lowered:
        return
    tmp = f"{table}__nofk"
    cur.execute(f"DROP TABLE IF EXISTS {tmp}")
    cur.execute(create_ddl.replace(f"CREATE TABLE IF NOT EXISTS {table}", f"CREATE TABLE {tmp}"))
    cur.execute(f"INSERT INTO {tmp} SELECT * FROM {table}")
    cur.execute(f"DROP TABLE {table}")
    cur.execute(f"ALTER TABLE {tmp} RENAME TO {table}")
    logger.info("rebuilt %s without identity FKs", table)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _parse_dt(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    if value is None:
        return datetime.now(timezone.utc)
    text = str(value).replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        try:
            return datetime.strptime(str(value), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return datetime.now(timezone.utc)


class AuthDatabase:
    def __init__(self, settings: AuthSettingsLocal | None = None) -> None:
        self._settings = settings or load_auth_settings()

    @property
    def settings(self) -> AuthSettingsLocal:
        return self._settings

    def connect(self) -> SqliteConnection:
        return SqliteConnection(self._settings.sqlite_file)

    def migrate_control_db(self) -> None:
        """Idempotent create/migrate for SQLite control-plane DB."""
        with self.connect() as conn:
            with conn.cursor() as cur:
                for stmt in SCHEMA_SQL.split(";"):
                    piece = stmt.strip()
                    if piece:
                        cur.execute(piece)
                # Drop identity tables and rebuild children that still FK them.
                cur.execute("PRAGMA foreign_keys = OFF")
                for obsolete in ("auth_settings", "admin_accounts", "users"):
                    cur.execute(f"DROP TABLE IF EXISTS {obsolete}")
                _rebuild_table_without_fks(cur, "audit_events", AUDIT_EVENTS_DDL)
                _rebuild_table_without_fks(cur, "infra_connections", INFRA_CONNECTIONS_DDL)
                _ensure_column(cur, "audit_events", "session_id", "session_id TEXT")
                # Re-create indexes after possible rebuild.
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts DESC)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_fingerprint ON audit_events(fingerprint)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_infra_enabled ON infra_connections(is_enabled)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_query_sessions_client ON query_sessions(client_key)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_query_sessions_status ON query_sessions(status)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_query_runs_session ON query_runs(session_id)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_query_runs_ts ON query_runs(ts DESC)"
                )
                cur.execute(
                    "UPDATE audit_events SET user_email = %s, user_id = NULL "
                    "WHERE user_email IS NULL OR user_email <> %s OR user_id IS NOT NULL",
                    ("user", "user"),
                )
                cur.execute("PRAGMA foreign_keys = ON")
            conn.commit()
        logger.info(
            "schema migrate ok sqlite=%s (control-plane tables ready)",
            self._settings.sqlite_file,
        )

    def init_schema(self) -> None:
        self.migrate_control_db()

    def insert_audit_event(self, event: dict[str, Any]) -> uuid.UUID:
        event_id = uuid.uuid4()
        sql_params = event.get("sql_params")
        if sql_params is not None and not isinstance(sql_params, str):
            sql_params = json.dumps(sql_params)
        ts = event.get("ts")
        if isinstance(ts, datetime):
            ts = _iso(ts)
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_events (
                      id, ts, user_id, user_email, action, ok,
                      connection_ref, infra_id, environment, role, engine, host,
                      database_name, sql_class, fingerprint, duration_ms, row_count,
                      review_id, error_code, sql_text, sql_params, client_ip, user_agent,
                      session_id
                    ) VALUES (
                      %s, COALESCE(%s, datetime('now')), %s, %s, %s, %s,
                      %s, %s, %s, %s, %s, %s,
                      %s, %s, %s, %s, %s,
                      %s, %s, %s, %s, %s, %s,
                      %s
                    )
                    """,
                    (
                        str(event_id),
                        ts,
                        None,
                        "user",
                        event["action"],
                        1 if event.get("ok", False) else 0,
                        event.get("connection_ref"),
                        event.get("infra_id"),
                        event.get("environment"),
                        event.get("role"),
                        event.get("engine"),
                        event.get("host"),
                        event.get("database_name") or event.get("database"),
                        event.get("sql_class"),
                        event.get("fingerprint"),
                        event.get("duration_ms"),
                        event.get("row_count"),
                        event.get("review_id"),
                        event.get("error_code"),
                        event.get("sql_text"),
                        sql_params,
                        event.get("client_ip"),
                        event.get("user_agent"),
                        event.get("session_id"),
                    ),
                )
            conn.commit()
        return event_id

    def get_audit_by_id(self, event_id: uuid.UUID | str) -> dict[str, Any] | None:
        eid = str(uuid.UUID(str(event_id)))
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, ts, user_id, user_email, action, ok, connection_ref, infra_id,
                           environment, role, engine, host, database_name, sql_class, fingerprint,
                           duration_ms, row_count, review_id, error_code,
                           sql_text, sql_params, client_ip, user_agent, session_id
                    FROM audit_events WHERE id = %s
                    """,
                    (eid,),
                )
                row = cur.fetchone()
        return _audit_row_to_dict(row, include_sql=True) if row else None

    def search_audit(
        self,
        *,
        fingerprint: str | None = None,
        infra_id: str | None = None,
        action: str | None = None,
        session_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
        include_sql: bool = False,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        where, params = _audit_where(
            fingerprint=fingerprint,
            infra_id=infra_id,
            action=action,
            session_id=session_id,
        )
        sql_cols = (
            ", sql_text, sql_params, client_ip, user_agent, session_id"
            if include_sql
            else ", client_ip, substr(sql_text, 1, 120) AS sql_preview, session_id"
        )
        sql = f"""
            SELECT id, ts, user_id, user_email, action, ok, connection_ref, infra_id,
                   environment, role, engine, host, database_name, sql_class, fingerprint,
                   duration_ms, row_count, review_id, error_code
                   {sql_cols}
            FROM audit_events
            {where}
            ORDER BY ts DESC
            LIMIT %s OFFSET %s
        """
        params.extend([limit, offset])
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
        return [_audit_row_to_dict(row, include_sql=include_sql) for row in rows]

    def count_audit(
        self,
        *,
        fingerprint: str | None = None,
        infra_id: str | None = None,
        action: str | None = None,
        session_id: str | None = None,
    ) -> int:
        where, params = _audit_where(
            fingerprint=fingerprint,
            infra_id=infra_id,
            action=action,
            session_id=session_id,
        )
        sql = f"SELECT COUNT(*) AS n FROM audit_events{where}"
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                row = cur.fetchone()
        return int(row["n"]) if row else 0

    # ---- query sessions / runs ----

    def insert_query_session(self, session: dict[str, Any]) -> str:
        session_id = str(session.get("id") or uuid.uuid4())
        meta = session.get("meta_json")
        if meta is not None and not isinstance(meta, str):
            meta = json.dumps(meta)
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO query_sessions (
                      id, client_key, label, status, started_at, ended_at,
                      total_duration_ms, run_count, ok_count, fail_count, meta_json
                    ) VALUES (%s, %s, %s, %s, COALESCE(%s, datetime('now')), %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        session_id,
                        session["client_key"],
                        session.get("label"),
                        session.get("status", "open"),
                        session.get("started_at"),
                        session.get("ended_at"),
                        int(session.get("total_duration_ms") or 0),
                        int(session.get("run_count") or 0),
                        int(session.get("ok_count") or 0),
                        int(session.get("fail_count") or 0),
                        meta,
                    ),
                )
            conn.commit()
        return session_id

    def get_query_session(self, session_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, client_key, label, status, started_at, ended_at,
                           total_duration_ms, run_count, ok_count, fail_count, meta_json
                    FROM query_sessions WHERE id = %s
                    """,
                    (session_id,),
                )
                row = cur.fetchone()
        return _session_row_to_dict(row) if row else None

    def find_open_session_for_client(self, client_key: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, client_key, label, status, started_at, ended_at,
                           total_duration_ms, run_count, ok_count, fail_count, meta_json
                    FROM query_sessions
                    WHERE client_key = %s AND status = 'open'
                    ORDER BY started_at DESC
                    LIMIT 1
                    """,
                    (client_key,),
                )
                row = cur.fetchone()
        return _session_row_to_dict(row) if row else None

    def close_query_session(
        self,
        session_id: str,
        *,
        ended_at: str | None = None,
        total_duration_ms: int = 0,
        run_count: int = 0,
        ok_count: int = 0,
        fail_count: int = 0,
    ) -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE query_sessions SET
                      status = 'closed',
                      ended_at = COALESCE(%s, datetime('now')),
                      total_duration_ms = %s,
                      run_count = %s,
                      ok_count = %s,
                      fail_count = %s
                    WHERE id = %s
                    """,
                    (
                        ended_at,
                        int(total_duration_ms),
                        int(run_count),
                        int(ok_count),
                        int(fail_count),
                        session_id,
                    ),
                )
            conn.commit()

    def bump_query_session_counters(
        self,
        session_id: str,
        *,
        duration_ms: int,
        ok: bool,
    ) -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE query_sessions SET
                      total_duration_ms = total_duration_ms + %s,
                      run_count = run_count + 1,
                      ok_count = ok_count + %s,
                      fail_count = fail_count + %s
                    WHERE id = %s AND status = 'open'
                    """,
                    (
                        int(duration_ms or 0),
                        1 if ok else 0,
                        0 if ok else 1,
                        session_id,
                    ),
                )
            conn.commit()

    def list_query_sessions(
        self,
        *,
        client_key: str | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        clauses: list[str] = []
        params: list[Any] = []
        if client_key:
            clauses.append("client_key = %s")
            params.append(client_key)
        if status:
            clauses.append("status = %s")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.extend([limit, offset])
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT id, client_key, label, status, started_at, ended_at,
                           total_duration_ms, run_count, ok_count, fail_count, meta_json
                    FROM query_sessions
                    {where}
                    ORDER BY started_at DESC
                    LIMIT %s OFFSET %s
                    """,
                    params,
                )
                rows = cur.fetchall()
        return [_session_row_to_dict(r) for r in rows]

    def count_query_sessions(
        self,
        *,
        client_key: str | None = None,
        status: str | None = None,
    ) -> int:
        clauses: list[str] = []
        params: list[Any] = []
        if client_key:
            clauses.append("client_key = %s")
            params.append(client_key)
        if status:
            clauses.append("status = %s")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(f"SELECT COUNT(*) AS n FROM query_sessions{where}", params)
                row = cur.fetchone()
        return int(row["n"]) if row else 0

    def insert_query_run(self, run: dict[str, Any]) -> str:
        run_id = str(run.get("id") or uuid.uuid4())
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO query_runs (
                      id, session_id, audit_event_id, ts, action, ok, infra_id,
                      sql_class, fingerprint, duration_ms, row_count, error_code,
                      sql_preview, procedure_name
                    ) VALUES (
                      %s, %s, %s, COALESCE(%s, datetime('now')), %s, %s, %s,
                      %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        run_id,
                        run["session_id"],
                        run.get("audit_event_id"),
                        run.get("ts"),
                        run["action"],
                        1 if run.get("ok", False) else 0,
                        run.get("infra_id"),
                        run.get("sql_class"),
                        run.get("fingerprint"),
                        run.get("duration_ms"),
                        run.get("row_count"),
                        run.get("error_code"),
                        run.get("sql_preview"),
                        run.get("procedure_name"),
                    ),
                )
            conn.commit()
        return run_id

    def list_query_runs(
        self,
        session_id: str,
        *,
        limit: int = 200,
        offset: int = 0,
        order_by_duration: bool = False,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        order = "duration_ms DESC NULLS LAST, ts DESC" if order_by_duration else "ts DESC"
        # SQLite ignores NULLS LAST; use COALESCE for portable sort.
        if order_by_duration:
            order = "COALESCE(duration_ms, -1) DESC, ts DESC"
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT id, session_id, audit_event_id, ts, action, ok, infra_id,
                           sql_class, fingerprint, duration_ms, row_count, error_code,
                           sql_preview, procedure_name
                    FROM query_runs
                    WHERE session_id = %s
                    ORDER BY {order}
                    LIMIT %s OFFSET %s
                    """,
                    (session_id, limit, offset),
                )
                rows = cur.fetchall()
        return [_run_row_to_dict(r) for r in rows]

    def list_query_runs_by_ids(self, run_ids: list[str]) -> list[dict[str, Any]]:
        if not run_ids:
            return []
        placeholders = ", ".join(["%s"] * len(run_ids))
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT id, session_id, audit_event_id, ts, action, ok, infra_id,
                           sql_class, fingerprint, duration_ms, row_count, error_code,
                           sql_preview, procedure_name
                    FROM query_runs
                    WHERE id IN ({placeholders})
                    """,
                    list(run_ids),
                )
                rows = cur.fetchall()
        return [_run_row_to_dict(r) for r in rows]

    def list_query_runs_by_fingerprints(
        self,
        fingerprints: list[str],
        *,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        if not fingerprints:
            return []
        limit = max(1, min(int(limit), 500))
        placeholders = ", ".join(["%s"] * len(fingerprints))
        params: list[Any] = list(fingerprints) + [limit]
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT id, session_id, audit_event_id, ts, action, ok, infra_id,
                           sql_class, fingerprint, duration_ms, row_count, error_code,
                           sql_preview, procedure_name
                    FROM query_runs
                    WHERE fingerprint IN ({placeholders})
                    ORDER BY ts DESC
                    LIMIT %s
                    """,
                    params,
                )
                rows = cur.fetchall()
        return [_run_row_to_dict(r) for r in rows]

    # ---- policy overrides ----

    def get_policy_overrides(self) -> dict[str, Any] | None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, overrides_json, updated_at
                    FROM policy_overrides
                    WHERE id = 'default'
                    """
                )
                row = cur.fetchone()
        if not row:
            return None
        raw = row.get("overrides_json") if isinstance(row, dict) else row[1]
        try:
            data = json.loads(raw) if isinstance(raw, str) else (raw or {})
        except json.JSONDecodeError:
            data = {}
        updated = row.get("updated_at") if isinstance(row, dict) else row[2]
        return {
            "id": "default",
            "overrides": data if isinstance(data, dict) else {},
            "updated_at": _parse_dt(updated).isoformat() if updated else None,
        }

    def upsert_policy_overrides(self, overrides: dict[str, Any]) -> None:
        payload = json.dumps(overrides or {})
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO policy_overrides (id, overrides_json, updated_at)
                    VALUES ('default', %s, datetime('now'))
                    ON CONFLICT(id) DO UPDATE SET
                      overrides_json = excluded.overrides_json,
                      updated_at = datetime('now')
                    """,
                    (payload,),
                )
            conn.commit()


def _audit_where(
    *,
    fingerprint: str | None = None,
    infra_id: str | None = None,
    action: str | None = None,
    session_id: str | None = None,
) -> tuple[str, list[Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if fingerprint:
        clauses.append("fingerprint = %s")
        params.append(fingerprint)
    if infra_id:
        clauses.append("infra_id = %s")
        params.append(infra_id)
    if action:
        clauses.append("action = %s")
        params.append(action)
    if session_id:
        clauses.append("session_id = %s")
        params.append(session_id)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def _audit_row_to_dict(row: dict[str, Any], *, include_sql: bool) -> dict[str, Any]:
    item = dict(row)
    if item.get("id") is not None:
        item["id"] = str(item["id"])
    if item.get("user_id") is not None:
        item["user_id"] = str(item["user_id"])
    if item.get("ts") is not None:
        item["ts"] = _parse_dt(item["ts"]).isoformat()
    item["ok"] = bool(item.get("ok"))
    item["user_email"] = "user"
    if item.get("sql_params") and isinstance(item["sql_params"], str):
        try:
            item["sql_params"] = json.loads(item["sql_params"])
        except json.JSONDecodeError:
            pass
    if not include_sql:
        item.pop("sql_text", None)
        item.pop("sql_params", None)
    return item


def _session_row_to_dict(row: dict[str, Any]) -> dict[str, Any]:
    item = dict(row)
    item["id"] = str(item.get("id") or "")
    for key in ("started_at", "ended_at"):
        if item.get(key) is not None:
            item[key] = _parse_dt(item[key]).isoformat()
    for key in ("total_duration_ms", "run_count", "ok_count", "fail_count"):
        if item.get(key) is not None:
            item[key] = int(item[key])
    meta = item.get("meta_json")
    if isinstance(meta, str) and meta:
        try:
            item["meta"] = json.loads(meta)
        except json.JSONDecodeError:
            item["meta"] = None
    else:
        item["meta"] = meta if isinstance(meta, dict) else None
    item.pop("meta_json", None)
    return item


def _run_row_to_dict(row: dict[str, Any]) -> dict[str, Any]:
    item = dict(row)
    item["id"] = str(item.get("id") or "")
    item["session_id"] = str(item.get("session_id") or "")
    if item.get("audit_event_id") is not None:
        item["audit_event_id"] = str(item["audit_event_id"])
    if item.get("ts") is not None:
        item["ts"] = _parse_dt(item["ts"]).isoformat()
    item["ok"] = bool(item.get("ok"))
    return item
