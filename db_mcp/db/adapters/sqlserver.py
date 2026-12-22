from __future__ import annotations
from typing import Any
from db_mcp.db.adapters.base import AdapterResult, DatabaseAdapter
from db_mcp.db.adapters.tls import sqlserver_trust_server_certificate
from db_mcp.models import ResolvedConnection
from db_mcp.db.serialize import rows_to_jsonable


def _pyodbc():
    try:
        import pyodbc
    except ImportError as exc:
        raise RuntimeError(
            "pyodbc is required for SQL Server (and system ODBC libraries must be installed)"
        ) from exc
    return pyodbc


def _pick_driver() -> str:
    pyodbc = _pyodbc()
    drivers = [d for d in pyodbc.drivers() if 'SQL Server' in d]
    for preferred in ('ODBC Driver 18 for SQL Server', 'ODBC Driver 17 for SQL Server', 'SQL Server'):
        if preferred in drivers:
            return preferred
    if drivers:
        return drivers[0]
    raise RuntimeError('No SQL Server ODBC driver installed')

class SQLServerAdapter(DatabaseAdapter):

    def _connect(self, resolved: ResolvedConnection, *, timeout_ms: int) -> Any:
        pyodbc = _pyodbc()
        drv = _pick_driver()
        query_timeout_s = max(1, timeout_ms // 1000)
        # Login should fail fast; statement timeout can be much longer (e.g. 30m).
        login_timeout_s = min(60, query_timeout_s)
        trust = 'yes' if sqlserver_trust_server_certificate(resolved.host) else 'no'
        if resolved.auth == 'windows':
            cs = f'DRIVER={{{drv}}};SERVER={resolved.host};DATABASE={resolved.database};Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate={trust};Connection Timeout={login_timeout_s};'
        else:
            cs = f'DRIVER={{{drv}}};SERVER={resolved.host};DATABASE={resolved.database};UID={resolved.user};PWD={resolved.password};Encrypt=yes;TrustServerCertificate={trust};Connection Timeout={login_timeout_s};'
        conn = pyodbc.connect(cs, timeout=login_timeout_s)
        conn.timeout = query_timeout_s
        return conn

    def ping(self, resolved: ResolvedConnection, *, timeout_ms: int) -> None:
        conn = self._connect(resolved, timeout_ms=timeout_ms)
        try:
            cur = conn.cursor()
            cur.execute('SELECT 1')
            cur.fetchone()
        finally:
            conn.close()

    def execute(self, resolved: ResolvedConnection, sql: str, *, timeout_ms: int, max_rows: int, params: list[Any] | tuple[Any, ...] | None=None) -> AdapterResult:
        # SQL Server has no portable session "read only" switch (unlike MySQL/Postgres).
        # role=read still relies on SQL classification / policy gates before execute.
        conn = self._connect(resolved, timeout_ms=timeout_ms)
        try:
            cur = conn.cursor()
            if params:
                cur.execute(sql, params)
            else:
                cur.execute(sql)
            if cur.description is None:
                affected = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else None
                conn.commit()
                return AdapterResult(columns=[], rows=[], row_count=0, truncated=False, rows_affected=affected)
            columns = [col[0] for col in cur.description]
            # Bound fetch — do not call fetchall() (unbounded memory).
            raw_rows: list[tuple[Any, ...]] = []
            while len(raw_rows) < max_rows + 1:
                batch = cur.fetchmany(min(256, max_rows + 1 - len(raw_rows)))
                if not batch:
                    break
                raw_rows.extend(tuple(row) for row in batch)
            truncated = len(raw_rows) > max_rows
            if truncated:
                raw_rows = raw_rows[:max_rows]
            rows = rows_to_jsonable(raw_rows)
            conn.commit()
            return AdapterResult(columns=columns, rows=rows, row_count=len(rows), truncated=truncated)
        finally:
            conn.close()

    def fetch_all(self, resolved: ResolvedConnection, sql: str, *, timeout_ms: int, params: list[Any] | tuple[Any, ...] | None=None, max_rows: int=500) -> AdapterResult:
        return self.execute(resolved, sql, timeout_ms=timeout_ms, max_rows=max_rows, params=params)
