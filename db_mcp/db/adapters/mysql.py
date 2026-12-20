from __future__ import annotations
from typing import Any
import pymysql
from pymysql.cursors import Cursor
from db_mcp.db.adapters.base import AdapterResult, DatabaseAdapter
from db_mcp.db.adapters.tls import mysql_ssl_kwargs
from db_mcp.models import ResolvedConnection
from db_mcp.db.serialize import rows_to_jsonable

class MySQLAdapter(DatabaseAdapter):

    def _connect(self, resolved: ResolvedConnection, *, timeout_ms: int) -> pymysql.Connection:
        query_timeout_s = max(1, timeout_ms // 1000)
        # Login should fail fast; read/write timeouts cover long-running statements.
        connect_timeout_s = min(60, query_timeout_s)
        kwargs: dict[str, Any] = dict(
            host=resolved.host,
            port=resolved.port,
            user=resolved.user or '',
            password=resolved.password or '',
            database=resolved.database,
            connect_timeout=connect_timeout_s,
            read_timeout=query_timeout_s,
            write_timeout=query_timeout_s,
            charset='utf8mb4',
            autocommit=False,
            cursorclass=Cursor,
        )
        ssl = mysql_ssl_kwargs(resolved.host)
        if ssl is not None:
            kwargs['ssl'] = ssl
        return pymysql.connect(**kwargs)

    def ping(self, resolved: ResolvedConnection, *, timeout_ms: int) -> None:
        conn = self._connect(resolved, timeout_ms=timeout_ms)
        try:
            with conn.cursor() as cur:
                cur.execute('SELECT 1')
                cur.fetchone()
        finally:
            conn.close()

    def execute(self, resolved: ResolvedConnection, sql: str, *, timeout_ms: int, max_rows: int, params: list[Any] | tuple[Any, ...] | None=None) -> AdapterResult:
        conn = self._connect(resolved, timeout_ms=timeout_ms)
        try:
            with conn.cursor() as cur:
                try:
                    cur.execute(f'SET SESSION MAX_EXECUTION_TIME = {int(timeout_ms)}')
                except Exception:
                    pass
                if resolved.role == 'read':
                    try:
                        cur.execute('SET SESSION TRANSACTION READ ONLY')
                    except Exception as exc:
                        raise RuntimeError(
                            'Failed to enable MySQL session read-only for role=read; '
                            'refusing to run SQL without the guard'
                        ) from exc
                cur.execute(sql, params)
                return self._read_result(conn, cur, max_rows=max_rows)
        finally:
            conn.close()

    def fetch_all(self, resolved: ResolvedConnection, sql: str, *, timeout_ms: int, params: list[Any] | tuple[Any, ...] | None=None, max_rows: int=500) -> AdapterResult:
        return self.execute(resolved, sql, timeout_ms=timeout_ms, max_rows=max_rows, params=params)

    @staticmethod
    def _read_result(conn: pymysql.Connection, cur: Cursor, *, max_rows: int) -> AdapterResult:
        if cur.description is None:
            affected = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else None
            conn.commit()
            return AdapterResult(columns=[], rows=[], row_count=0, truncated=False, rows_affected=affected)
        raw_rows = cur.fetchmany(max_rows + 1)
        truncated = len(raw_rows) > max_rows
        if truncated:
            raw_rows = raw_rows[:max_rows]
        columns = [col[0] for col in cur.description]
        rows = rows_to_jsonable(raw_rows)
        conn.commit()
        return AdapterResult(columns=columns, rows=rows, row_count=len(rows), truncated=truncated)
