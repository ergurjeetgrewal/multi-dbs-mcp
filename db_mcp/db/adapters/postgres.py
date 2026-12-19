from __future__ import annotations
from typing import Any
import psycopg
from psycopg.rows import tuple_row
from db_mcp.db.adapters.base import AdapterResult, DatabaseAdapter
from db_mcp.db.adapters.tls import postgres_sslmode
from db_mcp.models import ResolvedConnection
from db_mcp.db.serialize import rows_to_jsonable

class PostgresAdapter(DatabaseAdapter):

    def _connect(self, resolved: ResolvedConnection, *, timeout_ms: int) -> psycopg.Connection:
        # Login should fail fast; statement_timeout (set in execute) can be much longer.
        connect_timeout = min(60, max(1, timeout_ms // 1000))
        sslmode = postgres_sslmode(resolved.host)
        return psycopg.connect(
            host=resolved.host,
            port=resolved.port,
            dbname=resolved.database,
            user=resolved.user or '',
            password=resolved.password or '',
            connect_timeout=connect_timeout,
            row_factory=tuple_row,
            sslmode=sslmode,
        )

    def ping(self, resolved: ResolvedConnection, *, timeout_ms: int) -> None:
        with self._connect(resolved, timeout_ms=timeout_ms) as conn:
            with conn.cursor() as cur:
                cur.execute('SELECT 1')
                cur.fetchone()

    def execute(self, resolved: ResolvedConnection, sql: str, *, timeout_ms: int, max_rows: int, params: list[Any] | tuple[Any, ...] | None=None) -> AdapterResult:
        with self._connect(resolved, timeout_ms=timeout_ms) as conn:
            with conn.cursor() as cur:
                # Apply read-only to the *current* transaction, then set timeout.
                if resolved.role == 'read':
                    try:
                        cur.execute('SET TRANSACTION READ ONLY')
                    except Exception as exc:
                        raise RuntimeError(
                            'Failed to enable PostgreSQL SET TRANSACTION READ ONLY for role=read; '
                            'refusing to run SQL without the guard'
                        ) from exc
                cur.execute(f'SET LOCAL statement_timeout TO {int(timeout_ms)}')
                cur.execute(sql, params)
                if cur.description is None:
                    affected = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else None
                    conn.commit()
                    return AdapterResult(columns=[], rows=[], row_count=0, truncated=False, rows_affected=affected)
                raw_rows = cur.fetchmany(max_rows + 1)
                truncated = len(raw_rows) > max_rows
                if truncated:
                    raw_rows = raw_rows[:max_rows]
                columns = [col.name for col in cur.description]
                rows = rows_to_jsonable(raw_rows)
                conn.commit()
                return AdapterResult(columns=columns, rows=rows, row_count=len(rows), truncated=truncated)

    def fetch_all(self, resolved: ResolvedConnection, sql: str, *, timeout_ms: int, params: list[Any] | tuple[Any, ...] | None=None, max_rows: int=500) -> AdapterResult:
        return self.execute(resolved, sql, timeout_ms=timeout_ms, max_rows=max_rows, params=params)
