from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any


def adapt_sql(sql: str) -> str:
    """Best-effort Postgres → SQLite rewrite for our control-plane queries."""
    out = sql
    out = re.sub(r"%s::jsonb", "?", out, flags=re.IGNORECASE)
    out = out.replace("%s", "?")
    out = re.sub(r"\bnow\(\)", "datetime('now')", out, flags=re.IGNORECASE)
    out = re.sub(r"\bILIKE\b", "LIKE", out, flags=re.IGNORECASE)
    out = re.sub(
        r"\bLEFT\s*\(\s*([^,]+)\s*,\s*(\d+)\s*\)",
        r"substr(\1, 1, \2)",
        out,
        flags=re.IGNORECASE,
    )
    out = re.sub(r"\bTRUE\b", "1", out)
    out = re.sub(r"\bFALSE\b", "0", out)
    return out


class DictCursor:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._cur = conn.cursor()
        self._last_sql: str | None = None

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> DictCursor:
        adapted = adapt_sql(sql)
        self._last_sql = adapted
        self._cur.execute(adapted, tuple(params or ()))
        return self

    def executemany(self, sql: str, seq_of_params: Sequence[Sequence[Any]]) -> DictCursor:
        adapted = adapt_sql(sql)
        self._cur.executemany(adapted, seq_of_params)
        return self

    def fetchone(self) -> dict[str, Any] | None:
        row = self._cur.fetchone()
        if row is None:
            return None
        cols = [d[0] for d in self._cur.description or ()]
        return dict(zip(cols, row, strict=False))

    def fetchall(self) -> list[dict[str, Any]]:
        rows = self._cur.fetchall()
        cols = [d[0] for d in self._cur.description or ()]
        return [dict(zip(cols, r, strict=False)) for r in rows]

    def close(self) -> None:
        self._cur.close()

    def __enter__(self) -> DictCursor:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class SqliteConnection:
    def __init__(self, path: Path) -> None:
        from db_mcp.fs_perms import chmod_owner_only_file, secure_mkdir

        secure_mkdir(path.parent)
        self._conn = sqlite3.connect(str(path), detect_types=sqlite3.PARSE_DECLTYPES)
        chmod_owner_only_file(path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")

    def cursor(self) -> DictCursor:
        return DictCursor(self._conn)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> SqliteConnection:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if exc_type is not None:
            self.rollback()
        else:
            self.commit()
        self.close()


@contextmanager
def connect_sqlite(path: Path) -> Iterator[SqliteConnection]:
    conn = SqliteConnection(path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
