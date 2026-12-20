import os
import uuid

import pytest

from db_mcp.db.adapters.postgres import PostgresAdapter
from db_mcp.models import ResolvedConnection


def _resolved(role, **kwargs):
    defaults = dict(
        infra_id="test",
        engine="postgres",
        host="localhost",
        port=5432,
        database="postgres",
        auth="password",
        user="postgres",
        password="",
        role=role,
        environment="test",
    )
    defaults.update(kwargs)
    return ResolvedConnection(**defaults)


class _FakeCursor:
    def __init__(self, log, prepared):
        self.log = log
        self.prepared = prepared
        self.description = None
        self.rowcount = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None, prepare=None):
        self.log.append(sql)
        if prepare:
            self.prepared.append(sql)


class _FakeConnection:
    def __init__(self):
        self.log = []
        self.prepared = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def cursor(self):
        return _FakeCursor(self.log, self.prepared)

    def commit(self):
        self.log.append("COMMIT")


def _run(role, sql, monkeypatch):
    conn = _FakeConnection()
    monkeypatch.setattr(PostgresAdapter, "_connect", lambda self, resolved, timeout_ms: conn)
    PostgresAdapter().execute(_resolved(role), sql, timeout_ms=1000, max_rows=10)
    return conn


def test_read_role_makes_the_open_transaction_read_only(monkeypatch):
    log = _run("read", "SELECT 1", monkeypatch).log
    assert "SET TRANSACTION READ ONLY" in log
    assert log.index("SET TRANSACTION READ ONLY") < log.index("SELECT 1")


def test_read_role_sends_the_sql_as_one_prepared_statement(monkeypatch):
    assert _run("read", "SELECT 1", monkeypatch).prepared == ["SELECT 1"]


def test_write_role_is_unchanged(monkeypatch):
    conn = _run("write", "UPDATE t SET x = 1", monkeypatch)
    assert "SET TRANSACTION READ ONLY" not in conn.log
    assert "SET default_transaction_read_only TO on" not in conn.log
    assert conn.prepared == []


# Optional check against a real server: set DB_MCP_TEST_POSTGRES to
# "host:port:database:user:password" for a login that may create tables there.
_LIVE = os.environ.get("DB_MCP_TEST_POSTGRES")


# Each string first tries to switch the read-only guard off, then writes.
_GUARD_RESETS = [
    "{update}",
    "SET TRANSACTION READ WRITE; {update}",
    "SET transaction_read_only = off; {update}",
    "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE; COMMIT; {update}",
    "SET default_transaction_read_only = off; COMMIT; {update}",
    "RESET ALL; COMMIT; {update}",
]


@pytest.mark.skipif(not _LIVE, reason="DB_MCP_TEST_POSTGRES not set")
@pytest.mark.parametrize("template", _GUARD_RESETS)
def test_read_role_cannot_write_on_a_live_server(template):
    import psycopg

    host, port, database, user, password = _LIVE.split(":", 4)
    table = f"db_mcp_ro_test_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(host=host, port=int(port), dbname=database, user=user, password=password) as admin:
        admin.execute(f"CREATE TABLE {table} (id int PRIMARY KEY, x int)")
        admin.execute(f"INSERT INTO {table} VALUES (1, 100)")
        admin.commit()
        try:
            resolved = _resolved("read", host=host, port=int(port), database=database, user=user, password=password)
            adapter = PostgresAdapter()
            result = adapter.execute(resolved, f"SELECT x FROM {table} WHERE x::text LIKE '1%'", timeout_ms=5000, max_rows=10)
            assert result.rows == [[100]]
            sql = template.format(update=f"UPDATE {table} SET x = 0 WHERE id = 1")
            with pytest.raises(psycopg.Error):
                adapter.execute(resolved, sql, timeout_ms=5000, max_rows=10)
            value = admin.execute(f"SELECT x FROM {table} WHERE id = 1").fetchone()[0]
            assert value == 100
        finally:
            admin.rollback()
            admin.execute(f"DROP TABLE {table}")
            admin.commit()
