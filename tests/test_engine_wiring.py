from db_mcp.models import ResolvedConnection
from db_mcp.safety.guards import LimitsConfig
from db_mcp.safety.hardening import HardeningConfig
from db_mcp.safety.policy import PolicyConfig
from db_mcp.safety.review import ReviewConfig
from db_mcp.service.database import DatabaseService

# MySQL reads "1--0" as arithmetic, not as the start of a comment.
_MYSQL_STACKED = "SELECT 1--0; UPDATE t SET x = 1 WHERE id = 1"
_MYSQL_WITH = "WITH cte AS (SELECT 1--0) UPDATE t SET x = 1 WHERE id = 1"


class _Refs:
    def __init__(self, resolved):
        self.resolved = resolved

    def get(self, connection_ref):
        return self.resolved


class _NoAdapter:
    def __getattr__(self, name):
        raise AssertionError("the SQL should not reach the database")


def _service(monkeypatch, role="read", **limits):
    resolved = ResolvedConnection(
        infra_id="test",
        engine="mysql",
        host="localhost",
        port=3306,
        database="db",
        auth="password",
        user="u",
        password="",
        role=role,
        environment="test",
    )
    monkeypatch.setattr("db_mcp.service.database.adapter_for", lambda engine: _NoAdapter())
    service = DatabaseService(
        infras={},
        refs=_Refs(resolved),
        policy=PolicyConfig(),
        limits=LimitsConfig(**limits),
        review=ReviewConfig(),
        hardening=HardeningConfig(),
    )
    monkeypatch.setattr(service, "_audit_event", lambda **kwargs: None)
    return service


def test_execute_sql_classifies_for_the_connection_engine(monkeypatch):
    result = _service(monkeypatch).execute_sql("ref", _MYSQL_STACKED)
    assert result["ok"] is False
    assert result["sql_class"] == "write"


def test_shape_guard_counts_for_the_connection_engine(monkeypatch):
    service = _service(monkeypatch, role="write", single_statement_only=True)
    result = service.execute_sql("ref", "SELECT 1--0; SELECT 2")
    assert result["ok"] is False
    assert result["error"]["code"] == "LIMITS_DENIED"


def test_review_classifies_for_the_connection_engine(monkeypatch):
    result = _service(monkeypatch).submit_sql_for_review("ref", _MYSQL_WITH)
    assert result["sql_class"] == "write"
