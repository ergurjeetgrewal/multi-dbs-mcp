from db_mcp.models import Infra, Limits
from db_mcp.resolve.refs import ConnectionRefStore
from db_mcp.safety.guards import LimitsConfig
from db_mcp.safety.hardening import HardeningConfig
from db_mcp.safety.policy import PolicyConfig
from db_mcp.safety.review import ReviewConfig, ReviewStore
from db_mcp.service.database import DatabaseService


def test_allow_writes_still_requires_review():
    infra = Infra(
        id="w",
        engine="postgres",
        resolver="direct",
        environment="review",
        role="write",
        auth="password",
        host="127.0.0.1",
        database="db",
        user="u",
        password="p",
        limits=Limits(),
    )
    refs = ConnectionRefStore()
    from db_mcp.models import ResolvedConnection

    resolved = ResolvedConnection(
        infra_id="w",
        engine="postgres",
        host="127.0.0.1",
        port=5432,
        database="db",
        auth="password",
        user="u",
        password="p",
        role="write",
        environment="review",
        limits=Limits(),
    )
    ref = refs.put(resolved)
    svc = DatabaseService(
        infras={"w": infra},
        refs=refs,
        policy=PolicyConfig(allow_writes=True),
        limits=LimitsConfig(single_statement_only=True, require_limit_on_select=False),
        review=ReviewConfig(enabled=True, require_review_for_writes=True),
        hardening=HardeningConfig(),
        reviews=ReviewStore(),
    )
    out = svc.execute_sql(ref, "UPDATE users SET name='x' WHERE id=1")
    assert out.get("ok") is False
    assert out.get("error", {}).get("code") == "REVIEW_REQUIRED"
