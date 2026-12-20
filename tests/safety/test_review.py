import threading

from db_mcp.models import Limits, ResolvedConnection
from db_mcp.safety.review import (
    ReviewConfig,
    ReviewStore,
    build_review_record,
    review_sql,
    sql_preview,
)


def _resolved() -> ResolvedConnection:
    return ResolvedConnection(
        infra_id="demo",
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


def test_sql_preview_not_truncated_for_approval():
    long_sql = "UPDATE t SET a=1 WHERE id=1 /* " + ("x" * 500) + " */ AND evil=1"
    preview = sql_preview(long_sql)
    assert "evil=1" in preview
    assert "..." not in preview


def test_sql_preview_preserves_line_comments():
    sql = "UPDATE users SET is_admin=TRUE WHERE id=1\n-- note\nOR id=2"
    preview = sql_preview(sql)
    assert "\n-- note\n" in preview
    assert preview == sql


def test_params_bound_and_consume_once():
    cfg = ReviewConfig()
    decision = review_sql(
        "UPDATE users SET name = %s WHERE id = %s",
        environment="review",
        review_cfg=cfg,
    )
    nested = {"name": "alice"}
    params = [nested, 1]
    rec = build_review_record(
        connection_ref="c1",
        resolved=_resolved(),
        sql="UPDATE users SET name = %s WHERE id = %s",
        decision=decision,
        review_cfg=cfg,
        params=params,
    )
    nested["name"] = "mutated"
    assert rec.params == [{"name": "alice"}, 1]
    store = ReviewStore()
    store.put(rec)
    approved = store.approve(rec.review_id)
    claimed = store.claim_for_execution(rec.review_id, approval_token=approved.approval_token)
    assert claimed.params == [{"name": "alice"}, 1]
    assert claimed.consumed is True
    try:
        store.claim_for_execution(rec.review_id, approval_token=approved.approval_token)
        assert False, "expected second claim to fail"
    except Exception as exc:
        assert "already claimed" in str(exc).lower()


def test_concurrent_claim_runs_once():
    cfg = ReviewConfig()
    decision = review_sql(
        "DELETE FROM users WHERE id = 1",
        environment="review",
        review_cfg=cfg,
    )
    rec = build_review_record(
        connection_ref="c1",
        resolved=_resolved(),
        sql="DELETE FROM users WHERE id = 1",
        decision=decision,
        review_cfg=cfg,
    )
    store = ReviewStore()
    store.put(rec)
    approved = store.approve(rec.review_id)
    results: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            store.claim_for_execution(rec.review_id, approval_token=approved.approval_token)
            with lock:
                results.append("ok")
        except Exception:
            with lock:
                results.append("fail")

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count("ok") == 1
    assert results.count("fail") == 7
