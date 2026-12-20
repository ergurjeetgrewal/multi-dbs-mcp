from db_mcp.db.explain import _validate_explain_sql


def test_explain_rejects_multi_statement():
    err = _validate_explain_sql("SELECT 1; DELETE FROM users")
    assert err is not None
    assert "Multiple" in err


def test_explain_rejects_analyze():
    err = _validate_explain_sql("EXPLAIN ANALYZE SELECT 1")
    assert err is not None


def test_explain_rejects_write_class():
    err = _validate_explain_sql("DELETE FROM users WHERE id = 1")
    assert err is not None


def test_explain_allows_single_select():
    assert _validate_explain_sql("SELECT id FROM users LIMIT 10") is None
