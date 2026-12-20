from db_mcp.safety.guards import LimitsConfig, evaluate_shape_guards, has_row_limit, has_select_star


def test_select_star_matches_plain_query():
    assert has_select_star("SELECT * FROM users")
    assert has_select_star("SELECT t.* FROM users t")
    assert has_select_star("SELECT id AS user_id, u.* FROM users u LIMIT 10")


def test_limit_ignores_comment_only():
    assert not has_row_limit("SELECT id FROM large_table -- LIMIT 1")
    assert has_row_limit("SELECT id FROM large_table LIMIT 1")


def test_shape_guards_forbid_star_and_require_limit():
    limits = LimitsConfig(forbid_select_star=True, require_limit_on_select=True, single_statement_only=True)
    denied = evaluate_shape_guards("SELECT * FROM users LIMIT 10", sql_class="read", limits=limits)
    assert not denied.allowed
    ok = evaluate_shape_guards("SELECT id FROM users LIMIT 10", sql_class="read", limits=limits)
    assert ok.allowed


def test_multi_statement_denied():
    limits = LimitsConfig(single_statement_only=True)
    denied = evaluate_shape_guards("SELECT 1; DELETE FROM users", sql_class="read", limits=limits)
    assert not denied.allowed


def test_defaults_match_shipped_policy():
    cfg = LimitsConfig()
    assert cfg.single_statement_only is True
    assert cfg.require_limit_on_select is True
    assert cfg.rate_limit_per_minute == 120


def test_bound_limit_placeholders():
    assert has_row_limit("SELECT id FROM t LIMIT %s")
    assert has_row_limit("SELECT id FROM t LIMIT :n")
    assert has_row_limit("SELECT id FROM t LIMIT $1")
    assert has_row_limit("SELECT TOP (?) id FROM t")
    limits = LimitsConfig(require_limit_on_select=True)
    ok = evaluate_shape_guards("SELECT id FROM users LIMIT %s", sql_class="read", limits=limits)
    assert ok.allowed


def test_star_inside_string_not_select_star():
    assert not has_select_star("SELECT '*', id FROM users")
    assert has_select_star("SELECT * FROM users")
