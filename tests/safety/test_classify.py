from db_mcp.safety.classify import classify_sql


def test_explain_analyze_is_write():
    assert classify_sql("EXPLAIN ANALYZE SELECT 1").sql_class == "write"
    assert classify_sql("EXPLAIN ANALYZE INSERT INTO t VALUES (1)").sql_class == "write"


def test_explain_plan_only_is_read():
    assert classify_sql("EXPLAIN SELECT 1").sql_class == "read"


def test_dangerous_select_functions_are_admin():
    assert classify_sql("SELECT pg_read_file('/etc/passwd')").sql_class == "admin"
    assert classify_sql("SELECT load_file('/etc/passwd')").sql_class == "admin"
    assert classify_sql("SELECT setval('seq', 1)").sql_class == "admin"


def test_plain_select_is_read():
    assert classify_sql("SELECT id FROM users LIMIT 10").sql_class == "read"


def test_quoted_and_commented_admin_funcs():
    assert classify_sql('SELECT "setval"(\'seq\', 1)').sql_class == "admin"
    assert classify_sql("SELECT setval/**/('seq', 1)").sql_class == "admin"


def test_explain_analyze_option_list():
    assert classify_sql("EXPLAIN (ANALYZE TRUE) INSERT INTO t VALUES (1)").sql_class == "write"


def test_admin_token_inside_string_literal_not_admin():
    assert classify_sql("SELECT '\"setval\"(' AS s FROM t LIMIT 1").sql_class == "read"
    assert classify_sql("SELECT $$setval($$ AS s").sql_class == "read"
