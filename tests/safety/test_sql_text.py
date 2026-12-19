from db_mcp.safety.guards import has_row_limit
from db_mcp.safety.sql_text import blank_sql_string_literals, strip_sql_comments


def test_comment_with_quoted_fake_limit_stripped():
    sql = "SELECT id FROM users -- 'LIMIT 1'"
    assert "LIMIT" not in strip_sql_comments(sql).upper()
    assert not has_row_limit(sql)


def test_literal_preserved():
    sql = "SELECT '/* not a comment */' AS x FROM t LIMIT 1"
    out = strip_sql_comments(sql)
    assert "/* not a comment */" in out


def test_dollar_quote_preserved():
    sql = "SELECT $$/* not comment */ LIMIT 1$$ AS x"
    out = strip_sql_comments(sql)
    assert "/* not comment */ LIMIT 1" in out
    blanked = blank_sql_string_literals(sql)
    assert "LIMIT" not in blanked


def test_nested_block_comments():
    sql = "SELECT 1 /* outer /* inner */ still comment */ FROM t"
    out = strip_sql_comments(sql)
    assert "inner" not in out
    assert "still comment" not in out
    assert "FROM" in out.upper()
