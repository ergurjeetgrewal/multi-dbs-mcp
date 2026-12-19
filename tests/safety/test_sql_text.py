from db_mcp.safety.guards import has_row_limit
from db_mcp.safety.sql_text import strip_sql_comments


def test_comment_with_quoted_fake_limit_stripped():
    sql = "SELECT id FROM users -- 'LIMIT 1'"
    assert "LIMIT" not in strip_sql_comments(sql).upper()
    assert not has_row_limit(sql)


def test_literal_preserved():
    sql = "SELECT '/* not a comment */' AS x FROM t LIMIT 1"
    out = strip_sql_comments(sql)
    assert "/* not a comment */" in out
