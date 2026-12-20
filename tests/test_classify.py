import pytest

from db_mcp.safety import classify
from db_mcp.safety.classify import classify_sql
from db_mcp.safety.guards import statement_count

ENGINES = [None, "postgres", "mysql", "sqlserver"]


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1",
        "SELECT * FROM t WHERE id = 1",
        "SELECT 'no backslash; here' AS s",
    ],
)
def test_reads_stay_read(sql, engine):
    assert classify_sql(sql, engine).sql_class == "read"
    assert statement_count(sql, engine) == 1


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE t SET x = 1 WHERE id = 1",
        "SELECT 1; UPDATE t SET x = 1 WHERE id = 1",
    ],
)
def test_writes_are_write(sql, engine):
    assert classify_sql(sql, engine).sql_class == "write"


# Reads with backslashes that are valid single statements on each engine.
@pytest.mark.parametrize(
    "engine, sql",
    [
        ("postgres", r"SELECT 'C:\temp\file.txt' AS path"),
        ("postgres", r"SELECT 'a\' AS trailing_backslash"),
        ("postgres", r"SELECT E'it\'s; fine'"),
        ("postgres", r"SELECT * FROM t WHERE dir = 'C:\' AND msg LIKE '%;%'"),
        ("postgres", r"SELECT $$a\$$, 'b;c'"),
        ("sqlserver", r"SELECT * FROM t WHERE dir = 'C:\' AND msg LIKE '%;%'"),
        ("mysql", r"SELECT 'it\'s; fine'"),
        ("mysql", r"SELECT 'a\\', 'foo;bar'"),
        ("mysql", r"SELECT `a\b`, 'c;d'"),
    ],
)
def test_backslash_reads_stay_read_for_their_engine(engine, sql):
    assert classify_sql(sql, engine).sql_class == "read"
    assert statement_count(sql, engine) == 1


# Statements that the server runs but that sqlparse alone would read as part of a string.
@pytest.mark.parametrize(
    "engine, sql, expected",
    [
        ("postgres", r"SELECT 'a\'; UPDATE t SET x = 1; --'", "write"),
        ("postgres", r"SELECT E'x\'y', 'a\'; UPDATE t SET x = 1; --'", "write"),
        ("postgres", r"SELECT 'a\'; DROP TABLE t; --'", "ddl"),
        ("postgres", r"SELECT 'a\'; VACUUM; --'", "unknown"),
        ("sqlserver", r"SELECT 'a\'; UPDATE t SET x = 1; --'", "write"),
        # MySQL needs a space after --, or it isn't a comment.
        ("mysql", r"SELECT 'x\'y', 'a\\'; UPDATE t SET x = 1; -- '", "write"),
    ],
)
def test_statement_hidden_behind_backslash_is_found(engine, sql, expected):
    assert classify_sql(sql, engine).sql_class == expected
    # Without an engine, every dialect's reading is checked.
    assert classify_sql(sql).sql_class == expected


@pytest.mark.parametrize("engine", [None, "postgres", "sqlserver"])
def test_hidden_read_statement_is_counted(engine):
    sql = r"SELECT 'a\' LIMIT 1; SELECT * FROM t; --'"
    assert statement_count(sql, engine) == 2
    assert classify_sql(sql, engine).statements == ("read", "read")


def test_admin_pattern_inside_string_still_counts():
    assert classify_sql(r"EXEC('xp_cmdshell ''dir C:\''')", "sqlserver").sql_class == "admin"


def test_mysql_executable_comment_is_not_hidden():
    sql = r"SELECT 'a\\' /*! ; UPDATE t SET x = 1 */"
    assert classify_sql(sql, "mysql").sql_class == "unknown"
    assert statement_count(sql, "mysql") == 2


# Lexer differences that don't involve backslashes: the server runs the second
# statement, sqlparse alone would read it as part of a comment or string.
@pytest.mark.parametrize(
    "engine, sql",
    [
        ("postgres", "SELECT 1 /* /* */ ' */; UPDATE t SET x = 1; -- '"),
        ("sqlserver", "SELECT 1 /* /* */ ' */; UPDATE t SET x = 1; -- '"),
        ("postgres", "SELECT 1; --\rUPDATE t SET x = 1"),
        ("sqlserver", "SELECT 1; --\rUPDATE t SET x = 1"),
        ("postgres", "SELECT 1 # 2; UPDATE t SET x = 1"),
        ("postgres", "SELECT $\u00e9$'$\u00e9$; UPDATE t SET x = 1; SELECT $\u00e9$'$\u00e9$"),
        ("sqlserver", "SELECT [a']; UPDATE t SET x = 1; SELECT [']"),
        ("sqlserver", "SELECT [a]]']; UPDATE t SET x = 1; SELECT [']"),
        ("mysql", "SELECT 1--0; UPDATE t SET x = 1"),
        ("mysql", "WITH cte AS (SELECT 1--0) UPDATE t SET x = 1"),
        ("mysql", r"WITH cte AS (SELECT '\\', 1--0) UPDATE t SET x = 1"),
        ("mysql", "SELECT 1 FROM (SELECT 1 AS `\u00a0`) s WHERE 0 = 1--\u00a0; UPDATE t SET x = 1"),
        ("mysql", "WITH cte AS (SELECT 1 --\x7f '\n) UPDATE t, cte SET t.x = 1 WHERE id = 1 -- '"),
        ("sqlserver", "WITH cte AS (SELECT 1) UPDATE\u00a0t SET x = 1 WHERE id = 1"),
        ("sqlserver", "SELECT 1\u00a0INTO\u00a0new_t FROM t"),
    ],
)
def test_statement_hidden_by_lexer_difference_is_found(engine, sql):
    assert classify_sql(sql, engine).sql_class == "write"
    assert classify_sql(sql).sql_class == "write"


# Valid single reads that the dialect lexers must not split.
@pytest.mark.parametrize(
    "engine, sql",
    [
        ("postgres", "SELECT 1 /* a /* b; */ c; */ AS one"),
        ("postgres", "SELECT $\u00e9$a;b$\u00e9$"),
        ("postgres", "SELECT a$b$ FROM t"),
        ("postgres", "SELECT 1 # 2"),
        ("sqlserver", "SELECT 1 /* a /* b; */ c; */ AS one"),
        ("sqlserver", r"SELECT [user's path] FROM t WHERE p = 'C:\temp;D:\logs'"),
        ("sqlserver", "SELECT * FROM #tmp WHERE x = @v"),
        ("mysql", "SELECT 1 # c; UPDATE t SET x = 1"),
        ("mysql", "SELECT 1 -- c; UPDATE t SET x = 1"),
        ("mysql", "SELECT 1 /* a /* b */ AS one"),
    ],
)
def test_dialect_reads_stay_read(engine, sql):
    assert classify_sql(sql, engine).sql_class == "read"
    assert statement_count(sql, engine) == 1


@pytest.mark.parametrize(
    "sql",
    [
        r"SELECT 'a\\', 'foo;bar'",
        r"SELECT 'C:\temp\file.txt' AS path",
    ],
)
def test_reads_without_engine_stay_read(sql):
    assert classify_sql(sql).sql_class == "read"


# /*! ... */ and /*M! ... */ run or not depending on the server and its version.
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1; /*!50000 UPDATE t SET x = 1 */",
        "SELECT 1 /*!50000 ; UPDATE t SET x = 1 */",
        "SELECT 1 /*M!100100 ; UPDATE t SET x = 1 */",
        "SELECT 1 /*!99999 ' */; UPDATE t SET x = 1; -- '",
        "WITH cte AS (SELECT 1 /*!99999 ' */) UPDATE t, cte SET t.x = 1 WHERE t.id = 1 -- '",
        "SELECT 1 /* /* */ /*!99999 ' */; UPDATE t SET x = 1; # ' */",
        "WITH cte AS (SELECT /*M! '*//*!50000 1) UPDATE t, cte SET t.x = 1 WHERE t.id = 1 AND '' = */''",
        "SELECT /*M! '*//*!50000 1; UPDATE t SET x = 1; SELECT */''",
        "SELECT /*!99999 '*//*!50000 1; DROP TABLE t; SELECT */''",
    ],
)
def test_mysql_conditional_comment_is_unknown(sql):
    assert classify_sql(sql, "mysql").sql_class == "unknown"
    assert classify_sql(sql).sql_class == "unknown"


# Statements that sqlparse keeps inside a BEGIN ... END block or after a BEGIN.
@pytest.mark.parametrize(
    "engine, sql, expected_class, expected_count",
    [
        ("postgres", "BEGIN READ WRITE; UPDATE t SET x = 1 WHERE id = 1; COMMIT;", "write", 3),
        ("sqlserver", "BEGIN SELECT 1; UPDATE t SET x = 1 WHERE id = 1; END", "write", 2),
        ("mysql", "BEGIN; SELECT 1; UPDATE t SET x = 1 WHERE id = 1; COMMIT", "write", 4),
        ("sqlserver", "BEGIN UPDATE t SET x = 1 WHERE id = 1; SELECT 1 END", "write", 2),
        ("sqlserver", "BEGIN UPDATE t SET x = 1 WHERE id = 1 END", "write", 1),
        ("sqlserver", "BEGIN DROP TABLE t END", "ddl", 1),
        ("sqlserver", "BEGIN SELECT 1 INTO new_t FROM t; SELECT 1 END", "write", 2),
        ("sqlserver", "BEGIN TRY UPDATE t SET x = 1 END TRY BEGIN CATCH SELECT 1 END CATCH", "write", 1),
        ("mysql", "BEGIN NOT ATOMIC UPDATE t SET x = 1; END", "write", 1),
    ],
)
def test_write_inside_a_block_is_found(engine, sql, expected_class, expected_count):
    assert classify_sql(sql, engine).sql_class == expected_class
    assert classify_sql(sql).sql_class == expected_class
    assert statement_count(sql, engine) == expected_count


@pytest.mark.parametrize(
    "engine, sql, expected_count",
    [
        ("sqlserver", "BEGIN SELECT 1; END", 1),
        ("postgres", "BEGIN; SELECT 1; COMMIT", 3),
        ("postgres", "BEGIN NOT DEFERRABLE; SELECT 1; COMMIT", 3),
        ("sqlserver", "BEGIN TRANSACTION; SELECT 1; COMMIT", 3),
    ],
)
def test_reads_in_blocks_and_transactions_stay_read(engine, sql, expected_count):
    assert classify_sql(sql, engine).sql_class == "read"
    assert statement_count(sql, engine) == expected_count


@pytest.mark.parametrize(
    "sql",
    [
        "BEGIN [lbl]: UPDATE t SET x = 1 WHERE id = 1; END",
        # A label named like a transaction word: BEGIN opens a block here.
        "BEGIN work: UPDATE t SET x = 1 WHERE id = 1; END",
    ],
)
def test_label_after_begin_is_not_read(sql):
    assert classify_sql(sql, "sqlserver").sql_class != "read"
    assert classify_sql(sql).sql_class != "read"


# PostgreSQL continues a string on a later line ('...' after a line break, with only
# whitespace and -- comments between), and an E'...' string keeps its backslash escapes
# in the continued part.
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT E'line 1\\n'\n'it\\'s; line 2'",
        "SELECT E'a' -- note\n  'b\\'c; d'",
        "SELECT E'line 1\\n'\v\n'it\\'s; line 2'",
    ],
)
def test_continued_e_string_is_one_read(sql):
    result = classify_sql(sql, "postgres")
    assert (result.sql_class, result.statements) == ("read", ("read",))
    assert statement_count(sql, "postgres") == 1


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT E'hello'\n'it\\'s', 1 # 1, 'b'; UPDATE t SET x = 1; -- '",
        "WITH cte AS (SELECT E'hello'\n'it\\'s', 1 # 1, 'b') UPDATE t SET x = 1 FROM cte WHERE id = 1 -- '",
        "SELECT E'hello'\v\n'it\\'s', 1 # 1, 'b'; UPDATE t SET x = 1; -- '",
    ],
)
def test_write_after_continued_e_string_is_found(sql):
    assert classify_sql(sql, "postgres").sql_class == "write"
    assert classify_sql(sql).sql_class == "write"


def test_do_block_inside_a_transaction_is_not_read():
    sql = "BEGIN READ WRITE; DO $$ BEGIN UPDATE t SET x = 1; END $$; COMMIT"
    assert classify_sql(sql, "postgres").sql_class == "unknown"


@pytest.mark.parametrize(
    "engine, sql",
    [
        ("sqlserver", "SELECT\u00a01 FROM t"),
        ("mysql", "SHOW CREATE TABLE orders"),
        ("mysql", "SELECT TRUNCATE(price, 2) FROM products LIMIT 10"),
        ("postgres", "SELECT call.id, call.duration FROM calls call LIMIT 10"),
        ("postgres", "SELECT $$please update your profile$$ AS msg"),
        ("postgres", "BEGIN; SELECT 1; COMMIT"),
    ],
)
def test_reads_with_write_like_words_stay_read(engine, sql):
    assert classify_sql(sql, engine).sql_class == "read"


def test_long_dollar_run_is_scanned_in_linear_time(monkeypatch):
    # Each $$ used to make the word scan walk the rest of the run (quadratic): about
    # two million character checks for this input instead of a few per character.
    calls = 0
    real = classify._is_word_char

    def counting(ch, dialect):
        nonlocal calls
        calls += 1
        return real(ch, dialect)

    monkeypatch.setattr(classify, "_is_word_char", counting)
    sql = "SELECT " + "$$$$" * 1000
    assert classify_sql(sql, "postgres").sql_class == "read"
    assert statement_count(sql, "postgres") == 1
    assert calls < 20 * len(sql)


@pytest.mark.parametrize(
    "sql, expected_class, expected_count",
    [
        ("SELECT $tag$UPDATE t SET a = 1$tag$", "read", 1),
        ("SELECT $1", "read", 1),
        ("SELECT a$b$ FROM t; UPDATE t SET a = 1", "write", 2),
        ("SELECT $$a$$; UPDATE t SET a = 1", "write", 2),
    ],
)
def test_dollar_quotes_and_dollar_words(sql, expected_class, expected_count):
    assert classify_sql(sql, "postgres").sql_class == expected_class
    assert statement_count(sql, "postgres") == expected_count


def test_dollar_word_does_not_open_a_dollar_quote():
    # "a$$" is an identifier, so the semicolon after it ends the statement.
    sql = "SELECT a$$; DROP TABLE t; $$"
    result = classify_sql(sql, "postgres")
    assert result.sql_class != "read"
    assert "ddl" in result.statements


def test_long_run_of_block_keywords_is_not_copied_at_every_keyword(monkeypatch):
    # Taking block keywords off the start of a part used to copy the rest of the part
    # at every keyword (quadratic). Count the characters of each new string the block
    # patterns are given: about 1000 times the input before, a few times it now.
    copied = 0

    class Counting:
        def __init__(self, pattern):
            self.pattern = pattern
            self.prev = None

        def match(self, string, pos=0):
            nonlocal copied
            if string is not self.prev:
                self.prev = string
                copied += len(string)
            return self.pattern.match(string, pos)

    monkeypatch.setattr(classify, "_BLOCK_BEGIN_REST", Counting(classify._BLOCK_BEGIN_REST))
    monkeypatch.setattr(classify, "_BLOCK_END", Counting(classify._BLOCK_END))
    sql = "BEGIN TRY " * 1000 + "END " * 1000 + "SELECT 1"
    assert classify_sql(sql, "postgres").sql_class == "read"
    assert copied < 10 * len(sql)


@pytest.mark.parametrize(
    "part, expected",
    [
        ("", ""),
        ("\u00a0 BEGIN \u3000", "BEGIN"),
        ("END BEGIN", "BEGIN"),
        ("END BEGIN WORK", "BEGIN WORK"),
        ("BEGIN TRY BEGIN NOT DEFERRABLE", "BEGIN NOT DEFERRABLE"),
        ("BEGIN NOT ATOMIC UPDATE t SET a = 1", "UPDATE t SET a = 1"),
        ("begin try work: SELECT 1", "work: SELECT 1"),
        ("END TRY END IF end SELECT 1", "SELECT 1"),
    ],
)
def test_strip_block_keywords(part, expected):
    assert classify._strip_block_keywords(part) == expected
