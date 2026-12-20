from __future__ import annotations
import re
from dataclasses import dataclass
from typing import Literal
import sqlparse
from sqlparse.sql import Statement
from sqlparse.tokens import DDL, DML, Keyword
from db_mcp.safety.sql_text import (
    blank_sql_string_literals,
    normalize_sql_for_patterns,
    strip_leading_trivia,
    strip_sql_comments,
)

SqlClass = Literal['read', 'write', 'ddl', 'admin', 'unknown']
_CLASS_RANK: dict[SqlClass, int] = {'read': 10, 'write': 20, 'ddl': 30, 'unknown': 40, 'admin': 50}
_ADMIN_FUNCS = (
    'grant', 'revoke', 'kill', 'load_file', 'openrowset', 'opendatasource', 'dbcc',
    'backup', 'restore', 'shutdown', 'pg_read_file', 'pg_read_binary_file', 'lo_import',
    'lo_export', 'pg_ls_dir', 'dblink', 'setval', 'nextval', 'currval',
)
_ADMIN_PATTERNS = [
    re.compile(r'\bGRANT\b', re.I),
    re.compile(r'\bREVOKE\b', re.I),
    re.compile(r'\bKILL\b', re.I),
    re.compile(r'\bSET\s+ROLE\b', re.I),
    re.compile(r'\bINTO\s+OUTFILE\b', re.I),
    re.compile(r'\bINTO\s+DUMPFILE\b', re.I),
    re.compile(r'\bLOAD_FILE\s*\(', re.I),
    re.compile(r'\bxp_\w+', re.I),
    re.compile(r'\bCOPY\b.+\bPROGRAM\b', re.I),
    re.compile(r'\bOPENROWSET\b', re.I),
    re.compile(r'\bOPENDATASOURCE\b', re.I),
    re.compile(r'\bDBCC\b', re.I),
    re.compile(r'\bBACKUP\b', re.I),
    re.compile(r'\bRESTORE\b', re.I),
    re.compile(r'\bSHUTDOWN\b', re.I),
    re.compile(r'\bpg_read_file\s*\(', re.I),
    re.compile(r'\bpg_read_binary_file\s*\(', re.I),
    re.compile(r'\blo_import\s*\(', re.I),
    re.compile(r'\blo_export\s*\(', re.I),
    re.compile(r'\bpg_ls_dir\s*\(', re.I),
    re.compile(r'\bdblink\s*\(', re.I),
    re.compile(r'\bsetval\s*\(', re.I),
    re.compile(r'\bnextval\s*\(', re.I),
    re.compile(r'\bcurrval\s*\(', re.I),
]
# Quoted / delimited spellings: "setval"( or `setval`( or [setval](
_QUOTED_ADMIN_CALL = re.compile(
    r'''(?:"|`|\[)(?P<name>''' + '|'.join(_ADMIN_FUNCS) + r''')(?:"|`|\])\s*\(''',
    re.I,
)
_DDL_STARTERS = {'CREATE', 'ALTER', 'DROP', 'RENAME', 'TRUNCATE', 'COMMENT'}
_WRITE_STARTERS = {'INSERT', 'UPDATE', 'DELETE', 'REPLACE', 'MERGE', 'UPSERT', 'CALL', 'EXEC', 'EXECUTE', 'LOAD'}
_READ_STARTERS = {'SELECT', 'SHOW', 'DESCRIBE', 'DESC', 'EXPLAIN', 'WITH', 'VALUES', 'TABLE', 'USE', 'SET', 'BEGIN', 'START', 'COMMIT', 'ROLLBACK'}
EXPLAIN_ANALYZE_RE = re.compile(
    r'^\s*EXPLAIN\s+(?:ANALYZE\b|\([^)]*\bANALYZE\b)',
    re.I,
)

@dataclass(frozen=True)
class Classification:
    sql_class: SqlClass
    statements: tuple[SqlClass, ...]
    reason: str

def classify_sql(sql: str, engine: str | None=None) -> Classification:
    """Classify SQL by its riskiest statement.

    sqlparse's lexer differs from the servers' in places (backslashes in strings, nested
    comments, MySQL's ``--`` rule, SQL Server's bracketed identifiers, dollar quotes), so
    it can see different statement boundaries from the server. The SQL is first lexed as
    the server would (see ``sql_readings``): for ``engine`` if given, otherwise for every
    supported dialect, keeping the riskiest result.

    sqlparse keeps BEGIN ... END blocks together, so each semicolon-separated part of a
    reading is classified on its own, with block keywords (``BEGIN``, ``BEGIN TRY``,
    ``END`` and the like) taken off its start (see ``_classify_reading``).
    """
    hit = _matches_admin(sql or '')
    if hit:
        return Classification('admin', ('admin',), f'matched admin pattern {hit}')
    dialect = _DIALECTS.get((engine or '').lower())
    if dialect in (None, 'mysql') and _has_mysql_conditional_comment(sql or ''):
        # /*! ... */ comments run as code on MySQL and MariaDB, and /*!NNNNN ... */ and
        # /*M! ... */ ones depending on the server and its version, so the statements can't
        # be known from the text alone.
        return Classification('unknown', ('unknown',), 'MySQL/MariaDB conditional comment')
    readings = sql_readings(sql, engine)
    results = [_classify_reading(text) for text in readings]
    winner = max(results, key=lambda c: (_CLASS_RANK[c.sql_class], len(c.statements)))
    if len(readings) > 1 and any(r != winner for r in results):
        return Classification(winner.sql_class, winner.statements, 'riskiest of the dialect readings')
    return winner

# Lexing rules, assuming each server's defaults: PostgreSQL with
# standard_conforming_strings on, SQL Server with QUOTED_IDENTIFIER on, MySQL without
# ANSI_QUOTES or NO_BACKSLASH_ESCAPES.
_DIALECTS = {'postgres': 'postgres', 'sqlserver': 'sqlserver', 'mysql': 'mysql'}

def sql_readings(sql: str, engine: str | None=None) -> list[str]:
    """Texts to classify for ``sql``.

    Each reading has the string literals, quoted identifiers and comments replaced by
    placeholders as one dialect lexes them, and other punctuation that sqlparse could
    misread blanked, so sqlparse sees the same strings and comments as the server.
    With an unknown or missing engine, every dialect's reading is returned. For MySQL,
    SQL with /*! ... */ or /*M! ... */ comments gets a second reading with those
    comments skipped (``classify_sql`` returns ``unknown`` for such SQL before reading it;
    ``statement_count`` uses both readings).
    """
    sql = sql or ''
    dialect = _DIALECTS.get((engine or '').lower())
    dialects = [dialect] if dialect else ['postgres', 'sqlserver', 'mysql']
    readings = [_neutralise(sql, d) for d in dialects]
    if 'mysql' in dialects and _has_mysql_conditional_comment(sql):
        readings.append(_neutralise(sql, 'mysql', run_conditional_comments=False))
    return readings

def _has_mysql_conditional_comment(sql: str) -> bool:
    # Checked on the raw text: whether a /*! or /*M! sits inside a string or not can itself
    # depend on which conditional comments the server runs.
    return '/*!' in sql or '/*M!' in sql

def statement_segments(text: str) -> int:
    """Non-empty statements in a reading, split on every semicolon (readings have no
    strings or comments left, so each semicolon ends a statement), not counting a part
    that is only block keywords such as the ``END`` of a ``BEGIN ... END`` block."""
    return len(_statement_parts(text))

def _classify_reading(text: str) -> Classification:
    """Classify each semicolon-separated part of a reading and keep the riskiest.

    Readings have no strings or comments left, so every semicolon separates statements,
    including inside BEGIN ... END blocks that sqlparse keeps together as one statement
    starting with BEGIN. Block keywords are taken off the start of each part first, so
    ``BEGIN UPDATE t ... END`` is classified as the UPDATE it runs, and a closing ``END``
    on its own is not counted. ``BEGIN`` that starts a transaction is kept."""
    parts = _statement_parts(text)
    if not parts:
        return _classify_text(text)
    results = [_classify_text(part) for part in parts]
    if len(results) == 1:
        return results[0]
    classes = tuple(c for part in results for c in part.statements)
    worst = max(results, key=lambda c: _CLASS_RANK[c.sql_class])
    return Classification(worst.sql_class, classes, 'highest risk wins')

def _statement_parts(text: str) -> list[str]:
    parts = (_strip_block_keywords(part) for part in text.split(';'))
    return [part for part in parts if part]

# Words after BEGIN that make it a transaction start rather than a block: PostgreSQL
# (WORK, TRANSACTION, ISOLATION LEVEL, READ WRITE/ONLY, [NOT] DEFERRABLE), MySQL (WORK),
# SQL Server (TRAN, TRANSACTION, DISTRIBUTED) and SQLite (DEFERRED, IMMEDIATE, EXCLUSIVE).
_TRANSACTION_AFTER_BEGIN = frozenset({'WORK', 'TRAN', 'TRANSACTION', 'ISOLATION', 'READ', 'DEFERRABLE', 'DISTRIBUTED', 'DEFERRED', 'IMMEDIATE', 'EXCLUSIVE'})
_BLOCK_BEGIN_REST = re.compile('(?:(?:TRY|CATCH|ATOMIC|NOT\\s+ATOMIC)\\b(?!\\s*:))?', re.I)
_BLOCK_END = re.compile('END\\b(?:\\s+(?:TRY|CATCH|IF|WHILE|LOOP|REPEAT|CASE|FOR)\\b)?', re.I)

_SPACE = re.compile('\\s*')
_BLOCK_BEGIN = re.compile('BEGIN\\b', re.I)
_BEGIN_FOLLOWING = re.compile('(\\w+)(\\s*:)?(?:\\s+(\\w+))?')

def _strip_block_keywords(part: str) -> str:
    """``part`` without the block keywords at its start (BEGIN of a block, BEGIN TRY,
    BEGIN NOT ATOMIC, END, END TRY, END IF and the like), stripped of whitespace.

    Moves a position through ``part`` rather than slicing it at every keyword, so a long
    run of block keywords takes linear time."""
    text = part.strip()
    pos = 0
    while True:
        m = _BLOCK_BEGIN.match(text, pos)
        if m:
            rest = _SPACE.match(text, m.end()).end()
            if rest == len(text):
                return text[pos:]  # a bare BEGIN starts a transaction
            # A transaction word, unless it is a T-SQL label ("work: ...").
            w = _BEGIN_FOLLOWING.match(text, rest)
            if w and not w.group(2):
                following = w.group(1).upper()
                if following in _TRANSACTION_AFTER_BEGIN or (following == 'NOT' and (w.group(3) or '').upper() != 'ATOMIC'):
                    return text[pos:]
            pos = _SPACE.match(text, _BLOCK_BEGIN_REST.match(text, rest).end()).end()
            continue
        m = _BLOCK_END.match(text, pos)
        if m:
            pos = _SPACE.match(text, m.end()).end()
            continue
        return text[pos:]

def _is_word_char(ch: str, dialect: str) -> bool:
    if dialect == 'sqlserver' and ch.isspace():
        # T-SQL is lexed as Unicode: U+00A0, U+0085 and the like separate tokens.
        return False
    if ch.isalnum() or ch in '_$' or ord(ch) >= 0x80:
        return True
    return dialect == 'sqlserver' and ch in '#@'

def _neutralise(sql: str, dialect: str, run_conditional_comments: bool=True) -> str:
    out: list[str] = []
    i, n = 0, len(sql)
    in_mysql_code_comment = False
    while i < n:
        c = sql[i]
        if _is_word_char(c, dialect) and not (dialect == 'postgres' and c == '$' and _dollar_tag(sql, i)):
            # Whole words (identifiers, keywords, numbers), so a $ or # inside one is not
            # taken for a quote or comment. A dollar-quote tag at the start is not a word:
            # it is handled below, before the word scan, which would otherwise walk the rest
            # of a long run of $ at every tag.
            j = i + 1
            while j < n and _is_word_char(sql[j], dialect):
                j += 1
            word = sql[i:j]
            if dialect == 'postgres' and word in ('e', 'E') and j < n and sql[j] == "'":
                i = _skip_quoted(sql, j, "'", True)
                # A string continued on a later line ('...' after a line break) is still
                # part of the E'...' string, with backslash escapes.
                k = _pg_string_continues(sql, i)
                while k is not None:
                    i = _skip_quoted(sql, k, "'", True)
                    k = _pg_string_continues(sql, i)
                out.append(" 's'")
                continue
            # $, #, @ and non-letters inside a word become _, so sqlparse can't read
            # them as a placeholder or comment.
            out.append(''.join(ch if ch.isalnum() else '_' for ch in word))
            i = j
            continue
        if sql.startswith('--', i) and (dialect != 'mysql' or i + 2 >= n or ord(sql[i + 2]) <= 32 or sql[i + 2] == '\x7f'):
            i = _line_end(sql, i, dialect)
            out.append(' ')
            continue
        if c == '#' and dialect == 'mysql':
            i = _line_end(sql, i, dialect)
            out.append(' ')
            continue
        if dialect == 'mysql' and run_conditional_comments and (sql.startswith('/*!', i) or sql.startswith('/*M!', i)):
            # MySQL and MariaDB run the contents of /*! ... */ comments (after an optional
            # version number), so keep them as code.
            j = i + (3 if sql[i + 2] == '!' else 4)
            # A version is 5 digits, or 6 followed by whitespace (MySQL 8.1+).
            if sql[j:j + 5].isdigit() and len(sql[j:j + 5]) == 5:
                j += 5
                if j + 1 < n and sql[j].isdigit() and sql[j + 1].isspace():
                    j += 1
            out.append(' ')
            i = j
            in_mysql_code_comment = True
            continue
        if in_mysql_code_comment and sql.startswith('*/', i):
            out.append(' ')
            i += 2
            in_mysql_code_comment = False
            continue
        if sql.startswith('/*', i):
            i = _comment_end(sql, i, nested=dialect != 'mysql')
            out.append(' ')
            continue
        if c == "'":
            i = _skip_quoted(sql, i, "'", dialect == 'mysql')
            out.append("'s'")
            continue
        if c == '"':
            i = _skip_quoted(sql, i, '"', dialect == 'mysql')
            out.append('"s"')
            continue
        if c == '`' and dialect == 'mysql':
            i = _skip_quoted(sql, i, '`', False)
            out.append('"s"')
            continue
        if c == '[' and dialect == 'sqlserver':
            i = _skip_quoted(sql, i, ']', False)
            out.append('"s"')
            continue
        if c == '$' and dialect == 'postgres':
            tag = _dollar_tag(sql, i)
            if tag:
                j = sql.find(tag, i + len(tag))
                i = n if j < 0 else j + len(tag)
                out.append("'s'")
                continue
        # Anything else that sqlparse might take for the start of a comment, quote or
        # command (-, #, /, [, `, \\ and the like) becomes a space.
        out.append(c if c.isspace() or c in _SAFE_PUNCTUATION else ' ')
        i += 1
    return ''.join(out)

_SAFE_PUNCTUATION = frozenset(';(),.=<>*+!%&|^~:?')

def _pg_string_continues(sql: str, i: int) -> int | None:
    """Index of the quote continuing the PostgreSQL string that ended just before
    ``sql[i]``: whitespace and ``--`` comments with at least one line break, then ``'``
    (``quotecontinue`` in PostgreSQL's scan.l)."""
    j, n, line_break = i, len(sql), False
    while j < n:
        ch = sql[j]
        if ch in '\n\r':
            line_break = True
            j += 1
        elif ch in ' \t\f\v':
            j += 1
        elif sql.startswith('--', j):
            j = _line_end(sql, j, 'postgres')
        else:
            break
    return j if line_break and j < n and sql[j] == "'" else None

def _dollar_tag(sql: str, i: int) -> str | None:
    """The PostgreSQL dollar-quote tag starting at ``sql[i]`` (``$$`` or ``$tag$``), if any."""
    j, n = i + 1, len(sql)
    if j < n and (sql[j].isdigit() or sql[j] == '$'):
        return '$$' if sql[j] == '$' else None
    while j < n and (sql[j].isalnum() or sql[j] == '_' or ord(sql[j]) >= 0x80):
        j += 1
    return sql[i:j + 1] if j < n and sql[j] == '$' else None

def _line_end(sql: str, i: int, dialect: str) -> int:
    """Index of the line break ending the comment at ``sql[i]`` (MySQL: only ``\\n``)."""
    ends = '\n' if dialect == 'mysql' else '\n\r'
    j = i
    while j < len(sql) and sql[j] not in ends:
        j += 1
    return j

def _comment_end(sql: str, i: int, nested: bool) -> int:
    """Index just past the block comment starting at ``sql[i]``."""
    depth, j, n = 1, i + 2, len(sql)
    while j < n:
        if sql.startswith('*/', j):
            depth -= 1
            j += 2
            if depth == 0:
                return j
        elif nested and sql.startswith('/*', j):
            depth += 1
            j += 2
        else:
            j += 1
    return n

def _skip_quoted(sql: str, i: int, quote: str, escapes: bool) -> int:
    """Index just past the quoted span starting at ``sql[i]`` (end of text if unterminated)."""
    j, n = i + 1, len(sql)
    while j < n:
        ch = sql[j]
        if escapes and ch == '\\':
            j += 2
        elif ch == quote:
            if j + 1 < n and sql[j + 1] == quote:
                j += 2
            else:
                return j + 1
        else:
            j += 1
    return n

def _matches_admin(text: str) -> str | None:
    """
    Detect admin helpers.

    Bare patterns also scan raw text (dynamic SQL can hide them inside a string).
    Quoted-identifier forms (\"setval\"() etc.) scan string-literal-blanked text so a
    value like '\"setval\"(' does not false-match.
    """
    raw = text or ''
    for pat in _ADMIN_PATTERNS:
        if pat.search(raw):
            return pat.pattern
    scan = blank_sql_string_literals(normalize_sql_for_patterns(raw))
    for pat in _ADMIN_PATTERNS:
        if pat.search(scan):
            return pat.pattern
    if _QUOTED_ADMIN_CALL.search(scan):
        return 'quoted admin function'
    return None

def _classify_text(sql: str) -> Classification:
    text = (sql or '').strip()
    if not text:
        return Classification('unknown', (), 'empty sql')
    hit = _matches_admin(text)
    if hit:
        return Classification('admin', ('admin',), f'matched admin pattern {hit}')
    try:
        parsed = sqlparse.parse(text)
    except Exception:
        return Classification('unknown', (), 'parse failed')
    if not parsed:
        return Classification('unknown', (), 'no statements parsed')
    classes: list[SqlClass] = []
    for stmt in parsed:
        if not isinstance(stmt, Statement):
            continue
        flat = str(stmt).strip()
        if not flat or flat == ';':
            continue
        classes.append(_classify_statement(stmt, flat))
    if not classes:
        return Classification('unknown', (), 'no non-empty statements')
    winner = max(classes, key=lambda c: _CLASS_RANK[c])
    return Classification(winner, tuple(classes), 'highest risk wins')

def _classify_statement(stmt: Statement, flat: str) -> SqlClass:
    if _matches_admin(flat):
        return 'admin'
    cleaned = strip_leading_trivia(strip_sql_comments(flat))
    if EXPLAIN_ANALYZE_RE.match(cleaned):
        return 'write'
    if re.search(r'\bSELECT\b.+\bINTO\b', flat, re.I | re.S) and (not re.search(r'\bINTO\s+(OUTFILE|DUMPFILE)\b', flat, re.I)):
        return 'write'
    first = _first_keyword(stmt, flat)
    if first is None:
        return 'unknown'
    upper = first.upper()
    if upper in _DDL_STARTERS:
        return 'ddl'
    if upper in _WRITE_STARTERS:
        return 'write'
    if upper in _READ_STARTERS:
        if upper == 'WITH':
            return _classify_with(flat)
        return 'read'
    return 'unknown'

def _classify_with(flat: str) -> SqlClass:
    if re.search('\\b(INSERT|UPDATE|DELETE|MERGE|REPLACE)\\b', flat, re.I):
        return 'write'
    if re.search('\\b(CREATE|ALTER|DROP|TRUNCATE)\\b', flat, re.I):
        return 'ddl'
    if re.search('\\bSELECT\\b', flat, re.I):
        return 'read'
    return 'unknown'

def _first_keyword(stmt: Statement, flat: str) -> str | None:
    for token in stmt.flatten():
        if token.is_whitespace:
            continue
        ttype = token.ttype
        if ttype in (DML, DDL) or ttype is Keyword or (ttype is not None and str(ttype).startswith('Token.Keyword')):
            val = token.value.strip()
            if val:
                return val.split()[0]
        if token.is_keyword:
            val = token.value.strip()
            if val:
                return val.split()[0]
        if token.value and re.match('^[A-Za-z_]', token.value):
            pass
            break
    m = re.match('^\\s*([A-Za-z_]+)', flat)
    return m.group(1) if m else None
