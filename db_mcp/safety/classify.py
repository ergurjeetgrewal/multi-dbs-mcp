from __future__ import annotations
import re
from dataclasses import dataclass
from typing import Literal
import sqlparse
from sqlparse.sql import Statement
from sqlparse.tokens import DDL, DML, Keyword
from db_mcp.safety.sql_text import strip_leading_trivia, strip_sql_comments

SqlClass = Literal['read', 'write', 'ddl', 'admin', 'unknown']
_CLASS_RANK: dict[SqlClass, int] = {'read': 10, 'write': 20, 'ddl': 30, 'unknown': 40, 'admin': 50}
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
    # Privileged / side-effecting helpers that look like SELECT but must not be free reads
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
_DDL_STARTERS = {'CREATE', 'ALTER', 'DROP', 'RENAME', 'TRUNCATE', 'COMMENT'}
_WRITE_STARTERS = {'INSERT', 'UPDATE', 'DELETE', 'REPLACE', 'MERGE', 'UPSERT', 'CALL', 'EXEC', 'EXECUTE', 'LOAD'}
_READ_STARTERS = {'SELECT', 'SHOW', 'DESCRIBE', 'DESC', 'EXPLAIN', 'WITH', 'VALUES', 'TABLE', 'USE', 'SET', 'BEGIN', 'START', 'COMMIT', 'ROLLBACK'}
_EXPLAIN_ANALYZE_RE = re.compile(r'^\s*EXPLAIN\s+ANALYZE\b', re.I)

@dataclass(frozen=True)
class Classification:
    sql_class: SqlClass
    statements: tuple[SqlClass, ...]
    reason: str

def classify_sql(sql: str) -> Classification:
    text = (sql or '').strip()
    if not text:
        return Classification('unknown', (), 'empty sql')
    for pat in _ADMIN_PATTERNS:
        if pat.search(text):
            return Classification('admin', ('admin',), f'matched admin pattern {pat.pattern}')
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
    for pat in _ADMIN_PATTERNS:
        if pat.search(flat):
            return 'admin'
    cleaned = strip_leading_trivia(strip_sql_comments(flat))
    if _EXPLAIN_ANALYZE_RE.match(cleaned):
        # EXPLAIN ANALYZE executes the statement — not a safe read/plan-only path.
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
        if upper == 'EXPLAIN':
            # Plan-only EXPLAIN is read; ANALYZE handled above.
            return 'read'
        return 'read'
    return 'unknown'

def _classify_with(flat: str) -> SqlClass:
    if re.search(r'\b(INSERT|UPDATE|DELETE|MERGE|REPLACE)\b', flat, re.I):
        return 'write'
    if re.search(r'\b(CREATE|ALTER|DROP|TRUNCATE)\b', flat, re.I):
        return 'ddl'
    if re.search(r'\bSELECT\b', flat, re.I):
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
        if token.value and re.match(r'^[A-Za-z_]', token.value):
            pass
            break
    cleaned = strip_leading_trivia(strip_sql_comments(flat))
    m = re.match(r'^\s*([A-Za-z_]+)', cleaned)
    return m.group(1) if m else None
