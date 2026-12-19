"""Shared SQL text helpers for guards / allowlists (comment-aware)."""

from __future__ import annotations

import re

_LINE_COMMENT = re.compile(r"--[^\n]*")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_STRING_LITERAL = re.compile(
    r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|`(?:[^`]|``)*`|\[[^\]]*\]"
)


def strip_sql_comments(sql: str) -> str:
    """Remove -- and /* */ comments without touching string/identifier literals."""
    text = sql or ""
    parts: list[str] = []
    pos = 0
    for m in _STRING_LITERAL.finditer(text):
        chunk = text[pos : m.start()]
        chunk = _BLOCK_COMMENT.sub(" ", chunk)
        chunk = _LINE_COMMENT.sub(" ", chunk)
        parts.append(chunk)
        parts.append(m.group(0))
        pos = m.end()
    tail = text[pos:]
    tail = _BLOCK_COMMENT.sub(" ", tail)
    tail = _LINE_COMMENT.sub(" ", tail)
    parts.append(tail)
    return "".join(parts)


def strip_leading_trivia(sql: str) -> str:
    """Drop leading whitespace and comments so CALL/EXEC detection sees the verb."""
    text = (sql or "").lstrip()
    while True:
        if text.startswith("--"):
            nl = text.find("\n")
            if nl < 0:
                return ""
            text = text[nl + 1 :].lstrip()
            continue
        if text.startswith("/*"):
            end = text.find("*/")
            if end < 0:
                return ""
            text = text[end + 2 :].lstrip()
            continue
        break
    return text
