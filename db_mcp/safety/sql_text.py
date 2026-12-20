"""Shared SQL text helpers for guards / allowlists (comment-aware)."""

from __future__ import annotations

import re


def _is_dollar_tag_start(text: str, i: int) -> int | None:
    """
    If text[i] starts a Postgres dollar-quote ($tag$ or $$), return end index of opening tag.
    Otherwise None.
    """
    n = len(text)
    if i >= n or text[i] != "$":
        return None
    j = i + 1
    while j < n and (text[j].isalnum() or text[j] == "_"):
        j += 1
    if j < n and text[j] == "$":
        return j + 1
    return None


def _scan_dollar_quote(text: str, open_end: int, tag: str) -> int:
    """Return index after closing dollar-tag, or len(text) if unclosed."""
    n = len(text)
    close = tag
    j = open_end
    while j < n:
        if text.startswith(close, j):
            return j + len(close)
        j += 1
    return n


def strip_sql_comments(sql: str) -> str:
    """
    Remove -- and /* */ comments without touching string/identifier literals.

    Lexical scan (not nested regex) so quotes inside comments cannot resurrect
    comment text, and long bracket runs cannot ReDoS. Nested /* */ are tracked
    (Postgres-style). Dollar-quoted strings ($$…$$ / $tag$…$tag$) are preserved.
    """
    text = sql or ""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        # Line comment
        if ch == "-" and nxt == "-":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            out.append(" ")
            continue

        # Block comment (nested)
        if ch == "/" and nxt == "*":
            i += 2
            depth = 1
            while i < n and depth > 0:
                if i + 1 < n and text[i] == "/" and text[i + 1] == "*":
                    depth += 1
                    i += 2
                    continue
                if i + 1 < n and text[i] == "*" and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                    continue
                i += 1
            out.append(" ")
            continue

        # Postgres dollar-quoted string
        open_end = _is_dollar_tag_start(text, i)
        if open_end is not None:
            tag = text[i:open_end]
            j = _scan_dollar_quote(text, open_end, tag)
            out.append(text[i:j])
            i = j
            continue

        # Single-quoted string (SQL '' escape)
        if ch == "'":
            j = i + 1
            while j < n:
                if text[j] == "'" and j + 1 < n and text[j + 1] == "'":
                    j += 2
                    continue
                if text[j] == "'":
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
            continue

        # Double-quoted identifier
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == '"' and j + 1 < n and text[j + 1] == '"':
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
            continue

        # Backtick identifier (MySQL)
        if ch == "`":
            j = i + 1
            while j < n:
                if text[j] == "`" and j + 1 < n and text[j + 1] == "`":
                    j += 2
                    continue
                if text[j] == "`":
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
            continue

        # Bracket identifier (SQL Server) — bounded scan, no nested regex
        if ch == "[":
            j = i + 1
            while j < n and text[j] != "]":
                j += 1
            if j < n:
                j += 1
            out.append(text[i:j])
            i = j
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def blank_sql_string_literals(sql: str) -> str:
    """
    Replace only string literals ('…', $$…$$) with spaces.

    Keeps quoted identifiers so alias / admin matching can still see "password".
    """
    text = sql or ""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "-" and nxt == "-":
            j = i
            while j < n and text[j] != "\n":
                j += 1
            out.append(text[i:j])
            i = j
            continue
        if ch == "/" and nxt == "*":
            j = i + 2
            depth = 1
            while j < n and depth > 0:
                if j + 1 < n and text[j] == "/" and text[j + 1] == "*":
                    depth += 1
                    j += 2
                    continue
                if j + 1 < n and text[j] == "*" and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                    continue
                j += 1
            out.append(text[i:j])
            i = j
            continue
        open_end = _is_dollar_tag_start(text, i)
        if open_end is not None:
            tag = text[i:open_end]
            j = _scan_dollar_quote(text, open_end, tag)
            out.append(" " * (j - i))
            i = j
            continue
        if ch == "'":
            j = i + 1
            while j < n:
                if text[j] == "'" and j + 1 < n and text[j + 1] == "'":
                    j += 2
                    continue
                if text[j] == "'":
                    j += 1
                    break
                j += 1
            out.append(" " * (j - i))
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def blank_sql_literals(sql: str) -> str:
    """Replace string/identifier literals with spaces (keep length for simple scans)."""
    text = sql or ""
    out: list[str] = []
    i = 0
    n = len(text)

    def _skip_quoted(start: int, quote: str) -> int:
        j = start + 1
        while j < n:
            if text[j] == quote and j + 1 < n and text[j + 1] == quote:
                j += 2
                continue
            if text[j] == quote:
                return j + 1
            j += 1
        return n

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "-" and nxt == "-":
            j = i
            while j < n and text[j] != "\n":
                j += 1
            out.append(" " * (j - i))
            i = j
            continue
        if ch == "/" and nxt == "*":
            j = i + 2
            depth = 1
            while j < n and depth > 0:
                if j + 1 < n and text[j] == "/" and text[j + 1] == "*":
                    depth += 1
                    j += 2
                    continue
                if j + 1 < n and text[j] == "*" and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                    continue
                j += 1
            out.append(" " * (j - i))
            i = j
            continue
        open_end = _is_dollar_tag_start(text, i)
        if open_end is not None:
            tag = text[i:open_end]
            j = _scan_dollar_quote(text, open_end, tag)
            out.append(" " * (j - i))
            i = j
            continue
        if ch in "'\"`":
            j = _skip_quoted(i, ch)
            out.append(" " * (j - i))
            i = j
            continue
        if ch == "[":
            j = i + 1
            while j < n and text[j] != "]":
                j += 1
            if j < n:
                j += 1
            out.append(" " * (j - i))
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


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
            # Nested block comment
            i = 2
            depth = 1
            n = len(text)
            while i < n and depth > 0:
                if i + 1 < n and text[i] == "/" and text[i + 1] == "*":
                    depth += 1
                    i += 2
                    continue
                if i + 1 < n and text[i] == "*" and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                    continue
                i += 1
            if depth > 0:
                return ""
            text = text[i:].lstrip()
            continue
        break
    return text


def normalize_sql_for_patterns(sql: str) -> str:
    """Comments stripped and /* */ gaps collapsed for keyword/function matching."""
    text = strip_sql_comments(sql or "")
    # Collapse comment holes that sat between identifier pieces: setval/**/(
    # already become setval ( after strip; also remove spaces between name and '('.
    text = re.sub(r"\s+", " ", text)
    text = re.sub(r"\b([A-Za-z_][\w]*)\s+\(", r"\1(", text)
    return text
