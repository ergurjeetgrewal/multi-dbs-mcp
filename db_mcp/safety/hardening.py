from __future__ import annotations
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from db_mcp.safety.sql_text import blank_sql_string_literals, strip_leading_trivia, strip_sql_comments

@dataclass(frozen=True)
class AllowlistConfig:
    enabled: bool = True
    deny_unknown_procedures: bool = True
    procedures: tuple[str, ...] = ()

    def public_dict(self) -> dict[str, Any]:
        return {'enabled': self.enabled, 'deny_unknown_procedures': self.deny_unknown_procedures, 'procedures': list(self.procedures)}

@dataclass(frozen=True)
class RedactionConfig:
    enabled: bool = True
    mask: str = '***'
    column_names: tuple[str, ...] = ('password', 'passwd', 'secret', 'token', 'api_key', 'apikey', 'ssn', 'credit_card', 'card_number')
    value_patterns: tuple[str, ...] = ()

    def public_dict(self) -> dict[str, Any]:
        return {'enabled': self.enabled, 'mask': self.mask, 'column_names': list(self.column_names), 'value_patterns': list(self.value_patterns)}

@dataclass(frozen=True)
class AuditConfig:
    enabled: bool = True
    backend: str = 'postgres'

    def public_dict(self) -> dict[str, Any]:
        return {'enabled': self.enabled, 'backend': self.backend}

@dataclass(frozen=True)
class CircuitBreakerConfig:
    enabled: bool = True
    error_threshold: int = 10
    window_seconds: int = 60
    cooldown_seconds: int = 30

    def public_dict(self) -> dict[str, Any]:
        return {'enabled': self.enabled, 'error_threshold': self.error_threshold, 'window_seconds': self.window_seconds, 'cooldown_seconds': self.cooldown_seconds}

@dataclass(frozen=True)
class ProcedureHardeningConfig:
    require_scale_check: bool = True

    def public_dict(self) -> dict[str, Any]:
        return {'require_scale_check': self.require_scale_check}

@dataclass(frozen=True)
class HardeningConfig:
    allowlists: AllowlistConfig = field(default_factory=AllowlistConfig)
    redaction: RedactionConfig = field(default_factory=RedactionConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    procedures: ProcedureHardeningConfig = field(default_factory=ProcedureHardeningConfig)

    def public_dict(self) -> dict[str, Any]:
        return {
            'allowlists': self.allowlists.public_dict(),
            'redaction': self.redaction.public_dict(),
            'audit': self.audit.public_dict(),
            'circuit_breaker': self.circuit_breaker.public_dict(),
            'procedures': self.procedures.public_dict(),
        }

def parse_hardening(raw: dict[str, Any] | None) -> HardeningConfig:
    raw = raw or {}
    al = raw.get('allowlists') or {}
    rd = raw.get('redaction') or {}
    au = raw.get('audit') or {}
    cb = raw.get('circuit_breaker') or {}
    pr = raw.get('procedures') or {}
    procs = tuple((str(x).lower() for x in al.get('procedures') or []))
    cols = rd.get('column_names')
    if cols is None:
        col_tuple = RedactionConfig().column_names
    else:
        col_tuple = tuple((str(x).lower() for x in cols))
    patterns = tuple((str(x) for x in rd.get('value_patterns') or []))
    backend = str(au.get('backend') or 'postgres')
    return HardeningConfig(
        allowlists=AllowlistConfig(
            enabled=bool(al.get('enabled', True)),
            deny_unknown_procedures=bool(al.get('deny_unknown_procedures', True)),
            procedures=procs,
        ),
        redaction=RedactionConfig(
            enabled=bool(rd.get('enabled', True)),
            mask=str(rd.get('mask', '***')),
            column_names=col_tuple,
            value_patterns=patterns,
        ),
        audit=AuditConfig(enabled=bool(au.get('enabled', True)), backend=backend),
        circuit_breaker=CircuitBreakerConfig(
            enabled=bool(cb.get('enabled', True)),
            error_threshold=int(cb.get('error_threshold', 10)),
            window_seconds=int(cb.get('window_seconds', 60)),
            cooldown_seconds=int(cb.get('cooldown_seconds', 30)),
        ),
        procedures=ProcedureHardeningConfig(
            require_scale_check=bool(pr.get('require_scale_check', True)),
        ),
    )

# Bare / quoted identifiers; doubled quotes inside "..." / `...` are part of the name.
# Lookahead accepts EXEC name args without parentheses (SQL Server style).
_PROC_VERB_RE = re.compile(r'^\s*(?:CALL|EXEC(?:UTE)?)\b', re.I)
_PROC_RE = re.compile(
    r'^\s*(?:CALL|EXEC(?:UTE)?)\s+'
    r'(?:(?:\[[^\]]+\]|"(?:[^"]|"")*"|`(?:[^`]|``)*`|[A-Za-z0-9_]+)\.)*'
    r'(?:\[([^\]]+)\]|"((?:[^"]|"")*)"|`((?:[^`]|``)*)`|([A-Za-z0-9_]+))'
    # End of name: whitespace (EXEC args), '(', ';', ',', or EOS — not a continued \w.
    r'(?=\s|\(|;|,|$)',
    re.I,
)

def extract_procedure_name(sql: str) -> str | None:
    text = strip_leading_trivia(strip_sql_comments(sql or ''))
    m = _PROC_RE.match(text)
    if not m:
        return None
    bracket, dquote, btick, bare = m.groups()
    if bracket is not None:
        name = bracket
    elif dquote is not None:
        name = dquote.replace('""', '"')
    elif btick is not None:
        name = btick.replace('``', '`')
    else:
        name = bare or ''
    return name.lower() or None

def looks_like_procedure_call(sql: str) -> bool:
    text = strip_leading_trivia(strip_sql_comments(sql or ''))
    return bool(_PROC_VERB_RE.match(text))

@dataclass(frozen=True)
class AllowlistDecision:
    allowed: bool
    code: str
    message: str
    procedure: str | None = None

def evaluate_procedure_allowlist(sql: str, *, cfg: AllowlistConfig) -> AllowlistDecision:
    if not cfg.enabled:
        return AllowlistDecision(True, 'OK', 'allowlist disabled')
    proc = extract_procedure_name(sql)
    if proc is None:
        # CALL/EXEC present but name could not be fully extracted — fail closed.
        if looks_like_procedure_call(sql) and cfg.deny_unknown_procedures:
            return AllowlistDecision(
                False,
                'ALLOWLIST_DENIED',
                'Unrecognized CALL/EXEC form (deny unknown procedures)',
                None,
            )
        return AllowlistDecision(True, 'OK', 'not a procedure call')
    if not cfg.deny_unknown_procedures:
        return AllowlistDecision(True, 'OK', 'deny_unknown_procedures false', proc)
    allowed = {p.lower() for p in cfg.procedures}
    if proc in allowed:
        return AllowlistDecision(True, 'OK', 'procedure allowlisted', proc)
    return AllowlistDecision(False, 'ALLOWLIST_DENIED', f"Procedure '{proc}' is not on the allowlist (deny unknown CALL/EXEC)", proc)

# Quoted or bare identifiers for AS aliases; scan string-literal-blanked SQL once.
_IDENT = r'(?:\[[^\]]+\]|"(?:[^"]|"")*"|`(?:[^`]|``)*`|[A-Za-z_][\w]*)'
_AS_ALIAS_RE = re.compile(
    rf'(?P<col>{_IDENT})\s+AS\s+(?P<alias>{_IDENT})',
    re.I,
)

def _normalize_ident(name: str) -> str:
    text = (name or '').strip()
    if len(text) >= 2 and text[0] == '[' and text[-1] == ']':
        return text[1:-1].replace(']]', ']').lower()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1].replace('""', '"').lower()
    if len(text) >= 2 and text[0] == '`' and text[-1] == '`':
        return text[1:-1].replace('``', '`').lower()
    return text.lower()

def sensitive_alias_indexes(sql: str, columns: list[str], *, sensitive_names: set[str]) -> list[int]:
    """
    Find result columns that alias a sensitive source column, e.g. password AS public_value.
    Heuristic only — computed expressions may still leak.
    """
    # Blank string literals only so 'password AS x' inside strings cannot false-match,
    # while "password" AS "public_value" still matches.
    cleaned = blank_sql_string_literals(strip_sql_comments(sql or ''))
    alias_map: dict[str, str] = {}
    for m in _AS_ALIAS_RE.finditer(cleaned):
        alias = _normalize_ident(m.group('alias'))
        col = _normalize_ident(m.group('col'))
        prev = alias_map.get(alias)
        # Keep a sensitive source if a later non-sensitive alias reuses the same name.
        if prev is not None and prev in sensitive_names:
            continue
        alias_map[alias] = col
    idxs: list[int] = []
    for i, out_name in enumerate(columns):
        out_l = str(out_name).lower()
        if out_l in sensitive_names:
            idxs.append(i)
            continue
        src = alias_map.get(out_l)
        if src and src in sensitive_names:
            idxs.append(i)
    return idxs

def redact_result(
    columns: list[str],
    rows: list[list[Any]],
    *,
    cfg: RedactionConfig,
    sql: str | None = None,
) -> tuple[list[str], list[list[Any]], bool]:
    if not cfg.enabled:
        return (columns, rows, False)
    forbidden = {c.lower() for c in cfg.column_names}
    idxs = set(i for i, name in enumerate(columns) if str(name).lower() in forbidden)
    if sql:
        idxs.update(sensitive_alias_indexes(sql, columns, sensitive_names=forbidden))
    idxs_list = sorted(idxs)
    compiled = []
    for pat in cfg.value_patterns:
        try:
            compiled.append(re.compile(pat, re.I))
        except re.error:
            continue
    changed = False
    out_rows: list[list[Any]] = []
    for row in rows:
        new_row = list(row)
        for i in idxs_list:
            if i < len(new_row) and new_row[i] is not None:
                new_row[i] = cfg.mask
                changed = True
        if compiled:
            for i, cell in enumerate(new_row):
                if isinstance(cell, str):
                    for rx in compiled:
                        if rx.search(cell):
                            new_row[i] = cfg.mask
                            changed = True
                            break
        out_rows.append(new_row)
    return (columns, out_rows, changed)

class CircuitBreaker:

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._errors: list[float] = []
        self._open_until: float = 0.0

    def check(self, cfg: CircuitBreakerConfig) -> tuple[bool, str]:
        if not cfg.enabled:
            return (True, 'disabled')
        now = time.time()
        with self._lock:
            if now < self._open_until:
                remaining = int(self._open_until - now)
                return (False, f'circuit open; retry in ~{remaining}s')
            cutoff = now - cfg.window_seconds
            self._errors = [t for t in self._errors if t >= cutoff]
            return (True, 'closed')

    def record_success(self, cfg: CircuitBreakerConfig) -> None:
        if not cfg.enabled:
            return
        with self._lock:
            self._errors.clear()

    def record_failure(self, cfg: CircuitBreakerConfig) -> None:
        if not cfg.enabled:
            return
        now = time.time()
        with self._lock:
            self._errors.append(now)
            cutoff = now - cfg.window_seconds
            self._errors = [t for t in self._errors if t >= cutoff]
            if len(self._errors) >= cfg.error_threshold:
                self._open_until = now + cfg.cooldown_seconds
