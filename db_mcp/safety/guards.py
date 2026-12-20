from __future__ import annotations
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from threading import Lock
from typing import Any, Literal
import sqlparse
from sqlparse.sql import Statement
from db_mcp.safety.classify import SqlClass, sql_readings, statement_segments
from db_mcp.safety.sql_text import blank_sql_string_literals, strip_sql_comments
ExplainMode = Literal['off', 'when_no_limit', 'always']

@dataclass(frozen=True)
class ExplainGateConfig:
    enabled: bool = False
    mode: ExplainMode = 'when_no_limit'
    max_total_cost: float = 50000.0
    max_estimated_rows: int = 500000

@dataclass(frozen=True)
class EnvLimitOverride:
    timeout_ms: int | None = None
    max_rows: int | None = None

@dataclass(frozen=True)
class LimitsConfig:
    # Defaults match shipped config/policy.yaml (secure when file missing).
    single_statement_only: bool = True
    require_limit_on_select: bool = True
    forbid_select_star: bool = False
    min_timeout_ms: int = 1000
    max_timeout_ms: int = 1800000
    rate_limit_per_minute: int = 120
    explain_gate: ExplainGateConfig = field(default_factory=ExplainGateConfig)
    by_environment: dict[str, EnvLimitOverride] = field(default_factory=dict)

    def public_dict(self) -> dict[str, Any]:
        return {'single_statement_only': self.single_statement_only, 'require_limit_on_select': self.require_limit_on_select, 'forbid_select_star': self.forbid_select_star, 'min_timeout_ms': self.min_timeout_ms, 'max_timeout_ms': self.max_timeout_ms, 'rate_limit_per_minute': self.rate_limit_per_minute, 'explain_gate': {'enabled': self.explain_gate.enabled, 'mode': self.explain_gate.mode, 'max_total_cost': self.explain_gate.max_total_cost, 'max_estimated_rows': self.explain_gate.max_estimated_rows}, 'by_environment': {k: {'timeout_ms': v.timeout_ms, 'max_rows': v.max_rows} for k, v in self.by_environment.items()}}

def parse_limits(raw: dict[str, Any] | None) -> LimitsConfig:
    raw = raw or {}
    eg = raw.get('explain_gate') or {}
    mode = str(eg.get('mode', 'when_no_limit')).lower()
    if mode not in ('off', 'when_no_limit', 'always'):
        mode = 'when_no_limit'
    by_env: dict[str, EnvLimitOverride] = {}
    for name, vals in (raw.get('by_environment') or {}).items():
        if not isinstance(vals, dict):
            continue
        by_env[str(name).lower()] = EnvLimitOverride(timeout_ms=int(vals['timeout_ms']) if vals.get('timeout_ms') is not None else None, max_rows=int(vals['max_rows']) if vals.get('max_rows') is not None else None)
    defaults = LimitsConfig()
    return LimitsConfig(
        single_statement_only=bool(raw.get('single_statement_only', defaults.single_statement_only)),
        require_limit_on_select=bool(raw.get('require_limit_on_select', defaults.require_limit_on_select)),
        forbid_select_star=bool(raw.get('forbid_select_star', defaults.forbid_select_star)),
        min_timeout_ms=int(raw.get('min_timeout_ms', defaults.min_timeout_ms)),
        max_timeout_ms=int(raw.get('max_timeout_ms', defaults.max_timeout_ms)),
        rate_limit_per_minute=int(raw.get('rate_limit_per_minute', defaults.rate_limit_per_minute)),
        explain_gate=ExplainGateConfig(
            enabled=bool(eg.get('enabled', False)),
            mode=mode,
            max_total_cost=float(eg.get('max_total_cost', 50000)),
            max_estimated_rows=int(eg.get('max_estimated_rows', 500000)),
        ),
        by_environment=by_env,
    )

@dataclass(frozen=True)
class GuardDecision:
    allowed: bool
    code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)
# Digit or common bind placeholders (%s, :name, $1, ?).
_BIND = r'(?:\d+|%[sd]|:\w+|\$\d+|\?)'
_LIMIT_RE = re.compile(
    rf'\bLIMIT\s+{_BIND}|\bTOP\s+\(?{_BIND}\)?|\bFETCH\s+(FIRST|NEXT)\s+{_BIND}|\bOFFSET\s+{_BIND}\s+ROWS\s+FETCH\b',
    re.I,
)
# Match projection wildcards (SELECT *, t.*, or after aliased columns).
_SELECT_STAR_RE = re.compile(
    r'\bSELECT\b(?P<body>[\s\S]*?)\bFROM\b|\bSELECT\b(?P<body2>[\s\S]*)$',
    re.I,
)
_PROJ_STAR_RE = re.compile(r'(?:^|,)\s*(?:[\w]+\s*\.\s*)?\*(?=\s*(?:,|$))', re.I)
_FROM_RE = re.compile(r'\bFROM\b', re.I)

def _sql_for_shape(sql: str) -> str:
    return strip_sql_comments(sql or '')

def has_row_limit(sql: str) -> bool:
    return bool(_LIMIT_RE.search(_sql_for_shape(sql)))

def has_select_star(sql: str) -> bool:
    # Blank string literals so '*' in a value is not treated as SELECT *.
    text = blank_sql_string_literals(_sql_for_shape(sql))
    m = _SELECT_STAR_RE.search(text)
    if not m:
        return False
    body = m.group('body') if m.group('body') is not None else m.group('body2')
    return bool(_PROJ_STAR_RE.search((body or '').strip()))

def has_from_clause(sql: str) -> bool:
    return bool(_FROM_RE.search(_sql_for_shape(sql)))

def statement_count(sql: str, engine: str | None=None) -> int:
    # sqlparse keeps BEGIN ... END blocks together, so count semicolons as well.
    return max(max(_count_statements(text), statement_segments(text)) for text in sql_readings(sql, engine))

def _count_statements(sql: str) -> int:
    try:
        parsed = sqlparse.parse(sql or '')
    except Exception:
        return 1
    n = 0
    for stmt in parsed:
        if not isinstance(stmt, Statement):
            continue
        flat = str(stmt).strip()
        if flat and flat != ';':
            n += 1
    return n

def evaluate_shape_guards(sql: str, *, sql_class: SqlClass, limits: LimitsConfig, engine: str | None=None) -> GuardDecision:
    count = statement_count(sql, engine)
    if limits.single_statement_only and count > 1:
        return GuardDecision(False, 'LIMITS_DENIED', 'Multiple statements are not allowed (limits.single_statement_only)', {'statement_count': count})
    if sql_class != 'read':
        return GuardDecision(True, 'OK', 'shape ok (non-read)')
    if limits.forbid_select_star and has_select_star(sql):
        return GuardDecision(False, 'LIMITS_DENIED', 'SELECT * is forbidden (limits.forbid_select_star)')
    if limits.require_limit_on_select and has_from_clause(sql) and (not has_row_limit(sql)):
        return GuardDecision(False, 'LIMITS_DENIED', 'SELECT with FROM requires LIMIT/TOP/FETCH (limits.require_limit_on_select)', {'has_from': True, 'has_limit': False})
    return GuardDecision(True, 'OK', 'shape ok')

def should_run_explain_gate(sql: str, *, sql_class: SqlClass, limits: LimitsConfig) -> bool:
    eg = limits.explain_gate
    if not eg.enabled or eg.mode == 'off' or sql_class != 'read':
        return False
    if eg.mode == 'always':
        return True
    return has_from_clause(sql) and (not has_row_limit(sql))

class RateLimiter:

    def __init__(self) -> None:
        self._lock = Lock()
        self._events: dict[str, deque[float]] = defaultdict(deque)

    def snapshot(self, key: str, *, per_minute: int) -> dict[str, Any]:
        if per_minute <= 0:
            return {'key': key, 'limit': 0, 'count': 0, 'remaining': None, 'window_s': 60}
        now = time.time()
        with self._lock:
            q = self._events[key]
            while q and now - q[0] > 60.0:
                q.popleft()
            count = len(q)
        return {'key': key, 'limit': per_minute, 'count': count, 'remaining': max(0, per_minute - count), 'window_s': 60}

    def check(self, key: str, *, per_minute: int) -> GuardDecision:
        if per_minute <= 0:
            return GuardDecision(True, 'OK', 'rate limit disabled', {'limit': 0})
        now = time.time()
        window = 60.0
        with self._lock:
            q = self._events[key]
            while q and now - q[0] > window:
                q.popleft()
            count = len(q)
            if count >= per_minute:
                return GuardDecision(False, 'RATE_LIMITED', f'Rate limit exceeded: max {per_minute} execute_sql calls per minute (ping_connection / explain_sql do not count)', {'key': key, 'limit': per_minute, 'count': count, 'remaining': 0, 'window_s': 60})
            q.append(now)
            count = len(q)
        return GuardDecision(True, 'OK', 'rate ok', {'key': key, 'limit': per_minute, 'count': count, 'remaining': max(0, per_minute - count), 'window_s': 60})

def apply_timeout_ceiling(requested: int, *, limits: LimitsConfig, environment: str, infra_default: int) -> int:
    value = requested if requested else infra_default
    env = limits.by_environment.get(environment.lower())
    if env and env.timeout_ms is not None:
        value = min(value, env.timeout_ms)
    value = min(value, limits.max_timeout_ms)
    floor = max(1, limits.min_timeout_ms)
    return max(floor, value)

def apply_max_rows_ceiling(requested: int | None, *, limits: LimitsConfig, environment: str, infra_default: int, server_ceiling: int) -> int:
    value = infra_default if requested is None else int(requested)
    env = limits.by_environment.get(environment.lower())
    if env and env.max_rows is not None:
        value = min(value, env.max_rows)
    return max(1, min(value, server_ceiling))
