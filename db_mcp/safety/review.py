from __future__ import annotations
import copy
import hashlib
import json
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Literal
from db_mcp.safety.classify import SqlClass, classify_sql
from db_mcp.models import ResolvedConnection
ReviewVerdict = Literal['allow', 'deny', 'needs_approval']

class ReviewError(Exception):
    pass

@dataclass(frozen=True)
class ReviewConfig:
    enabled: bool = True
    require_review_for_writes: bool = True
    require_approval_for_environments: tuple[str, ...] = ('review', 'prod')
    auto_approve_review_allow_nonprod: bool = False
    allow_writes_via_approval: bool = True
    ttl_seconds: int = 900
    require_review_for_reads: bool = False

    def public_dict(self) -> dict[str, Any]:
        return {'enabled': self.enabled, 'require_review_for_writes': self.require_review_for_writes, 'require_approval_for_environments': list(self.require_approval_for_environments), 'auto_approve_review_allow_nonprod': self.auto_approve_review_allow_nonprod, 'allow_writes_via_approval': self.allow_writes_via_approval, 'ttl_seconds': self.ttl_seconds, 'require_review_for_reads': self.require_review_for_reads}

def parse_review(raw: dict[str, Any] | None) -> ReviewConfig:
    raw = raw or {}
    envs = raw.get('require_approval_for_environments')
    if envs is None:
        env_tuple: tuple[str, ...] = ('review', 'prod')
    else:
        env_tuple = tuple((str(x).lower() for x in envs))
    return ReviewConfig(enabled=bool(raw.get('enabled', True)), require_review_for_writes=bool(raw.get('require_review_for_writes', True)), require_approval_for_environments=env_tuple, auto_approve_review_allow_nonprod=bool(raw.get('auto_approve_review_allow_nonprod', False)), allow_writes_via_approval=bool(raw.get('allow_writes_via_approval', True)), ttl_seconds=int(raw.get('ttl_seconds', 900)), require_review_for_reads=bool(raw.get('require_review_for_reads', False)))

@dataclass(frozen=True)
class ReviewDecision:
    verdict: ReviewVerdict
    reasons: tuple[str, ...]
    sql_class: SqlClass
_DANGEROUS = [(re.compile('\\bDROP\\s+(TABLE|DATABASE|SCHEMA|VIEW|INDEX)\\b', re.I), 'DROP statement'), (re.compile('\\bTRUNCATE\\b', re.I), 'TRUNCATE statement'), (re.compile('\\bGRANT\\b|\\bREVOKE\\b', re.I), 'privilege change'), (re.compile('\\bxp_\\w+', re.I), 'SQL Server extended proc'), (re.compile('\\bINTO\\s+(OUTFILE|DUMPFILE)\\b', re.I), 'file export'), (re.compile('\\bLOAD_FILE\\s*\\(', re.I), 'LOAD_FILE'), (re.compile('\\bCOPY\\b.+\\bPROGRAM\\b', re.I), 'COPY ... PROGRAM'), (re.compile('\\bOPENROWSET\\b|\\bOPENDATASOURCE\\b', re.I), 'OPENROWSET/OPENDATASOURCE'), (re.compile('\\bpg_read_file\\s*\\(|\\blo_import\\s*\\(', re.I), 'Postgres file read'), (re.compile(';\\s*(SELECT|INSERT|UPDATE|DELETE|DROP)\\b', re.I), 'stacked / multi-statement risk')]
_UPDATE_DELETE = re.compile('^\\s*(UPDATE|DELETE)\\b', re.I)
_HAS_WHERE = re.compile('\\bWHERE\\b', re.I)
_COMMENT_INJECTION = re.compile('/\\*!|/(\\*|/)|\\bOR\\s+1\\s*=\\s*1\\b|\\bUNION\\s+SELECT\\b', re.I)

def review_sql(sql: str, *, environment: str, review_cfg: ReviewConfig, engine: str | None=None) -> ReviewDecision:
    classification = classify_sql(sql, engine)
    reasons: list[str] = []
    text = sql or ''
    if classification.sql_class in ('ddl', 'admin', 'unknown'):
        reasons.append(f"class '{classification.sql_class}' is not eligible for approval")
        return ReviewDecision('deny', tuple(reasons), classification.sql_class)
    for pattern, label in _DANGEROUS:
        if pattern.search(text):
            reasons.append(f'dangerous pattern: {label}')
    if _COMMENT_INJECTION.search(text):
        reasons.append('injection-like pattern detected')
    if _UPDATE_DELETE.match(text) and (not _HAS_WHERE.search(text)):
        reasons.append('UPDATE/DELETE without WHERE')
    if reasons:
        return ReviewDecision('deny', tuple(reasons), classification.sql_class)
    if classification.sql_class == 'read':
        if review_cfg.require_review_for_reads:
            return ReviewDecision('allow', ('read passed safety review',), classification.sql_class)
        return ReviewDecision('allow', ('read — review optional; prefer execute_sql fast path',), classification.sql_class)
    env = (environment or '').lower()
    if env in review_cfg.require_approval_for_environments:
        return ReviewDecision('needs_approval', (f"write on environment '{env}' requires human/policy approval token",), classification.sql_class)
    if review_cfg.auto_approve_review_allow_nonprod:
        return ReviewDecision('allow', ('write passed safety review; nonprod auto-allow with review_id',), classification.sql_class)
    return ReviewDecision('needs_approval', ('write requires approval (auto_approve_review_allow_nonprod is false)',), classification.sql_class)

def sql_fingerprint(sql: str) -> str:
    normalized = ' '.join((sql or '').split()).lower()
    return hashlib.sha256(normalized.encode('utf-8')).hexdigest()[:16]

def params_fingerprint(params: list[Any] | None) -> str:
    payload = json.dumps(params if params is not None else [], default=str, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]

def sql_preview(sql: str, *, max_len: int | None = None) -> str:
    """
    Full SQL for human approval — preserve newlines so line comments stay comments.

    Optional max_len only for non-approval UI snippets (still preserves newlines).
    """
    text = sql or ''
    if max_len is None or len(text) <= max_len:
        return text
    return text[: max_len - 3] + '...'

def params_preview(params: list[Any] | None) -> str:
    if not params:
        return '(none)'
    try:
        return json.dumps(params, default=str)
    except Exception:
        return repr(params)

@dataclass
class ReviewRecord:
    review_id: str
    connection_ref: str
    sql: str
    fingerprint: str
    sql_class: SqlClass
    verdict: ReviewVerdict
    reasons: tuple[str, ...]
    environment: str
    infra_id: str
    role: str
    engine: str
    host: str
    database: str
    approval_required: bool
    approval_token: str | None = None
    approved_at: float | None = None
    consumed: bool = False
    created_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    idempotency_key: str | None = None
    explain_summary: dict[str, Any] | None = None
    params: list[Any] | None = None
    params_fp: str = ''

    def public_dict(self) -> dict[str, Any]:
        return {
            'review_id': self.review_id,
            'connection_ref': self.connection_ref,
            'verdict': self.verdict,
            'reasons': list(self.reasons),
            'sql_class': self.sql_class,
            'fingerprint': self.fingerprint,
            'sql_preview': sql_preview(self.sql),
            'params_preview': params_preview(self.params),
            'params': copy.deepcopy(self.params) if self.params is not None else None,
            'approval_required': self.approval_required,
            'approved': self.approval_token is not None or (self.verdict == 'allow' and (not self.approval_required)),
            'consumed': self.consumed,
            'environment': self.environment,
            'infra_id': self.infra_id,
            'role': self.role,
            'engine': self.engine,
            'host': self.host,
            'database': self.database,
            'expires_at': self.expires_at,
            'explain_summary': self.explain_summary,
        }

    def approval_message(self) -> str:
        lines = [
            'SQL review / approval request',
            f'  review_id:     {self.review_id}',
            f'  verdict:       {self.verdict}',
            f'  environment:   {self.environment}',
            f'  infra_id:      {self.infra_id}',
            f'  role:          {self.role}',
            f'  engine:        {self.engine}',
            f'  host:          {self.host}',
            f'  database:      {self.database}',
            f'  connection_ref:{self.connection_ref}',
            f'  sql_class:     {self.sql_class}',
            f'  fingerprint:   {self.fingerprint}',
            f'  sql_preview:   {sql_preview(self.sql)}',
            f'  params:        {params_preview(self.params)}',
            '  reasons:',
        ]
        for r in self.reasons:
            lines.append(f'    - {r}')
        if self.explain_summary:
            lines.append(f'  explain:       {self.explain_summary}')
        if self.approval_required:
            lines.append('  action: call approve_review(review_id) then execute_approved_sql(review_id, approval_token=...)')
        elif self.verdict == 'allow':
            lines.append('  action: call execute_approved_sql(review_id=...)')
        else:
            lines.append('  action: denied — do not execute')
        return '\n'.join(lines)

class ReviewStore:

    def __init__(self, ttl_seconds: int=900) -> None:
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._items: dict[str, ReviewRecord] = {}
        self._by_idempotency: dict[str, str] = {}

    def put(self, record: ReviewRecord) -> ReviewRecord:
        with self._lock:
            self._purge_locked()
            if record.idempotency_key:
                existing_id = self._by_idempotency.get(record.idempotency_key)
                if existing_id and existing_id in self._items:
                    existing = self._items[existing_id]
                    if not existing.consumed and existing.expires_at > time.time():
                        return existing
            self._items[record.review_id] = record
            if record.idempotency_key:
                self._by_idempotency[record.idempotency_key] = record.review_id
            return record

    def get(self, review_id: str) -> ReviewRecord:
        with self._lock:
            self._purge_locked()
            rec = self._items.get(review_id)
            if rec is None:
                raise ReviewError(f"Unknown or expired review_id '{review_id}'. Submit SQL for review again.")
            return rec

    def approve(self, review_id: str) -> ReviewRecord:
        with self._lock:
            self._purge_locked()
            rec = self._items.get(review_id)
            if rec is None:
                raise ReviewError(f"Unknown or expired review_id '{review_id}'")
            if rec.verdict == 'deny':
                raise ReviewError('Cannot approve a denied review')
            if rec.consumed:
                raise ReviewError('Review already consumed')
            if rec.approval_token is None:
                rec.approval_token = 'a_' + secrets.token_urlsafe(18)
                rec.approved_at = time.time()
            return rec

    def mark_consumed(self, review_id: str) -> None:
        with self._lock:
            rec = self._items.get(review_id)
            if rec is not None:
                rec.consumed = True

    def claim_for_execution(self, review_id: str, *, approval_token: str | None) -> ReviewRecord:
        """Atomically validate and mark consumed before SQL runs (one-shot)."""
        with self._lock:
            self._purge_locked()
            rec = self._items.get(review_id)
            if rec is None:
                raise ReviewError(f"Unknown or expired review_id '{review_id}'. Submit SQL for review again.")
            if rec.verdict == 'deny':
                raise ReviewError('Review verdict is deny; cannot execute')
            if rec.consumed:
                raise ReviewError('This review_id was already claimed for execution once')
            if rec.approval_required:
                if not approval_token or approval_token != rec.approval_token:
                    raise ReviewError('Valid approval_token required. Call approve_review first.')
            rec.consumed = True
            return rec

    def _purge_locked(self) -> None:
        now = time.time()
        dead = [k for k, v in self._items.items() if v.expires_at <= now]
        for k in dead:
            rec = self._items.pop(k)
            if rec.idempotency_key and self._by_idempotency.get(rec.idempotency_key) == k:
                del self._by_idempotency[rec.idempotency_key]

def new_review_id() -> str:
    return 'r_' + secrets.token_urlsafe(12)

def build_review_record(
    *,
    connection_ref: str,
    resolved: ResolvedConnection,
    sql: str,
    decision: ReviewDecision,
    review_cfg: ReviewConfig,
    idempotency_key: str | None = None,
    explain_summary: dict[str, Any] | None = None,
    params: list[Any] | None = None,
) -> ReviewRecord:
    env = (resolved.environment or '').lower()
    approval_required = decision.verdict == 'needs_approval' or (decision.verdict == 'allow' and decision.sql_class == 'write' and (env in review_cfg.require_approval_for_environments))
    if decision.verdict == 'allow' and (not env in review_cfg.require_approval_for_environments):
        approval_required = False
    now = time.time()
    bound = copy.deepcopy(params) if params is not None else None
    return ReviewRecord(
        review_id=new_review_id(),
        connection_ref=connection_ref,
        sql=sql,
        fingerprint=sql_fingerprint(sql),
        sql_class=decision.sql_class,
        verdict=decision.verdict,
        reasons=decision.reasons,
        environment=resolved.environment,
        infra_id=resolved.infra_id,
        role=resolved.role,
        engine=resolved.engine,
        host=resolved.host,
        database=resolved.database,
        approval_required=approval_required,
        created_at=now,
        expires_at=now + review_cfg.ttl_seconds,
        idempotency_key=idempotency_key,
        explain_summary=explain_summary,
        params=bound,
        params_fp=params_fingerprint(bound),
    )
