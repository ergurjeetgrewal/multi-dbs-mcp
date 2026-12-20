from __future__ import annotations
import logging
import time
from typing import Any
from db_mcp.auth.db import AuthDatabase
from db_mcp.auth.request_context import current_request_meta
from db_mcp.db.adapters import adapter_for
from db_mcp.safety.classify import classify_sql
from db_mcp.config import ConfigError, load_config
from db_mcp.db.explain import evaluate_explain_against_limits, run_explain
from db_mcp.safety.guards import LimitsConfig, RateLimiter, apply_max_rows_ceiling, apply_timeout_ceiling, evaluate_shape_guards, should_run_explain_gate
from db_mcp.safety.hardening import CircuitBreaker, HardeningConfig, evaluate_procedure_allowlist, redact_result
from db_mcp.models import Infra, ResolvedConnection
from db_mcp.safety.policy import PolicyConfig, enforce_resolve_ro_server, evaluate_execute_policy
from db_mcp.resolve.refs import ConnectionRefStore
from db_mcp.resolve import lookup_catalog_targets, resolve_infra
from db_mcp.safety.review import ReviewConfig, ReviewError, ReviewStore, build_review_record, params_fingerprint, review_sql, sql_fingerprint
from db_mcp.safety.scrub import safe_error_message
logger = logging.getLogger('db_mcp')

def _params_match(reviewed: list[Any] | None, provided: list[Any] | None) -> bool:
    return params_fingerprint(reviewed) == params_fingerprint(provided)

class DatabaseService:

    def __init__(self, infras: dict[str, Infra] | None=None, refs: ConnectionRefStore | None=None, policy: PolicyConfig | None=None, limits: LimitsConfig | None=None, review: ReviewConfig | None=None, hardening: HardeningConfig | None=None, reviews: ReviewStore | None=None, auth_db: AuthDatabase | None=None) -> None:
        if any((x is None for x in (infras, policy, limits, review, hardening))):
            app = load_config()
            self._infras = infras if infras is not None else app.infras
            self._policy = policy if policy is not None else app.policy
            self._limits = limits if limits is not None else app.limits
            self._review = review if review is not None else app.review
            self._hardening = hardening if hardening is not None else app.hardening
        else:
            self._infras = infras
            self._policy = policy
            self._limits = limits
            self._review = review
            self._hardening = hardening
        self._refs = refs or ConnectionRefStore()
        self._rate = RateLimiter()
        self._reviews = reviews or ReviewStore(ttl_seconds=self._review.ttl_seconds)
        self._auth_db = auth_db
        self._circuit = CircuitBreaker()

    def _get_auth_db(self) -> AuthDatabase:
        if self._auth_db is None:
            self._auth_db = AuthDatabase()
        return self._auth_db

    @property
    def infras(self) -> dict[str, Infra]:
        return self._infras

    @property
    def policy(self) -> PolicyConfig:
        return self._policy

    @property
    def limits(self) -> LimitsConfig:
        return self._limits

    @property
    def review(self) -> ReviewConfig:
        return self._review

    @property
    def hardening(self) -> HardeningConfig:
        return self._hardening

    def list_engines(self) -> dict[str, Any]:
        return {'engines': [{'id': 'mysql', 'name': 'MySQL', 'status': 'supported'}, {'id': 'postgres', 'name': 'PostgreSQL', 'status': 'supported'}, {'id': 'sqlserver', 'name': 'Microsoft SQL Server', 'status': 'supported'}]}

    def list_infras(self) -> dict[str, Any]:
        items = [i.public_dict() for i in sorted(self._infras.values(), key=lambda x: x.id)]
        return {'infras': items, 'count': len(items), 'policy': self._policy.public_dict(), 'limits': self._limits.public_dict(), 'review': self._review.public_dict(), 'hardening': self._hardening.public_dict()}

    def get_infra(self, infra_id: str) -> dict[str, Any]:
        return {'infra': self._require_infra(infra_id).public_dict(), 'policy': self._policy.public_dict(), 'limits': self._limits.public_dict(), 'review': self._review.public_dict(), 'hardening': self._hardening.public_dict()}

    def search_audit(self, *, fingerprint: str | None=None, infra_id: str | None=None, limit: int=50) -> dict[str, Any]:
        if not self._hardening.audit.enabled:
            return {'ok': False, 'error': {'code': 'AUDIT_DISABLED', 'message': 'hardening.audit.enabled is false'}}
        try:
            events = self._get_auth_db().search_audit(
                fingerprint=fingerprint,
                infra_id=infra_id,
                limit=limit,
            )
        except Exception as exc:
            return {'ok': False, 'error': {'code': 'AUDIT_SEARCH_FAILED', 'message': safe_error_message(exc)}}
        return {'ok': True, 'count': len(events), 'events': events}

    def classify_sql(self, sql: str) -> dict[str, Any]:
        result = classify_sql(sql)
        return {'ok': True, 'sql_class': result.sql_class, 'statements': list(result.statements), 'reason': result.reason}

    def resolve_connection(self, infra_id: str, *, target_id: str | int | None=None, use_ro_server: bool=True, database: str | None=None) -> dict[str, Any]:
        infra = self._require_infra(infra_id)
        try:
            effective_ro = enforce_resolve_ro_server(infra, use_ro_server=use_ro_server, policy=self._policy)
            resolved = resolve_infra(infra, target_id=target_id, use_ro_server=effective_ro, database_override=database)
            ref = self._refs.put(resolved)
            logger.info('resolved infra_id=%s ref=%s host=%s database=%s target_id=%s role=%s ro=%s', infra_id, ref, resolved.host, resolved.database, resolved.target_id, resolved.role, resolved.used_ro_server)
            return {'ok': True, **resolved.public_dict(connection_ref=ref)}
        except ConfigError as exc:
            return {'ok': False, 'infra_id': infra_id, 'error': {'code': 'RESOLVE_FAILED', 'message': str(exc)}}
        except Exception as exc:
            secrets = (infra.password,) if infra.password else ()
            return {'ok': False, 'infra_id': infra_id, 'error': {'code': 'RESOLVE_FAILED', 'message': safe_error_message(exc, secrets)}}

    def lookup_targets(self, infra_id: str, *, query: str | None=None, target_id: str | int | None=None, limit: int=25) -> dict[str, Any]:
        infra = self._require_infra(infra_id)
        if infra.resolver != 'catalog':
            return {'ok': False, 'error': {'code': 'NOT_CATALOG', 'message': f"Infra '{infra_id}' is direct; lookup_targets is for catalog infras"}}
        try:
            data = lookup_catalog_targets(infra, query=query, target_id=target_id, limit=limit)
            return {'ok': True, **data}
        except Exception as exc:
            secrets = (infra.password,) if infra.password else ()
            return {'ok': False, 'infra_id': infra_id, 'error': {'code': 'LOOKUP_FAILED', 'message': safe_error_message(exc, secrets)}}

    def ping_connection(self, connection_ref: str, *, timeout_ms: int | None=None) -> dict[str, Any]:
        try:
            resolved = self._refs.get(connection_ref)
        except ConfigError as exc:
            return {'ok': False, 'connection_ref': connection_ref, 'error': {'code': 'INVALID_REF', 'message': str(exc)}}
        timeout = self._resolve_timeout(resolved, timeout_ms)
        started = time.perf_counter()
        try:
            adapter_for(resolved).ping(resolved, timeout_ms=timeout)
            duration_ms = int((time.perf_counter() - started) * 1000)
            return {'ok': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'duration_ms': duration_ms}
        except Exception as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            return {'ok': False, 'connection_ref': connection_ref, **{k: v for k, v in resolved.public_dict().items() if k != 'connection_ref'}, 'duration_ms': duration_ms, 'error': {'code': 'PING_FAILED', 'message': safe_error_message(exc, resolved.secret_values())}}

    def explain_sql(self, connection_ref: str, sql: str, *, timeout_ms: int | None=None) -> dict[str, Any]:
        try:
            resolved = self._refs.get(connection_ref)
        except ConfigError as exc:
            return {'ok': False, 'connection_ref': connection_ref, 'error': {'code': 'INVALID_REF', 'message': str(exc)}}
        if not sql or not sql.strip():
            return {'ok': False, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': 'unknown', 'error': {'code': 'INVALID_SQL', 'message': 'sql must be non-empty'}}
        sql_text = sql.strip()
        classification = classify_sql(sql_text, resolved.engine)
        applied = {'timeout_ms': self._resolve_timeout(resolved, timeout_ms)}
        decision = evaluate_execute_policy(sql_class=classification.sql_class, infra_role=resolved.role, policy=self._policy)
        if not decision.allowed:
            return {'ok': False, 'denied': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'statement_classes': list(classification.statements), 'applied_limits': applied, 'error': {'code': decision.code, 'message': f'explain_sql: {decision.message}'}}
        allow = evaluate_procedure_allowlist(sql_text, cfg=self._hardening.allowlists)
        if not allow.allowed:
            return {'ok': False, 'denied': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'error': {'code': allow.code, 'message': allow.message}, 'procedure': allow.procedure}
        shape = evaluate_shape_guards(sql_text, sql_class=classification.sql_class, limits=self._limits, engine=resolved.engine)
        if not shape.allowed:
            return {'ok': False, 'denied': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'statement_classes': list(classification.statements), 'applied_limits': applied, 'error': {'code': shape.code, 'message': shape.message}, 'limits': shape.details}
        timeout = self._resolve_timeout(resolved, timeout_ms)
        expl = run_explain(resolved, sql_text, timeout_ms=timeout)
        return {'ok': expl.ok, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'explain': {'engine': expl.engine, 'summary': expl.summary, 'raw_preview': expl.raw_preview, 'error': expl.error}}

    def execute_sql(self, connection_ref: str, sql: str, *, timeout_ms: int | None=None, max_rows: int | None=None, params: list[Any] | None=None) -> dict[str, Any]:
        try:
            resolved = self._refs.get(connection_ref)
        except ConfigError as exc:
            return {'ok': False, 'connection_ref': connection_ref, 'error': {'code': 'INVALID_REF', 'message': str(exc)}}
        if not sql or not sql.strip():
            return {'ok': False, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': 'unknown', 'error': {'code': 'INVALID_SQL', 'message': 'sql must be non-empty'}}
        sql_text = sql.strip()
        classification = classify_sql(sql_text, resolved.engine)
        fingerprint = sql_fingerprint(sql_text)
        rate_key = f'infra:{resolved.infra_id}'
        timeout = self._resolve_timeout(resolved, timeout_ms)
        rows_cap = self._resolve_max_rows(resolved, max_rows)
        applied = {'timeout_ms': timeout, 'max_rows': rows_cap}
        circuit_ok, circuit_msg = self._circuit.check(self._hardening.circuit_breaker)
        if not circuit_ok:
            self._audit_event(action='execute_sql', ok=False, connection_ref=connection_ref, resolved=resolved, sql_class=classification.sql_class, fingerprint=fingerprint, duration_ms=0, error_code='CIRCUIT_OPEN', sql_text=sql_text, sql_params=params)
            return {'ok': False, 'denied': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'error': {'code': 'CIRCUIT_OPEN', 'message': circuit_msg}}
        decision = evaluate_execute_policy(sql_class=classification.sql_class, infra_role=resolved.role, policy=self._policy)
        # Review gate wins over allow_writes: when require_review_for_writes, never execute writes on the fast path.
        if classification.sql_class == 'write' and self._review.enabled and self._review.require_review_for_writes:
            logger.warning('review required ref=%s infra=%s class=write (require_review_for_writes)', connection_ref, resolved.infra_id)
            message = 'Writes require review: submit_sql_for_review → (approve_review if needed) → execute_approved_sql'
            if not decision.allowed:
                message = f'{decision.message}. {message}'
            self._audit_event(action='execute_sql', ok=False, connection_ref=connection_ref, resolved=resolved, sql_class=classification.sql_class, fingerprint=fingerprint, duration_ms=0, error_code='REVIEW_REQUIRED', sql_text=sql_text, sql_params=params)
            return {'ok': False, 'denied': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'statement_classes': list(classification.statements), 'applied_limits': applied, 'rate': self._rate.snapshot(rate_key, per_minute=self._limits.rate_limit_per_minute), 'error': {'code': 'REVIEW_REQUIRED', 'message': message}}
        if not decision.allowed:
            logger.warning('policy denied ref=%s infra=%s class=%s role=%s', connection_ref, resolved.infra_id, classification.sql_class, resolved.role)
            self._audit_event(action='execute_sql', ok=False, connection_ref=connection_ref, resolved=resolved, sql_class=classification.sql_class, fingerprint=fingerprint, duration_ms=0, error_code=decision.code, sql_text=sql_text, sql_params=params)
            return {'ok': False, 'denied': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'statement_classes': list(classification.statements), 'applied_limits': applied, 'rate': self._rate.snapshot(rate_key, per_minute=self._limits.rate_limit_per_minute), 'error': {'code': decision.code, 'message': decision.message}}
        allow = evaluate_procedure_allowlist(sql_text, cfg=self._hardening.allowlists)
        if not allow.allowed:
            self._audit_event(action='execute_sql', ok=False, connection_ref=connection_ref, resolved=resolved, sql_class=classification.sql_class, fingerprint=fingerprint, duration_ms=0, error_code=allow.code, sql_text=sql_text, sql_params=params)
            return {'ok': False, 'denied': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'error': {'code': allow.code, 'message': allow.message}, 'procedure': allow.procedure}
        shape = evaluate_shape_guards(sql_text, sql_class=classification.sql_class, limits=self._limits, engine=resolved.engine)
        if not shape.allowed:
            self._audit_event(action='execute_sql', ok=False, connection_ref=connection_ref, resolved=resolved, sql_class=classification.sql_class, fingerprint=fingerprint, duration_ms=0, error_code=shape.code, sql_text=sql_text, sql_params=params)
            return {'ok': False, 'denied': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'statement_classes': list(classification.statements), 'applied_limits': applied, 'rate': self._rate.snapshot(rate_key, per_minute=self._limits.rate_limit_per_minute), 'error': {'code': shape.code, 'message': shape.message}, 'limits': shape.details}
        rate = self._rate.check(rate_key, per_minute=self._limits.rate_limit_per_minute)
        if not rate.allowed:
            self._audit_event(action='execute_sql', ok=False, connection_ref=connection_ref, resolved=resolved, sql_class=classification.sql_class, fingerprint=fingerprint, duration_ms=0, error_code=rate.code, sql_text=sql_text, sql_params=params)
            return {'ok': False, 'denied': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'applied_limits': applied, 'rate': rate.details, 'error': {'code': rate.code, 'message': rate.message}, 'limits': rate.details}
        if should_run_explain_gate(sql_text, sql_class=classification.sql_class, limits=self._limits):
            expl = run_explain(resolved, sql_text, timeout_ms=timeout)
            cost_decision = evaluate_explain_against_limits(expl, self._limits.explain_gate)
            if not cost_decision.allowed:
                self._audit_event(action='execute_sql', ok=False, connection_ref=connection_ref, resolved=resolved, sql_class=classification.sql_class, fingerprint=fingerprint, duration_ms=0, error_code=cost_decision.code, sql_text=sql_text, sql_params=params)
                return {'ok': False, 'denied': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'applied_limits': applied, 'rate': rate.details, 'error': {'code': cost_decision.code, 'message': cost_decision.message}, 'explain': {'summary': expl.summary, 'raw_preview': expl.raw_preview, 'error': expl.error}}
        started = time.perf_counter()
        try:
            result = adapter_for(resolved).execute(resolved, sql_text, timeout_ms=timeout, max_rows=rows_cap, params=params)
            duration_ms = int((time.perf_counter() - started) * 1000)
            cols, rows, redacted = redact_result(result.columns, result.rows, cfg=self._hardening.redaction, sql=sql_text)
            self._circuit.record_success(self._hardening.circuit_breaker)
            self._audit_event(action='execute_sql', ok=True, connection_ref=connection_ref, resolved=resolved, sql_class=classification.sql_class, fingerprint=fingerprint, duration_ms=duration_ms, row_count=result.row_count, sql_text=sql_text, sql_params=params)
            logger.info('execute ok ref=%s infra=%s db=%s class=%s rows=%s duration_ms=%s', connection_ref, resolved.infra_id, resolved.database, classification.sql_class, result.row_count, duration_ms)
            out: dict[str, Any] = {'ok': True, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'statement_classes': list(classification.statements), 'columns': cols, 'rows': rows, 'row_count': result.row_count, 'truncated': result.truncated, 'redacted': redacted, 'duration_ms': duration_ms, 'applied_limits': applied, 'rate': rate.details, 'fingerprint': fingerprint}
            if result.rows_affected is not None:
                out['rows_affected'] = result.rows_affected
            return out
        except Exception as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            self._circuit.record_failure(self._hardening.circuit_breaker)
            self._audit_event(action='execute_sql', ok=False, connection_ref=connection_ref, resolved=resolved, sql_class=classification.sql_class, fingerprint=fingerprint, duration_ms=duration_ms, error_code='QUERY_FAILED', sql_text=sql_text, sql_params=params)
            return {'ok': False, 'connection_ref': connection_ref, **resolved.public_dict(), 'sql_class': classification.sql_class, 'duration_ms': duration_ms, 'applied_limits': applied, 'rate': rate.details, 'fingerprint': fingerprint, 'error': {'code': 'QUERY_FAILED', 'message': safe_error_message(exc, resolved.secret_values())}}

    def submit_sql_for_review(self, connection_ref: str, sql: str, *, idempotency_key: str | None=None, run_explain: bool=False, timeout_ms: int | None=None, params: list[Any] | None=None) -> dict[str, Any]:
        if not self._review.enabled:
            return {'ok': False, 'error': {'code': 'REVIEW_DISABLED', 'message': 'review.enabled is false in config'}}
        try:
            resolved = self._refs.get(connection_ref)
        except ConfigError as exc:
            return {'ok': False, 'connection_ref': connection_ref, 'error': {'code': 'INVALID_REF', 'message': str(exc)}}
        if not sql or not sql.strip():
            return {'ok': False, 'connection_ref': connection_ref, 'error': {'code': 'INVALID_SQL', 'message': 'sql must be non-empty'}}
        sql_text = sql.strip()
        decision = review_sql(sql_text, environment=resolved.environment, review_cfg=self._review, engine=resolved.engine)
        explain_summary = None
        if run_explain and decision.verdict != 'deny':
            timeout = self._resolve_timeout(resolved, timeout_ms)
            expl = run_explain(resolved, sql_text, timeout_ms=timeout)
            explain_summary = expl.summary if expl.ok else {'error': expl.error}
        record = build_review_record(connection_ref=connection_ref, resolved=resolved, sql=sql_text, decision=decision, review_cfg=self._review, idempotency_key=idempotency_key, explain_summary=explain_summary, params=params)
        stored = self._reviews.put(record)
        logger.info('review created id=%s verdict=%s class=%s infra=%s env=%s', stored.review_id, stored.verdict, stored.sql_class, stored.infra_id, stored.environment)
        return {'ok': True, 'denied': stored.verdict == 'deny', **stored.public_dict(), 'approval_message': stored.approval_message(), 'next_step': 'denied' if stored.verdict == 'deny' else 'approve_review' if stored.approval_required else 'execute_approved_sql'}

    def get_review(self, review_id: str) -> dict[str, Any]:
        if not self._review.enabled:
            return {'ok': False, 'error': {'code': 'REVIEW_DISABLED', 'message': 'review.enabled is false in config'}}
        try:
            rec = self._reviews.get(review_id)
        except ReviewError as exc:
            return {'ok': False, 'review_id': review_id, 'error': {'code': 'INVALID_REVIEW', 'message': str(exc)}}
        return {'ok': True, **rec.public_dict(), 'approval_message': rec.approval_message()}

    def approve_review(self, review_id: str) -> dict[str, Any]:
        if not self._review.enabled:
            return {'ok': False, 'error': {'code': 'REVIEW_DISABLED', 'message': 'review.enabled is false in config'}}
        try:
            rec = self._reviews.approve(review_id)
        except ReviewError as exc:
            return {'ok': False, 'review_id': review_id, 'error': {'code': 'APPROVE_FAILED', 'message': str(exc)}}
        return {'ok': True, 'review_id': rec.review_id, 'approval_token': rec.approval_token, 'verdict': rec.verdict, 'approval_required': rec.approval_required, 'sql_preview': rec.public_dict()['sql_preview'], 'message': 'Approved. Call execute_approved_sql with review_id and approval_token.'}

    def execute_approved_sql(self, review_id: str, *, approval_token: str | None=None, timeout_ms: int | None=None, max_rows: int | None=None, params: list[Any] | None=None) -> dict[str, Any]:
        if not self._review.enabled:
            return {'ok': False, 'error': {'code': 'REVIEW_DISABLED', 'message': 'review.enabled is false in config'}}
        try:
            preview = self._reviews.get(review_id)
        except ReviewError as exc:
            return {'ok': False, 'review_id': review_id, 'error': {'code': 'INVALID_REVIEW', 'message': str(exc)}}
        if params is not None and not _params_match(preview.params, params):
            return {'ok': False, 'denied': True, 'review_id': review_id, 'error': {'code': 'PARAMS_MISMATCH', 'message': 'params must match the values bound at submit_sql_for_review (one-shot approved params)'}}
        try:
            resolved = self._refs.get(preview.connection_ref)
        except ConfigError as exc:
            return {'ok': False, 'review_id': review_id, 'error': {'code': 'INVALID_REF', 'message': str(exc)}}
        if preview.sql_class == 'write' and resolved.role != 'write':
            return {'ok': False, 'denied': True, 'review_id': review_id, **resolved.public_dict(), 'sql_class': preview.sql_class, 'error': {'code': 'POLICY_DENIED', 'message': f'Approved write still requires infra role=write (got role={resolved.role})'}}
        if preview.sql_class == 'write' and (not (self._policy.allow_writes or self._review.allow_writes_via_approval)):
            return {'ok': False, 'denied': True, 'review_id': review_id, 'error': {'code': 'POLICY_DENIED', 'message': 'Writes blocked: allow_writes and allow_writes_via_approval are false'}}
        circuit_ok, circuit_msg = self._circuit.check(self._hardening.circuit_breaker)
        if not circuit_ok:
            return {'ok': False, 'denied': True, 'review_id': review_id, 'error': {'code': 'CIRCUIT_OPEN', 'message': circuit_msg}}
        allow = evaluate_procedure_allowlist(preview.sql, cfg=self._hardening.allowlists)
        if not allow.allowed:
            return {'ok': False, 'denied': True, 'review_id': review_id, 'error': {'code': allow.code, 'message': allow.message}, 'procedure': allow.procedure}
        rate_key = f'infra:{resolved.infra_id}'
        timeout = self._resolve_timeout(resolved, timeout_ms)
        rows_cap = self._resolve_max_rows(resolved, max_rows)
        applied = {'timeout_ms': timeout, 'max_rows': rows_cap}
        shape = evaluate_shape_guards(preview.sql, sql_class=preview.sql_class, limits=self._limits, engine=resolved.engine)
        if not shape.allowed:
            return {'ok': False, 'denied': True, 'review_id': review_id, **resolved.public_dict(), 'sql_class': preview.sql_class, 'applied_limits': applied, 'error': {'code': shape.code, 'message': shape.message}, 'limits': shape.details}
        rate = self._rate.check(rate_key, per_minute=self._limits.rate_limit_per_minute)
        if not rate.allowed:
            return {'ok': False, 'denied': True, 'review_id': review_id, **resolved.public_dict(), 'sql_class': preview.sql_class, 'applied_limits': applied, 'rate': rate.details, 'error': {'code': rate.code, 'message': rate.message}}
        try:
            rec = self._reviews.claim_for_execution(review_id, approval_token=approval_token)
        except ReviewError as exc:
            msg = str(exc)
            code = 'INVALID_REVIEW'
            low = msg.lower()
            if 'already executed' in low or 'already claimed' in low:
                code = 'REVIEW_CONSUMED'
            elif 'approval_token' in low:
                code = 'APPROVAL_REQUIRED'
            elif 'deny' in low:
                code = 'REVIEW_DENIED'
            return {'ok': False, 'denied': True, 'review_id': review_id, 'error': {'code': code, 'message': msg}}
        bound_params = rec.params if rec.params is not None else params
        started = time.perf_counter()
        try:
            result = adapter_for(resolved).execute(resolved, rec.sql, timeout_ms=timeout, max_rows=rows_cap, params=bound_params)
            duration_ms = int((time.perf_counter() - started) * 1000)
            cols, rows, redacted = redact_result(result.columns, result.rows, cfg=self._hardening.redaction, sql=rec.sql)
            self._circuit.record_success(self._hardening.circuit_breaker)
            self._audit_event(action='execute_approved_sql', ok=True, connection_ref=rec.connection_ref, resolved=resolved, sql_class=rec.sql_class, fingerprint=rec.fingerprint, duration_ms=duration_ms, row_count=result.row_count, review_id=review_id, sql_text=rec.sql, sql_params=bound_params)
            logger.info('execute_approved ok review=%s infra=%s class=%s rows=%s duration_ms=%s', review_id, resolved.infra_id, rec.sql_class, result.row_count, duration_ms)
            out: dict[str, Any] = {'ok': True, 'review_id': review_id, 'connection_ref': rec.connection_ref, **resolved.public_dict(), 'sql_class': rec.sql_class, 'columns': cols, 'rows': rows, 'row_count': result.row_count, 'truncated': result.truncated, 'redacted': redacted, 'duration_ms': duration_ms, 'applied_limits': applied, 'rate': rate.details, 'fingerprint': rec.fingerprint}
            if result.rows_affected is not None:
                out['rows_affected'] = result.rows_affected
            return out
        except Exception as exc:
            duration_ms = int((time.perf_counter() - started) * 1000)
            self._circuit.record_failure(self._hardening.circuit_breaker)
            self._audit_event(action='execute_approved_sql', ok=False, connection_ref=rec.connection_ref, resolved=resolved, sql_class=rec.sql_class, fingerprint=rec.fingerprint, duration_ms=duration_ms, review_id=review_id, error_code='QUERY_FAILED', sql_text=rec.sql, sql_params=bound_params)
            return {'ok': False, 'review_id': review_id, 'connection_ref': rec.connection_ref, **resolved.public_dict(), 'sql_class': rec.sql_class, 'duration_ms': duration_ms, 'applied_limits': applied, 'error': {'code': 'QUERY_FAILED', 'message': safe_error_message(exc, resolved.secret_values())}}

    def _audit_event(self, *, action: str, ok: bool, connection_ref: str, resolved: ResolvedConnection, sql_class: str, fingerprint: str, duration_ms: int, row_count: int | None=None, review_id: str | None=None, error_code: str | None=None, sql_text: str | None=None, sql_params: list[Any] | None=None) -> None:
        if not self._hardening.audit.enabled:
            return
        meta = current_request_meta()
        try:
            self._get_auth_db().insert_audit_event({
                'user_id': None,
                'user_email': 'user',
                'action': action,
                'ok': ok,
                'connection_ref': connection_ref,
                'infra_id': resolved.infra_id,
                'environment': resolved.environment,
                'role': resolved.role,
                'engine': resolved.engine,
                'host': resolved.host,
                'database_name': resolved.database,
                'sql_class': sql_class,
                'fingerprint': fingerprint,
                'duration_ms': duration_ms,
                'row_count': row_count,
                'review_id': review_id,
                'error_code': error_code,
                'sql_text': sql_text,
                'sql_params': sql_params,
                'client_ip': meta.client_ip if meta else None,
                'user_agent': meta.user_agent if meta else None,
            })
        except Exception as exc:
            logger.warning('audit insert failed action=%s: %s', action, exc)

    def _require_infra(self, infra_id: str) -> Infra:
        infra = self._infras.get(infra_id)
        if infra is None:
            known = ', '.join(sorted(self._infras)) or '(none)'
            raise ConfigError(f"Unknown infra_id '{infra_id}'. Known: {known}")
        return infra

    def _resolve_timeout(self, resolved: ResolvedConnection, timeout_ms: int | None) -> int:
        requested = resolved.limits.timeout_ms if timeout_ms is None else int(timeout_ms)
        return apply_timeout_ceiling(requested, limits=self._limits, environment=resolved.environment, infra_default=resolved.limits.timeout_ms)

    def _resolve_max_rows(self, resolved: ResolvedConnection, max_rows: int | None) -> int:
        return apply_max_rows_ceiling(max_rows, limits=self._limits, environment=resolved.environment, infra_default=resolved.limits.max_rows, server_ceiling=resolved.limits.server_max_rows)
