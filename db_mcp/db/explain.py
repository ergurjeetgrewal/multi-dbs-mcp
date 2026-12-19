from __future__ import annotations
import json
import re
from dataclasses import dataclass
from typing import Any
from db_mcp.db.adapters import adapter_for
from db_mcp.safety.classify import classify_sql
from db_mcp.safety.guards import ExplainGateConfig, GuardDecision, statement_count
from db_mcp.models import ResolvedConnection
from db_mcp.safety.scrub import safe_error_message
from db_mcp.safety.sql_text import strip_leading_trivia, strip_sql_comments

@dataclass
class ExplainResult:
    ok: bool
    engine: str
    summary: dict[str, Any]
    raw_preview: str | None = None
    error: str | None = None

_EXPLAIN_ANALYZE_RE = re.compile(r'^\s*EXPLAIN\s+ANALYZE\b', re.I)

def _validate_explain_sql(sql: str) -> str | None:
    text = (sql or '').strip()
    if not text:
        return 'sql must be non-empty'
    if statement_count(text) > 1:
        return 'Multiple statements are not allowed for EXPLAIN'
    cleaned = strip_leading_trivia(strip_sql_comments(text))
    if _EXPLAIN_ANALYZE_RE.match(cleaned):
        return 'EXPLAIN ANALYZE is not allowed on the plan-only path'
    classification = classify_sql(text)
    if classification.sql_class in ('ddl', 'admin', 'write', 'unknown'):
        # Only allow read-class statements for automatic EXPLAIN wrapping.
        if classification.sql_class != 'read':
            return f"EXPLAIN refused for sql_class '{classification.sql_class}'"
    return None

def run_explain(resolved: ResolvedConnection, sql: str, *, timeout_ms: int) -> ExplainResult:
    engine = resolved.engine
    err = _validate_explain_sql(sql)
    if err:
        return ExplainResult(False, engine, {}, error=err)
    try:
        if engine == 'postgres':
            return _explain_postgres(resolved, sql, timeout_ms=timeout_ms)
        if engine == 'mysql':
            return _explain_mysql(resolved, sql, timeout_ms=timeout_ms)
        if engine == 'sqlserver':
            return ExplainResult(ok=True, engine=engine, summary={'note': 'SQL Server EXPLAIN gate is heuristic-only in Stage 03'}, raw_preview=None)
        return ExplainResult(False, engine, {}, error=f'unsupported engine {engine}')
    except Exception as exc:
        return ExplainResult(False, engine, {}, error=safe_error_message(exc, resolved.secret_values()))

def evaluate_explain_against_limits(explain: ExplainResult, gate: ExplainGateConfig) -> GuardDecision:
    if not explain.ok:
        return GuardDecision(False, 'EXPLAIN_FAILED', f"EXPLAIN gate failed: {explain.error or 'unknown error'}", {'summary': explain.summary})
    if explain.engine == 'postgres':
        cost = explain.summary.get('total_cost')
        if cost is not None and float(cost) > gate.max_total_cost:
            return GuardDecision(False, 'COST_DENIED', f'Postgres total_cost {cost} exceeds max_total_cost {gate.max_total_cost}', {'summary': explain.summary})
    if explain.engine == 'mysql':
        rows = explain.summary.get('estimated_rows')
        if rows is not None and int(rows) > gate.max_estimated_rows:
            return GuardDecision(False, 'COST_DENIED', f'MySQL estimated_rows {rows} exceeds max_estimated_rows {gate.max_estimated_rows}', {'summary': explain.summary})
    return GuardDecision(True, 'OK', 'explain within limits', {'summary': explain.summary})

def _parse_postgres_explain_cell(cell: Any) -> tuple[Any, float | None, int | None]:
    data: Any = cell
    if isinstance(cell, (bytes, bytearray)):
        cell = cell.decode('utf-8', errors='replace')
    if isinstance(cell, str):
        try:
            data = json.loads(cell)
        except json.JSONDecodeError:
            m = re.search('[\'\\"]Total Cost[\'\\"]\\s*:\\s*([0-9.]+)', cell)
            rows_m = re.search('[\'\\"]Plan Rows[\'\\"]\\s*:\\s*([0-9]+)', cell)
            return (cell, float(m.group(1)) if m else None, int(rows_m.group(1)) if rows_m else None)
    total_cost = None
    plan_rows = None
    plan = _postgres_root_plan(data)
    if isinstance(plan, dict):
        cost = plan.get('Total Cost', plan.get('total_cost'))
        if cost is not None:
            try:
                total_cost = float(cost)
            except (TypeError, ValueError):
                total_cost = None
        prow = plan.get('Plan Rows', plan.get('plan_rows'))
        if prow is not None:
            try:
                plan_rows = int(prow)
            except (TypeError, ValueError):
                plan_rows = None
    if total_cost is None:
        blob = json.dumps(data, default=str) if not isinstance(data, str) else data
        m = re.search('[\'\\"]Total Cost[\'\\"]\\s*:\\s*([0-9.]+)', blob)
        if m:
            total_cost = float(m.group(1))
    return (data, total_cost, plan_rows)

def _postgres_root_plan(data: Any) -> dict[str, Any] | None:
    if isinstance(data, list) and data:
        first = data[0]
        if isinstance(first, dict):
            plan = first.get('Plan', first.get('plan'))
            return plan if isinstance(plan, dict) else first
    if isinstance(data, dict):
        plan = data.get('Plan', data.get('plan'))
        return plan if isinstance(plan, dict) else data
    return None

def _explain_postgres(resolved: ResolvedConnection, sql: str, *, timeout_ms: int) -> ExplainResult:
    # Plan-only: never ANALYZE. SQL already validated as single-statement.
    plan_sql = f"EXPLAIN (FORMAT JSON) {sql.rstrip().rstrip(';')}"
    result = adapter_for(resolved).execute(resolved, plan_sql, timeout_ms=timeout_ms, max_rows=10, params=None)
    raw = ''
    total_cost = None
    plan_rows = None
    if result.rows:
        cell = result.rows[0][0]
        data, total_cost, plan_rows = _parse_postgres_explain_cell(cell)
        raw = data if isinstance(data, str) else json.dumps(data, default=str)
    summary: dict[str, Any] = {'total_cost': total_cost}
    if plan_rows is not None:
        summary['plan_rows'] = plan_rows
    return ExplainResult(ok=True, engine='postgres', summary=summary, raw_preview=raw[:2000] if raw else None)

def _explain_mysql(resolved: ResolvedConnection, sql: str, *, timeout_ms: int) -> ExplainResult:
    cleaned = strip_leading_trivia(strip_sql_comments(sql))
    if re.match(r'^\s*EXPLAIN\b', cleaned, re.I):
        # Caller already passed EXPLAIN … — do not wrap again; still refuse ANALYZE via validator.
        plan_sql = sql.rstrip().rstrip(';')
    else:
        plan_sql = f"EXPLAIN {sql.rstrip().rstrip(';')}"
    result = adapter_for(resolved).execute(resolved, plan_sql, timeout_ms=timeout_ms, max_rows=100, params=None)
    estimated = 0
    rows_idx = None
    if result.columns:
        for i, name in enumerate(result.columns):
            if str(name).lower() == 'rows':
                rows_idx = i
                break
    if rows_idx is not None:
        for row in result.rows:
            try:
                estimated += int(row[rows_idx] or 0)
            except Exception:
                pass
    preview = json.dumps({'columns': result.columns, 'rows': result.rows[:20]}, default=str)
    return ExplainResult(ok=True, engine='mysql', summary={'estimated_rows': estimated, 'explain_row_count': result.row_count}, raw_preview=preview[:2000])
