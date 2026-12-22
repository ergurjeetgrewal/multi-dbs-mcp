"""Merge curated Admin policy overrides over YAML defaults."""

from __future__ import annotations

import copy
import re
from typing import Any

from db_mcp.auth.db import AuthDatabase
from db_mcp.config.loader import _load_policy_blocks, _resolve_config_path
from db_mcp.safety.guards import LimitsConfig, parse_limits
from db_mcp.safety.hardening import HardeningConfig, parse_hardening
from db_mcp.safety.policy import PolicyConfig, parse_policy
from db_mcp.safety.review import ReviewConfig, parse_review

_PROC_NAME_RE = re.compile(r"^[A-Za-z0-9_]+$")


def deep_merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in (overlay or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def load_yaml_policy_raw() -> tuple[dict[str, Any], str]:
    import yaml

    path = _resolve_config_path()
    if path.is_file():
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    else:
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    return raw, str(path)


def get_overrides_raw(auth_db: AuthDatabase | None = None) -> dict[str, Any]:
    db = auth_db or AuthDatabase()
    row = db.get_policy_overrides()
    if not row:
        return {}
    overrides = row.get("overrides") or {}
    return overrides if isinstance(overrides, dict) else {}


def merge_policy_raw(
    yaml_raw: dict[str, Any] | None = None,
    overrides: dict[str, Any] | None = None,
    *,
    auth_db: AuthDatabase | None = None,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    if yaml_raw is None:
        yaml_raw, path = load_yaml_policy_raw()
    else:
        path = ""
    if overrides is None:
        overrides = get_overrides_raw(auth_db)
    merged = deep_merge(yaml_raw, overrides)
    return merged, path, overrides


def load_effective_policy_blocks(
    *,
    auth_db: AuthDatabase | None = None,
) -> tuple[PolicyConfig, LimitsConfig, ReviewConfig, HardeningConfig, dict[str, Any], str, dict[str, Any]]:
    merged, path, overrides = merge_policy_raw(auth_db=auth_db)
    policy, limits_cfg, review_cfg, hardening_cfg, global_defaults = _load_policy_blocks(merged)
    return policy, limits_cfg, review_cfg, hardening_cfg, global_defaults, path, overrides


def validate_policy_overrides(overrides: dict[str, Any]) -> list[str]:
    """Return list of validation errors (empty = ok)."""
    errors: list[str] = []
    if not isinstance(overrides, dict):
        return ["overrides must be a mapping"]
    hardening = overrides.get("hardening")
    if hardening is not None and not isinstance(hardening, dict):
        errors.append("hardening must be a mapping")
    elif isinstance(hardening, dict):
        al = hardening.get("allowlists")
        if al is not None and not isinstance(al, dict):
            errors.append("hardening.allowlists must be a mapping")
        elif isinstance(al, dict) and "procedures" in al:
            procs = al.get("procedures")
            if not isinstance(procs, list):
                errors.append("hardening.allowlists.procedures must be a list")
            else:
                for i, name in enumerate(procs):
                    text = str(name).strip()
                    if not text:
                        errors.append(f"procedures[{i}] is empty")
                    elif not _PROC_NAME_RE.match(text):
                        errors.append(
                            f"procedures[{i}] '{text}' invalid (use letters, digits, underscore)"
                        )
        pr = hardening.get("procedures")
        if pr is not None and not isinstance(pr, dict):
            errors.append("hardening.procedures must be a mapping")
    policy = overrides.get("policy")
    if policy is not None and not isinstance(policy, dict):
        errors.append("policy must be a mapping")
    review = overrides.get("review")
    if review is not None and not isinstance(review, dict):
        errors.append("review must be a mapping")
    limits = overrides.get("limits")
    if limits is not None and not isinstance(limits, dict):
        errors.append("limits must be a mapping")
    return errors


def curated_overrides_from_form(form: dict[str, Any]) -> dict[str, Any]:
    """Build override dict from Admin form fields."""
    procs_raw = str(form.get("procedures") or "")
    procedures = []
    for line in procs_raw.replace(",", "\n").splitlines():
        name = line.strip().lower()
        if name and name not in procedures:
            procedures.append(name)

    def _bool(name: str, default: bool = False) -> bool:
        val = form.get(name)
        if val is None:
            return default
        if isinstance(val, bool):
            return val
        return str(val).lower() in ("1", "true", "on", "yes")

    def _int(name: str, default: int) -> int:
        raw = form.get(name)
        if raw is None or raw == "":
            return default
        return int(raw)

    def _float(name: str, default: float) -> float:
        raw = form.get(name)
        if raw is None or raw == "":
            return default
        return float(raw)

    # HTML checkboxes omit the key when unchecked — treat missing as False.
    out: dict[str, Any] = {
        "policy": {
            "allow_writes": _bool("allow_writes", False),
        },
        "review": {
            "allow_writes_via_approval": _bool("allow_writes_via_approval", False),
        },
        "limits": {
            "rate_limit_per_minute": _int("rate_limit_per_minute", 120),
            "explain_gate": {
                "max_total_cost": _float("max_total_cost", 50000),
                "max_estimated_rows": _int("max_estimated_rows", 500000),
            },
        },
        "hardening": {
            "allowlists": {
                "enabled": _bool("allowlists_enabled", False),
                "deny_unknown_procedures": _bool("deny_unknown_procedures", False),
                "procedures": procedures,
            },
            "procedures": {
                "require_scale_check": _bool("require_scale_check", False),
            },
        },
    }
    if form.get("max_rows") not in (None, ""):
        out["defaults"] = {"max_rows": _int("max_rows", 100)}
    return out


def normalize_curated_overrides(overrides: dict[str, Any]) -> dict[str, Any]:
    """Keep curated keys only."""
    return copy.deepcopy(overrides or {})


# Re-export parsers for callers that want typed blocks from a merged raw dict.
def parse_merged_blocks(merged: dict[str, Any]) -> tuple[PolicyConfig, LimitsConfig, ReviewConfig, HardeningConfig]:
    return (
        parse_policy(merged.get("policy") if isinstance(merged.get("policy"), dict) else {}),
        parse_limits(merged.get("limits") if isinstance(merged.get("limits"), dict) else {}),
        parse_review(merged.get("review") if isinstance(merged.get("review"), dict) else {}),
        parse_hardening(merged.get("hardening") if isinstance(merged.get("hardening"), dict) else {}),
    )
