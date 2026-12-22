"""Focused tests for query sessions, policy overrides, and procedure gating."""

from __future__ import annotations

from pathlib import Path

import pytest

from db_mcp.auth.db import AuthDatabase
from db_mcp.auth.settings import AuthSettingsLocal
from db_mcp.config.policy_overrides import (
    curated_overrides_from_form,
    deep_merge,
    validate_policy_overrides,
)
from db_mcp.safety.hardening import (
    AllowlistConfig,
    evaluate_procedure_allowlist,
    extract_procedure_name,
    parse_hardening,
)
from db_mcp.service.sessions import SessionError, SessionRegistry


@pytest.fixture()
def auth_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AuthDatabase:
    monkeypatch.setenv("DB_MCP_HOME", str(tmp_path))
    (tmp_path / "data").mkdir(parents=True, exist_ok=True)
    settings = AuthSettingsLocal(
        sqlite_path=str(tmp_path / "data" / "control.sqlite"),
        infra_source="db",
        creds_key="test-key-not-for-prod-use!!!!",
    )
    db = AuthDatabase(settings)
    db.migrate_control_db()
    return db


def test_extract_procedure_name() -> None:
    assert extract_procedure_name("CALL usp_foo(1)") == "usp_foo"
    assert extract_procedure_name("EXEC dbo.usp_bar") == "usp_bar"
    assert extract_procedure_name("SELECT 1") is None


def test_allowlist_deny_unknown() -> None:
    cfg = AllowlistConfig(enabled=True, deny_unknown_procedures=True, procedures=("usp_ok",))
    denied = evaluate_procedure_allowlist("CALL usp_nope()", cfg=cfg)
    assert denied.allowed is False
    assert denied.code == "ALLOWLIST_DENIED"
    allowed = evaluate_procedure_allowlist("CALL usp_ok()", cfg=cfg)
    assert allowed.allowed is True


def test_multi_client_sessions(auth_db: AuthDatabase) -> None:
    reg = SessionRegistry(auth_db)
    a = reg.start(label="A", client_key="agent-a")
    b = reg.start(label="B", client_key="agent-b")
    assert a["ok"] and b["ok"]
    assert a["session_id"] != b["session_id"]

    with pytest.raises(SessionError) as exc:
        reg.start(client_key="agent-a")
    assert exc.value.code == "SESSION_ALREADY_OPEN"

    sid = a["session_id"]
    assert reg.resolve_attach(session_id=sid) == sid
    assert reg.resolve_attach(client_key="agent-a") == sid
    assert reg.resolve_attach(client_key="agent-b") == b["session_id"]

    run_id = reg.record_run(
        sid,
        action="execute_sql",
        ok=True,
        infra_id="demo",
        sql_class="read",
        fingerprint="abc123",
        duration_ms=42,
        row_count=1,
        sql_text="SELECT 1",
    )
    assert run_id

    closed = reg.end(sid)
    assert closed["ok"]
    assert closed["session"]["status"] == "closed"
    assert closed["session"]["run_count"] == 1
    assert closed["session"]["total_duration_ms"] == 42


def test_policy_override_validation_and_merge() -> None:
    bad = {"hardening": {"allowlists": {"procedures": ["bad-name!"]}}}
    assert validate_policy_overrides(bad)
    good = curated_overrides_from_form(
        {
            "allowlists_enabled": "on",
            "deny_unknown_procedures": "on",
            "procedures": "usp_one\nusp_two",
            "require_scale_check": "on",
            "allow_writes_via_approval": "on",
            "rate_limit_per_minute": "60",
            "max_total_cost": "1000",
            "max_estimated_rows": "100",
        }
    )
    assert validate_policy_overrides(good) == []
    assert good["hardening"]["allowlists"]["procedures"] == ["usp_one", "usp_two"]
    merged = deep_merge({"hardening": {"allowlists": {"procedures": []}}}, good)
    assert "usp_one" in merged["hardening"]["allowlists"]["procedures"]


def test_policy_overrides_persist(auth_db: AuthDatabase) -> None:
    auth_db.upsert_policy_overrides(
        {
            "hardening": {
                "allowlists": {
                    "enabled": True,
                    "deny_unknown_procedures": True,
                    "procedures": ["usp_demo"],
                }
            }
        }
    )
    row = auth_db.get_policy_overrides()
    assert row is not None
    assert row["overrides"]["hardening"]["allowlists"]["procedures"] == ["usp_demo"]
    hardening = parse_hardening(
        deep_merge({}, row["overrides"]).get("hardening")
        if False
        else row["overrides"].get("hardening")
    )
    assert "usp_demo" in hardening.allowlists.procedures
