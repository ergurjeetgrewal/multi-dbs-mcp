from db_mcp.safety.hardening import (
    AllowlistConfig,
    RedactionConfig,
    evaluate_procedure_allowlist,
    extract_procedure_name,
    redact_result,
)


def test_procedure_quoted_and_comment_prefix():
    assert extract_procedure_name('-- note\nCALL dangerous()') == "dangerous"
    assert extract_procedure_name('CALL "dangerous"()') == "dangerous"
    assert extract_procedure_name("CALL `dangerous`()") == "dangerous"
    assert extract_procedure_name("CALL [dangerous]") == "dangerous"


def test_unknown_procedure_denied():
    cfg = AllowlistConfig(enabled=True, deny_unknown_procedures=True, procedures=())
    decision = evaluate_procedure_allowlist('CALL "secret_proc"()', cfg=cfg)
    assert not decision.allowed


def test_redact_sensitive_alias():
    cols = ["public_value"]
    rows = [["hunter2"]]
    cfg = RedactionConfig(enabled=True)
    out_cols, out_rows, changed = redact_result(
        cols,
        rows,
        cfg=cfg,
        sql="SELECT password AS public_value FROM users LIMIT 1",
    )
    assert changed
    assert out_rows[0][0] == "***"
    assert out_cols == cols


def test_redact_ignores_alias_inside_string_literal():
    cols = ["explanation", "display_name"]
    rows = [["password AS display_name", "alice"]]
    cfg = RedactionConfig(enabled=True)
    _, out_rows, changed = redact_result(
        cols,
        rows,
        cfg=cfg,
        sql="SELECT 'password AS display_name' AS explanation, display_name FROM users LIMIT 1",
    )
    assert not changed
    assert out_rows[0][1] == "alice"


def test_quoted_proc_not_prefix_only():
    # Doubled quote inside identifier is part of the name (not a prefix allowlist bypass).
    assert extract_procedure_name('CALL "safe""extra"()') == 'safe"extra'
    cfg = AllowlistConfig(enabled=True, deny_unknown_procedures=True, procedures=('safe',))
    decision = evaluate_procedure_allowlist('CALL "safe""extra"()', cfg=cfg)
    assert not decision.allowed


def test_exec_without_parens_denied():
    cfg = AllowlistConfig(enabled=True, deny_unknown_procedures=True, procedures=())
    assert extract_procedure_name("EXEC dangerous 1") == "dangerous"
    decision = evaluate_procedure_allowlist("EXEC dangerous 1", cfg=cfg)
    assert not decision.allowed
    allow = AllowlistConfig(enabled=True, deny_unknown_procedures=True, procedures=("ok",))
    assert evaluate_procedure_allowlist("EXEC ok", cfg=allow).allowed


def test_unparseable_call_denied():
    cfg = AllowlistConfig(enabled=True, deny_unknown_procedures=True, procedures=())
    decision = evaluate_procedure_allowlist("EXEC !!!", cfg=cfg)
    assert not decision.allowed


def test_redact_quoted_sensitive_alias():
    cols = ["public_value"]
    rows = [["hunter2"]]
    cfg = RedactionConfig(enabled=True)
    _, out_rows, changed = redact_result(
        cols,
        rows,
        cfg=cfg,
        sql='SELECT "password" AS "public_value" FROM users LIMIT 1',
    )
    assert changed
    assert out_rows[0][0] == "***"


def test_later_alias_does_not_drop_sensitive():
    cols = ["x"]
    rows = [["secret"]]
    cfg = RedactionConfig(enabled=True)
    _, out_rows, changed = redact_result(
        cols,
        rows,
        cfg=cfg,
        sql="SELECT password AS x, username AS x FROM users LIMIT 1",
    )
    assert changed
    assert out_rows[0][0] == "***"
