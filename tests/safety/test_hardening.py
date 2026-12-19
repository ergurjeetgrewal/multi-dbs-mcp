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
