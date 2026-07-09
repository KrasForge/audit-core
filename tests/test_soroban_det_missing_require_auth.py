"""Detector test: missing require_auth authorization (#684)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.missing_require_auth import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["missing-require-auth"]["bad"]
GOOD = GOLDEN["missing-require-auth"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_state_change_without_auth() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "missing-require-auth"
    assert f.severity == "high"
    assert f.context == "withdraw"


def test_quiet_when_require_auth_present() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_read_only_function_not_flagged() -> None:
    ro = """
#[contractimpl]
impl Token {
    pub fn balance(env: Env, who: Address) -> i128 {
        env.storage().persistent().get(&who).unwrap_or(0)
    }
}
"""
    assert DETECTOR.run(_ctx(ro)) == []


def test_detect_command_lists_detector(tmp_path, monkeypatch) -> None:
    import json
    import sys

    from audit_core.cli import main

    prog = tmp_path / "program"
    (prog / "src").mkdir(parents=True)
    (prog / "src" / "lib.rs").write_text(BAD)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "soroban-detect", str(prog), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "soroban" / "findings.json").read_text())
    assert data["counts"]["high"] >= 1
    assert "soroban.missing-require-auth" in data["detectorsRun"]
