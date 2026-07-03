"""Detector test: unchecked integer math (#52)."""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.checks.unchecked_math import DETECTOR
from audit_core.solana.detectors import DetectorContext

BAD = "pub fn f() { vault.balance = vault.balance + amount; }"
GOOD = "pub fn f() { vault.balance = vault.balance.checked_add(amount).unwrap(); }"


def _ctx(text: str, program_dir: Path | None = None) -> DetectorContext:
    return DetectorContext.from_sources(program_dir or Path("."), [("lib.rs", text)])


def test_flags_unchecked_amount_math():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "unchecked-math"
    assert findings[0].severity == "medium"


def test_quiet_on_checked_math():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_downgraded_when_overflow_checks_enabled(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.rs").write_text(BAD)
    (tmp_path / "Cargo.toml").write_text("[profile.release]\noverflow-checks = true\n")
    ctx = DetectorContext.from_sources(tmp_path, [("src/lib.rs", BAD)])
    findings = DETECTOR.run(ctx)
    assert len(findings) == 1
    assert findings[0].severity == "low"
    assert "overflow-checks enabled" in findings[0].message
