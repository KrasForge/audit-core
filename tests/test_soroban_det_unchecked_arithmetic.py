"""Detector test: unchecked integer arithmetic (#684)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.unchecked_arithmetic import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["unchecked-arithmetic"]["bad"]
GOOD = GOLDEN["unchecked-arithmetic"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_raw_subtraction() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert findings
    f = findings[0]
    assert f.category == "unchecked-arithmetic"
    assert f.severity == "medium"
    assert f.confidence == 0.5


def test_quiet_on_checked_math() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_downgraded_when_overflow_checks_enabled(tmp_path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.rs").write_text(BAD)
    (tmp_path / "Cargo.toml").write_text(
        "[package]\nname = \"c\"\n\n[profile.release]\noverflow-checks = true\n"
    )
    ctx = DetectorContext.from_sources(tmp_path, [("src/lib.rs", BAD)])
    findings = DETECTOR.run(ctx)
    assert findings
    assert all(f.severity == "low" for f in findings)
