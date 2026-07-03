"""Detector test: integer overflow (#122)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.checks.integer_overflow import DETECTOR
from audit_core.cosmwasm.detectors import DetectorContext

BAD = "fn credit(balance: u128, amount: u128) -> u128 { balance + amount }"
GOOD = "fn credit(balance: Uint128, amount: Uint128) -> StdResult<Uint128> { balance.checked_add(amount) }"


def _ctx(text: str, contract_dir: Path | None = None) -> DetectorContext:
    return DetectorContext.from_sources(contract_dir or Path("."), [("contract.rs", text)])


def test_flags_unchecked_amount_math():
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    assert findings[0].category == "integer-overflow"
    assert findings[0].severity == "medium"


def test_quiet_on_checked_math():
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_downgraded_when_overflow_checks_enabled(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "contract.rs").write_text(BAD)
    (tmp_path / "Cargo.toml").write_text("[profile.release]\noverflow-checks = true\n")
    ctx = DetectorContext.from_sources(tmp_path, [("src/contract.rs", BAD)])
    findings = DETECTOR.run(ctx)
    assert len(findings) == 1
    assert findings[0].severity == "low"
