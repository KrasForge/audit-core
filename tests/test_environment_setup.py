"""Tests for Phase 1.1 — Environment Setup."""

from __future__ import annotations

from pathlib import Path

from audit_core.models import Environment
from audit_core.phases.p1_fingerprinting.environment_setup import (
    detect_framework,
    run_environment_setup,
)


def test_detect_foundry(tmp_path: Path) -> None:
    (tmp_path / "foundry.toml").write_text("")
    assert detect_framework(tmp_path, "") == "foundry"


def test_detect_hardhat(tmp_path: Path) -> None:
    (tmp_path / "hardhat.config.ts").write_text("")
    assert detect_framework(tmp_path, "") == "hardhat"


def test_detect_mixed(tmp_path: Path) -> None:
    (tmp_path / "foundry.toml").write_text("")
    (tmp_path / "hardhat.config.js").write_text("")
    assert detect_framework(tmp_path, "") == "mixed"


def test_detect_unknown_falls_back_to_scope(tmp_path: Path) -> None:
    assert detect_framework(tmp_path, "foundry") == "foundry"


def test_detect_unknown(tmp_path: Path) -> None:
    assert detect_framework(tmp_path, "") == "unknown"


def test_environment_to_dict() -> None:
    env = Environment(framework="foundry", buildSuccess=True)
    d = env.to_dict()
    assert d["framework"] == "foundry"
    assert d["buildSuccess"] is True
    assert isinstance(d["optimizer"], dict)


def test_unknown_framework_returns_early(tmp_path: Path) -> None:
    env = run_environment_setup(tmp_path, {}, {})
    assert env.framework == "unknown"
    assert "Could not detect" in env.notes


def test_foundry_test_sums_all_suites(tmp_path: Path, monkeypatch) -> None:
    # forge prints one "N passed; M failed; K skipped" line per suite. Counts
    # must be summed across suites, not taken from the first (regression: a
    # single re.search captured only suite A and undercounted).
    from types import SimpleNamespace

    from audit_core.phases.p1_fingerprinting import environment_setup as es

    multi_suite = (
        "Ran 2 tests for test/A.t.sol:ATest\n"
        "Suite result: ok. 2 passed; 0 failed; 0 skipped; finished in 1ms\n"
        "Ran 4 tests for test/B.t.sol:BTest\n"
        "Suite result: FAILED. 3 passed; 1 failed; 0 skipped; finished in 2ms\n"
    )
    monkeypatch.setattr(
        es, "run", lambda *a, **k: SimpleNamespace(stdout=multi_suite, stderr=""),
    )
    env = Environment()
    es._foundry_test(env, tmp_path)
    assert env.testResults.passed == 5
    assert env.testResults.failed == 1
    assert env.testResults.skipped == 0
