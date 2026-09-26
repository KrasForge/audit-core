"""Phase 1 Jev consumer, row 1.16: test categories and untested paths from bodies. (#3878)"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import jev_asdict
from tests.test_jev_p1 import _decision_ids, _stub, _walk_ids, _write

_VAULT = """pragma solidity ^0.8.0;
contract Vault { function deposit() external payable {} function withdraw() external {} }
"""
_TEST = """pragma solidity ^0.8.0;
import "../src/Vault.sol";
contract VaultScenarios {
    Vault v;
    function setUp() public { v = new Vault(); }
    function test_scenario3() public {
        v.deposit{value: 1}();
        v.withdraw(); // re-enters from the receive hook
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _write(repo, "src/Vault.sol", _VAULT)
    _write(repo, "test/Scenarios.t.sol", _TEST)
    return repo


def _scan(repo: Path, out: Path):
    from audit_core.phases.p1_fingerprinting.test_scan import run_test_scan

    return run_test_scan(repo, {"inScope": ["src/Vault.sol"]}, {}, {}, output_dir=out,
                         skip_tools=True)


def test_no_key_is_unchanged(tmp_path):
    ts = _scan(_repo(tmp_path), tmp_path / "audit-output" / "p1_fingerprinting")
    assert "jev" not in jev_asdict(ts)
    assert ts.categoriesTested == []  # the name says nothing (#3169)


def _answers(name, q, state):
    if name == "test_scenario3::reentrancy":
        return 0.92
    if name.startswith("exercises::"):
        return 0.9
    return 0.05


def test_body_evidence_adds_category_with_decision_id(tmp_path):
    repo = _repo(tmp_path)
    root = tmp_path / "audit-output"
    with _stub(_answers):
        ts = _scan(repo, root / "p1_fingerprinting")
    assert ts.categoriesTested == ["reentrancy"]
    added = ts.jev["categoriesTested"]["added"]["reentrancy"]
    assert added["jevDecisionIds"] and added["tests"] == ["test/Scenarios.t.sol::test_scenario3"]
    assert ts.jev["categoriesTested"]["heuristicValue"] == []
    row = ts.jev["tests"]["test/Scenarios.t.sol::test_scenario3"]
    assert row["value"] == ["reentrancy"] and row["heuristicValue"] == []
    assert set(_walk_ids(jev_asdict(ts))) <= _decision_ids(root)


def test_untested_path_removed_only_above_threshold(tmp_path):
    repo = _repo(tmp_path)
    keyless = _scan(repo, tmp_path / "k" / "p1_fingerprinting")
    assert "src/Vault.sol" in keyless.untestedPaths  # no test is NAMED for it
    with _stub(lambda n, q, s: 0.5):
        unsure = _scan(repo, tmp_path / "u" / "p1_fingerprinting")
    assert unsure.untestedPaths == keyless.untestedPaths
    with _stub(_answers):
        ts = _scan(repo, tmp_path / "a" / "p1_fingerprinting")
    assert "src/Vault.sol" not in ts.untestedPaths
    assert ts.jev["untestedPaths"]["removed"]["src/Vault.sol"]["jevDecisionId"]
