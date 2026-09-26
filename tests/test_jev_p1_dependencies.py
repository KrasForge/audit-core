"""Phase 1 Jev consumers, row 1.11: dependency bug families at the call site. (#3857)"""

from __future__ import annotations

import json
from pathlib import Path

from tests.test_jev_p1 import _decision_ids, _stub, _walk_ids, _write

# A local interface named like Aave's, and a real Chainlink read.
_SRC = """pragma solidity ^0.8.0;
interface ILendingPool { function deposit(address a, uint256 b) external; }
interface AggregatorV3Interface {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80);
}
contract Pool {
    ILendingPool public pool;
    AggregatorV3Interface public feed;
    function price() external view returns (int256 p) {
        (, p, , , ) = feed.latestRoundData();
    }
    function put(uint256 x) external { pool.deposit(address(this), x); }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _write(repo, "src/Pool.sol", _SRC)
    return repo


def _deps(repo: Path, out: Path | None, scope: dict | None = None):
    from audit_core.phases.p1_fingerprinting.dependency_scan import run_dependency_scan

    return run_dependency_scan(repo, scope or {}, {}, {}, output_dir=out, skip_tools=True)


def _answers(name, q, state):
    if name.endswith("::identity"):
        return 0.05 if name.startswith("Aave") else 0.95
    if "::" in name:
        return 0.9 if "Staleness" in name else 0.1
    return 0.1 if q["type"] == "noul" else None


def test_no_key_is_unchanged(tmp_path):
    from audit_core.models import jev_asdict

    deps = _deps(_repo(tmp_path), tmp_path / "audit-output" / "p1_fingerprinting")
    assert {d.name for d in deps} >= {"Aave", "Chainlink"}
    assert all("jev" not in jev_asdict(d) for d in deps)


def test_generic_interface_dependency_dropped_hazards_ranked_not_dropped(tmp_path):
    from audit_core.models import jev_asdict

    repo = _repo(tmp_path)
    root = tmp_path / "audit-output"
    keyless = {d.name: d for d in _deps(repo, tmp_path / "k" / "p1_fingerprinting")}
    with _stub(_answers):
        deps = {d.name: d for d in _deps(repo, root / "p1_fingerprinting")}
    assert "Aave" not in deps  # the #2821 false dependency
    cl = deps["Chainlink"]
    assert sorted(cl.bugFamilies) == sorted(keyless["Chainlink"].bugFamilies)  # none dropped
    stale = next(f for f in cl.bugFamilies if "Staleness" in f)
    assert cl.bugFamilies[-1] == stale  # the observed guard ranks last
    row = cl.jev["bugFamilies"][stale]
    assert row["guardObserved"] is True and row["heuristicValue"] == "applies"
    assert cl.jev["identity"]["src/Pool.sol"]["jevDecisionId"]
    assert set(_walk_ids([jev_asdict(d) for d in deps.values()])) <= _decision_ids(root)


def test_scope_named_dependency_is_never_dropped(tmp_path):
    repo = _repo(tmp_path)
    with _stub(_answers):
        deps = {d.name for d in _deps(repo, tmp_path / "o" / "p1_fingerprinting",
                                       {"dependencies": [{"name": "Aave"}]})}
    assert "Aave" in deps


_V3 = """pragma solidity ^0.8.0;
interface IUniswapV3Pool { function slot0() external view returns (uint160, int24); }
contract Oracle {
    IUniswapV3Pool public pool;
    function spot() external view returns (uint160 p) { (p, ) = pool.slot0(); }
}
"""


def test_integration_hazard_rows_carry_both_probabilities(tmp_path):
    from audit_core.phases.p1_fingerprinting.integration_version_packs import (
        run_integration_packs_scan,
    )

    repo = tmp_path / "repo"
    _write(repo, "src/Oracle.sol", _V3)
    root = tmp_path / "audit-output"
    keyless = run_integration_packs_scan(repo, {}, output_dir=tmp_path / "k" / "p1_fingerprinting")
    assert keyless["integrationHazards"]
    assert all("jev" not in r for r in keyless["integrationHazards"])
    with _stub(lambda n, q, s: 0.9 if n.endswith(".guard") else 0.8):
        out = run_integration_packs_scan(repo, {}, output_dir=root / "p1_fingerprinting")
    assert len(out["integrationHazards"]) == len(keyless["integrationHazards"])
    for r in out["integrationHazards"]:
        assert r["jev"]["identity"]["jevDecisionId"] and r["jev"]["guard"]["jevDecisionId"]
        assert r["jev"]["guardObserved"] is True
        assert r["jev"]["guard"]["heuristicValue"] == r["guardFound"]
    assert set(_walk_ids(out)) <= _decision_ids(root)
    json.dumps(out)
