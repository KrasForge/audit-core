"""Phase-2 Jev consumers over boundaries and assumptions: 2.3 to 2.7 (#3714).

Same shape as ``test_jev_p2.py``: the no-key run is the heuristic one, and a
stubbed answer fills the field beside the heuristic value with a decision id
that resolves.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport
from tests.test_jev_p2 import _decisions, _no_jev_keys, _p2, _validate_clean

# ── 2.3: boundary → risk cluster with polarity (#3743) ─────────────────────

_GUARDED = """pragma solidity ^0.8.0;
contract Pool {
    function withdraw(uint a) external nonReentrant { payable(msg.sender).call{value: a}(""); }
}
"""


def _ba_inputs(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Pool.sol").write_text(_GUARDED)
    tm = {"trustBoundaries": [{
        "name": "Privileged role to configuration",
        "crossingData": "cross-contract callback; nonReentrant on withdraw",
        "validation": "Actor: owner", "riskLevel": "high"}]}
    actors = {"actors": [{"name": "owner", "powers": ["withdraw (src/Pool.sol)"]}]}
    return repo, tm, actors


def _ba_answer(name, q, state):
    body = json.dumps(state)
    if "Cross-contract reentrancy" in q["instructions"]:
        return 0.1 if "nonReentrant" in body else 0.9
    if "Access control bypass" in q["instructions"]:
        return 0.7
    return 0.2


def test_boundary_analysis_no_key_is_the_heuristic_run(tmp_path):
    from audit_core.phases.p2_threat_modeling.boundary_analysis import run_boundary_analysis

    repo, tm, actors = _ba_inputs(tmp_path)
    out = run_boundary_analysis(repo, tm, actors, {}, {}, tm,
                                output_dir=_p2(tmp_path)).to_dict()
    _no_jev_keys(out)
    assert any("Cross-contract reentrancy" in c["name"] for c in out["riskClusters"])


def test_boundary_analysis_present_guard_does_not_fire_its_absence(tmp_path):
    from audit_core.phases.p2_threat_modeling.boundary_analysis import run_boundary_analysis

    repo, tm, actors = _ba_inputs(tmp_path)
    stub = StubTransport(_ba_answer)
    with jev.override_transport(stub):
        out = run_boundary_analysis(repo, tm, actors, {}, {}, tm,
                                    output_dir=_p2(tmp_path)).to_dict()
    assert len(stub.calls) == 1  # one request per boundary, all patterns in it
    assert "nonReentrant" in json.dumps(stub.calls[0]["state"]["crossingFunctions"])
    assert not any("Cross-contract reentrancy" in c["name"] for c in out["riskClusters"])
    rej = {r["cluster"]: r for r in out["jevSuppressed"]["riskClusters"]}
    assert rej["Cross-contract reentrancy"]["heuristicValue"] is True
    assert rej["Cross-contract reentrancy"]["jevDecisionId"] in _decisions(tmp_path)
    ac = next(c for c in out["riskClusters"] if "Access control bypass" in c["name"])
    assert ac["jev"]["match"]["jevDecisionId"] in _decisions(tmp_path)
    _validate_clean(tmp_path, out)
