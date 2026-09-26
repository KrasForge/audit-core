"""Phase 1 Jev consumer, row 1.14: the attack-surface top five ordered by Score. (#3870)"""

from __future__ import annotations

from pathlib import Path

from tests.test_jev_p1 import _decision_ids, _stub, _walk_ids, _write

# Big.sol is large and harmless; Small.sol is short and moves value.
_BIG = "pragma solidity ^0.8.0;\ncontract Big {\n    uint256 x;\n" + "".join(
    f"    function view{i}() external view returns (uint256) {{ return x + {i}; }}\n"
    for i in range(70)) + "}\n"
_SMALL = """pragma solidity ^0.8.0;
interface IERC20 { function transfer(address, uint256) external returns (bool); }
contract Small {
    IERC20 token;
    function drain(address to) external { token.transfer(to, 1); }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _write(repo, "src/Big.sol", _BIG)
    _write(repo, "src/Small.sol", _SMALL)
    return repo


def _fq(repo: Path, out: Path, actors: dict | None = None, vf: dict | None = None):
    from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
        run_fingerprinting_questions,
    )

    return run_fingerprinting_questions(repo, {}, {}, actors or {}, vf or {}, output_dir=out)


def _top(d: dict) -> list[dict]:
    return [e for e in d["attackSurface"] if e["rationale"].endswith("external calls")]


def test_no_key_is_unchanged(tmp_path):
    d = _fq(_repo(tmp_path), tmp_path / "audit-output" / "p1_fingerprinting").to_dict()
    assert all("jev" not in e for e in d["attackSurface"])
    assert [e["target"] for e in _top(d)][0] == "src/Big.sol"


def test_score_orders_top_five_with_heuristic_and_decision_id(tmp_path):
    repo = _repo(tmp_path)
    root = tmp_path / "audit-output"
    keyless = _fq(repo, tmp_path / "k" / "p1_fingerprinting").to_dict()
    seen_facts = []

    def ans(name, q, state):
        seen_facts.append(state.get("facts"))
        return 4 if name.startswith("drain") else 0

    actors = {"jev": {"access": {"src/Small.sol#drain": {"jevProbability": 0.9}}}}
    with _stub(ans):
        d = _fq(repo, root / "p1_fingerprinting", actors).to_dict()
    top = _top(d)
    assert [e["target"] for e in top][0] == "src/Small.sol"
    assert sorted(e["target"] for e in top) == sorted(e["target"] for e in _top(keyless))
    assert len(d["attackSurface"]) == len(keyless["attackSurface"])
    for e in top:
        pr = e["jev"]["priority"]
        assert pr["jevDecisionId"] and isinstance(pr["heuristicValue"], int)
    assert {"drain": {"unprivilegedReach": 0.9}} in seen_facts
    assert set(_walk_ids(d)) <= _decision_ids(root)
