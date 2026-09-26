"""2.14 / 2.15: review-queue priority from one Score per entry point (#3792, #3798)."""

from __future__ import annotations

from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.phases.p2_threat_modeling.review_planning import run_review_planning
from tests.test_jev_p2 import _decisions, _no_jev_keys, _p2, _validate_clean

_VAULT = """pragma solidity ^0.8.0;
contract Vault {
    function previewDeposit(uint256 a) external view returns (uint256) { return a; }
    function deposit(uint256 a) external returns (uint256) { total += a; return a; }
    function setLabel(string calldata s) external { label = s; }
}
"""

_SURFACE = {"attackSurface": [{"target": "previewDeposit"}, {"target": "setLabel"},
                              {"target": "deposit"}],
            "testCoverage": {"untestedCriticalPaths": ["setLabel"]}}
_FP = {"category": "vault", "structuralFingerprints": [
    {"functionBoundaries": [{"name": "", "selector": "1feeab12"}]}]}


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(_VAULT)
    return repo


def _run(tmp_path):
    return run_review_planning(_repo(tmp_path), _FP, {}, _SURFACE, {},
                               output_dir=_p2(tmp_path), skip_tools=True).to_dict()


def _answer(name, q, state):
    body = state.get("function", "")
    if " view " in body:
        return 0
    return 3 if "deposit" in body else 1


def test_no_key_is_the_keyword_queue(tmp_path):
    out = _run(tmp_path)
    _no_jev_keys(out)
    by = {e["entryPoint"]: e["priority"] for e in out["reviewQueue"]}
    assert by["previewDeposit"] == 2 and by["deposit"] == 1 and by["0x1feeab12"] == 3


def test_score_orders_the_queue_and_keeps_the_boost_stack(tmp_path):
    stub = StubTransport(_answer)
    with jev.override_transport(stub):
        out = _run(tmp_path)
    queue = out["reviewQueue"]
    by = {e["entryPoint"]: e for e in queue}
    assert queue[0]["entryPoint"] == "deposit"
    # #2552: the preview is not queued high above threshold.
    assert by["previewDeposit"]["priority"] == 3
    assert by["previewDeposit"]["jev"]["priority"]["heuristicValue"] == 2
    # #3221: a selector-only entry has no body, is not asked, keeps its tier.
    assert by["0x1feeab12"]["priority"] == 3 and "jev" not in by["0x1feeab12"]
    # 2.15: the untested driver rides in the same request's state.
    label = next(c["state"] for c in stub.calls if c["state"].get("name") == "setLabel")
    assert label["drivers"]["untested"] is True
    ids = _decisions(tmp_path)
    assert all(e["jev"]["priority"]["jevDecisionId"] in ids for e in queue if "jev" in e)
    _validate_clean(tmp_path, out)
