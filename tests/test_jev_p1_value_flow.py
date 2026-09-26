"""Phase 1 Jev consumers, rows 1.9 and 1.10: the value-flow scan. (#3846, #3852)"""

from __future__ import annotations

from pathlib import Path

from audit_core import jev
from tests.test_jev_p1 import _decision_ids, _stub, _walk_ids, _write

_ROUTER = """pragma solidity ^0.8.0;
library LibAsset {
    function transferAsset(address token, address to, uint256 amount) internal {
        (bool ok, ) = token.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
        require(ok);
    }
}
contract Router {
    mapping(address => uint256) public routerBalances;
    function removeLiquidity(address token, uint256 amount, address to) external {
        routerBalances[msg.sender] -= amount;
        LibAsset.transferAsset(token, to, amount);
    }
    function swap(address token, uint256 amount, address to) external {
        uint256 out = amount * 997 / 1000;
        LibAsset.transferAsset(token, to, out);
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _write(repo, "src/Router.sol", _ROUTER)
    return repo


def _vf(repo: Path, out: Path | None):
    from audit_core.phases.p1_fingerprinting.value_flow_scan import run_value_flow_scan

    return run_value_flow_scan(repo, {}, {"ercsDetected": ["ERC-20"]}, {},
                               output_dir=out, skip_tools=True)


def _answers(name, q, state):
    if name == "noReturnTransfer":
        return 0.95   # the helper checks `ok`
    if name == "pausable":
        return 0.5    # unsure: stays unknown
    if name in ("feeOnTransfer", "rebasing", "blocklist"):
        return 0.05
    if name == "custodyRole":
        return "direct"
    if name == "roundingDirection":
        return "down"
    if name == "sandwich":
        return 0.9 if "swap" in str(state.get("function", "")) else 0.1
    if name == "protection":
        return "none"
    if name == "accountingModel":
        return "balance-tracking"
    return 0.1 if q["type"] == "noul" else None


def test_no_key_is_unchanged(tmp_path):
    d = _vf(_repo(tmp_path), tmp_path / "audit-output" / "p1_fingerprinting").to_dict()
    assert "jev" not in d
    rows = d["tokenCompatibilityMatrix"]
    assert rows and any(r["noReturnTransfer"]["status"] == "unknown" for r in rows)
    assert all("jev" not in r[k] for r in rows for k in ("feeOnTransfer", "pausable"))


def test_unknown_rows_answered_four_state_and_decided_rows_untouched(tmp_path):
    repo = _repo(tmp_path)
    root = tmp_path / "audit-output"
    before = _vf(repo, tmp_path / "k" / "p1_fingerprinting").to_dict()
    with _stub(_answers):
        d = _vf(repo, root / "p1_fingerprinting").to_dict()
    for b, a in zip(before["tokenCompatibilityMatrix"], d["tokenCompatibilityMatrix"],
                    strict=True):
        for dim in ("feeOnTransfer", "rebasing", "erc777Callback", "zeroDecimals",
                    "noReturnTransfer", "pausable", "blocklist"):
            assert a[dim]["status"] in ("safe", "unsafe", "notApplicable", "unknown")
            if b[dim]["status"] != "unknown":
                assert a[dim] == b[dim]  # decided rows are never re-asked
            elif "jev" in a[dim]:
                assert a[dim]["jev"]["status"]["heuristicValue"] == "unknown"
    row = next(r for r in d["tokenCompatibilityMatrix"] if r["function"] == "removeLiquidity")
    assert row["noReturnTransfer"]["status"] == "safe"
    assert row["noReturnTransfer"]["safe"] is True
    assert row["noReturnTransfer"]["jev"]["status"]["jevDecisionId"]
    assert row["pausable"]["status"] == "unknown"  # unsure stays unknown
    assert row["pausable"]["jev"]["status"]["jevProbability"] == 0.5
    assert set(_walk_ids(d)) <= _decision_ids(root)


def test_token_answer_thresholds():
    from audit_core.jev import JevAnswer
    from audit_core.models import TokenCompatibilityCheck
    from audit_core.phases.p1_fingerprinting.value_flow_jev import apply_token_answer

    def a(p):
        return JevAnswer("x", "noul", p, p, {}, None, "m", "d", "JEV-0000000000aa")

    for p, want in ((0.9, "safe"), (0.1, "unsafe"), (0.5, "unknown")):
        c = TokenCompatibilityCheck()
        apply_token_answer(c, a(p))
        assert c.status == want and c.safe is (want == "safe")
        assert c.jev["status"]["jevDecisionId"] == "JEV-0000000000aa"
    decided = TokenCompatibilityCheck(safe=False, status="unsafe")
    apply_token_answer(decided, a(0.99))
    assert decided.status == "unsafe" and not decided.jev


def test_custody_rounding_mev_and_accounting(tmp_path):
    repo = _repo(tmp_path)
    root = tmp_path / "audit-output"
    heur = _vf(repo, tmp_path / "k" / "p1_fingerprinting").to_dict()
    with _stub(_answers):
        d = _vf(repo, root / "p1_fingerprinting").to_dict()
    fns = d["jev"]["functions"]
    row = fns["src/Router.sol#swap"]
    assert row["custodyRole"]["value"] == "direct" and "heuristicValue" in row["custodyRole"]
    assert row["roundingDirection"]["value"] == "down"
    assert row["mev"]["sandwich"]["value"] is True
    assert "swap (src/Router.sol)" in d["mevExposure"]["sandwichTargets"]
    # a heuristic sandwich keyword is never removed by the model alone
    assert set(heur["mevExposure"]["sandwichTargets"]) <= set(d["mevExposure"]["sandwichTargets"])
    if heur["mevExposure"]["slippageProtection"] == "NOT DETECTED: review needed":
        assert "NOT DETECTED" not in d["mevExposure"]["slippageProtection"]
    assert d["jev"]["accountingModel"]["heuristicValue"] == heur["accountingModel"]
    assert set(_walk_ids(d)) <= _decision_ids(root)


def test_mev_answers_are_the_shared_4_6_decision(tmp_path):
    from audit_core import jev_questions as jq

    repo = _repo(tmp_path)
    root = tmp_path / "audit-output"
    with _stub(_answers):
        d = _vf(repo, root / "p1_fingerprinting").to_dict()
        with jev.session(root, phase="p4") as s4:
            st, qs = jq.mev_request(repo, "src/Router.sol", "swap")
            p4 = s4.ask(st, qs, consumer="p4#mev").answers["sandwich"].decisionId
    assert d["jev"]["functions"]["src/Router.sol#swap"]["mev"]["sandwich"]["jevDecisionId"] == p4
