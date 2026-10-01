"""Phase 1 consumers of the typed-decision model (#3713): value flow.

Rows 1.9 (the token-compatibility rows the pass left ``unknown``) and 1.10
(custody role, rounding direction, MEV vectors, accounting model), all in
``value_flow_scan``. Stub transport and fixtures: ``tests/jev_p1_stub.py``.
"""

from __future__ import annotations

import pytest

from tests.jev_p1_stub import (  # noqa: F401 - fixtures are used by name
    _clean,
    _decision_ids,
    _has_jev,
    _p1,
    _write,
    keyed,
    keyless,
)

_HELPER_VAULT = {
    "src/Pool.sol": (
        "pragma solidity ^0.8.0;\n"
        "library LibAsset {\n"
        "  function transferAsset(address t, address to, uint256 a) internal {\n"
        "    (bool ok, ) = t.call(abi.encodeWithSelector(0xa9059cbb, to, a)); require(ok);\n"
        "  }\n"
        "}\n"
        "contract Pool {\n"
        "  mapping(address => uint256) public balances;\n"
        "  uint256 public totalShares;\n"
        "  function addLiquidity(address token, uint256 amount) external {\n"
        "    LibAsset.transferAsset(token, address(this), amount);\n"
        "    balances[msg.sender] += amount;\n"
        "    totalShares += amount / 3;\n"
        "  }\n"
        "  function swap(address tokenIn, uint256 amountIn, uint256 minOut) external {\n"
        "    balances[msg.sender] += amountIn;\n"
        "  }\n"
        "}\n"),
}

_DIMS = ("feeOnTransfer", "rebasing", "erc777Callback", "zeroDecimals",
         "noReturnTransfer", "pausable", "blocklist")


def _vf(tmp_path, repo, fingerprint=None):
    from audit_core.phases.p1_fingerprinting.value_flow_scan import run_value_flow_scan

    return run_value_flow_scan(repo, {}, fingerprint or {}, {}, output_dir=_p1(tmp_path),
                               skip_tools=True).to_dict()


def _row(vf: dict, fn: str) -> dict:
    return next(e for e in vf["tokenCompatibilityMatrix"] if e["function"] == fn)


@pytest.mark.usefixtures("keyless")
def test_value_flow_keyless_is_unchanged(tmp_path):
    vf = _vf(tmp_path, _write(tmp_path / "repo", _HELPER_VAULT))
    assert not _has_jev(vf)
    row = _row(vf, "addLiquidity")
    assert row["noReturnTransfer"]["status"] == "unknown"


# ── 1.9 token-compatibility unknown rows (#3846) ────────────────────────────


def test_1_9_only_unknown_rows_are_asked_and_four_states_hold(tmp_path, monkeypatch):
    from audit_core.phases.p1_fingerprinting import value_flow_scan

    probs = {"noReturnTransfer": 0.9, "pausable": 0.1, "blocklist": 0.5}
    stub = keyed(monkeypatch, lambda name, q, state: probs.get(name)
                 if name in _DIMS else None)
    repo = _write(tmp_path / "repo", _HELPER_VAULT)
    vf = _vf(tmp_path, repo)
    row = _row(vf, "addLiquidity")
    # The keyless verdicts of every row, to check decided rows are untouched.
    monkeypatch.delenv("TYPESAFE_API_KEY")
    base = value_flow_scan.run_value_flow_scan(repo, {}, {}, {}, output_dir=None,
                                               skip_tools=True).to_dict()
    base_row = _row(base, "addLiquidity")
    asked = [c for c in stub.calls if set(c[1]) & set(_DIMS)]
    assert asked, "the unknown rows were asked about"
    for c in asked:
        for d in set(c[1]) & set(_DIMS):
            assert base_row[d]["status"] == "unknown"
    # The helper the value leaves through is in the state.
    assert "LibAsset.transferAsset" in asked[0][0]["helpers"]
    assert row["noReturnTransfer"]["status"] == "safe" and row["noReturnTransfer"]["safe"]
    assert row["pausable"]["status"] == "unsafe" and not row["pausable"]["safe"]
    assert row["blocklist"]["status"] == "unknown"
    assert row["noReturnTransfer"]["jev"]["heuristicValue"] == "unknown"
    assert row["noReturnTransfer"]["jev"]["decisionId"] in _decision_ids(tmp_path / "out")
    # Decided rows are byte-identical; statuses stay in the four values.
    for d in _DIMS:
        if base_row[d]["status"] != "unknown":
            assert row[d] == base_row[d]
        assert row[d]["status"] in {"safe", "unsafe", "notApplicable", "unknown"}


# ── 1.10 custody, rounding, MEV, accounting (#3852) ─────────────────────────


def _roles_rule(sandwich: dict[str, float], frontrun: dict[str, float],
                acct: tuple[str, float] = ("balance-tracking", 0.9)):
    def rule(name, q, state):
        fn = state.get("name") if isinstance(state, dict) else None
        if name == "custodyRole":
            return ("direct", 0.9)
        if name == "rounding":
            return ("down", 0.9)
        if name == "mev.sandwich":
            return sandwich.get(fn, 0.05)
        if name == "mev.frontrun":
            return frontrun.get(fn, 0.05)
        if name.startswith("mev."):
            return 0.05
        if name == "accountingModel":
            return acct
        return 0.5 if name in _DIMS else None
    return rule


def test_1_10_answers_land_beside_the_heuristic(tmp_path, monkeypatch):
    keyed(monkeypatch, _roles_rule({"swap": 0.9, "addLiquidity": 0.1}, {"swap": 0.9}))
    vf = _vf(tmp_path, _write(tmp_path / "repo", _HELPER_VAULT))
    fns = vf["jev"]["functions"]
    ids = _decision_ids(tmp_path / "out")
    for key in ("src/Pool.sol:addLiquidity", "src/Pool.sol:swap"):
        assert fns[key]["custodyRole"]["answer"] == "direct"
        assert fns[key]["custodyRole"]["decisionId"] in ids
        assert "heuristicValue" in fns[key]["custodyRole"]
    # A confident vector flags the function; nothing is removed from a list.
    assert "swap (src/Pool.sol)" in vf["mevExposure"]["frontrunTargets"]
    assert "addLiquidity (src/Pool.sol)" in vf["mevExposure"]["sandwichTargets"]
    # Every sandwich target has an answered vector, so the placeholder goes.
    assert "NOT DETECTED" not in vf["mevExposure"]["slippageProtection"]
    assert vf["jev"]["slippageProtection"]["heuristicValue"] == "NOT DETECTED: review needed"
    # A filled rounding direction is not clobbered.
    assert vf["roundingStrategy"]["direction"] == "default (Solidity truncation)"
    assert vf["accountingModel"] == "balance-tracking"
    assert vf["jev"]["accountingModel"]["heuristicValue"] == "share-based"


def test_1_10_unsure_answers_flag_nothing(tmp_path, monkeypatch):
    keyed(monkeypatch, _roles_rule({"swap": 0.5}, {"swap": 0.5}, ("debt-tracking", 0.4)))
    vf = _vf(tmp_path, _write(tmp_path / "repo", _HELPER_VAULT))
    assert vf["mevExposure"]["frontrunTargets"] == []
    assert vf["mevExposure"]["slippageProtection"] == "NOT DETECTED: review needed"
    assert vf["accountingModel"] == "share-based"
