"""Jev 3.2: rule-category activation from the shared protocol-category Nouls (#3740)."""

from __future__ import annotations

from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.models import StaticAnalysis
from audit_core.phases.p3_automated_triage.custom_pattern_matching import (
    run_custom_pattern_matching,
    select_rule_categories,
)

VAULT = """pragma solidity ^0.8.20;
contract Vault {
    function deposit(uint256 a) external returns (uint256) { return a; }
    function redeem(uint256 s) external returns (uint256) { return s; }
    function totalAssets() external view returns (uint256) { return 0; }
}
"""
FP = {"category": "amm-dex, lending-cdp"}


def _run(tmp_path: Path, fp: dict):
    repo = tmp_path / "target"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(VAULT)
    out = tmp_path / "target-audit-output" / "p3_automated_triage"
    out.mkdir(parents=True)
    return run_custom_pattern_matching(repo, fp, {}, {}, output_dir=out, skip_tools=True)


def test_no_key_selection_and_artifact_unchanged(tmp_path):
    sa = _run(tmp_path, FP)
    assert "ruleCategoryDecision" not in sa.to_dict()
    assert sorted(sa.customRuleSets) == sorted(
        a["category"] for a in select_rule_categories(FP, {}, {}))
    assert StaticAnalysis().to_dict().keys() == {
        k for k in StaticAnalysis.__dataclass_fields__ if k != "ruleCategoryDecision"}


def test_bucket_probabilities_route_the_categories():
    heur = {a["category"] for a in select_rule_categories(FP, {}, {})}
    model = {a["category"] for a in select_rule_categories(
        FP, {}, {}, bucket_probs={"vault-erc4626": 0.9, "amm-dex": 0.1, "lending-cdp": 0.2})}
    assert "erc4626" in model and "erc4626" not in heur
    assert "mev-ordering" in heur and "mev-ordering" not in model


def test_empty_fingerprint_category_still_routes_with_model():
    # #2939: nothing was selected when the category axis failed; the model's
    # bucket answer is enough on its own.
    assert not select_rule_categories({}, {}, {})
    got = select_rule_categories({}, {}, {}, bucket_probs={"bridge-messaging": 0.8})
    assert {"bridge", "cross-chain"} <= {a["category"] for a in got}


def test_model_run_records_decision_beside_heuristic(tmp_path):
    def fn(name, q, state):
        return 0.9 if name == "vault-erc4626" else 0.05
    stub = StubTransport(fn)
    with jev.override_transport(stub):
        sa = _run(tmp_path, FP)
    assert len(stub.calls) == 1
    d = sa.to_dict()["ruleCategoryDecision"]
    assert d["selected"] == sa.customRuleSets
    assert "erc4626" in d["selected"] and "erc4626" not in d["heuristicValue"]
    assert jev.is_decision_id(d["buckets"]["vault-erc4626"]["jevDecisionId"])
