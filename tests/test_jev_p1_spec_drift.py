"""Phase 1 Jev consumer, row 1.12: spec drift per (claim, function). (#3863)"""

from __future__ import annotations

import json
from pathlib import Path

from tests.test_jev_p1 import _decision_ids, _stub, _walk_ids, _write

_FEES = """pragma solidity ^0.8.0;
contract Fees {
    address public treasury;
    address public owner;
    uint256 public fees;
    function withdrawFees() external {
        (bool ok, ) = owner.call{value: fees}("");
        require(ok);
        fees = 0;
    }
}
"""


def _setup(tmp_path: Path, statement: str) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    _write(repo, "src/Fees.sol", _FEES)
    root = tmp_path / "audit-output"
    (root / "p2_threat_modeling").mkdir(parents=True)
    (root / "p2_threat_modeling" / "expected-policies.json").write_text(json.dumps({
        "status": "run", "policies": [{
            "id": "POL-1", "source": "doc", "locus": "", "function": "withdrawFees",
            "statement": statement, "category": "fee-routing"}]}))
    return repo, root


def _recon(repo: Path, root: Path):
    from audit_core.phases.p1_fingerprinting.doc_recon import run_doc_recon

    return run_doc_recon(repo, {}, {}, output_dir=root / "p1_fingerprinting", skip_tools=True)


def test_no_key_leaves_spec_drift_empty(tmp_path):
    repo, root = _setup(tmp_path, "Protocol fees are sent to the treasury.")
    d = _recon(repo, root).to_dict()
    assert d["specDrift"] == []


def test_violated_claim_with_decision_id_and_locus(tmp_path):
    repo, root = _setup(tmp_path, "Protocol fees are sent to the treasury.")

    def ans(name, q, state):
        assert "withdrawFees" in state["function"]
        return "violated" if "treasury" in state["claim"] else "honoured"

    with _stub(ans):
        d = _recon(repo, root).to_dict()
    (item,) = d["specDrift"]
    assert item["actual"] == "violated"
    assert item["location"] == "src/Fees.sol:6"
    assert item["claim"].startswith("Protocol fees")
    assert item["severity"] == ""  # a lead, not a finding
    assert item["jev"]["actual"]["jevDecisionId"]
    assert set(_walk_ids(d)) <= _decision_ids(root)


def test_honoured_claim(tmp_path):
    repo, root = _setup(tmp_path, "Only the owner receives the fees.")
    with _stub(lambda n, q, s: "violated" if "treasury" in s["claim"] else "honoured"):
        d = _recon(repo, root).to_dict()
    assert d["specDrift"][0]["actual"] == "honoured"


def test_low_confidence_is_unknown_never_honoured(tmp_path):
    repo, root = _setup(tmp_path, "Only the owner receives the fees.")
    with _stub(lambda n, q, s: {"type": "choice", "choice": "honoured", "confidence": 0.4,
                                "probabilities": {"honoured": 0.4}}):
        d = _recon(repo, root).to_dict()
    assert d["specDrift"][0]["actual"] == "unknown"
