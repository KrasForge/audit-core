"""Phase 4 typed-decision consumer, row 4.20: proposal "same bug?" dedup (#3918).

Checked three ways: with no key the transport is never called and the apply
step is the exact (file, line, title|description) match; with a stubbed
transport the candidate pairs of a file are asked in one request and a
confident yes stands in for the exact match the rewording defeated, with the
exact verdict beside every answer as ``heuristicValue``; and the acceptance:
a reworded proposal two lines from an existing finding merges, while a second
bug in the same function does not.
"""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.phases.p4_manual_review.finding_proposals import apply_finding_proposals
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

VAULT = """\
pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    function redeem(uint256 s, address to) external {
        uint256 assets = s * 1e18 / totalShares;
        shares[msg.sender] -= s;
        payable(to).transfer(assets);
    }
}
"""

EXISTING = {"findings": [{
    "id": "F-001", "status": "proposed", "lane": "accounting", "severity": "High",
    "title": "redeem rounds in the redeemer's favour", "file": "src/Vault.sol", "line": 6,
    "description": "assets are computed with floor division that favours the caller",
}]}

REWORDED = {"title": "Rounding direction in redeem benefits users", "file": "src/Vault.sol",
            "line": 8, "description": "the division in redeem should round against the user"}
OTHER = {"title": "redeem lacks reentrancy protection", "file": "src/Vault.sol",
         "line": 8, "description": "transfer before state is finalised"}


def _rule(name, q, state):
    pk = name.split("__", 1)[0]
    title = state["writeups"][pk]["title"]
    return 0.92 if "Rounding" in title else 0.05


def _setup(tmp_path):
    repo = write_repo(tmp_path, {"Vault.sol": VAULT})
    out = tmp_path / "out" / "p4_manual_review"
    out.mkdir(parents=True)
    (out / "findings.json").write_text(json.dumps(EXISTING))
    return repo, out


def _findings(out):
    return json.loads((out / "findings.json").read_text())["findings"]


def test_keyless_apply_is_the_exact_match(keyless, tmp_path):
    repo, out = _setup(tmp_path)
    res = apply_finding_proposals([REWORDED, OTHER], output_dir=out, repo=repo)
    assert len(_findings(out)) == 3  # both are new findings, as today
    assert "jev" not in json.dumps(res)
    assert not (out.parent / jev.DECISIONS_FILE).exists()


def test_reworded_proposal_merges_and_a_different_bug_does_not(keyed, tmp_path):
    fake = keyed(_rule)
    repo, out = _setup(tmp_path)
    res = apply_finding_proposals([REWORDED, OTHER], output_dir=out, repo=repo)
    assert len(fake.calls) == 1  # every pair of the file, one request
    rows = _findings(out)
    assert len(rows) == 2
    merged = next(r for r in rows if r["id"] == "F-001")
    assert merged["title"] == REWORDED["title"]  # merged onto the proposed finding
    assert merged["status"] == "proposed"        # never promoted by the answer
    added = {a["title"]: a for a in res["findingsAdded"]}
    assert added[REWORDED["title"]]["id"] == "F-001"
    assert added[REWORDED["title"]]["jev"]["sameBug"]["F-001"]["heuristicValue"] is False
    assert added[OTHER["title"]]["id"] != "F-001"
    assert added[OTHER["title"]]["jev"]["sameBug"]["F-001"]["state"] == "no"
    _ids_resolve(res, out.parent)


def test_a_typed_match_on_a_confirmed_finding_is_not_overwritten(keyed, tmp_path):
    keyed(_rule)
    repo, out = _setup(tmp_path)
    confirmed = {"findings": [{**EXISTING["findings"][0], "status": "confirmed"}]}
    (out / "findings.json").write_text(json.dumps(confirmed))
    res = apply_finding_proposals([REWORDED], output_dir=out, repo=repo)
    assert _findings(out) == confirmed["findings"]
    assert res["skipped"][0]["reason"].startswith("confirmed finding exists")
