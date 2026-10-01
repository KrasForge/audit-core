"""Row 2.21 (#3832): the doc-policy gate, category and implementing function."""

from __future__ import annotations

import json

from audit_core import jev
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

# The shared fixtures, bound by assignment so each module collects them.
_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

STAKING = """\
pragma solidity ^0.8.0;
contract Staking {
    mapping(address => uint256) public stake;
    function deposit(uint256 a) external { stake[msg.sender] += a; }
    function distributeRewards() external { }
}
"""

# The #2503 shape: reward-basis prose. The second sentence carries none of the
# gate's stems, so only the model can admit it.
README = """\
# Staking

Rewards are distributed pro rata to each staker's balance at the snapshot.

Stakers earn yield in proportion to their stake over the epoch.
"""


def _repo(tmp_path):
    repo = write_repo(tmp_path, {"Staking.sol": STAKING})
    (repo / "README.md").write_text(README)
    return repo


def _run(repo, out):
    from audit_core.phases.p2_threat_modeling.expected_policies import run_expected_policies

    return run_expected_policies(repo, output_dir=out)


def _rule(name, q, state):
    s = state["sentence"].lower()
    rewardish = "reward" in s or "yield" in s
    if name in ("isPolicy", "valueAffecting"):
        return 0.95 if rewardish else 0.05
    if name == "category":
        return ("reward-basis", 0.9) if rewardish else ("behavioral", 0.4)
    if name == "function":
        return ("Staking.distributeRewards", 0.9) if rewardish else ("none", 0.9)
    return None


def test_policies_keyless_unchanged(keyless, tmp_path):
    out = tmp_path / "o" / "p2_threat_modeling"
    res = _run(_repo(tmp_path), out)
    assert "jev" not in json.dumps(res)
    assert not (tmp_path / "o" / jev.DECISIONS_FILE).exists()


def test_reward_sentences_gated_in_and_linked_to_their_function(keyed, tmp_path):
    from audit_core.phases.p2_threat_modeling.review_allocation import policy_targets

    keyed(_rule)
    out = tmp_path / "o" / "p2_threat_modeling"
    res = _run(_repo(tmp_path), out)
    docs = [p for p in res["policies"] if p["source"] == "doc"]
    statements = {p["statement"] for p in docs}
    assert "Stakers earn yield in proportion to their stake over the epoch." in statements
    for p in docs:
        assert p["function"] == "distributeRewards"
        assert p["locus"].endswith("Staking.sol:5")
        assert p["jev"]["function"]["decisionId"]
    gated_in = next(p for p in docs if p["statement"].startswith("Stakers earn"))
    assert gated_in["jev"]["isPolicy"]["heuristicValue"] is False
    # The spec-conformance lane can now route a target whose only policies are docs.
    assert "distributeRewards" in policy_targets(res)
    _ids_resolve(res, out.parent)


def test_a_model_no_never_drops_a_regex_admitted_sentence(keyed, tmp_path):
    keyed(lambda n, q, s: 0.01 if n in ("isPolicy", "valueAffecting") else None)
    res = _run(_repo(tmp_path), tmp_path / "o" / "p2_threat_modeling")
    assert any(p["statement"].startswith("Rewards are distributed") for p in res["policies"])
