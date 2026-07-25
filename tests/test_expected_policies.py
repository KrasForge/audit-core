"""Tests for the Phase-2 expected-policies producer. (#1979)"""

from __future__ import annotations

import json

from audit_core.phases.p2_threat_modeling.expected_policies import (
    _POLICY_SIGNAL_RE,
    _categorise,
    run_expected_policies,
)

_LEND_SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Lend {
    mapping(address => uint256) public protocolReward;

    /// @notice Distributes rewards pro-rata to borrows executed on this chain only.
    /// @dev The reward basis must exclude cross-chain borrows.
    function distributeRewards(address user) external {}

    /// @notice Returns the current owner's balance.
    function ownerBalance() external view returns (uint256) {
        return protocolReward[msg.sender];
    }

    // TODO: redemption must ignore in-flight liquidation status before payout
    function redeem(uint256 amount) external {}

    /// @notice Only the owner may sweep protocol fees to the treasury.
    function sweepFees() external onlyOwner {}
}
"""

_README = """# Lend Protocol
Rewards are distributed based on borrows executed on the local chain only.
The redemption amount must account for any pending liquidation of the borrower.
This is a lending protocol built on LayerZero.
"""


def _write_target(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Lend.sol").write_text(_LEND_SOL)
    (tmp_path / "README.md").write_text(_README)
    return tmp_path


class TestCategorise:
    def test_reward_basis_is_value_affecting(self):
        cat, va = _categorise("Rewards are distributed pro-rata")
        assert cat == "reward-basis" and va is True

    def test_loss_allocation_is_value_affecting(self):
        cat, va = _categorise("redemption ignores liquidation status")
        assert cat == "loss-allocation" and va is True

    def test_fee_routing_is_value_affecting(self):
        cat, va = _categorise("sweep protocol fees to the treasury")
        assert cat == "fee-routing" and va is True

    def test_access_intent_category(self):
        cat, _ = _categorise("only the owner may call this")
        assert cat == "access-intent"

    def test_plain_behavioral_not_value_affecting(self):
        cat, va = _categorise("emits an event on each call")
        assert cat == "behavioral" and va is False


class TestRun:
    def test_reconstructs_natspec_doc_and_comment_policies(self, tmp_path):
        r = run_expected_policies(_write_target(tmp_path))
        by_source: dict[str, list[dict]] = {}
        for p in r["policies"]:
            by_source.setdefault(p["source"], []).append(p)
        assert {"natspec", "comment-todo", "doc"} <= set(by_source)
        # the reward-basis NatSpec on distributeRewards (LEND H-12 shape)
        rb = [p for p in r["policies"]
              if p["function"] == "distributeRewards"]
        assert rb and rb[0]["category"] == "reward-basis"
        assert rb[0]["valueAffecting"] is True

    def test_non_policy_natspec_excluded(self, tmp_path):
        # "Returns the current owner's balance" is descriptive, not a policy.
        r = run_expected_policies(_write_target(tmp_path))
        assert all(p["function"] != "ownerBalance" for p in r["policies"])

    def test_todo_requirement_captured_as_loss_allocation(self, tmp_path):
        r = run_expected_policies(_write_target(tmp_path))
        todos = [p for p in r["policies"] if p["source"] == "comment-todo"]
        assert todos
        assert any(p["category"] == "loss-allocation" for p in todos)

    def test_value_affecting_ranked_first(self, tmp_path):
        r = run_expected_policies(_write_target(tmp_path))
        va_flags = [p["valueAffecting"] for p in r["policies"]]
        # once a non-value-affecting policy appears, none after it may be value-affecting
        assert va_flags == sorted(va_flags, reverse=True)

    def test_ids_assigned_and_counts_consistent(self, tmp_path):
        r = run_expected_policies(_write_target(tmp_path))
        assert [p["id"] for p in r["policies"]] == [
            f"EP-{i:03d}" for i in range(1, len(r["policies"]) + 1)
        ]
        assert r["policyCount"] == len(r["policies"])
        assert r["valueAffectingCount"] == sum(
            1 for p in r["policies"] if p["valueAffecting"]
        )

    def test_empty_target_no_policies(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Plain.sol").write_text(
            "contract Plain { function f() external {} }"
        )
        r = run_expected_policies(tmp_path)
        assert r["policyCount"] == 0 and r["policies"] == []
        assert r["status"] == "run"

    def test_writes_artifact(self, tmp_path):
        out = tmp_path / "out"
        run_expected_policies(_write_target(tmp_path), output_dir=out)
        data = json.loads((out / "expected-policies.json").read_text())
        assert data["policyCount"] >= 3
        assert data["policies"][0]["valueAffecting"] is True


_STEM_SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract R {
    /// @notice Rewards are distributed to stakers.
    function claimRewards() external {}

    /// @notice Fees are allocated to the treasury.
    function collectFees() external {}

    /// @notice Yield is distributed proportionally to LP shares.
    function harvest() external {}

    /// @notice A depositor is entitled to a share of the vault.
    function shareOf(address user) external view returns (uint256) {}

    /// @notice Swaps the input token for the output token.
    function swap(uint256 amountIn) external {}
}
"""


class TestPolicySignalStems:
    def test_inflected_stems_reconstruct_policies(self, tmp_path):
        # The signal gate closed its alternation with `)\b` while `distribut`,
        # `allocat`, `entitl` and `proportional` were left truncated, so they could
        # only match when followed by a non-word character — never in real English.
        # Archetypal reward-basis / fee-routing NatSpec ("Rewards are distributed…",
        # "Fees are allocated…", "…proportionally…") produced policyCount == 0, so
        # the p4 spec-conformance lane got an empty catalog for exactly the
        # value-affecting policies this producer exists to reconstruct. (#2503)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "R.sol").write_text(_STEM_SOL)
        r = run_expected_policies(tmp_path)
        funcs = {p["function"] for p in r["policies"] if p["source"] == "natspec"}
        assert {"claimRewards", "collectFees", "harvest", "shareOf"} <= funcs
        by_fn = {p["function"]: p for p in r["policies"] if p["source"] == "natspec"}
        assert by_fn["claimRewards"]["category"] == "reward-basis"
        assert by_fn["collectFees"]["category"] == "fee-routing"
        assert all(by_fn[f]["valueAffecting"] is True
                   for f in ("claimRewards", "collectFees", "harvest"))

    def test_descriptive_natspec_still_gated_out(self, tmp_path):
        # Un-truncating the stems must not turn the noise gate into a pass-through:
        # a purely descriptive sentence carries no normative or distributive claim
        # and stays out of the catalog. (#2503)
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "R.sol").write_text(_STEM_SOL)
        r = run_expected_policies(tmp_path)
        assert all(p.get("function") != "swap" for p in r["policies"])

    def test_normative_verbs_match_their_inflections(self):
        # Same trailing-`\b` defect: `ensure`/`enforce`/`guarantee` never matched
        # "ensures"/"enforced"/"guarantees", the ordinary NatSpec voice for a rule
        # the code must uphold. (#2503)
        for sent in (
            "The vault ensures the shortfall is socialized.",
            "Withdrawal limits are enforced per epoch.",
            "Repayment of principal is guaranteed by the reserve.",
        ):
            assert _POLICY_SIGNAL_RE.search(sent), sent
