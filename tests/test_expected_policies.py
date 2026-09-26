"""Tests for the Phase-2 expected-policies producer. (#1979)"""

from __future__ import annotations

import json

from audit_core.phases.p2_threat_modeling.expected_policies import (
    _POLICY_SIGNAL_RE,
    _categorise,
    _formula_policy,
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


_FORMULA_DOC = """# Rules

## Minting formula

**Unminted Amount** = (((0.00000001 * (Tokens Locked-in) * Unminted Blocks * \
Burn Bonus Multiplier ) / 10000) * Time bonus multiplier) / 10000

**My Ratio** = (My total burned for this address * 10000) / (My total locked-in tokens)

**Bonus Multiplier** = Math.min(100000, ((MyRatio * 10000) / (Global Ratio)) + 10000)

**Time Multiplier** = Math.min(30000, ((Unminted Blocks * 20000) / 161280) + 10000)

Set FOO = bar in your environment before running the deployment script.

```solidity
uint256 mintAmount = getMintAmount(sourceAddress, targetBlock);
globalBurnedAmount = globalBurnedAmount.add(amount);
senderAddressLock.amount = 0;
```

The quick brown fox = the lazy dog in every retelling of the sentence.
"""


class TestFormulaLines:
    """A published formula line is a policy the prose gate could not see. (#3722)

    Every alternative in ``_POLICY_SIGNAL_RE`` is an English modal, verb or
    preposition, and ``**Bonus Multiplier** = Math.min(...)`` has no verb, so the
    Datamine white-paper's five reward formulas — the only precisely-checkable
    policy statements in its docs — reached the p4 spec-conformance lane not at
    all, while the code's additive bonus floor was 10000x below the published one.
    """

    def _run(self, tmp_path):
        _write_target(tmp_path)
        (tmp_path / "docs").mkdir()
        (tmp_path / "docs" / "rules.md").write_text(_FORMULA_DOC)
        return run_expected_policies(tmp_path)

    def test_formula_lines_are_reconstructed(self, tmp_path):
        statements = [p["statement"] for p in self._run(tmp_path)["policies"]]
        for label in (
            "**Unminted Amount**",
            "**My Ratio**",
            "**Bonus Multiplier**",
            "**Time Multiplier**",
        ):
            assert any(s.startswith(label) for s in statements), label

    def test_formula_is_reward_basis_and_value_affecting(self, tmp_path):
        bonus = [
            p for p in self._run(tmp_path)["policies"]
            if p["statement"].startswith("**Bonus Multiplier**")
        ]
        assert len(bonus) == 1
        assert bonus[0]["category"] == "reward-basis"
        assert bonus[0]["valueAffecting"] is True
        assert bonus[0]["source"] == "doc"

    def test_non_computing_equals_lines_stay_out(self, tmp_path):
        statements = [p["statement"] for p in self._run(tmp_path)["policies"]]
        assert not any(s.startswith("Set FOO") for s in statements)
        assert not any(s.startswith("The quick brown fox") for s in statements)

    def test_code_lines_in_fenced_blocks_stay_out(self, tmp_path):
        """The docs embed the implementation; that is what a policy is diffed
        *against*, so an assignment statement is not a policy. (#3722)"""
        statements = [p["statement"] for p in self._run(tmp_path)["policies"]]
        for code in (
            "uint256 mintAmount",
            "globalBurnedAmount =",
            "senderAddressLock.amount = 0;",
        ):
            assert not any(code in s for s in statements), code

    def test_formula_gate_needs_a_named_quantity(self):
        assert _formula_policy("**Bonus Multiplier** = Math.min(100000, x + 10000)") == (
            "reward-basis", True,
        )
        assert _formula_policy("**Block Height** = (parent height + 1)") is None
        assert _formula_policy("Rewards are distributed pro-rata to lockers") is None


class TestDocPolicyResolvesItsFunction:
    """Doc-derived policies were written with `locus=""` and `function=""`, so
    `review_allocation.policy_targets` could never route them to the
    spec-conformance lane. (#3911)"""

    _SOL = """pragma solidity ^0.8.0;
interface IStaking { function distributeRewards() external; }
contract Staking {
    mapping(address => uint256) public staked;
    function distributeRewards() external {}
    function balanceOf(address a) external view returns (uint256) {}
    function pause() external {}
}
"""

    def _run(self, tmp_path, readme):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Staking.sol").write_text(self._SOL)
        (tmp_path / "README.md").write_text(readme)
        return run_expected_policies(tmp_path)

    def _doc(self, art, needle):
        return next(p for p in art["policies"]
                    if p["source"] == "doc" and needle in p["statement"])

    def test_readme_sentence_resolves_to_distribute_rewards(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            policy_targets,
        )

        art = self._run(tmp_path, "# Staking\n"
                        "Rewards are distributed pro rata to staked balance.\n")
        pol = self._doc(art, "pro rata")
        assert pol["function"] == "distributeRewards"
        assert pol["candidates"][0] == "Staking.distributeRewards"
        assert "distributeRewards" in policy_targets(art)

    def test_sentence_with_no_candidate_keeps_a_blank_function(self, tmp_path):
        art = self._run(tmp_path, "# Staking\n"
                        "Liquidation must seize collateral before any payout.\n")
        pol = self._doc(art, "Liquidation")
        assert pol["function"] == ""
        assert pol["candidates"] == []

    def test_resolver_scopes_to_a_named_contract(self):
        from audit_core.phases.p2_threat_modeling.expected_policies import (
            resolve_policy_functions,
        )

        index = [("Vault", "claimRewards"), ("Gauge", "claimRewards")]
        assert resolve_policy_functions(
            "The Gauge pays rewards weekly.", index) == ["Gauge.claimRewards"]
