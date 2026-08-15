"""The derived Phase-4 lane briefing. (#3298)

The acceptance case is Connext NXTP: re-running the target must reproduce the
leads that found C-01 (the wrong-asset drain in `cancel()`) and C-02 (the 2–3×
double payout in `fulfill()`) **without them being typed into the prompt**. On
the original run those leads were pasted in by hand, seven times.

The other half of the contract is negative: a briefing must never name state the
target does not have. Every lead exists because a fact fired, and carries that
fact's file:line and source fragment.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p4_manual_review.lane_briefing import (
    briefing_for_lane,
    build_briefing,
    build_protocol_model,
    extract_structural_facts,
    route_leads,
    run_lane_briefing,
)

TM = "contracts/TransactionManager.sol"

CONNEXT = r"""
contract TransactionManager {
  mapping(address => mapping(address => uint256)) public routerBalances;
  mapping(address => bytes32[]) public activeTransactionBlocks;

  function addLiquidity(uint256 amount, address assetId) external payable {
    LibAsset.transferFromERC20(assetId, msg.sender, address(this), amount);
    routerBalances[msg.sender][assetId] += amount;
  }

  function prepare(InvariantTransactionData calldata invariantData, uint256 amount)
      external payable returns (bytes32) {
    activeTransactionBlocks[invariantData.user].push(blockhash(block.number));
    LibAsset.transferFromERC20(
      invariantData.sendingAssetId, msg.sender, address(this), amount
    );
    return keccak256(abi.encode(invariantData));
  }

  function fulfill(TransactionData calldata txData, uint256 relayerFee, address callTo)
      external returns (bytes32) {
    LibAsset.approveERC20(txData.receivingAssetId, callTo, toSend);
    try IFulfillHelper(callTo).addFunds(txData.user, toSend) {
      LibAsset.transferAsset(txData.receivingAssetId, payable(callTo), toSend);
    } catch {
      LibAsset.transferAsset(
        txData.receivingAssetId, payable(txData.receivingAddress), toSend
      );
    }
    return txData.transactionId;
  }

  function cancel(TransactionData calldata txData, uint256 relayerFee)
      external returns (bytes32) {
    LibAsset.transferAsset(txData.receivingAssetId, payable(msg.sender), relayerFee);
    LibAsset.transferAsset(txData.sendingAssetId, payable(txData.user), txData.amount);
    return txData.transactionId;
  }

  function removeExpired(address user) external {
    for (uint256 i; i < activeTransactionBlocks[user].length; i++) {
      delete activeTransactionBlocks[user][i];
    }
  }
}
"""

# A protocol with none of the above: no ledger, no collection, no external call,
# no allowance, one asset. Its briefing must stay empty rather than hedge.
PLAIN = """
contract Counter {
  uint256 public count;
  function increment() external { count += 1; }
  function read() external view returns (uint256) { return count; }
}
"""


def _facts(src: str = CONNEXT) -> list:
    return extract_structural_facts([(TM, src)])


def _kinds(facts: list) -> set[str]:
    return {f.kind for f in facts}


class TestStructuralFacts:
    def test_finds_the_asset_id_pair(self) -> None:
        """C-01's lead: two distinct asset ids in scope at a payout."""
        subjects = {f.subject for f in _facts() if f.kind == "asset-id-pair"}
        assert "cancel" in subjects
        assert "fulfill" in subjects

    def test_finds_the_multi_path_payout(self) -> None:
        """C-02's lead: a try/catch with more than one value-moving call."""
        facts = [f for f in _facts() if f.kind == "multi-path-payout"]
        assert [f.subject for f in facts] == ["fulfill"]

    def test_finds_the_caller_growable_collection(self) -> None:
        """The `activeTransactionBlocks` unbounded-growth High."""
        facts = [f for f in _facts() if f.kind == "caller-growable-collection"]
        assert facts and "activeTransactionBlocks" in facts[0].subject

    def test_finds_the_attacker_controlled_call(self) -> None:
        facts = [f for f in _facts() if f.kind == "attacker-controlled-call"]
        assert facts and "callTo" in facts[0].subject

    def test_finds_the_allowance_around_the_call(self) -> None:
        """The M-02 dangling-allowance locus — a wrapped `approveERC20`, which is
        the form these codebases actually use."""
        facts = [f for f in _facts() if f.kind == "allowance-around-call"]
        assert [f.subject for f in facts] == ["fulfill"]

    def test_finds_the_unbounded_iteration_over_the_right_collection(self) -> None:
        """The loop bound must resolve to the *collection*, not the mapping key —
        `activeTransactionBlocks[user].length` is growth in
        `activeTransactionBlocks`, not in `user`."""
        facts = [f for f in _facts() if f.kind == "unbounded-iteration"]
        assert facts and "activeTransactionBlocks" in facts[0].subject

    def test_every_fact_carries_its_evidence(self) -> None:
        for f in _facts():
            assert f.file == TM
            assert f.line > 0
            assert f.detail
            assert f.fragment

    def test_line_numbers_survive_comments(self) -> None:
        commented = "// header\n/* block\n   comment */\n" + CONNEXT
        offset = 3
        base = {(f.kind, f.subject): f.line for f in _facts()}
        got = {(f.kind, f.subject): f.line for f in _facts(commented)}
        assert got
        for key, line in got.items():
            assert line == base[key] + offset, key

    def test_a_plain_contract_yields_no_facts(self) -> None:
        assert _facts(PLAIN) == []

    def test_view_only_ownership_transfer_is_not_a_payout(self) -> None:
        src = """
        contract A {
          function transferOwnership(address n) external { owner = n; }
        }
        """
        assert "multi-path-payout" not in _kinds(_facts(src))


class TestTheCalleeIsActuallyCallerChosen:
    """`attacker-controlled-call` may only fire on an address the CALLER picks.

    Two ways it fired on addresses no caller can pick, both on the Datamine
    flattened-token target, where 13 of 20 facts in the class were wrong (#3755).
    """

    FIXED = """
    contract Vault {
      IERC777 immutable private _token;
      address private constant FACTORY = 0xf1D7CC64Fb4452F05c498126312eBE29f30Fbcf9;
      address private constant ROUTER = 0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24;
      function unlock(uint256 a) public { IERC777(_token).send(msg.sender, a, ""); }
      function zap(uint256 a) public { IUniswapV2Factory(FACTORY).getPair(a); }
      function swap(uint256 a) public { IUniswapV2Router(ROUTER).swapExact(a); }
      function fulfill(address callTo, uint256 a) external { IHelper(callTo).addFunds(a); }
    }
    """

    def _targets(self, src: str) -> set[str]:
        return {
            f.subject for f in extract_structural_facts([(TM, src)])
            if f.kind == "attacker-controlled-call"
        }

    def test_a_hint_word_inside_an_identifier_is_not_a_hint(self) -> None:
        """`to` is a substring of `_token`, and `_token` is not caller-chosen."""
        assert not [s for s in self._targets(self.FIXED) if "_token" in s]

    def test_a_constant_callee_is_not_caller_chosen(self) -> None:
        """`ROUTER` matches the `router` hint and is a compile-time literal."""
        targets = self._targets(self.FIXED)
        assert not [s for s in targets if "ROUTER" in s or "FACTORY" in s]

    def test_the_connext_shape_still_fires(self) -> None:
        """The fact this class exists for: `IFulfillHelper(callTo).addFunds`."""
        assert [s for s in self._targets(self.FIXED) if "callTo" in s]

    def test_a_parameter_named_after_a_constant_is_still_caller_chosen(self) -> None:
        src = """
        contract A {
          address private constant router = 0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24;
          function go(address router, uint256 a) external { IRouter(router).swap(a); }
        }
        """
        assert self._targets(src)


class TestLeadRouting:
    def test_accounting_lane_gets_the_asset_id_lead(self) -> None:
        """The exact lead that found C-01, generated rather than typed."""
        leads = briefing_for_lane(
            build_briefing(_facts(), build_protocol_model()), "accounting",
        )["leads"]
        questions = " ".join(x["question"] for x in leads)
        assert "asset id matches the side being settled" in questions

    def test_reentrancy_lane_gets_the_try_catch_lead(self) -> None:
        """The exact lead that found C-02."""
        leads = briefing_for_lane(
            build_briefing(_facts(), build_protocol_model()),
            "reentrancy-composition",
        )["leads"]
        questions = " ".join(x["question"] for x in leads)
        assert "payout count along EACH success and failure path" in questions
        assert "state of the allowance along each return path" in questions

    def test_business_logic_lane_gets_the_growth_lead(self) -> None:
        leads = briefing_for_lane(
            build_briefing(_facts(), build_protocol_model()), "business-logic",
        )["leads"]
        questions = " ".join(x["question"] for x in leads)
        assert "Cost the growth of this collection" in questions

    def test_every_lead_carries_source_evidence(self) -> None:
        for entry in route_leads(_facts()):
            for lead in entry["leads"]:
                assert lead["evidence"], lead["leadId"]
                for ev in lead["evidence"]:
                    assert ev["file"] and ev["line"] > 0 and ev["fragment"]

    def test_no_fact_means_no_lead_not_a_hedged_one(self) -> None:
        """A briefing that names state the target lacks costs the lane its
        budget looking for it — the failure fixed in cross-instance-invariants."""
        assert route_leads(_facts(PLAIN)) == []
        empty = build_briefing(_facts(PLAIN), build_protocol_model())
        assert empty["summary"]["lanesBriefed"] == []
        assert any("nothing was derived" in n for n in empty["summary"]["notes"])

    def test_an_unbriefed_lane_is_told_the_absence_is_derived(self) -> None:
        slice_ = briefing_for_lane(
            build_briefing(_facts(), build_protocol_model()), "upgradeability",
        )
        assert slice_["leadCount"] == 0
        assert "derived, not an omission" in slice_["note"]


class TestProtocolModel:
    def test_absent_upstream_artifacts_are_named(self) -> None:
        model = build_protocol_model()
        assert set(model["missing"]) == {
            "fingerprint.json", "actors.json", "value-flow.json",
            "expected-policies.json", "recon.json",
        }
        assert model["sources"] == []

    def test_blank_fields_are_dropped_not_asserted(self) -> None:
        """An empty `actors` list must not render as 'this protocol has no
        actors' when actors.json was simply absent."""
        model = build_protocol_model(fingerprint={"protocol": "Connext"})
        assert "actors" not in model
        assert model["protocol"] == "Connext"

    def test_custody_annotations_are_stripped(self) -> None:
        model = build_protocol_model(value_flow={
            "valueCustody": {
                "direct": ["contracts/TransactionManager.sol (bridge custody: relayer)"],
            },
        })
        assert model["custodyFiles"] == ["contracts/TransactionManager.sol"]

    def test_only_value_affecting_intent_is_carried(self) -> None:
        model = build_protocol_model(policies={"policies": [
            {"id": "P-1", "statement": "fees go to treasury", "valueAffecting": True},
            {"id": "P-2", "statement": "emits an event", "valueAffecting": False},
        ]})
        assert [p["id"] for p in model["statedIntent"]] == ["P-1"]

    def test_partial_model_is_flagged_in_the_notes(self) -> None:
        briefing = build_briefing(
            _facts(), build_protocol_model(fingerprint={"protocol": "X"}),
        )
        assert any("partial" in n for n in briefing["summary"]["notes"])


class TestShell:
    def test_writes_the_artifact(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / TM).write_text(CONNEXT)
        out = tmp_path / "out" / "p4_manual_review"

        result = run_lane_briefing(repo, output_dir=out)

        assert (out / "lane-briefing.json").is_file()
        on_disk = json.loads((out / "lane-briefing.json").read_text())
        assert on_disk["summary"]["factCount"] == result["summary"]["factCount"]
        assert "accounting" in on_disk["summary"]["lanesBriefed"]

    def test_out_of_scope_sources_are_skipped(self, tmp_path: Path) -> None:
        repo = tmp_path / "repo"
        (repo / "contracts").mkdir(parents=True)
        (repo / TM).write_text(CONNEXT)
        result = run_lane_briefing(
            repo, scope={"outOfScope": ["contracts/"]}, output_dir=tmp_path / "o",
        )
        assert result["summary"]["factCount"] == 0


# ── a briefing built before its same-phase feeds says so (#3520) ───────────

class TestTheMissingSamePhaseFeedsAreNamed:
    """`lane_briefing` consumes surface-sweep.json, lifecycle-review.json and
    async-composition.json, all produced LATER in p4. Run in the order the agent
    instructions used to prescribe, it built from artifacts that do not exist:
    13 leads across 2 of 10 lanes, against 67 across all of them after the
    re-run. An empty lane is then indistinguishable from "no surface for that
    lane", and the natural response is to skip it."""

    def _briefing(self, **feeds):
        from audit_core.phases.p4_manual_review.lane_briefing import build_briefing

        return build_briefing([], {}, **feeds)

    def test_a_briefing_without_them_is_degraded(self):
        out = self._briefing()
        assert out["coverageLimitation"]
        assert "surface-sweep" in out["coverageLimitation"]
        assert "lifecycle-review" in out["coverageLimitation"]
        assert "async-composition" in out["coverageLimitation"]

    def test_it_says_an_empty_lane_is_undecided(self):
        assert "UNDECIDED, not 'no surface'" in \
            self._briefing()["coverageLimitation"]

    def test_it_names_the_order_to_use(self):
        note = " ".join(self._briefing()["summary"]["notes"])
        assert "produced LATER in this phase" in note
        assert "re-run lane_briefing" in note

    def test_a_present_feed_is_not_reported_missing(self):
        out = self._briefing(
            surface_sweep={"entrypoints": []},
            lifecycle_review={"items": []},
            async_composition={"boundaries": []},
        )
        assert out["coverageLimitation"] == ""

    def test_a_present_but_empty_feed_keeps_the_other_note(self):
        # "ran and found nothing" still belongs in the contributed-no-lead list;
        # only the absent ones move to the coverage limitation.
        out = self._briefing(surface_sweep={"entrypoints": []})
        note = " ".join(out["summary"]["notes"])
        assert "surface-sweep" in note
        assert "surface-sweep" not in out["coverageLimitation"]
        assert "lifecycle-review" in out["coverageLimitation"]
