"""Six computed-and-discarded artifacts routed into the lane briefing.

#3316 surface-sweep · #3317 async-composition · #3318 known-exploit-matches ·
#3319 adversary-hypotheses · #3324 taint flows · #3391 read-only reentrancy.

Each produced exactly the right thing on the Connext run and was read by
nothing. The shared contract: a feed that produced nothing contributes nothing —
the briefing never invents a lead to fill a gap, because a lane that spends its
budget on a fabricated lead is worse off than one that got no lead at all.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p4_manual_review.lane_briefing import (
    adversary_hypothesis_leads,
    async_boundary_leads,
    build_briefing,
    build_protocol_model,
    known_exploit_leads,
    monotonicity_leads,
    profitability_seeds,
    ro_reentrancy_leads,
    surface_sweep_leads,
    taint_flow_leads,
    vm_semantic_diff_leads,
    zk_provenance_leads,
)

TM = "contracts/TransactionManager.sol"

# `fulfill`'s attacker-controlled callTo gave BOTH Criticals on the real run:
# the double payout and the never-revoked allowance.
SWEEP = {"entrypoints": [
    {"contract": "TM", "function": "fulfill", "file": TM, "line": 500,
     "consequences": [
         {"kind": "external-call", "line": 503,
          "snippet": "IFulfillHelper(callTo).addFunds(...)",
          "note": "attacker-chosen callee"},
         {"kind": "value-transfer", "line": 505,
          "snippet": "transferAsset(...)", "note": "payout"},
     ]},
    {"contract": "TM", "function": "addLiquidity", "file": TM, "line": 100,
     "consequences": [{"kind": "value-transfer", "line": 101,
                       "snippet": "transferFromERC20(...)", "note": "pull"}]},
]}

ASYNC = {"items": [
    {"id": "AC-1", "site": "prepare/fulfill gap", "files": [TM],
     "lifecyclePhase": "settlement", "hazard": "ordering",
     "invariant": "the receiving leg must not outlive the sending leg",
     "reviewerPrompt": "Check expiry ordering across the async gap."},
]}

EXPLOITS = {"patternsChecked": 30, "matches": [
    {"matchId": "KE-1", "exploitName": "Nomad", "protocol": "Nomad Bridge",
     "lossUsd": "$190M", "bugClass": "bridge trusted-root",
     "pattern": "a zero root accepted as proven",
     "matchedArtifact": "fingerprint.json", "matchedDetail": "cross-chain",
     "confidence": "high", "reference": "https://example/nomad"},
    {"matchId": "KE-2", "exploitName": "Curve", "bugClass": "reentrancy",
     "confidence": "low"},
]}

ADVERSARY = {"hypotheses": [
    {"id": "AH-1", "lens": "principal-agent", "bugClass": "router deviation",
     "actors": ["router", "user"], "strategy": "router strands the user leg",
     "preconditions": ["router holds liquidity"], "estProfit": "12000",
     "plausibility": "medium", "rationale": "two-party HTLC"},
    {"id": "AH-2", "lens": "sybil", "bugClass": "spam", "actors": ["user"],
     "strategy": "open many transactions", "estProfit": ""},
]}

TAINT = {"status": "run", "ran": True, "flows": [
    {"variable": "txData", "sink": "TransactionManager.variantTransactionData",
     "path": ["assign", "source", "sink"]},
    {"variable": "relayerFee", "sink": "transferAsset payout", "path": ["assign"]},
]}

# The p1 read-only-reentrancy surface map: a view reading state a mutating
# function leaves half-written across an external call. (#3391)
RO_REENTRANCY = {"readOnlyReentrancy": [
    {"viewFunction": "Pool.getVirtualPrice", "readsSlots": ["totalSupply"],
     "dirtyDuring": {
         "mutatingFunction": "Pool.removeLiquidity",
         "externalCallInWindow": "token.transfer(msg.sender, amount)",
         "slotsModifiedBeforeCall": ["totalSupply"],
         "slotsModifiedAfterCall": ["balances"],
     },
     "risk": "high", "note": "price reads a burnt supply against un-debited balances",
     "sourceFile": "contracts/Pool.sol"},
], "summary": {"total": 1, "critical": 0, "high": 1, "medium": 0}}


def _lanes(**kw) -> dict:
    briefing = build_briefing([], build_protocol_model(), **kw)
    return {e["lane"]: [x["leadId"] for x in e["leads"]]
            for e in briefing["laneBriefings"]}


class TestSurfaceSweep:
    def test_multi_consequence_entrypoint_reaches_every_owning_lane(self) -> None:
        """The #3316 acceptance: `fulfill` appears with its sinks enumerated,
        without any hand-written text — and reaches both lanes that own a sink,
        because the under-enumeration gap is the second consequence."""
        lanes = _lanes(surface_sweep=SWEEP)
        assert "L-sweep-fulfill" in lanes["accounting"]
        assert "L-sweep-fulfill" in lanes["reentrancy-composition"]

    def test_single_consequence_entrypoint_is_not_a_lead(self) -> None:
        """One consequence is not the under-enumeration gap; briefing it would
        be noise."""
        ids = [x["leadId"] for x in surface_sweep_leads(SWEEP)]
        assert not any("addLiquidity" in i for i in ids)

    def test_the_lead_carries_the_sinks_as_evidence(self) -> None:
        lead = surface_sweep_leads(SWEEP)[0]
        subjects = {e["subject"] for e in lead["evidence"]}
        assert subjects == {"fulfill reaches external-call",
                            "fulfill reaches value-transfer"}
        assert "enumerate ALL of them" in lead["question"]


class TestAsyncComposition:
    def test_ordering_hazard_reaches_both_owning_lanes(self) -> None:
        lanes = _lanes(async_composition=ASYNC)
        assert "L-async-AC-1-cross-chain" in lanes["cross-chain"]
        assert "L-async-AC-1-mev-ordering" in lanes["mev-ordering"]

    def test_the_generated_invariant_reaches_the_lane(self) -> None:
        """The "invariant that must hold across the gap" is the checkable claim;
        leaving it in an unread artifact is the whole defect."""
        lead = async_boundary_leads(ASYNC)[0]
        assert "must not outlive" in lead["why"]
        assert lead["question"] == "Check expiry ordering across the async gap."

    def test_an_unowned_hazard_is_reported_not_dropped(self) -> None:
        odd = {"items": [{"id": "AC-9", "hazard": "quantum-entanglement",
                          "site": "x", "files": ["a.sol"]}]}
        leads = async_boundary_leads(odd)
        assert len(leads) == 1
        assert leads[0]["lane"] == "business-logic"
        assert "no lane owns this hazard" in leads[0]["why"]


class TestKnownExploits:
    def test_a_high_confidence_match_becomes_a_checkable_question(self) -> None:
        leads, _ = known_exploit_leads(EXPLOITS)
        assert len(leads) == 1
        assert leads[0]["lane"] == "cross-chain"
        assert "zero root accepted as proven" in leads[0]["question"]
        assert "Verify whether that precondition holds here" in leads[0]["question"]

    def test_low_confidence_matches_do_not_crowd_the_briefing(self) -> None:
        """Otherwise every bridge gets told it looks like Nomad."""
        leads, appendix = known_exploit_leads(EXPLOITS)
        assert [x["exploit"] for x in appendix] == ["Curve"]
        assert all("Curve" not in x["question"] for x in leads)

    def test_the_appendix_survives_into_the_artifact(self) -> None:
        briefing = build_briefing([], build_protocol_model(),
                                  known_exploits=EXPLOITS)
        assert briefing["priorArtAppendix"][0]["exploit"] == "Curve"


class TestAdversaryHypotheses:
    def test_a_hypothesis_reaches_a_named_lane_with_its_payoff_claim(self) -> None:
        lead = adversary_hypothesis_leads(ADVERSARY)[0]
        assert lead["lane"] == "business-logic"
        assert "router, user" in lead["question"]
        assert "12000" in lead["question"]

    def test_a_quantifiable_hypothesis_seeds_the_ledger(self) -> None:
        """The second hand-off the producer documents and never made."""
        seeds = profitability_seeds(ADVERSARY)
        assert [s["id"] for s in seeds] == ["adv-AH-1"]
        assert seeds[0]["estProfit"] == "12000"

    def test_an_unquantified_hypothesis_seeds_nothing(self) -> None:
        """Inventing a number for the ledger is the defect this repo keeps
        fixing."""
        assert all(s["id"] != "adv-AH-2" for s in profitability_seeds(ADVERSARY))


class TestTaintFlows:
    def test_a_payout_sink_goes_to_accounting(self) -> None:
        lanes = _lanes(taint=TAINT)
        assert any("relayerFee" in i for i in lanes["accounting"])

    def test_a_state_key_sink_goes_to_business_logic(self) -> None:
        lanes = _lanes(taint=TAINT)
        assert any("txData" in i for i in lanes["business-logic"])

    def test_an_undecided_taint_run_contributes_nothing(self) -> None:
        """An UNDECIDED pass must not produce a lead that reads as "checked"."""
        undecided = {"status": "skipped", "ran": True, "flows": [],
                     "skippedReason": "UNDECIDED, not clean"}
        assert taint_flow_leads(undecided) == []

    def test_the_flow_carries_its_provenance(self) -> None:
        lead = taint_flow_leads(TAINT)[0]
        assert "assign" in lead["evidence"][0]["detail"]


class TestReadOnlyReentrancy:
    """#3391: the surface map p1 builds for the reentrancy lane reaches it."""

    def test_every_entry_reaches_the_lane_that_owns_the_hazard(self) -> None:
        lanes = _lanes(read_only_reentrancy=RO_REENTRANCY)
        assert any(
            "getVirtualPrice" in i for i in lanes["reentrancy-composition"]
        )

    def test_the_lead_names_the_view_the_mutator_and_the_call(self) -> None:
        lead = ro_reentrancy_leads(RO_REENTRANCY)[0]
        assert "Pool.getVirtualPrice" in lead["question"]
        assert "Pool.removeLiquidity" in lead["question"]
        assert "token.transfer" in lead["question"]

    def test_the_lead_carries_the_dirty_window_as_evidence(self) -> None:
        lead = ro_reentrancy_leads(RO_REENTRANCY)[0]
        assert lead["evidence"][0]["file"] == "contracts/Pool.sol"
        assert "totalSupply" in lead["why"]   # written before the call
        assert "balances" in lead["why"]      # written after it
        assert "high" in lead["why"]

    def test_a_medium_surface_is_still_briefed(self) -> None:
        # Risk annotates the lead, it does not gate it: a medium read-only
        # reentrancy surface is the lane's own subject, and dropping it hides
        # exactly the map the lane came for.
        medium = {"readOnlyReentrancy": [
            {"viewFunction": "V.peek", "risk": "medium",
             "dirtyDuring": {"mutatingFunction": "V.poke"}},
        ]}
        assert len(ro_reentrancy_leads(medium)) == 1

    def test_an_empty_map_contributes_nothing(self) -> None:
        empty = {"readOnlyReentrancy": [], "summary": {"total": 0}}
        assert ro_reentrancy_leads(empty) == []
        assert ro_reentrancy_leads(None) == []

    def test_a_malformed_artifact_degrades_rather_than_raising(self) -> None:
        assert ro_reentrancy_leads({"readOnlyReentrancy": "nope"}) == []
        assert ro_reentrancy_leads(
            {"readOnlyReentrancy": [{"viewFunction": "V.peek",
                                     "dirtyDuring": "nope"}]},
        )[0]["lane"] == "reentrancy-composition"

    def test_it_is_counted_as_its_own_source(self) -> None:
        briefing = build_briefing(
            [], build_protocol_model(), read_only_reentrancy=RO_REENTRANCY,
        )
        assert briefing["summary"]["leadsBySource"]["read-only-reentrancy"] == 1


class TestHonestAbsence:
    def test_a_producer_that_contributed_nothing_is_named(self) -> None:
        """"the producer did not run" and "it found nothing" are different, and
        the briefing refuses to guess which."""
        briefing = build_briefing([], build_protocol_model(), surface_sweep=SWEEP)
        note = " ".join(briefing["summary"]["notes"])
        assert "contributed no lead" in note
        assert "async-composition" in note
        assert "did not run, or it genuinely found nothing" in note

    def test_no_feeds_at_all_says_nothing_was_derived(self) -> None:
        briefing = build_briefing([], build_protocol_model())
        assert briefing["summary"]["leadCount"] == 0
        assert any("nothing was derived" in n for n in briefing["summary"]["notes"])

    def test_lead_counts_are_attributed_per_source(self) -> None:
        briefing = build_briefing(
            [], build_protocol_model(), surface_sweep=SWEEP,
            async_composition=ASYNC, known_exploits=EXPLOITS,
            adversary=ADVERSARY, taint=TAINT,
        )
        # Both hypotheses become leads; only the quantified one seeds the
        # ledger. An unquantified deviation is still worth a lane's attention —
        # it just has no number for p6 to work with.
        #
        # The twelve feeds this fixture hands nothing still get a zero row: a
        # source missing from the map and a source that produced no lead must
        # not look the same. (#3368, #3370, #3377, #3378, #3391, #3396, #3307)
        assert briefing["summary"]["leadsBySource"] == {
            "surface-sweep": 2, "async-composition": 2,
            "adversary-hypotheses": 2, "taint-flows": 2, "known-exploits": 1,
            "excessive-privilege": 0, "review-allocation": 0,
            "read-only-reentrancy": 0,
            "expected-policies": 0, "message-lifecycle": 0,
            "oapp-integration-misuse": 0, "config-interactions": 0,
            "lifecycle-review": 0, "value-flow-completeness": 0,
            "vm-semantic-diff": 0, "zk-provenance": 0, "monotonicity": 0,
        }
        assert briefing["summary"]["wiredLeadCount"] == 9
        assert len(briefing["profitabilitySeeds"]) == 1

    def test_structural_and_wired_leads_share_the_evidence_contract(self) -> None:
        """A lane cannot tell — and should not need to — whether a lead came
        from the source walk or an upstream artifact."""
        briefing = build_briefing(
            [], build_protocol_model(), surface_sweep=SWEEP, taint=TAINT,
        )
        for entry in briefing["laneBriefings"]:
            for lead in entry["leads"]:
                assert {"leadId", "question", "why", "factKind", "evidence"} <= set(
                    lead,
                )


# ── #3307: three more computed-and-discarded feeds ──────────────────────────

VM_DIFF = {"mismatches": [
    {"id": "VM-01", "category": "integer-model", "sourceEnv": "EVM",
     "destEnv": "zkEVM", "difference": "mulmod is not native on the destination",
     "impact": "an intermediate that never overflows on L1 can wrap on L2",
     "invariants": ["fee <= principal"]},
]}

ZK_MISMATCH = {"circuitHash": "0xc0", "regeneratedVkHash": "0xreg",
               "deployedVkHash": "0xdep", "vkMatch": False,
               "ceremonyVerified": True, "degraded": False}

MONO_RUN = {"status": "run", "contracts": [
    {"contract": "Vault", "file": "src/Vault.sol", "reviewLeads": [
        {"variable": "totalDeposited", "expected": "nondec", "verdict": "top",
         "reason": "the name promises growth but withdraw() lowers it",
         "evidence": [{"function": "withdraw", "effect": "noninc"}]},
    ]},
]}


class TestVmSemanticDiffFeed:
    def test_a_mismatch_becomes_a_cross_chain_lead(self) -> None:
        leads = vm_semantic_diff_leads(VM_DIFF)
        assert len(leads) == 1
        assert leads[0]["lane"] == "cross-chain"
        assert leads[0]["factKind"] == "vm-semantic-diff"
        assert "mulmod" in leads[0]["question"]
        assert leads[0]["factIds"] == ["VM-01"]

    def test_no_mismatch_manufactures_nothing(self) -> None:
        assert vm_semantic_diff_leads({"mismatches": []}) == []
        assert vm_semantic_diff_leads(None) == []
        # A row with neither a difference nor an impact carries no lead.
        assert vm_semantic_diff_leads({"mismatches": [{"id": "x"}]}) == []


class TestZkProvenanceFeed:
    def test_a_vk_mismatch_is_a_business_logic_lead(self) -> None:
        leads = zk_provenance_leads(ZK_MISMATCH)
        assert [lead["lane"] for lead in leads] == ["business-logic"]
        assert leads[0]["factKind"] == "zk-provenance"
        assert "does NOT match" in leads[0]["question"]

    def test_an_unverified_but_deployed_vk_still_leads(self) -> None:
        leads = zk_provenance_leads(
            {"vkMatch": "unknown", "deployedVkHash": "0xdep", "degraded": True},
        )
        assert len(leads) == 1
        assert "by hand" in leads[0]["question"]

    def test_an_unverified_ceremony_adds_its_own_lead(self) -> None:
        leads = zk_provenance_leads(dict(ZK_MISMATCH, ceremonyVerified=False))
        ids = {lead["leadId"] for lead in leads}
        assert "L-zk-vk-mismatch" in ids
        assert "L-zk-ceremony" in ids

    def test_a_bare_degraded_artifact_manufactures_nothing(self) -> None:
        # vkMatch unknown with NO deployed verifier is UNKNOWN, not a lead: an
        # absent toolchain must not fabricate a finding. (empty != clean, but a
        # non-fact is still not a fact)
        assert zk_provenance_leads(
            {"vkMatch": "unknown", "deployedVkHash": "unknown",
             "ceremonyVerified": "unknown", "degraded": True},
        ) == []
        assert zk_provenance_leads({}) == []
        assert zk_provenance_leads(None) == []


class TestMonotonicityFeed:
    def test_a_review_lead_becomes_an_accounting_lead(self) -> None:
        leads = monotonicity_leads(MONO_RUN)
        assert len(leads) == 1
        assert leads[0]["lane"] == "accounting"
        assert leads[0]["factKind"] == "monotonicity"
        assert "totalDeposited" in leads[0]["question"]
        # The per-contract read keeps the file the flattened top-level list drops.
        assert leads[0]["evidence"][0]["file"] == "src/Vault.sol"

    def test_a_skipped_run_manufactures_nothing(self) -> None:
        assert monotonicity_leads({"status": "skipped"}) == []
        assert monotonicity_leads(None) == []
        # A run whose contracts decided no review lead contributes nothing.
        assert monotonicity_leads(
            {"status": "run", "contracts": [
                {"contract": "C", "file": "C.sol", "reviewLeads": []},
            ]},
        ) == []


class TestAllThreeIntegrateIntoTheBriefing:
    def test_the_three_feeds_route_and_are_counted(self) -> None:
        briefing = build_briefing(
            [], build_protocol_model(),
            vm_semantic_diff=VM_DIFF, zk_provenance=ZK_MISMATCH,
            monotonicity=MONO_RUN,
        )
        by_lane = {e["lane"]: e for e in briefing["laneBriefings"]}
        assert by_lane["cross-chain"]["leadCount"] >= 1
        assert by_lane["business-logic"]["leadCount"] >= 1
        assert by_lane["accounting"]["leadCount"] >= 1
        src = briefing["summary"]["leadsBySource"]
        assert src["vm-semantic-diff"] == 1
        assert src["zk-provenance"] == 1
        assert src["monotonicity"] == 1
        # Same evidence contract as every other feed.
        for lane in ("cross-chain", "business-logic", "accounting"):
            for lead in by_lane[lane]["leads"]:
                assert {"leadId", "question", "why", "factKind", "evidence"} <= set(
                    lead,
                )
