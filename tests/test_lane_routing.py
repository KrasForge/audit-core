"""The lane-briefing routing gaps: absent lanes, and four more idle producers.

#3396 the spec-conformance lane could never receive a briefing, and the Phase-4
lead reads "no lead" as "no matching structure" — so a lane with no routing key
was told its bug class was absent from the target.
#3397 the conditional account-abstraction lane, with a routing key from day one
rather than the #3396 gap repeated.
#3368 message-lifecycle / oapp-integration-misuse / config-interactions /
lifecycle-review, all surfaced in the `audit://` map and routed nowhere.
#3370 value-flow-completeness, whose every entry already IS a candidate finding,
and the two-instance harness, whose break reached the candidate stream anonymous.

The shared contract with the #3316-#3319 feeds holds: a feed that produced
nothing contributes nothing, and the briefing never invents a lead to fill a gap.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.doctor import _JOINS, run_doctor
from audit_core.phases.p4_manual_review.lane_briefing import (
    ROUTABLE_LANES,
    briefing_for_lane,
    build_briefing,
    build_protocol_model,
    config_interaction_leads,
    expected_policy_leads,
    extract_structural_facts,
    lifecycle_review_leads,
    message_lifecycle_leads,
    oapp_misuse_leads,
    value_flow_completeness_leads,
)

_ROOT = Path(__file__).resolve().parents[1]
_LEAD_AGENT = _ROOT / ".claude" / "agents" / "manual-reviewer.md"

POLICIES = {"status": "run", "policies": [
    {"id": "EP-1", "source": "natspec", "locus": "contracts/Vault.sol:214",
     "function": "distribute", "category": "reward-basis", "valueAffecting": True,
     "statement": "rewards are split by time-weighted stake, not by balance",
     "checkHint": "compare the divisor against the time-weighted accumulator"},
    {"id": "EP-2", "source": "doc", "locus": "pause", "function": "pause",
     "category": "behavioral", "valueAffecting": False,
     "statement": "only the guardian may pause"},
]}

RECON = {"specDrift": [
    {"docSource": "README.md", "claim": "withdrawals are always permissionless",
     "actual": "withdraw() has onlyOwner", "location": "contracts/Vault.sol:88",
     "severity": "high"},
]}

MSG_LIFECYCLE = {
    "channel": {"channelId": "eid-101-to-eid-102"},
    "unreachableStates": ["Refunded"],
    "edgeCases": [
        {"id": "MLA-001", "title": "a cleared payload is committed again",
         "transitionSequence": ["verify", "commit", "clear", "commit"],
         "safetyInvariant": "a guid commits at most once",
         "failureMode": "double credit on the destination",
         "replayClass": "same-chain-replay", "derivedFrom": "target"},
        {"id": "MLA-002", "title": "the generic verify/commit template case",
         "safetyInvariant": "n/a", "derivedFrom": "template"},
    ],
}

OAPP = {"scenarios": [
    {"id": "OAM-1", "title": "a compose hook that always reverts",
     "targetHook": "lzCompose", "violatedAssumption": "the OApp hook returns",
     "category": "hook-misuse", "severity": "high",
     "protocolConsequence": "the message is stuck", "oappConsequence": "no receipt",
     "preconditions": ["the OApp registers a compose hook"]},
]}

CONFIG = {
    "scenarios": [
        {"id": "CFG-1", "title": "override points at a retired send library",
         "description": "the OApp override survives the default rotation.",
         "category": "precedence", "severity": "high",
         "affectedModules": ["SendUln302"], "failureMode": "messages stop sending",
         "invariantTest": "the resolved library is always a registered one",
         "preconditions": ["an override is set"]},
    ],
    "suspiciousTransitions": [
        {"id": "CFT-1", "fromEra": "uln301", "toEra": "uln302",
         "changedSurface": "defaultReceiveLib", "risk": "in-flight messages verify "
         "against the new library", "inFlightImpact": "stranded",
         "mitigatedByGrace": False},
    ],
}

LIFECYCLE = {"items": [
    {"id": "LC001", "state": "Prepared", "entryFunctions": ["prepare"],
     "exitFunctions": [], "files": ["contracts/TransactionManager.sol"],
     "hazard": "no-exit", "invariant": "an entered state can always be left",
     "reviewerPrompt": "In state 'Prepared', confirm there is a reachable exit.",
     "severity": "high"},
]}

COMPLETENESS = {"status": "run", "nodesAnalyzed": 4, "findingCount": 2, "findings": [
    {"id": "NS-1", "template": "sink-no-drain", "node": "protocolFees",
     "contract": "Vault", "file": "contracts/Vault.sol", "line": 42,
     "inflows": ["Vault.sol:collect"], "outflows": [], "severity": "high",
     "confidence": "medium", "intentSuppressed": False,
     "rationale": "credited by collect(), drained by nothing"},
    {"id": "NS-2", "template": "sink-no-drain", "node": "burnPool",
     "contract": "Vault", "file": "contracts/Vault.sol", "line": 51,
     "inflows": ["Vault.sol:burn"], "outflows": [], "intentSuppressed": True,
     "rationale": "expected-policies marks this a deliberate burn"},
]}

AA_SOURCE = """
import {PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";

contract Wallet {
  function validateUserOp(PackedUserOperation calldata op, bytes32 h, uint256 f)
      external returns (uint256) {
    return 0;
  }

  function installModule(uint256 moduleTypeId, address module, bytes calldata d)
      external {
    modules[moduleTypeId] = module;
  }

  function redelegate(address next) external {
    delegateDesignation = next;
    emit Delegated(next);
  }
}
"""

PLAIN_SOURCE = """
contract Counter {
  uint256 public count;
  function increment() external { count += 1; }
}
"""


def _lanes(**kw) -> dict:
    briefing = build_briefing([], build_protocol_model(), **kw)
    return {e["lane"]: [x["leadId"] for x in e["leads"]]
            for e in briefing["laneBriefings"]}


def _dispatched_lanes() -> set[str]:
    """The lane names `manual-reviewer.md` fans out to, minus `-reviewer`."""
    text = _LEAD_AGENT.read_text(encoding="utf-8")
    body = text[text.index("## Specialists"):]
    return {
        m.removesuffix("-reviewer")
        for m in re.findall(r"^- `([a-z0-9-]+-reviewer)`", body, re.M)
    }


# ── #3396: no dispatched lane may be unaddressable ──────────────────────


class TestRoutableLanes:
    def test_every_dispatched_lane_has_a_routing_key(self) -> None:
        """The acceptance test for #3396, and the guard that stops the next lane
        from repeating it: `spec-conformance` was dispatched for months while the
        string did not occur in `lane_briefing.py` at all."""
        missing = sorted(_dispatched_lanes() - set(ROUTABLE_LANES))
        assert not missing, (
            f"lane(s) manual-reviewer dispatches that lane_briefing can never "
            f"emit an entry for: {missing}. Their specialists read the absence "
            f"as 'this target has no such structure'."
        )

    def test_an_empty_target_still_gets_an_entry_for_every_lane(self) -> None:
        briefing = build_briefing([], build_protocol_model())
        assert [e["lane"] for e in briefing["laneBriefings"]] == sorted(
            ROUTABLE_LANES,
        )
        assert briefing["summary"]["lanesRoutable"] == sorted(ROUTABLE_LANES)
        # "briefed" still means "got a lead", which is what it always meant.
        assert briefing["summary"]["lanesBriefed"] == []

    def test_an_empty_spec_conformance_entry_says_why_it_is_empty(self) -> None:
        """"no policies were reconstructed" and "the implementation matches its
        intent" are different claims, and only one of them is true here."""
        briefing = build_briefing([], build_protocol_model())
        entry = next(
            e for e in briefing["laneBriefings"] if e["lane"] == "spec-conformance"
        )
        assert entry["leadCount"] == 0
        assert "reconstructed no policy" in entry["reason"]

    def test_a_lane_with_no_key_is_told_the_absence_is_not_derived(self) -> None:
        """The inverse of the fix: a lane the briefing cannot address must never
        be handed the "absence is derived" note."""
        slice_ = briefing_for_lane(
            build_briefing([], build_protocol_model()), "quantum-reviewer",
        )
        assert slice_["routable"] is False
        assert "NOT derived" in slice_["note"]

    def test_a_routable_empty_lane_keeps_the_derived_absence_note(self) -> None:
        slice_ = briefing_for_lane(
            build_briefing([], build_protocol_model()), "upgradeability",
        )
        assert slice_["routable"] is True
        assert "derived, not an omission" in slice_["note"]

    def test_an_old_briefing_missing_a_routable_lane_says_re_run(self) -> None:
        """An artifact written before the routable-lane set has no entry for the
        lane at all. That absence was not derived from the target either, so it
        must not borrow the derived-absence note."""
        stale = {"laneBriefings": [], "protocolModel": {}}
        slice_ = briefing_for_lane(stale, "spec-conformance")
        assert slice_["routable"] is True
        assert "Re-run lane_briefing" in slice_["note"]

    def test_a_policy_reaches_the_spec_conformance_lane_with_its_locus(self) -> None:
        lanes = _lanes(policies=POLICIES, recon=RECON)
        assert "L-policy-EP-1" in lanes["spec-conformance"]
        lead = next(
            x for e in build_briefing(
                [], build_protocol_model(), policies=POLICIES,
            )["laneBriefings"] if e["lane"] == "spec-conformance"
            for x in e["leads"] if x["leadId"] == "L-policy-EP-1"
        )
        assert lead["evidence"][0]["file"] == "contracts/Vault.sol"
        assert lead["evidence"][0]["line"] == 214
        assert "time-weighted stake" in lead["question"]

    def test_value_affecting_policies_lead(self) -> None:
        ids = [x["leadId"] for x in expected_policy_leads(POLICIES)]
        assert ids.index("L-policy-EP-1") < ids.index("L-policy-EP-2")

    def test_spec_drift_becomes_its_own_lead(self) -> None:
        leads = expected_policy_leads(None, RECON)
        assert [x["leadId"] for x in leads] == ["L-drift-01"]
        assert "permissionless" in leads[0]["question"]
        assert leads[0]["evidence"][0]["line"] == 88

    def test_the_shared_stated_intent_model_is_unchanged(self) -> None:
        """#3396 adds per-lane leads; it does not move the data."""
        model = build_protocol_model(policies=POLICIES)
        assert [p["id"] for p in model["statedIntent"]] == ["EP-1"]


# ── #3397: the conditional account-abstraction lane ─────────────────────


class TestAccountAbstractionLane:
    def test_an_aa_target_gets_leads_with_loci(self) -> None:
        facts = extract_structural_facts([("src/Wallet.sol", AA_SOURCE)])
        kinds = {f.kind for f in facts}
        assert {"aa-validation", "aa-module-install", "aa-delegated-eoa"} <= kinds
        for f in facts:
            if f.kind.startswith("aa-"):
                assert f.file == "src/Wallet.sol" and f.line > 0 and f.fragment

        slice_ = briefing_for_lane(
            build_briefing(facts, build_protocol_model()), "account-abstraction",
        )
        assert slice_["leadCount"] == 3

    def test_a_non_aa_target_gets_an_explicit_na_not_an_absent_entry(self) -> None:
        facts = extract_structural_facts([("src/Counter.sol", PLAIN_SOURCE)])
        briefing = build_briefing(facts, build_protocol_model())
        entry = next(
            e for e in briefing["laneBriefings"]
            if e["lane"] == "account-abstraction"
        )
        assert entry["leadCount"] == 0
        assert "no account-abstraction structure" in entry["reason"]

    def test_a_non_aa_file_contributes_no_aa_fact(self) -> None:
        """The scope marker mirrors the detectors' own, so an ordinary contract
        with an `execute()` is not dragged into the AA lane."""
        src = "contract Router { function execute(bytes calldata d) external {} }"
        kinds = {f.kind for f in extract_structural_facts([("R.sol", src)])}
        assert not any(k.startswith("aa-") for k in kinds)

    def test_the_lane_questions_are_semantic_not_detector_restatements(self) -> None:
        facts = extract_structural_facts([("src/Wallet.sol", AA_SOURCE)])
        slice_ = briefing_for_lane(
            build_briefing(facts, build_protocol_model()), "account-abstraction",
        )
        joined = " ".join(x["question"] for x in slice_["leads"])
        assert "who ends up funding this user-op" in joined
        assert "ordering problem" in joined
        assert "delegation lifecycle" in joined

    def test_the_agent_file_exists_and_is_least_privilege(self) -> None:
        agent = _ROOT / ".claude" / "agents" / "account-abstraction-reviewer.md"
        text = agent.read_text(encoding="utf-8")
        tools = re.search(r"^tools: (.+)$", text, re.M)
        assert tools, "the agent has no tools: frontmatter"
        granted = {t.strip() for t in tools.group(1).split(",")}
        # Same grant as the other lanes: read/search, the four recorders, and
        # the framework-repair escalation every agent carries -- `Agent` to
        # spawn `tool-debugger`, and `record_tool_defect` so a mid-run fix to
        # audit-core itself is on the record rather than invisible.
        assert granted == {
            "Read", "Grep", "Glob",
            "Agent",
            "mcp__audit-core__add_finding",
            "mcp__audit-core__add_suspicious_site",
            "mcp__audit-core__promote_to_exploit_candidate",
            "mcp__audit-core__add_untested_invariant",
            "mcp__audit-core__record_tool_defect",
        }


# ── #3368: the lifecycle / composition feeds ────────────────────────────


class TestLifecycleCompositionFeeds:
    def test_a_message_lifecycle_edge_case_reaches_both_owning_lanes(self) -> None:
        lanes = _lanes(message_lifecycle=MSG_LIFECYCLE)
        assert "L-msg-MLA-001-cross-chain" in lanes["cross-chain"]
        assert "L-msg-MLA-001-reentrancy-composition" in lanes[
            "reentrancy-composition"
        ]

    def test_a_template_derived_edge_case_is_reported_not_briefed(self) -> None:
        """The producer sets derivedFrom=template when it could extract no
        lifecycle from the target, so those cases describe the tool's own
        machine. Briefing one would name state the target does not have."""
        ids = [x["leadId"] for x in message_lifecycle_leads(MSG_LIFECYCLE)]
        assert not any("MLA-002" in i for i in ids)
        notes = build_briefing(
            [], build_protocol_model(), message_lifecycle=MSG_LIFECYCLE,
        )["summary"]["notes"]
        assert any("derivedFrom=template" in n for n in notes)

    def test_an_unreachable_lifecycle_state_becomes_a_lead(self) -> None:
        lanes = _lanes(message_lifecycle=MSG_LIFECYCLE)
        assert "L-msg-unreachable" in lanes["cross-chain"]

    def test_an_oapp_misuse_scenario_reaches_cross_chain(self) -> None:
        lanes = _lanes(oapp_misuse=OAPP)
        assert "L-oapp-OAM-1" in lanes["cross-chain"]
        lead = oapp_misuse_leads(OAPP)[0]
        assert "the OApp hook returns" in lead["question"]

    def test_config_scenarios_and_era_transitions_reach_business_logic(self) -> None:
        lanes = _lanes(config_interactions=CONFIG)
        assert "L-config-CFG-1" in lanes["business-logic"]
        assert "L-config-era-CFT-1" in lanes["business-logic"]

    def test_an_era_transition_with_no_grace_says_so(self) -> None:
        era = next(
            x for x in config_interaction_leads(CONFIG)
            if x["leadId"] == "L-config-era-CFT-1"
        )
        assert "No grace period" in era["why"]

    def test_a_lifecycle_state_reaches_business_logic_with_its_prompt(self) -> None:
        lanes = _lanes(lifecycle_review=LIFECYCLE)
        assert "L-lifecycle-LC001" in lanes["business-logic"]
        lead = lifecycle_review_leads(LIFECYCLE)[0]
        assert lead["question"].startswith("In state 'Prepared'")
        # #3368 asks for a "state-machine lane"; there is no such specialist, so
        # the lead says where the lens went instead of dropping the distinction.
        assert "no separate state-machine lane" in lead["why"]

    def test_the_cap_note_counts_briefable_rows_not_raw_ones(self) -> None:
        """A feed whose surplus is all template-derived caps nothing, so claiming
        a cap would over-report exactly as badly as dropping the tail silently
        under-reports."""
        many_templates = dict(MSG_LIFECYCLE, edgeCases=[
            *MSG_LIFECYCLE["edgeCases"],
            *[{"id": f"MLA-T{n:02d}", "title": f"template {n}",
               "derivedFrom": "template"} for n in range(20)],
        ])
        notes = build_briefing(
            [], build_protocol_model(), message_lifecycle=many_templates,
        )["summary"]["notes"]
        assert not any("capped at" in n for n in notes)
        assert any("derivedFrom=template" in n for n in notes)

    def test_a_genuinely_long_feed_says_what_was_capped(self) -> None:
        long_lifecycle = {"items": [
            dict(LIFECYCLE["items"][0], id=f"LC{n:03d}", state=f"S{n}")
            for n in range(20)
        ]}
        notes = build_briefing(
            [], build_protocol_model(), lifecycle_review=long_lifecycle,
        )["summary"]["notes"]
        assert any("lifecycle-review items (20 item(s))" in n for n in notes)

    def test_an_absent_feed_contributes_nothing(self) -> None:
        assert message_lifecycle_leads(None) == []
        assert oapp_misuse_leads({}) == []
        assert config_interaction_leads({"scenarios": []}) == []
        assert lifecycle_review_leads({"items": "not a list"}) == []

    def test_each_new_feed_is_counted_separately(self) -> None:
        summary = build_briefing(
            [], build_protocol_model(), message_lifecycle=MSG_LIFECYCLE,
            oapp_misuse=OAPP, config_interactions=CONFIG,
            lifecycle_review=LIFECYCLE,
        )["summary"]
        assert summary["leadsBySource"]["message-lifecycle"] == 3
        assert summary["leadsBySource"]["oapp-integration-misuse"] == 1
        assert summary["leadsBySource"]["config-interactions"] == 2
        assert summary["leadsBySource"]["lifecycle-review"] == 1


# ── #3370: the negative-space feed ──────────────────────────────────────


class TestValueFlowCompletenessFeed:
    def test_a_missing_mechanism_becomes_a_lead_with_its_locus(self) -> None:
        lanes = _lanes(value_flow_completeness=COMPLETENESS)
        assert "L-negspace-NS-1" in lanes["accounting"]
        lead = value_flow_completeness_leads(COMPLETENESS)[0]
        assert lead["evidence"][0]["file"] == "contracts/Vault.sol"
        assert lead["evidence"][0]["line"] == 42

    def test_an_intent_suppressed_entry_is_not_briefed(self) -> None:
        """expected-policies already judged that one a deliberate sink."""
        ids = [x["leadId"] for x in value_flow_completeness_leads(COMPLETENESS)]
        assert "L-negspace-NS-2" not in ids

    def test_a_run_that_did_not_decide_contributes_nothing(self) -> None:
        """"skipped" is not "found nothing", and a lead that reads as "checked"
        is worse than no lead."""
        skipped = dict(COMPLETENESS, status="skipped")
        assert value_flow_completeness_leads(skipped) == []


# ── the routed-feed roster ──────────────────────────────────────────────


class TestLeadsBySource:
    def test_every_routed_feed_has_a_row_even_at_zero(self) -> None:
        """A source missing from the map and a source that produced nothing must
        not look the same, which is the "empty != clean" rule applied to the
        briefing's own inputs. This also pins the seventeen-producer count the
        routed-feed module comment states: a feed added without a row here (or
        the reverse) is exactly the drift that comment exists to catch."""
        summary = build_briefing([], build_protocol_model())["summary"]
        assert set(summary["leadsBySource"]) == {
            "surface-sweep", "async-composition", "adversary-hypotheses",
            "taint-flows", "known-exploits",
            "excessive-privilege", "review-allocation", "read-only-reentrancy",
            "expected-policies",
            "message-lifecycle", "oapp-integration-misuse", "config-interactions",
            "lifecycle-review", "value-flow-completeness",
            # #3307: the last three computed-and-discarded feeds.
            "vm-semantic-diff", "zk-provenance", "monotonicity",
        }
        assert set(summary["leadsBySource"].values()) == {0}


# ── the doctor id-joins over the new edges ──────────────────────────────


class TestBriefingJoins:
    def test_every_new_producer_has_a_join(self) -> None:
        named = {j.name for j in _JOINS}
        for producer in (
            "message-lifecycle", "oapp-integration-misuse", "config-interactions",
            "lifecycle-review", "value-flow-completeness", "expected-policies",
        ):
            assert f"{producer}→briefing" in named

    def _run(self, tmp_path: Path, briefing: dict) -> dict:
        import json

        for phase, name, payload in (
            ("p2_threat_modeling", "message-lifecycle.json", MSG_LIFECYCLE),
            ("p2_threat_modeling", "expected-policies.json", POLICIES),
            ("p4_manual_review", "lane-briefing.json", briefing),
        ):
            d = tmp_path / phase
            d.mkdir(parents=True, exist_ok=True)
            (d / name).write_text(json.dumps(payload))
        return run_doctor(tmp_path)

    def test_a_resolving_join_is_clean(self, tmp_path: Path) -> None:
        briefing = build_briefing(
            [], build_protocol_model(), message_lifecycle=MSG_LIFECYCLE,
            policies=POLICIES,
        )
        joins = [
            f for f in self._run(tmp_path, briefing)["findings"]
            if f["check"] == "id-join"
        ]
        assert joins == [], [f["message"] for f in joins]

    def test_a_briefing_referencing_unknown_ids_is_a_broken_join(
        self, tmp_path: Path,
    ) -> None:
        briefing = build_briefing(
            [], build_protocol_model(), message_lifecycle=MSG_LIFECYCLE,
            policies=POLICIES,
        )
        for entry in briefing["laneBriefings"]:
            for lead in entry["leads"]:
                if lead["factKind"] == "expected-policy":
                    lead["factIds"] = ["EP-999"]
        broken = [
            f for f in self._run(tmp_path, briefing)["findings"]
            if f["check"] == "id-join" and "expected-policies" in f["message"]
        ]
        assert broken, "an unresolvable policy reference must be a broken join"

    def test_one_feed_running_alone_does_not_break_the_others(
        self, tmp_path: Path,
    ) -> None:
        """Every feed pools its leads into `laneBriefings[].leads`, so a join
        that did not filter by `factKind` would call a policy-only briefing a
        0%-hit-rate join against message-lifecycle."""
        briefing = build_briefing(
            [], build_protocol_model(), policies=POLICIES,
        )
        joins = [
            f for f in self._run(tmp_path, briefing)["findings"]
            if f["check"] == "id-join"
        ]
        assert joins == [], [f["message"] for f in joins]
