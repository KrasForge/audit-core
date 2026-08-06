"""Phase 5 — the design-to-code temporal lowering (#3355).

#3355 was re-scoped by its own comment: the design level is covered by the
modelcheck track (#3362), so what is open is checking the SAME properties on the
actual Solidity. These tests pin the three lowerings and, more importantly, the
two things that must not happen: no fabricated expression, and nothing marked
verified.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.phases.p5_dynamic_analysis import temporal_invariants as ti
from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import (
    EVIDENCE_RANK,
    from_temporal_invariants,
)

DESIGN = {
    "status": "run",
    "model": {"stateVars": [
        {"name": "status", "type": "Str", "init": "Open"},
        {"name": "totalAssets", "type": "Int", "init": "0"},
        {"name": "totalDebt", "type": "Int", "init": "0"},
    ]},
    "properties": [
        {"name": "solvency", "kind": "safety",
         "formula": "[](totalAssets >= totalDebt)",
         "description": "Assets always cover liabilities."},
        {"name": "funds_recoverable", "kind": "liveness",
         "formula": "always((totalAssets > 0) implies eventually(can_withdraw))",
         "description": "Any positive balance can eventually be withdrawn."},
        {"name": "no_deadlock", "kind": "deadlock",
         "formula": "always(enabled(deposit) or enabled(withdraw))",
         "description": "At least one action is always enabled."},
        {"name": "pause_reachable", "kind": "reachability",
         "formula": "<>(paused)", "description": "Pause is reachable."},
        {"name": "ordering_independent", "kind": "safety",
         "formula": "[](OrderingIndependent(price))",
         "description": "price is order-invariant."},
    ],
    "results": [
        {"invariant": "solvency", "status": "holds", "tool": "quint"},
        {"invariant": "funds_recoverable", "status": "skipped", "tool": "none"},
    ],
    "permanentLockLeads": [
        {"machine": "Status", "state": "Locked", "property": "no_permanent_lock",
         "formula": "AG(is_locked implies EF not is_locked)", "ltlWouldPass": True},
        {"machine": "Status", "state": "Locked", "property": "funds_recoverable",
         "formula": "AG(balance > 0 implies EF can_withdraw)"},
    ],
}

POLICIES = {"policies": [
    {"id": "P9", "statement": "reward accrues on stake, not balance",
     "valueAffecting": True, "checkHint": "open claim() and confirm"},
]}


def _by_id(result, prefix: str):
    return [i for i in result.invariants if i.id.startswith(prefix)]


def _named(result, name: str):
    return next(i for i in result.invariants if i.designProperty == name)


class TestSafetyLowering:
    def test_bindable_predicate_becomes_a_ground_assertion(self):
        entry = _named(ti.build(DESIGN), "solvency")
        assert entry.route == "assertion"
        assert entry.expression == "target.totalAssets() >= target.totalDebt()"

    def test_unbindable_predicate_gets_no_expression(self):
        # An expression that does not bind breaks `forge build` for the whole
        # repository (#3301), so an unbindable predicate must be carried WITHOUT
        # an expression rather than guessed at.
        entry = _named(ti.build(DESIGN), "ordering_independent")
        assert entry.expression == ""
        assert entry.route == "review"

    def test_a_word_shaped_operator_blocks_the_assertion_route(self):
        # Quint writes `and` / `not` where Solidity writes `&&` / `!`. Emitting the
        # predicate verbatim would break `forge build` for the whole repository,
        # and rewriting it means guessing at precedence, so it takes the review
        # route with no expression.
        accessors = ti.Accessors(frozenset({"a", "b"}))
        assert accessors.binds("a >= b")
        assert not accessors.binds("a > 0 and b > 0")
        assert not accessors.binds("not a")

    def test_string_typed_state_var_is_not_an_accessor(self):
        # `status` is the enum lifecycle variable; asserting on it needs the enum
        # type the model does not carry, so binding it would emit uncompilable
        # Solidity.
        accessors = ti.accessors_from_model(DESIGN["model"])
        assert "status" not in accessors.names
        assert {"totalAssets", "totalDebt"} == set(accessors.names)


class TestTemporalLowering:
    def test_liveness_becomes_a_bounded_horizon_aggregate(self):
        entry = _named(ti.build(DESIGN), "funds_recoverable")
        assert entry.route == "fuzz"
        assert "stepsSince_funds_recoverable" in entry.aggregate
        assert str(ti.DEFAULT_HORIZON) in entry.aggregate
        assert entry.expression == ""

    def test_the_aggregate_says_a_horizon_is_not_a_proof(self):
        entry = _named(ti.build(DESIGN), "funds_recoverable")
        assert "not a proof" in entry.aggregate

    def test_deadlock_becomes_a_per_step_aggregate(self):
        entry = _named(ti.build(DESIGN), "no_deadlock")
        assert entry.route == "fuzz"
        assert "anyCallSucceeded" in entry.aggregate

    def test_reachability_becomes_a_bounded_goal(self):
        entry = _named(ti.build(DESIGN), "pause_reachable")
        assert entry.route == "fuzz"
        assert "reached_pause_reachable" in entry.aggregate


class TestEvidence:
    def test_only_a_checker_verdict_earns_model_verified(self):
        result = ti.build(DESIGN)
        assert _named(result, "solvency").evidence == ti.MODEL_VERIFIED
        # `skipped` is what every run without a checker binary produces; it must
        # never be promoted.
        assert _named(result, "funds_recoverable").evidence == ti.DESIGN_STATED
        assert _named(result, "no_deadlock").evidence == ti.DESIGN_STATED
        assert result.modelVerified == 1

    def test_nothing_is_marked_verified_at_the_code_level(self):
        # The design verdict travels on designStatus. Whether the code agrees is
        # the open question this phase exists to raise, so no entry may claim it.
        for entry in ti.build(DESIGN).invariants:
            assert not getattr(entry, "verified", False)
            assert entry.designStatus in {"holds", "violated", "skipped", "error"}

    def test_the_verified_invariants_block_is_read_not_just_rendered(self):
        # `verifiedInvariants` is the #2087 hand-off block, filtered to what the
        # checker established. Reading it here is what makes it a consumed edge
        # rather than a rendered view nobody re-reads.
        design = {**DESIGN, "results": [], "verifiedInvariants": [
            {"invariant": "solvency", "verified": True, "source": "model-check"},
        ]}
        assert _named(ti.build(design), "solvency").evidence == ti.MODEL_VERIFIED

    def test_an_unverified_seed_is_not_promoted(self):
        # `verified: True` only ever comes from a checker verdict; anything else
        # in that block must not be read as one.
        design = {**DESIGN, "results": [], "verifiedInvariants": [
            {"invariant": "solvency", "verified": False},
        ]}
        assert _named(ti.build(design), "solvency").evidence == ti.DESIGN_STATED

    def test_model_verified_outranks_a_mechanically_derived_entry(self):
        assert EVIDENCE_RANK["model-verified"] > EVIDENCE_RANK["source-derived"]
        assert EVIDENCE_RANK["design-stated"] == EVIDENCE_RANK["source-derived"]


class TestPermanentLockLowering:
    def test_one_check_per_state_not_one_per_property(self):
        leads = _by_id(ti.build(DESIGN), "TINV-L")
        assert len(leads) == 1
        assert leads[0].state == "Locked"
        assert "no_permanent_lock" in leads[0].designProperty
        assert "funds_recoverable" in leads[0].designProperty

    def test_the_lead_routes_to_formal_and_says_ltl_would_have_missed_it(self):
        lead = _by_id(ti.build(DESIGN), "TINV-L")[0]
        assert lead.route == "formal"
        assert lead.designStatus == "violated"
        assert "fairness assumption" in lead.notes


class TestPolicyLowering:
    def test_a_policy_the_design_model_already_carries_is_not_duplicated(self):
        design = {
            **DESIGN,
            "properties": [*DESIGN["properties"], {
                "name": "policy_P9", "kind": "conformance",
                "formula": "always(Policy_P9)",
                "description": "reward accrues on stake, not balance"}],
        }
        result = ti.build(design, expected_policies=POLICIES)
        names = [i.designProperty for i in result.invariants]
        assert names.count("policy_P9") == 1

    def test_a_policy_the_design_model_missed_is_still_carried(self):
        result = ti.build(DESIGN, expected_policies=POLICIES)
        entry = _named(result, "policy_P9")
        assert entry.kind == "conformance"
        assert entry.route == "review"
        # No fabricated expression: turning prose into Solidity would be asserted,
        # pass, and be read as coverage.
        assert entry.expression == ""
        assert entry.notes == "open claim() and confirm"

    def test_non_value_affecting_policies_are_not_carried(self):
        result = ti.build(DESIGN, expected_policies={"policies": [
            {"id": "P0", "statement": "events are emitted", "valueAffecting": False},
        ]})
        assert not [i for i in result.invariants if i.id.startswith("TINV-P")]


class TestDegradation:
    def test_absent_design_artifact_is_skipped_with_a_reason(self):
        for payload in (None, {}, "nope"):
            result = ti.build(payload)
            assert result.status == "skipped"
            assert "design-model-check.json" in result.skippedReason
            assert result.invariants == []

    def test_malformed_entries_never_raise(self):
        result = ti.build({"properties": ["nope", {}, {"name": "x"}],
                           "permanentLockLeads": ["nope", {}],
                           "results": "nope", "model": "nope"})
        assert result.status == "run"
        assert result.invariants == []

    def test_no_ground_expression_is_reported_as_unknown_not_clean(self):
        result = ti.build({"properties": [
            {"name": "p", "kind": "safety", "formula": "[](Something)"}]})
        assert "UNKNOWN, not clean" in result.notes


class TestConsolidationEdge:
    def test_candidates_reach_the_consolidated_pool(self):
        result = ti.build(DESIGN)
        candidates = from_temporal_invariants(result.to_dict())
        assert len(candidates) == len(result.invariants)
        assert all(
            c.artifact == "p5_dynamic_analysis/temporal-invariants.json"
            for c in candidates
        )
        solvency = next(
            c for c in candidates if c.expression.startswith("target.totalAssets"))
        assert solvency.evidence == "model-verified"

    def test_the_aggregate_recipe_travels_with_the_description(self):
        # A temporal property with no ground expression still has to tell the
        # harness author what the handler must maintain.
        candidates = from_temporal_invariants(ti.build(DESIGN).to_dict())
        assert any("stepsSince_funds_recoverable" in c.description
                   for c in candidates)

    def test_malformed_payload_yields_nothing(self):
        assert from_temporal_invariants(None) == []
        assert from_temporal_invariants({"invariants": "nope"}) == []

    def test_the_lowered_assertion_reaches_the_consolidated_artifact(self):
        # The end of the chain #3355 exists to close: a design-level property
        # arrives in `invariants-consolidated.json` carrying an expression, which
        # is what `invariant_suite` compiles into a runnable assertion. Without
        # this edge the lowering would be one more producer with no reader.
        from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import (
            build as consolidate_build,
        )

        artifact = consolidate_build(
            {"temporal_invariants": ti.build(DESIGN).to_dict()})
        entries = artifact.invariants
        assert entries
        solvency = next(
            e for e in entries
            if e.expression == "target.totalAssets() >= target.totalDebt()")
        assert solvency.evidence == "model-verified"
        assert solvency.machineCheckable
        assert artifact.coverage["machineCheckableClaimed"] >= 1
        assert artifact.bySource == {
            "p5_dynamic_analysis/temporal-invariants.json": len(
                ti.build(DESIGN).invariants),
        }

    def test_model_verified_sorts_above_a_design_stated_entry(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import (
            build as consolidate_build,
        )

        entries = consolidate_build(
            {"temporal_invariants": ti.build(DESIGN).to_dict()}).invariants
        evidences = [e.evidence for e in entries]
        assert evidences[0] == "model-verified"


class TestShell:
    def test_run_returns_a_serialisable_artifact(self, tmp_path: Path):
        result = ti.run_temporal_invariants(
            tmp_path, design_model_check=DESIGN, expected_policies=POLICIES,
            output_dir=tmp_path)
        assert result.status == "run"
        json.dumps(result.to_dict())

    def test_run_without_the_design_artifact_degrades(self, tmp_path: Path):
        result = ti.run_temporal_invariants(tmp_path)
        assert result.status == "skipped"
        assert result.skippedReason


class TestCliSurface:
    """CLI ⇄ MCP parity, and that the subcommand actually writes its artifact."""

    def test_subcommand_is_registered_with_its_alias(self):
        from audit_core.cli import _subparser_action, build_parser

        choices = _subparser_action(build_parser(include_packs=False)).choices
        assert "temporal-invariants" in choices
        assert choices["tinv"] is choices["temporal-invariants"]

    def test_end_to_end_writes_the_json_and_the_md_sibling(
        self, tmp_path: Path, capsys,
    ):
        from audit_core.cli import build_parser

        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        out = tmp_path / "out"
        p2 = out / "p2_threat_modeling"
        p2.mkdir(parents=True)
        (p2 / "design-model-check.json").write_text(json.dumps(DESIGN))
        (p2 / "expected-policies.json").write_text(json.dumps(POLICIES))

        args = build_parser(include_packs=False).parse_args(
            ["temporal-invariants", str(repo), "--output-dir", str(out)])
        args.func(args)
        capsys.readouterr()

        written = json.loads(
            (out / "p5_dynamic_analysis" / "temporal-invariants.json").read_text())
        assert written["status"] == "run"
        assert written["modelVerified"] == 1
        assert (out / "p5_dynamic_analysis" / "temporal-invariants.md").is_file()

    def test_absent_design_artifact_stamps_and_skips(self, tmp_path: Path, capsys):
        # The whole point of the stamp: "0 candidates" because p2 never ran must
        # not read as "the design has no temporal properties".
        from audit_core.cli import build_parser

        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        out = tmp_path / "out"
        args = build_parser(include_packs=False).parse_args(
            ["temporal-invariants", str(repo), "--output-dir", str(out)])
        args.func(args)
        capsys.readouterr()

        written = json.loads(
            (out / "p5_dynamic_analysis" / "temporal-invariants.json").read_text())
        assert written["status"] == "skipped"
        assert written["skippedReason"]
        assert "p2_threat_modeling/design-model-check.json" in (
            written["incomplete"]["missingUpstream"])
