"""The two-instance harness reaches the finding stream and the report. (#3370)

A harness violation IS a finding. The manifest carries no violation channel of
its own, so the break lands in ``test-results.json`` -- the scaffold is written
into ``test/audit-core/``, which is exactly the glob the p5 invariant campaign
fuzzes. It arrived there as an anonymous property failure with no way back to the
Sigma-invariants it was asserting, and the manifest itself was never rendered, so
a reader had to open raw JSON to learn whether the harness was even wired.

The other half is the inverse: an *un-wired* scaffold must not manufacture a
finding. Its bodies revert with "invariant not bound", which the campaign's
failure parser did not recognise as a placeholder, so every un-wired two-instance
run reported a fabricated High and seeded an exploit candidate off it.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import inspect

from audit_core import cli as cli_mod
from audit_core import mcp_server
from audit_core.phases.p5_dynamic_analysis.invariant_harness import _to_violations
from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
    harness_violations,
)
from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
    ingest_candidates,
)
from audit_core.render import render

MANIFEST = {
    "status": "runnable",
    "srcInstance": "chain A (eid 1)",
    "dstInstance": "chain B (eid 2)",
    "relayerAdversary": ["delay", "reorder", "drop", "duplicate", "replay"],
    "assertedInvariants": ["XI-001", "XI-002"],
    "scaffoldPath": "test/audit-core/TwoInstanceCrossChain.t.sol",
    "generatedFiles": ["test/audit-core/TwoInstanceCrossChain.t.sol"],
    "wiringTodos": [],
    "notes": "runnable two-instance adversarial harness",
}

BROKEN = {"violations": [
    {"property": "invariant_conservationAcrossInstances", "tool": "forge",
     "counterexample": "reorder(0,1); deliver(1); deliver(0)", "severity": "high"},
]}

UNWIRED = {"violations": [
    {"property": "invariant_conservationAcrossInstances", "tool": "forge",
     "counterexample": (
         "two-instance conservation invariant not bound - "
         "cross-instance-invariants.json named no target state"
     ),
     "severity": "high"},
]}


class TestHarnessViolations:
    def test_a_break_is_attributed_to_the_invariants_it_asserted(self) -> None:
        breaks = harness_violations(MANIFEST, BROKEN)
        assert len(breaks) == 1
        assert breaks[0]["invariantIds"] == ["XI-001", "XI-002"]
        assert "reorder" in breaks[0]["adversary"]

    def test_an_unwired_placeholder_is_not_a_break(self) -> None:
        assert harness_violations(MANIFEST, UNWIRED) == []

    def test_a_scaffold_that_was_never_written_cannot_have_broken(self) -> None:
        not_applicable = dict(MANIFEST, status="not-applicable", scaffoldPath="")
        assert harness_violations(not_applicable, BROKEN) == []
        skipped = dict(MANIFEST, status="not-scaffolded")
        assert harness_violations(skipped, BROKEN) == []

    def test_a_foreign_property_is_not_this_harness(self) -> None:
        other = {"violations": [{"property": "invariant_totalSupply"}]}
        assert harness_violations(MANIFEST, other) == []

    def test_a_clean_run_manufactures_nothing(self) -> None:
        assert harness_violations(MANIFEST, {"violations": []}) == []
        assert harness_violations(MANIFEST, None) == []


class TestUnwiredIsNotAViolation:
    def test_the_campaign_parser_treats_not_bound_as_a_placeholder(self) -> None:
        """The scaffold lands in the glob `run_invariants` fuzzes, so its own
        "not bound" revert used to be folded as a high-severity property break
        and seeded an exploit candidate."""
        failures = [
            {"name": "invariant_conservationAcrossInstances",
             "reason": "two-instance conservation invariant not bound - x"},
            {"name": "invariant_solvency", "reason": "assertion failed"},
        ]
        assert [v["property"] for v in _to_violations(failures)] == [
            "invariant_solvency",
        ]


class TestCandidateStream:
    def test_a_break_becomes_an_attributed_candidate(self) -> None:
        cands = ingest_candidates(
            {}, BROKEN, two_instance_harness=MANIFEST,
        )
        assert len(cands) == 1
        assert cands[0].title == "invariant_conservationAcrossInstances"
        assert cands[0].sourceId == "XI-001"
        assert "XI-001, XI-002" in cands[0].attackPath
        assert "reorder" in cands[0].attackPath

    def test_the_anonymous_copy_does_not_double_count(self) -> None:
        """Both the attributed pass and the generic phase-5 loop see the same
        `property`; the attributed one runs first and the other dedups away."""
        cands = ingest_candidates({}, BROKEN, two_instance_harness=MANIFEST)
        titles = [c.title for c in cands]
        assert titles.count("invariant_conservationAcrossInstances") == 1
        assert cands[0].attackPath  # the surviving record is the attributed one

    def test_without_the_manifest_the_break_is_still_ingested_unattributed(
        self,
    ) -> None:
        """Graceful degradation: an absent manifest changes nothing about the
        prior behaviour, it only removes the attribution."""
        cands = ingest_candidates({}, BROKEN)
        assert [c.title for c in cands] == [
            "invariant_conservationAcrossInstances",
        ]
        assert "cross-instance invariant" not in cands[0].attackPath
        assert cands[0].sourceId == ""

    def test_a_scaffold_only_run_seeds_no_candidate(self) -> None:
        assert ingest_candidates({}, {"violations": []},
                                 two_instance_harness=MANIFEST) == []


class TestEntrypointParity:
    def test_the_edge_is_a_declared_phase_input(self) -> None:
        """#3402 resolved: the p5→p6 two-instance edge IS declared now.

        #3370 left this as a bespoke guard because declaring `exploit_prep`
        seemed to force a `required` input that would stamp every single-chain
        audit incomplete -- the harness only runs for cross-chain targets. The
        answer #3402 found is that the load-bearing input is not the harness but
        p4's `findings.json`: anchoring the GATE_DEGRADE spec there stamps only a
        run where p4 never happened, and leaves the harness (and the other
        conditional feeds) optional, so a single-chain audit is never falsely
        stamped. The whole 11-artifact set is now declared, so the standard
        `test_phase_inputs` parity test guards the two-instance edge against
        drift; this focused check remains as belt and suspenders on the exact
        filename. (#3402, #3370)
        """
        from audit_core.phase_inputs import PHASE_INPUTS

        spec = PHASE_INPUTS["exploit_prep"]
        assert "two-instance-harness.json" in spec.filenames()
        # The anchor that lets the gate fire without over-stamping.
        assert any(a.required and a.filename == "findings.json"
                   for a in spec.artifacts)
        # The harness stays optional, or every single-chain audit would stamp.
        harness = next(a for a in spec.artifacts
                       if a.filename == "two-instance-harness.json")
        assert not harness.required

    def test_both_entrypoints_read_the_manifest(self) -> None:
        for module, name in (
            (cli_mod, "_cmd_exploit_prep"), (mcp_server, "exploit_prep"),
        ):
            src = inspect.getsource(inspect.unwrap(getattr(module, name)))
            assert "two-instance-harness.json" in src, (
                f"{name} stopped reading the two-instance manifest; the CLI and "
                f"MCP paths must ingest the same candidates"
            )


class TestRendering:
    def test_the_manifest_renders(self) -> None:
        md = render("two-instance-harness.json", MANIFEST)
        assert "Two-Instance Cross-Chain Harness" in md
        assert "XI-001" in md
        assert "runnable" in md

    def test_a_not_applicable_manifest_says_why(self) -> None:
        md = render("two-instance-harness.json", {
            "status": "not-applicable",
            "skippedReason": "no cross-instance surface",
            "notes": "no cross-instance surface",
        })
        assert "no cross-instance surface" in md

    def test_wiring_gaps_are_shown_as_gaps_not_coverage(self) -> None:
        md = render("two-instance-harness.json", dict(
            MANIFEST, status="scaffolded",
            wiringTodos=["message-catalog.json declared no edges"],
        ))
        assert "Scaffolded is not verified" in md
        assert "declared no edges" in md
