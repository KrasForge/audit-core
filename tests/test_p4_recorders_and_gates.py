"""Four p4 defects from one engagement. (#3522, #3523, #3524, #3525)

Each is a phase that produced something it then could not persist, or persisted
something the next step could not use.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

# ── #3523 severity is folded at the single write path ──────────────────────

class TestSeverityIsNormalisedAtTheRecorder:
    """Eight lane specialists write findings through these recorders, each
    making an independent choice about capitalisation, and `Info` vs
    `Informational` is a genuine ambiguity. One engagement produced 30 validate
    warnings that way. The alternative -- telling each of the ten lane agents
    the exact casing -- is the arrangement that produced them."""

    def _severity(self, tmp_path, value):
        from audit_core.phases.p4_manual_review.manual_findings import add_finding

        add_finding(tmp_path, finding_id="F-001", title="A", severity=value)
        data = json.loads((tmp_path / "findings.json").read_text())
        return data["findings"][0]["severity"]

    def test_case_is_folded(self, tmp_path: Path):
        for value in ("high", "HIGH", "High", "  High  "):
            assert self._severity(tmp_path, value) == "high", value

    def test_the_info_ambiguity_is_resolved(self, tmp_path: Path):
        assert self._severity(tmp_path, "Info") == "informational"
        assert self._severity(tmp_path, "Informational") == "informational"

    def test_the_sibling_recorders_fold_too(self, tmp_path: Path):
        from audit_core.phases.p4_manual_review.manual_findings import (
            add_suspicious_site,
            promote_to_exploit_candidate,
        )

        add_suspicious_site(tmp_path, file="V.sol", reason="r", severity="Medium")
        site = json.loads(
            (tmp_path / "suspicious-sites.json").read_text())["sites"][0]
        assert site["severity"] == "medium"

        promote_to_exploit_candidate(
            tmp_path, findingId="F-001", severity="CRITICAL")
        cand = json.loads(
            (tmp_path / "exploit-candidates.json").read_text())["candidates"][0]
        assert cand["severity"] == "critical"

    def test_an_off_ladder_label_survives(self, tmp_path: Path):
        # `qa` / `gas` are genuinely off-ladder, not aliases; promoting them
        # onto the ladder would be worse than leaving them visible.
        assert self._severity(tmp_path, "QA") == "qa"

    def test_a_typo_fails_loudly_at_write_time(self, tmp_path: Path):
        # Silent acceptance is why this reached `validate`, thirty findings later.
        with pytest.raises(ValueError, match="not on the ladder"):
            self._severity(tmp_path, "Severe")

    def test_the_error_names_the_accepted_values(self, tmp_path: Path):
        with pytest.raises(ValueError) as exc:
            self._severity(tmp_path, "Severe")
        for tier in ("critical", "high", "medium", "low", "informational"):
            assert tier in str(exc.value)


# ── #3524 the generic fallback says it is generic ──────────────────────────

_STATIC_ANALYSIS = {"runs": [{"tool": "slither", "findings": [
    {"file": "src/Swivel.sol", "line": 169, "severity": "Critical",
     "detector": "arbitrary-send"},
    {"file": "src/Swivel.sol", "line": 169, "severity": "High",
     "detector": "fee-routing"},
    {"file": "src/Vault.sol", "line": 61, "severity": "Medium",
     "detector": "arithmetic"},
]}]}


class TestTheWorkQueueIsRebuiltNotGenericised:
    """The p4C finding-proposals path takes its ENTIRE queue from
    `synthesisLeads`. With that empty the queue is generic -- it contains
    nothing about this target -- and `synthesisLeads: 0` was the only trace."""

    def _leads(self, sa):
        from audit_core.phases.p4_manual_review.automated_review_prep import (
            leads_from_static_analysis,
        )
        return leads_from_static_analysis(sa)

    def test_the_triaged_findings_become_a_queue(self):
        leads = self._leads(_STATIC_ANALYSIS)
        assert [e["entryPoint"] for e in leads] == [
            "src/Swivel.sol:169", "src/Vault.sol:61"]

    def test_severity_then_detector_agreement_orders_it(self):
        leads = self._leads(_STATIC_ANALYSIS)
        assert leads[0]["finalPriority"] > leads[1]["finalPriority"]
        assert len(leads[0]["detectors"]) == 2

    def test_the_rebuild_is_declared_in_the_lead(self):
        note = " ".join(self._leads(_STATIC_ANALYSIS)[0]["boostReasons"])
        assert "rebuilt from static-analysis.json" in note

    def test_a_finding_with_no_locus_is_not_a_lead(self):
        assert self._leads({"runs": [{"findings": [{"detector": "x"}]}]}) == []

    def test_malformed_input_is_not_an_error(self):
        assert self._leads(None) == []
        assert self._leads({"runs": "nope"}) == []

    def test_the_limitation_names_the_missing_input(self):
        from audit_core.phases.p4_manual_review.automated_review_prep import (
            _review_prep_limitation,
        )
        note = _review_prep_limitation(None, [], rebuilt=False)
        assert "phase3-synthesis.json was absent" in note
        assert "GENERIC 12-objective checklist" in note
        assert "triage-output" in note

    def test_a_rebuilt_queue_says_it_is_unranked(self):
        from audit_core.phases.p4_manual_review.automated_review_prep import (
            _review_prep_limitation,
        )
        note = _review_prep_limitation(None, [{"entryPoint": "a"}], rebuilt=True)
        assert "REBUILT from static-analysis.json" in note
        assert "unranked" in note

    def test_a_healthy_run_records_nothing(self):
        from audit_core.phases.p4_manual_review.automated_review_prep import (
            _review_prep_limitation,
        )
        assert _review_prep_limitation(
            {"reviewPriorityQueue": [1]}, [{"entryPoint": "a"}], False) == ""


# ── #3525 the structural walk reports what it read ─────────────────────────

class TestTheStructuralWalkReportsItsInput:
    """`structuralFacts: 0` from 15 files and from 0 files are very different
    results and were indistinguishable. The walk is the tool's only independent
    contribution; with it at zero the briefing is a router, not an analyser."""

    def _briefing(self, sources_read):
        from audit_core.phases.p4_manual_review.lane_briefing import build_briefing

        return build_briefing(
            [], {}, sourcesRead=sources_read,
            surface_sweep={"e": 1}, lifecycle_review={"i": 1},
            async_composition={"b": 1},
        )

    def test_the_file_count_is_reported(self):
        assert self._briefing(15)["summary"]["sourcesRead"] == 15

    def test_a_zero_file_walk_is_a_recorded_limitation(self):
        out = self._briefing(0)
        assert "read 0 in-scope source files" in out["coverageLimitation"]
        assert "by construction, not by analysis" in out["coverageLimitation"]

    def test_it_points_at_the_scope_misclassification(self):
        assert "#3499" in self._briefing(0)["coverageLimitation"]

    def test_a_populated_walk_records_nothing(self):
        assert self._briefing(15)["coverageLimitation"] == ""

    def test_the_walk_honours_an_in_scope_test_path(self, tmp_path: Path):
        # The private p1 walk this used dropped every `test/` path BEFORE the
        # scope was consulted. (#3499, #3514)
        from audit_core.phases.p4_manual_review.lane_briefing import collect_sources

        d = tmp_path / "gost" / "test" / "swivel"
        d.mkdir(parents=True)
        (d / "Swivel.sol").write_text("contract Swivel { uint256 x; }\n")
        scope = {"inScope": ["gost/test/swivel/Swivel.sol"]}
        assert [rel for rel, _ in collect_sources(tmp_path, scope)] == [
            "gost/test/swivel/Swivel.sol"]


# ── #3522 the refutation loop has a p4 sink ────────────────────────────────

class TestTheRefutationLoopIsReachableFromP4:
    """`lane_convergence` runs in p4 and emits a `refutationQueue`, and the p4
    playbook says to send those entries to `refutation-reviewer` -- whose only
    persistence tools were both p6-gated, behind a p5 that has not started. The
    agent did the work, reached a verdict, and had nowhere to put it."""

    def test_the_order_gate_holds_them_to_p4(self):
        from audit_core.phase_closure import phase_of_tool

        assert phase_of_tool("prepare_refutations") == "p4"
        assert phase_of_tool("apply_refutations") == "p4"

    def test_they_stay_visible_in_p6(self):
        from audit_core.mcp_phases import active_tool_names

        group_map = {"prepare_refutations": "p6", "apply_refutations": "p6"}
        assert active_tool_names(group_map, {"p6"}) == {
            "prepare_refutations", "apply_refutations"}

    def test_they_are_visible_in_p4_too(self):
        from audit_core.mcp_phases import active_tool_names

        group_map = {"prepare_refutations": "p6", "apply_refutations": "p6",
                     "exploit_prep": "p6"}
        visible = active_tool_names(group_map, {"p4"})
        assert "prepare_refutations" in visible
        assert "apply_refutations" in visible
        assert "exploit_prep" not in visible, "only the multi-phase loop moves"

    def test_the_committed_surface_agrees(self):
        from audit_core.phase_surface import TOOLS

        rows = {t: p for t, _c, p in TOOLS}
        assert rows["prepare_refutations"] == "p4"
        assert rows["apply_refutations"] == "p4"
