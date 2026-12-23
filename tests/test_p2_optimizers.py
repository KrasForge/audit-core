"""The three p2 ASP optimizers, wired. (#3376, #3377, #3378)

``logic/mitigation.py`` (#2090), ``logic/privilege.py`` (#2091) and
``logic/review_allocation.py`` (#2094) were each written, unit-tested in
isolation and then imported by nothing. p2 built the attack tree, the role model
and the review queue, and the three "what is the optimum over this" questions had
no reachable surface at all. These tests hold the wiring to the acceptance
criteria in the issues:

* a guard that breaks several attack paths outranks one that breaks a single
  leaf, and the cut set really does break every cuttable path;
* a role holding a capability no code-enforced path requires is flagged with its
  blast radius, and a tightly-scoped role set produces nothing;
* the allocation front-loads the highest risk-weighted loci, and halving the
  budget concentrates it further.

Plus the contract that applies to all three: an absent upstream is ``skipped``
with a reason, never an empty answer that reads as clean.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.doctor import _JOINS, run_doctor
from audit_core.phase_inputs import PHASE_INPUTS
from audit_core.phases.p2_threat_modeling.attack_tree_asp import (
    run_attack_tree_enumeration,
)
from audit_core.phases.p2_threat_modeling.mitigation_cutset import (
    build_cut_set,
    remediation_priority,
    report_section,
    run_mitigation_cutset,
)
from audit_core.phases.p2_threat_modeling.privilege_minimization import (
    blast_radius,
    build_privilege_minimization,
    run_privilege_minimization,
)
from audit_core.phases.p2_threat_modeling.review_allocation import (
    build_allocation,
    lane_for,
    run_review_allocation,
    score_locus,
    triage_signal,
)
from audit_core.phases.p4_manual_review.lane_briefing import (
    allocation_leads,
    privilege_leads,
)
from audit_core.render import render, render_html

pytestmark = pytest.mark.usefixtures("reference_logos")


def _scenarios(*rows: dict) -> dict:
    return {"status": "run", "solver": "clingo", "scenarios": list(rows),
            "treesAnalyzed": 1, "truncated": [], "notes": ""}


def _scn(sid: str, leaves: list[str], plausibility: str = "medium",
         tree: str = "boundary-derived") -> dict:
    return {
        "id": sid, "treeId": tree, "rootGoal": "drain the vault",
        "leaves": leaves, "plausibility": plausibility, "size": len(leaves),
        "derivedFrom": "target",
    }


# ── #3376 the mitigation cut-set ────────────────────────────────────────


class TestMitigationCutSet:
    #: Four paths. `A` is on three of them, `E` alone on the fourth, so the
    #: minimum hitting set is {A, E} and A must outrank E.
    PATHS = _scenarios(
        _scn("SCN-001", ["A", "B"], "high"),
        _scn("SCN-002", ["A", "C"]),
        _scn("SCN-003", ["A", "D"]),
        _scn("SCN-004", ["E"], "low"),
    )

    def test_the_multi_path_guard_outranks_the_single_leaf_one(self) -> None:
        result = build_cut_set(self.PATHS)
        assert result.status == "run"
        assert [f.leaf for f in result.fixes] == ["A", "E"]
        assert result.fixes[0].rank == 1
        assert result.fixes[0].pathsSevered == 3
        assert result.fixes[1].pathsSevered == 1

    def test_the_cut_set_is_minimum_and_breaks_every_path(self) -> None:
        result = build_cut_set(self.PATHS)
        assert result.optimal and result.method == "exact"
        assert result.cutSetSize == 2
        assert result.pathsSevered == result.pathsAnalyzed == 4
        assert all(c.severedBy for c in result.pathCoverage)

    def test_every_path_carries_the_guard_that_breaks_it(self) -> None:
        result = build_cut_set(self.PATHS)
        by_id = {c.scenarioId: c for c in result.pathCoverage}
        assert by_id["SCN-001"].severedBy == ["FIX-001"]   # A
        assert by_id["SCN-004"].severedBy == ["FIX-002"]   # E

    def test_a_guard_records_the_paths_only_it_covers(self) -> None:
        # Dropping FIX-002 reopens SCN-004, which is the fact that stops an
        # operator trimming the "small" fix off the bottom of the list.
        result = build_cut_set(self.PATHS)
        by_leaf = {f.leaf: f for f in result.fixes}
        assert by_leaf["E"].soleGuardFor == ["SCN-004"]

    def test_top_plausibility_is_the_easiest_attack_the_guard_closes(self) -> None:
        result = build_cut_set(self.PATHS)
        by_leaf = {f.leaf: f for f in result.fixes}
        assert by_leaf["A"].topPlausibility == "high"
        assert by_leaf["E"].topPlausibility == "low"

    def test_a_path_with_no_leaf_is_reported_uncuttable_not_covered(self) -> None:
        result = build_cut_set(_scenarios(_scn("SCN-001", ["A"]),
                                          _scn("SCN-002", [])))
        assert result.pathsUncuttable == 1
        uncuttable = [c for c in result.pathCoverage if not c.cuttable]
        assert uncuttable and uncuttable[0].severedBy == []
        assert "unconditionally reachable" in result.notes

    def test_an_absent_enumeration_is_skipped_with_a_reason(self) -> None:
        result = build_cut_set(None)
        assert result.status == "skipped"
        assert "attack-scenarios.json is absent" in result.skippedReason
        assert result.fixes == []

    def test_a_skipped_upstream_names_the_upstream_reason(self) -> None:
        result = build_cut_set({
            "status": "skipped", "skippedReason": "clingo not installed",
            "scenarios": [],
        })
        assert result.status == "skipped"
        assert "clingo not installed" in result.skippedReason

    def test_an_enumeration_that_found_nothing_is_not_an_empty_answer(self) -> None:
        result = build_cut_set({"status": "run", "scenarios": []})
        assert result.status == "skipped"
        assert "produced no path" in result.skippedReason

    def test_an_artifact_written_before_scenario_ids_still_joins(self) -> None:
        # The positional fallback mirrors the enumerator's own numbering rather
        # than leaving a blank reference the doctor join can never resolve.
        legacy = _scenarios(_scn("SCN-001", ["A"]))
        legacy["scenarios"][0].pop("id")
        result = build_cut_set(legacy)
        assert result.pathCoverage[0].scenarioId == "SCN-001"

    def test_the_enumerator_now_stamps_a_scenario_id(self) -> None:
        tm = {"attackTrees": [{
            "id": "boundary-derived",
            "root": {"goal": "drain", "type": "OR", "children": [
                {"goal": "steal key", "type": "LEAF", "feasibility": "high"},
                {"goal": "bribe oracle", "type": "LEAF", "feasibility": "low"},
            ]},
        }]}
        result = run_attack_tree_enumeration(tm)
        if result.status == "skipped":   # clingo absent in this environment
            return
        assert [s.id for s in result.scenarios] == [
            f"SCN-{i:03d}" for i in range(1, len(result.scenarios) + 1)
        ]

    def test_the_shell_writes_the_artifact(self, tmp_path: Path) -> None:
        run_mitigation_cutset(self.PATHS, output_dir=tmp_path)
        data = json.loads((tmp_path / "mitigation-cutset.json").read_text())
        assert data["cutSetSize"] == 2
        assert render("mitigation-cutset.json", data)

    def test_the_p8_section_renders_only_on_real_signal(self) -> None:
        assert report_section(None) == {}
        assert report_section({"status": "skipped", "fixes": []}) == {}
        section = report_section(build_cut_set(self.PATHS).to_dict())
        assert "2 guard(s) break 4 of 4" in section["summary"]

    def test_the_p9_fix_order_is_the_ranked_guard_list(self) -> None:
        assert remediation_priority(None) == ([], "")
        # The guards must join to real findings to survive #3464's filter, so
        # the fixture names them the way a finding title would.
        paths = _scenarios(
            _scn("SCN-001", ["reentrant settleAuction callback"], "high"),
            _scn("SCN-002", ["unbounded fee accrual floors ibRatio"], "low"),
        )
        findings = {"findings": [
            {"id": "H-01", "title": "settleAuction is reentrant",
             "description": "the callback re-enters settleAuction"},
            {"id": "H-02", "title": "fee accrual floors ibRatio to zero",
             "description": "unbounded accrual"},
        ]}
        order, notes = remediation_priority(
            build_cut_set(paths).to_dict(), findings=findings)
        assert [row["rank"] for row in order] == [1, 2]
        assert order[0]["findingIds"] and order[1]["findingIds"]
        # Nothing was gated or dropped, but the notes still say the join is a
        # keyword heuristic: `findingsClosed` is a number the reader is invited
        # to trust and it was never a count of verified closures. (#3685)
        assert "gated out" not in notes and "were dropped" not in notes
        assert "heuristic count" in notes
        assert all(row["joinConfidence"] == "keyword" for row in order)


class TestFixOrderIsAboutThisTarget:
    """#3464 — p9's only machine-readable fix order was fourteen stock guards
    with no findingId, five of them hardening an upgrade path an EIP-1167 clone
    factory does not have, while four Criticals appeared nowhere in it."""

    #: A clone factory: an upgrade surface WAS found (Clones + initializer), but
    #: no family in it can replace the logic behind a live address.
    CLONE_SCOPE = {"upgradeModel": "MinimalProxy, InitializerBased",
                   "upgradeSurface": "detected"}

    CUTSET = _scenarios(
        _scn("SCN-001", ["Storage slot collision after upgrade (shifted layout)"]),
        _scn("SCN-002", ["Upgrade to malicious implementation (missing access control)"]),
        _scn("SCN-003", ["Reentrant settleAuction drains the basket"], "high"),
    )
    FINDINGS = {"findings": [
        {"id": "C-01", "severity": "Critical",
         "title": "settleAuction is reentrant",
         "rootCause": "state written after the external call",
         "description": "an attacker re-enters settleAuction mid-settlement"},
        {"id": "C-02", "severity": "Critical",
         "title": "fee accrual floors ibRatio to zero",
         "rootCause": "unbounded accrual", "description": "no attacker needed"},
    ]}

    def _order(self, **kw):
        return remediation_priority(
            build_cut_set(self.CUTSET).to_dict(), findings=self.FINDINGS, **kw)

    def test_a_guard_for_a_surface_the_target_lacks_is_dropped(self) -> None:
        order, notes = self._order(scope=self.CLONE_SCOPE)
        guards = " ".join(row["guard"] for row in order)
        assert "upgrade" not in guards.lower()
        assert "does not have the surface they harden" in notes

    def test_an_unmeasured_surface_gates_nothing(self) -> None:
        # No scope at all: "unmeasured" must not read as "absent", so the
        # upgrade guards survive the gate (they are then dropped by the join,
        # which is a different and honestly-reported reason).
        _, notes = self._order()
        assert "does not have the surface" not in notes

    def test_every_surviving_entry_names_the_findings_it_closes(self) -> None:
        order, _ = self._order(scope=self.CLONE_SCOPE)
        assert order, "the reentrancy guard joins C-01 and must survive"
        assert all(row["findingIds"] for row in order)
        assert "C-01" in order[0]["findingIds"]

    def test_a_guard_that_closes_no_finding_is_dropped_and_said_so(self) -> None:
        order, notes = remediation_priority(
            build_cut_set(_scenarios(
                _scn("SCN-001", ["Bribe the sequencer to reorder"]))).to_dict(),
            findings=self.FINDINGS)
        assert order == [] or all(r["findingIds"] for r in order)
        assert "close none of this audit's findings" in notes

    def test_the_fallback_order_is_the_audits_own_findings(self) -> None:
        order, notes = remediation_priority(
            None, findings=self.FINDINGS, scope=self.CLONE_SCOPE)
        assert [row["findingIds"] for row in order] == [["C-01"], ["C-02"]]
        assert all(row["source"] == "findings" for row in order)
        assert "derived from the audit's own findings" in notes

    def test_the_fallback_groups_findings_that_share_a_root_cause(self) -> None:
        order, _ = remediation_priority(None, findings={"findings": [
            {"id": "H-01", "severity": "High", "rootCause": "missing pause check"},
            {"id": "H-02", "severity": "High", "rootCause": "missing pause check"},
            {"id": "L-01", "severity": "Low", "rootCause": "typo in event"},
        ]})
        assert order[0]["findingIds"] == ["H-01", "H-02"]
        assert order[0]["findingsClosed"] == 2
        assert order[1]["findingIds"] == ["L-01"]

    def test_the_fallback_is_severity_ordered(self) -> None:
        order, _ = remediation_priority(None, findings={"findings": [
            {"id": "L-01", "severity": "Low", "rootCause": "cosmetic"},
            {"id": "C-01", "severity": "Critical", "rootCause": "drain"},
            {"id": "M-01", "severity": "Medium", "rootCause": "griefing"},
        ]})
        assert [row["findingIds"][0] for row in order] == ["C-01", "M-01", "L-01"]

    def test_nothing_to_order_emits_nothing_and_says_why(self) -> None:
        order, notes = remediation_priority(None, findings={"findings": []})
        assert order == [] and notes == ""

    def test_a_template_path_set_is_not_reported_optimal(self) -> None:
        # `minimal_cut_set` is exact over the paths it is handed, but minimal
        # over a protocol-class template is not minimal over this target.
        template = _scenarios(
            _scn("SCN-001", ["First depositor inflation attack"], tree="vault"),
            _scn("SCN-002", ["Donate to vault to move share price"], tree="vault"),
        )
        result = build_cut_set(template)
        assert result.pathProvenance == "template"
        assert result.optimal is False
        assert result.method != "exact"
        assert "minimal over the template and not over the target" in result.notes

    def test_a_target_derived_path_set_keeps_its_exact_claim(self) -> None:
        result = build_cut_set(TestMitigationCutSet.PATHS)
        assert result.pathProvenance == "target-derived"
        assert result.optimal is True and result.method == "exact"

    def test_a_mixed_path_set_names_the_template_share(self) -> None:
        mixed = _scenarios(
            _scn("SCN-001", ["Reentrant settleAuction"]),
            _scn("SCN-002", ["First depositor inflation attack"], tree="vault"),
        )
        result = build_cut_set(mixed)
        assert result.pathProvenance == "mixed"
        assert result.targetDerivedPaths == 1
        assert "1 of 2 path(s) are stock scenarios" in result.notes


# ── #3377 least privilege ───────────────────────────────────────────────


def _actors(*rows: dict) -> dict:
    return {"actors": list(rows), "trustBoundaries": [], "authModel": "",
            "missingAuthFunctions": []}


def _matrix(*rows: tuple[str, str, bool]) -> dict:
    return {"privilegeMatrix": [
        {"actor": a, "function": f, "instant": True, "timelocked": False,
         "canSteal": steal, "canFreeze": False, "canBrick": False}
        for a, f, steal in rows
    ]}


class TestPrivilegeMinimization:
    #: `owner` holds three powers; only `pause` carries a guard, so `sweep` and
    #: `upgradeTo` are grants no observed path requires.
    LOOSE = _actors({
        "name": "owner", "trustLevel": "trusted", "instant": True,
        "powers": ["pause (src/V.sol)", "sweep (src/V.sol)",
                   "upgradeTo (src/V.sol)"],
        "enforcedBy": {"pause (src/V.sol)": "onlyOwner"},
        "type": "modifier-discovered",
    })
    TIGHT = _actors({
        "name": "minter", "trustLevel": "trusted", "instant": True,
        "powers": ["mint (src/T.sol)"],
        "enforcedBy": {"mint (src/T.sol)": "onlyRole(MINTER_ROLE)"},
        "type": "role-discovered",
    })
    TM = _matrix(("owner", "sweep (src/V.sol)", True),
                 ("owner", "pause (src/V.sol)", False),
                 ("owner", "upgradeTo (src/V.sol)", False))

    def test_a_grant_no_path_requires_is_flagged(self) -> None:
        result = build_privilege_minimization(self.LOOSE, self.TM)
        assert result.status == "run"
        flagged = {(g.role, g.capability) for g in result.excessiveGrants}
        assert flagged == {
            ("owner", "sweep (src/V.sol)"),
            ("owner", "upgradeTo (src/V.sol)"),
        }

    def test_the_value_and_upgrade_reaching_grants_rank_first(self) -> None:
        result = build_privilege_minimization(self.LOOSE, self.TM)
        assert result.excessiveGrants[0].blastRank == 3
        assert set(result.excessiveGrants[0].blastRadius) & {"value", "upgrade"}

    def test_the_guarded_power_is_kept_as_needed(self) -> None:
        result = build_privilege_minimization(self.LOOSE, self.TM)
        owner = result.roles[0]
        assert owner.neededCount == 1
        needed = [g for g in owner.grants if g.needed]
        assert [g.capability for g in needed] == ["pause (src/V.sol)"]
        assert needed[0].enforcedBy == "onlyOwner"

    def test_a_tightly_scoped_role_produces_nothing(self) -> None:
        result = build_privilege_minimization(
            self.TIGHT, _matrix(("minter", "mint (src/T.sol)", True)))
        assert result.excessiveGrants == []
        assert result.roles[0].isLeastPrivilege
        assert "already at least privilege" in result.notes

    def test_no_privilege_matrix_is_undecided_not_least_privilege(self) -> None:
        """`privilegeMatrix` has one producer — `threat_outputs`, the p2
        CONSOLIDATION step, which runs LAST — so in the documented order this
        tool always read a threat model that had none, every `blastRadius` came
        back `[]`, and `needed` is a fixed point by construction (the action
        model is synthesised from the role's own enforced powers). A single
        un-timelocked EOA with 35 instant powers including unlimited mint
        authority read as already minimal. (#3569)"""
        result = build_privilege_minimization(self.TIGHT, {})
        assert result.status == "run"
        assert not result.roles[0].isLeastPrivilege
        assert "already at least privilege" not in result.notes
        assert "privilegeMatrix" in result.coverageLimitation
        assert "UNDECIDED" in result.roles[0].note

    def test_a_declared_only_role_is_unverified_not_wholly_excessive(self) -> None:
        # A scope-declared actor has no guard tying any power to it. Reporting
        # every grant as excess would be a detection gap wearing the costume of
        # a finding, and would bury the real excesses under it.
        declared = _actors({
            "name": "dao", "trustLevel": "trusted", "type": "scope-defined",
            "powers": ["setFee", "sweep"], "enforcedBy": {},
        })
        result = build_privilege_minimization(declared, {})
        assert result.excessiveGrants == []
        assert result.unverifiedRoles == ["dao"]
        assert result.roles[0].evidence == "declared-only"
        assert not result.roles[0].isLeastPrivilege

    def test_an_absent_control_plane_scan_is_skipped_with_a_reason(self) -> None:
        result = build_privilege_minimization(None, None)
        assert result.status == "skipped"
        assert "actors.json is absent" in result.skippedReason

    def test_an_actor_less_scan_is_unknown_not_least_privilege(self) -> None:
        result = build_privilege_minimization(_actors(), {})
        assert result.status == "skipped"
        assert "UNKNOWN" in result.skippedReason

    def test_blast_radius_reads_the_matrix_and_the_upgrade_name(self) -> None:
        assert blast_radius("sweep", [{"canSteal": True}]) == ["value"]
        assert blast_radius("upgradeTo", []) == ["upgrade"]
        assert blast_radius("freeze", [{"canFreeze": True}]) == ["freeze"]
        assert blast_radius("readOnlyThing", []) == []

    def test_an_enforced_power_absent_from_the_grant_set_is_ignored(self) -> None:
        # `enforcedBy` is a free-form map; a key naming a power the actor does
        # not hold must not manufacture a "needed" capability.
        stray = _actors({
            "name": "owner", "powers": ["pause"], "instant": True,
            "enforcedBy": {"pause": "onlyOwner", "ghost": "onlyOwner"},
        })
        result = build_privilege_minimization(stray, {})
        assert result.roles[0].neededCount == 1
        assert [g.capability for g in result.roles[0].grants] == ["pause"]

    def test_the_shell_writes_the_artifact(self, tmp_path: Path) -> None:
        run_privilege_minimization(self.LOOSE, self.TM, output_dir=tmp_path)
        data = json.loads((tmp_path / "privilege-minimization.json").read_text())
        assert len(data["excessiveGrants"]) == 2
        assert render("privilege-minimization.json", data)


# ── #3378 review-effort allocation ──────────────────────────────────────


def _queue(*rows: dict) -> dict:
    return {"reviewQueue": list(rows)}


def _locus(name: str, priority: int, **extra: object) -> dict:
    row = {"priority": priority, "entryPoint": name, "callChain": [],
           "stateVarsReadWritten": [], "externalCalls": [],
           "accessControl": "onlyOwner", "crossFunctionDeps": []}
    row.update(extra)
    return row


class TestReviewAllocation:
    QUEUE = _queue(
        _locus("withdraw", 1, externalCalls=["token.transfer"]),
        _locus("deposit", 2),
        _locus("setFee", 3),
        _locus("viewRate", 3),
    )

    def test_the_highest_risk_weighted_loci_are_funded_first(self) -> None:
        result = build_allocation(self.QUEUE, budget_hours=3)
        funded = [a.entryPoint for a in result.allocations if a.funded]
        assert "withdraw" in funded
        assert result.hoursAllocated <= 3

    def test_halving_the_budget_concentrates_the_allocation(self) -> None:
        wide = build_allocation(self.QUEUE, budget_hours=8)
        narrow = build_allocation(self.QUEUE, budget_hours=4)
        assert narrow.lociFunded < wide.lociFunded
        assert narrow.riskCovered < wide.riskCovered
        # What survives the cut is the denser half, not an arbitrary subset.
        narrow_funded = {a.entryPoint for a in narrow.allocations if a.funded}
        wide_funded = {a.entryPoint for a in wide.allocations if a.funded}
        assert narrow_funded <= wide_funded
        assert "withdraw" in narrow_funded

    def test_every_locus_is_listed_funded_or_deferred(self) -> None:
        result = build_allocation(self.QUEUE, budget_hours=2)
        assert result.lociTotal == 4
        assert len(result.allocations) == 4
        deferred = {a.entryPoint for a in result.allocations if not a.funded}
        assert set(result.deferred) == deferred

    def test_every_weight_carries_the_reasons_that_produced_it(self) -> None:
        result = build_allocation(self.QUEUE, budget_hours=40)
        by_name = {a.entryPoint: a for a in result.allocations}
        assert "priority tier 1" in by_name["withdraw"].drivers
        assert any("external call" in d for d in by_name["withdraw"].drivers)

    def test_a_zero_budget_funds_nothing_and_says_so(self) -> None:
        result = build_allocation(self.QUEUE, budget_hours=0)
        assert result.lociFunded == 0
        assert result.deferred and "whole queue is deferred" in result.notes

    def test_a_budget_that_covers_everything_says_it_is_not_binding(self) -> None:
        result = build_allocation(self.QUEUE, budget_hours=100)
        assert result.lociFunded == result.lociTotal
        assert "not the binding constraint" in result.notes

    def test_a_triage_lead_lifts_the_locus_it_points_at(self) -> None:
        plain = build_allocation(self.QUEUE, budget_hours=40)
        lifted = build_allocation(
            self.QUEUE, budget_hours=40,
            triage={"extraReviewTargets": [
                {"file": "src/V.sol", "function": "setFee", "reason": "x"}]},
        )
        before = {a.entryPoint: a.risk for a in plain.allocations}
        after = {a.entryPoint: a.risk for a in lifted.allocations}
        assert after["setFee"] == before["setFee"] + 3
        assert after["deposit"] == before["deposit"]

    def test_a_triage_that_lifted_nothing_is_distinguishable_from_no_triage(
        self,
    ) -> None:
        none_supplied = build_allocation(self.QUEUE, budget_hours=40)
        assert "No phase-3 triage was supplied" in none_supplied.notes
        empty = build_allocation(
            self.QUEUE, budget_hours=40, triage={"confirmedLeads": []})
        assert "lifted no locus" in empty.notes

    def test_triage_signal_keeps_the_two_id_spaces_apart(self) -> None:
        functions, files = triage_signal({
            "confirmedLeads": [{"detector": "d", "file": "src/V.sol", "line": 4}],
            "extraReviewTargets": [{"file": "src/T.sol", "function": "mint"}],
        })
        assert functions == frozenset({"mint"})
        assert files == frozenset({"src/V.sol", "src/T.sol"})

    def test_an_absent_review_queue_is_skipped_with_a_reason(self) -> None:
        assert build_allocation(None).status == "skipped"
        empty = build_allocation({"reviewQueue": []})
        assert empty.status == "skipped" and "UNKNOWN" in empty.skippedReason

    def test_an_absurd_budget_is_clamped_and_the_clamp_is_recorded(self) -> None:
        result = build_allocation(self.QUEUE, budget_hours=10_000)
        assert result.budgetHours == 500
        assert "budget clamped" in result.coverageLimitation

    def test_a_pathological_queue_is_clamped_and_still_terminates(self) -> None:
        # The DP is O(budget x loci x |chosen|); unbounded, a fat-fingered
        # budget makes a planning tool hang. Both ends are bounded, and the
        # truncation is recorded rather than applied silently.
        big = _queue(*[
            _locus(f"fn{i}", 1, externalCalls=["x"], crossFunctionDeps=["y"],
                   stateVarsReadWritten=["a", "b", "c"])
            for i in range(600)
        ])
        result = build_allocation(big, budget_hours=10_000)
        assert result.lociTotal == 200
        assert "review queue clamped" in result.coverageLimitation

    def test_a_nameless_queue_is_skipped_not_reported_as_allocated(self) -> None:
        # "0 of 0 loci funded" with status=run reads as a completed allocation
        # over a target that needs no review. A queue whose entries carry no
        # entryPoint is broken, not empty.
        result = build_allocation(
            _queue({"priority": 1}, {"priority": 2}), budget_hours=40)
        assert result.status == "skipped"
        assert "none carries an entryPoint" in result.skippedReason

    def test_a_duplicate_entry_point_is_scored_once(self) -> None:
        dup = _queue(_locus("withdraw", 1), _locus("withdraw", 3))
        assert build_allocation(dup, budget_hours=40).lociTotal == 1

    def test_hours_grow_with_the_work_the_locus_implies(self) -> None:
        small = score_locus(_locus("a", 3))
        large = score_locus(_locus(
            "b", 3, callChain=["x"] * 8, externalCalls=["y"],
            stateVarsReadWritten=["p", "q", "r"], crossFunctionDeps=["z"]))
        assert large[1] > small[1]

    def test_a_locus_always_gets_a_lane(self) -> None:
        assert lane_for("upgradeTo", "onlyOwner") == "upgradeability"
        assert lane_for("withdraw", "onlyOwner") == "accounting"
        assert lane_for("somethingUnclassifiable", "") == "business-logic"

    def test_the_shell_writes_the_artifact(self, tmp_path: Path) -> None:
        run_review_allocation(self.QUEUE, budget_hours=6, output_dir=tmp_path)
        data = json.loads((tmp_path / "review-allocation.json").read_text())
        assert data["budgetHours"] == 6
        assert render("review-allocation.json", data)


# ── the downstream consumers ────────────────────────────────────────────


class TestDownstreamWiring:
    def test_an_excess_grant_becomes_an_access_control_lane_lead(self) -> None:
        privilege = build_privilege_minimization(
            TestPrivilegeMinimization.LOOSE, TestPrivilegeMinimization.TM,
        ).to_dict()
        leads = privilege_leads(privilege)
        lanes = {lead["lane"] for lead in leads}
        assert "access-control" in lanes
        # An upgrade-reaching excess is also judged by the upgradeability lane.
        assert "upgradeability" in lanes
        assert all(lead["factKind"] == "excessive-privilege" for lead in leads)

    def test_a_declared_only_role_briefs_no_lane(self) -> None:
        declared = build_privilege_minimization(
            _actors({"name": "dao", "powers": ["sweep"], "enforcedBy": {}}), {},
        ).to_dict()
        assert privilege_leads(declared) == []

    def test_the_allocation_briefs_each_funded_lane_with_its_hours(self) -> None:
        allocation = build_allocation(
            TestReviewAllocation.QUEUE, budget_hours=40).to_dict()
        leads = allocation_leads(allocation)
        assert leads
        for lead in leads:
            assert "budgeted hour(s)" in lead["question"]
            assert lead["factKind"] == "review-allocation"

    def test_a_skipped_producer_briefs_nothing(self) -> None:
        assert privilege_leads({"status": "skipped"}) == []
        assert allocation_leads({"status": "skipped"}) == []
        assert privilege_leads(None) == []
        assert allocation_leads(None) == []

    def test_the_report_renders_the_cut_set_section(self) -> None:
        section = report_section(build_cut_set(TestMitigationCutSet.PATHS).to_dict())
        report = {"meta": {}, "findings": [], "mitigationCutSet": section}
        assert "Mitigation Cut-Set" in render("report.json", report)
        assert "Mitigation Cut-Set" in render_html("report.json", report)
        # A remediation-planning answer is not an executive one, so it follows
        # the same view gate as the other technical folds.
        assert "Mitigation Cut-Set" not in render_html(
            "report.json", report, view="exec")

    def test_an_empty_fold_renders_no_section(self) -> None:
        report = {"meta": {}, "findings": [], "mitigationCutSet": {}}
        assert "Mitigation" not in render("report.json", report)

    def test_remediation_renders_the_fix_order(self) -> None:
        order, _ = remediation_priority(
            None, findings={"findings": [
                {"id": "F-1", "title": "reentrancy in settleAuction",
                 "severity": "High", "rootCause": "state written after call"}]})
        remediation = {"fixes": [{"findingId": "F-1", "status": "fixed"}],
                       "mitigationPriority": order}
        assert "Mitigation Priority" in render("remediation.json", remediation)

    def test_an_empty_order_still_renders_why(self) -> None:
        # The one case that used to render nothing at all. (#3464)
        out = render("remediation.json", {
            "fixes": [], "mitigationPriority": [],
            "mitigationPriorityNotes": "no cut-set guard survived gating"})
        assert "no cut-set guard survived gating" in out


# ── the declared wiring itself ──────────────────────────────────────────


class TestDeclaredWiring:
    def test_each_optimizer_declares_its_upstream(self) -> None:
        assert PHASE_INPUTS["mitigation_cutset"].filenames() == (
            "attack-scenarios.json",)
        assert set(PHASE_INPUTS["privilege_minimization"].filenames()) == {
            "actors.json", "threat-model.json"}
        # expected-policies.json and fingerprint.json joined the set in #3413:
        # the spec-conformance and account-abstraction lanes are not routable
        # from an entry point's name, so without them allocation could emit only
        # seven of the ten p4 lanes.
        assert set(PHASE_INPUTS["review_allocation"].filenames()) == {
            "threat-model.json", "triage.json", "expected-policies.json",
            "fingerprint.json"}

    def test_each_optimizer_has_a_declared_consumer(self) -> None:
        # The whole point of #3367: an artifact nothing declares as an input is
        # an artifact that can go vacuous for months with nothing noticing.
        declared = {fn for spec in PHASE_INPUTS.values() for fn in spec.filenames()}
        for artifact in (
            "mitigation-cutset.json",        # #3376 -> p9 remediation
            "privilege-minimization.json",   # #3377 -> p4 lane briefing
            "review-allocation.json",        # #3378 -> p4 lane briefing
        ):
            assert artifact in declared, f"{artifact} still has no declared consumer"

    def test_doctor_joins_cover_all_three(self) -> None:
        joined = {j.consumer for j in _JOINS}
        assert "p2_threat_modeling/mitigation-cutset.json" in joined
        assert "p2_threat_modeling/privilege-minimization.json" in joined
        assert "p2_threat_modeling/review-allocation.json" in joined

    def test_a_healthy_run_resolves_every_new_join(self, tmp_path: Path) -> None:
        # Each consumer lists EVERY producer item, not only the interesting
        # ones, so a clean run has no unresolved reference and no dead output.
        p1 = tmp_path / "p1_fingerprinting"
        p2 = tmp_path / "p2_threat_modeling"
        p1.mkdir(parents=True)
        p2.mkdir(parents=True)

        scenarios = TestMitigationCutSet.PATHS
        (p2 / "attack-scenarios.json").write_text(json.dumps(scenarios))
        (p2 / "mitigation-cutset.json").write_text(
            json.dumps(build_cut_set(scenarios).to_dict()))

        actors = TestPrivilegeMinimization.LOOSE
        (p1 / "actors.json").write_text(json.dumps(actors))
        (p2 / "privilege-minimization.json").write_text(json.dumps(
            build_privilege_minimization(
                actors, TestPrivilegeMinimization.TM).to_dict()))

        queue = TestReviewAllocation.QUEUE
        (p2 / "threat-model.json").write_text(json.dumps(queue))
        (p2 / "review-allocation.json").write_text(json.dumps(
            build_allocation(queue, budget_hours=40).to_dict()))

        result = run_doctor(tmp_path)
        offenders = [
            f for f in result["findings"]
            if f["check"] in ("id-join", "dead-output")
            and "p2_threat_modeling" in f["artefact"]
        ]
        assert not offenders, offenders


# ── #3413: all ten p4 lanes are reachable, and a zero lane is visible ───────


class TestEveryReviewLaneIsReachable:
    """Three of the ten lanes had no entry in the table at all."""

    def _queue(self, *entries):
        return {"reviewQueue": list(entries)}

    def test_the_lane_vocabulary_covers_the_p4_subagents(self):
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            P4_LANES,
        )

        assert set(P4_LANES) >= {
            "reentrancy-composition", "spec-conformance", "account-abstraction"}

    def test_every_declared_lane_can_actually_be_produced(self):
        # A lane no routing rule can produce is a test failure here rather than
        # a discovery two phases later.
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            P4_LANES,
            lanes_for,
        )

        producible = set()
        cases = [
            ({"entryPoint": "setOwner", "accessControl": "onlyOwner"}, {}),
            ({"entryPoint": "withdraw"}, {}),
            ({"entryPoint": "getPrice"}, {}),
            ({"entryPoint": "burn", "externalCalls": ["token.transfer"],
              "stateVarsReadWritten": ["totalSupply"]}, {}),
            ({"entryPoint": "upgradeTo"}, {}),
            ({"entryPoint": "relayMessage"}, {}),
            ({"entryPoint": "settleAuction"}, {}),
            ({"entryPoint": "somethingUnclassifiable"}, {}),
            ({"entryPoint": "publishNewIndex"},
             {"policies": frozenset({"publishNewIndex"})}),
            ({"entryPoint": "validateUserOp"}, {"aa_surface": True}),
        ]
        for entry, kwargs in cases:
            producible.update(lanes_for(entry, **kwargs))
        assert set(P4_LANES) <= producible, set(P4_LANES) - producible

    def test_reentrancy_is_routed_from_structure_not_from_a_name(self):
        # No function is called `reentrantWithdraw`. The signal is an external
        # call beside a state write, and the accounting keywords — mint, burn,
        # transfer, withdraw, deposit — are precisely the functions where
        # reentrancy lives, so the lane most likely to hold the bug was the lane
        # guaranteed to claim it.
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            lanes_for,
        )

        burn = {"entryPoint": "burn", "externalCalls": ["token.transfer"],
                "stateVarsReadWritten": ["balances"]}
        lanes = lanes_for(burn)
        assert lanes[0] == "reentrancy-composition"
        assert "accounting" in lanes, "it is still an accounting locus too"

    def test_a_plain_accounting_locus_is_not_a_reentrancy_locus(self):
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            lanes_for,
        )

        assert lanes_for({"entryPoint": "burn"}) == ["accounting"]

    def test_spec_conformance_is_routed_from_the_reconstructed_policies(self):
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            lanes_for,
            policy_targets,
        )

        policies = policy_targets({"policies": [
            {"id": "P1", "function": "Basket.publishNewIndex",
             "statement": "the staged set is what is auctioned"},
        ]})
        assert "publishNewIndex" in policies
        assert "spec-conformance" in lanes_for(
            {"entryPoint": "publishNewIndex"}, policies=policies)

    def test_account_abstraction_only_fires_with_an_aa_surface(self):
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            has_aa_surface,
            lanes_for,
        )

        assert has_aa_surface({"ercsDetected": ["ERC-4337"]})
        assert not has_aa_surface({"ercsDetected": ["ERC-20"]})
        entry = {"entryPoint": "validateUserOp"}
        assert "account-abstraction" in lanes_for(entry, aa_surface=True)
        assert "account-abstraction" not in lanes_for(entry, aa_surface=False)

    def test_a_locus_may_carry_several_lanes(self):
        # `settleAuction` is simultaneously an MEV locus, an accounting locus
        # and a reentrancy locus, and was filed under exactly one.
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            build_allocation,
        )

        allocation = build_allocation(self._queue({
            "entryPoint": "settleAuction", "priority": 1,
            "externalCalls": ["token.transfer"],
            "stateVarsReadWritten": ["ibRatio"],
        }), budget_hours=40)
        locus = allocation.allocations[0]
        assert set(locus.lanes) >= {"reentrancy-composition", "mev-ordering"}
        assert locus.lane in locus.lanes

    def test_lanes_with_no_allocation_are_named(self):
        # The report looked complete because every locus was placed somewhere,
        # so a lane at zero was invisible and p2's own synthesis had to flag the
        # gap by hand.
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            build_allocation,
        )

        allocation = build_allocation(
            self._queue({"entryPoint": "setOwner", "priority": 1}),
            budget_hours=40)
        assert "reentrancy-composition" in allocation.unfundedLanes
        assert "spec-conformance" in allocation.unfundedLanes
        assert "access-control" not in allocation.unfundedLanes
        assert "reentrancy-composition" in allocation.notes

    def test_lane_coverage_reports_every_lane_including_the_empty_ones(self):
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            P4_LANES,
            build_allocation,
        )

        allocation = build_allocation(
            self._queue({"entryPoint": "setOwner", "priority": 1}),
            budget_hours=40)
        assert [c.lane for c in allocation.laneCoverage] == list(P4_LANES)
        by_lane = {c.lane: c for c in allocation.laneCoverage}
        assert by_lane["access-control"].funded == 1
        assert by_lane["spec-conformance"].loci == 0

    def test_the_lane_budget_hours_still_sum_to_what_was_allocated(self):
        # Multi-lane loci must not make the hours double-count: `laneBudget`
        # attributes hours to the primary lane only, `laneCoverage` carries the
        # membership.
        from audit_core.phases.p2_threat_modeling.review_allocation import (
            build_allocation,
        )

        allocation = build_allocation(self._queue(
            {"entryPoint": "settleAuction", "priority": 1,
             "externalCalls": ["a.b"], "stateVarsReadWritten": ["x"]},
            {"entryPoint": "withdraw", "priority": 2,
             "externalCalls": ["c.d"], "stateVarsReadWritten": ["y"]},
        ), budget_hours=40)
        assert sum(b.hours for b in allocation.laneBudget) == (
            allocation.hoursAllocated)
