"""p9: a phase that verified nothing must not report a positive result.

Seven defects found on Web3Bugs `043_covalent-contest` — a historical contest
snapshot with no `.git`, no commit and no fix branch, which is the common case
for an agent-driven run. Each one turns "nothing was verified" into a claim.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import FixVerification, Remediation
from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
    diff_against_baseline,
)
from audit_core.phases.p2_threat_modeling.mitigation_cutset import (
    remediation_priority,
)
from audit_core.phases.p9_remediation.manual_remediation import (
    _remediation_from_dict,
    derive_statuses,
    fix_is_unverifiable,
    run_manual_remediation,
)
from audit_core.render import render

_BASELINE = {
    "status": "captured",
    "commit": "",
    "layouts": {"DelegatedStaking": {"storage": [], "types": {}}},
}


# ── #3679 — a diff of a commit against itself is not a diff ────────────────


class TestNoFixBranchDeclines:

    def test_no_fix_branch_is_skipped_not_run(self, tmp_path: Path):
        """It reported `status: run`, `breakingCount: 0`, `safe: true` and
        "diffed 1 contract(s) against the audited baseline" — a populated,
        confident, false upgrade-safety pass. A storage collision introduced by
        a remediation is invisible in the source diff and catastrophic on
        deploy."""
        out = diff_against_baseline(tmp_path, _BASELINE)
        assert out["status"] == "skipped"
        assert "no fix branch" in out["reason"]
        assert out["diffs"] == {}

    def test_the_decline_beats_the_forge_check(self, tmp_path: Path):
        # The honest answer must not depend on a binary being installed.
        out = diff_against_baseline(tmp_path, _BASELINE, skip_tools=True)
        assert "no fix branch" in out["reason"]

    def test_a_fix_branch_with_no_nameable_commit_is_skipped(self, tmp_path):
        out = diff_against_baseline(tmp_path, _BASELINE, fix_branch="fix/x")
        assert out["status"] == "skipped"
        assert "no git commit" in out["reason"]

    def test_an_absent_baseline_still_reports_its_own_reason(self, tmp_path):
        out = diff_against_baseline(tmp_path, {"status": "captured"})
        assert out["status"] == "skipped"
        assert "no storage-layout baseline" in out["reason"]

    def test_not_applicable_is_still_not_applicable(self, tmp_path: Path):
        out = diff_against_baseline(
            tmp_path, {"status": "notApplicable", "reason": "immutable"})
        assert out["status"] == "notApplicable"


# ── #3680 — written by 9A, deleted by 9C ───────────────────────────────────


class TestTheLayoutDiffReachesTheDeliverable:

    def test_9c_no_longer_deletes_it(self):
        """`Remediation` had no field for it, so 9C's dataclass round-trip
        dropped the key — a breaking layout change discarded exactly like a
        clean one. The check's cost was paid and its answer thrown away."""
        rem = _remediation_from_dict({
            "storageLayoutDiff": {"status": "run", "breakingCount": 1},
        })
        assert rem.storageLayoutDiff["breakingCount"] == 1
        assert rem.to_dict()["storageLayoutDiff"]["breakingCount"] == 1

    def test_both_entrypoints_compute_it(self):
        import inspect

        from audit_core import cli, mcp_server
        from audit_core.phases.p9_remediation import automated_remediation

        # In the ORCHESTRATOR, so the CLI produces it too — it used to live in
        # the MCP wrapper alone, and the two entrypoints emitted different
        # artefacts from the same inputs.
        assert "diff_against_baseline" in inspect.getsource(
            automated_remediation.run_automated_remediation)
        for mod, name in ((cli, "_cmd_remediation_check"),
                          (mcp_server, "remediation_check")):
            src = inspect.getsource(inspect.unwrap(getattr(mod, name)))
            assert "storage_baseline=" in src, name

    def test_it_renders(self):
        md = render("remediation.json", {"storageLayoutDiff": {
            "status": "run", "reason": "diffed 1 contract(s)",
            "breakingCount": 1,
            "diffs": {"Vault": {"baseCommit": "aaaaaaaaaaaa",
                                "headCommit": "bbbbbbbbbbbb",
                                "isBreaking": True}},
        }})
        assert "Upgrade Safety: Storage Layout" in md
        assert "1 breaking layout change(s)" in md

    def test_a_skipped_diff_renders_as_not_checked(self):
        md = render("remediation.json", {"storageLayoutDiff": {
            "status": "skipped", "reason": "no fix branch was supplied"}})
        assert "NOT CHECKED" in md
        assert "no fix branch" in md


# ── #3681 — #3542 on the sibling field and on the renderer ─────────────────


class TestUnmeasuredIsNotSafe:

    def test_the_layout_verdict_defaults_to_not_assessed(self):
        # `True` read as "the fix preserves storage layout" on 29 findings that
        # had no fix, while the 9B review reported `null` for the same 29. The
        # two artefacts contradicted each other and a reader could not tell
        # which was lying.
        assert FixVerification().storageLayoutSafe is None

    def test_the_fix_table_does_not_print_a_verdict_it_does_not_have(self):
        md = render("remediation.json", {"fixes": [{
            "findingId": "H-01", "status": "no-fix-found",
            "regressionResult": "fail", "pocResult": "exploit-still-works",
            "storageLayoutSafe": True,
        }]})
        assert "| fail |" not in md
        assert "| exploit-still-works |" not in md
        assert "not run" in md
        assert "not assessed" in md

    def test_a_real_verdict_still_prints(self):
        md = render("remediation.json", {"fixes": [{
            "findingId": "H-01", "status": "fixed",
            "regressionResult": "pass", "pocResult": "exploit-neutralised",
            "storageLayoutSafe": True,
        }]})
        assert "| pass |" in md
        assert "exploit-neutralised" in md

    def test_the_guard_is_one_predicate(self):
        assert fix_is_unverifiable({"status": "no-fix-found"})
        assert not fix_is_unverifiable({"status": "fixed"})
        assert not fix_is_unverifiable(None)
        assert fix_is_unverifiable(FixVerification(status="no-fix-found"))


# ── #3683 — the guard punished honesty ─────────────────────────────────────


class TestSignoffKeysOnMeasurement:

    def _nothing_verified(self, verified_range: str) -> dict:
        return run_manual_remediation(
            Path("."),
            {"fixes": [{"findingId": "H-01", "status": "no-fix-found"}]},
            {},
            findings={"findings": [{"id": "H-01", "severity": "High"}]},
            auditor="A. Auditor",
            date="2026-08-08",
            verified_commit_range=verified_range,
        ).to_dict()

    def test_documenting_the_absence_does_not_sign_the_report(self):
        """Recording the truthful "none - no fix branch" flipped `signed` from
        false to true, because the guard was a truthiness test on a free-text
        field. So did "n/a", "TBD", a ticket URL, and a branch that does not
        exist. It fired only for an auditor who left the box empty — the least
        informative way to record the same fact."""
        for text in ("", "none - no fix branch (historical contest snapshot)",
                     "n/a", "TBD", "pending", "https://tickets/1234"):
            out = self._nothing_verified(text)
            assert out["signoff"]["signed"] is False, text
            assert any("nothing was verified" in b
                       for b in out["signoff"]["blockedBy"]), text

    def test_the_reason_is_machine_readable(self):
        out = self._nothing_verified("")
        assert out["signoff"]["blockedBy"]

    def test_a_breaking_layout_change_blocks_signoff(self):
        out = run_manual_remediation(
            Path("."),
            {"fixes": [{"findingId": "H-01", "status": "fix-identified",
                        "rootCauseAddressed": True,
                        "pocResult": "exploit-neutralised",
                        "regressionResult": "pass"}],
             "storageLayoutDiff": {"status": "run", "breakingCount": 1}},
            {},
            findings={"findings": [{"id": "H-01", "severity": "Low"}]},
            auditor="A. Auditor", date="2026-08-08",
            verified_commit_range="aaaa..bbbb",
        ).to_dict()
        assert out["signoff"]["signed"] is False
        assert any("storage layout" in b for b in out["signoff"]["blockedBy"])

    def test_a_real_fix_review_still_signs(self):
        out = run_manual_remediation(
            Path("."),
            {"fixes": [{"findingId": "H-01", "status": "fix-identified",
                        "rootCauseAddressed": True,
                        "pocResult": "exploit-neutralised",
                        "regressionResult": "pass"}]},
            {},
            findings={"findings": [{"id": "H-01", "severity": "Low"}]},
            auditor="A. Auditor", date="2026-08-08",
            verified_commit_range="aaaa..bbbb",
        ).to_dict()
        assert out["signoff"]["signed"] is True
        assert out["signoff"]["blockedBy"] == []


# ── #3682 — one loader, or the gate is inert on one entrypoint ─────────────


class TestBothEntrypointsResolveOneFixSet:

    def _output_dir(self, tmp_path: Path) -> Path:
        (tmp_path / "p4_manual_review").mkdir(parents=True)
        (tmp_path / "p4_manual_review" / "findings.json").write_text(
            json.dumps({"findings": [
                {"id": "F-001", "title": "drain", "severity": "High",
                 "file": "src/A.sol", "line": 4}]}))
        (tmp_path / "p8_reporting").mkdir(parents=True)
        (tmp_path / "p8_reporting" / "report.json").write_text(json.dumps({
            "findings": [{"id": "H-01", "findingId": "F-001",
                          "title": "drain", "severity": "High"}],
            "traceability": [{"findingId": "H-01", "sourceId": "F-001"}],
        }))
        return tmp_path

    def test_the_mcp_loader_prefers_the_delivered_report(self, tmp_path: Path):
        """9A keys `fixes[].findingId` by report display id, so a p4-else-p7
        loader hands 9C an `F-*` key space with zero overlap: all 29 residual
        risks came back with `severity: ""` and `description: ""`, and #1229's
        "an open critical/high blocks sign-off" gate read four Highs as blank.
        Inert, in the silent direction, on the agent-driven entrypoint."""
        from audit_core.mcp_server import _load_findings_with_fallback

        out = _load_findings_with_fallback(self._output_dir(tmp_path))
        assert [f["id"] for f in out["findings"]] == ["H-01"]

    def test_both_entrypoints_agree(self, tmp_path: Path):
        from audit_core.cli import _load_fix_set
        from audit_core.mcp_server import _load_findings_with_fallback

        o = self._output_dir(tmp_path)
        cli_set = _load_fix_set(
            None, o / "p4_manual_review", o / "p7_severity_triage",
            o / "p8_reporting")
        mcp_set = _load_findings_with_fallback(o)
        assert [f.get("id") for f in cli_set["findings"]] == \
            [f.get("id") for f in mcp_set["findings"]]

    def test_an_unresolvable_severity_refuses_to_sign(self):
        # "" is UNRESOLVED, not low. The gate must refuse rather than pass when
        # it cannot look a finding up, so the next drift is loud.
        out = run_manual_remediation(
            Path("."),
            {"fixes": [{"findingId": "H-01", "status": "fix-identified",
                        "rootCauseAddressed": True,
                        "pocResult": "exploit-neutralised",
                        "regressionResult": "pass"}]},
            {},
            findings={"findings": []},
            auditor="A. Auditor", date="2026-08-08",
            verified_commit_range="aaaa..bbbb",
        ).to_dict()
        risks = out["residualRisks"]
        if risks:
            assert out["signoff"]["signed"] is False


# ── #3684 — the two 9C overlays were mutually exclusive ────────────────────


class TestTheRootCauseHintSurvivesAnOverride:

    _VERDICTS = {"verdicts": [{
        "findingId": "H-01", "rootCauseVerdict": "symptom-only",
        "rootCauseRationale": "the guard is on the wrong branch",
    }]}

    def test_an_override_keeps_the_verdict(self):
        """`status_overrides` is the phase's ONLY manual lever (#1228), so the
        overlay was disabled exactly when it was in use — and the verdicts it
        dropped are the two adverse ones, which are what a reader most needs
        beside an "accepted" status."""
        statuses = derive_statuses(
            {"fixes": [{"findingId": "H-01", "status": "fix-identified"}]},
            Remediation().review,
            overrides={"H-01": {"status": "mitigated", "verdict": "accept",
                                "note": "accepted by the client"}},
            rootcause_verdicts=self._VERDICTS,
        )
        note = statuses[0].note
        assert "root-cause review: symptom-only" in note
        assert "the guard is on the wrong branch" in note
        # Non-authoritative: the auditor's decision is untouched.
        assert statuses[0].status == "mitigated"
        assert statuses[0].verdict == "accept"
        assert "accepted by the client" in note

    def test_the_derived_path_still_gets_it(self):
        statuses = derive_statuses(
            {"fixes": [{"findingId": "H-01", "status": "fix-identified"}]},
            Remediation().review,
            rootcause_verdicts=self._VERDICTS,
        )
        assert "root-cause review: symptom-only" in statuses[0].note

    def test_an_override_with_no_verdict_is_unchanged(self):
        statuses = derive_statuses(
            {"fixes": [{"findingId": "H-01", "status": "fix-identified"}]},
            Remediation().review,
            overrides={"H-01": {"status": "mitigated", "note": "fine"}},
        )
        assert statuses[0].note == "fine"


# ── #3685 — two shared words is still two coincidences ────────────────────


class TestTheCutSetJoinNeedsADistinctiveWord:

    _GUARD = "Storage slot collision after upgrade (shifted layout)"

    def _cut_set(self) -> dict:
        return {"status": "run", "fixes": [
            {"id": "FIX-003", "rank": 3, "leaf": self._GUARD,
             "pathsSevered": 1, "soleGuardFor": ["SCN-012"]},
        ]}

    def _findings(self, *extra: dict) -> dict:
        # A storage-heavy protocol, so `storage`/`slot`/`upgrade` are the
        # protocol's own vocabulary rather than a description of one place.
        rows = [
            {"id": f"L-{i:02d}",
             "title": f"storage slot packing note {i}",
             "description": "the upgrade path reads this storage slot"}
            for i in range(1, 6)
        ]
        return {"findings": rows + list(extra)}

    def test_a_share_accounting_drain_is_not_closed_by_a_layout_guard(self):
        """H-03 was "Share mint/burn flooring asymmetry ... lets a 2 CQT deposit
        drain the whole contract balance". Fixing a storage-slot collision does
        not close it. The join rested on `slot` and `storage` appearing in a
        long description, in an audit of a non-upgradeable snapshot."""
        drain = {
            "id": "H-03",
            "title": "Share mint/burn flooring asymmetry drains the balance",
            "description": ("a 2 CQT deposit wraps the share balance; the "
                            "storage slot holding it is never re-floored"),
        }
        order, notes = remediation_priority(
            self._cut_set(), findings=self._findings(drain))
        from_guard = [row for row in order if row.get("source") == "cut-set"]
        assert all("H-03" not in row["findingIds"] for row in from_guard), \
            from_guard
        # The guard closes nothing on this target, so the order falls back to
        # the findings themselves and says so — which is the honest answer for
        # a non-upgradeable snapshot.
        assert not from_guard
        assert "close none of this audit's findings" in notes

    def test_a_real_layout_finding_is_still_joined(self):
        # Same fixture, proving the tightening is not a mute button: the
        # distinctive words are the ones carrying the guard's meaning.
        real = {
            "id": "H-04",
            "title": "shifted layout after upgrade collides",
            "description": "the collision corrupts the shifted slot",
        }
        order, _ = remediation_priority(
            self._cut_set(), findings=self._findings(real))
        assert order and "H-04" in order[0]["findingIds"]

    def test_the_row_says_the_join_is_a_guess(self):
        real = {"id": "H-04", "title": "shifted layout collision",
                "description": "the collision corrupts the shifted slot"}
        order, notes = remediation_priority(
            self._cut_set(), findings=self._findings(real))
        assert order[0]["joinConfidence"] == "keyword"
        assert "heuristic count" in notes

    def test_a_small_finding_set_has_no_frequency_to_measure(self):
        # Below four findings every token counts as distinctive, the same floor
        # `corpus_terms` and `discriminating` hold.
        order, _ = remediation_priority(self._cut_set(), findings={"findings": [
            {"id": "H-01", "title": "storage slot shifted after upgrade"},
        ]})
        assert order and "H-01" in order[0]["findingIds"]
