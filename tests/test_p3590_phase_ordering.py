"""#3590 — the gate blocks a TOOL, not a PHASE.

Found when an `/audit` orchestrator launched a Phase-5 agent and a Phase-6 agent
concurrently against the same output dir, on the Phase-4 lead's own closing
recommendation to "run /dynamic in parallel". The p6 agent was killed before it
reached a gated tool, so no runtime bypass was observed — this is a structural
gap, and the four claims below were each checked against `src/`.

The ledger records OUTCOMES, not occupancy: a tool that has not run yet and a
tool that is running right now are the same row (absent). That makes the gate a
good guard against *skipping* a phase and no guard at all against *overlapping*
one. And the escape hatch sits inside the blast radius — the agent the gate
constrains holds an always-on `phase_waive` that can dissolve the constraint,
with an audit record shaped exactly like a considered N/A call.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.mcp_server import _open_phases_before
from audit_core.phase_closure import (
    WAIVER_NOT_APPLICABLE,
    WAIVER_ORDERING_OVERRIDE,
    closure,
    record_waiver,
)


def _ledger(out: Path, runs: dict | None = None) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    (out / "phase-ledger.json").write_text(
        json.dumps({"runs": runs or {}, "waivers": {}}))
    return out


class TestSetPhaseIsLedgerAware:

    def test_an_open_earlier_phase_is_reported(self, tmp_path):
        """The gate lives at TOOL-INVOCATION time, so `set_phase("p6")`
        succeeded while p5 had 24 tools open and the agent found out only after
        reading the source and planning the PoCs. Late gating is much weaker:
        by then the agent has burned its context and is motivated to waive
        rather than stall."""
        _ledger(tmp_path)
        rows = _open_phases_before(str(tmp_path), {"p6"})
        assert [c.phase for c in rows][:3] == ["p0", "p1", "p2"]
        assert all(c.open_tools for c in rows)

    def test_a_scan_subgroup_resolves_to_its_phase(self, tmp_path):
        _ledger(tmp_path)
        assert [c.phase for c in _open_phases_before(
            str(tmp_path), {"p3-scan:erc"})] == ["p0", "p1", "p2"]

    def test_no_output_dir_invents_no_warning(self):
        """An absent warning is honest; an invented one is not."""
        assert _open_phases_before(None, {"p6"}) == []

    def test_an_unreadable_ledger_never_breaks_the_switch(self, tmp_path):
        """An unreadable ledger degrades to an empty one, so every earlier
        phase reads as open — which is the honest answer, not a failure. What
        must never happen is an exception escaping into `set_phase`."""
        (tmp_path / "phase-ledger.json").write_text("{not json")
        rows = _open_phases_before(str(tmp_path), {"p6"})
        assert [c.phase for c in rows] == ["p0", "p1", "p2", "p3", "p4", "p5"]

    def test_the_first_phase_has_nothing_before_it(self, tmp_path):
        _ledger(tmp_path)
        assert _open_phases_before(str(tmp_path), {"p0"}) == []


class TestWaiverKind:

    def test_a_waiver_records_its_kind(self, tmp_path):
        _ledger(tmp_path)
        res = record_waiver(
            tmp_path, "p5", ("fork_test",), "no mainnet fork in this engagement")
        assert res["kind"] == WAIVER_NOT_APPLICABLE
        led = json.loads((tmp_path / "phase-ledger.json").read_text())
        assert led["waivers"]["fork_test"]["kind"] == WAIVER_NOT_APPLICABLE

    def test_an_ordering_override_is_its_own_category(self, tmp_path):
        """Two very different decisions used to land in the same shape, and the
        only signal was prose in `reason` — the one field the agent writing the
        waiver controls."""
        _ledger(tmp_path)
        record_waiver(
            tmp_path, "p5", ("fork_test",), "p6 needs to start now",
            kind=WAIVER_ORDERING_OVERRIDE)
        p5 = next(c for c in closure(tmp_path) if c.phase == "p5")
        assert p5.orderingOverrides == ("fork_test",)
        assert "fork_test" in p5.waived
        assert "orderingOverrides" in p5.to_dict()

    def test_a_genuine_na_is_not_listed_as_an_override(self, tmp_path):
        _ledger(tmp_path)
        record_waiver(tmp_path, "p5", ("fork_test",), "no fork surface")
        p5 = next(c for c in closure(tmp_path) if c.phase == "p5")
        assert p5.orderingOverrides == ()

    def test_star_is_refused_for_an_ordering_override(self, tmp_path):
        """`"*"` resolves against whatever is open at that instant — on the
        reported run all 24 p5 tools, including the fuzzing and formal work the
        p5 agent was in the middle of, and it would not have been told."""
        _ledger(tmp_path)
        with pytest.raises(ValueError, match="too blunt"):
            record_waiver(
                tmp_path, "p5", ("*",), "getting past this",
                kind=WAIVER_ORDERING_OVERRIDE)

    def test_star_still_works_for_a_genuine_na(self, tmp_path):
        _ledger(tmp_path)
        res = record_waiver(
            tmp_path, "p10", ("*",), "not a deployed target")
        assert res["waived"]

    def test_an_unknown_kind_is_refused(self, tmp_path):
        _ledger(tmp_path)
        with pytest.raises(ValueError, match="unknown waiver kind"):
            record_waiver(tmp_path, "p5", ("fork_test",), "x", kind="whatever")


def test_the_gate_message_states_the_sequential_rule():
    """Nothing anywhere said phases are sequential. The phase skills, the
    phase-lead definitions and `GateReport.message()` all described what is
    open, never that phases must not overlap."""
    from audit_core.phase_closure import GateReport, PhaseClosure

    msg = GateReport(
        phase="p6", tool="exploit_prep",
        blocked_by=(PhaseClosure(
            phase="p5", expected=25, accounted=1,
            open_tools=("fork_test",), started=True),),
    ).message()
    assert "IN ORDER" in msg
    assert "never for a phase that has not finished" in msg


class TestTheRuleIsWhereAnAgentReadsIt:

    def test_every_phase_skill_states_it(self):
        for p in sorted(Path(".claude/skills").glob("p*/SKILL.md")):
            assert "Phases run in order" in p.read_text(), p

    def test_every_phase_lead_states_it(self):
        leads = [
            "scope-analyst", "fingerprint-analyst", "threat-modeler",
            "triage-analyst", "manual-reviewer", "dynamic-analyst",
            "exploit-dev", "severity-analyst", "report-writer",
            "remediation-verifier", "monitoring-engineer",
        ]
        for name in leads:
            p = Path(".claude/agents") / f"{name}.md"
            assert "Phases run in order" in p.read_text(), name
