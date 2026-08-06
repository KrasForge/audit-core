"""CTL reachability — AG(EF exit) over the extracted FSM (#3363).

The point of this pass is that the LTL formulation in `modelcheck/properties.py`
folds a fairness assumption into what should be a code property, so
`test_ltl_under_fairness_misses_what_reachability_catches` is the load-bearing
test: it pins the fixture where the two disagree.
"""

from __future__ import annotations

from audit_core.modelcheck import ctl
from audit_core.modelcheck.properties import no_permanent_lock

# A textbook permanent lock. `retryUnlock` is enabled in Locked and loops back
# onto it, which is exactly the shape a fairness assumption cannot see through:
# the escape action is schedulable forever and never escapes.
LOCKED_MACHINE = {
    "enumName": "Status",
    "enumMembers": ["Open", "Locked", "Closed"],
    "stateVariable": "status",
    "entryState": "Open",
    "terminalStates": [],
    "transitions": [
        {"fromState": "Open", "toState": "Locked", "function": "lock"},
        {"fromState": "Locked", "toState": "Locked", "function": "retryUnlock"},
        {"fromState": "Open", "toState": "Closed", "function": "close"},
    ],
}

# The same lifecycle with a real escape edge.
HEALTHY_MACHINE = {
    "enumName": "Status",
    "enumMembers": ["Open", "Locked", "Closed"],
    "stateVariable": "status",
    "entryState": "Open",
    "terminalStates": [],
    "transitions": [
        {"fromState": "Open", "toState": "Locked", "function": "lock"},
        {"fromState": "Locked", "toState": "Open", "function": "unlock"},
        {"fromState": "Open", "toState": "Closed", "function": "close"},
    ],
}


def _report(machine: dict, name: str) -> ctl.ReachabilityReport:
    return next(r for r in ctl.check_machine(machine) if r.property_name == name)


class TestNameClassification:
    def test_unlocked_is_an_exit_not_a_lock(self):
        # "Unlocked" contains "lock"; classifying it as a lock state would make
        # the escape set empty and skip every machine that names its good state
        # that way.
        assert ctl.is_exit_name("Unlocked")
        assert not ctl.is_lock_name("Unlocked")

    def test_paused_is_a_lock(self):
        assert ctl.is_lock_name("Paused")
        assert not ctl.is_exit_name("Paused")


class TestFsmExtraction:
    def test_malformed_machine_degrades_to_none(self):
        assert ctl.fsm_from_machine("not a dict") is None
        assert ctl.fsm_from_machine({}) is None

    def test_states_are_recovered_from_transitions_when_enum_absent(self):
        fsm = ctl.fsm_from_machine({
            "transitions": [{"fromState": "A", "toState": "B", "function": "go"}],
        })
        assert fsm is not None
        assert set(fsm.states) == {"A", "B"}

    def test_wildcard_transition_fires_from_every_state(self):
        # A transition the extractor recorded with no fromState fires from
        # anywhere. Modelling it as an edge out of every state ADDS escape
        # routes, so the conservative direction is fewer permanent-lock reports.
        fsm = ctl.fsm_from_machine({
            "enumMembers": ["A", "B", "C"],
            "entryState": "A",
            "transitions": [{"fromState": "", "toState": "C", "function": "reset"}],
        })
        assert fsm is not None
        adj = fsm.adjacency()
        assert adj["A"] == {"C"} and adj["B"] == {"C"}


class TestPermanentLock:
    def test_inescapable_state_is_reported(self):
        report = _report(LOCKED_MACHINE, "no_permanent_lock")
        assert report.status == "run"
        assert not report.holds()
        assert [v.state for v in report.permanent_locks()] == ["Locked"]

    def test_escapable_state_is_silent(self):
        report = _report(HEALTHY_MACHINE, "no_permanent_lock")
        assert report.status == "run"
        assert report.holds()
        verdict = next(v for v in report.verdicts if v.state == "Locked")
        assert verdict.escapable
        assert verdict.witness[0] == "Locked"

    def test_machine_with_no_lock_state_is_skipped_with_a_reason(self):
        # "empty != clean" cuts both ways: a machine we could not orient is
        # UNKNOWN, not clean, and must not silently report a passing property.
        report = _report({
            "enumMembers": ["Created", "Active"],
            "entryState": "Created",
            "transitions": [
                {"fromState": "Created", "toState": "Active", "function": "start"},
            ],
        }, "no_permanent_lock")
        assert report.status == "skipped"
        assert report.skipped_reason
        assert not report.holds()

    def test_terminal_state_that_is_not_a_completion_is_a_lock(self):
        report = _report({
            "enumMembers": ["Open", "Wedged"],
            "entryState": "Open",
            "terminalStates": ["Wedged"],
            "transitions": [
                {"fromState": "Open", "toState": "Wedged", "function": "wedge"},
            ],
        }, "no_permanent_lock")
        assert [v.state for v in report.permanent_locks()] == ["Wedged"]


class TestFundsRecoverable:
    def test_state_with_no_path_to_a_releasing_state_is_reported(self):
        report = _report(LOCKED_MACHINE, "funds_recoverable")
        assert report.status == "run"
        assert [v.state for v in report.permanent_locks()] == ["Locked"]

    def test_no_releasing_state_named_is_skipped_not_flagged(self):
        report = _report({
            "enumMembers": ["Created", "Active"],
            "entryState": "Created",
            "transitions": [
                {"fromState": "Created", "toState": "Active", "function": "start"},
            ],
        }, "funds_recoverable")
        assert report.status == "skipped"
        assert "UNKNOWN, not clean" in report.skipped_reason


class TestLtlVsReachability:
    def test_ltl_under_fairness_misses_what_reachability_catches(self):
        # The whole reason #3363 exists. The LTL property is
        #   always(is_locked implies eventually(can_unlock))
        # and under a fairness assumption it is discharged the moment the unlock
        # action is schedulable — which it is, because `retryUnlock` is enabled in
        # Locked. The CTL form asks whether an escape is REACHABLE, and it is not.
        fsm = ctl.fsm_from_machine(LOCKED_MACHINE)
        assert fsm is not None

        ltl = no_permanent_lock("is_locked", "can_unlock")
        assert "eventually" in ltl.formula
        assert ctl.fairness_discharges(fsm, "Locked") is True

        report = _report(LOCKED_MACHINE, "no_permanent_lock")
        locks = report.permanent_locks()
        assert [v.state for v in locks] == ["Locked"]
        # The verdict records that the LTL form would have passed, so the two
        # can be compared rather than silently disagreeing.
        assert locks[0].fairness_discharges is True

    def test_healthy_machine_agrees_with_both_readings(self):
        fsm = ctl.fsm_from_machine(HEALTHY_MACHINE)
        assert fsm is not None
        assert ctl.fairness_discharges(fsm, "Locked") is True
        assert _report(HEALTHY_MACHINE, "no_permanent_lock").holds()


class TestLeadsAndSpecDefs:
    def test_leads_carry_the_proof_and_the_ltl_note(self):
        reports = ctl.check_machine(LOCKED_MACHINE)
        leads = ctl.permanent_lock_leads(reports)
        assert leads
        assert all(x["status"] == "lead" for x in leads)
        assert all("no path" in x["proof"] for x in leads)
        assert any(x.get("ltlWouldPass") for x in leads)

    def test_healthy_machine_produces_no_leads(self):
        assert ctl.permanent_lock_leads(ctl.check_machine(HEALTHY_MACHINE)) == []

    def test_quint_defs_name_every_flagged_state(self):
        reports = ctl.check_machine(LOCKED_MACHINE)
        text = ctl.as_quint_reachability_defs(reports)
        names = ctl.reachability_invariant_names(reports)
        assert names
        for name in names:
            assert f"val {name} =" in text

    def test_no_defs_when_nothing_is_flagged(self):
        reports = ctl.check_machine(HEALTHY_MACHINE)
        assert ctl.as_quint_reachability_defs(reports) == ""
        assert ctl.reachability_invariant_names(reports) == []


class TestArtifactLevelEntry:
    def test_absent_or_malformed_artifact_degrades_to_empty(self):
        assert ctl.check_state_machines(None) == ()
        assert ctl.check_state_machines({}) == ()
        assert ctl.check_state_machines({"machines": "nope"}) == ()

    def test_every_machine_is_checked(self):
        reports = ctl.check_state_machines(
            {"machines": [LOCKED_MACHINE, HEALTHY_MACHINE]})
        assert len(reports) == 4

    def test_formula_uses_no_arrow_glyph(self):
        # Emitted strings must not carry an arrow; the CTL implication is spelled
        # out so the formula stays readable in a report.
        formula = ctl.ctl_formula("is_locked", "can_unlock")
        assert formula == "AG(is_locked implies EF can_unlock)"
