"""The checker behind the design track: machines in, Logos verdicts out (#2082, AUDIT-210)."""

from __future__ import annotations

import pytest

from audit_core import logos_client
from audit_core.modelcheck import ctl
from audit_core.modelcheck.driver import ModelCheckResult, check_machines, machine_document

MACHINE = {
    "enumName": "Vault", "enumMembers": ["Open", "Locked", "Closed"], "entryState": "Open",
    "terminalStates": ["Locked", "Closed"],
    "transitions": [
        {"fromState": "Open", "toState": "Locked", "function": "lock"},
        {"fromState": "", "toState": "Closed", "function": "close"},
    ],
}
ARTIFACT = {"machines": [MACHINE]}


def _document(machine: dict = MACHINE) -> dict:
    fsm = ctl.fsm_from_machine(machine)
    assert fsm is not None
    return machine_document(fsm, ctl.check_machine(machine))


@pytest.fixture
def logos(monkeypatch):
    """Logos, saying of each claim what the test wants."""
    def say(status, **receipt):
        def ask(documents, **_):
            return [{"claims": [{"name": n, "status": status(n)} for n in
                                ("deadlock_free", *(p["name"] for p in d["properties"]))],
                     "counterexample": None, "error": None, **receipt} for d in documents]
        monkeypatch.setattr(logos_client, "ask", ask)
    return say


class TestDocument:
    def test_a_transition_without_a_source_fires_from_anywhere(self):
        close = next(a for a in _document()["actions"] if a["name"] == "close")
        assert "guard" not in close and close["effect"] == {"state": "Closed"}

    def test_only_a_completion_may_be_a_dead_end(self):
        """`Locked` is terminal too, and naming it so would hide the trap."""
        assert [a["args"][1] for a in _document()["terminal"]["args"]] == ["Closed"]

    def test_every_verdict_of_the_local_pass_is_asked_again(self):
        ran = [r for r in ctl.check_machine(MACHINE) if r.status == "run"]
        assert len(_document()["properties"]) == sum(len(r.verdicts) for r in ran) > 0


class TestVerdicts:
    def test_agreement(self, logos):
        logos(lambda _: "VERIFIED_BOUNDED")
        got = check_machines(ARTIFACT)
        assert got.deadlock.holds and got.disagreements == ()
        assert got.corroboration and all(r.holds for r in got.corroboration)

    def test_a_contradiction_names_the_state(self, logos):
        logos(lambda n: "VERIFIED_BOUNDED" if n == "deadlock_free" else "REFUTED")
        got = check_machines(ARTIFACT)
        assert any("Locked is escapable here and not escapable in Logos" in d
                   for d in got.disagreements)

    def test_a_deadlock_carries_the_steps_that_lead_to_it(self, logos):
        logos(lambda n: "REFUTED" if n == "deadlock_free" else "VERIFIED_BOUNDED",
              counterexample={"property": "deadlock_free", "steps": [
                  {"action": None, "state": {"state": "Open"}},
                  {"action": "lock", "state": {"state": "Locked"}}]})
        assert check_machines(ARTIFACT).deadlock == ModelCheckResult(
            "logos", "violated", "no_deadlock", ({"action": "lock", "state": "Locked"},))

    def test_an_undecided_machine_is_an_error_not_a_pass(self, logos):
        logos(lambda _: "UNKNOWN_OR_TIMEOUT", error={"code": "TIMEOUT", "message": "slow"})
        got = check_machines(ARTIFACT)
        assert got.deadlock.status == "error" and "TIMEOUT" in got.deadlock.skipped_reason
        assert got.disagreements == ()


class TestDegradation:
    def test_absent_logos(self, no_logos):
        got = check_machines(ARTIFACT)
        assert "logos is not installed" in got.skipped_reason
        assert {r.status for r in (got.deadlock, *got.corroboration)} == {"skipped"}

    def test_skip_tools(self):
        assert "skip-tools" in check_machines(ARTIFACT, skip_tools=True).skipped_reason

    @pytest.mark.parametrize("artifact", [None, {}, {"machines": "x"}, {"machines": [1, {}]}])
    def test_no_machine_is_a_skip(self, artifact):
        assert "nothing to explore" in check_machines(artifact).skipped_reason


class TestResult:
    def test_predicates(self):
        assert ModelCheckResult("logos", "holds").holds
        assert ModelCheckResult("logos", "violated").violated

    def test_to_dict(self):
        d = ModelCheckResult("logos", "violated", "inv", ({"x": "1"},)).to_dict()
        assert d["counterexample"] == [{"x": "1"}]
        assert ModelCheckResult("none", "skipped", "i", (), "why").to_dict()["skippedReason"] == "why"
