"""Specialist fan-out is a recorded, reconcilable fact — for every phase.

A phase lead fans out to the specialists named in its own ``## Specialists``
section. Nothing recorded whether it did. On a real run the p5 lead spawned two
of its four (`mutation-coverage-analyst`, `formal-verifier`), did
`invariant-harness-engineer`'s and `fuzzing-engineer`'s work itself, and the
phase closed clean; the narrowing was found only because a human asked, and the
lead's own post-hoc note was that four high-value invariants had been budget
casualties rather than technical walls.

p4 could always answer the question — every finding carries a ``lane``, and
`lane_convergence` reports ``unattributedFindings`` / ``independentLanes``. These
tests pin the same answerability for the other ten phases. (#3697)
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from audit_core import phase_closure as pc
from audit_core.phase_specialists import CONDITIONAL, LEADS, SPECIALISTS

_REPO_ROOT = Path(__file__).resolve().parents[1]
_GEN = _REPO_ROOT / "scripts" / "gen_phase_specialists.py"
_TARGET = _REPO_ROOT / "src" / "audit_core" / "phase_specialists.py"
_AGENTS = _REPO_ROOT / ".claude" / "agents"


def _load_generator():
    name = "_gen_phase_specialists"
    spec = importlib.util.spec_from_file_location(name, _GEN)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def gate_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """`record_run` is bookkeeping for the gate, so it no-ops while the suite's
    autouse fixture has the gate off. `record_specialist` is an explicit operator
    decision (like a waiver) and is recorded either way."""
    monkeypatch.setenv("AUDIT_CORE_PHASE_GATE", "on")


def _out(tmp_path: Path) -> Path:
    out = tmp_path / "audit-output"
    out.mkdir()
    return out


class TestRoster:
    def test_the_committed_roster_is_not_stale(self) -> None:
        assert _TARGET.read_text() == _load_generator()._build(), (
            "phase_specialists.py no longer matches the agent briefs — "
            "regenerate with `PYTHONPATH=src python "
            "scripts/gen_phase_specialists.py`"
        )

    def test_every_phase_has_a_lead_and_a_roster(self) -> None:
        assert set(LEADS) == set(pc.PHASES)
        for phase in pc.PHASES:
            assert SPECIALISTS.get(phase), f"{phase} parsed to an empty roster"

    def test_every_named_specialist_is_a_real_agent(self) -> None:
        for phase, names in SPECIALISTS.items():
            for name in names:
                assert (_AGENTS / f"{name}.md").is_file(), (
                    f"{phase} lists {name}, which has no brief")

    def test_the_p5_roster_is_the_four_from_the_measured_run(self) -> None:
        assert SPECIALISTS["p5"] == (
            "invariant-harness-engineer", "fuzzing-engineer",
            "formal-verifier", "mutation-coverage-analyst",
        )

    def test_conditional_lanes_are_marked(self) -> None:
        # A lane its own brief marks "(if applicable)" is N/A for free on a
        # target without that surface; making it a standing open item would
        # train the reader to ignore the list.
        assert "cross-chain-reviewer" in CONDITIONAL
        assert "account-abstraction-reviewer" in CONDITIONAL

    def test_every_lead_brief_tells_its_lead_to_record_the_fan_out(self) -> None:
        """The registry is only half of it: nothing gets recorded unless the
        brief the lead actually reads says to record it."""
        for phase, lead in LEADS.items():
            text = (_AGENTS / f"{lead}.md").read_text(encoding="utf-8")
            assert "record_specialist" in text, (
                f"{lead} ({phase}) is never told to record its fan-out")
            assert f'phase="{phase}"' in text


class TestRecording:
    def test_a_dispatched_lane_is_accounted(self, tmp_path) -> None:
        out = _out(tmp_path)
        pc.record_specialist(out, "p5", "formal-verifier")
        p5 = next(c for c in pc.closure(out) if c.phase == "p5")
        assert p5.specialists["dispatched"] == ("formal-verifier",)
        assert "formal-verifier" not in p5.specialists["unaccounted"]

    def test_a_lane_the_lead_did_itself_is_accounted_and_visible(
            self, tmp_path) -> None:
        """The whole point. Doing a specialist's work yourself is legitimate; it
        must be a recorded fact rather than an invisible one."""
        out = _out(tmp_path)
        pc.record_specialist(out, "p5", "fuzzing-engineer", status="lead",
                             note="budget")
        p5 = next(c for c in pc.closure(out) if c.phase == "p5")
        assert p5.specialists["performedByLead"] == ("fuzzing-engineer",)
        assert p5.specialists["accounted"] == 1

    def test_the_measured_tcg_vault_shape_is_now_reportable(self, tmp_path) -> None:
        """2 of 4 dispatched, 2 absorbed by the lead — the run that closed clean
        with no record at all."""
        out = _out(tmp_path)
        for name in ("mutation-coverage-analyst", "formal-verifier"):
            pc.record_specialist(out, "p5", name)
        for name in ("invariant-harness-engineer", "fuzzing-engineer"):
            pc.record_specialist(out, "p5", name, status="lead",
                                 note="lead did this lane itself")
        fan = next(c for c in pc.closure(out) if c.phase == "p5").specialists
        assert fan["expected"] == 4
        assert fan["accounted"] == 4
        assert len(fan["dispatched"]) == 2
        assert len(fan["performedByLead"]) == 2
        assert fan["closed"] is True

    def test_an_unrecorded_lane_is_unaccounted(self, tmp_path) -> None:
        out = _out(tmp_path)
        pc.record_specialist(out, "p5", "formal-verifier")
        fan = next(c for c in pc.closure(out) if c.phase == "p5").specialists
        assert set(fan["unaccounted"]) == {
            "invariant-harness-engineer", "fuzzing-engineer",
            "mutation-coverage-analyst",
        }
        assert fan["closed"] is False

    def test_an_na_lane_needs_a_reason(self, tmp_path) -> None:
        out = _out(tmp_path)
        with pytest.raises(ValueError, match="reason"):
            pc.record_specialist(out, "p4", "cross-chain-reviewer",
                                 status="not_applicable")
        pc.record_specialist(out, "p4", "cross-chain-reviewer",
                             status="not_applicable", note="no bridge surface")
        fan = next(c for c in pc.closure(out) if c.phase == "p4").specialists
        assert fan["notApplicable"] == ("cross-chain-reviewer",)

    def test_a_specialist_of_another_phase_is_refused(self, tmp_path) -> None:
        out = _out(tmp_path)
        with pytest.raises(ValueError, match="not a specialist of p5"):
            pc.record_specialist(out, "p5", "poc-author")

    def test_unknown_phase_and_status_are_refused(self, tmp_path) -> None:
        out = _out(tmp_path)
        with pytest.raises(ValueError, match="unknown phase"):
            pc.record_specialist(out, "p99", "poc-author")
        with pytest.raises(ValueError, match="unknown specialist status"):
            pc.record_specialist(out, "p6", "poc-author", status="maybe")


class TestItDegradesGracefully:
    def test_fan_out_never_blocks_phase_closure(self, tmp_path, gate_on) -> None:
        """MUST NOT REGRESS. An unrecorded lane is a reporting fact, not a gate:
        making it one would retro-block every ledger written before this
        existed, and would turn a supported solo run into a wedged pipeline."""
        out = _out(tmp_path)
        for tool in pc.expected_tools("p0"):
            pc.record_run(out, tool, via="test")
        p0 = next(c for c in pc.closure(out) if c.phase == "p0")
        assert p0.specialists["unaccounted"], "precondition: nothing recorded"
        assert p0.closed() is True
        assert not pc.open_before(out, "p1")

    def test_a_ledger_with_no_specialist_section_still_reports(
            self, tmp_path, gate_on) -> None:
        """Every ledger written before this existed has no `specialists` key."""
        out = _out(tmp_path)
        pc.record_run(out, "scan_all", via="test")
        for rep in pc.closure(out):
            assert rep.specialists["accounted"] == 0
            assert rep.to_dict()["specialistsClosed"] in (True, False)


class TestValidateReportsIt:
    def test_a_started_phase_with_unrecorded_lanes_warns(self, tmp_path, gate_on) -> None:
        from audit_core.validate import _check_phase_fanout

        out = _out(tmp_path)
        pc.record_run(out, "invariant_suite", via="test")
        issues = _check_phase_fanout(out)
        assert [i for i in issues if i.path == "specialists.p5"]
        assert all(i.severity == "warning" for i in issues), (
            "an unrecorded fan-out is a coverage fact, never a hard error")

    def test_a_fully_recorded_phase_does_not_warn(self, tmp_path, gate_on) -> None:
        from audit_core.validate import _check_phase_fanout

        out = _out(tmp_path)
        pc.record_run(out, "invariant_suite", via="test")
        for name in SPECIALISTS["p5"]:
            pc.record_specialist(out, "p5", name, status="lead", note="solo run")
        assert not [i for i in _check_phase_fanout(out) if i.path == "specialists.p5"]

    def test_a_phase_that_never_started_does_not_warn(self, tmp_path) -> None:
        from audit_core.validate import _check_phase_fanout

        assert not _check_phase_fanout(_out(tmp_path))
