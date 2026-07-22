"""Quint/TLA+ integration seam — spec driver under graceful degradation (#2082)."""

from __future__ import annotations

from audit_core.modelcheck.driver import (
    ModelCheckResult,
    checker_available,
    parse_quint_output,
    quint_available,
    run_check,
)


class TestAvailability:
    def test_no_checker_in_ci(self):
        assert quint_available() is False
        assert checker_available() is False


class TestGracefulDegradation:
    def test_run_check_skips_when_absent(self):
        r = run_check("spec.qnt", "solvent")
        assert r.status == "skipped"
        assert "no model checker" in r.skipped_reason

    def test_skip_tools_flag(self):
        r = run_check("spec.qnt", "solvent", skip_tools=True)
        assert r.status == "skipped"
        assert "skip-tools" in r.skipped_reason


class TestOutputParsing:
    def test_ok_is_holds(self):
        status, trace = parse_quint_output("[ok] invariant holds")
        assert status == "holds" and trace == ()

    def test_violation_with_trace(self):
        out = """
        [violation] Invariant violated
        State 0:
          paused: false
          balance: 100
        State 1:
          paused: true
          balance: 0
        """
        status, trace = parse_quint_output(out)
        assert status == "violated"
        assert len(trace) == 2
        assert trace[1]["paused"] == "true"

    def test_unrecognized_is_error(self):
        status, _ = parse_quint_output("some unrelated output")
        assert status == "error"


class TestResult:
    def test_holds_predicate(self):
        assert ModelCheckResult("quint", "holds").holds
        assert ModelCheckResult("quint", "violated").violated

    def test_to_dict_skipped(self):
        d = run_check("s.qnt", "inv").to_dict()
        assert d["status"] == "skipped" and "skippedReason" in d

    def test_to_dict_violated_includes_trace(self):
        r = ModelCheckResult("quint", "violated", "inv", ({"x": "1"},))
        d = r.to_dict()
        assert d["counterexample"] == [{"x": "1"}]
