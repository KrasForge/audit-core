"""Quint/TLA+ integration seam — spec driver under graceful degradation (#2082)."""

from __future__ import annotations

import shutil

import pytest

from audit_core.modelcheck import driver as _driver
from audit_core.modelcheck.driver import (
    ModelCheckResult,
    checker_available,
    parse_quint_output,
    quint_available,
    run_check,
)


@pytest.fixture
def no_checker(monkeypatch):
    """Force the absent-checker branch regardless of what this host has.

    These assertions are about the *degradation contract*, not about the host.
    They used to read the real PATH, so on any machine that actually has quint
    installed `run_check` shelled out to `quint verify` on a spec that does not
    exist and returned `error`, and the degradation path they exist to pin was
    never executed at all. (#2082 fixture)
    """
    monkeypatch.setattr(_driver, "available_checker", lambda: None)


class TestAvailability:
    def test_availability_probes_report_what_is_on_path(self):
        # Environment-independent: the probes must agree with PATH, whichever
        # way PATH happens to fall. This was `assert quint_available() is False`
        # — a fact about a bare CI container, which fails on a developer or
        # audit box that installed the toolchain.
        assert quint_available() is (shutil.which("quint") is not None)
        assert checker_available() is any(
            shutil.which(b) is not None
            for b in ("quint", "apalache-mc", "tlc")
        )

    def test_available_checker_names_a_probe_or_none(self):
        got = _driver.available_checker()
        assert got is None or got in ("quint", "apalache-mc", "tlc")
        assert (got is not None) is checker_available()


class TestGracefulDegradation:
    def test_run_check_skips_when_absent(self, no_checker):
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

    def test_to_dict_skipped(self, no_checker):
        d = run_check("s.qnt", "inv").to_dict()
        assert d["status"] == "skipped" and "skippedReason" in d

    def test_to_dict_violated_includes_trace(self):
        r = ModelCheckResult("quint", "violated", "inv", ({"x": "1"},))
        d = r.to_dict()
        assert d["counterexample"] == [{"x": "1"}]
