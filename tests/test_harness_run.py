"""Tests for invariant-harness run integration (#251)."""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis import invariant_harness as ih

FAIL_OUTPUT = """
Ran 2 tests for test/audit-core/Invariants.t.sol:Invariants
[FAIL. Reason: solvency] invariant_solvency() (runs: 1, calls: 1, reverts: 0)
[PASS] invariant_supply() (runs: 256, calls: 3840, reverts: 0)
Test result: FAILED. 1 passed; 1 failed
"""

PASS_OUTPUT = """
[PASS] invariant_solvency() (runs: 256, calls: 3840, reverts: 0)
Test result: ok. 1 passed; 0 failed
"""


class TestParse:
    def test_parses_failure(self):
        fails = ih.parse_invariant_failures(FAIL_OUTPUT)
        assert any(f["name"] == "invariant_solvency" for f in fails)
        assert any(f["reason"] == "solvency" for f in fails)

    def test_clean_output(self):
        assert ih.parse_invariant_failures(PASS_OUTPUT) == []

    def test_dedup(self):
        text = FAIL_OUTPUT + FAIL_OUTPUT
        assert len(ih.parse_invariant_failures(text)) == 1


class TestRun:
    def test_skip_tools(self, tmp_path):
        res = ih.run_invariants(tmp_path, skip_tools=True)
        assert res["ran"] is False and res["violations"] == []

    def test_graceful_without_forge(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ih, "which", lambda name: False)
        res = ih.run_invariants(tmp_path)
        assert res["ran"] is False
        assert "not found" in res["skippedReason"]

    def test_seeded_violation_ingested(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(ih, "which", lambda name: True)
        monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())
        res = ih.run_invariants(tmp_path)
        assert res["ran"] is True and res["ok"] is False
        assert res["violations"][0]["property"] == "invariant_solvency"
        assert res["violations"][0]["tool"] == "forge"
        assert res["testRuns"][0]["result"] == "fail"

    def test_clean_run_ok(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 0
            stdout = PASS_OUTPUT
            stderr = ""

        monkeypatch.setattr(ih, "which", lambda name: True)
        monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())
        res = ih.run_invariants(tmp_path)
        assert res["ran"] is True and res["ok"] is True
        assert res["violations"] == []
        assert res["testRuns"][0]["result"] == "pass"
