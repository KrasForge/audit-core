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

    def test_build_failure_is_not_a_violation(self, tmp_path, monkeypatch):
        # A compile/setup failure (non-zero exit, no [FAIL], no test-execution
        # marker) must NOT be reported as a failed campaign or a phantom
        # high-severity violation — it is "suite not executed". (#1308)
        class _Proc:
            returncode = 1
            stdout = 'Error (6275): Source "src/Vault.sol" not found.\nCompiler run failed'
            stderr = ""

        monkeypatch.setattr(ih, "which", lambda name: True)
        monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())
        res = ih.run_invariants(tmp_path)
        assert res["ran"] is False
        assert res["violations"] == []
        assert res["testRuns"] == []
        assert "build" in res["skippedReason"].lower()

    def test_campaign_method_is_invariant_fuzz(self, tmp_path, monkeypatch):
        # The Foundry stateful-invariant campaign is tagged with the canonical
        # schema method so the coverage dashboard credits the fuzz + invariant
        # tiers (a bare "invariant" is not a valid method). (#1308)
        class _Proc:
            returncode = 1
            stdout = FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(ih, "which", lambda name: True)
        monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())
        res = ih.run_invariants(tmp_path)
        assert res["testRuns"][0]["method"] == "invariant-fuzz"
        assert res["violations"][0]["method"] == "invariant-fuzz"


class TestShouldAutorun:
    """The conjunctive gate for the baseline Foundry invariant campaign. (#1308)"""

    def _suite(self, repo):
        d = repo / "test" / "audit-core"
        d.mkdir(parents=True, exist_ok=True)
        (d / "Invariants.t.sol").write_text("// suite")

    def test_true_for_foundry_project_with_forge(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ih, "which", lambda name: True)
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        self._suite(tmp_path)
        assert ih.should_autorun_campaign(tmp_path) is True

    def test_false_without_foundry_toml(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ih, "which", lambda name: True)
        self._suite(tmp_path)
        assert ih.should_autorun_campaign(tmp_path) is False

    def test_false_without_generated_suite(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ih, "which", lambda name: True)
        (tmp_path / "foundry.toml").write_text("x\n")
        assert ih.should_autorun_campaign(tmp_path) is False

    def test_false_without_forge(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ih, "which", lambda name: False)
        (tmp_path / "foundry.toml").write_text("x\n")
        self._suite(tmp_path)
        assert ih.should_autorun_campaign(tmp_path) is False

    def test_false_when_skip_tools(self, tmp_path, monkeypatch):
        monkeypatch.setattr(ih, "which", lambda name: True)
        (tmp_path / "foundry.toml").write_text("x\n")
        self._suite(tmp_path)
        assert ih.should_autorun_campaign(tmp_path, skip_tools=True) is False
