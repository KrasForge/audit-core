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


#: A genuine stateful-invariant break as Foundry 1.7 actually prints it: the
#: reason stands alone on the bracket line and the failing function's name
#: trails the shrunk counterexample. Verbatim shape from a real audit run.
STATEFUL_FAIL_OUTPUT = """
Ran 4 tests for test/audit-core/RealInvariants.t.sol:RealInvariantsTest
[PASS] invariant_callSummary() (runs: 64, calls: 25600, reverts: 0)
[FAIL: INSOLVENT: PRXVT held < staker principal owed: 47419299413182763530364000 < 48703702482174425240062389]
\t[Sequence] (original: 9, shrunk: 9)
\t\tsender=0x00000000000000000000000000000000000028D7 addr=[test/audit-core/RealInvariants.t.sol:StakingHandler]0xF6284 calldata=h_stake(uint256,uint256) args=[1487, 1000000000000000000000000000 [1e27]]
\t\tsender=0x00000000000000000000000000000000000020A9 addr=[test/audit-core/RealInvariants.t.sol:StakingHandler]0xF6284 calldata=h_warp(uint256) args=[45508777352930759549279943 [4.55e25]]
 invariant_poolCoversStakerPrincipal() (runs: 1, calls: 1, reverts: 1)
[PASS] invariant_receiptSupplyEqualsPrincipal() (runs: 64, calls: 25600, reverts: 0)
[FAIL: reward outflow exceeded funded reward budget: 5080844864415945253191551 > 5000000000000000000000000]
\t[Sequence] (original: 3, shrunk: 3)
\t\tsender=0x0000000000000000000000000000000000000bcb addr=[test/audit-core/RealInvariants.t.sol:StakingHandler]0xF6284 calldata=h_claim(uint256) args=[7]
 invariant_rewardsNeverExceedFunding() (runs: 1, calls: 1, reverts: 1)
Suite result: FAILED. 2 passed; 2 failed; 0 skipped
"""

#: The generated suite's own unencoded stubs. These fail during environment
#: setup, so Foundry DOES keep the name on the bracket line.
STUB_FAIL_OUTPUT = """
[FAIL: failed to set up invariant testing environment: invariant acc-custody not implemented - encode the expression above] invariant_acc_custody() (runs: 0, calls: 0, reverts: 0)
[PASS] invariant_erc20_balance_within_supply() (runs: 64, calls: 25600, reverts: 0)
"""


class TestStatefulInvariantParsing:
    """The name trails the counterexample block, so a same-line-only pattern
    matched the module's own stubs while dropping every real violation — a suite
    reporting two broken solvency invariants folded in as ``violations: 0``."""

    def test_names_recovered_past_the_sequence_block(self):
        fails = ih.parse_invariant_failures(STATEFUL_FAIL_OUTPUT)
        assert {f["name"] for f in fails} == {
            "invariant_poolCoversStakerPrincipal",
            "invariant_rewardsNeverExceedFunding",
        }

    def test_reason_is_paired_with_the_right_name(self):
        by_name = {f["name"]: f["reason"] for f in ih.parse_invariant_failures(
            STATEFUL_FAIL_OUTPUT)}
        assert by_name["invariant_poolCoversStakerPrincipal"].startswith("INSOLVENT:")
        assert by_name["invariant_rewardsNeverExceedFunding"].startswith(
            "reward outflow exceeded")

    def test_stateful_breaks_become_violations_not_unimplemented(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = STATEFUL_FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(ih, "which", lambda name: True)
        monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())
        res = ih.run_invariants(tmp_path)
        assert res["ran"] is True
        assert {v["property"] for v in res["violations"]} == {
            "invariant_poolCoversStakerPrincipal",
            "invariant_rewardsNeverExceedFunding",
        }

    def test_stubs_still_classified_unimplemented_not_violations(self, tmp_path, monkeypatch):
        class _Proc:
            returncode = 1
            stdout = STUB_FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(ih, "which", lambda name: True)
        monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())
        res = ih.run_invariants(tmp_path)
        assert res["violations"] == []
        assert any(t.get("result") == "unimplemented" for t in res["testRuns"])

    def test_real_and_stub_failures_coexist(self):
        fails = ih.parse_invariant_failures(STUB_FAIL_OUTPUT + STATEFUL_FAIL_OUTPUT)
        names = {f["name"] for f in fails}
        assert "invariant_acc_custody" in names
        assert "invariant_poolCoversStakerPrincipal" in names

    def test_nameless_failure_is_skipped_not_recorded_blank(self):
        # A [FAIL …] with no locatable name must not become a blank-property row.
        assert ih.parse_invariant_failures("[FAIL: something odd]\nno name here\n") == []
