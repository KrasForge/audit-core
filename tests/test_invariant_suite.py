"""Tests for Phase 5B — compiling consolidated invariants into harnesses (#3313).

Replaces gen_invariants, which emitted one unimplemented stub per property and
encoded 0 of 2705 across ten engagements. The contract here is the inverse: a
function is emitted only when it asserts something, and nothing is written at
all when nothing can be asserted.
"""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
    build,
    encodable,
    function_name,
    infer_target_type,
    run_invariant_suite,
)

CHECKABLE = {
    "id": "INV-001", "description": "supply bound", "category": "accounting",
    "expression": "target.balanceOf(address(1)) <= target.totalSupply()",
    "evidence": "source-derived", "locus": "Token", "witness": "",
}
PROSE = {
    "id": "INV-002", "description": "Only owner can setFee", "evidence": "policy",
    "expression": "", "locus": "Token",
}
PROVEN = {
    "id": "INV-003", "description": "node is never its own successor",
    "expression": "target.next(1) != 1", "evidence": "proven-violable",
    "locus": "Book", "witness": "test-foundry/poc/PocSelfLoop.t.sol",
}


def _art(entries):
    return {"invariants": entries}


class TestOnlyRealAssertionsAreEmitted:
    """The whole point: no property stubs, ever."""

    def test_prose_only_writes_no_solidity_at_all(self):
        result, sources = build(_art([PROSE]))
        assert sources == {}
        assert result.status == "no-encodable-properties"
        assert result.encoded == 0

    def test_prose_only_says_why(self):
        result, _ = build(_art([PROSE]))
        assert "NO harness was written" in result.notes
        assert "read as coverage" in result.notes

    def test_every_skipped_entry_carries_a_reason(self):
        result, _ = build(_art([PROSE]))
        assert result.skipped
        assert all(s["reason"] for s in result.skipped)

    def test_no_generated_body_is_a_stub(self):
        _result, sources = build(_art([CHECKABLE]))
        joined = "\n".join(sources.values())
        assert "not implemented" not in joined
        assert "TODO" not in joined

    def test_an_encodable_property_becomes_a_real_assertion(self):
        _result, sources = build(_art([CHECKABLE]))
        suite = sources["ConsolidatedInvariants.t.sol"]
        assert "assertTrue(target.balanceOf(address(1)) <= target.totalSupply()" in suite


class TestAllThreeEnginesAreDriven:
    """One property, stated once, checked by fuzzing and formal alike."""

    def test_fuzz_and_formal_harnesses_are_emitted(self):
        _result, sources = build(_art([CHECKABLE]))
        assert set(sources) == {
            "ConsolidatedInvariants.t.sol", "EchidnaConsolidated.sol",
            "HalmosConsolidated.t.sol",
        }

    def test_echidna_property_returns_bool(self):
        _r, sources = build(_art([CHECKABLE]))
        assert "function echidna_INV_001() public view returns (bool)" in \
            sources["EchidnaConsolidated.sol"]

    def test_halmos_property_asserts(self):
        _r, sources = build(_art([CHECKABLE]))
        assert "function check_INV_001() public view" in \
            sources["HalmosConsolidated.t.sol"]

    def test_foundry_registers_the_target_contract(self):
        _r, sources = build(_art([CHECKABLE]))
        assert "targetContract(address(target));" in \
            sources["ConsolidatedInvariants.t.sol"]


class TestRegressionGate:
    """A property a PoC already falsified belongs in a fix-branch gate."""

    def test_proven_violable_gets_a_regression_file(self):
        result, sources = build(_art([PROVEN]))
        assert "RegressionInvariants.t.sol" in sources
        assert result.regressionProperties == 1

    def test_regression_names_the_witness(self):
        _r, sources = build(_art([PROVEN]))
        assert "PocSelfLoop.t.sol" in sources["RegressionInvariants.t.sol"]

    def test_regression_says_it_should_fail_today(self):
        _r, sources = build(_art([PROVEN]))
        assert "EXPECTED TO FAIL" in sources["RegressionInvariants.t.sol"]

    def test_no_regression_file_without_proven_entries(self):
        _r, sources = build(_art([CHECKABLE]))
        assert "RegressionInvariants.t.sol" not in sources


class TestTargetBinding:
    """Declaring `target` as address does not compile against target.member(),
    and the harness lands in the target's own test tree (#3301)."""

    def test_type_is_inferred_from_the_encoded_entry(self):
        result, _ = build(_art([CHECKABLE]))
        assert result.targetType == "Token"

    def test_explicit_type_wins(self):
        result, _ = build(_art([CHECKABLE]), target_type="MyVault")
        assert result.targetType == "MyVault"

    def test_unknowable_type_writes_nothing(self):
        entry = dict(CHECKABLE, locus="contracts/A.sol:12")
        result, sources = build(_art([entry]))
        assert sources == {}
        assert result.status == "unbound-target"
        assert "--target-type" in result.notes

    def test_infer_ignores_entries_that_were_not_encoded(self):
        props_none: list = []
        assert infer_target_type([CHECKABLE], props_none) == ""


class TestEncodableFilter:
    def test_expression_must_call_through_target(self):
        entry = dict(CHECKABLE, expression="1 + 1 == 2")
        props, skipped = encodable([entry])
        assert props == []
        assert "cannot bind to the fixture" in skipped[0]["reason"]

    def test_the_same_expression_is_asserted_once(self):
        # 45 findings on the reference target map to one solvency family; one
        # assertion is one property however many findings motivated it.
        other = dict(CHECKABLE, id="INV-099", description="different words")
        props, skipped = encodable([CHECKABLE, other])
        assert len(props) == 1
        assert "already asserted by INV-001" in skipped[0]["reason"]

    def test_a_handler_expression_is_encodable(self):
        # Finding-derived properties call through `handler`, not `target`.
        entry = dict(CHECKABLE, id="INV-500",
                     expression="(handler.heldTotal() >= handler.ledgerTotal())")
        props, _ = encodable([entry])
        assert len(props) == 1

    def test_function_name_is_a_valid_identifier(self):
        assert function_name("INV-001", "d") == "INV_001"
        assert function_name("", "some description") .isidentifier()
        assert function_name("9lives", "d").startswith("inv_")

    def test_non_mapping_entries_are_ignored(self):
        props, _ = encodable(["nope", 3, None])  # type: ignore[list-item]
        assert props == []


class TestShellWritesOnlyWhatItEarned:
    def test_files_land_in_the_test_dir(self, tmp_path):
        dest = tmp_path / "t"
        result = run_invariant_suite(
            tmp_path, _art([CHECKABLE]), test_dir=dest)
        assert (dest / "ConsolidatedInvariants.t.sol").is_file()
        assert result.testDir == str(dest)

    def test_nothing_is_written_when_nothing_is_encodable(self, tmp_path):
        dest = tmp_path / "t"
        result = run_invariant_suite(tmp_path, _art([PROSE]), test_dir=dest)
        assert not dest.exists()
        assert result.testDir == ""

    def test_empty_input_is_not_a_crash(self, tmp_path):
        result = run_invariant_suite(tmp_path, {}, test_dir=tmp_path / "t")
        assert result.status == "no-encodable-properties"
        assert result.consolidatedTotal == 0


class TestEmittedSolidityActuallyCompiles:
    """Trusting the template shipped two build errors into a target's own test
    tree, where a failure breaks every other test in the workspace (#3301):
    a `target` declared with no import for its type, and an import of
    forge-std/StdInvariant.sol against a vendored forge-std predating it."""

    def test_the_target_type_is_imported(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "Vault.sol").write_text(
            "pragma solidity ^0.8.0;\ninterface Vault { }\n")
        result = run_invariant_suite(
            tmp_path, _art([CHECKABLE]), target_type="Vault",
            test_dir=tmp_path / "t", verify=False)
        suite = (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()
        assert "import" in suite and "Vault.sol" in suite
        assert result.targetType == "Vault"

    def test_a_shim_is_emitted_when_forge_std_lacks_std_invariant(self, tmp_path):
        # Omitting StdInvariant entirely compiled but could never run:
        # "failed to set up invariant testing environment: No contracts to
        # fuzz." A harness that registers no target is not a harness.
        run_invariant_suite(tmp_path, _art([CHECKABLE]),
                            test_dir=tmp_path / "t", verify=False)
        suite = (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()
        assert 'import "forge-std/StdInvariant.sol";' not in suite
        assert 'import "./AuditCoreStdInvariant.sol";' in suite
        assert "targetContract(address(target));" in suite
        shim = (tmp_path / "t" / "AuditCoreStdInvariant.sol")
        assert shim.is_file()
        assert "function targetContracts()" in shim.read_text()

    def test_no_shim_when_forge_std_already_has_one(self, tmp_path):
        std = tmp_path / "lib" / "forge-std" / "src"
        std.mkdir(parents=True)
        (std / "StdInvariant.sol").write_text("// stub\n")
        run_invariant_suite(tmp_path, _art([CHECKABLE]),
                            test_dir=tmp_path / "t", verify=False)
        assert not (tmp_path / "t" / "AuditCoreStdInvariant.sol").exists()

    def test_std_invariant_is_used_when_present(self, tmp_path):
        std = tmp_path / "lib" / "forge-std" / "src"
        std.mkdir(parents=True)
        (std / "StdInvariant.sol").write_text("// stub\n")
        run_invariant_suite(tmp_path, _art([CHECKABLE]),
                            test_dir=tmp_path / "t", verify=False)
        suite = (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()
        assert 'import "forge-std/StdInvariant.sol";' in suite
        assert "targetContract(address(target));" in suite

    def test_asserting_functions_are_not_view(self, tmp_path):
        # assertTrue logs in DSTest-era forge-std, so a `view` body cannot call
        # it: "Function declared as view, but this expression ... modifies".
        run_invariant_suite(tmp_path, _art([CHECKABLE, PROVEN]),
                            test_dir=tmp_path / "t", verify=False)
        suite = (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()
        regression = (tmp_path / "t" / "RegressionInvariants.t.sol").read_text()
        assert "function invariant_INV_001() public {" in suite
        assert "public view" not in suite
        assert "public view" not in regression

    def test_a_harness_that_does_not_compile_is_removed(self, tmp_path, monkeypatch):
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as mod
        monkeypatch.setattr(mod, "verify_build",
                            lambda repo: (False, "Error (8961): boom"))
        dest = tmp_path / "t"
        result = run_invariant_suite(tmp_path, _art([CHECKABLE]), test_dir=dest)
        assert result.status == "compile-failed"
        assert result.buildError == "Error (8961): boom"
        assert result.files == []
        assert not (dest.exists() and list(dest.glob("*.sol")))

    def test_verification_is_skipped_without_a_foundry_project(self, tmp_path):
        # `forge build` in a non-Foundry tree fails for reasons unrelated to the
        # harness; treating that as a broken harness would delete a good suite.
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            verify_build,
        )
        assert verify_build(tmp_path) == (True, "")

    def test_a_verified_harness_is_stamped(self, tmp_path, monkeypatch):
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as mod
        monkeypatch.setattr(mod, "verify_build", lambda repo: (True, ""))
        result = run_invariant_suite(
            tmp_path, _art([CHECKABLE]), test_dir=tmp_path / "t")
        assert result.buildVerified is True
        assert result.status == "generated"


# ── protocol notation is rebound, not rejected (#3313) ─────────────────────

_MEMBERS = ["state_lastValsetNonce", "state_lastBatchNonces", "state_gravityId"]


class TestRebindExpression:
    def test_bare_state_var_becomes_a_target_getter(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            rebind_expression,
        )
        out = rebind_expression("state_lastValsetNonce > 0", _MEMBERS)
        assert out == "target.state_lastValsetNonce() > 0"

    def test_mapping_index_becomes_a_call_argument(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            rebind_expression,
        )
        out = rebind_expression("state_lastBatchNonces[t] > 0", _MEMBERS)
        assert out == "target.state_lastBatchNonces(t) > 0"

    def test_unknown_identifiers_are_left_alone(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            rebind_expression,
        )
        out = rebind_expression("someLocalVar > 0", _MEMBERS)
        assert out == "someLocalVar > 0"


class TestSkipReasonsAreActionable:
    """"Does not call through target" read as an authoring mistake even when the
    expression was well-formed protocol notation, or named something the fixture
    structurally cannot supply. (#3313)"""

    def _reason(self, expr, members=_MEMBERS):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import encodable
        _props, skipped = encodable([{"id": "X", "expression": expr}], members)
        return skipped[0]["reason"] if skipped else ""

    def test_pre_state_snapshot_is_named_as_the_blocker(self):
        assert "pre-state snapshot" in self._reason(
            "state_lastValsetNonce > pre_state_lastValsetNonce")

    def test_event_counting_is_named_as_the_blocker(self):
        assert "event-log oracle" in self._reason("count(Transfer) == 1")

    def test_quantifier_is_named_as_the_blocker(self):
        assert "enumerate" in self._reason("forall i: dests[i] != address(0)")

    def test_a_private_helper_call_does_not_become_a_broken_build(self):
        # Rebinding bound `target` correctly but left a private function in
        # place; encoding that stops the whole suite compiling.
        reason = self._reason(
            "makeCheckpoint(v, state_gravityId) == state_lastValsetNonce")
        assert "makeCheckpoint" in reason and "would not compile" in reason


class TestRebindUnblocksEncoding:
    def test_a_translatable_invariant_is_encoded_instead_of_skipped(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import encodable
        entry = [{"id": "INV-27", "expression": "state_gravityId != bytes32(0)"}]
        # Without the member list the rebinder is a no-op: previous behaviour.
        assert encodable(entry)[0] == []
        props, _ = encodable(entry, _MEMBERS)
        assert len(props) == 1
        assert props[0].expression == "target.state_gravityId() != bytes32(0)"
