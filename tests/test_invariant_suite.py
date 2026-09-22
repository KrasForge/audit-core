"""Tests for Phase 5B — compiling consolidated invariants into harnesses (#3313).

Replaces gen_invariants, which emitted one unimplemented stub per property and
encoded 0 of 2705 across ten engagements. The contract here is the inverse: a
function is emitted only when it asserts something, and nothing is written at
all when nothing can be asserted.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
    BIND_REVERT,
    BOUND_FILE,
    Property,
    build,
    encodable,
    find_concrete_binding,
    free_bindings,
    function_name,
    has_concrete_binding,
    infer_target_type,
    is_statement_sequence,
    named_types,
    normalise_property,
    render_handler,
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
            # The concrete subclass. `forge test` instantiates nothing
            # abstract, so without it the whole suite is unrun. (#3705)
            "ConsolidatedInvariantsBound.t.sol",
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
        assert "so it cannot bind" in skipped[0]["reason"]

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
        # Named imports since #3422: a bare `import "path"` re-exports what
        # the imported file itself imported globally, so a target importing
        # hardhat/console.sol collides with forge-std's console.
        assert 'from "forge-std/StdInvariant.sol";' not in suite
        assert ('import {AuditCoreStdInvariant} from '
                '"./AuditCoreStdInvariant.sol";') in suite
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
        assert ('import {StdInvariant} from "forge-std/StdInvariant.sol";'
                in suite)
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
        # A patched `verify_build` simulates a build that RAN; say so, or the
        # availability probe short-circuits it as not-attempted. (#3745)
        monkeypatch.setattr(mod, "build_check_reason", lambda repo: "")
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
        # A patched `verify_build` simulates a build that RAN; say so, or the
        # availability probe short-circuits it as not-attempted. (#3745)
        monkeypatch.setattr(mod, "build_check_reason", lambda repo: "")
        result = run_invariant_suite(
            tmp_path, _art([CHECKABLE]), test_dir=tmp_path / "t")
        assert result.buildVerified is True
        assert result.status == "generated"
        assert result.buildStatus == "verified"
        assert result.buildNotAttemptedReason == ""


class TestABuildThatNeverRanIsNotAVerifiedBuild:
    """`buildVerified: true` for a build nobody ran. (#3745)

    Found on an Nx/pnpm monorepo of Hardhat packages with no `foundry.toml`
    anywhere in the tree. `forge` was installed, the compile check declined
    (correctly -- a `forge build` in a non-Foundry tree fails for reasons that
    have nothing to do with the harness), and the artefact then reported
    `buildVerified: true, buildError: ""` over five generated files that
    nothing had compiled and that in fact do not compile. `buildVerified` is
    the field an operator reads to decide whether the emitted suite is real, so
    the one state the tool could not express -- "not attempted" -- was the one
    it was in.

    The mechanism is that `verify_build` answers a different question:
    "should the harness be rolled back?", which is `True` both for a build that
    passed and for a build that was impossible. `build_check_reason` is the
    seam that separates them.
    """

    @staticmethod
    def _run(tmp_path, **kw):
        return run_invariant_suite(
            tmp_path, _art([CHECKABLE]), test_dir=tmp_path / "t", **kw)

    def test_no_foundry_project_is_not_attempted_not_verified(
        self, tmp_path, monkeypatch,
    ):
        """The regression proper: the reproducing shape, forge installed."""
        import audit_core.runner as runner
        monkeypatch.setattr(runner, "which", lambda name: "/usr/bin/forge")
        result = self._run(tmp_path)
        assert result.buildVerified is False
        assert result.buildStatus == "not-attempted"
        assert "foundry.toml" in result.buildNotAttemptedReason
        # An empty `buildError` beside a false `buildVerified` is honest only
        # while the third state carries the reason.
        assert result.buildError == ""
        assert "UNCOMPILED" in result.notes

    def test_an_absent_forge_is_also_not_attempted(self, tmp_path, monkeypatch):
        import audit_core.runner as runner
        monkeypatch.setattr(runner, "which", lambda name: None)
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")
        result = self._run(tmp_path)
        assert result.buildVerified is False
        assert result.buildStatus == "not-attempted"
        assert "forge" in result.buildNotAttemptedReason

    def test_verify_false_is_not_attempted(self, tmp_path):
        result = self._run(tmp_path, verify=False)
        assert result.buildVerified is False
        assert result.buildStatus == "not-attempted"
        assert "verify=False" in result.buildNotAttemptedReason

    def test_a_real_failure_is_failed_not_not_attempted(
        self, tmp_path, monkeypatch,
    ):
        """The other two states stay distinct from the new one."""
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as mod
        monkeypatch.setattr(mod, "build_check_reason", lambda repo: "")
        monkeypatch.setattr(mod, "verify_build",
                            lambda repo: (False, "Error (8961): boom"))
        result = self._run(tmp_path)
        assert result.status == "compile-failed"
        assert result.buildStatus == "failed"
        assert result.buildVerified is False
        assert result.buildNotAttemptedReason == ""

    def test_verify_build_still_keeps_the_harness(self, tmp_path):
        """Positive control on the rollback decision, which does NOT change.

        Deleting a good suite on a Hardhat-only target would be a worse defect
        than the one being fixed, so `verify_build` still says "keep it".
        """
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            verify_build,
        )
        assert verify_build(tmp_path) == (True, "")
        result = self._run(tmp_path)
        assert result.status == "generated"
        assert (tmp_path / "t" / "ConsolidatedInvariants.t.sol").is_file()


MULTI = {
    "id": "INV-100", "description": "bar fee is bounded",
    "expression": "assert(MasterDeployer(md).barFee() <= 10000);",
    "evidence": "hand-recorded", "locus": "Pool",
}
SCENARIO = {
    "id": "INV-101", "description": "only the owner may set the fee",
    "expression": ('vm.prank(notOwner); vm.expectRevert("NOT_OWNER"); '
                   'MasterDeployer(md).setBarFee(fee); '
                   'assert(MasterDeployer(md).barFee() == ghost_feeBefore);'),
    "evidence": "hand-recorded", "locus": "Pool",
}


class TestPropertyShape:
    """A property is a predicate or a scenario; both are real, neither is prose.

    Before #3312 every renderer wrapped the text in `assertTrue(<text>)`. That
    cannot hold a `;`, so 43 of one target's 66 rejected invariants — all
    well-formed Solidity — were thrown away for being the wrong shape, and a
    lone `assert(x);` became `assertTrue(assert(x);, "INV")`, a syntax error.
    """

    def test_a_predicate_stays_a_predicate(self):
        assert normalise_property("target.a() > 1") == ("target.a() > 1", "expression")

    def test_a_lone_assert_is_unwrapped_back_to_its_predicate(self):
        """Worth unwrapping: a predicate is fuzzer-driven, a scenario runs once."""
        assert normalise_property("assert(target.a() > 1);") == (
            "target.a() > 1", "expression")

    def test_a_sequence_is_a_scenario(self):
        text, kind = normalise_property("vm.prank(a); target.f(); assert(target.g());")
        assert kind == "scenario"

    def test_a_for_header_is_not_a_sequence(self):
        """The `;` inside a bracket must not be read as a statement separator."""
        assert not is_statement_sequence("target.f(for_(0; 1; 2))")

    def test_an_unbalanced_unwrap_is_refused(self):
        """A greedy match must not turn `assert(a) || f(b)` into `a) || f(b`."""
        text, _ = normalise_property("assert(a) || f(b)")
        assert text == "assert(a) || f(b)"

    def test_a_statement_that_is_not_an_assert_is_a_scenario(self):
        assert normalise_property("target.f();")[1] == "scenario"

    def test_a_block_is_a_scenario(self):
        assert normalise_property("if (target.a()) { target.f(); }")[1] == "scenario"


class TestMultiContractPropertiesBind:
    """Trident states its invariants across MasterDeployer + a pool + BentoBox.

    The single-`target` model had no slot for that, so 66 already-written
    expressions were rejected with "names no member of the target contract".
    """

    def test_a_cast_instance_is_encodable(self):
        props, _ = encodable([MULTI])
        assert [p.id for p in props] == ["INV-100"]

    def test_the_free_instance_is_declared_as_an_address(self):
        props, _ = encodable([MULTI])
        assert "address md" in props[0].binders

    def test_a_scenario_declares_its_actor_and_its_ghost(self):
        props, _ = encodable([SCENARIO])
        p = props[0]
        assert p.kind == "scenario"
        assert "address notOwner" in p.binders
        assert "uint256 ghost_feeBefore" in p.ghosts

    def test_a_cheatcode_actor_is_an_address_whatever_it_is_called(self):
        """`vm.prank(fee)` is still an address — use fixes type over name."""
        decls, _ = free_bindings("vm.prank(fee); target.f();", [])
        assert "address fee" in decls

    def test_a_numeric_looking_name_is_a_uint(self):
        decls, _ = free_bindings("target.f(amount)", [])
        assert "uint256 amount" in decls

    def test_a_salt_is_bytes32(self):
        decls, _ = free_bindings("target.f(salt)", [])
        assert "bytes32 salt" in decls

    def test_a_capitalised_name_is_a_type_not_a_variable(self):
        """It gets an import, not a declaration."""
        decls, _ = free_bindings("MasterDeployer(md).barFee()", [])
        assert not any(d.endswith(" MasterDeployer") for d in decls)

    def test_a_target_member_is_never_declared_as_free(self):
        decls, _ = free_bindings("target.f(totalSupply)", ["totalSupply"])
        assert decls == []

    def test_builtin_receivers_are_not_unbound(self):
        """`abi.encode(...)` and a library call were both rejected as receivers."""
        props, skipped = encodable([dict(
            MULTI, id="INV-102",
            expression="assert(TridentMath.sqrt(target.k()) > 0 "
                       "&& keccak256(abi.encode(1)) != bytes32(0));")])
        assert [p.id for p in props] == ["INV-102"], skipped

    def test_an_untypeable_receiver_is_still_refused(self):
        """`harness.f()` names no type, so it can be neither declared nor cast."""
        _props, skipped = encodable([dict(
            MULTI, id="INV-103", expression="assert(harness.computeD() > 0);")])
        assert "cannot bind" in skipped[0]["reason"]

    def test_the_cast_types_are_collected_for_import(self):
        props, _ = encodable([MULTI])
        assert named_types(props) == ["MasterDeployer"]

    def test_the_target_type_is_not_re_imported(self):
        props, _ = encodable([MULTI])
        assert named_types(props, "MasterDeployer") == []

    def test_a_library_receiver_is_collected_for_import(self):
        props, _ = encodable([dict(
            MULTI, id="INV-104",
            expression="assert(TridentMath.sqrt(target.k()) > 0);")])
        assert named_types(props) == ["TridentMath"]


class TestScenariosGoOnlyWhereTheyCanRun:
    def test_a_scenario_becomes_a_test_not_an_invariant(self, tmp_path):
        """Naming it `invariant_` would claim the fuzzer drove it. It did not."""
        run_invariant_suite(tmp_path, _art([SCENARIO]), target_type="Pool",
                            test_dir=tmp_path / "t", verify=False)
        suite = (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()
        assert "function test_INV_101() public {" in suite
        assert "invariant_INV_101" not in suite

    def test_a_predicate_is_still_a_stateful_invariant(self, tmp_path):
        run_invariant_suite(tmp_path, _art([MULTI]), target_type="Pool",
                            test_dir=tmp_path / "t", verify=False)
        suite = (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()
        assert "function invariant_INV_100() public {" in suite

    def test_echidna_and_halmos_never_receive_a_scenario(self, tmp_path):
        """Echidna has no cheatcodes and halmos checks are view."""
        run_invariant_suite(tmp_path, _art([SCENARIO, MULTI]), target_type="Pool",
                            test_dir=tmp_path / "t", verify=False)
        for name in ("EchidnaConsolidated.sol", "HalmosConsolidated.t.sol"):
            text = (tmp_path / "t" / name).read_text()
            assert "INV_101" not in text, f"{name} got a scenario"
            assert "INV_100" in text

    def test_no_fuzz_file_at_all_when_every_property_is_a_scenario(self, tmp_path):
        run_invariant_suite(tmp_path, _art([SCENARIO]), target_type="Pool",
                            test_dir=tmp_path / "t", verify=False)
        assert not (tmp_path / "t" / "EchidnaConsolidated.sol").exists()

    def test_the_bindings_are_declared_and_explained(self, tmp_path):
        run_invariant_suite(tmp_path, _art([SCENARIO]), target_type="Pool",
                            test_dir=tmp_path / "t", verify=False)
        suite = (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()
        assert "address internal notOwner;" in suite
        assert "uint256 internal ghost_feeBefore;" in suite
        # A ghost nobody snapshots asserts against zero — say so.
        assert "asserts against zero" in suite


class TestOneBadPropertyDoesNotCostTheRest:
    """Isolation, not all-or-nothing rollback.

    These expressions are hand-authored and have never been compiled, so some
    are always wrong. Deleting the whole suite for one of them cost 68 good
    properties on the reference target. (#3312)
    """

    def _fail_on(self, bad_marker: str):
        def _verify(repo):
            written = (repo / "t" / "ConsolidatedInvariants.t.sol")
            if written.is_file() and bad_marker in written.read_text():
                return False, "Error (7576): Undeclared identifier."
            return True, ""
        return _verify

    def test_the_good_properties_survive(self, tmp_path, monkeypatch):
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as mod
        monkeypatch.setattr(mod, "verify_build", self._fail_on("INV_101"))
        # A patched `verify_build` simulates a build that RAN; say so, or the
        # availability probe short-circuits it as not-attempted. (#3745)
        monkeypatch.setattr(mod, "build_check_reason", lambda repo: "")
        result = run_invariant_suite(
            tmp_path, _art([MULTI, SCENARIO]), target_type="Pool",
            test_dir=tmp_path / "t")
        assert result.status == "generated"
        assert result.buildVerified is True
        assert result.encoded == 1
        assert result.lostProperties == 1
        suite = (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()
        assert "INV_100" in suite and "INV_101" not in suite

    def test_the_dropped_one_is_recorded_with_the_compiler_reason(
        self, tmp_path, monkeypatch,
    ):
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as mod
        monkeypatch.setattr(mod, "verify_build", self._fail_on("INV_101"))
        # A patched `verify_build` simulates a build that RAN; say so, or the
        # availability probe short-circuits it as not-attempted. (#3745)
        monkeypatch.setattr(mod, "build_check_reason", lambda repo: "")
        result = run_invariant_suite(
            tmp_path, _art([MULTI, SCENARIO]), target_type="Pool",
            test_dir=tmp_path / "t")
        dropped = [s for s in result.skipped if s["id"] == "INV-101"]
        assert dropped and "does not compile" in dropped[0]["reason"]
        assert "Undeclared identifier" in dropped[0]["reason"]

    def test_nothing_compiling_still_removes_the_harness(self, tmp_path, monkeypatch):
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as mod
        monkeypatch.setattr(mod, "verify_build",
                            lambda repo: (False, "Error (8961): boom"))
        # A patched `verify_build` simulates a build that RAN; say so, or the
        # availability probe short-circuits it as not-attempted. (#3745)
        monkeypatch.setattr(mod, "build_check_reason", lambda repo: "")
        dest = tmp_path / "t"
        result = run_invariant_suite(
            tmp_path, _art([MULTI, SCENARIO]), target_type="Pool", test_dir=dest)
        assert result.status == "compile-failed"
        assert result.lostProperties >= 1
        assert not (dest.exists() and list(dest.glob("*.sol")))


class TestHandlerShipsWhatItsAccessorsName:
    """An accessor's own dependencies must ship with it.

    `_held_total_accessor` reads the balance through an `IERC20Like` interface.
    `invariant_harness` emits that declaration; this renderer did not, so on any
    target whose `heldTotal()` resolves through a token accessor the suite
    failed to build with `Error (7576): Undeclared identifier` and was rolled
    back — a property encoded and then LOST, reported as `compile-failed` with
    no hint that one missing interface caused it. (#3312)
    """

    def _prop(self, accessor: str) -> Property:
        return Property(
            id="INV-002", fn="INV_002",
            expression="handler.heldTotal() >= handler.ledgerTotal()",
            description="solvency", evidence="proven-violable",
            accessors=(accessor,),
        )

    def test_ierc20_like_is_declared_when_an_accessor_uses_it(self):
        accessor = (
            "  function heldTotal() public view returns (uint256) {\n"
            "    return IERC20Like(address(target.token0())).balanceOf(address(target));\n"
            "  }"
        )
        out = render_handler([self._prop(accessor)], "Pool", "^0.8.0")
        assert "interface IERC20Like {" in out
        assert "function balanceOf(address) external view returns (uint256);" in out
        # Declared before the contract that calls it, or solc cannot see it.
        assert out.index("interface IERC20Like") < out.index("abstract contract")

    def test_no_declaration_when_nothing_references_it(self):
        """Don't emit an unused interface — a native-ETH target needs none."""
        accessor = (
            "  function heldTotal() public view returns (uint256) {\n"
            "    return address(target).balance;\n"
            "  }"
        )
        out = render_handler([self._prop(accessor)], "Pool", "^0.8.0")
        assert "IERC20Like" not in out

    def test_the_declaration_the_families_module_owns_is_the_one_emitted(self):
        """One definition, so the accessor and the interface cannot drift."""
        from audit_core.phases.p5_dynamic_analysis.invariant_families import (
            IERC20_LIKE,
        )
        accessor = "  function heldTotal() public view returns (uint256) " \
                   "{ return IERC20Like(address(0)).balanceOf(address(0)); }"
        assert IERC20_LIKE in render_handler([self._prop(accessor)], "P", "^0.8.0")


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


# ── #3422: imports must be named, or forge-std collides with the target ─────


class TestImportsAreNamed:
    """A bare ``import "path"`` re-exports what the imported file imported.

    ``forge-std/Test.sol`` globally imports its own ``console.sol``; a Hardhat
    target's contracts globally import ``hardhat/console.sol``. One file then has
    two ``console`` symbols in scope and solc raises ``Error (2333): Identifier
    already declared``. Every Hardhat project that uses ``console.log`` for
    debugging hits it — on the reported target it cost 19 encoded properties,
    deleted wholesale because no subset of the harness compiled.
    """

    def _suite(self, tmp_path):
        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        (tmp_path / "src" / "Vault.sol").write_text(
            "pragma solidity ^0.8.0;\ncontract Vault {\n"
            "  function totalSupply() external view returns (uint256) {}\n"
            "  function balanceOf(address) external view returns (uint256) {}\n}\n")
        run_invariant_suite(tmp_path, _art([CHECKABLE]), target_type="Vault",
                            test_dir=tmp_path / "t", verify=False)
        return (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()

    def test_no_bare_import_survives(self, tmp_path):
        for line in self._suite(tmp_path).splitlines():
            stripped = line.strip()
            if stripped.startswith("import "):
                assert " from " in stripped, f"bare import: {stripped}"

    def test_forge_std_is_imported_by_name(self, tmp_path):
        suite = self._suite(tmp_path)
        assert 'import {Test} from "forge-std/Test.sol";' in suite

    def test_the_target_type_is_imported_by_name(self, tmp_path):
        suite = self._suite(tmp_path)
        assert 'import {Vault} from' in suite

    def test_a_hardhat_console_target_no_longer_collides(self, tmp_path):
        # The reproduction from the report, reduced to what the generator emits:
        # both files' global imports must not both land in scope.
        suite = self._suite(tmp_path)
        globals_reexported = [
            line for line in suite.splitlines()
            if line.strip().startswith("import ") and " from " not in line
        ]
        assert globals_reexported == []


class TestEncodedWorkIsPreservedNotDeleted:
    """#3484 — 19 encoded properties were unlinked and could not be recovered.

    Removing the harness from the target's own test tree is right: a build
    error there breaks every other test in the workspace. Deleting it is not —
    the generated Solidity was written nowhere else, so the properties could
    not be repaired by hand, only re-derived.
    """

    @staticmethod
    def _run(tmp_path, monkeypatch, out):
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as mod
        monkeypatch.setattr(mod, "verify_build",
                            lambda repo: (False, "Error (8961): boom"))
        # A patched `verify_build` simulates a build that RAN; say so, or the
        # availability probe short-circuits it as not-attempted. (#3745)
        monkeypatch.setattr(mod, "build_check_reason", lambda repo: "")
        return run_invariant_suite(
            tmp_path, _art([MULTI, SCENARIO]), target_type="Pool",
            test_dir=tmp_path / "t", output_dir=out)

    def test_the_harness_is_quarantined_with_its_build_error(
        self, tmp_path, monkeypatch,
    ):
        out = tmp_path / "audit-output" / "p5_dynamic_analysis"
        result = self._run(tmp_path, monkeypatch, out)

        assert result.status == "compile-failed"
        quarantine = Path(result.quarantinePath)
        assert quarantine.is_dir()
        sol = list(quarantine.glob("*.sol"))
        assert sol, "the encoded harness must survive somewhere"
        # The real assertions, not an empty shell: this is what a human repairs.
        assert any("INV_" in p.read_text() for p in sol)
        assert "Error (8961): boom" in (quarantine / "BUILD-ERROR.txt").read_text()
        # And still out of the target's test tree, which is why it was removed.
        assert not list((tmp_path / "t").glob("*.sol"))

    def test_the_counter_agrees_with_the_prose(self, tmp_path, monkeypatch):
        # `encoded: 0` against a note saying "19 encoded ... and were LOST" is
        # worse than either alone: a reconciliation reading the structured
        # fields concludes there was nothing to encode.
        out = tmp_path / "audit-output" / "p5_dynamic_analysis"
        result = self._run(tmp_path, monkeypatch, out)
        assert result.lostProperties >= 1
        assert result.encoded == result.lostProperties
        assert result.quarantinePath in result.notes

    def test_no_output_dir_still_removes_but_says_nothing_it_cannot_back_up(
        self, tmp_path, monkeypatch,
    ):
        result = self._run(tmp_path, monkeypatch, None)
        assert result.quarantinePath == ""
        assert "preserved at" not in result.notes


class TestACrossPragmaTypeSkipsItsPropertyNotTheSuite:
    """#3484 — one un-importable type failed the whole compilation unit.

    A type declared only outside the harness's pragma cannot be imported at
    all: solc rejects the unit with `Found incompatible versions`. That failure
    is not per-property — the import is emitted for the union of whatever
    properties survive — so the bisection search fails every subset identically,
    spends its whole build budget, and concludes "no subset compiles".
    """

    @staticmethod
    def _tree(tmp_path):
        src = tmp_path / "contracts"
        src.mkdir(parents=True)
        (src / "Pool.sol").write_text(
            "pragma solidity 0.8.6;\ncontract Pool { "
            "function totalSupply() public view returns (uint256) {} }\n")
        # Concrete AMM pinned to the older minor, plus the interface written
        # `>=0.7.6 <0.9.0` precisely so a 0.8.x consumer can import it.
        (src / "Amm.sol").write_text(
            "pragma solidity 0.7.6;\ncontract Amm { "
            "function reserve() public view returns (uint256) {} }\n")
        (src / "IAmm.sol").write_text(
            "pragma solidity >=0.7.6 <0.9.0;\ninterface IAmm { "
            "function reserve() external view returns (uint256); }\n")
        return tmp_path

    def test_the_wider_interface_is_preferred_over_the_pinned_contract(
        self, tmp_path,
    ):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            find_type_source,
        )

        repo = self._tree(tmp_path)
        # Same type name declared by both; only the spread one is importable.
        (repo / "contracts" / "Amm.sol").write_text(
            "pragma solidity 0.7.6;\ninterface IAmm { "
            "function reserve() external view returns (uint256); }\n")
        chosen = find_type_source(repo, "IAmm", pragma="^0.8.0")
        assert chosen is not None and chosen.name == "IAmm.sol"

    def test_pragma_compatibility_is_can_one_version_satisfy_both(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            pragma_compatible,
        )

        assert pragma_compatible("^0.8.0", ">=0.7.6 <0.9.0")
        assert pragma_compatible("^0.8.0", "0.8.6")
        assert not pragma_compatible("^0.8.0", "0.7.6")
        # An unparsed or absent pragma constrains nothing: dropping a property
        # over a regex miss is the wrong direction.
        assert pragma_compatible("^0.8.0", "")
        assert pragma_compatible("", "0.7.6")

    def test_the_property_is_skipped_with_the_reason_not_silently_lost(
        self, tmp_path, monkeypatch,
    ):
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as mod

        repo = self._tree(tmp_path)
        (repo / "contracts" / "IAmm.sol").unlink()  # only the 0.7.6 one remains
        monkeypatch.setattr(mod, "verify_build", lambda r: (True, ""))
        # A patched `verify_build` simulates a build that RAN; say so, or the
        # availability probe short-circuits it as not-attempted. (#3745)
        monkeypatch.setattr(mod, "build_check_reason", lambda repo: "")
        cross = dict(MULTI)
        cross["id"] = "INV-777"
        cross["expression"] = "Amm(amm).reserve() > 0"
        result = run_invariant_suite(
            repo, _art([CHECKABLE, cross]), target_type="Pool",
            test_dir=repo / "t")

        skipped = [s for s in result.skipped if s["id"] == "INV-777"]
        assert skipped, "the cross-pragma property must be recorded, not dropped"
        reason = skipped[0]["reason"]
        assert "Amm" in reason and "0.7.6" in reason
        assert "Found incompatible versions" in reason
        # The rest of the suite survives — that is the whole point.
        assert result.status != "compile-failed"


# ── #3653: prose inside a string literal became a fixture binding ───────────


def test_free_bindings_ignores_string_literals():
    """Every authored property carries English inside its `assert*` message,
    and the extractor tokenised the whole string. On one real target that
    emitted 233 binders of which 210 occurred ONLY inside string literals --
    194 `address` + 26 `uint256` declarations, seven of them Solidity reserved
    words. The unit did not parse, no subset of it parsed, and all 55 encoded
    properties were lost. (#3653, root cause of #3484)"""
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
        binder_names,
        free_bindings,
    )

    expr = ("assertEq(target.staked(id), 0, "
            "'validator could not exit even after the freeze');")
    decls, _ghosts = free_bindings(expr, members=["staked"])
    assert binder_names(decls) == {"id"}


def test_no_emitted_binder_is_a_solidity_keyword():
    """`address internal after;` is `Error (2314): Expected identifier but got
    reserved keyword 'after'`, and one of them anywhere in the file costs every
    property in it. Emitting the declaration and discovering it at solc is the
    wrong order."""
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
        _SOLIDITY_RESERVED,
        binder_names,
        free_bindings,
    )

    expr = ("vm.prank(actor); target.exit(id); "
            "assertTrue(target.done(id), 'state before and after the contract "
            "is unchecked from any of these');")
    decls, _ghosts = free_bindings(expr, members=["exit", "done"])
    assert not binder_names(decls) & _SOLIDITY_RESERVED


def test_a_real_binder_outside_a_string_survives():
    """The fix must not become "declare nothing": a free name used in CODE is
    still a fixture binding."""
    from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
        binder_names,
        free_bindings,
    )

    decls, _ghosts = free_bindings(
        "vm.prank(notOwner); target.setFee(newFee);", members=["setFee"])
    assert binder_names(decls) == {"notOwner", "newFee"}


# ── #3705: a multi-contract protocol's invariants must bind ──────────────────
#
# Measured on the TCG-VAULT run: 166 invariant statements, 3 turned into runnable
# assertions. The largest single group -- 69 -- carried WORKING Solidity and was
# dropped because it named `founderNFT`, `tcgrToken`, `converter` and the
# generator binds exactly one receiver. The reason string blamed the invariant
# for a limitation of the generator.

_PROTOCOL_SOURCES = [
    ("contracts/Vault.sol", """
        pragma solidity ^0.8.20;
        contract FounderNFT { function totalMinted() public view returns (uint256) {} }
        interface ITCGRToken { function totalSupply() external view returns (uint256); }
        contract TCGVaultStakingVault {
            FounderNFT public immutable founderNFT;
            ITCGRToken public tcgrToken;
            uint256 public totalAssets;
            struct Position { uint256 amount; }
            Position internal position;
        }
    """),
]


class TestProtocolInstancesBind3705:
    def test_a_contract_typed_state_variable_is_recovered(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            instance_types,
        )

        got = instance_types(_PROTOCOL_SOURCES)
        assert got["founderNFT"] == "FounderNFT"
        assert got["tcgrToken"] == "ITCGRToken"

    def test_a_struct_typed_variable_is_not_an_instance(self):
        """A struct has no members to call through, so declaring one as a
        receiver would trade one compile error for another."""
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            instance_types,
        )

        assert "position" not in instance_types(_PROTOCOL_SOURCES)

    def test_a_cross_contract_invariant_is_encoded_not_skipped(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            instance_types,
        )

        entry = {
            "id": "INV-069", "description": "founder supply is capped",
            "expression": "founderNFT.totalMinted() <= 490",
            "evidence": "hand-recorded", "locus": "TCGVaultStakingVault",
        }
        props, skipped = encodable(
            [entry], instance_map=instance_types(_PROTOCOL_SOURCES))
        assert [p.id for p in props] == ["INV-069"], skipped

    def test_the_instance_is_declared_with_its_contract_type(self):
        """`address internal founderNFT;` is "Member totalMinted not found"."""
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            instance_types,
        )

        decls, _ghosts = free_bindings(
            "founderNFT.totalMinted() <= 490", [],
            instance_map=instance_types(_PROTOCOL_SOURCES))
        assert decls == ["FounderNFT founderNFT"]

    def test_the_instance_type_is_collected_for_import(self):
        """It is named only in the DECLARATION this generator emits, so an
        expression-only scan emits a declaration nothing imports."""
        p = Property(
            id="INV-069", fn="INV_069", expression="founderNFT.totalMinted() <= 490",
            description="", evidence="hand-recorded",
            binders=("FounderNFT founderNFT",))
        assert named_types([p]) == ["FounderNFT"]

    def test_a_property_naming_target_AND_another_instance_binds(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            instance_types,
        )

        entry = {
            "id": "INV-070", "description": "vault backs the token",
            "expression": "target.totalAssets() >= tcgrToken.totalSupply()",
            "evidence": "hand-recorded", "locus": "TCGVaultStakingVault",
        }
        props, skipped = encodable(
            [entry], instance_map=instance_types(_PROTOCOL_SOURCES))
        assert [p.id for p in props] == ["INV-070"], skipped
        assert "ITCGRToken tcgrToken" in props[0].binders

    def test_a_receiver_with_no_resolvable_type_is_still_refused(self):
        """The fix must not become "declare everything": a name nothing types
        can be neither declared nor cast, and encoding it breaks the build."""
        entry = {
            "id": "INV-071", "description": "x", "expression": "harness.d() > 0",
            "evidence": "hand-recorded",
        }
        props, skipped = encodable([entry], instance_map={"founderNFT": "FounderNFT"})
        assert props == []
        assert "cannot bind" in skipped[0]["reason"]

    def test_the_skip_reason_blames_the_fixture_not_the_invariant(self):
        entry = {"id": "INV-072", "description": "x", "expression": "1 + 1 == 2"}
        _props, skipped = encodable([entry])
        assert skipped[0]["kind"] == "unbound-fixture"
        assert "unbound, not unencodable" in skipped[0]["reason"]


# ── #3705: the suite has to be instantiable, or it is unrun ──────────────────


class TestTheSuiteIsBound3705:
    def test_a_concrete_subclass_is_emitted(self):
        _result, sources = build(_art([CHECKABLE]))
        bound = sources["ConsolidatedInvariantsBound.t.sol"]
        assert "contract ConsolidatedInvariantsBound is ConsolidatedInvariants" in bound
        assert "abstract contract ConsolidatedInvariantsBound" not in bound

    def test_the_unimplemented_hook_reverts_rather_than_passing(self):
        """`forge test` instantiates nothing abstract, so the three encoded
        properties on the reference run were neither passing nor failing. They
        were unrun, and the artefact said buildVerified: true."""
        _result, sources = build(_art([CHECKABLE]))
        bound = sources["ConsolidatedInvariantsBound.t.sol"]
        assert "revert(" in bound
        assert "UNBOUND" in bound

    def test_the_artefact_says_the_properties_have_not_run(self):
        result, _sources = build(_art([CHECKABLE]))
        assert result.pendingBinding is True
        assert result.boundContract == "ConsolidatedInvariantsBound"
        assert "NOT RUN" in result.notes

    def test_an_existing_hand_written_binding_is_not_overwritten(self):
        """Emitting the reverting stub over a fixture somebody already wrote
        would take a working suite red, which inverts the point."""
        result, sources = build(_art([CHECKABLE]), emit_binding=False)
        assert "ConsolidatedInvariantsBound.t.sol" not in sources
        assert result.pendingBinding is False

    def test_a_hand_written_binding_is_detected(self, tmp_path: Path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            has_concrete_binding,
        )

        assert has_concrete_binding(tmp_path) is False
        (tmp_path / "MyInv.t.sol").write_text(
            "contract MyInvariants is ConsolidatedInvariants { }")
        assert has_concrete_binding(tmp_path) is True

    def test_the_generated_stub_does_not_count_as_a_binding(self, tmp_path: Path):
        """Otherwise the second run reads its own stub as the auditor's fixture
        and stops emitting it.

        The fixture is the source `render_bound` actually emits, not a
        hand-shortened stand-in for it: the stub is now recognised by the
        `BIND_REVERT` sentinel in its `_deployTarget()` rather than by its
        filename, so a fixture that does not carry that sentinel is not the
        stub this test is about. (#3874)
        """
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            BOUND_FILE,
            has_concrete_binding,
        )

        _result, sources = build(_art([CHECKABLE]))
        (tmp_path / BOUND_FILE).write_text(sources[BOUND_FILE])
        assert has_concrete_binding(tmp_path) is False


class TestTheArtefactNamesTheFunctionItEmitted3372:
    """`properties[].function` has to be the name `forge test` will report.

    It recorded the identifier STEM (`INV_034`) while the harness emits
    `invariant_INV_034`. `invariant_kill_rate` matches that field against the
    test names in `forge test --json`, so nothing ever matched: every property
    was excluded as "did not run in the baseline" and the kill-rate was
    structurally unmeasurable, whatever the harness did.
    """

    def test_a_predicate_is_recorded_under_its_invariant_prefix(self):
        result, sources = build(_art([CHECKABLE]))
        recorded = result.properties[0]["function"]
        assert recorded == "invariant_INV_001"
        assert f"function {recorded}()" in sources["ConsolidatedInvariants.t.sol"]

    def test_a_scenario_is_recorded_under_its_test_prefix(self):
        # A scenario runs its own call sequence, so it is emitted as a `test_`
        # and naming it `invariant_` would misreport which engine checked it.
        scenario = {**CHECKABLE, "id": "INV-009",
                    "expression": "target.f(); assert(target.g());"}
        result, sources = build(_art([scenario]))
        recorded = result.properties[0]["function"]
        assert recorded == "test_INV_009"
        assert f"function {recorded}()" in sources["ConsolidatedInvariants.t.sol"]

    def test_every_recorded_name_exists_in_the_emitted_harness(self):
        result, sources = build(_art([CHECKABLE, PROVEN]))
        harness = sources["ConsolidatedInvariants.t.sol"]
        for prop in result.properties:
            assert f"function {prop['function']}()" in harness


class TestTheBindingDetectorDoesNotReadItsOwnDocs3372:
    """`has_concrete_binding` matched the NatSpec example inside the harness.

    `render_foundry` documents the binding it wants with a literal
    `contract MyInvariants is ConsolidatedInvariants {` in a `///` comment. The
    detector did not strip comments, so from the second run onwards the abstract
    harness read as its own concrete subclass: the binder stub was never
    emitted, and the artefact stamped `pendingBinding: false` / `decided: true`
    over a suite `forge test` instantiates never. That is the exact #3705
    inversion, reintroduced by the check written to prevent it.
    """

    def test_the_abstract_harness_is_not_its_own_binding(self, tmp_path: Path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            has_concrete_binding,
        )

        _result, sources = build(_art([CHECKABLE]))
        (tmp_path / "ConsolidatedInvariants.t.sol").write_text(
            sources["ConsolidatedInvariants.t.sol"])
        assert has_concrete_binding(tmp_path) is False

    def test_a_binding_in_a_comment_does_not_count(self, tmp_path: Path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            binds_suite_concretely,
        )

        assert binds_suite_concretely(
            "/* contract Old is ConsolidatedInvariants {} */") is False
        assert binds_suite_concretely(
            "// contract Old is ConsolidatedInvariants {}") is False
        assert binds_suite_concretely(
            "contract Real is ConsolidatedInvariants {}") is True


class TestABindingIsDetectedByContentNotFilename3874:
    """`has_concrete_binding` skipped `ConsolidatedInvariantsBound.t.sol`.

    The generated stub's own header tells the auditor to replace the body of
    `_deployTarget()` in that file. Doing exactly that was invisible, because
    the detector refused to read that filename at all — so the next run wrote
    the reverting stub back over the fixture, and `invariant-suite.json`
    reported `pendingBinding: true` / `decided: false` over 24 properties that
    compiled and ran.

    The skip was load-bearing in INTENT (reading its own stub back as a hand
    binding is the #3372 inversion) and wrong in MECHANISM: a filename cannot
    tell a stub from the fixture that replaced it. The stub's `BIND_REVERT`
    sentinel can, and `invariant_kill_rate._binder_paths` was already using it.
    """

    def _stub(self) -> str:
        _result, sources = build(_art([CHECKABLE]))
        return sources[BOUND_FILE]

    def test_an_implemented_binding_in_the_generated_filename_counts(
        self, tmp_path: Path,
    ):
        implemented = self._stub().replace(
            f'revert(\n            "{BIND_REVERT}"\n        );',
            "return new Token();")
        assert BIND_REVERT not in implemented
        (tmp_path / BOUND_FILE).write_text(implemented)
        assert has_concrete_binding(tmp_path) is True
        assert find_concrete_binding(tmp_path) == tmp_path / BOUND_FILE

    def test_the_unimplemented_stub_in_that_filename_still_does_not(
        self, tmp_path: Path,
    ):
        (tmp_path / BOUND_FILE).write_text(self._stub())
        assert has_concrete_binding(tmp_path) is False
        assert find_concrete_binding(tmp_path) is None

    def test_a_binder_the_generator_does_not_own_wins(self, tmp_path: Path):
        """Reported in preference to one in the generator's own filename: it is
        the binding audit-core can never reclaim."""
        implemented = self._stub().replace(
            f'revert(\n            "{BIND_REVERT}"\n        );',
            "return new Token();")
        (tmp_path / BOUND_FILE).write_text(implemented)
        (tmp_path / "MyBinding.t.sol").write_text(
            "contract MyInv is ConsolidatedInvariants { }")
        assert find_concrete_binding(tmp_path) == tmp_path / "MyBinding.t.sol"

    def test_the_artefact_names_the_file_that_bound_the_suite(self):
        result, sources = build(
            _art([CHECKABLE]), emit_binding=False,
            binding_path="test/audit-core/MyBinding.t.sol")
        assert BOUND_FILE not in sources
        assert result.pendingBinding is False
        assert result.decided is True
        assert result.bindingPath == "test/audit-core/MyBinding.t.sol"
        # Not the generator's filename, so there is nothing to warn about.
        assert result.bindingOverwriteRisk == ""

    def test_a_binding_in_the_generated_filename_is_flagged_as_at_risk(self):
        """Honoured, and reported as durable-only-while-it-binds: the generator
        owns that name and rewrites it the first run it stops binding."""
        result, _sources = build(
            _art([CHECKABLE]), emit_binding=False,
            binding_path=f"test/audit-core/{BOUND_FILE}")
        assert result.pendingBinding is False
        assert BOUND_FILE in result.bindingOverwriteRisk
        assert "OWNS" in result.bindingOverwriteRisk
        assert BOUND_FILE in result.notes

    def test_the_reported_fields_follow_a_test_dir_override(self, tmp_path: Path):
        """The invocation shape the engagement actually uses.

        `run_invariant_suite` writes to `test_dir` when given one, but detects
        the binding by walking the REPO. Nothing tied the two together, so this
        pins that a binder found under an overridden test dir still reaches
        `bindingPath` / `pendingBinding` / `decided` rather than being detected
        and then reported against a default path. (#3874)
        """
        repo = tmp_path / "repo"
        dest = repo / "test" / "audit-core-generated"
        dest.mkdir(parents=True)
        (repo / "src").mkdir()
        (repo / "src" / "Token.sol").write_text(
            "pragma solidity ^0.8.20;\ncontract Token {\n"
            "  uint256 public totalSupply;\n"
            "  function balanceOf(address) external view returns (uint256) "
            "{ return totalSupply; }\n}\n")
        (dest / "MyBinding.t.sol").write_text(
            "pragma solidity ^0.8.20;\n"
            "contract MyInv is ConsolidatedInvariants {\n"
            "  function _deployTarget() internal override returns (Token) "
            "{ return new Token(); }\n}\n")

        result = run_invariant_suite(
            repo, _art([CHECKABLE]), target_type="Token",
            output_dir=tmp_path / "out", test_dir=dest, verify=False)

        assert result.pendingBinding is False
        assert result.decided is True
        assert result.bindingPath.endswith("MyBinding.t.sol")
        assert result.undecidedReason == ""

    def test_the_binding_survives_the_compile_isolation_branch(self):
        """Isolation replaces `notes` wholesale, dropping the binding prose.

        On any target where some hand-authored expression does not compile the
        isolation branch runs on EVERY run, so `notes` permanently lost the
        only sentence saying whether the shipped properties actually run.
        """
        result, _sources = build(
            _art([CHECKABLE]), emit_binding=False,
            binding_path=f"test/audit-core-generated/{BOUND_FILE}")
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            binding_note,
        )

        # What the isolation branch appends to the notes it rewrote.
        note = binding_note(result)
        assert "bound by" in note
        assert BOUND_FILE in note
        assert "OWNS" in note

    def test_an_unbound_suite_says_so_through_the_isolation_branch_too(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            binding_note,
        )

        result, _sources = build(_art([CHECKABLE]))
        assert result.bindingPath == ""
        assert "NOT RUN" in binding_note(result)

    def test_both_lanes_agree_on_whether_the_tree_is_bound(self, tmp_path: Path):
        """`invariant_kill_rate` split implemented from unimplemented binders on
        the sentinel while this module asked by filename, so the two lanes
        disagreed about the same file. One predicate now."""
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            binds_suite_runnably,
        )

        implemented = self._stub().replace(
            f'revert(\n            "{BIND_REVERT}"\n        );',
            "return new Token();")
        assert binds_suite_runnably(implemented) is True
        assert binds_suite_runnably(self._stub()) is False


# ── #3705: a pass is not evidence when the property was never evaluated ──────


class TestVacuityIsVisible3705:
    def test_a_short_circuiting_disjunction_is_recognised(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            vacuity_guard,
        )

        assert vacuity_guard(
            "target.totalSupply() == 0 || target.convertToAssets(1e18) >= 1e18"
        ) == "target.totalSupply() == 0"

    def test_a_plain_predicate_carries_no_guard(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            vacuity_guard,
        )

        assert vacuity_guard("target.a() <= target.b()") == ""

    def test_a_disjunction_that_is_not_an_emptiness_test_carries_no_guard(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            vacuity_guard,
        )

        assert vacuity_guard("target.a() > 1 || target.b() > 2") == ""

    def test_a_top_level_split_ignores_bracketed_operators(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            split_top_level,
        )

        assert split_top_level("f(a || b) || c", "||") == ["f(a || b) ", " c"]

    def test_the_guarded_property_reports_not_evaluated_rather_than_passing(self):
        entry = dict(
            CHECKABLE, id="INV-050",
            expression="target.totalSupply() == 0 || target.price() >= 1e18")
        _result, sources = build(_art([entry]))
        suite = sources["ConsolidatedInvariants.t.sol"]
        assert "if (target.totalSupply() == 0)" in suite
        assert "NOT EVALUATED" in suite
        # And it still asserts for every state where the guard is false: a
        # property legitimately trivially true in a reachable state must not be
        # rejected, only reported as unexercised where it was.
        assert 'assertTrue(target.totalSupply() == 0 || target.price() >= 1e18' in suite

    def test_the_artefact_names_the_guarded_properties(self):
        entry = dict(
            CHECKABLE, id="INV-050",
            expression="target.totalSupply() == 0 || target.price() >= 1e18")
        result, _sources = build(_art([entry]))
        assert result.vacuityGuards == [
            {"id": "INV-050", "guard": "target.totalSupply() == 0"}]

    def test_an_unguarded_property_is_emitted_exactly_as_before(self):
        _result, sources = build(_art([CHECKABLE]))
        assert "audit-core:vacuous" not in sources["ConsolidatedInvariants.t.sol"]


# ── #3705: "descriptive only" was one label over two populations ─────────────


class TestExpressionlessSkipsAreSplit3705:
    def test_a_design_level_statement_is_not_a_coverage_gap(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            SKIP_NOT_A_PREDICATE,
            expressionless_skip,
        )

        kind, reason = expressionless_skip({
            "id": "INV-100", "description": "State 'Initialized' can only be "
                                            "entered via [initialize()]",
            "sources": [{"artifact": "p5_dynamic_analysis/temporal-invariants.json"}],
        })
        assert kind == SKIP_NOT_A_PREDICATE
        assert "not a coverage gap" in reason

    def test_a_hand_recorded_p4_property_is_a_coverage_gap(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            SKIP_NO_EXPRESSION,
            expressionless_skip,
        )

        kind, reason = expressionless_skip({
            "id": "INV-101", "description": "only the vault may mint",
            "sources": [{
                "artifact": "p4_manual_review/untested-invariants.json"}],
        })
        assert kind == SKIP_NO_EXPRESSION
        assert "UNTESTED rather than untestable" in reason

    def test_an_entry_with_no_source_defaults_to_the_gap_reading(self):
        """The safe direction: an unknown producer is assumed to have stated a
        property about the code, so it stays on somebody's worklist."""
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            SKIP_NO_EXPRESSION,
            expressionless_skip,
        )

        assert expressionless_skip({"id": "X"})[0] == SKIP_NO_EXPRESSION

    def test_the_counts_are_reported_per_kind(self):
        design = {
            "id": "INV-100", "description": "model statement", "expression": "",
            "sources": [{"artifact": "p5_dynamic_analysis/temporal-invariants.json"}],
        }
        gap = {
            "id": "INV-101", "description": "only the vault may mint",
            "expression": "",
            "sources": [{"artifact": "p4_manual_review/untested-invariants.json"}],
        }
        result, _sources = build(_art([CHECKABLE, design, gap]))
        assert result.skippedByKind["not-a-state-predicate"] == 1
        assert result.skippedByKind["no-expression-authored"] == 1


# ── #3705: the diagnosis was always right; nothing acted on it ───────────────
#
# `familyGapSuspected` fired, `assertingHarnesses: 0` was reported,
# `mutation_test` refused to score a red baseline and `invariant_kill_rate`
# returned null rather than 0 -- and none of it changed any outcome, because
# nothing downstream read any of it. These wire the p5 lane into the closure
# ledger's `decided` channel, so a scaffold suite closes the phase UNCLEAN.


class TestAScaffoldSuiteDoesNotCloseClean3705:
    def test_no_encodable_properties_decides_nothing(self):
        result, _sources = build(_art([PROSE]))
        assert result.decided is False
        assert "UNKNOWN" in result.undecidedReason

    def test_an_unbound_suite_decides_nothing_even_though_it_built(self):
        """`buildVerified` says the Solidity compiled. It is a much weaker
        claim than "the properties ran", and it was the only one reported."""
        result, _sources = build(_art([CHECKABLE]))
        assert result.pendingBinding is True
        assert result.decided is False
        assert "UNBOUND" in result.undecidedReason

    def test_a_bound_suite_decides_something(self):
        result, _sources = build(_art([CHECKABLE]), emit_binding=False)
        assert result.decided is True
        assert result.undecidedReason == ""

    def test_the_ledger_reads_it_as_undecided(self, tmp_path: Path):
        """The seam: an artefact carrying `decided: false` makes the phase
        close as `decidedNothing`, so it reaches phase_status and the Phase-8
        coverage limitations instead of dying in a notes field."""
        from audit_core.phase_closure import (
            note_artifact_decision,
            reset_decisions,
            undecided_reason,
        )

        result, _sources = build(_art([CHECKABLE]))
        reset_decisions()
        note_artifact_decision("invariant-suite.json", result.to_dict())
        assert "UNBOUND" in undecided_reason()

    def test_a_family_gap_in_the_workspace_is_undecided(self):
        from audit_core.models import SuiteWorkspace
        from audit_core.phase_closure import (
            note_artifact_decision,
            reset_decisions,
            undecided_reason,
        )
        from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
            _harness_coverage,
            mark_family_gap_undecided,
        )

        ws = SuiteWorkspace(
            invariantHarnesses=["InvariantTest_A.t.sol"],
            harnessCoverage=_harness_coverage(["InvariantTest_A.t.sol"], []),
        )
        assert ws.harnessCoverage["familyGapSuspected"] is True
        mark_family_gap_undecided(ws)
        assert ws.decided is False
        reset_decisions()
        note_artifact_decision("test-workspace.json", ws.to_dict())
        assert "UNVERIFIED" in undecided_reason()

    def test_an_asserting_workspace_still_decides(self):
        """The guard must not become "p5 is always unclean": a harness set that
        asserts something has decided something."""
        from audit_core.models import SuiteWorkspace
        from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
            mark_family_gap_undecided,
        )

        ws = mark_family_gap_undecided(SuiteWorkspace(harnessCoverage={}))
        assert ws.decided is True
        assert ws.undecidedReason == ""


class TestTheImportedCopyIsTheOneTheProjectBuilds3737:
    """#3737 — the suite imported a contract the build never compiles.

    A target staged from a block explorer arrives as several independent
    verified-source trees. The auditor keeps the pristine dump and builds a
    curated copy beside it, with context-scoped remappings per cluster, so the
    SAME contract is declared twice. `find_type_source` ranked candidates by
    pragma and then by `os.walk` order, so it could import the pristine copy —
    whose own `@openzeppelin/...` import resolves under no remapping context
    from there. The harness then died on the dependency
    (`Source "@openzeppelin/..." not found`), no subset search could recover
    (the import is emitted whichever properties survive), and 119 encoded
    properties were lost.
    """

    @staticmethod
    def _tree(tmp_path):
        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsrc = "harness"\ntest = "test"\n')
        body = ("pragma solidity 0.8.15;\n"
                'import {Base} from "@oz/Base.sol";\n'
                "contract Vault is Base { "
                "function totalDeposits() public view returns (uint256) {} }\n")
        for rel in ("explorer-dump", "harness"):
            d = tmp_path / rel
            d.mkdir(parents=True)
            (d / "Vault.sol").write_text(body)
        return tmp_path

    def test_the_in_build_declaration_wins(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            find_type_source,
        )

        repo = self._tree(tmp_path)
        found = find_type_source(repo, "Vault", pragma="0.8.15")
        assert found is not None
        assert found.parent.name == "harness"

    def test_a_project_with_no_such_root_is_left_alone(self, tmp_path):
        """The preference reorders candidates; it never rejects one. A repo
        whose sources sit outside every configured root must still resolve."""
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            find_type_source,
        )

        repo = self._tree(tmp_path)
        (repo / "foundry.toml").write_text(
            '[profile.default]\nsrc = "nonexistent"\n')
        assert find_type_source(repo, "Vault", pragma="0.8.15") is not None


class TestGhostAccessorsAreCheckedAgainstTheBoundContract3737:
    """#3737 — the handler read members of a contract that was not the target.

    A structural family ships the invariant AND the ghost accessors it needs,
    and those accessors call `target.<member>(…)`, so they are a claim about
    the contract under test exactly as much as the expression is. Only the
    expression was checked. The family is instantiated against every source in
    the repo concatenated, so on a target holding two unrelated protocols it
    took a ledger name from one contract and a token accessor from another; the
    suite bound `target` to a third and emitted a handler summing
    `target.implementationToUpgradeTime(actor)` — a UUPS upgrade-delay
    timestamp keyed by implementation address — as if it were a per-holder
    ledger. Refuse and say so: a handler that is confidently wrong is worse
    than an absent one, because an absent one cannot go green.
    """

    ACCESSOR = ("function ledgerTotal() public view returns (uint256 s) {\n"
                "  s += target.MEMBER(actors[0]);\n}")

    @staticmethod
    def _tree(tmp_path):
        src = tmp_path / "contracts"
        src.mkdir(parents=True)
        (src / "Pool.sol").write_text(
            "pragma solidity 0.8.15;\n"
            'import {Storage} from "./Storage.sol";\n'
            "contract Pool is Storage { "
            "function totalSupply() public view returns (uint256) {} }\n")
        (src / "Storage.sol").write_text(
            "pragma solidity 0.8.15;\n"
            "contract Storage { mapping(address => uint256) public shares; }\n")
        (src / "Elsewhere.sol").write_text(
            "pragma solidity 0.8.15;\ncontract Elsewhere { "
            "mapping(address => uint256) public upgradeTime; }\n")
        return tmp_path

    def _entry(self, member):
        return {
            "id": "INV-001", "description": "solvency", "category": "fam-solvency",
            "expression": "(handler.heldTotal() >= handler.ledgerTotal())",
            "evidence": "proven-violable", "locus": "Pool",
            "handlerAccessors": [self.ACCESSOR.replace("MEMBER", member)],
        }

    def test_a_member_owned_by_another_contract_is_refused(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            foreign_accessor_members,
        )

        repo = self._tree(tmp_path)
        foreign = foreign_accessor_members(
            repo, [self._entry("upgradeTime")], "Pool", ["totalSupply"])
        assert foreign == {"upgradeTime": "Elsewhere"}

    def test_an_inherited_member_is_not_refused(self, tmp_path):
        """The burden is on proving ABSENCE. `shares` is declared by a base the
        target actually inherits, so the accessor resolves and the property is
        kept — demoting it would trade one silent wrongness for another."""
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            foreign_accessor_members,
        )

        repo = self._tree(tmp_path)
        assert foreign_accessor_members(
            repo, [self._entry("shares")], "Pool", ["totalSupply"]) == {}

    def test_a_member_no_contract_declares_is_not_refused(self, tmp_path):
        """Nothing owns it, so nothing proves the target does not."""
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            foreign_accessor_members,
        )

        repo = self._tree(tmp_path)
        assert foreign_accessor_members(
            repo, [self._entry("ghostly")], "Pool", ["totalSupply"]) == {}

    def test_the_refused_property_is_reported_not_deleted(self):
        props, skipped = encodable(
            [self._entry("upgradeTime")], ["totalSupply"],
            foreign_accessors={"upgradeTime": "Elsewhere"})
        assert props == []
        assert len(skipped) == 1
        assert skipped[0]["kind"] == "accessor-off-target"
        assert "upgradeTime" in skipped[0]["reason"]
        assert "Elsewhere" in skipped[0]["reason"]


# ── #3764: statement-form expressions interpolated into expression position ──

class TestStatementFormIsNeverInterpolatedIntoAnExpression:
    """A `for` loop authored as an invariant `expression` was emitted as
    ``return for (uint256 i = 1; …`` in the Echidna file and ``assert(for (…``
    in the Halmos file. Both are parse errors, and solc aborts at parse — so one
    un-lowerable expression cost the whole generated suite, including the 60-odd
    invariants that WERE well-formed. Three of five generated files failed to
    parse on the reported target; after the fix, none do and the encoded count
    is unchanged.

    A `for` header's semicolons live inside its parens and its body's inside
    braces, so the string has no TOP-LEVEL `;` and does not end in `;` or `}`.
    Every shape test that decided this before therefore read it as a predicate.
    """

    _LOOP = (
        "for (uint256 i = 1; i <= Mapper(mapper).mapCounter(); i++) "
        "{ if (i > 0) { assertTrue(target.dailyLimits(bytes32(i), a) != 0); } } "
        "assertTrue(target.dailyLimits(bytes32(0), a) == 0);"
    )

    def test_a_leading_loop_is_a_scenario_not_a_predicate(self):
        text, kind = normalise_property(self._LOOP)
        assert kind == "scenario"
        assert text == self._LOOP          # nothing is silently rewritten
        assert is_statement_sequence(self._LOOP)

    def test_a_leading_while_and_a_bare_block_are_scenarios_too(self):
        assert normalise_property("while (a < b) { f(); }")[1] == "scenario"
        assert normalise_property("{ f(); g(); }")[1] == "scenario"

    def test_an_identifier_starting_with_a_keyword_stays_a_predicate(self):
        # `\b` is load-bearing: `for_`/`ifTrue` are ordinary identifiers, and
        # widening this to silence a parse error would cost real properties.
        assert normalise_property("for_(target.a()) > 1")[1] == "expression"
        assert normalise_property("ifEnabled(target.a())")[1] == "expression"

    def test_the_loop_reaches_the_foundry_file_and_neither_fuzz_file(self, tmp_path):
        # One property lost with a reason beats a suite that cannot build, but
        # losing it is not necessary here: Foundry CAN run a statement sequence.
        loop = {**CHECKABLE, "id": "INV-501", "expression": self._LOOP}
        _result, sources = build(_art([CHECKABLE, loop]))
        foundry = sources["ConsolidatedInvariants.t.sol"]
        assert "INV_501" in foundry
        for name in ("EchidnaConsolidated.sol", "HalmosConsolidated.t.sol"):
            assert "INV_501" not in sources[name], f"{name} got a scenario"

    def test_no_generated_file_interpolates_a_statement_into_an_expression(
            self, tmp_path):
        # The end state, checked the way solc checks it: no `return`/`assert(`
        # is ever handed a statement keyword.
        loop = {**CHECKABLE, "id": "INV-501", "expression": self._LOOP}
        block = {**CHECKABLE, "id": "INV-502",
                 "expression": "{ target.f(); assertTrue(target.g()); }"}
        _result, sources = build(_art([CHECKABLE, loop, block]))
        for name, text in sources.items():
            for line in text.splitlines():
                stripped = line.strip()
                assert not stripped.startswith(
                    ("return for", "return while", "return if", "return {",
                     "assert(for", "assert(while", "assert(if", "assert({")), (
                    f"{name}: {stripped[:80]}")


class TestTargetTypeArbitration:
    """One entry's locus outvoted 63 expressions that named a different contract.

    The Whitechain bridge's suite declared `ERC20Upgradeable internal target`,
    a VENDORED OpenZeppelin base outside the Foundry `src` path, because exactly
    one of 64 encoded entries carried a type-shaped `locus` and
    `infer_target_type` returns the first such entry it meets. The other 63
    called `gasAccumulated()`, `receiveTokens()` and `dailyLimits()` -- Bridge
    members, none of which exists on an ERC-20 -- so the harness could not
    type-check against its own properties whatever fixture was supplied.
    (#3762)
    """

    @staticmethod
    def _tree(tmp_path: Path) -> Path:
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "Bridge.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract Bridge {\n"
            "    function gasAccumulated() public view returns (uint256) {}\n"
            "    function usedHashes(bytes32 h) public view returns (bool) {}\n"
            "}\n",
        )
        (repo / "src" / "ERC20Upgradeable.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract ERC20Upgradeable {\n"
            "    function totalSupply() public view returns (uint256) {}\n"
            "}\n",
        )
        return repo

    @staticmethod
    def _props() -> list[Property]:
        return [
            Property(id="INV-001", fn="a", description="",
                     expression="target.totalSupply() >= 0", evidence=""),
            Property(id="INV-002", fn="b", description="",
                     expression="target.gasAccumulated() >= 0", evidence=""),
            Property(id="INV-003", fn="c", description="",
                     expression="target.usedHashes(bytes32(0)) == false",
                     evidence=""),
        ]

    def test_the_members_outvote_a_single_locus(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            resolve_target_type,
        )

        repo = self._tree(tmp_path)
        entries = [{"id": "INV-001", "locus": "ERC20Upgradeable"},
                   {"id": "INV-002", "locus": ""},
                   {"id": "INV-003", "locus": ""}]
        assert infer_target_type(entries, self._props()) == "ERC20Upgradeable"
        assert resolve_target_type(repo, entries, self._props()) == "Bridge"

    def test_a_locus_the_members_agree_with_still_wins(self, tmp_path):
        """The arbitration only bites on disagreement; nothing else changes."""
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            resolve_target_type,
        )

        repo = self._tree(tmp_path)
        entries = [{"id": "INV-002", "locus": "Bridge"}]
        props = [self._props()[1]]
        assert resolve_target_type(repo, entries, props) == "Bridge"


class TestAlreadyAssertedExpressions:
    """An authored expression that carries its own assertion was wrapped twice.

    `assertTrue(...)` returns void, so `assertTrue(assertTrue(x), "INV-074")`,
    `return assertTrue(x);` in the Echidna file and `assert(assertTrue(x))` in
    the Halmos file are all type errors. `normalise_property` unwrapped exactly
    one spelling, `assert(`, which is the one auditors use least. (#3763)
    """

    def test_assert_true_is_unwrapped_to_its_predicate(self):
        assert normalise_property("assertTrue(target.a() > 1)") == (
            "target.a() > 1", "expression")

    def test_the_failure_message_argument_is_dropped(self):
        assert normalise_property('assertTrue(target.a(), "INV-1")')[0] == \
            "target.a()"

    def test_assert_eq_becomes_a_comparison(self):
        assert normalise_property("assertEq(target.a(), target.b())") == (
            "(target.a()) == (target.b())", "expression")

    def test_assert_false_is_negated(self):
        assert normalise_property("assertFalse(target.a())")[0] == "!(target.a())"

    def test_an_unlowerable_assertion_is_emitted_as_a_statement(self):
        """`assertApproxEqAbs` needs the delta; guessing would change it."""
        assert normalise_property("assertApproxEqAbs(target.a(), 1, 2)") == (
            "assertApproxEqAbs(target.a(), 1, 2)", "scenario")

    def test_a_partial_match_is_still_refused(self):
        """`assertTrue(a) || f(b)` is not one assertion call."""
        assert normalise_property("assertTrue(a) || f(b)")[0] == \
            "assertTrue(a) || f(b)"


class TestStatementFormProperties:
    """A statement-shaped expression was emitted in an expression position.

    `for (uint256 i = 1; i <= n(); i++) { … } assertTrue(…)` has no TOP-LEVEL
    `;` -- the loop header's are inside parens and the body's inside braces --
    and does not end in `;` or `}`, so it read as a predicate and was emitted as
    `return for (uint256 i = …` in the Echidna file and `assert(for (…` in the
    Halmos file. solc aborts at parse, so those were the only diagnostics the
    whole suite ever produced. (#3764)
    """

    def test_a_leading_for_is_a_scenario(self):
        expr = "for (uint256 i = 1; i <= target.n(); i++) { assertTrue(p(i)); }"
        assert normalise_property(expr)[1] == "scenario"

    def test_a_loop_followed_by_an_assertion_is_a_scenario(self):
        expr = ("for (uint256 i = 1; i <= target.n(); i++) { assertTrue(p(i)); }"
                " assertTrue(target.q())")
        assert normalise_property(expr) == (expr, "scenario")

    def test_an_identifier_beginning_with_a_keyword_is_not_a_statement(self):
        assert not is_statement_sequence("target.f(for_(0; 1; 2))")

    def test_a_block_tail_gets_no_empty_statement_after_it(self):
        """`} };` is not Solidity: there is no empty statement."""
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            _statements,
        )

        out = _statements("for (uint256 i; i < 2; i++) { assertTrue(p(i)); }")
        assert out == ["for (uint256 i; i < 2; i++) { assertTrue(p(i)); }"]


class TestNestedStructTypesAreQualified:
    """A struct inherited from an interface was declared with its bare name.

    `Bridge is IBridge` writes `function receiveTokens(ReceiveTokensParams
    calldata …)`, because the struct is in scope there. The harness inherits
    nothing, so copying that spelling into `ReceiveTokensParams internal p;`
    is `Identifier not found or not unique` -- a declaration-block error, so it
    is in EVERY candidate subset and the whole suite is rolled back. (#3765)
    """

    @staticmethod
    def _tree(tmp_path: Path) -> Path:
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "IBridge.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "interface IBridge {\n"
            "    struct ReceiveTokensParams { uint256 amount; }\n"
            "}\n",
        )
        (repo / "src" / "Bridge.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract Bridge is IBridge {\n"
            "    function receiveTokens(ReceiveTokensParams calldata p) "
            "external {}\n"
            "}\n",
        )
        return repo

    def test_a_nested_struct_is_qualified_with_its_container(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            qualify_nested_type,
        )

        repo = self._tree(tmp_path)
        assert qualify_nested_type(repo, "ReceiveTokensParams") == \
            "IBridge.ReceiveTokensParams"

    def test_a_top_level_type_is_left_alone(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            qualify_nested_type,
        )

        repo = self._tree(tmp_path)
        assert qualify_nested_type(repo, "Bridge") == ""

    def test_the_binder_type_reaches_the_declaration_qualified(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_bindings import (
            resolve_binder_types,
        )

        repo = self._tree(tmp_path)
        assert resolve_binder_types(
            repo, ["target.receiveTokens(p)"], target_type="Bridge",
        ) == {"p": "IBridge.ReceiveTokensParams"}

    def test_the_container_is_what_gets_imported(self):
        """`IBridge.ReceiveTokensParams` resolves to no file; `IBridge` does."""
        p = Property(id="INV-001", fn="a", description="", expression="target.f(p)",
                     evidence="", binders=("IBridge.ReceiveTokensParams p",))
        assert named_types([p]) == ["IBridge"]


class TestIsolationSeesEveryEmittedProperty:
    """The compile-isolation search was given a SMALLER id set than it emits.

    The pre-pass calls `encodable` with no `members`, so it cannot rebind
    protocol notation (`gasAccumulated()`) onto the harness receiver; `build`
    can, and encodes strictly more. An id missing from the search's list can
    never be put in `exclude`, so it survives into every candidate subset -- and
    if it is the property that does not compile, every build fails, no good
    subset is found and the ENTIRE suite is quarantined. That is precisely the
    all-or-nothing outcome the isolation pass exists to prevent. On the
    Whitechain bridge 19 of 64 were invisible to the search and 0 shipped.
    (#3766)
    """

    @staticmethod
    def _tree(tmp_path: Path) -> Path:
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "Bridge.sol").write_text(
            "pragma solidity ^0.8.0;\n"
            "contract Bridge {\n"
            "    function gasAccumulated() public view returns (uint256) {}\n"
            "}\n",
        )
        return repo

    ENTRIES = [
        {"id": "INV-A", "description": "gas is bounded", "evidence": "",
         "locus": "Bridge", "expression": "target.gasAccumulated() >= 0"},
        {"id": "INV-B", "description": "gas is positive", "evidence": "",
         "locus": "Bridge", "expression": "gasAccumulated() >= 1"},
    ]

    def test_the_search_is_given_the_ids_build_emitted(self, tmp_path, monkeypatch):
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as mod

        repo = self._tree(tmp_path)
        # The pre-pass cannot see INV-B: nothing has told it what `target`'s
        # members are, so `gasAccumulated()` does not rebind.
        pre, _ = encodable([dict(e) for e in self.ENTRIES])
        assert [p.id for p in pre] == ["INV-A"]

        seen: list[list[str]] = []

        def _spy(repo_, dest, make, ids, log):  # noqa: ANN001
            seen.append(list(ids))
            result, sources = make(frozenset())
            return result, sources, [], {}

        monkeypatch.setattr(mod, "build_check_reason", lambda _repo: "")
        monkeypatch.setattr(mod, "verify_build", lambda _repo: (False, "Error (1): x"))
        monkeypatch.setattr(mod, "_isolate_compiling_subset", _spy)
        mod.run_invariant_suite(
            repo, {"invariants": [dict(e) for e in self.ENTRIES]},
            test_dir=tmp_path / "harness",
        )
        assert seen, "the isolation search was never reached"
        assert sorted(seen[0]) == ["INV-A", "INV-B"]


class TestAProxyFixtureIsFuzzable3861:
    """`targetContract` alone leaves an upgradeable target with nothing to call.

    Foundry resolves a registered ADDRESS to the artifact whose deployed
    bytecode sits at it. On any upgradeable target the fixture must return a
    proxy — a bare UUPS implementation runs `_disableInitializers()` in its
    constructor, so every role-gated entry point reverts — and the bytecode at a
    proxy is the proxy's, whose ABI is a constructor and a fallback and nothing
    callable. Every `invariant_*` then failed with "failed to set up invariant
    testing environment: No contracts to fuzz.", which reads as a broken harness
    rather than as the whole stateful lane deciding nothing; narrowing to the
    `test_*` half gives a green run that never made a call. Verified against
    forge 1.7.1: with `targetInterface` the same proxy fixture drives 15 calls
    and falsifies a violable property. (#3861)
    """

    @staticmethod
    def _forge_std(repo: Path, *, with_interface: bool) -> None:
        std = repo / "lib" / "forge-std" / "src"
        std.mkdir(parents=True)
        body = "abstract contract StdInvariant {\n"
        if with_interface:
            body += (
                "    struct FuzzInterface { address addr; string[] artifacts; }\n"
                "    function targetInterface(FuzzInterface memory i) internal {}\n"
            )
        (std / "StdInvariant.sol").write_text(body + "}\n")

    def _suite(self, tmp_path: Path, *, with_interface: bool) -> str:
        self._forge_std(tmp_path, with_interface=with_interface)
        run_invariant_suite(tmp_path, _art([CHECKABLE]),
                            test_dir=tmp_path / "t", verify=False)
        return (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()

    def test_the_implementation_abi_is_registered_at_the_fixture_address(
        self, tmp_path,
    ):
        suite = self._suite(tmp_path, with_interface=True)
        assert 'string[] memory _targetAbi = new string[](1);' in suite
        assert '_targetAbi[0] = "Token";' in suite
        assert ("targetInterface(FuzzInterface(address(target), _targetAbi));"
                in suite)

    def test_the_address_registration_is_kept(self, tmp_path):
        # Additive, not a swap: a directly deployed target must be fuzzed
        # exactly as it was before, and both registrations together are what
        # covers the two deployment shapes with one emitted setUp.
        assert ("targetContract(address(target));"
                in self._suite(tmp_path, with_interface=True))

    def test_an_old_forge_std_gets_no_call_it_cannot_compile(self, tmp_path):
        # `targetInterface` arrived later than StdInvariant.sol itself, and a
        # repo pinning an old forge-std to keep a pre-0.8.13 pragma compiling
        # has the file without the function. Emitting the call there costs the
        # whole build rather than one property, so the probe reads the source.
        suite = self._suite(tmp_path, with_interface=False)
        assert "targetInterface(" not in suite
        assert "targetContract(address(target));" in suite

    def test_the_generated_shim_carries_it_so_the_call_is_emitted(self, tmp_path):
        # No forge-std at all: audit-core emits its own StdInvariant, and that
        # one declares targetInterface, so the registration is expressible.
        run_invariant_suite(tmp_path, _art([CHECKABLE]),
                            test_dir=tmp_path / "t", verify=False)
        suite = (tmp_path / "t" / "ConsolidatedInvariants.t.sol").read_text()
        shim = (tmp_path / "t" / "AuditCoreStdInvariant.sol").read_text()
        assert "function targetInterface(" in shim
        assert ("targetInterface(FuzzInterface(address(target), _targetAbi));"
                in suite)

    def test_below_0_8_the_call_is_not_emitted_but_the_reader_is_told(self):
        # Returning FuzzInterface[] needs a nested dynamic struct array, which
        # solc 0.6 rejects even under ABIEncoderV2 — the same limit that costs
        # targetSelector its selector list. Silence there would reproduce the
        # defect with no explanation, so setUp says what to do instead.
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            render_foundry,
        )

        props, _ = encodable([dict(CHECKABLE)])
        suite = render_foundry(props, "Token", "^0.6.12")
        assert "targetInterface(" not in suite
        assert "No contracts to" in suite
        assert "targetContract(address(target));" in suite

    def test_the_binding_hook_docs_stop_being_silent_about_proxies(self, tmp_path):
        suite = self._suite(tmp_path, with_interface=True)
        assert "Returning a PROXY is fine and expected" in suite


class TestTargetInterfaceProbe3861:
    """The probe reads the STdInvariant source, not just the file's presence."""

    @staticmethod
    def _write(repo: Path, lib: str, text: str) -> None:
        std = repo / lib / "forge-std" / "src"
        std.mkdir(parents=True)
        (std / "StdInvariant.sol").write_text(text)

    def test_a_declaring_forge_std_is_detected(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            has_target_interface,
        )

        self._write(tmp_path, "lib",
                    "function targetInterface(FuzzInterface memory i) internal {}")
        assert has_target_interface(tmp_path) is True

    def test_node_modules_counts_too(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            has_target_interface,
        )

        self._write(tmp_path, "node_modules",
                    "function targetInterface(FuzzInterface memory i) internal {}")
        assert has_target_interface(tmp_path) is True

    def test_a_forge_std_without_it_is_not_detected(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            has_target_interface,
        )

        self._write(tmp_path, "lib", "abstract contract StdInvariant {}\n")
        assert has_target_interface(tmp_path) is False

    def test_no_forge_std_at_all_is_not_detected(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            has_target_interface,
        )

        assert has_target_interface(tmp_path) is False
