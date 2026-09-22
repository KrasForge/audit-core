"""p5 (and one p2/p1) defects found by an `/audit` run on Web3Bugs 042 (Mochi).

Thirteen issues, #3592-#3604, all of the same family: a lane that reported a
confident answer about the *target* when the fact it had actually established
was about its own inputs, its own generator, or its own invocation. The
distinction matters because a wrong reason forecloses the follow-up — an
operator reads "this lane is N/A here" and moves on.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
    build_lifecycle,
)
from audit_core.phases.p2_threat_modeling.scenario_harness_generator import (
    _gen_from_state_machine,
)
from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
    _is_transition_label,
    _lifecycle_expression_mismatch,
)
from audit_core.phases.p5_dynamic_analysis.certora_spec import (
    _methods_block,
    _report_url,
    cvl_type,
    declared_enums,
    generate_cvl_spec,
    run_certora,
)
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
)
from audit_core.phases.p5_dynamic_analysis.metamorphic import (
    applicability_report,
    family_candidate_counts,
)
from audit_core.phases.p5_dynamic_analysis.reference_differential import (
    concrete_contract_names,
    run_reference_differential,
)
from audit_core.phases.p5_dynamic_analysis.scenario_seeds import (
    compile_seeds,
    is_boilerplate_step,
    lower_scenario,
)
from audit_core.phases.p5_dynamic_analysis.scribble_instrument import (
    stage_import_closure,
)

# ── #3600: a Solidity type that CVL cannot name ─────────────────────────────


_ENUM_SOURCE = """
pragma solidity 0.8.6;

contract MochiVault {
    enum Status { Invalid, Idle, Collaterized, Active, Liquidated }
    struct float { uint256 numerator; uint256 denominator; }

    Status public liveStatus;

    function status(uint256 id) external view returns (Status) { }
    function baseFee() external view returns (float memory) { }
    function debtIndex() external view returns (uint256) { }
    function deposit(uint256 amount) external { }
}
"""


class TestCvlTypeGate:

    def test_a_declared_enum_maps_to_its_underlying_uint8(self):
        """Solidity's default enum underlying type, and what the ABI encodes."""
        assert cvl_type("Status", declared_enums(_ENUM_SOURCE)) == "uint8"

    def test_a_primitive_passes_through(self):
        assert cvl_type("uint256") == "uint256"
        assert cvl_type("address") == "address"
        assert cvl_type("bytes32") == "bytes32"

    def test_a_data_location_keyword_is_stripped(self):
        assert cvl_type("uint256[] memory") == "uint256[]"

    def test_a_struct_has_no_cvl_spelling(self):
        assert cvl_type("float", declared_enums(_ENUM_SOURCE)) == ""

    def test_an_unknown_contract_type_has_no_cvl_spelling(self):
        assert cvl_type("IMochiEngine") == ""

    def test_non_string_input_degrades(self):
        assert cvl_type(None) == ""


class TestMethodsBlockDoesNotFailTheWholeFile:

    def test_an_enum_return_is_declared_as_uint8(self):
        lines, declared = _methods_block(
            [EntryPoint(name="status", param_types=("uint256",),
                        mutability="view", return_types=("Status",))],
            declared_enums(_ENUM_SOURCE))
        assert any("function status(uint256) external returns (uint8)" in ln
                   for ln in lines)
        assert "status" in declared

    def test_a_struct_return_is_dropped_with_its_reason(self):
        """A methods block does not fail per entry: one unresolvable type fails
        the block, the block fails the file, and the file's every hand-authored
        rule goes with it. On the reported target one `returns (Status)` cost
        all 883 lines and all 12 rules."""
        lines, declared = _methods_block(
            [EntryPoint(name="baseFee", param_types=(), mutability="view",
                        return_types=("float",))],
            declared_enums(_ENUM_SOURCE))
        assert "baseFee" not in declared
        assert any("DROPPED baseFee" in ln for ln in lines)
        assert not any("returns (float)" in ln for ln in lines)

    def test_a_struct_parameter_is_dropped_too(self):
        _lines, declared = _methods_block(
            [EntryPoint(name="quote", param_types=("float",),
                        mutability="view", return_types=("uint256",))],
            declared_enums(_ENUM_SOURCE))
        assert declared == set()

    def test_a_dropped_getter_is_not_bindable_by_a_rule(self):
        """The `declared` set drives the UNBINDABLE check, so a dropped method
        must not read as available — a rule calling it would fail typechecking
        and take the file down exactly as the verbatim declaration would."""
        spec = generate_cvl_spec(
            [Invariant(id="INV-1", description="fee floor",
                       expression="target.baseFee() > 0")],
            "MochiVault",
            [EntryPoint(name="baseFee", param_types=(), mutability="view",
                        return_types=("float",))],
            _ENUM_SOURCE)
        assert "UNBINDABLE INVARIANT" in spec
        # Commented out, so the prover never sees it: a LIVE line would
        # fail the typechecker and take every other rule with it.
        assert "\ninvariant INV_1()" not in spec

    def test_an_enum_typed_public_variable_reaches_the_block(self):
        spec = generate_cvl_spec([], "MochiVault", [], _ENUM_SOURCE)
        assert "function liveStatus() external returns (uint8) envfree" in spec

    def test_no_getters_yields_no_block(self):
        assert _methods_block([]) == ([], set())


# ── #3601: verdicts the run never retrieved ─────────────────────────────────


class TestCertoraWaitsForResults:

    def test_the_invocation_asks_for_the_verdicts(self, tmp_path, monkeypatch):
        """Without `--wait_for_results` certoraRun returns as soon as the cloud
        prover ACCEPTS the job; the per-rule verdicts are produced afterwards,
        in the cloud. So the stream the parser reads could not contain them."""
        (tmp_path / "src").mkdir()
        (tmp_path / "src/V.sol").write_text(
            "pragma solidity 0.8.6;\ncontract V {\n"
            "  uint256 public total;\n"
            "  function deposit(uint256 a) external { total += a; }\n}\n")
        seen: list[list[str]] = []

        class _Proc:
            returncode = 0
            stdout = "V_total: SUCCESS\n"
            stderr = ""

        def _fake_run(cmd, **kw):
            seen.append(list(cmd))
            return _Proc()

        monkeypatch.setattr(
            "audit_core.phases.p5_dynamic_analysis.certora_spec.shutil.which",
            lambda name: "/usr/bin/certoraRun")
        monkeypatch.setenv("CERTORAKEY", "x")
        monkeypatch.setattr(
            "audit_core.phases.p5_dynamic_analysis.certora_spec.run", _fake_run)
        run_certora(
            tmp_path,
            invariants=[Invariant(
                id="V_total", description="total is bounded",
                expression="target.total() >= 0")],
            seed_library=False)
        assert seen, "certoraRun was never invoked"
        assert "--wait_for_results" in seen[0]
        assert seen[0][seen[0].index("--wait_for_results") + 1] == "all"

    def test_the_report_url_is_lifted_out_of_the_raw_log(self):
        assert _report_url(
            "Follow your job at https://prover.certora.com/output/1/abc?anonKey=z"
        ) == "https://prover.certora.com/output/1/abc?anonKey=z"

    def test_no_url_invents_none(self):
        assert _report_url("nothing here") == ""


# ── #3602: verifying a different contract than was prepared ─────────────────


class TestFormalVerifyForwardsItsTarget:

    def test_the_certora_branch_receives_the_target(self, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import formal_verify as fv

        seen: dict = {}

        def _fake_certora(repo, **kw):
            seen.update(kw)
            return {"tool": "certora", "available": True, "ran": True,
                    "ok": True, "provenProperties": [{"property": "p"}]}

        monkeypatch.setattr(fv, "run_certora", _fake_certora)
        fv._call_tool(
            "certora", Path("."), invariants=[], engine="chc",
            output_dir=None, skip_tools=False, target_name="MochiVault")
        assert seen["target_name"] == "MochiVault"

    def test_the_scribble_branch_receives_it_too(self, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import formal_verify as fv

        seen: dict = {}

        def _fake_scribble(repo, **kw):
            seen.update(kw)
            return {"tool": "scribble", "available": True, "ran": False,
                    "ok": False}

        monkeypatch.setattr(fv, "run_scribble", _fake_scribble)
        fv._call_tool(
            "scribble", Path("."), invariants=[], engine="chc",
            output_dir=None, skip_tools=False, target_name="MochiVault")
        assert seen["target_name"] == "MochiVault"

    def test_an_unrequested_contract_says_it_was_chosen(self, tmp_path):
        """`certora_prep(target="MochiVault")` then `formal_verify()` prepped
        one spec and verified another, and the artefact recorded only the
        contract, never that it had been chosen rather than requested."""
        (tmp_path / "src").mkdir(exist_ok=True)
        (tmp_path / "src/Busy.sol").write_text(
            "pragma solidity 0.8.6;\ncontract Busy {\n"
            "  uint256 public t;\n"
            "  function a(uint256 x) external { t = x; }\n"
            "  function b(uint256 x) external { t += x; }\n}\n")
        res = run_certora(tmp_path, invariants=[], seed_library=False,
                          skip_tools=True)
        assert res["contract"] == "Busy"
        assert "no target requested" in res["contractSelection"]

    def test_a_requested_contract_is_recorded_as_requested(self, tmp_path):
        (tmp_path / "src").mkdir(exist_ok=True)
        (tmp_path / "src/Busy.sol").write_text(
            "pragma solidity 0.8.6;\ncontract Busy {\n"
            "  uint256 public t;\n"
            "  function a(uint256 x) external { t = x; }\n}\n")
        res = run_certora(tmp_path, invariants=[], seed_library=False,
                          skip_tools=True, target_name="Busy")
        assert res["contractSelection"] == "requested target Busy"

    def test_an_unmatched_target_names_itself(self, tmp_path):
        (tmp_path / "src").mkdir(exist_ok=True)
        (tmp_path / "src/Busy.sol").write_text(
            "pragma solidity 0.8.6;\ncontract Busy {\n"
            "  uint256 public t;\n"
            "  function a(uint256 x) external { t = x; }\n}\n")
        res = run_certora(tmp_path, invariants=[], seed_library=False,
                          target_name="UniswapV2CSSR")
        assert "UniswapV2CSSR" in res["skippedReason"]
        assert res["skipReasonKind"] == "no-target"

    def test_the_summary_row_carries_the_verified_contract(self, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import formal_verify as fv

        monkeypatch.setattr(fv, "run_certora", lambda repo, **kw: {
            "tool": "certora", "available": True, "ran": True, "ok": True,
            "contract": "MochiEngine",
            "contractSelection": "busiest in-scope contract (no target "
                                 "requested)",
            "provenProperties": [{"property": "p"}], "violations": [],
        })
        summary = fv.run_formal_verify(Path("."), tools=["certora"])
        row = summary["tools"][0]
        assert row["contract"] == "MochiEngine"
        assert "no target requested" in row["contractSelection"]


# ── #3603: `available` meant "we got as far as invoking it" ─────────────────


_SCRIBBLE_TREE = {
    "src/vault/MochiVault.sol": (
        'pragma solidity 0.8.6;\n'
        'import "../interfaces/IMochiVault.sol";\n'
        'import "@oz/utils/Initializable.sol";\n'
        "contract MochiVault {\n"
        "  uint256 public total;\n"
        "  function deposit(uint256 a) external { total += a; }\n}\n"
    ),
    "src/interfaces/IMochiVault.sol": (
        'pragma solidity 0.8.6;\ninterface IMochiVault { }\n'),
    "node_modules/@oz/utils/Initializable.sol": (
        "pragma solidity 0.8.6;\ncontract Initializable { }\n"),
}


def _write_tree(root: Path, tree: dict[str, str]) -> None:
    for rel, text in tree.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


class TestScribbleAvailabilityIsAboutTheBinary:

    def test_nothing_armed_does_not_claim_the_binary_is_missing(
            self, tmp_path, monkeypatch):
        """`available: false` on a formal tool sends an operator to install it.
        On the reported run scribble WAS installed and the real problem was 97
        invariants that armed nothing."""
        from audit_core.phases.p5_dynamic_analysis import (
            scribble_instrument as si,
        )

        _write_tree(tmp_path, _SCRIBBLE_TREE)
        monkeypatch.setattr(si.shutil, "which", lambda n: "/usr/bin/scribble")
        res = si.run_scribble(tmp_path, invariants=[], seed_library=False)
        assert res["available"] is True
        assert res["ran"] is False
        assert res["skipReasonKind"] == "nothing-to-check"

    def test_an_absent_binary_still_says_so(self, tmp_path, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import (
            scribble_instrument as si,
        )

        _write_tree(tmp_path, _SCRIBBLE_TREE)
        monkeypatch.setattr(si.shutil, "which", lambda n: None)
        res = si.run_scribble(tmp_path, invariants=[], seed_library=False)
        assert res["available"] is False
        assert res["skipReasonKind"] in ("not-installed", "nothing-to-check")

    def test_skip_tools_is_its_own_kind(self, tmp_path, monkeypatch):
        from audit_core.phases.p5_dynamic_analysis import (
            scribble_instrument as si,
        )

        _write_tree(tmp_path, _SCRIBBLE_TREE)
        monkeypatch.setattr(si.shutil, "which", lambda n: "/usr/bin/scribble")
        res = si.run_scribble(
            tmp_path, invariants=[], seed_library=False, skip_tools=True)
        assert res["skipReasonKind"] == "skipped-by-flag"


class TestScribbleWorkspaceIsSelfContained:

    def test_the_relative_import_closure_is_staged(self, tmp_path):
        """Mirroring the path preserved the shape but not the siblings, so
        `../interfaces/IMochiVault.sol` resolved to a directory that does not
        exist and scribble could not parse the one file that was staged."""
        _write_tree(tmp_path, _SCRIBBLE_TREE)
        (tmp_path / "remappings.txt").write_text("@oz/=node_modules/@oz/\n")
        staged, unresolved = stage_import_closure(
            tmp_path, "src/vault/MochiVault.sol")
        assert (tmp_path / "scribble/src/interfaces/IMochiVault.sol").is_file()
        assert "scribble/src/interfaces/IMochiVault.sol" in staged
        assert unresolved == []

    def test_a_remapped_prefix_is_staged_and_remapped(self, tmp_path):
        _write_tree(tmp_path, _SCRIBBLE_TREE)
        (tmp_path / "remappings.txt").write_text("@oz/=node_modules/@oz/\n")
        staged, _unresolved = stage_import_closure(
            tmp_path, "src/vault/MochiVault.sol")
        assert (tmp_path
                / "scribble/node_modules/@oz/utils/Initializable.sol").is_file()
        remap = tmp_path / "scribble" / "remappings.txt"
        assert remap.is_file()
        lines = remap.read_text().splitlines()
        assert any(ln.startswith("@oz/") and "node_modules/@oz/" in ln
                   for ln in lines), lines
        assert "scribble/remappings.txt" in staged

    def test_an_unresolvable_import_is_reported_not_swallowed(self, tmp_path):
        _write_tree(tmp_path, {
            "src/A.sol": 'pragma solidity 0.8.6;\nimport "@nope/B.sol";\n',
        })
        _staged, unresolved = stage_import_closure(tmp_path, "src/A.sol")
        assert unresolved == ["@nope/B.sol"]

    def test_a_missing_entry_file_does_not_raise(self, tmp_path):
        assert stage_import_closure(tmp_path, "does/not/exist.sol") == ([], [])

    def test_a_multi_line_brace_import_is_staged_too(self, tmp_path):
        """The import-spec pattern excluded newlines, so a brace list broken
        over several lines -- the OpenZeppelin v5 / LayerZero house style -- was
        invisible to the closure walker. The dependency was never staged, and
        because scribble parses the workspace as a UNIT the missing file failed
        the whole arm: "Couldn't find .../ERC20VotesUpgradeable.sol", and none
        of the derived annotations were checked. (#3800)"""
        _write_tree(tmp_path, {
            "src/vault/MochiVault.sol": (
                "pragma solidity 0.8.6;\n"
                'import {IMochiVault} from "../interfaces/IMochiVault.sol";\n'
                "import {\n"
                "    Initializable,\n"
                "    IERC20\n"
                '} from "@oz/utils/Initializable.sol";\n'
                "contract MochiVault { }\n"
            ),
            "src/interfaces/IMochiVault.sol":
                "pragma solidity 0.8.6;\ninterface IMochiVault { }\n",
            "node_modules/@oz/utils/Initializable.sol":
                "pragma solidity 0.8.6;\ncontract Initializable { }\n",
        })
        (tmp_path / "remappings.txt").write_text("@oz/=node_modules/@oz/\n")
        staged, unresolved = stage_import_closure(
            tmp_path, "src/vault/MochiVault.sol")
        assert unresolved == []
        assert (tmp_path
                / "scribble/node_modules/@oz/utils/Initializable.sol").is_file()
        assert "scribble/node_modules/@oz/utils/Initializable.sol" in staged
        # The single-line sibling kept working.
        assert "scribble/src/interfaces/IMochiVault.sol" in staged


# ── #3595: a target-argument miss reported as a codebase-wide N/A ───────────


_REFDIFF_TREE = [
    ("contracts/Liquidator.sol",
     "pragma solidity 0.8.6;\ncontract Liquidator {\n"
     "  function price(uint256 t, uint256 s) external pure returns (uint256) "
     "{ return t * s / 2; }\n"
     "  function bump(uint256 x) external { }\n}\n"),
    ("contracts/interfaces/IUniswapV2CSSR.sol",
     "pragma solidity 0.8.6;\ninterface IUniswapV2CSSR { }\n"),
]


class TestReferenceDifferentialNoTarget:

    def test_an_unmatched_name_is_named(self, tmp_path):
        """"No in-scope contract exposes a side-effect-free numeric function"
        is a statement about 58 files. The fact established was about the
        requested name, and the tool's own selector disproves the wider claim
        in the same call."""
        res = run_reference_differential(
            tmp_path, _REFDIFF_TREE, target_name="UniswapV2CSSR",
            execute=False)
        assert res.status == "no-target"
        assert "UniswapV2CSSR" in res.skippedReason
        assert "was not found among" in res.skippedReason

    def test_the_request_is_echoed_however_it_resolves(self, tmp_path):
        miss = run_reference_differential(
            tmp_path, _REFDIFF_TREE, target_name="UniswapV2CSSR",
            execute=False)
        assert miss.requestedTarget == "UniswapV2CSSR"
        hit = run_reference_differential(
            tmp_path, _REFDIFF_TREE, target_name="Liquidator", execute=False)
        assert hit.requestedTarget == "Liquidator"
        assert hit.targetContract == "Liquidator"

    def test_the_wider_claim_is_contradicted_in_the_same_artifact(self, tmp_path):
        res = run_reference_differential(
            tmp_path, _REFDIFF_TREE, target_name="UniswapV2CSSR",
            execute=False)
        assert "is NOT N/A for this codebase" in res.skippedReason

    def test_out_of_fragment_evidence_survives_the_early_return(self, tmp_path):
        """`select_math_functions` produces the lane's best output — a reason
        per excluded function — and the no-target path threw all of it away."""
        res = run_reference_differential(
            tmp_path, _REFDIFF_TREE, target_name="UniswapV2CSSR",
            execute=False)
        assert res.outOfFragment
        assert {"function", "reason", "contract"} <= set(res.outOfFragment[0])
        assert any(r["function"] == "bump" for r in res.outOfFragment)

    def test_a_genuinely_empty_codebase_keeps_the_wider_reason(self, tmp_path):
        res = run_reference_differential(tmp_path, [], execute=False)
        assert "no in-scope contract exposes" in res.skippedReason
        assert res.requestedTarget == ""

    def test_concrete_contracts_exclude_the_interface(self, tmp_path):
        assert concrete_contract_names(_REFDIFF_TREE) == ["Liquidator"]


# ── #3598: a zero derivation with no per-family reason ──────────────────────


class TestMetamorphicSaysWhyItSelectedNothing:

    def test_a_precondition_that_matched_nothing_says_so(self):
        report = applicability_report([], [], candidate_counts={})
        fam = report["families"]["split-equivalence"]
        assert fam["relationCount"] == 0
        assert "no function in the source matched" in fam["notSelectedReason"]
        assert fam["precondition"]

    def test_a_family_not_selected_is_distinguished(self):
        report = applicability_report(
            [], [], families=["split-equivalence"], candidate_counts={})
        fam = report["families"]["order-independence"]
        assert fam["derived"] is False
        assert "not derived" in fam["notSelectedReason"]

    def test_matched_then_all_rejected_is_a_different_fact(self):
        from audit_core.phases.p5_dynamic_analysis.metamorphic import Rejection

        report = applicability_report(
            [], [Rejection(relation="split-equivalence", function="deposit",
                           reason="minimum on the amount", evidence="")],
            candidate_counts={"split-equivalence": 1})
        fam = report["families"]["split-equivalence"]
        assert "all were rejected" in fam["notSelectedReason"]
        assert "see rejected[]" in fam["notSelectedReason"]

    def test_a_selected_relation_carries_no_reason(self):
        src = (
            "pragma solidity 0.8.6;\ncontract V {\n"
            "  mapping(address => uint256) public balanceOf;\n"
            "  function deposit(uint256 amount) external "
            "{ balanceOf[msg.sender] += amount; }\n}\n")
        counts = family_candidate_counts(src)
        assert counts.get("split-equivalence", 0) >= 1


# ── #3599: a lowerer whose input contract nothing upstream satisfies ────────


_DRIVEN = frozenset({"deposit", "withdraw", "borrow", "repay"})


class TestScenarioSeedsReadsTheMachineReadableChannel:

    def test_calls_are_authoritative(self):
        seq = lower_scenario(
            {"id": "H-1", "title": "t",
             "setupSteps": ["Deploy mochi contracts in test environment"],
             "actionSteps": ["Trigger condition: stale price feed"],
             "calls": [{"contract": "MochiVault", "function": "borrow",
                        "args": [], "fromStep": "Call borrow()"}]},
            _DRIVEN)
        assert [s.function for s in seq.steps] == ["borrow"]

    def test_a_call_the_handler_cannot_drive_is_named(self):
        res = lower_scenario(
            {"id": "H-1", "title": "t", "setupSteps": [], "actionSteps": [],
             "calls": [{"function": "settle"}]},
            _DRIVEN)
        assert "does not drive" in res.reason
        assert "settle" in res.reason

    def test_boilerplate_is_not_counted_as_an_unmatched_function(self):
        """Every generated scenario opens with three fixture steps, so the
        `unmatched` list read as 62 near-misses when none was a candidate."""
        for step in ("Deploy mochi contracts in test environment",
                     "Initialize foundry test harness",
                     "Configure state to violate: A-003"):
            assert is_boilerplate_step(step), step
        assert not is_boilerplate_step("Call multiply()")

    def test_a_scenario_of_pure_boilerplate_says_what_is_missing(self):
        res = lower_scenario(
            {"id": "H-1", "title": "t",
             "setupSteps": ["Deploy mochi contracts in test environment",
                            "Initialize foundry test harness"],
             "actionSteps": ["Configure state to violate: A-001"]},
            _DRIVEN)
        assert "carries no `calls`" in res.reason

    def test_prose_still_lowers_when_it_names_a_driven_function(self):
        seq = lower_scenario(
            {"id": "H-2", "title": "t", "setupSteps": [],
             "actionSteps": ["Call deposit()"]},
            _DRIVEN)
        assert [s.function for s in seq.steps] == ["deposit"]

    def test_a_uniform_failure_is_rolled_up(self):
        """62 identical reasons read as 62 near-misses; one roll-up says the
        interface is wrong."""
        rows = [
            {"id": f"H-{i}", "title": "t",
             "setupSteps": ["Deploy mochi contracts in test environment"],
             "actionSteps": ["Initialize foundry test harness"]}
            for i in range(5)
        ]
        out = compile_seeds({"scenarios": rows}, sorted(_DRIVEN))
        assert out["summary"]["lowered"] == 0
        assert "5 of 5 failed for the same reason" in (
            out["summary"]["uniformFailure"])
        assert "producer/consumer contract" in out["summary"]["uniformFailure"]

    def test_a_mixed_outcome_is_not_rolled_up(self):
        rows = [
            {"id": "H-1", "title": "t", "setupSteps": [],
             "actionSteps": ["Call deposit()"]},
            {"id": "H-2", "title": "t", "setupSteps": [],
             "actionSteps": ["Initialize foundry test harness"]},
        ]
        out = compile_seeds({"scenarios": rows}, sorted(_DRIVEN))
        assert out["summary"]["uniformFailure"] == ""

    def test_the_p2_generator_emits_calls_when_it_knows_the_function(self):
        from audit_core.models import ScenarioHarnessInput

        out = _gen_from_state_machine(
            [{"risks": [{"category": "no-access-control", "function": "borrow",
                         "contract": "MochiVault", "severity": "high",
                         "description": "unguarded"}]}],
            ScenarioHarnessInput(framework="foundry"))
        assert out[0].calls == [
            {"contract": "MochiVault", "function": "borrow", "args": [],
             "fromStep": "Call borrow()"}]

    def test_an_unknown_function_emits_no_call(self):
        from audit_core.models import ScenarioHarnessInput

        out = _gen_from_state_machine(
            [{"risks": [{"category": "backward-transition",
                         "description": "x"}]}],
            ScenarioHarnessInput())
        assert out[0].calls == []


# ── #3604: a description about one thing, an expression about another ───────


class TestLifecycleStatesAreStatesNotEdges:

    def test_the_producer_emits_a_state_not_a_transition(self):
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            _FileScan,
        )

        scan = _FileScan(path="src/V.sol")
        scan.has_init = True
        names = [ls.state for ls in build_lifecycle([scan])]
        assert "Initialized" in names
        assert not any("->" in n for n in names)

    def test_an_arrow_label_is_recognised_as_an_edge(self):
        assert _is_transition_label("Uninitialized -> Initialized")
        assert _is_transition_label("Open --> Closed")
        assert not _is_transition_label("Status.Liquidated")

    def test_an_expression_about_another_property_is_dropped(self):
        """Substituting a *different, true* expression is worse than a
        tautology: a tautology is recognisable as vacuous, whereas
        `debtIndex() >= 1e18` PASSES, and its pass reads as evidence for the
        terminal-state claim the description makes."""
        from audit_core.models import InvariantEntry

        entry = InvariantEntry(
            id="lc-terminal-x",
            description=("Terminal state 'Uninitialized -> Initialized' has no "
                         "exit transitions: verify not reachable by accident"),
            category="lifecycle",
            expression="MochiVault(v).debtIndex() >= 1e18")
        assert "never mentions it" in _lifecycle_expression_mismatch(entry)

    def test_an_expression_about_its_own_state_survives(self):
        from audit_core.models import InvariantEntry

        entry = InvariantEntry(
            id="lc-terminal-liq",
            description="Terminal state 'Status.Liquidated' has no exit "
                        "transitions: verify not reachable by accident",
            category="lifecycle",
            expression="assert(s != Status.Liquidated)")
        assert _lifecycle_expression_mismatch(entry) == ""

    def test_a_non_lifecycle_invariant_is_left_alone(self):
        from audit_core.models import InvariantEntry

        entry = InvariantEntry(
            id="acc-1", description="Terminal state 'X' something",
            category="accounting", expression="target.total() >= 0")
        assert _lifecycle_expression_mismatch(entry) == ""

    def test_the_pseudo_state_produces_no_invariant(self, tmp_path):
        from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
            _extract_invariants,
        )

        inv = _extract_invariants(
            {}, {}, {}, {},
            {"lifecycle": [
                {"state": "Uninitialized -> Initialized",
                 "entryFunctions": ["initialize()"], "exitFunctions": []},
                {"state": "Status.Liquidated", "entryFunctions": ["liquidate()"],
                 "exitFunctions": []},
            ]})
        ids = [e.id for e in inv.lifecycle]
        assert not any("-->" in i for i in ids)
        assert any("liquidated" in i for i in ids)


# ── the artefact a reader actually opens ────────────────────────────────────


def test_the_reference_differential_template_declares_the_new_field():
    root = Path(__file__).resolve().parents[1]
    data = json.loads(
        (root / "src/audit_core/json/p5_dynamic_analysis"
         / "reference-differential.json").read_text())
    assert data["requestedTarget"] == ""
