"""Two p5 harnesses that stopped one step short. (#3320, #3321)

`scenario_harness_generator` distilled 44 scenarios from 15 artifacts and nothing
compiled them, while the fuzzer explored blind. The two-instance harness — the
only machinery that can reach the cross-instance bug class at all — shipped as a
scaffold with four wiring TODOs whose every input was already on disk.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p5_dynamic_analysis.scenario_seeds import (
    compile_seeds,
    generate_seed_suite,
    handler_entry_points,
    lower_scenario,
    run_scenario_seeds,
    seeds_from_repo,
)
from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
    run_two_instance_harness,
)

DRIVEN = frozenset({"addLiquidity", "prepare", "fulfill", "cancel"})


#: A stand-in shaped like the handler `invariant_harness.generate_handler`
#: emits: one constructor parameter (the target) and `h_<fn>(uint256 actorSeed,
#: uint256 p0)` per driven entry point. The seed suite may only call what the
#: handler on disk declares, so a stub `contract Handler {}` is no longer a
#: sufficient precondition — and was never a realistic one. (#3697)
HANDLER_SOURCE = """
contract Handler {
    constructor(address _target) {}
    function h_addLiquidity(uint256 actorSeed, uint256 p0) public {}
    function h_prepare(uint256 actorSeed, uint256 p0) public {}
    function h_fulfill(uint256 actorSeed, uint256 p0) public {}
    function h_cancel(uint256 actorSeed, uint256 p0) public {}
}
"""


def _with_handler(
    repo: Path, test_dir: str = "test", source: str = HANDLER_SOURCE,
) -> Path:
    """Stand up the preconditions for a suite that can actually be written.

    Two of them. The seed suite imports `Handler.sol`, so `run_scenario_seeds`
    refuses to write until it exists; and it inherits forge-std's `Test`, so it
    refuses unless forge-std resolves for the project. Every test that expects a
    written suite has to stand up both. (#3320, #3697)
    """
    handler = repo / test_dir / "audit-core" / "Handler.sol"
    handler.parent.mkdir(parents=True, exist_ok=True)
    handler.write_text(source)
    (repo / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
    return handler

# The shape that found the Critical on the real run, in three calls.
CONNEXT_SCENARIO = {
    "id": "S-01", "title": "Router double-payout via fulfill",
    "category": "accounting", "severity": "critical",
    "setupSteps": ["router calls addLiquidity(1000)",
                   "user calls prepare(useHelper=true)"],
    "actionSteps": ["call fulfill with the helper"],
    "assertionSteps": ["assert routerBalances is solvent"],
    "sourceArtifact": "attack-trees.json",
}
UNLOWERABLE = {
    "id": "S-02", "title": "Governance timelock bypass",
    "setupSteps": ["the DAO schedules a proposal"],
    "actionSteps": ["wait for the timelock to elapse"],
}

BRIDGE = """
contract Bridge {
  mapping(address => uint256) public routerBalances;
  constructor(address endpoint, uint256 cap) {}
  function send() external {}
}
"""
#: The same contract declared `abstract`. Solidity's `abstract contract Bridge`
#: contains the exact token sequence `contract Bridge`, which is what made the
#: two declarations indistinguishable to the generator's locating regex. (#3729)
ABSTRACT_BRIDGE = """
abstract contract Bridge {
  mapping(address => uint256) public routerBalances;
  constructor(address endpoint, uint256 cap) {}
  function send() external virtual;
}
"""

INVARIANTS = {"invariants": [
    {"id": "CI-1", "family": "conservation", "expression": "sum <= held",
     "boundTo": ["routerBalances"]},
]}
CATALOG = {"edges": [{"src": "A", "dst": "B", "replayProtected": True}]}


class TestScenarioLowering:
    def test_the_three_call_sequence_compiles(self) -> None:
        """`addLiquidity → prepare → fulfill` is exactly the shape a scenario
        describes, and exactly what the hand-authored invariant needed."""
        seed = lower_scenario(CONNEXT_SCENARIO, DRIVEN)
        assert [s.function for s in seed.steps] == [
            "addLiquidity", "prepare", "fulfill",
        ]

    def test_assertion_steps_are_not_part_of_the_sequence(self) -> None:
        """They are the oracle; replaying one as a call is not a sequence."""
        seed = lower_scenario(CONNEXT_SCENARIO, DRIVEN)
        assert all("solvent" not in s.fromStep for s in seed.steps)

    def test_an_unlowerable_scenario_is_reported_with_a_reason(self) -> None:
        """Silently dropping it is the failure mode that made the generated
        invariant suite vacuous."""
        out = lower_scenario(UNLOWERABLE, DRIVEN)
        assert out.id == "S-02"
        assert "no step names a function the handler drives" in out.reason

    def test_a_step_naming_an_undriven_function_does_not_lower(self) -> None:
        """Emitting it would produce a sequence that does not compile."""
        scenario = {"id": "S-03", "actionSteps": ["call selfDestruct()"]}
        assert not hasattr(lower_scenario(scenario, DRIVEN), "steps")

    def test_no_driven_functions_is_reported_not_crashed(self) -> None:
        out = lower_scenario(CONNEXT_SCENARIO, frozenset())
        assert "nothing to lower a sequence against" in out.reason


class TestSeedCompilation:
    def test_both_outcomes_are_counted(self) -> None:
        out = compile_seeds(
            {"scenarios": [CONNEXT_SCENARIO, UNLOWERABLE]}, sorted(DRIVEN),
        )
        assert out["summary"]["lowered"] == 1
        assert out["summary"]["unloweredCount"] == 1
        assert out["summary"]["longestSequence"] == 3

    def test_no_scenarios_says_so(self) -> None:
        out = compile_seeds({"scenarios": []}, sorted(DRIVEN))
        assert "run scenario_harness_generator first" in out["summary"]["note"]

    def test_the_suite_is_a_deterministic_replay(self) -> None:
        """Not a second fuzz campaign — the shape p2 enumerated, executed once,
        so a seeded run is distinguishable from an unseeded one."""
        out = compile_seeds({"scenarios": [CONNEXT_SCENARIO]}, sorted(DRIVEN))
        suite = generate_seed_suite(
            target_contract="TM", import_path="src/TM.sol", seeds=out["seeds"],
            handler_functions=handler_entry_points(HANDLER_SOURCE),
        )
        assert "function testSeed_S_01(uint256 amount)" in suite
        assert "handler.h_addLiquidity(uint256(0), amount);" in suite
        assert "deterministic replay, not a second fuzz campaign" in suite

    def test_the_generated_solidity_is_evenly_indented(self) -> None:
        """A multi-line block interpolated into a dedented f-string kills the
        dedent for the whole template, and the suite comes out ragged."""
        out = compile_seeds({"scenarios": [CONNEXT_SCENARIO]}, sorted(DRIVEN))
        suite = generate_seed_suite(
            target_contract="TM", import_path="src/TM.sol", seeds=out["seeds"],
            handler_functions=handler_entry_points(HANDLER_SOURCE),
        )
        for line in suite.splitlines():
            if line.strip():
                assert (len(line) - len(line.lstrip())) % 4 == 0, line

    def test_the_suite_is_written_to_the_test_tree(self, tmp_path: Path) -> None:
        _with_handler(tmp_path)
        out = run_scenario_seeds(
            tmp_path,
            harnesses={"scenarios": [CONNEXT_SCENARIO]},
            driven_functions=sorted(DRIVEN),
            target_contract="TM", import_path="src/TM.sol",
        )
        assert out["generated"] is True
        assert (tmp_path / "test/audit-core/Seeds.t.sol").is_file()

    def test_no_handler_means_no_suite_rather_than_a_broken_build(
        self, tmp_path: Path,
    ) -> None:
        """The suite imports Handler.sol. Writing it first drops a file with an
        unresolvable import into the target's own test tree, which fails
        `forge build` for the whole repository — how the generated invariant
        suite once broke a target."""
        out = run_scenario_seeds(
            tmp_path,
            harnesses={"scenarios": [CONNEXT_SCENARIO]},
            driven_functions=sorted(DRIVEN),
            target_contract="TM", import_path="src/TM.sol",
        )
        assert out["generated"] is False
        assert "Handler.sol" in out["skippedReason"]
        assert "invariant-suite" in out["skippedReason"]
        assert not (tmp_path / "test/audit-core/Seeds.t.sol").exists()
        # The sequences are still compiled and reported: "cannot write the
        # suite" is not "cannot lower the scenarios".
        assert out["summary"]["lowered"] == 1

    def test_nothing_lowerable_writes_nothing(self, tmp_path: Path) -> None:
        out = run_scenario_seeds(
            tmp_path, harnesses={"scenarios": [UNLOWERABLE]},
            driven_functions=sorted(DRIVEN),
            target_contract="TM", import_path="src/TM.sol",
        )
        assert out["generated"] is False
        assert out["skippedReason"]
        assert not (tmp_path / "test/audit-core/Seeds.t.sol").exists()

    def test_the_suite_follows_foundrys_test_directory(self, tmp_path: Path) -> None:
        """A harness written where `forge test` does not collect still builds,
        so the failure hides as "no tests matched". (#3313)"""
        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsrc = "src"\ntest = "test-foundry"\n',
        )
        _with_handler(tmp_path, "test-foundry")
        out = run_scenario_seeds(
            tmp_path, harnesses={"scenarios": [CONNEXT_SCENARIO]},
            driven_functions=sorted(DRIVEN),
            target_contract="TM", import_path="src/TM.sol",
        )
        assert out["suite"] == "test-foundry/audit-core/Seeds.t.sol"
        assert (tmp_path / out["suite"]).is_file()


class TestSeedSignatures:
    """A consumer that calls the target directly needs the ABI. (#3320)"""

    def test_a_step_carries_the_driven_functions_signature(self) -> None:
        seed = lower_scenario(
            CONNEXT_SCENARIO, DRIVEN,
            {"addLiquidity": "addLiquidity(address,uint256)"},
        )
        assert seed.steps[0].signature == "addLiquidity(address,uint256)"
        # Nothing was invented for the ones we were not given.
        assert seed.steps[1].signature == ""

    def test_replayability_is_counted_apart_from_lowering(self) -> None:
        """A sequence the handler can drive but this harness cannot encode is
        still lowered; conflating the two counts would overstate reach."""
        out = compile_seeds({"scenarios": [CONNEXT_SCENARIO]}, sorted(DRIVEN))
        assert out["summary"]["lowered"] == 1
        assert out["summary"]["abiReplayable"] == 0
        full = compile_seeds(
            {"scenarios": [CONNEXT_SCENARIO]}, sorted(DRIVEN),
            {n: f"{n}(uint256)" for n in DRIVEN},
        )
        assert full["summary"]["abiReplayable"] == 1


class TestSeedSuiteIsBuildable:
    """The seed suite lands in the target's own test tree, and `forge build` is
    all-or-nothing: one unresolvable import fails the whole project. On a 0.6.9
    Foundry harness with `libs = []` and no forge-std, this wrote `pragma
    solidity ^0.6.0;` and `import {Test} from "forge-std/Test.sol";` into the
    same file, taking down a 59-invariant hand-authored suite and 25 other
    tests. It knew the pragma — it had just emitted it. (#3697)"""

    PRE_08 = [("src/TM.sol", """
    pragma solidity ^0.6.0;
    contract TM {
        function addLiquidity(uint256 a) external {}
        function prepare(uint256 a) external {}
        function fulfill(uint256 a) external {}
    }
    """)]

    def test_a_pre_08_target_without_the_shim_writes_nothing(
        self, tmp_path: Path,
    ) -> None:
        """forge-std requires >=0.8, so on a ^0.6.0 target it cannot compile in
        this unit at all — and the pre-0.8 shim it would import instead is only
        there once the invariant harness has emitted it."""
        _with_handler(tmp_path)
        out = seeds_from_repo(
            tmp_path, self.PRE_08, harnesses={"scenarios": [CONNEXT_SCENARIO]},
        )
        assert out["generated"] is False
        assert "predates 0.8" in out["skippedReason"]
        assert not (tmp_path / "test/audit-core/Seeds.t.sol").exists()
        # Still compiled and reported: "cannot write it" is not "cannot lower".
        assert out["summary"]["lowered"] == 1

    def test_a_pre_08_target_with_the_shim_imports_the_shim(
        self, tmp_path: Path,
    ) -> None:
        from audit_core.phases.p5_dynamic_analysis.harness_shim import (
            SHIM_FILENAME,
        )

        handler = _with_handler(tmp_path)
        (handler.parent / SHIM_FILENAME).write_text("contract Test {}\n")
        out = seeds_from_repo(
            tmp_path, self.PRE_08, harnesses={"scenarios": [CONNEXT_SCENARIO]},
        )
        assert out["generated"] is True
        suite = (tmp_path / out["suite"]).read_text()
        assert f'import {{Test}} from "./{SHIM_FILENAME}";' in suite
        assert "forge-std" not in suite

    def test_no_forge_std_writes_nothing_on_a_modern_target(
        self, tmp_path: Path,
    ) -> None:
        """An audit snapshot with no `lib/` cannot resolve the import either,
        pragma notwithstanding."""
        _with_handler(tmp_path)
        (tmp_path / "remappings.txt").unlink()
        out = run_scenario_seeds(
            tmp_path, harnesses={"scenarios": [CONNEXT_SCENARIO]},
            driven_functions=sorted(DRIVEN),
            target_contract="TM", import_path="src/TM.sol",
        )
        assert out["generated"] is False
        assert "forge-std does not resolve" in out["skippedReason"]
        assert not (tmp_path / "test/audit-core/Seeds.t.sol").exists()

    def test_a_constructor_with_arguments_is_deployed_with_arguments(
        self, tmp_path: Path,
    ) -> None:
        """`new C()` does not compile for a constructor that takes arguments —
        the deploy line the invariant suite has emitted since #1801."""
        _with_handler(tmp_path)
        out = seeds_from_repo(
            tmp_path, [("src/TM.sol", """
            pragma solidity ^0.8.13;
            contract TM {
                constructor(address principal, uint256 cap) {}
                function addLiquidity(uint256 a) external {}
                function prepare(uint256 a) external {}
                function fulfill(uint256 a) external {}
            }
            """)],
            harnesses={"scenarios": [CONNEXT_SCENARIO]},
        )
        suite = (tmp_path / out["suite"]).read_text()
        assert "target = new TM(address(this), 0);" in suite


class TestSeedSuiteDrivesTheRealHandler:
    """It emitted `address(handler).call(abi.encodeWithSignature(
    "h_<fn>(uint256,uint256)", …))` for every step and discarded the returned
    bool. The signature was invented — the real handler's parameters come from
    the entry point — so the selector missed, and a discarded result makes a
    step that never ran indistinguishable from one that did. (#3697)"""

    def test_a_step_the_handler_cannot_drive_is_not_called(self) -> None:
        out = compile_seeds({"scenarios": [CONNEXT_SCENARIO]}, sorted(DRIVEN))
        suite = generate_seed_suite(
            target_contract="TM", import_path="src/TM.sol", seeds=out["seeds"],
            handler_functions=handler_entry_points(
                "contract Handler {\n"
                "  function h_prepare(uint256 actorSeed) public {}\n"
                "}",
            ),
        )
        assert "handler.h_prepare(uint256(0));" in suite  # the actor seed
        assert "handler.h_addLiquidity" not in suite
        assert "NOT EMITTED: Handler.sol declares no h_addLiquidity" in suite
        # No low-level call, so no discarded result to hide a missed selector.
        assert "abi.encodeWithSignature" not in suite

    def test_a_handler_matching_nothing_writes_no_suite(
        self, tmp_path: Path,
    ) -> None:
        """A file of comments compiles, collects as a passing test and drives
        nothing — vacuity dressed as a seeded run."""
        _with_handler(
            tmp_path,
            source="contract Handler { constructor(address t) {} }\n",
        )
        out = run_scenario_seeds(
            tmp_path, harnesses={"scenarios": [CONNEXT_SCENARIO]},
            driven_functions=sorted(DRIVEN),
            target_contract="TM", import_path="src/TM.sol",
        )
        assert out["generated"] is False
        assert "no lowered step maps to a function" in out["skippedReason"]
        assert not (tmp_path / "test/audit-core/Seeds.t.sol").exists()

    def test_a_handler_it_cannot_construct_writes_no_suite(
        self, tmp_path: Path,
    ) -> None:
        """`new Handler(target)` is the only construction it knows."""
        _with_handler(
            tmp_path,
            source=("contract Handler {\n"
                    "  constructor(address t, address admin) {}\n"
                    "  function h_prepare(uint256 s) public {}\n"
                    "}\n"),
        )
        out = run_scenario_seeds(
            tmp_path, harnesses={"scenarios": [CONNEXT_SCENARIO]},
            driven_functions=sorted(DRIVEN),
            target_contract="TM", import_path="src/TM.sol",
        )
        assert out["generated"] is False
        assert "2-argument constructor" in out["skippedReason"]

    def test_fund_actors_is_called_only_when_the_handler_declares_it(
        self,
    ) -> None:
        """It exists on the generated handler only when the target names a token
        and the pre-0.8 shim is not in play; calling a member that is not there
        is a compile error, and try/catch does not excuse it."""
        out = compile_seeds({"scenarios": [CONNEXT_SCENARIO]}, sorted(DRIVEN))
        kwargs = {
            "target_contract": "TM", "import_path": "src/TM.sol",
            "seeds": out["seeds"],
            "handler_functions": handler_entry_points(HANDLER_SOURCE),
        }
        assert "fundActors" not in generate_seed_suite(**kwargs)
        assert "handler.fundActors()" in generate_seed_suite(
            **kwargs, fund_actors=True,
        )

    def test_a_parameter_it_has_no_value_for_is_not_guessed(self) -> None:
        out = compile_seeds({"scenarios": [CONNEXT_SCENARIO]}, sorted(DRIVEN))
        suite = generate_seed_suite(
            target_contract="TM", import_path="src/TM.sol", seeds=out["seeds"],
            handler_functions=handler_entry_points(
                "contract Handler {\n"
                "  function h_prepare(uint256 actorSeed, bytes memory d) public {}\n"
                "  function h_fulfill(uint256 actorSeed, uint256 p0) public {}\n"
                "}",
            ),
        )
        assert "handler.h_prepare(" not in suite
        assert "NOT EMITTED: h_prepare takes bytes" in suite
        assert "handler.h_fulfill(uint256(0), amount);" in suite


class TestSeedsFromRepo:
    """The reachable entry point: both the CLI and the MCP tool call this, so a
    second target-picker cannot drift away from the invariant harness's. (#3320)"""

    SOURCE = """
    pragma solidity ^0.8.13;
    contract Bridge {
        mapping(address => uint256) public routerBalances;
        function addLiquidity(address assetId, uint256 amount) external {}
        function prepare(address assetId, uint256 amount) external {}
        function fulfill(address assetId, uint256 amount) external {}
    }
    """

    def test_it_lowers_against_the_repos_own_entry_points(
        self, tmp_path: Path,
    ) -> None:
        _with_handler(tmp_path)
        out = seeds_from_repo(
            tmp_path, [("src/Bridge.sol", self.SOURCE)],
            harnesses={"scenarios": [CONNEXT_SCENARIO]},
        )
        assert out["drivenFunctions"] == ["addLiquidity", "fulfill", "prepare"]
        steps = out["seeds"][0]["steps"]
        assert [s["function"] for s in steps] == [
            "addLiquidity", "prepare", "fulfill",
        ]
        assert steps[0]["signature"] == "addLiquidity(address,uint256)"
        assert out["generated"] is True

    def test_a_target_with_no_drivable_entry_points_says_so(
        self, tmp_path: Path,
    ) -> None:
        """"No target" and "no scenarios" are different answers."""
        out = seeds_from_repo(
            tmp_path, [("src/I.sol", "interface I { function f() external; }")],
            harnesses={"scenarios": [CONNEXT_SCENARIO]},
        )
        assert out["generated"] is False
        assert "nothing to lower a sequence against" in out["skippedReason"]

    def test_the_artifact_is_written(self, tmp_path: Path) -> None:
        out_dir = tmp_path / "out"
        seeds_from_repo(
            tmp_path, [("src/Bridge.sol", self.SOURCE)],
            harnesses={"scenarios": [CONNEXT_SCENARIO]}, output_dir=out_dir,
        )
        data = json.loads((out_dir / "scenario-seeds.json").read_text())
        assert data["summary"]["lowered"] == 1
        assert data["summary"]["abiReplayable"] == 1


class TestSeedReachability:
    """The reopening of #3320: the module shipped complete, tested and
    unreachable. "The code exists and its tests pass" is not the same claim as
    "a run can get to it", and only the second one closes the issue."""

    def test_it_is_an_mcp_tool(self) -> None:
        from audit_core.mcp_server import mcp

        assert "scenario_seeds" in mcp._tool_manager._tools

    def test_it_is_a_cli_subcommand(self) -> None:
        from audit_core.cli import _subparser_action, build_parser

        assert "scenario-seeds" in _subparser_action(
            build_parser(include_packs=False),
        ).choices

    def test_its_upstream_is_declared(self) -> None:
        """A declared consumer is what makes the precondition gate apply, so a
        run whose p2 produced no scenarios is stamped rather than reported as
        "0 seeds"."""
        from audit_core.phase_inputs import GATE_DEGRADE, get_spec

        spec = get_spec("scenario_seeds")
        assert spec.filenames() == ("scenario-harnesses.json",)
        assert spec.gate == GATE_DEGRADE
        assert spec.required_artifacts()

    def test_it_is_in_the_phase_5_tool_surface(self) -> None:
        from audit_core.phase_surface import TOOLS

        assert ("scenario_seeds", "scenario-seeds", "p5") in TOOLS

    def test_the_artifact_renders_a_markdown_sibling(self) -> None:
        """A declared artefact with no renderer writes JSON and no .md, against
        the documented contract. (#3230)"""
        from audit_core.render import render

        md = render("scenario-seeds.json", {
            "seeds": [{"id": "S-01", "title": "t", "severity": "high",
                       "steps": [{"function": "prepare"}]}],
            "unlowered": [{"id": "S-02", "title": "u", "reason": "why"}],
            "summary": {"scenarios": 2, "lowered": 1, "unloweredCount": 1},
        })
        assert "Scenario Seed Sequences" in md
        assert "Could not be lowered" in md


class TestTwoInstanceWiring:
    def _repo(self, tmp_path: Path) -> Path:
        (tmp_path / "contracts").mkdir(parents=True, exist_ok=True)
        (tmp_path / "contracts" / "Bridge.sol").write_text(BRIDGE)
        # The scaffold lands in the target's own test tree, so it is only
        # written when its imports resolve there. These tests are about the
        # *wiring*, so the fixture declares the remapping and keeps the
        # environment out of the way. (#3712)
        (tmp_path / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
        return tmp_path

    def test_every_derivable_todo_is_filled(self, tmp_path: Path) -> None:
        """All four inputs were on disk; what was missing was the wiring.

        One gap survives and is meant to: the bound conservation body compares
        against ``type(uint256).max``, so it reads real state and still cannot
        fail. That is a wiring gap by this artefact's own definition -- "a part
        of the harness that is not asserting anything yet" -- and it is the
        reason the deploy/codec/replay gaps closing does not make the harness
        `runnable`. (#3712)
        """
        out = run_two_instance_harness(
            self._repo(tmp_path), cross_instance_invariants=INVARIANTS,
            message_catalog=CATALOG, fingerprint={"primaryContract": "Bridge"},
        )
        assert [t for t in out["wiringTodos"] if "type(uint256).max" not in t] == []
        assert out["status"] == "scaffolded"

    def test_runnable_is_distinguished_from_scaffolded(self, tmp_path: Path) -> None:
        """A scaffold reported as coverage is the failure this design exists to
        avoid — the two must not share a word."""
        out = run_two_instance_harness(
            self._repo(tmp_path),
            cross_instance_invariants={"invariants": [
                {"id": "CI-1", "family": "conservation"},
            ]},
            message_catalog={}, fingerprint={"primaryContract": "Bridge"},
        )
        assert out["status"] == "scaffolded"
        assert len(out["wiringTodos"]) == 2

    def test_scaffolded_never_reads_as_run(self, tmp_path: Path) -> None:
        """`scaffolded` / `runnable` / `run` are three different claims.

        This used to assert the `runnable` wording. `runnable` is not reachable
        while the only invariant body the generator can emit is a tautology, and
        a status word that overstates the artefact is the thing being guarded
        against here, not the thing to preserve. (#3712)
        """
        out = run_two_instance_harness(
            self._repo(tmp_path), cross_instance_invariants=INVARIANTS,
            message_catalog=CATALOG, fingerprint={"primaryContract": "Bridge"},
        )
        assert out["status"] == "scaffolded"
        assert "scaffolded != verified" in out["notes"]

    def test_the_deploy_uses_the_real_constructor_signature(
        self, tmp_path: Path,
    ) -> None:
        repo = self._repo(tmp_path)
        run_two_instance_harness(
            repo, cross_instance_invariants=INVARIANTS, message_catalog=CATALOG,
            fingerprint={"primaryContract": "Bridge"},
        )
        suite = next(repo.glob("test/audit-core/*.t.sol")).read_text()
        assert "instanceA = address(new Bridge(address(relayer), 0));" in suite

    def test_the_conservation_invariant_binds_to_real_state(
        self, tmp_path: Path,
    ) -> None:
        repo = self._repo(tmp_path)
        run_two_instance_harness(
            repo, cross_instance_invariants=INVARIANTS, message_catalog=CATALOG,
            fingerprint={"primaryContract": "Bridge"},
        )
        suite = next(repo.glob("test/audit-core/*.t.sol")).read_text()
        assert "routerBalances(address(this))" in suite
        assert "not implemented" not in suite

    def test_delivery_semantics_come_from_the_catalog(self, tmp_path: Path) -> None:
        repo = self._repo(tmp_path)
        run_two_instance_harness(
            repo, cross_instance_invariants=INVARIANTS, message_catalog=CATALOG,
            fingerprint={"primaryContract": "Bridge"},
        )
        suite = next(repo.glob("test/audit-core/*.t.sol")).read_text()
        assert "mapping(bytes32 => bool) public applied;" in suite
        assert "appliedCount" in suite

    def test_an_unbindable_invariant_still_reverts(self, tmp_path: Path) -> None:
        """An empty `invariant_*` body passes vacuously — which is how a scaffold
        came to be reported as a passing campaign."""
        repo = self._repo(tmp_path)
        run_two_instance_harness(
            repo,
            cross_instance_invariants={"invariants": [
                {"id": "CI-1", "family": "conservation"},
            ]},
            message_catalog={}, fingerprint={"primaryContract": "Bridge"},
        )
        suite = next(repo.glob("test/audit-core/*.t.sol")).read_text()
        assert "not bound" in suite

    def test_a_single_instance_target_is_still_not_applicable(
        self, tmp_path: Path,
    ) -> None:
        out = run_two_instance_harness(self._repo(tmp_path))
        assert out["status"] == "not-applicable"


PRE08_BRIDGE = """
pragma solidity ^0.6.0;

contract Bridge {
  mapping(address => uint256) public routerBalances;
  constructor(address endpoint, uint256 cap) public {}
  function send() external {}
}
"""


class TestTwoInstanceEmissionIsBuildable:
    """The scaffold is written into the TARGET's build tree, so it must compile
    there or not be written at all. (#3712)

    This generator hardcoded ``pragma ^0.8.19`` and ``forge-std/Test.sol``, wrote
    to a hardcoded ``test/audit-core/`` regardless of ``foundry.toml``, and
    ``new``-ed a target it never imported. On a ``^0.6.0`` target with no
    forge-std that is four separate reasons the file cannot build, and the
    manifest reported ``status: scaffolded`` over all of them. ``forge build`` is
    all-or-nothing, so on a Foundry target it takes down the project under audit
    -- its own suite, the p5 property suite and every hand-written PoC.
    """

    def _repo(self, tmp_path: Path, source: str = PRE08_BRIDGE) -> Path:
        (tmp_path / "contracts").mkdir(parents=True, exist_ok=True)
        (tmp_path / "contracts" / "Bridge.sol").write_text(source)
        return tmp_path

    def _run(self, repo: Path) -> dict:
        return run_two_instance_harness(
            repo, cross_instance_invariants=INVARIANTS, message_catalog=CATALOG,
            fingerprint={"primaryContract": "Bridge"},
        )

    def test_a_pre_0_8_target_gets_its_own_pragma_and_the_shim(
        self, tmp_path: Path,
    ) -> None:
        repo = self._repo(tmp_path)
        out = self._run(repo)
        suite = (repo / "test/audit-core/TwoInstanceCrossChain.t.sol").read_text()
        assert "pragma solidity ^0.6.0;" in suite
        assert 'from "forge-std/Test.sol"' not in suite
        assert 'import {Test} from "./AuditCoreTest.sol";' in suite
        # The stand-in is written beside the harness, so the scaffold does not
        # depend on the invariant suite having run first.
        assert (repo / "test/audit-core/AuditCoreTest.sol").is_file()
        assert out["status"] == "scaffolded"

    def test_the_target_it_deploys_is_imported(self, tmp_path: Path) -> None:
        """#3321 wired `new Target(...)` without adding the import, so every
        scaffold since referenced an undeclared identifier."""
        repo = self._repo(tmp_path)
        self._run(repo)
        suite = (repo / "test/audit-core/TwoInstanceCrossChain.t.sol").read_text()
        assert 'import {Bridge} from "../../contracts/Bridge.sol";' in suite
        assert "new Bridge(" in suite

    def test_an_unlocatable_target_is_not_deployed_at_all(
        self, tmp_path: Path,
    ) -> None:
        """No import to emit means no `new`: a reference to an undeclared
        identifier is a guaranteed build failure, a TODO is not."""
        repo = self._repo(tmp_path)
        out = run_two_instance_harness(
            repo, cross_instance_invariants=INVARIANTS, message_catalog=CATALOG,
            fingerprint={"primaryContract": "Absent"},
        )
        suite = (repo / "test/audit-core/TwoInstanceCrossChain.t.sol").read_text()
        assert "address(new Absent(" not in suite
        assert any("cannot import it" in t for t in out["wiringTodos"])

    def test_the_invariant_bodies_are_not_declared_view(
        self, tmp_path: Path,
    ) -> None:
        """Every assertion these bodies can emit logs on failure, so solc rejects
        `view`. The declaration was `view` and the bodies were reverts, so it
        compiled only while asserting nothing."""
        repo = self._repo(tmp_path)
        self._run(repo)
        suite = (repo / "test/audit-core/TwoInstanceCrossChain.t.sol").read_text()
        assert "function invariant_conservationAcrossInstances() public {" in suite
        assert "function invariant_noReplayDoubleApply() public {" in suite

    def test_a_0_8_target_without_forge_std_is_not_written_at_all(
        self, tmp_path: Path,
    ) -> None:
        repo = self._repo(tmp_path, source=BRIDGE)
        out = self._run(repo)
        assert out["status"] == "not-scaffolded"
        assert "forge-std does not resolve" in out["skippedReason"]
        assert out["generatedFiles"] == []
        assert not (tmp_path / "test").exists()

    def test_an_abstract_target_is_not_written_at_all(
        self, tmp_path: Path,
    ) -> None:
        """`abstract contract Bridge` was `new`-ed. solc error 4614. (#3729)

        The locating regex was `\\bcontract\\s+Bridge\\b`, which matches the
        `contract` keyword *inside* `abstract contract Bridge`, so the generator
        selected a declaration solc refuses to instantiate and emitted
        `new Bridge(...)` for it. On the DeltaPrime engagement that was
        `SolvencyFacetProd`, and because `forge build` compiles the test tree as
        one unit the single generated file failed the build of every other test
        in the project -- including hand-authored suites -- presenting as "the
        target does not compile" rather than as a framework bug.

        forge-std resolves here on purpose, so abstractness is the *only* thing
        that can block the emission.
        """
        repo = self._repo(tmp_path, source=ABSTRACT_BRIDGE)
        (repo / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
        out = self._run(repo)
        assert out["status"] == "not-scaffolded"
        assert "abstract" in out["skippedReason"]
        # Naming the contract is what makes the reason actionable: the reader
        # has to know WHICH contract to point the harness away from.
        assert "Bridge" in out["skippedReason"]
        assert out["generatedFiles"] == []
        assert out["scaffoldPath"] == ""
        assert not (repo / "test").exists()
        # A todo phrased about a generated file ("check the generated `new
        # Bridge()` deploy") describes a scaffold that was never written.
        assert out["wiringTodos"] == []

    def test_a_concrete_target_is_still_deployed(self, tmp_path: Path) -> None:
        """The abstract check must not cost the ordinary case. (#3729)

        `abstract` is decided by a second, separate search precisely so the
        permissive locating search keeps finding every target it used to.
        """
        repo = self._repo(tmp_path, source=BRIDGE)
        (repo / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
        out = self._run(repo)
        assert out["status"] == "scaffolded"
        assert out["skippedReason"] == ""
        suite = (repo / out["scaffoldPath"]).read_text()
        assert "new Bridge(" in suite

    def test_the_harness_follows_the_foundry_test_key(
        self, tmp_path: Path,
    ) -> None:
        """A hardcoded `test/` writes where `forge test` never collects while
        `forge build` still compiles it -- the worst of both. (#2261, #3313)"""
        repo = self._repo(tmp_path, source=BRIDGE)
        (repo / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
        (repo / "foundry.toml").write_text(
            '[profile.default]\nsrc = "contracts"\ntest = "test-foundry"\n')
        out = self._run(repo)
        assert out["scaffoldPath"] == (
            "test-foundry/audit-core/TwoInstanceCrossChain.t.sol")
        assert (repo / out["scaffoldPath"]).is_file()


class TestTwoInstanceAssertedIsNotScaffolded:
    """`assertedInvariants` listed the tool's INPUT, not what it asserts. (#3712)

    On a live engagement it reported ``assertedInvariants: [XI-001..XI-005]``
    beside a ``wiringTodos`` entry conceding the conservation invariant was bound
    to nothing, over a file that could not compile in the target's toolchain and
    was never run. p6/p7/p8 read that field as phase-5 coverage. It is also
    structurally impossible for it to have been right: the scaffold emits two
    ``invariant_*`` functions, and only one of them corresponds to an invariant
    id at all, so a five-invariant input could never yield five asserted ones.
    """

    def _repo(self, tmp_path: Path) -> Path:
        (tmp_path / "contracts").mkdir(parents=True, exist_ok=True)
        (tmp_path / "contracts" / "Bridge.sol").write_text(BRIDGE)
        (tmp_path / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
        return tmp_path

    FIVE = {"invariants": [
        {"id": "XI-001", "family": "conservation", "expression": "sum <= held"},
        {"id": "XI-002", "family": "valuation-coherence", "expression": "e"},
        {"id": "XI-003", "family": "ordering-atomicity", "expression": "e"},
        {"id": "XI-004", "family": "round-trip-mirror", "expression": "e"},
        {"id": "XI-005", "family": "message-liveness", "expression": "e"},
    ]}

    def test_an_unbound_conservation_asserts_nothing(self, tmp_path: Path) -> None:
        out = run_two_instance_harness(
            self._repo(tmp_path), cross_instance_invariants=self.FIVE,
            message_catalog=CATALOG, fingerprint={"primaryContract": "Bridge"},
        )
        assert out["assertedInvariants"] == []
        # The ids are still reported -- under the name for what they are.
        assert out["scaffoldedInvariants"] == [
            "XI-001", "XI-002", "XI-003", "XI-004", "XI-005"]
        assert "0 of them asserted" in out["notes"]

    def test_a_bound_conservation_is_still_a_tautology(
        self, tmp_path: Path,
    ) -> None:
        """Binding an accessor gives the body real state to READ. It does not
        give it a bound to read against: the emitted comparison is
        `assertLe(a + b, type(uint256).max)`, which no execution can falsify."""
        out = run_two_instance_harness(
            self._repo(tmp_path), cross_instance_invariants=INVARIANTS,
            message_catalog=CATALOG, fingerprint={"primaryContract": "Bridge"},
        )
        assert out["assertedInvariants"] == []
        assert any("no execution can falsify" in t for t in out["wiringTodos"])

    def test_a_falsifiable_conservation_body_is_asserted(self) -> None:
        """The claim is computed from the emitted body, so it comes back the
        moment a body that can fail is emitted -- rather than being hardcoded
        off."""
        from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
            asserted_invariant_ids,
        )

        real = 'assertLe(a + b, cap, "cross-instance conservation violated");'
        assert asserted_invariant_ids(self.FIVE["invariants"], real) == ["XI-001"]

    def test_nothing_written_asserts_nothing(self, tmp_path: Path) -> None:
        out = run_two_instance_harness(
            self._repo(tmp_path), cross_instance_invariants=self.FIVE,
            message_catalog=CATALOG, fingerprint={"primaryContract": "Bridge"},
            skip_tools=True,
        )
        assert out["assertedInvariants"] == []
        assert out["scaffoldedInvariants"] == []


class TestInvariantSuiteReadsTheTargetsPragma:
    """The suite pinned `^0.8.0` no matter what the target declared. (#3728)

    Third instance of one bug class. `scenario_seeds` (#3697) and
    `two_instance_harness` (#3712) each emitted forge-std into a pre-0.8 tree and
    were each patched in their own module. This one is subtler and wrote MORE
    files: the renderers here were always parameterized on `pragma` and already
    call `needs_shim` / `test_import` correctly, but `pragma` defaulted to the
    literal `"^0.8.0"` in `run_invariant_suite`, in the argparse flag and in the
    MCP signature, so nothing ever read the target. Five files landed in a
    `^0.6.0` target's own test tree at `pragma ^0.8.0` importing
    `forge-std/Test.sol`.

    The `verify`/roll-back guard is not a backstop: `verify_build` returns
    success when the target has no `foundry.toml`, which is exactly the target
    this was found on.
    """

    SRC = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.6.0;
    contract Vault {
        uint256 public totalSupply;
        function deposit(uint256 a) external { totalSupply += a; }
    }
    """

    CONSOLIDATED = {
        "invariants": [
            {
                "id": "INV-001",
                "description": "supply only grows",
                "expression": "target.totalSupply() >= 0",
                "expressionLang": "solidity",
                "evidence": "derived",
                "sources": [],
            },
        ],
    }

    def _repo(self, tmp_path: Path, pragma: str = "^0.6.0") -> Path:
        (tmp_path / "contracts").mkdir(parents=True, exist_ok=True)
        (tmp_path / "contracts" / "Vault.sol").write_text(
            self.SRC.replace("^0.6.0", pragma),
        )
        return tmp_path

    def _run(self, repo: Path):
        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            run_invariant_suite,
        )

        return run_invariant_suite(
            repo, self.CONSOLIDATED, target_type="Vault", verify=False,
        )

    def test_a_pre_08_target_gets_its_own_pragma_not_the_default(
        self, tmp_path: Path,
    ) -> None:
        """The regression proper: every emitted file carries ^0.6.0."""
        repo = self._repo(tmp_path)
        self._run(repo)
        written = sorted((repo / "test" / "audit-core").glob("*.sol"))
        assert written, "the suite wrote nothing at all"
        for path in written:
            text = path.read_text()
            assert "pragma solidity ^0.6.0;" in text, f"{path.name} kept ^0.8.0"
            # forge-std requires >=0.8, so nothing may IMPORT it. The shim's own
            # prose explains why it exists and names forge-std, so match the
            # import rather than the word.
            assert 'from "forge-std/' not in text, f"{path.name} imports forge-std"
            assert 'import "forge-std/' not in text, f"{path.name} imports forge-std"

    def test_a_pre_08_target_gets_the_shim_beside_the_suite(
        self, tmp_path: Path,
    ) -> None:
        from audit_core.phases.p5_dynamic_analysis.harness_shim import (
            SHIM_FILENAME,
        )

        repo = self._repo(tmp_path)
        self._run(repo)
        shim = repo / "test" / "audit-core" / SHIM_FILENAME
        assert shim.is_file(), "no pre-0.8 Test base was emitted to inherit"
        suite = (repo / "test" / "audit-core" / "ConsolidatedInvariants.t.sol")
        assert f'from "./{SHIM_FILENAME}"' in suite.read_text()

    def test_a_modern_target_is_left_to_the_compile_check(
        self, tmp_path: Path,
    ) -> None:
        """Deliberately NOT gated on `forge_std_available`.

        The sibling generators refuse to write when forge-std does not resolve,
        because they have no compile check. This one has `verify_build` +
        `_isolate_compiling_subset`, and the compiler is a better authority than
        a grep for `lib/forge-std`. Blocking on the heuristic would silently
        disable the whole p5 suite wherever it guesses wrong. (#3728)
        """
        repo = self._repo(tmp_path, "^0.8.0")
        result = self._run(repo)
        assert result.status == "generated"
        suite = (repo / "test" / "audit-core" / "ConsolidatedInvariants.t.sol")
        assert "pragma solidity ^0.8.0;" in suite.read_text()

    def test_a_modern_target_with_forge_std_still_generates(
        self, tmp_path: Path,
    ) -> None:
        """Positive control. A guard that also silences the healthy path is a
        worse defect than the one it fixes."""
        repo = self._repo(tmp_path, "^0.8.0")
        (repo / "remappings.txt").write_text("forge-std/=lib/forge-std/src/\n")
        result = self._run(repo)
        assert result.status == "generated"
        assert result.encoded >= 1
        suite = (repo / "test" / "audit-core" / "ConsolidatedInvariants.t.sol")
        assert 'from "forge-std/Test.sol"' in suite.read_text()

    def test_the_pragma_comes_from_the_contract_under_test(
        self, tmp_path: Path,
    ) -> None:
        """Not from whichever source sorts first. (#3728)

        The first cut of this fix called `foundry_env.target_pragma`, which
        adopts the pragma of the first source it reads. On a mixed tree that is
        alphabetical: a `0.8.6` Pool beside a `0.7.6` Amm resolved the harness to
        `0.7.6`, and the Pool it was actually testing then read as a
        cross-pragma type and lost its properties. The harness shares a
        compilation unit with the contract under test, so that is where the
        pragma comes from.
        """
        (tmp_path / "contracts").mkdir(parents=True)
        (tmp_path / "contracts" / "Amm.sol").write_text(
            "pragma solidity 0.7.6;\ncontract Amm {}\n")
        (tmp_path / "contracts" / "Pool.sol").write_text(
            "pragma solidity 0.8.6;\ncontract Pool {\n"
            "  uint256 public totalSupply;\n}\n")

        from audit_core.phases.p5_dynamic_analysis.invariant_suite import (
            run_invariant_suite,
        )

        run_invariant_suite(
            tmp_path, self.CONSOLIDATED, target_type="Pool", verify=False,
        )
        suite = (tmp_path / "test" / "audit-core" / "ConsolidatedInvariants.t.sol")
        assert "pragma solidity 0.8.6;" in suite.read_text()

    def test_the_cli_flag_does_not_override_the_target(self) -> None:
        """The library default is only half of it: argparse passed its own
        literal `^0.8.0` on every run, so fixing the function alone would have
        changed nothing for anyone using the CLI."""
        import argparse

        from audit_core.cli import build_parser

        parser = build_parser()
        args = parser.parse_args(["invariant-suite", "."])
        assert isinstance(args, argparse.Namespace)
        assert args.pragma == "", "the CLI still pins a pragma of its own"
