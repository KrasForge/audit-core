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
    lower_scenario,
    run_scenario_seeds,
    seeds_from_repo,
)
from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
    run_two_instance_harness,
)

DRIVEN = frozenset({"addLiquidity", "prepare", "fulfill", "cancel"})


def _with_handler(repo: Path, test_dir: str = "test") -> Path:
    """Drop a stub `Handler.sol` where the generated one lands.

    The seed suite imports it, so `run_scenario_seeds` refuses to write the
    suite until it exists. Every test that expects a written suite has to stand
    up that precondition.
    """
    handler = repo / test_dir / "audit-core" / "Handler.sol"
    handler.parent.mkdir(parents=True, exist_ok=True)
    handler.write_text("contract Handler {}\n")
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
        )
        assert "function testSeed_S_01(uint256 amount)" in suite
        assert 'abi.encodeWithSignature("h_addLiquidity' in suite
        assert "deterministic replay, not a second fuzz campaign" in suite

    def test_the_generated_solidity_is_evenly_indented(self) -> None:
        """A multi-line block interpolated into a dedented f-string kills the
        dedent for the whole template, and the suite comes out ragged."""
        out = compile_seeds({"scenarios": [CONNEXT_SCENARIO]}, sorted(DRIVEN))
        suite = generate_seed_suite(
            target_contract="TM", import_path="src/TM.sol", seeds=out["seeds"],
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
        return tmp_path

    def test_every_derivable_todo_is_filled(self, tmp_path: Path) -> None:
        """All four inputs were on disk; what was missing was the wiring."""
        out = run_two_instance_harness(
            self._repo(tmp_path), cross_instance_invariants=INVARIANTS,
            message_catalog=CATALOG, fingerprint={"primaryContract": "Bridge"},
        )
        assert out["wiringTodos"] == []
        assert out["status"] == "runnable"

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

    def test_runnable_still_is_not_run(self, tmp_path: Path) -> None:
        out = run_two_instance_harness(
            self._repo(tmp_path), cross_instance_invariants=INVARIANTS,
            message_catalog=CATALOG, fingerprint={"primaryContract": "Bridge"},
        )
        assert "'runnable' is still not 'run'" in out["notes"]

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
