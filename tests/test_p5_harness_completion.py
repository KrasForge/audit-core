"""Two p5 harnesses that stopped one step short. (#3320, #3321)

`scenario_harness_generator` distilled 44 scenarios from 15 artifacts and nothing
compiled them, while the fuzzer explored blind. The two-instance harness — the
only machinery that can reach the cross-instance bug class at all — shipped as a
scaffold with four wiring TODOs whose every input was already on disk.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p5_dynamic_analysis.scenario_seeds import (
    compile_seeds,
    generate_seed_suite,
    lower_scenario,
    run_scenario_seeds,
)
from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
    run_two_instance_harness,
)

DRIVEN = frozenset({"addLiquidity", "prepare", "fulfill", "cancel"})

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

    def test_the_suite_is_written_to_the_test_tree(self, tmp_path: Path) -> None:
        out = run_scenario_seeds(
            tmp_path,
            harnesses={"scenarios": [CONNEXT_SCENARIO]},
            driven_functions=sorted(DRIVEN),
            target_contract="TM", import_path="src/TM.sol",
        )
        assert out["generated"] is True
        assert (tmp_path / "test/audit-core/Seeds.t.sol").is_file()

    def test_nothing_lowerable_writes_nothing(self, tmp_path: Path) -> None:
        out = run_scenario_seeds(
            tmp_path, harnesses={"scenarios": [UNLOWERABLE]},
            driven_functions=sorted(DRIVEN),
            target_contract="TM", import_path="src/TM.sol",
        )
        assert out["generated"] is False
        assert out["skippedReason"]
        assert not (tmp_path / "test/audit-core/Seeds.t.sol").exists()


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
