"""The miner's supply line reaches derive_invariants (#3353, #3354, #3361).

Triage of the sample-source issues found the real blocker: neither
`cli._cmd_derive_invariants` nor the MCP `derive_invariants` tool passed
`state_samples=` or `writes_by_function=`, so no supplier reached the miner in a
real pipeline run and a new supplier would have been inert. These hold both
entrypoints to actually handing the supply over.
"""

from __future__ import annotations

import ast
from pathlib import Path

import audit_core.cli as cli_mod
import audit_core.mcp_server as mcp_mod
from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (
    run_invariant_derivation,
)
from audit_core.phases.p5_dynamic_analysis.invariant_samples import derivation_supply

VAULT = """
pragma solidity ^0.8.0;
contract Vault {
    uint256 public fees;
    uint256 public totalAssets;
    uint256 public totalSupply;
    function balanceOf(address a) public view returns (uint256) { return 0; }
    function deposit(uint256 amount) external {
        totalAssets += amount;
        totalSupply += amount;
    }
    function accrue(uint256 f) external { unchecked { fees -= f; } }
}
"""

SAMPLES = [
    {"fees": 0, "totalAssets": 100, "totalSupply": 100},
    {"fees": 5, "totalAssets": 120, "totalSupply": 110},
    {"fees": 9, "totalAssets": 140, "totalSupply": 130},
]


def _source_of(module, name: str) -> str:
    src = Path(module.__file__).read_text()
    tree = ast.parse(src)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == name:
            return ast.get_source_segment(src, node) or ""
    raise AssertionError(f"{name} not found in {module.__name__}")


class TestEntrypointsHandOverTheSupply:
    def test_cli_passes_samples_and_the_write_model(self):
        src = _source_of(cli_mod, "_cmd_derive_invariants")
        assert "state_samples=" in src
        assert "writes_by_function=" in src
        assert "seeds=" in src

    def test_mcp_passes_samples_and_the_write_model(self):
        src = _source_of(mcp_mod, "derive_invariants")
        assert "state_samples=" in src
        assert "writes_by_function=" in src
        assert "seeds=" in src

    def test_both_route_through_the_one_supply_builder(self):
        # Two independently assembled supplies is exactly the drift phase_inputs
        # exists to prevent.
        assert "derivation_supply(" in _source_of(cli_mod, "_cmd_derive_invariants")
        assert "derivation_supply(" in _source_of(mcp_mod, "derive_invariants")


class TestDerivationConsumesIt:
    def test_samples_reach_the_miner_and_are_recorded(self, tmp_path):
        result = run_invariant_derivation(
            tmp_path, [("src/Vault.sol", VAULT)],
            state_samples=SAMPLES, ordered_samples=True,
            sample_provenance={"suppliers": [{"source": "block-deltas"}]},
        )
        assert "invariant-synthesis" in result.factSources
        assert result.sampleProvenance["suppliers"][0]["source"] == "block-deltas"
        assert any(i.family.startswith("synthesized-") for i in result.candidateInvariants)

    def test_a_mined_candidate_is_never_verified(self, tmp_path):
        result = run_invariant_derivation(
            tmp_path, [("src/Vault.sol", VAULT)], state_samples=SAMPLES)
        # `machineCheckable` is the artefact's only promotion flag, and a seed
        # only earns it by clearing render + Houdini.
        for inv in result.candidateInvariants:
            if inv.family.startswith("synthesized-") and inv.machineCheckable:
                assert any("houdini-proven" in p for p in inv.preconditions)

    def test_the_write_model_is_what_lets_houdini_run(self, tmp_path):
        from audit_core.phases.p3_automated_triage.taint import (
            state_writes_by_function,
        )

        writes = state_writes_by_function([("src/Vault.sol", VAULT)])
        assert writes  # a transition model exists at all
        result = run_invariant_derivation(
            tmp_path, [("src/Vault.sol", VAULT)],
            state_samples=SAMPLES, writes_by_function=writes)
        # Houdini only appears once it actually ran and promoted something; the
        # point here is that supplying the model no longer crashes or no-ops the
        # derivation.
        assert result.status == "run"

    def test_taint_seeds_arrive_as_candidates(self, tmp_path):
        _supply, _writes, seeds, _changed = derivation_supply(
            tmp_path, tmp_path, [("src/Vault.sol", VAULT)])
        assert any(s["source"] == "taint-constraint-mining" for s in seeds)
        result = run_invariant_derivation(
            tmp_path, [("src/Vault.sol", VAULT)], seeds=seeds)
        assert "taint-constraint-mining" in result.factSources
        assert any(
            "taint-constraint-mining" in " ".join(i.preconditions)
            for i in result.candidateInvariants)

    def test_changed_surface_predicates_are_the_priority_targets(self, tmp_path):
        result = run_invariant_derivation(
            tmp_path, [("src/Vault.sol", VAULT)],
            state_samples=SAMPLES, changed_surface=frozenset({"fees"}))
        assert result.priorityFuzzTargets
        assert all("fees" in p for p in result.priorityFuzzTargets)

    def test_no_changed_surface_means_no_priority_ranking(self, tmp_path):
        result = run_invariant_derivation(
            tmp_path, [("src/Vault.sol", VAULT)], state_samples=SAMPLES)
        assert result.priorityFuzzTargets == []
