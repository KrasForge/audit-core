"""Tests for Phase 1.7.5 — Graph Analysis."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.phases.p1_fingerprinting.graph_analysis import (
    build_adjacency,
    bfs_reachable,
    compute_degrees,
    cross_reference,
    cyclomatic_complexity,
    extract_call_graph_facts,
    extract_cfg_facts,
    extract_inheritance_facts,
    extract_sequence_facts,
    find_diamonds,
    find_entry_points,
    find_sinks,
    longest_path_dag,
    normalize_node,
    parse_dot,
    parse_dot_blocks,
    parse_dot_file,
    parse_mermaid_file,
    parse_mermaid_sequence,
    run_graph_analysis,
    tarjan_scc,
)
from audit_core.models import (
    CallGraphFacts,
    GraphAnalysis,
    InheritanceGraphFacts,
)


# ── DOT test data ─────────────────────────────────────────────────────────

# Surya-style call graph
SURYA_DOT = """\
strict digraph {
    "Vault.deposit" -> "Vault._mint"
    "Vault.deposit" -> "ERC20.transferFrom"
    "Vault._mint" -> "Vault._update"
}
"""

# Slither-style multi-digraph (contract-scoped blocks)
SLITHER_DOT = """\
digraph "Vault" {
    "deposit" -> "_mint"
    "_mint" -> "_update"
}

digraph "Token" {
    "transfer" -> "_transfer"
    "_transfer" -> "_beforeTokenTransfer"
}
"""

# Solgraph-style unquoted
SOLGRAPH_DOT = """\
digraph {
    deposit -> _mint
    _mint -> _update
    _update -> balanceOf
}
"""

# Inheritance graph
INHERITANCE_DOT = """\
strict digraph {
    "Ownable" -> "Vault"
    "ERC20" -> "Vault"
    "ERC20" -> "Token"
    "IERC20" -> "ERC20"
}
"""

# Diamond inheritance
DIAMOND_DOT = """\
strict digraph {
    "Base" -> "Left"
    "Base" -> "Right"
    "Left" -> "Child"
    "Right" -> "Child"
}
"""

# Mermaid sequence diagram
MERMAID_SEQ = """\
sequenceDiagram
    participant U as User
    participant V as Vault
    participant T as Token
    U ->> V: deposit(100)
    V ->> T: transferFrom(U, V, 100)
    T -->> V: true
    V -->> U: shares
"""

# Mermaid with callback (reentrancy pattern)
MERMAID_CALLBACK = """\
sequenceDiagram
    participant A as Attacker
    participant V as Vault
    A ->> V: withdraw()
    V ->> A: call{value: amt}("")
    A ->> V: withdraw()
    V -->> A: result
"""


# ── TestParseDot ──────────────────────────────────────────────────────────


class TestParseDot:
    def test_surya_style(self):
        edges = parse_dot(SURYA_DOT)
        assert ("Vault.deposit", "Vault._mint") in edges
        assert ("Vault.deposit", "ERC20.transferFrom") in edges
        assert ("Vault._mint", "Vault._update") in edges
        assert len(edges) == 3

    def test_solgraph_unquoted(self):
        edges = parse_dot(SOLGRAPH_DOT)
        assert ("deposit", "_mint") in edges
        assert ("_mint", "_update") in edges
        assert ("_update", "balanceOf") in edges
        assert len(edges) == 3

    def test_empty_content(self):
        assert parse_dot("") == []
        assert parse_dot("digraph {}") == []

    def test_malformed(self):
        # No edges, just nodes
        assert parse_dot('digraph { "A"; "B"; }') == []

    def test_mixed_quoted_unquoted(self):
        content = 'digraph { "A.x" -> "B.y"\n  C -> D }'
        edges = parse_dot(content)
        assert ("A.x", "B.y") in edges
        assert ("C", "D") in edges

    def test_parse_dot_blocks_slither(self):
        blocks = parse_dot_blocks(SLITHER_DOT)
        assert "Vault" in blocks
        assert "Token" in blocks
        assert len(blocks["Vault"]) == 2
        assert len(blocks["Token"]) == 2

    def test_parse_dot_blocks_single(self):
        blocks = parse_dot_blocks(SURYA_DOT)
        # strict digraph has no name → key is ""
        assert len(blocks) == 1
        assert len(list(blocks.values())[0]) == 3

    def test_parse_dot_blocks_empty(self):
        assert parse_dot_blocks("") == {}

    def test_parse_dot_file(self, tmp_path):
        p = tmp_path / "test.dot"
        p.write_text(SURYA_DOT)
        edges = parse_dot_file(p)
        assert len(edges) == 3

    def test_parse_dot_file_missing(self, tmp_path):
        p = tmp_path / "nonexistent.dot"
        assert parse_dot_file(p) == []


# ── TestParseMermaid ──────────────────────────────────────────────────────


class TestParseMermaid:
    def test_standard_sequence(self):
        tuples = parse_mermaid_sequence(MERMAID_SEQ)
        assert len(tuples) == 4
        # Aliases resolved: U → User, V → Vault, T → Token
        assert tuples[0] == ("User", "Vault", "deposit(100)", False)
        assert tuples[1] == ("Vault", "Token", "transferFrom(U, V, 100)", False)
        assert tuples[2] == ("Token", "Vault", "true", True)
        assert tuples[3] == ("Vault", "User", "shares", True)

    def test_callback_detection(self):
        tuples = parse_mermaid_sequence(MERMAID_CALLBACK)
        assert len(tuples) == 4
        # Attacker calls Vault, Vault calls Attacker, Attacker calls Vault again
        senders = [t[0] for t in tuples]
        assert senders.count("Attacker") == 2

    def test_empty(self):
        assert parse_mermaid_sequence("") == []
        assert parse_mermaid_sequence("sequenceDiagram\n") == []

    def test_no_aliases(self):
        content = """\
sequenceDiagram
    Alice ->> Bob: hello
    Bob -->> Alice: hi
"""
        tuples = parse_mermaid_sequence(content)
        assert tuples[0] == ("Alice", "Bob", "hello", False)
        assert tuples[1] == ("Bob", "Alice", "hi", True)

    def test_parse_mermaid_file(self, tmp_path):
        p = tmp_path / "test.mmd"
        p.write_text(MERMAID_SEQ)
        tuples = parse_mermaid_file(p)
        assert len(tuples) == 4

    def test_parse_mermaid_file_missing(self, tmp_path):
        p = tmp_path / "nope.mmd"
        assert parse_mermaid_file(p) == []


# ── TestNormalizeNode ─────────────────────────────────────────────────────


class TestNormalizeNode:
    def test_surya_format(self):
        norm, full = normalize_node("Vault.deposit")
        assert norm == "Vault.deposit"
        assert full == "Vault.deposit"

    def test_slither_with_params(self):
        norm, full = normalize_node("deposit(uint256)")
        # With contract hint
        norm2, full2 = normalize_node("deposit(uint256)", contract_hint="Vault")
        assert norm == "deposit"
        assert full == "deposit(uint256)"
        assert norm2 == "Vault.deposit"
        assert full2 == "deposit(uint256)"

    def test_solgraph_bare(self):
        norm, full = normalize_node("_mint", contract_hint="Token")
        assert norm == "Token._mint"
        assert full == "_mint"

    def test_already_qualified(self):
        norm, full = normalize_node("Vault.deposit", contract_hint="Other")
        assert norm == "Vault.deposit"

    def test_passthrough(self):
        norm, full = normalize_node("")
        assert norm == ""
        assert full == ""


# ── TestBuildAdjacency ────────────────────────────────────────────────────


class TestBuildAdjacency:
    def test_basic(self):
        adj = build_adjacency([("A", "B"), ("A", "C"), ("B", "C")])
        assert set(adj["A"]) == {"B", "C"}
        assert adj["B"] == ["C"]
        assert adj["C"] == []

    def test_empty(self):
        assert build_adjacency([]) == {}


# ── TestFindEntryPoints ──────────────────────────────────────────────────


class TestFindEntryPoints:
    def test_simple_dag(self):
        adj = {"A": ["B", "C"], "B": ["D"], "C": ["D"], "D": []}
        assert find_entry_points(adj) == ["A"]
        assert find_sinks(adj) == ["D"]

    def test_disconnected(self):
        adj = {"A": ["B"], "B": [], "C": ["D"], "D": []}
        assert find_entry_points(adj) == ["A", "C"]
        assert find_sinks(adj) == ["B", "D"]

    def test_single_node(self):
        adj = {"A": []}
        assert find_entry_points(adj) == ["A"]
        assert find_sinks(adj) == ["A"]

    def test_empty(self):
        assert find_entry_points({}) == []
        assert find_sinks({}) == []

    def test_cycle_no_entry(self):
        adj = {"A": ["B"], "B": ["A"]}
        assert find_entry_points(adj) == []


# ── TestComputeDegrees ────────────────────────────────────────────────────


class TestComputeDegrees:
    def test_fan_counts(self):
        adj = {"A": ["B", "C"], "B": ["C"], "C": []}
        degrees = compute_degrees(adj)
        assert degrees["A"] == (0, 2)  # fan_in=0, fan_out=2
        assert degrees["B"] == (1, 1)
        assert degrees["C"] == (2, 0)

    def test_self_loop(self):
        adj = {"A": ["A", "B"], "B": []}
        degrees = compute_degrees(adj)
        assert degrees["A"] == (1, 2)  # self-loop counts as fan-in
        assert degrees["B"] == (1, 0)


# ── TestTarjanSCC ─────────────────────────────────────────────────────────


class TestTarjanSCC:
    def test_simple_cycle(self):
        adj = {"A": ["B"], "B": ["C"], "C": ["A"], "D": []}
        sccs = tarjan_scc(adj)
        assert len(sccs) == 1
        assert sorted(sccs[0]) == ["A", "B", "C"]

    def test_no_cycle(self):
        adj = {"A": ["B"], "B": ["C"], "C": []}
        assert tarjan_scc(adj) == []

    def test_self_loop(self):
        adj = {"A": ["A", "B"], "B": []}
        sccs = tarjan_scc(adj)
        assert len(sccs) == 1
        assert sccs[0] == ["A"]

    def test_nested_sccs(self):
        adj = {
            "A": ["B"],
            "B": ["C", "E"],
            "C": ["A"],  # cycle 1: A→B→C→A
            "D": ["E"],
            "E": ["F"],
            "F": ["D"],  # cycle 2: D→E→F→D
        }
        sccs = tarjan_scc(adj)
        assert len(sccs) == 2
        scc_sets = [set(s) for s in sccs]
        assert {"A", "B", "C"} in scc_sets
        assert {"D", "E", "F"} in scc_sets

    def test_empty(self):
        assert tarjan_scc({}) == []


# ── TestBfsReachable ──────────────────────────────────────────────────────


class TestBfsReachable:
    def test_depth_tracking(self):
        adj = {"A": ["B"], "B": ["C", "D"], "C": [], "D": ["E"], "E": []}
        reachable, depth = bfs_reachable(adj, "A")
        assert reachable == {"B", "C", "D", "E"}
        assert depth == 3  # A→B→D→E

    def test_disconnected(self):
        adj = {"A": ["B"], "B": [], "C": ["D"], "D": []}
        reachable, depth = bfs_reachable(adj, "A")
        assert reachable == {"B"}
        assert depth == 1

    def test_start_not_in_result(self):
        adj = {"A": ["B"], "B": []}
        reachable, _ = bfs_reachable(adj, "A")
        assert "A" not in reachable

    def test_single_node(self):
        adj = {"A": []}
        reachable, depth = bfs_reachable(adj, "A")
        assert reachable == set()
        assert depth == 0


# ── TestLongestPath ───────────────────────────────────────────────────────


class TestLongestPath:
    def test_linear_chain(self):
        adj = {"A": ["B"], "B": ["C"], "C": ["D"], "D": []}
        assert longest_path_dag(adj) == 3

    def test_branching(self):
        adj = {"A": ["B", "C"], "B": ["D"], "C": [], "D": []}
        assert longest_path_dag(adj) == 2  # A→B→D

    def test_cycle_fallback(self):
        adj = {"A": ["B"], "B": ["C"], "C": ["A"]}
        # No entry points with in-degree 0 — all in cycle
        assert longest_path_dag(adj) == 0

    def test_empty(self):
        assert longest_path_dag({}) == 0


# ── TestFindDiamonds ──────────────────────────────────────────────────────


class TestFindDiamonds:
    def test_classic_diamond(self):
        adj = {"Base": ["Left", "Right"], "Left": ["Child"], "Right": ["Child"],
               "Child": []}
        diamonds = find_diamonds(adj)
        assert len(diamonds) == 1
        desc, ancestor, paths = diamonds[0]
        assert desc == "Child"
        assert ancestor == "Base"
        assert len(paths) >= 2  # at least two paths

    def test_no_diamond(self):
        adj = {"A": ["B"], "B": ["C"], "C": []}
        assert find_diamonds(adj) == []

    def test_deep_diamond(self):
        # Base → Mid → Left → Child, Base → Right → Child
        adj = {
            "Base": ["Mid", "Right"],
            "Mid": ["Left"],
            "Left": ["Child"],
            "Right": ["Child"],
            "Child": [],
        }
        diamonds = find_diamonds(adj)
        assert len(diamonds) == 1
        assert diamonds[0][0] == "Child"
        assert diamonds[0][1] == "Base"


# ── TestCyclomaticComplexity ──────────────────────────────────────────────


class TestCyclomaticComplexity:
    def test_simple(self):
        # E=5, N=4, P=1 → M = 5-4+2 = 3
        assert cyclomatic_complexity(5, 4, 1) == 3

    def test_linear(self):
        # E=3, N=4, P=1 → M = 3-4+2 = 1
        assert cyclomatic_complexity(3, 4, 1) == 1

    def test_multi_component(self):
        # E=6, N=6, P=2 → M = 6-6+4 = 4
        assert cyclomatic_complexity(6, 6, 2) == 4


# ── TestExtractCallGraphFacts ─────────────────────────────────────────────


class TestExtractCallGraphFacts:
    def test_full_extraction(self):
        edges = parse_dot(SURYA_DOT)
        facts = extract_call_graph_facts(edges, {"Vault"})
        assert len(facts.entryPoints) > 0
        assert len(facts.sinks) > 0
        # ERC20.transferFrom is external
        assert any(e.toFunction.startswith("ERC20") for e in facts.externalCalls)
        # Fan metrics exist
        assert len(facts.fanMetrics) > 0
        # Critical path depth > 0
        assert facts.criticalPathDepth > 0

    def test_empty_edges(self):
        facts = extract_call_graph_facts([], set())
        assert facts == CallGraphFacts()

    def test_scope_filtering(self):
        edges = [("Vault.deposit", "Token.transfer"), ("Vault.deposit", "Vault._mint")]
        facts = extract_call_graph_facts(edges, {"Vault"})
        # Token is external
        external_targets = {e.toFunction for e in facts.externalCalls}
        assert "Token.transfer" in external_targets
        # Vault._mint is NOT external
        assert "Vault._mint" not in external_targets

    def test_cycles_detected(self):
        edges = [("A.x", "B.y"), ("B.y", "C.z"), ("C.z", "A.x")]
        facts = extract_call_graph_facts(edges, {"A", "B", "C"})
        assert len(facts.cycles) == 1
        assert set(facts.cycles[0].nodes) == {"A.x", "B.y", "C.z"}


# ── TestExtractInheritanceFacts ───────────────────────────────────────────


class TestExtractInheritanceFacts:
    def test_diamond_detection(self):
        edges = parse_dot(DIAMOND_DOT)
        facts = extract_inheritance_facts(edges)
        assert len(facts.diamondPatterns) == 1
        assert facts.diamondPatterns[0].descendant == "Child"
        assert facts.diamondPatterns[0].sharedAncestor == "Base"

    def test_roots_and_leaves(self):
        edges = parse_dot(INHERITANCE_DOT)
        facts = extract_inheritance_facts(edges)
        assert "IERC20" in facts.rootContracts
        leaf_set = set(facts.leafContracts)
        assert "Vault" in leaf_set
        assert "Token" in leaf_set

    def test_multi_parent(self):
        edges = parse_dot(INHERITANCE_DOT)
        facts = extract_inheritance_facts(edges)
        mp = {m.contract: m for m in facts.multiParent}
        assert "Vault" in mp
        assert set(mp["Vault"].parents) == {"ERC20", "Ownable"}

    def test_empty(self):
        facts = extract_inheritance_facts([])
        assert facts == InheritanceGraphFacts()


# ── TestExtractSequenceFacts ──────────────────────────────────────────────


class TestExtractSequenceFacts:
    def test_interaction_chains(self):
        tuples = parse_mermaid_sequence(MERMAID_SEQ)
        facts = extract_sequence_facts([tuples], ["test.mmd"])
        assert len(facts.interactionChains) == 1
        chain = facts.interactionChains[0]
        assert chain.source == "test.mmd"
        assert "User" in chain.participants
        assert "Vault" in chain.participants
        assert "Token" in chain.participants
        assert len(chain.calls) == 4

    def test_callback_detection(self):
        tuples = parse_mermaid_sequence(MERMAID_CALLBACK)
        facts = extract_sequence_facts([tuples], ["callback.mmd"])
        assert len(facts.callbackPatterns) > 0
        # The re-entrant participant is the one called back into
        # Sequence: A→V, V→A (callback: A already in stack), A→V
        cb = facts.callbackPatterns[0]
        assert cb.reEntrantParticipant == "Attacker"

    def test_empty(self):
        facts = extract_sequence_facts([], [])
        assert facts.interactionChains == []
        assert facts.callbackPatterns == []


# ── TestExtractCfgFacts ───────────────────────────────────────────────────


class TestExtractCfgFacts:
    def test_basic_cfg(self):
        blocks = {
            "Vault.deposit": [
                ("0", "1"), ("1", "2"), ("2", "3"),  # linear
                ("2", "1"),  # back-edge (loop)
            ],
        }
        facts = extract_cfg_facts(blocks)
        assert len(facts) == 1
        fact = facts[0]
        assert fact.function == "Vault.deposit"
        assert fact.contract == "Vault"
        assert fact.loops >= 1
        assert fact.cyclomaticComplexity > 0

    def test_unreachable_blocks(self):
        blocks = {
            "Test.fn": [
                ("0", "1"), ("1", "2"),
                # "3" is isolated — unreachable
                ("3", "4"),
            ],
        }
        facts = extract_cfg_facts(blocks)
        assert facts[0].unreachableBlocks > 0

    def test_empty(self):
        assert extract_cfg_facts({}) == []


# ── TestCrossReference ────────────────────────────────────────────────────


class TestCrossReference:
    @pytest.fixture()
    def call_facts(self):
        edges = [
            ("Vault.deposit", "Vault._mint"),
            ("Vault.deposit", "External.transfer"),
            ("Vault.withdraw", "External.call"),
            ("Hub.bridge", "Vault.deposit"),
            ("Hub.bridge", "Router.route"),
            ("Router.route", "Pool.swap"),
        ]
        return extract_call_graph_facts(edges, {"Vault", "Hub"})

    @pytest.fixture()
    def inh_facts(self):
        edges = [
            ("Base", "Left"), ("Base", "Right"),
            ("Left", "Diamond"), ("Right", "Diamond"),
        ]
        return extract_inheritance_facts(edges)

    def test_entry_point_coverage(self, call_facts):
        attack_surface = {
            "attackSurface": [
                {"functions": ["Vault.deposit"]},
            ],
        }
        xrefs = cross_reference(
            call_facts, InheritanceGraphFacts(),
            attack_surface, {}, {}, {}, {"Vault", "Hub"},
        )
        # Hub.bridge is an entry point but missing from attack surface → gap
        gap_funcs = [g.function for g in xrefs.entryPointCoverage.gaps]
        assert "Hub.bridge" in gap_funcs

    def test_external_call_trust(self, call_facts):
        actors = {
            "actors": [
                {"name": "ExternalDAO", "trustLevel": "high",
                 "contracts": ["External"]},
            ],
        }
        xrefs = cross_reference(
            call_facts, InheritanceGraphFacts(),
            {}, actors, {}, {}, {"Vault", "Hub"},
        )
        resolved = {e.toFunction: e.trustLevel for e in xrefs.externalCallTrust}
        assert "External.transfer" in resolved
        assert resolved["External.transfer"] == "high"

    def test_value_cycles(self, call_facts):
        # Create edges that form a cycle involving value flow
        cycle_edges = [("A.x", "B.y"), ("B.y", "C.z"), ("C.z", "A.x")]
        cycle_facts = extract_call_graph_facts(cycle_edges, {"D"})
        value_flow = {
            "flows": [
                {"from": "A.x", "to": "B.y", "type": "ETH"},
            ],
        }
        xrefs = cross_reference(
            cycle_facts, InheritanceGraphFacts(),
            {}, {}, value_flow, {}, {"D"},
        )
        assert len(xrefs.valueCycles) > 0
        assert xrefs.valueCycles[0].riskLevel == "critical"

    def test_diamond_upgrade_risk(self, inh_facts):
        fingerprint = {
            "upgradeModel": {"type": "transparent", "proxies": ["Diamond"]},
        }
        xrefs = cross_reference(
            CallGraphFacts(), inh_facts,
            {}, {}, {}, fingerprint, set(),
        )
        assert len(xrefs.diamondUpgradeRisks) == 1
        assert xrefs.diamondUpgradeRisks[0].contract == "Diamond"

    def test_reachability(self, call_facts):
        xrefs = cross_reference(
            call_facts, InheritanceGraphFacts(),
            {}, {}, {}, {}, {"Vault", "Hub"},
        )
        # At least one entry point should reach across contracts
        reach = xrefs.contractReachability
        assert len(reach) > 0

    def test_summary_counts(self, call_facts, inh_facts):
        fingerprint = {
            "upgradeModel": {"type": "transparent", "proxies": ["Diamond"]},
        }
        attack_surface = {"attackSurface": []}
        xrefs = cross_reference(
            call_facts, inh_facts,
            attack_surface, {}, {}, fingerprint, {"Vault", "Hub"},
        )
        s = xrefs.summary
        assert s.totalCorrelations >= 0
        assert s.totalCorrelations == (
            s.entryPointGaps + s.unknownExternals + s.valueCycles
            + s.unprotectedHighFanIn + s.diamondUpgradeRisks
            + s.unexpectedReachability
        )


# ── TestRunGraphAnalysis ──────────────────────────────────────────────────


class TestRunGraphAnalysis:
    def _setup_viz_dir(self, tmp_path):
        """Create minimal viz structure with real graph files."""
        p1 = tmp_path / "p1_fingerprinting"
        viz_dir = p1 / "visualizations"
        viz_dir.mkdir(parents=True)

        # Write DOT files
        (viz_dir / "call-graph.dot").write_text(SURYA_DOT)
        (viz_dir / "inheritance.dot").write_text(INHERITANCE_DOT)
        (viz_dir / "sequence.mmd").write_text(MERMAID_SEQ)
        (viz_dir / "cfg.dot").write_text(
            'digraph "fn" { "0" -> "1"\n "1" -> "2"\n "2" -> "0" }'
        )

        viz = {
            "callGraphs": [
                {"tool": "surya", "format": "dot", "path": "call-graph.dot"},
            ],
            "inheritanceGraphs": [
                {"tool": "surya", "format": "dot", "path": "inheritance.dot"},
            ],
            "sequenceDiagrams": [
                {"tool": "sol2seq", "format": "mermaid", "path": "sequence.mmd"},
            ],
            "cfgs": [
                {"tool": "evm-cfg-builder", "format": "dot", "path": "cfg.dot"},
            ],
        }
        scope = {"target": {"contracts": ["src/Vault.sol", "src/Token.sol"]}}
        return p1, viz, scope

    def test_full_run(self, tmp_path):
        p1, viz, scope = self._setup_viz_dir(tmp_path)
        result = run_graph_analysis(
            viz, scope, {}, {}, {}, {},
            output_dir=p1,
        )
        assert isinstance(result, GraphAnalysis)
        # Call graph parsed
        assert len(result.callGraph.entryPoints) > 0
        # Inheritance parsed
        assert len(result.inheritanceGraph.rootContracts) > 0
        # Sequence parsed
        assert len(result.sequenceDiagrams.interactionChains) > 0
        # CFGs parsed
        assert len(result.cfgFacts) > 0
        # Parsed graphs tracked
        assert len(result.parsedGraphs) == 4

    def test_to_dict(self, tmp_path):
        p1, viz, scope = self._setup_viz_dir(tmp_path)
        result = run_graph_analysis(
            viz, scope, {}, {}, {}, {},
            output_dir=p1,
        )
        d = result.to_dict()
        assert isinstance(d, dict)
        assert "callGraph" in d
        assert "inheritanceGraph" in d
        assert "crossReferences" in d
        assert "parsedGraphs" in d

    def test_raw_log_saved(self, tmp_path):
        p1, viz, scope = self._setup_viz_dir(tmp_path)
        run_graph_analysis(
            viz, scope, {}, {}, {}, {},
            output_dir=p1,
        )
        raw_dir = p1 / "raw"
        assert raw_dir.exists()
        raw_files = list(raw_dir.iterdir())
        assert any("graph-analysis" in f.name for f in raw_files)


class TestRunGraphAnalysisEmpty:
    def test_no_graphs(self, tmp_path):
        """No graph files referenced — produces empty but valid result."""
        p1 = tmp_path / "p1_fingerprinting"
        p1.mkdir(parents=True)
        result = run_graph_analysis(
            {}, {}, {}, {}, {}, {},
            output_dir=p1,
        )
        assert isinstance(result, GraphAnalysis)
        assert result.callGraph == CallGraphFacts()
        assert result.inheritanceGraph == InheritanceGraphFacts()
        assert result.parsedGraphs == []
        d = result.to_dict()
        assert isinstance(d, dict)

    def test_empty_visualizations_key(self, tmp_path):
        """Viz dict with empty lists."""
        p1 = tmp_path / "p1_fingerprinting"
        p1.mkdir(parents=True)
        viz = {"callGraphs": [], "inheritanceGraphs": [], "sequenceDiagrams": [], "cfgs": []}
        result = run_graph_analysis(
            viz, {}, {}, {}, {}, {},
            output_dir=p1,
        )
        assert result.parsedGraphs == []


class TestRunGraphAnalysisMissing:
    def test_missing_files_no_crash(self, tmp_path):
        """Paths in viz but files don't exist — warns, doesn't crash."""
        p1 = tmp_path / "p1_fingerprinting"
        viz_dir = p1 / "visualizations"
        viz_dir.mkdir(parents=True)

        viz = {
            "callGraphs": [
                {"tool": "surya", "format": "dot", "path": "missing.dot"},
            ],
            "inheritanceGraphs": [
                {"tool": "surya", "format": "dot", "path": "also-missing.dot"},
            ],
            "sequenceDiagrams": [
                {"tool": "sol2seq", "format": "mermaid", "path": "nope.mmd"},
            ],
            "cfgs": [
                {"tool": "evm-cfg-builder", "format": "dot", "path": "gone.dot"},
            ],
        }
        result = run_graph_analysis(
            viz, {}, {}, {}, {}, {},
            output_dir=p1,
        )
        assert isinstance(result, GraphAnalysis)
        assert result.parsedGraphs == []
        assert "missing.dot" in result.notes
        assert "also-missing.dot" in result.notes

    def test_unsupported_format_skipped(self, tmp_path):
        """Non-dot/non-mermaid formats are silently skipped."""
        p1 = tmp_path / "p1_fingerprinting"
        p1.mkdir(parents=True)
        viz = {
            "callGraphs": [
                {"tool": "surya", "format": "svg", "path": "graph.svg"},
            ],
        }
        result = run_graph_analysis(
            viz, {}, {}, {}, {}, {},
            output_dir=p1,
        )
        assert result.parsedGraphs == []
        assert result.notes == ""


# ── Integration: MCP Tool ─────────────────────────────────────────────────


class TestMCPGraphAnalysis:
    """Integration tests for the MCP graph_analysis tool wiring."""

    def _setup_repo(self, tmp_path):
        """Create a minimal repo with upstream artifacts and viz files."""
        repo = tmp_path / "repo"
        repo.mkdir()
        out = repo / "audit-output"
        p0 = out / "p0_scoping"
        p1 = out / "p1_fingerprinting"
        viz_dir = p1 / "visualizations"
        p0.mkdir(parents=True)
        p1.mkdir(parents=True)
        viz_dir.mkdir(parents=True)

        # Upstream artifacts
        scope = {"target": {"contracts": ["src/Vault.sol"]}}
        viz = {
            "callGraphs": [
                {"tool": "surya", "format": "dot", "path": "call-graph.dot"},
            ],
            "inheritanceGraphs": [],
            "sequenceDiagrams": [],
            "cfgs": [],
        }
        (p0 / "scope.json").write_text(json.dumps(scope))
        (p1 / "visualizations.json").write_text(json.dumps(viz))
        (p1 / "fingerprint.json").write_text("{}")
        (p1 / "actors.json").write_text("{}")
        (p1 / "attack-surface.json").write_text("{}")
        (p1 / "value-flow.json").write_text("{}")

        # Graph file
        (viz_dir / "call-graph.dot").write_text(SURYA_DOT)

        return repo, out

    def test_mcp_tool_produces_json(self, tmp_path):
        from audit_core.mcp_server import graph_analysis

        repo, out = self._setup_repo(tmp_path)
        result = graph_analysis(str(repo), str(out))
        assert isinstance(result, dict)
        assert "callGraph" in result
        assert "crossReferences" in result
        # File written
        ga_path = out / "p1_fingerprinting" / "graph-analysis.json"
        assert ga_path.exists()
        data = json.loads(ga_path.read_text())
        assert data["callGraph"]["entryPoints"]

    def test_mcp_tool_writes_markdown(self, tmp_path):
        from audit_core.mcp_server import graph_analysis

        repo, out = self._setup_repo(tmp_path)
        graph_analysis(str(repo), str(out))
        md_path = out / "p1_fingerprinting" / "graph-analysis.md"
        assert md_path.exists()
        content = md_path.read_text()
        assert "Graph Analysis" in content

    def test_mcp_tool_empty_viz(self, tmp_path):
        from audit_core.mcp_server import graph_analysis

        repo, out = self._setup_repo(tmp_path)
        # Overwrite viz with empty
        (out / "p1_fingerprinting" / "visualizations.json").write_text("{}")
        result = graph_analysis(str(repo), str(out))
        assert isinstance(result, dict)
        assert result["parsedGraphs"] == []


# ── Integration: CLI ──────────────────────────────────────────────────────


class TestCLIGraphAnalysis:
    """Integration tests for the CLI graph-analysis subcommand."""

    def test_ga_alias_help(self):
        import sys
        from unittest.mock import patch as mpatch
        from audit_core.cli import main

        with mpatch.object(sys, "argv", ["audit-core", "ga", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0

    def test_graph_analysis_full_name_help(self):
        import sys
        from unittest.mock import patch as mpatch
        from audit_core.cli import main

        with mpatch.object(sys, "argv", ["audit-core", "graph-analysis", "--help"]):
            with pytest.raises(SystemExit) as exc:
                main()
            assert exc.value.code == 0
