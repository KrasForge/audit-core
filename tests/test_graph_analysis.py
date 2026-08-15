"""Tests for Phase 1.7.5 — Graph Analysis."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import (
    CallGraphFacts,
    GraphAnalysis,
    InheritanceGraphFacts,
    ReadOnlyReentrancyDirtyWindow,
    ReadOnlyReentrancyEntry,
)
from audit_core.phases.p1_fingerprinting.graph_analysis import (
    _collect_sol_files,
    _extract_brace_block,
    _parse_contract_functions,
    _scan_hook_inventory,
    _scan_read_only_reentrancy,
    _strip_comments,
    bfs_reachable,
    build_adjacency,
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
    parse_mermaid_flowchart,
    parse_mermaid_flowchart_file,
    parse_mermaid_sequence,
    run_graph_analysis,
    tarjan_scc,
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

# Unquoted node names, no contract qualifier
UNQUOTED_DOT = """\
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

    def test_unquoted_node_names(self):
        edges = parse_dot(UNQUOTED_DOT)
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


# ── TestParseMermaidFlowchart ─────────────────────────────────────────────

SOROBAN_FLOWCHART = """\
flowchart TD
    auth["auth"]
    layerzero_endpoint_v2["layerzero_endpoint_v2"]
    auth --> layerzero_endpoint_v2
    dvn["dvn"]
    dvn_fee_lib["dvn_fee_lib"]
    dvn --> dvn_fee_lib
    invoke_contract["invoke_contract (low-level)"]
    dvn --> invoke_contract
    send_uln["send_uln"]
    send_uln --> dvn
    executor["executor"]
    send_uln --> executor
"""


class TestParseMermaidFlowchart:
    def test_basic_edges(self):
        edges = parse_mermaid_flowchart(SOROBAN_FLOWCHART)
        assert ("auth", "layerzero_endpoint_v2") in edges
        assert ("dvn", "dvn_fee_lib") in edges
        assert ("dvn", "invoke_contract (low-level)") in edges
        assert ("send_uln", "dvn") in edges
        assert ("send_uln", "executor") in edges

    def test_edge_count(self):
        edges = parse_mermaid_flowchart(SOROBAN_FLOWCHART)
        assert len(edges) == 5

    def test_label_resolution(self):
        edges = parse_mermaid_flowchart(SOROBAN_FLOWCHART)
        # invoke_contract has a label with parentheses — should resolve
        targets = {tgt for _, tgt in edges}
        assert "invoke_contract (low-level)" in targets

    def test_bare_ids_without_labels(self):
        content = """\
flowchart TD
    A --> B
    B --> C
"""
        edges = parse_mermaid_flowchart(content)
        assert ("A", "B") in edges
        assert ("B", "C") in edges

    def test_labeled_edges(self):
        content = """\
flowchart LR
    A["Alpha"]
    B["Beta"]
    A -->|calls| B
"""
        edges = parse_mermaid_flowchart(content)
        assert ("Alpha", "Beta") in edges

    def test_empty(self):
        assert parse_mermaid_flowchart("") == []

    def test_file_reader(self, tmp_path):
        p = tmp_path / "call-graph.mmd"
        p.write_text(SOROBAN_FLOWCHART)
        edges = parse_mermaid_flowchart_file(p)
        assert len(edges) == 5

    def test_file_reader_non_flowchart(self, tmp_path):
        p = tmp_path / "sequence.mmd"
        p.write_text("sequenceDiagram\n    A->>B: call\n")
        assert parse_mermaid_flowchart_file(p) == []

    def test_file_reader_missing(self):
        assert parse_mermaid_flowchart_file(Path("/no/such/file.mmd")) == []

    def test_graph_keyword(self, tmp_path):
        """Old-style `graph TD` should also parse."""
        content = """\
graph TD
    X["ex"]
    Y["why"]
    X --> Y
"""
        p = tmp_path / "old.mmd"
        p.write_text(content)
        edges = parse_mermaid_flowchart_file(p)
        assert ("ex", "why") in edges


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

    def test_bare_node_with_contract_hint(self):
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

    def test_interface_cast_callee(self):
        # #927: an interface-cast callee must keep its method, not collapse to
        # the bare interface name (which is dotless → dropped downstream).
        norm, full = normalize_node("IERC20(token).transferFrom(address,uint256)")
        assert norm == "IERC20.transferFrom"
        assert full == "IERC20(token).transferFrom(address,uint256)"

    def test_interface_cast_no_args(self):
        norm, _ = normalize_node("IERC20(token).balanceOf")
        assert norm == "IERC20.balanceOf"

    def test_nested_arg_types_stripped(self):
        norm, _ = normalize_node("Vault.batch(uint256[],address)")
        assert norm == "Vault.batch"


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

    def test_deep_graph_no_recursion_error(self):
        # #929: a call chain / SCC deeper than the recursion limit must not
        # raise RecursionError (iterative Tarjan).
        adj = {str(i): [str(i + 1)] for i in range(3000)}
        adj["3000"] = ["0"]  # close into one giant SCC
        sccs = tarjan_scc(adj)
        assert len(sccs) == 1
        assert len(sccs[0]) == 3001


def test_centrality_deterministic_large_graph():
    # #928: sampled betweenness on a >500-node graph must be idempotent.
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        compute_centrality_scores,
    )
    adj = {str(i): [str((i + 1) % 600), str((i * 7) % 600)] for i in range(600)}
    assert compute_centrality_scores(adj) == compute_centrality_scores(adj)


def test_privilege_escalation_cyclic_supertraits_no_hang():
    # #930: cyclic supertrait edges must not infinite-recurse / crash.
    from audit_core.models import MermaidClassDiagram, TraitHierarchyFacts
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        detect_privilege_escalation_paths,
    )
    diagram = MermaidClassDiagram(
        traits=["A", "B"], structs=["S"], implEdges=[("S", "A")],
    )
    hierarchy = TraitHierarchyFacts(supertraits={"A": ["B"], "B": ["A"]})
    assert isinstance(
        detect_privilege_escalation_paths(diagram, hierarchy), list
    )


def test_cross_contract_paths_bounded_on_dense_graph():
    # #931: a dense within-contract subgraph must not enumerate exponentially —
    # the expansion cap makes this terminate promptly.
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        _find_cross_contract_paths,
    )
    nodes = [f"C.f{i}" for i in range(30)]
    adj = {n: [m for m in nodes if m != n] for n in nodes}
    results: list = []
    _find_cross_contract_paths(adj, nodes[0], set(), results, max_expansions=5000)
    assert isinstance(results, list)  # terminated (did not hang)


def test_build_adjacency_dedups_edges():
    # #938: duplicate (src, tgt) edges collapse (no double-counted fan-out).
    adj = build_adjacency([("a", "b"), ("a", "b"), ("a", "c")])
    assert adj["a"] == ["b", "c"]


def test_mermaid_compact_and_labeled_edges():
    # #940: compact `A-->B` and labeled `A -- t --> B` edges parse.
    assert ("A", "B") in parse_mermaid_flowchart("A-->B")
    assert ("A", "B") in parse_mermaid_flowchart("A -- text --> B")
    assert ("A", "B") in parse_mermaid_flowchart("A --> B")


def test_longest_path_dag_condenses_cycles():
    # #936: with a cycle present the critical-path depth comes from the SCC
    # condensation, not BFS shortest-depth (which was 0 for a cyclic graph).
    adj = {"0": ["1", "2"], "1": ["0"], "2": ["3"], "3": []}
    assert longest_path_dag(adj) >= 2


def test_fan_in_callers_are_direct_predecessors():
    # #939: callers = direct predecessors, so the list length matches fanIn (the
    # old reachability-based population diverged).
    from audit_core.models import CallGraphFacts, FanMetric, InheritanceGraphFacts
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        _FAN_IN_THRESHOLD,
    )
    tgt = "V.f"
    callers = [f"C.g{i}" for i in range(_FAN_IN_THRESHOLD + 1)]
    edges = [(c, tgt) for c in callers]
    cf = CallGraphFacts(
        fanMetrics=[FanMetric(function=tgt, fanIn=len(callers))]
    )
    xr = cross_reference(
        cf, InheritanceGraphFacts(), {}, {}, {}, {}, set(), call_edges=edges,
    )
    unp = [u for u in xr.unprotectedHighFanIn if u.function == tgt]
    assert unp
    assert sorted(unp[0].callers) == sorted(callers)
    assert len(unp[0].callers) == unp[0].fanIn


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
        # Rewritten: this asserted 0 for a fully cyclic graph, the very defect
        # of #3061. No node has in-degree 0, so the SCC condensation is a single
        # weightless node — the depth of the A→B→C chain inside it was thrown
        # away and the call graph read as having no depth at all. (#3061)
        adj = {"A": ["B"], "B": ["C"], "C": ["A"]}
        assert longest_path_dag(adj) == 2  # A→B→C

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

    def test_loops_ignores_cross_edges(self):
        # #934: an acyclic CFG with a BFS cross-edge must report loops == 0
        # (0->1, 0->2, 1->3, 3->2 is a DAG).
        facts = extract_cfg_facts(
            {"C.f": [("0", "1"), ("0", "2"), ("1", "3"), ("3", "2")]})
        assert facts[0].loops == 0

    def test_loops_counts_real_back_edge(self):
        # #934: a genuine cycle is one back-edge.
        facts = extract_cfg_facts({"C.f": [("0", "1"), ("1", "2"), ("2", "0")]})
        assert facts[0].loops == 1

    def test_cyclomatic_counts_disconnected_components(self):
        # #935: dead/disconnected blocks add components → CC = E - N + 2P uses
        # the real P, not a hardcoded 1 (which would give 0 here).
        facts = extract_cfg_facts({"C.f": [("0", "1"), ("2", "3")]})
        # E=2, N=4, P=2 → 2 - 4 + 2*2 = 2  (P=1 would be 0)
        assert facts[0].cyclomaticComplexity == 2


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


class TestRunGraphAnalysisMermaidCallGraph:
    """Orchestrator picks up Mermaid flowchart call graphs."""

    def test_mermaid_call_graph_parsed(self, tmp_path):
        p1 = tmp_path / "p1_fingerprinting"
        viz_dir = p1 / "visualizations"
        viz_dir.mkdir(parents=True)

        (viz_dir / "soroban-call-graph.mmd").write_text(SOROBAN_FLOWCHART)

        viz = {
            "callGraphs": [
                {"tool": "source-parse", "format": "mermaid",
                 "path": "soroban-call-graph.mmd"},
            ],
            "inheritanceGraphs": [],
            "sequenceDiagrams": [],
            "cfgs": [],
        }
        scope = {"target": {"contracts": ["dvn", "send_uln", "executor"]}}
        result = run_graph_analysis(
            viz, scope, {}, {}, {}, {},
            output_dir=p1,
        )
        assert isinstance(result, GraphAnalysis)
        assert len(result.callGraph.entryPoints) > 0
        assert len(result.callGraph.sinks) > 0
        assert result.callGraph.criticalPathDepth >= 2
        # Parsed graph tracked as callGraph
        cg_parsed = [g for g in result.parsedGraphs if g.graphType == "callGraph"]
        assert len(cg_parsed) == 1
        assert cg_parsed[0].edgeCount == 5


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
        import asyncio

        from audit_core.mcp_server import graph_analysis

        repo, out = self._setup_repo(tmp_path)
        result = asyncio.run(graph_analysis(str(repo), str(out)))
        assert isinstance(result, dict)
        assert "callGraph" in result
        assert "crossReferences" in result
        # File written
        ga_path = out / "p1_fingerprinting" / "graph-analysis.json"
        assert ga_path.exists()
        data = json.loads(ga_path.read_text())
        assert data["callGraph"]["entryPoints"]

    def test_mcp_tool_writes_markdown(self, tmp_path):
        import asyncio

        from audit_core.mcp_server import graph_analysis

        repo, out = self._setup_repo(tmp_path)
        asyncio.run(graph_analysis(str(repo), str(out)))
        md_path = out / "p1_fingerprinting" / "graph-analysis.md"
        assert md_path.exists()
        content = md_path.read_text()
        assert "Graph Analysis" in content

    def test_mcp_tool_empty_viz(self, tmp_path):
        import asyncio

        from audit_core.mcp_server import graph_analysis

        repo, out = self._setup_repo(tmp_path)
        # Overwrite viz with empty
        (out / "p1_fingerprinting" / "visualizations.json").write_text("{}")
        result = asyncio.run(graph_analysis(str(repo), str(out)))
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


# ── Read-Only Reentrancy Test Data ──────────────────────────────────────

# Classic ERC-4626 vault with read-only reentrancy surface
VAULT_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Vault {
    uint256 public totalAssets;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    function convertToAssets(uint256 shares) external view returns (uint256) {
        if (totalSupply == 0) return shares;
        return shares * totalAssets / totalSupply;
    }

    function convertToShares(uint256 assets) external view returns (uint256) {
        if (totalAssets == 0) return assets;
        return assets * totalSupply / totalAssets;
    }

    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        shares = assets * totalSupply / totalAssets;
        totalAssets += assets;
        // External call AFTER state is partially updated
        // totalSupply not yet updated = dirty window
        IERC20(asset).transferFrom(msg.sender, address(this), assets);
        totalSupply += shares;
        balanceOf[receiver] += shares;
    }

    function withdraw(uint256 assets, address receiver, address owner) external returns (uint256 shares) {
        shares = assets * totalSupply / totalAssets;
        totalAssets -= assets;
        // External call with totalSupply not yet decremented
        IERC20(asset).safeTransfer(receiver, assets);
        totalSupply -= shares;
        balanceOf[owner] -= shares;
    }
}
"""

# Contract with no reentrancy surface (all writes after call)
SAFE_CONTRACT_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Safe {
    uint256 public value;

    function setValue(uint256 v) external {
        value = v;
    }

    function getValue() external view returns (uint256) {
        return value;
    }
}
"""

# Contract with no view functions
NO_VIEW_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract NoView {
    uint256 internal counter;

    function increment() external {
        counter += 1;
        IERC20(token).transfer(msg.sender, counter);
    }
}
"""

# Contract with view function reading state but no mutating function
# that writes the same state AND makes external calls
VIEW_ONLY_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract ViewOnly {
    uint256 public totalSupply;
    uint256 public totalAssets;

    function previewDeposit(uint256 assets) public view returns (uint256) {
        return assets * totalSupply / totalAssets;
    }

    function doSomething() external {
        totalSupply += 1;
        totalAssets += 1;
    }
}
"""

# AMM pool with classic getReserves reentrancy
AMM_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Pool {
    uint256 public reserve0;
    uint256 public reserve1;
    uint256 public totalSupply;

    function getReserves() external view returns (uint256, uint256) {
        return (reserve0, reserve1);
    }

    function swap(uint256 amount0Out, uint256 amount1Out, address to) external {
        reserve0 -= amount0Out;
        // External call between reserve updates
        IERC20(token0).transfer(to, amount0Out);
        reserve1 += amount1Out;
    }
}
"""


# ── TestStripComments ─────────────────────────────────────────────────────


class TestStripComments:
    def test_single_line(self):
        text = "uint256 x = 1; // this is a comment\nuint256 y = 2;"
        result = _strip_comments(text)
        assert "this is a comment" not in result
        assert "uint256 y = 2;" in result

    def test_multi_line(self):
        text = "uint256 x = 1;\n/* block\ncomment */\nuint256 y = 2;"
        result = _strip_comments(text)
        assert "block" not in result
        assert "uint256 y = 2;" in result

    def test_preserves_code(self):
        text = "function foo() external view returns (uint256) { return x; }"
        assert _strip_comments(text) == text


# ── TestExtractBraceBlock ─────────────────────────────────────────────────


class TestExtractBraceBlock:
    def test_simple(self):
        text = "{ hello world }"
        assert _extract_brace_block(text, 0) == " hello world "

    def test_nested(self):
        text = "{ if (x) { y = 1; } z = 2; }"
        result = _extract_brace_block(text, 0)
        assert "if (x) { y = 1; }" in result
        assert "z = 2;" in result

    def test_unclosed(self):
        text = "{ hello"
        result = _extract_brace_block(text, 0)
        assert "hello" in result


# ── TestCollectSolFiles ───────────────────────────────────────────────────


class TestCollectSolFiles:
    def test_includes_source_files(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        files = _collect_sol_files(tmp_path)
        assert len(files) == 1
        assert files[0].name == "Vault.sol"

    def test_excludes_tests(self, tmp_path):
        src = tmp_path / "src"
        test = tmp_path / "test"
        src.mkdir()
        test.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        (test / "Vault.t.sol").write_text("contract Test {}")
        files = _collect_sol_files(tmp_path)
        assert len(files) == 1

    def test_excludes_lib(self, tmp_path):
        src = tmp_path / "src"
        lib = tmp_path / "lib"
        src.mkdir()
        lib.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        (lib / "Dep.sol").write_text("contract Dep {}")
        files = _collect_sol_files(tmp_path)
        assert len(files) == 1
        assert files[0].name == "Vault.sol"

    def test_excludes_test_prefix(self, tmp_path):
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        (src / "TestVault.sol").write_text("contract TestVault {}")
        files = _collect_sol_files(tmp_path)
        assert len(files) == 1
        assert files[0].name == "Vault.sol"

    def test_empty_repo(self, tmp_path):
        assert _collect_sol_files(tmp_path) == []


# ── TestParseContractFunctions ────────────────────────────────────────────


class TestParseContractFunctions:
    def test_identifies_view_functions(self):
        body = """\
    function convertToAssets(uint256 shares) external view returns (uint256) {
        return shares * totalAssets / totalSupply;
    }
"""
        state_vars = {"totalAssets", "totalSupply"}
        views, _ = _parse_contract_functions(body, state_vars)
        assert len(views) == 1
        assert views[0][0] == "convertToAssets"
        assert "totalAssets" in views[0][1]
        assert "totalSupply" in views[0][1]

    def test_identifies_mutating_functions_with_ext_calls(self):
        body = """\
    function withdraw(uint256 assets) external returns (uint256) {
        totalAssets -= assets;
        token.safeTransfer(msg.sender, assets);
        totalSupply -= shares;
    }
"""
        state_vars = {"totalAssets", "totalSupply"}
        _, mutating = _parse_contract_functions(body, state_vars)
        assert len(mutating) == 1
        name, before, after, ext_calls = mutating[0]
        assert name == "withdraw"
        assert "totalAssets" in before
        assert "totalSupply" in after
        assert len(ext_calls) == 1

    def test_pure_functions_detected_as_view(self):
        body = """\
    function compute(uint256 x) external pure returns (uint256) {
        return x * 2;
    }
"""
        # pure functions are detected, but they won't read state vars
        views, mutating = _parse_contract_functions(body, {"totalAssets"})
        # No state var references so not captured
        assert len(views) == 0
        assert len(mutating) == 0

    def test_private_view_not_captured(self):
        body = """\
    function _internal() internal view returns (uint256) {
        return totalAssets;
    }
"""
        views, _ = _parse_contract_functions(body, {"totalAssets"})
        assert len(views) == 0

    def test_no_external_calls(self):
        body = """\
    function update(uint256 val) external {
        totalAssets = val;
    }
"""
        _, mutating = _parse_contract_functions(body, {"totalAssets"})
        assert len(mutating) == 0

    def test_known_risky_view_method_no_state_reads(self):
        body = """\
    function totalAssets() external view returns (uint256) {
        return 42;
    }
"""
        views, _ = _parse_contract_functions(body, set())
        # totalAssets is in _KNOWN_RISKY_VIEW_METHODS so gets captured
        assert len(views) == 1
        assert views[0][0] == "totalAssets"


# ── TestScanReadOnlyReentrancy ────────────────────────────────────────────


class TestScanReadOnlyReentrancy:
    def _write_sol(self, tmp_path, filename, content):
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        (src / filename).write_text(content)

    def test_vault_reentrancy(self, tmp_path):
        """Classic ERC-4626 vault should flag convertToAssets and convertToShares."""
        self._write_sol(tmp_path, "Vault.sol", VAULT_SOL)
        results = _scan_read_only_reentrancy(tmp_path)
        assert len(results) > 0
        view_funcs = {r.viewFunction for r in results}
        assert any("convertToAssets" in v for v in view_funcs)

    def test_vault_dirty_window(self, tmp_path):
        """Verify dirty window correctly identifies modified slots."""
        self._write_sol(tmp_path, "Vault.sol", VAULT_SOL)
        results = _scan_read_only_reentrancy(tmp_path)
        # Find the convertToAssets entry paired with withdraw
        for r in results:
            if "convertToAssets" in r.viewFunction and "withdraw" in r.dirtyDuring.mutatingFunction:
                assert "totalAssets" in r.readsSlots or "totalSupply" in r.readsSlots
                assert r.risk in ("critical", "high")
                break
        else:
            pytest.fail("Expected convertToAssets + withdraw pairing not found")

    def test_safe_contract_no_findings(self, tmp_path):
        """Contract with no external calls in mutating functions → no findings."""
        self._write_sol(tmp_path, "Safe.sol", SAFE_CONTRACT_SOL)
        results = _scan_read_only_reentrancy(tmp_path)
        assert results == []

    def test_no_view_functions(self, tmp_path):
        """Contract with no public view/pure functions → no findings."""
        self._write_sol(tmp_path, "NoView.sol", NO_VIEW_SOL)
        results = _scan_read_only_reentrancy(tmp_path)
        assert results == []

    def test_view_only_no_ext_calls(self, tmp_path):
        """View function exists but mutating function has no ext calls → no findings."""
        self._write_sol(tmp_path, "ViewOnly.sol", VIEW_ONLY_SOL)
        results = _scan_read_only_reentrancy(tmp_path)
        assert results == []

    def test_amm_getreserves(self, tmp_path):
        """AMM pool with getReserves should be flagged during swap."""
        self._write_sol(tmp_path, "Pool.sol", AMM_SOL)
        results = _scan_read_only_reentrancy(tmp_path)
        assert len(results) > 0
        funcs = {r.viewFunction for r in results}
        assert any("getReserves" in f for f in funcs)

    def test_amm_dirty_window_details(self, tmp_path):
        """AMM swap should show reserve0 modified before call."""
        self._write_sol(tmp_path, "Pool.sol", AMM_SOL)
        results = _scan_read_only_reentrancy(tmp_path)
        for r in results:
            if "getReserves" in r.viewFunction and "swap" in r.dirtyDuring.mutatingFunction:
                # reserve0 written before the transfer call
                assert "reserve0" in r.dirtyDuring.slotsModifiedBeforeCall
                break
        else:
            pytest.fail("Expected getReserves + swap pairing not found")

    def test_empty_repo(self, tmp_path):
        """No .sol files → empty results."""
        results = _scan_read_only_reentrancy(tmp_path)
        assert results == []

    def test_risk_levels(self, tmp_path):
        """Critical risk when view reads slots dirty on both sides of ext call."""
        self._write_sol(tmp_path, "Vault.sol", VAULT_SOL)
        results = _scan_read_only_reentrancy(tmp_path)
        # At least one should be critical because of known risky view methods
        assert any(r.risk == "critical" for r in results)

    def test_multiple_files(self, tmp_path):
        """Multiple contracts across files."""
        self._write_sol(tmp_path, "Vault.sol", VAULT_SOL)
        self._write_sol(tmp_path, "Pool.sol", AMM_SOL)
        results = _scan_read_only_reentrancy(tmp_path)
        contracts = {r.viewFunction.split(".")[0] for r in results}
        assert "Vault" in contracts
        assert "Pool" in contracts

    def test_result_schema(self, tmp_path):
        """Each result entry has the correct structure."""
        self._write_sol(tmp_path, "Vault.sol", VAULT_SOL)
        results = _scan_read_only_reentrancy(tmp_path)
        assert len(results) > 0
        for r in results:
            assert isinstance(r, ReadOnlyReentrancyEntry)
            assert isinstance(r.dirtyDuring, ReadOnlyReentrancyDirtyWindow)
            assert r.viewFunction
            assert r.risk in ("critical", "high", "medium")
            assert r.note
            assert isinstance(r.readsSlots, list)
            assert r.dirtyDuring.mutatingFunction


# ── TestRunGraphAnalysisWithReentrancy ────────────────────────────────────


class TestRunGraphAnalysisWithReentrancy:
    """Integration tests for read-only reentrancy in run_graph_analysis."""

    def _setup(self, tmp_path):
        p1 = tmp_path / "p1_fingerprinting"
        viz_dir = p1 / "visualizations"
        viz_dir.mkdir(parents=True)

        # Minimal viz
        (viz_dir / "call-graph.dot").write_text(SURYA_DOT)
        viz = {
            "callGraphs": [
                {"tool": "surya", "format": "dot", "path": "call-graph.dot"},
            ],
        }
        scope = {"target": {"contracts": ["src/Vault.sol"]}}

        # Write a Solidity file in a "repo" directory
        repo = tmp_path / "repo"
        src = repo / "src"
        src.mkdir(parents=True)
        (src / "Vault.sol").write_text(VAULT_SOL)

        return repo, p1, viz, scope

    def test_with_repo(self, tmp_path):
        repo, p1, viz, scope = self._setup(tmp_path)
        result = run_graph_analysis(
            viz, scope, {}, {}, {}, {},
            repo=repo, output_dir=p1,
        )
        assert isinstance(result, GraphAnalysis)
        assert len(result.readOnlyReentrancy) > 0
        d = result.to_dict()
        assert "readOnlyReentrancy" in d
        assert len(d["readOnlyReentrancy"]) > 0

    def test_without_repo(self, tmp_path):
        """Without repo parameter, readOnlyReentrancy should be empty."""
        _, p1, viz, scope = self._setup(tmp_path)
        result = run_graph_analysis(
            viz, scope, {}, {}, {}, {},
            output_dir=p1,
        )
        assert result.readOnlyReentrancy == []

    def test_serialization_roundtrip(self, tmp_path):
        """to_dict() produces JSON-serializable output."""
        repo, p1, viz, scope = self._setup(tmp_path)
        result = run_graph_analysis(
            viz, scope, {}, {}, {}, {},
            repo=repo, output_dir=p1,
        )
        d = result.to_dict()
        serialized = json.dumps(d)
        parsed = json.loads(serialized)
        assert len(parsed["readOnlyReentrancy"]) == len(result.readOnlyReentrancy)
        entry = parsed["readOnlyReentrancy"][0]
        assert "viewFunction" in entry
        assert "dirtyDuring" in entry
        assert "mutatingFunction" in entry["dirtyDuring"]


class TestMCPGraphAnalysisReentrancy:
    """MCP tool integration for read-only reentrancy."""

    def _setup_repo(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        out = repo / "audit-output"
        p0 = out / "p0_scoping"
        p1 = out / "p1_fingerprinting"
        viz_dir = p1 / "visualizations"
        p0.mkdir(parents=True)
        p1.mkdir(parents=True)
        viz_dir.mkdir(parents=True)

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
        (viz_dir / "call-graph.dot").write_text(SURYA_DOT)

        # Write Solidity source
        src = repo / "src"
        src.mkdir(exist_ok=True)
        (src / "Vault.sol").write_text(VAULT_SOL)

        return repo, out

    def test_mcp_includes_reentrancy(self, tmp_path):
        import asyncio

        from audit_core.mcp_server import graph_analysis

        repo, out = self._setup_repo(tmp_path)
        result = asyncio.run(graph_analysis(str(repo), str(out)))
        assert "readOnlyReentrancy" in result
        assert len(result["readOnlyReentrancy"]) > 0

    def test_mcp_reentrancy_in_json(self, tmp_path):
        import asyncio

        from audit_core.mcp_server import graph_analysis

        repo, out = self._setup_repo(tmp_path)
        asyncio.run(graph_analysis(str(repo), str(out)))
        ga_path = out / "p1_fingerprinting" / "graph-analysis.json"
        data = json.loads(ga_path.read_text())
        assert "readOnlyReentrancy" in data
        assert len(data["readOnlyReentrancy"]) > 0


# ── Hook / Callback Inventory ──────────────────────────────────────────────


HOOK_VAULT_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

contract HookVault {
    using SafeERC20 for IERC20;

    uint256 public totalAssets;
    uint256 public totalShares;
    mapping(address => uint256) public balances;

    function withdraw(uint256 amount, address receiver) external {
        totalAssets -= amount;
        asset.safeTransfer(receiver, amount);
        totalShares -= amount;
    }

    function deposit(uint256 amount) external {
        totalAssets += amount;
        asset.safeTransferFrom(msg.sender, address(this), amount);
        totalShares += amount;
    }

    function emergencyCall(address target, bytes calldata data) external {
        target.call(data);
    }

    receive() external payable {
    }

    function convertToAssets(uint256 shares) external view returns (uint256) {
        return (shares * totalAssets) / totalShares;
    }
}
"""

HOOK_FLASH_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract FlashLender {
    uint256 public totalLiquidity;

    function flashLoan(address borrower, uint256 amount) external {
        totalLiquidity -= amount;
        IERC3156FlashBorrower(borrower).onFlashLoan(msg.sender, address(token), amount, 0, "");
        totalLiquidity += amount;
    }
}
"""

HOOK_DEX_SOL = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Pool {
    uint256 public reserve0;
    uint256 public reserve1;

    function swap(address recipient, bool zeroForOne, int256 amount) external {
        reserve0 += uint256(amount);
        IUniswapV3SwapCallback(msg.sender).uniswapV3SwapCallback(amount, 0, "");
        reserve1 -= uint256(amount);
    }
}
"""


class TestScanHookInventory:
    def _write_sol(self, tmp_path: Path, name: str, content: str) -> Path:
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        f = src / name
        f.write_text(content)
        return f

    def test_token_transfer_hooks(self, tmp_path):
        self._write_sol(tmp_path, "Vault.sol", HOOK_VAULT_SOL)
        results = _scan_hook_inventory(tmp_path, {})
        token_hooks = [r for r in results if r.hookType == "token-transfer"]
        assert len(token_hooks) >= 2  # safeTransfer + safeTransferFrom
        # Check dirty state detected
        withdraw_hooks = [h for h in token_hooks if "withdraw" in h.function]
        assert len(withdraw_hooks) >= 1
        assert "totalAssets" in withdraw_hooks[0].dirtyState

    def test_flash_loan_callback(self, tmp_path):
        self._write_sol(tmp_path, "Flash.sol", HOOK_FLASH_SOL)
        results = _scan_hook_inventory(tmp_path, {})
        flash_hooks = [r for r in results if r.hookType == "flash-loan"]
        assert len(flash_hooks) == 1
        assert "totalLiquidity" in flash_hooks[0].dirtyState
        assert flash_hooks[0].risk in ("critical", "high")

    def test_dex_callback(self, tmp_path):
        self._write_sol(tmp_path, "Pool.sol", HOOK_DEX_SOL)
        results = _scan_hook_inventory(tmp_path, {})
        dex_hooks = [r for r in results if r.hookType == "dex-callback"]
        assert len(dex_hooks) == 1
        assert "reserve0" in dex_hooks[0].dirtyState

    def test_low_level_call(self, tmp_path):
        self._write_sol(tmp_path, "Vault.sol", HOOK_VAULT_SOL)
        results = _scan_hook_inventory(tmp_path, {})
        low_hooks = [r for r in results if r.hookType == "low-level-call"]
        assert len(low_hooks) == 1
        assert "target" in low_hooks[0].note

    def test_fallback_receive(self, tmp_path):
        self._write_sol(tmp_path, "Vault.sol", HOOK_VAULT_SOL)
        results = _scan_hook_inventory(tmp_path, {})
        fb_hooks = [r for r in results if r.hookType == "fallback-receive"]
        assert len(fb_hooks) == 1
        assert fb_hooks[0].function == "receive()"
        assert fb_hooks[0].valueAtRisk is True

    def test_callback_reach_populated(self, tmp_path):
        self._write_sol(tmp_path, "Vault.sol", HOOK_VAULT_SOL)
        results = _scan_hook_inventory(tmp_path, {})
        assert len(results) > 0
        for entry in results:
            # callbackReach should list public/external functions
            assert isinstance(entry.callbackReach, list)

    def test_guard_detection(self, tmp_path):
        self._write_sol(tmp_path, "Guarded.sol", """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Guarded {
    uint256 public totalAssets;

    function withdraw(uint256 amount, address to) external nonReentrant {
        totalAssets -= amount;
        asset.safeTransfer(to, amount);
    }
}
""")
        results = _scan_hook_inventory(tmp_path, {})
        assert len(results) >= 1
        assert "nonReentrant" in results[0].guards
        assert results[0].risk in ("low", "medium")

    def test_no_sol_files(self, tmp_path):
        results = _scan_hook_inventory(tmp_path, {})
        assert results == []

    def test_skips_self_calls(self, tmp_path):
        self._write_sol(tmp_path, "Self.sol", """\
contract Self {
    function foo() external {
        this.safeTransfer(msg.sender, 100);
    }
}
""")
        results = _scan_hook_inventory(tmp_path, {})
        token_hooks = [r for r in results if r.hookType == "token-transfer"]
        assert len(token_hooks) == 0

    def test_deduplicates(self, tmp_path):
        self._write_sol(tmp_path, "Dedup.sol", """\
contract Dedup {
    function foo() external {
        asset.safeTransfer(to, 100);
        asset.safeTransfer(to, 200);
    }
}
""")
        results = _scan_hook_inventory(tmp_path, {})
        # Both calls are same type in same function — should not duplicate
        token_hooks = [r for r in results if r.hookType == "token-transfer"]
        # May have 1 or 2 depending on line-level dedup
        assert len(token_hooks) <= 2

    def test_risk_critical_when_dirty_and_no_guard(self, tmp_path):
        self._write_sol(tmp_path, "Flash.sol", HOOK_FLASH_SOL)
        results = _scan_hook_inventory(tmp_path, {})
        flash_hooks = [r for r in results if r.hookType == "flash-loan"]
        assert len(flash_hooks) == 1
        # No guard, dirty state, value at risk → critical
        assert flash_hooks[0].risk == "critical"

    def test_to_dict_roundtrip(self, tmp_path):
        self._write_sol(tmp_path, "Vault.sol", HOOK_VAULT_SOL)
        results = _scan_hook_inventory(tmp_path, {})
        # Wrap in GraphAnalysis and verify serialization
        ga = GraphAnalysis(hookInventory=results)
        d = ga.to_dict()
        j = json.dumps(d)
        loaded = json.loads(j)
        assert len(loaded["hookInventory"]) == len(results)
        assert all("hookType" in e for e in loaded["hookInventory"])


class TestHookInventoryIntegration:
    """Hook inventory via the full run_graph_analysis orchestrator."""

    def _setup(self, tmp_path):
        repo = tmp_path / "repo"
        repo.mkdir()
        out = repo / "audit-output"
        p1 = out / "p1_fingerprinting"
        viz_dir = p1 / "visualizations"
        p1.mkdir(parents=True)
        viz_dir.mkdir(parents=True)
        (viz_dir / "call-graph.dot").write_text(SURYA_DOT)

        src = repo / "src"
        src.mkdir(exist_ok=True)
        (src / "Vault.sol").write_text(HOOK_VAULT_SOL)

        viz = {
            "callGraphs": [{"tool": "surya", "format": "dot", "path": "call-graph.dot"}],
            "inheritanceGraphs": [], "sequenceDiagrams": [], "cfgs": [],
        }
        scope = {"target": {"contracts": ["src/Vault.sol"]}}
        return repo, p1, viz, scope

    def test_orchestrator_includes_hooks(self, tmp_path):
        repo, p1, viz, scope = self._setup(tmp_path)
        result = run_graph_analysis(
            viz, scope, {}, {}, {}, {},
            repo=repo, output_dir=p1,
        )
        assert len(result.hookInventory) > 0
        types = {h.hookType for h in result.hookInventory}
        assert "token-transfer" in types

    def test_hooks_in_json_output(self, tmp_path):
        repo, p1, viz, scope = self._setup(tmp_path)
        result = run_graph_analysis(
            viz, scope, {}, {}, {}, {},
            repo=repo, output_dir=p1,
        )
        d = result.to_dict()
        assert "hookInventory" in d
        assert len(d["hookInventory"]) > 0

    def test_mcp_includes_hooks(self, tmp_path):
        import asyncio

        from audit_core.mcp_server import graph_analysis

        repo, p1, viz, scope = self._setup(tmp_path)
        p0 = repo / "audit-output" / "p0_scoping"
        p0.mkdir(parents=True, exist_ok=True)
        (p0 / "scope.json").write_text(json.dumps(scope))
        (p1 / "visualizations.json").write_text(json.dumps(viz))
        (p1 / "fingerprint.json").write_text("{}")
        (p1 / "actors.json").write_text("{}")
        (p1 / "attack-surface.json").write_text("{}")
        (p1 / "value-flow.json").write_text("{}")

        result = asyncio.run(graph_analysis(str(repo), str(repo / "audit-output")))
        assert "hookInventory" in result
        assert len(result["hookInventory"]) > 0


# ── Issue #1775 regression tests ──────────────────────────────────────────


def test_extract_trait_hierarchy_cycle_no_hang():
    # HIGH: a supertrait cycle reachable from a root (parse_mermaid_class_diagram
    # does no cycle rejection) must not spin the "longer path wins" BFS forever.
    from audit_core.models import MermaidClassDiagram
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        extract_trait_hierarchy,
    )
    # supertraitEdges are (child, parent): A→Root, A→B, B→A (the A↔B cycle).
    diagram = MermaidClassDiagram(
        traits=["Root", "A", "B"],
        structs=[],
        implEdges=[],
        supertraitEdges=[("A", "Root"), ("A", "B"), ("B", "A")],
    )
    facts = extract_trait_hierarchy(diagram)  # must terminate
    assert set(facts.depth) == {"Root", "A", "B"}
    assert facts.depth["Root"] == 0
    # every depth stays bounded by the node count (cycle guard)
    assert all(d <= len(diagram.traits) for d in facts.depth.values())


def test_cfg_directory_path_no_crash(tmp_path):
    # MEDIUM: a CFG entry whose path exists but is a directory (or is
    # permission-denied) must no-op that file, not crash the whole phase.
    p1 = tmp_path / "p1_fingerprinting"
    viz_dir = p1 / "visualizations"
    viz_dir.mkdir(parents=True)
    (viz_dir / "weird.dot").mkdir()  # read_text() → IsADirectoryError (OSError)
    viz = {"cfgs": [{"tool": "x", "format": "dot", "path": "weird.dot"}]}
    result = run_graph_analysis(viz, {}, {}, {}, {}, {}, output_dir=p1)
    assert isinstance(result, GraphAnalysis)
    assert result.cfgFacts == []


def test_source_fallback_labels_external_calls(tmp_path):
    # LOW: the dead ternary labeled every fallback call intra-contract; an
    # undeclared callee must now be an External.* target so external-call /
    # cross-contract detection fires, while a declared call stays intra-contract.
    repo = tmp_path / "repo"
    src = repo / "src"
    src.mkdir(parents=True)
    (src / "Vault.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Vault {\n"
        "    function deposit() external {\n"
        "        _mint();\n"
        "        token.transfer(msg.sender, 1);\n"
        "        token.transfer(msg.sender, 1);\n"
        "    }\n"
        "    function _mint() internal {}\n"
        "}\n"
    )
    p1 = tmp_path / "out" / "p1_fingerprinting"
    p1.mkdir(parents=True)
    scope = {"inScope": ["src/Vault.sol"]}
    result = run_graph_analysis({}, scope, {}, {}, {}, {}, repo=repo, output_dir=p1)
    ext_targets = {e.toFunction for e in result.callGraph.externalCalls}
    # undeclared callee → External.transfer (surfaced as an external call)
    assert "External.transfer" in ext_targets
    # declared internal call stays intra-contract, not external
    assert "Vault._mint" not in ext_targets


def test_declaration_skip_word_boundary_keeps_state_writes():
    # LOW: writes to state vars whose names merely START with a type keyword
    # (intBalance, addressBook, uintTotal) must not be dropped as declarations.
    body = (
        "    function poke() external {\n"
        "        intBalance = 5;\n"
        "        addressBook = msg.sender;\n"
        "        uintTotal += 1;\n"
        "        token.transfer(msg.sender, 1);\n"
        "    }\n"
    )
    state_vars = {"intBalance", "addressBook", "uintTotal"}
    _, mutating = _parse_contract_functions(body, state_vars)
    assert len(mutating) == 1
    _name, before, _after, _ext = mutating[0]
    assert set(before) == {"intBalance", "addressBook", "uintTotal"}


def test_declaration_skip_still_skips_sized_types():
    # LOW: genuine typed local declarations (incl. sized types) are still
    # skipped — the \b fix keeps `uint256 x` / `bytes32 y` out of state writes.
    from audit_core.phases.p1_fingerprinting.graph_analysis import _dirty_state_at
    func_lines = [
        "uint256 total = 3;",       # declaration → skipped
        "intBalance = 4;",          # real write → kept
        "token.safeTransfer(a, 1);",
    ]
    dirty = _dirty_state_at(func_lines, 2, {"total", "intBalance"})
    assert dirty == ["intBalance"]


def test_taint_chain_is_a_real_path():
    # LOW: taintChain must be the actual sink→source path, not the interleaved
    # BFS visitation order (which mixed in unrelated decoy branch variables).
    from audit_core.models import DfgFact
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        _xref_dfg_value_flow,
    )
    facts = [
        DfgFact(contract="V", function="f", variable="amount", dependsOn=["x", "y"]),
        DfgFact(contract="V", function="f", variable="x", dependsOn=["msg.sender"]),
        DfgFact(contract="V", function="f", variable="y", dependsOn=["z"]),
        DfgFact(contract="V", function="f", variable="z", dependsOn=["blockhash"]),
    ]
    flows = _xref_dfg_value_flow(facts, {})
    tv = [t for t in flows if t.taintSource == "msg.sender"]
    assert len(tv) == 1
    assert tv[0].taintChain == ["amount", "x", "msg.sender"]
    # decoy branch (y, z) must not leak into this chain
    assert "y" not in tv[0].taintChain
    assert "z" not in tv[0].taintChain


def test_label_matches_empty_label_no_match():
    # LOW: an empty label/candidate previously matched everything via
    # endswith("") — it must now short-circuit to no-match.
    from audit_core.phases.p1_fingerprinting.graph_analysis import _label_matches
    assert _label_matches("", {"Vault", "Pool"}) is False
    assert _label_matches("Vault", {""}) is False
    assert _label_matches("Vault", {"Vault"}) is True


def test_extract_scope_contracts_strips_sol_suffix():
    # LOW: slash-less entries kept their ".sol", never matching _contract_of.
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        _extract_scope_contracts,
    )
    contracts = _extract_scope_contracts(
        {"inScope": ["Vault.sol", "src/Token.sol", "Bare"]}
    )
    assert contracts == {"Vault", "Token", "Bare"}


def test_parse_dot_chained_edges():
    # LOW: `A -> B -> C` must yield both hops (non-overlapping findall dropped
    # every edge after the first).
    assert set(parse_dot("A -> B -> C")) == {("A", "B"), ("B", "C")}
    assert set(parse_dot('"A" -> "B" -> "C"')) == {("A", "B"), ("B", "C")}
    edges = parse_dot("digraph { X -> Y -> Z }")
    assert ("X", "Y") in edges
    assert ("Y", "Z") in edges


def test_strip_comments_preserves_string_literals():
    # LOW note: `//` and `/* */` inside a string literal must NOT be stripped.
    result = _strip_comments('string url = "http://example.com"; // real comment')
    assert "http://example.com" in result
    assert "real comment" not in result
    assert "/* keep */" in _strip_comments('string s = "a /* keep */ b";')


def test_parse_dot_no_phantom_edge_from_quoted_arrow():
    """Regression (#1775 re-review): a `->` inside a quoted label must not yield a
    phantom edge, while real chained edges still parse."""
    from audit_core.phases.p1_fingerprinting.graph_analysis import parse_dot
    assert parse_dot('"send -> recv"') == []
    assert parse_dot('n1 [label="foo -> bar"]') == []
    assert parse_dot("A -> B -> C") == [("A", "B"), ("B", "C")]


def test_longest_path_mutual_recursion_has_nonzero_depth():
    # A mutually recursive pair (`a→b`, `b→a` — a proxy/implementation pair, or
    # two contracts calling back into each other) condensed to one weightless
    # SCC node, so criticalPathDepth came back 0 and the protocol read as having
    # no call chain at all. (#3061)
    assert longest_path_dag(build_adjacency([("a", "b"), ("b", "a")])) == 1


def test_longest_path_counts_chain_through_a_cycle():
    # `a→b, b→a, b→c, c→d` reported 2 because the a/b cycle collapsed to a
    # point; the longest chain a→b→c→d is 3, and understating call depth
    # understates how deep an auditor has to trace a value flow. (#3061)
    adj = build_adjacency([("a", "b"), ("b", "a"), ("b", "c"), ("c", "d")])
    assert longest_path_dag(adj) == 3


def test_longest_path_acyclic_still_exact():
    # The SCC-weighting for #3061 must not perturb the acyclic path, which is an
    # exact longest-simple-path. (#3061)
    assert longest_path_dag({"A": ["B"], "B": ["C"], "C": ["D"], "D": []}) == 3
    assert longest_path_dag({"A": ["B", "C"], "B": ["D"], "C": [], "D": []}) == 2
    assert longest_path_dag({"A": []}) == 0
    assert longest_path_dag({}) == 0


def test_msg_sender_check_is_not_a_reentrancy_guard(tmp_path):
    # `require(msg.sender == borrower)` was appended to `guards`, so `_hook_risk`
    # took its guarded branch and a dirty-state token transfer came back
    # "medium" instead of "critical" — a real reentrancy window hidden behind an
    # access-control check that stops nobody from re-entering. (#3062)
    src = tmp_path / "src"
    src.mkdir()
    (src / "Lend.sol").write_text("""\
pragma solidity ^0.8.0;

contract Lend {
    mapping(address => uint256) public debt;
    address public borrower;

    function repay(uint256 a) external {
        require(msg.sender == borrower);
        debt[msg.sender] -= a;
        token.safeTransfer(borrower, a);
    }
}
""")
    hooks = [
        h for h in _scan_hook_inventory(tmp_path, {})
        if h.hookType == "token-transfer"
    ]
    assert len(hooks) == 1
    assert hooks[0].guards == []
    assert hooks[0].risk == "critical"
    # The caller check is still reported — as access control, not protection.
    assert "msg.sender check" in hooks[0].note
    assert "not a reentrancy guard" in hooks[0].note


def test_real_reentrancy_guards_still_downgrade_risk(tmp_path):
    # Splitting caller checks out of `guards` (#3062) must not stop a genuine
    # `nonReentrant` from being credited.
    src = tmp_path / "src"
    src.mkdir()
    (src / "Guarded.sol").write_text("""\
pragma solidity ^0.8.0;

contract Guarded {
    uint256 public totalAssets;

    function withdraw(uint256 amount, address to) external nonReentrant {
        require(msg.sender == owner);
        totalAssets -= amount;
        asset.safeTransfer(to, amount);
    }
}
""")
    hooks = [
        h for h in _scan_hook_inventory(tmp_path, {})
        if h.hookType == "token-transfer"
    ]
    assert len(hooks) == 1
    assert hooks[0].guards == ["nonReentrant"]
    assert hooks[0].risk in ("low", "medium")


def test_detect_guards_drops_unused_contract_body_arg():
    # `_detect_guards` took a `contract_body` it never read; the caller check now
    # lives in `_detect_access_control`, which `_hook_risk` never sees. (#3062)
    from audit_core.phases.p1_fingerprinting.graph_analysis import (
        _detect_access_control,
        _detect_guards,
    )
    body = "require(msg.sender == borrower);\ndebt -= a;"
    assert _detect_guards(body, "external") == []
    assert _detect_access_control(body) == ["msg.sender check"]
    assert _detect_guards("", "external nonReentrant") == ["nonReentrant"]


def test_no_dead_guard_and_source_dir_constants():
    # `_RE_GUARD`, `_SOURCE_DIRS` and `_MERMAID_CLASS_ANNOTATION` were defined
    # and never read. `_RE_GUARD` in particular read as the intended guard
    # detector, so a maintainer extending it would see no behaviour change while
    # the live `_detect_guards` drifted away from it. (#3245)
    from audit_core.phases.p1_fingerprinting import graph_analysis as ga
    for name in ("_RE_GUARD", "_SOURCE_DIRS", "_MERMAID_CLASS_ANNOTATION"):
        assert not hasattr(ga, name), f"{name} is dead code — see #3245"


# ── Scope filtering of the source-level scans ─────────────────────────────


_SCOPED_SOL = """
pragma solidity ^0.8.0;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

interface IReceiver {
    function onERC721Received(address from) external returns (bytes4);
}

contract Vault {
    uint256 public totalShares;
    IERC20 public token;

    function pricePerShare() external view returns (uint256) {
        return totalShares;
    }

    function withdrawAll(address to) external {
        totalShares -= 1;
        token.transfer(to, 1);
        IReceiver(to).onERC721Received(msg.sender);
        totalShares -= 2;
    }
}
"""


def _scoped_repo(tmp_path: Path) -> Path:
    """An in-scope contract, a duplicate of it, and an out-of-scope contract."""
    (tmp_path / "contracts").mkdir()
    (tmp_path / "audits" / "prior").mkdir(parents=True)
    (tmp_path / "contracts" / "InScope.sol").write_text(_SCOPED_SOL)
    # Byte-identical copy shipped alongside a prior audit's report.
    (tmp_path / "audits" / "prior" / "InScope.sol").write_text(_SCOPED_SOL)
    (tmp_path / "contracts" / "OutOfScope.sol").write_text(
        _SCOPED_SOL.replace("contract Vault", "contract OutVault")
    )
    return tmp_path


_SCOPE = {
    "inScope": ["contracts/InScope.sol"],
    "outOfScope": ["audits/", "contracts/OutOfScope.sol"],
}


def test_graph_analysis_source_scans_honour_scope(tmp_path):
    """graph_analysis must reach the same verdict as the standalone detector.

    Both source-level scans ran repo-wide with no scope filter while their
    standalone p1 entry points applied one, so the same detector reported 4
    read-only-reentrancy findings in `read-only-reentrancy.json` and 10 in
    `graph-analysis.json` — the extra rows being out-of-scope contracts and
    byte-identical duplicates of files already counted, which then propagated
    into p2 and p3. (#3721)
    """
    from audit_core.phases.p1_fingerprinting.composability_detectors import (
        run_read_only_reentrancy_scan,
    )

    repo = _scoped_repo(tmp_path)

    standalone = run_read_only_reentrancy_scan(repo, _SCOPE)["readOnlyReentrancy"]
    assert {e["sourceFile"] for e in standalone} == {"contracts/InScope.sol"}

    result = run_graph_analysis({}, _SCOPE, {}, {}, {}, {}, repo=repo)
    assert {e.sourceFile for e in result.readOnlyReentrancy} == {
        "contracts/InScope.sol"
    }
    assert len(result.readOnlyReentrancy) == len(standalone)
    assert {e.file for e in result.hookInventory} == {"contracts/InScope.sol"}


def test_source_scans_unfiltered_without_scope(tmp_path):
    """No declared scope still admits every contract. (#3721)"""
    repo = _scoped_repo(tmp_path)

    assert {e.sourceFile for e in _scan_read_only_reentrancy(repo)} == {
        "contracts/InScope.sol",
        "contracts/OutOfScope.sol",
        "audits/prior/InScope.sol",
    }
    assert {e.file for e in _scan_hook_inventory(repo, {}, {})} == {
        "contracts/InScope.sol",
        "contracts/OutOfScope.sol",
        "audits/prior/InScope.sol",
    }
