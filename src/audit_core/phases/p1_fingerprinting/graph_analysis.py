"""
Phase 1.7.5 — Graph Analysis

Parses DOT / Mermaid graph artifacts produced by Phases 1.7.1–1.7.4,
extracts security-relevant structural facts, and cross-references them
against existing pipeline artifacts.

→ produces ``graph-analysis.json``
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from audit_core.models import (
    CallbackPattern,
    CallGraphEntryPoint,
    CallGraphFacts,
    CallGraphSink,
    CfgFact,
    ContractReachability,
    CrossContractChain,
    CrossReferences,
    CrossReferenceSummary,
    Cycle,
    DiamondPattern,
    DiamondUpgradeRisk,
    EntryPointCoverage,
    EntryPointGap,
    ExternalCallTrust,
    FanMetric,
    GraphAnalysis,
    GraphExternalCall,
    InheritanceGraphFacts,
    InteractionChain,
    MultiParentEntry,
    OverrideDepthEntry,
    ParsedGraphMeta,
    ReachabilityEntry,
    SequenceCall,
    SequenceDiagramFacts,
    StaleEntry,
    UnprotectedHighFanIn,
    ValueCycle,
)
from audit_core.runner import log, save_raw

PHASE = "1.7.5"

_FAN_IN_THRESHOLD = 5
_FAN_OUT_THRESHOLD = 5


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── DOT parsing ────────────────────────────────────────────────────────────


def parse_dot(content: str) -> list[tuple[str, str]]:
    """Extract ``(source, target)`` edge tuples from DOT content."""
    edges: list[tuple[str, str]] = []
    # Quoted nodes: "A" -> "B"
    edges.extend(re.findall(r'"([^"]+)"\s*->\s*"([^"]+)"', content))
    # Unquoted nodes: A -> B  (but not inside quotes)
    for src, tgt in re.findall(
        r'(?<!")\b([\w][\w.]*)\s*->\s*([\w][\w.]*)(?!")', content
    ):
        if (src, tgt) not in edges:
            edges.append((src, tgt))
    return edges


def parse_dot_blocks(content: str) -> dict[str, list[tuple[str, str]]]:
    """Split multi-digraph DOT content into named blocks and parse each."""
    blocks: dict[str, list[tuple[str, str]]] = {}
    # Match each digraph block
    pattern = re.compile(
        r'digraph\s+"?([^"{\s]*)"?\s*\{', re.IGNORECASE
    )
    positions = [(m.group(1) or "", m.end()) for m in pattern.finditer(content)]
    if not positions:
        # Single unnamed block or no digraph header
        edges = parse_dot(content)
        if edges:
            blocks[""] = edges
        return blocks

    for i, (name, start) in enumerate(positions):
        # Find the matching closing brace
        depth = 1
        pos = start
        while pos < len(content) and depth > 0:
            if content[pos] == "{":
                depth += 1
            elif content[pos] == "}":
                depth -= 1
            pos += 1
        block_content = content[start:pos]
        edges = parse_dot(block_content)
        # Deduplicate block names with a suffix
        key = name
        if key in blocks:
            key = f"{name}_{i}"
        blocks[key] = edges
    return blocks


def parse_dot_file(path: Path) -> list[tuple[str, str]]:
    """Read a DOT file and return all edges. Returns empty on error."""
    try:
        content = path.read_text(errors="replace")
    except OSError:
        return []
    return parse_dot(content)


def normalize_node(raw: str, contract_hint: str = "") -> tuple[str, str]:
    """Normalize a DOT node name to ``(Contract.function, fullSignature)``.

    Returns ``(normalized, full_signature)`` where *normalized* strips
    parameter lists and *full_signature* preserves them.
    """
    full = raw.strip()
    # Strip parameter list for the normalized form
    normalized = re.sub(r"\(.*\)$", "", full)
    # If bare function name (no dot), prepend contract hint
    if "." not in normalized and contract_hint:
        normalized = f"{contract_hint}.{normalized}"
    return normalized, full


# ── Mermaid parsing ────────────────────────────────────────────────────────

_MERMAID_PARTICIPANT = re.compile(
    r"^\s*participant\s+(\S+)\s+as\s+(.+)$", re.MULTILINE
)
_MERMAID_ARROW = re.compile(
    r"^\s*(\S+?)\s*(->>[\+\-]?|-->>[\+\-]?)\s*(\S+?)\s*:\s*(.*)$",
    re.MULTILINE,
)


def parse_mermaid_sequence(
    content: str,
) -> list[tuple[str, str, str, bool]]:
    """Parse Mermaid sequence diagram into
    ``(sender, receiver, call, is_return)`` tuples.
    """
    # Resolve participant aliases
    aliases: dict[str, str] = {}
    for m in _MERMAID_PARTICIPANT.finditer(content):
        aliases[m.group(1)] = m.group(2).strip()

    results: list[tuple[str, str, str, bool]] = []
    for m in _MERMAID_ARROW.finditer(content):
        sender = aliases.get(m.group(1), m.group(1))
        arrow = m.group(2)
        receiver = aliases.get(m.group(3), m.group(3))
        call = m.group(4).strip()
        is_return = arrow.startswith("--")
        results.append((sender, receiver, call, is_return))
    return results


def parse_mermaid_file(
    path: Path,
) -> list[tuple[str, str, str, bool]]:
    """Read a Mermaid file and parse it. Returns empty on error."""
    try:
        content = path.read_text(errors="replace")
    except OSError:
        return []
    return parse_mermaid_sequence(content)


# ── Graph algorithms ───────────────────────────────────────────────────────


def build_adjacency(
    edges: list[tuple[str, str]],
) -> dict[str, list[str]]:
    """Build an adjacency list from edge tuples."""
    adj: dict[str, list[str]] = defaultdict(list)
    for src, tgt in edges:
        adj[src].append(tgt)
        if tgt not in adj:
            adj[tgt]  # ensure target exists as key
    # Convert defaultdict to plain dict for predictable behavior
    return dict(adj)


def find_entry_points(adj: dict[str, list[str]]) -> list[str]:
    """Nodes with in-degree 0 (never appear as a target)."""
    all_targets: set[str] = set()
    for targets in adj.values():
        all_targets.update(targets)
    return sorted(n for n in adj if n not in all_targets)


def find_sinks(adj: dict[str, list[str]]) -> list[str]:
    """Nodes with out-degree 0 (call nothing)."""
    return sorted(n for n in adj if not adj[n])


def compute_degrees(
    adj: dict[str, list[str]],
) -> dict[str, tuple[int, int]]:
    """Return ``{node: (fan_in, fan_out)}`` for all nodes."""
    in_deg: dict[str, int] = defaultdict(int)
    out_deg: dict[str, int] = defaultdict(int)
    for src, targets in adj.items():
        out_deg[src] = len(targets)
        if src not in in_deg:
            in_deg[src] = 0
        for tgt in targets:
            in_deg[tgt] += 1
            if tgt not in out_deg:
                out_deg[tgt] = 0
    all_nodes = set(in_deg) | set(out_deg)
    return {n: (in_deg.get(n, 0), out_deg.get(n, 0)) for n in all_nodes}


def tarjan_scc(adj: dict[str, list[str]]) -> list[list[str]]:
    """Tarjan's SCC algorithm. Returns SCCs with >1 node or self-loops."""
    index_counter = [0]
    stack: list[str] = []
    lowlink: dict[str, int] = {}
    index: dict[str, int] = {}
    on_stack: dict[str, bool] = {}
    sccs: list[list[str]] = []

    def strongconnect(v: str) -> None:
        index[v] = index_counter[0]
        lowlink[v] = index_counter[0]
        index_counter[0] += 1
        stack.append(v)
        on_stack[v] = True

        for w in adj.get(v, []):
            if w not in index:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif on_stack.get(w, False):
                lowlink[v] = min(lowlink[v], index[w])

        if lowlink[v] == index[v]:
            scc: list[str] = []
            while True:
                w = stack.pop()
                on_stack[w] = False
                scc.append(w)
                if w == v:
                    break
            # Keep SCCs with >1 node or self-loops
            if len(scc) > 1 or (len(scc) == 1 and scc[0] in adj.get(scc[0], [])):
                sccs.append(sorted(scc))

    for v in sorted(adj):
        if v not in index:
            strongconnect(v)
    return sccs


def bfs_reachable(
    adj: dict[str, list[str]], start: str
) -> tuple[set[str], int]:
    """BFS from *start*. Returns ``(reachable_set, max_depth)``."""
    visited: set[str] = set()
    queue: list[tuple[str, int]] = [(start, 0)]
    visited.add(start)
    max_depth = 0
    while queue:
        node, depth = queue.pop(0)
        if depth > max_depth:
            max_depth = depth
        for neighbor in adj.get(node, []):
            if neighbor not in visited:
                visited.add(neighbor)
                queue.append((neighbor, depth + 1))
    visited.discard(start)  # don't include the start itself
    return visited, max_depth


def longest_path_dag(adj: dict[str, list[str]]) -> int:
    """Longest path in a DAG via topological sort + DP.

    Falls back to max BFS depth from entry points if cycles exist.
    """
    # Kahn's topological sort
    in_deg: dict[str, int] = defaultdict(int)
    for targets in adj.values():
        for t in targets:
            in_deg[t] += 1
    for n in adj:
        if n not in in_deg:
            in_deg[n] = 0

    queue = [n for n in adj if in_deg[n] == 0]
    order: list[str] = []
    while queue:
        node = queue.pop(0)
        order.append(node)
        for neighbor in adj.get(node, []):
            in_deg[neighbor] -= 1
            if in_deg[neighbor] == 0:
                queue.append(neighbor)

    if len(order) != len(adj):
        # Cycles present — fall back to BFS from entry points
        entries = find_entry_points(adj)
        if not entries:
            return 0
        return max(bfs_reachable(adj, e)[1] for e in entries)

    # DP longest path
    dist: dict[str, int] = dict.fromkeys(order, 0)
    for n in order:
        for neighbor in adj.get(n, []):
            if dist[neighbor] < dist[n] + 1:
                dist[neighbor] = dist[n] + 1
    return max(dist.values()) if dist else 0


def find_diamonds(
    adj: dict[str, list[str]],
) -> list[tuple[str, str, list[list[str]]]]:
    """Find diamond inheritance patterns in a parent→child DAG.

    Returns ``[(descendant, sharedAncestor, [path1, path2, ...])]``.
    """
    # Build reverse (child → parents) mapping
    children_of: dict[str, list[str]] = defaultdict(list)
    for parent, kids in adj.items():
        for kid in kids:
            children_of[kid].append(parent)

    diamonds: list[tuple[str, str, list[list[str]]]] = []
    # For each node with multiple parents, trace ancestors
    for node in sorted(adj):
        parents = children_of.get(node, [])
        if len(parents) < 2:
            continue
        # BFS upward from each parent to collect ancestor paths
        parent_ancestors: dict[str, dict[str, list[list[str]]]] = {}
        for p in parents:
            # Collect all ancestors reachable from this parent
            ancestors: dict[str, list[list[str]]] = {}
            queue: list[tuple[str, list[str]]] = [(p, [node, p])]
            visited: set[str] = {p}
            ancestors[p] = [[node, p]]
            while queue:
                current, path = queue.pop(0)
                for grandparent in children_of.get(current, []):
                    new_path = path + [grandparent]
                    if grandparent not in ancestors:
                        ancestors[grandparent] = []
                    ancestors[grandparent].append(new_path)
                    if grandparent not in visited:
                        visited.add(grandparent)
                        queue.append((grandparent, new_path))
            parent_ancestors[p] = ancestors

        # Find shared ancestors across different parent branches
        seen_ancestors: set[str] = set()
        for i, p1 in enumerate(parents):
            for p2 in parents[i + 1 :]:
                shared = set(parent_ancestors[p1]) & set(parent_ancestors[p2])
                for ancestor in sorted(shared):
                    if ancestor in seen_ancestors:
                        continue
                    seen_ancestors.add(ancestor)
                    paths = (
                        parent_ancestors[p1][ancestor]
                        + parent_ancestors[p2][ancestor]
                    )
                    diamonds.append((node, ancestor, paths))
    return diamonds


def cyclomatic_complexity(edges: int, nodes: int, components: int = 1) -> int:
    """McCabe cyclomatic complexity: ``M = E - N + 2P``."""
    return edges - nodes + 2 * components


# ── Fact extraction ────────────────────────────────────────────────────────


def _contract_of(func: str) -> str:
    """Extract contract name from ``Contract.function``."""
    return func.split(".")[0] if "." in func else ""


def extract_call_graph_facts(
    call_edges: list[tuple[str, str]],
    scope_contracts: set[str],
) -> CallGraphFacts:
    """Derive all call-graph structural facts from parsed edges."""
    if not call_edges:
        return CallGraphFacts()

    # Normalize edges
    norm_edges: list[tuple[str, str]] = []
    for src, tgt in call_edges:
        ns, _ = normalize_node(src)
        nt, _ = normalize_node(tgt)
        norm_edges.append((ns, nt))

    adj = build_adjacency(norm_edges)

    # Entry points & sinks
    entry_names = find_entry_points(adj)
    sink_names = find_sinks(adj)

    # Reachability from each entry point
    reachability: list[ReachabilityEntry] = []
    entry_points: list[CallGraphEntryPoint] = []
    for ep in entry_names:
        reachable, depth = bfs_reachable(adj, ep)
        entry_points.append(CallGraphEntryPoint(
            function=ep,
            contract=_contract_of(ep),
            reachableCount=len(reachable),
            maxDepth=depth,
        ))
        reachability.append(ReachabilityEntry(
            entryPoint=ep,
            reachable=sorted(reachable),
            depth=depth,
        ))

    sinks = [CallGraphSink(function=s, contract=_contract_of(s)) for s in sink_names]

    # External calls
    scope_lower = {c.lower() for c in scope_contracts}
    external_calls: list[GraphExternalCall] = []
    for src, tgt in norm_edges:
        tgt_contract = _contract_of(tgt).lower()
        if tgt_contract and tgt_contract not in scope_lower:
            external_calls.append(GraphExternalCall(
                fromFunction=src,
                toFunction=tgt,
                callType="external",
                trustLevel="unknown",
            ))

    # Fan metrics
    degrees = compute_degrees(adj)
    fan_metrics: list[FanMetric] = []
    for func, (fi, fo) in sorted(degrees.items()):
        classification = ""
        if fi >= _FAN_IN_THRESHOLD:
            classification = "high-fan-in"
        if fo >= _FAN_OUT_THRESHOLD:
            classification = (
                "high-fan-in-out" if classification else "high-fan-out"
            )
        fan_metrics.append(FanMetric(
            function=func, fanIn=fi, fanOut=fo, classification=classification,
        ))

    # Cycles
    sccs = tarjan_scc(adj)
    ext_targets = {e.toFunction for e in external_calls}
    cycles: list[Cycle] = []
    for scc in sccs:
        scc_set = set(scc)
        involves_external = bool(scc_set & ext_targets)
        cycles.append(Cycle(
            nodes=scc,
            involvesExternalCall=involves_external,
        ))

    # Cross-contract chains
    cross_chains: list[CrossContractChain] = []
    for ep in entry_names:
        _find_cross_contract_paths(adj, ep, scope_contracts, cross_chains)

    # Critical path depth
    crit_depth = longest_path_dag(adj)

    return CallGraphFacts(
        entryPoints=entry_points,
        sinks=sinks,
        externalCalls=external_calls,
        fanMetrics=fan_metrics,
        cycles=cycles,
        reachability=reachability,
        crossContractChains=cross_chains,
        criticalPathDepth=crit_depth,
    )


def _find_cross_contract_paths(
    adj: dict[str, list[str]],
    start: str,
    scope_contracts: set[str],
    results: list[CrossContractChain],
    *,
    max_depth: int = 20,
) -> None:
    """DFS to find paths crossing ≥2 contract boundaries."""
    start_contract = _contract_of(start)
    stack: list[tuple[str, list[str], list[str], set[str]]] = [
        (start, [start], [start_contract] if start_contract else [], {start})
    ]
    while stack:
        node, path, contracts, visited = stack.pop()
        if len(path) > max_depth:
            continue
        for neighbor in adj.get(node, []):
            if neighbor in visited:
                continue
            nc = _contract_of(neighbor)
            new_contracts = list(contracts)
            if nc and (not new_contracts or nc != new_contracts[-1]):
                new_contracts.append(nc)
            new_path = path + [neighbor]
            boundary_count = len(set(new_contracts)) - 1
            if boundary_count >= 2:
                results.append(CrossContractChain(
                    path=new_path,
                    contractsCrossed=list(dict.fromkeys(new_contracts)),
                    boundaryCount=boundary_count,
                    hasCallback=False,
                ))
                # Don't recurse deeper on this path — already found
                continue
            stack.append(
                (neighbor, new_path, new_contracts, visited | {neighbor})
            )


def extract_inheritance_facts(
    inheritance_edges: list[tuple[str, str]],
) -> InheritanceGraphFacts:
    """Derive inheritance structural facts from parent→child edges."""
    if not inheritance_edges:
        return InheritanceGraphFacts()

    adj = build_adjacency(inheritance_edges)

    # Root/leaf
    roots = find_entry_points(adj)  # in-degree 0 = base contracts
    leaves = find_sinks(adj)  # out-degree 0 = deployable

    # Diamonds
    raw_diamonds = find_diamonds(adj)
    diamond_patterns = [
        DiamondPattern(descendant=desc, sharedAncestor=anc, paths=paths)
        for desc, anc, paths in raw_diamonds
    ]

    # Multi-parent: nodes with >1 parent
    parents_of: dict[str, list[str]] = defaultdict(list)
    for parent, children in adj.items():
        for child in children:
            parents_of[child].append(parent)

    multi_parent: list[MultiParentEntry] = []
    for contract, parents in sorted(parents_of.items()):
        if len(parents) > 1:
            # Heuristic: names starting with "I" and all-caps are interfaces
            non_iface = [
                p for p in parents
                if not (p.startswith("I") and len(p) > 1 and p[1].isupper())
            ]
            multi_parent.append(MultiParentEntry(
                contract=contract,
                parents=sorted(parents),
                nonInterfaceParentCount=len(non_iface),
            ))

    # Override depth: count how many contracts in the chain define each
    # leaf's lineage (simplified — depth of inheritance path)
    override_depth: list[OverrideDepthEntry] = []
    for leaf in leaves:
        # Walk upward collecting ancestors
        ancestors: list[str] = []
        queue = [leaf]
        visited: set[str] = set()
        while queue:
            n = queue.pop(0)
            if n in visited:
                continue
            visited.add(n)
            ancestors.append(n)
            queue.extend(parents_of.get(n, []))
        if len(ancestors) > 1:
            override_depth.append(OverrideDepthEntry(
                function=leaf,
                contracts=ancestors,
                depth=len(ancestors) - 1,
            ))

    return InheritanceGraphFacts(
        diamondPatterns=diamond_patterns,
        overrideDepth=override_depth,
        rootContracts=roots,
        leafContracts=leaves,
        multiParent=multi_parent,
    )


def extract_sequence_facts(
    sequences: list[list[tuple[str, str, str, bool]]],
    sources: list[str],
) -> SequenceDiagramFacts:
    """Extract interaction chains and callback patterns from sequences."""
    chains: list[InteractionChain] = []
    callbacks: list[CallbackPattern] = []

    for seq, source in zip(sequences, sources, strict=True):
        if not seq:
            continue
        participants: set[str] = set()
        calls: list[SequenceCall] = []
        call_stack: list[str] = []

        for order, (sender, receiver, call, is_return) in enumerate(seq):
            participants.add(sender)
            participants.add(receiver)
            calls.append(SequenceCall(
                fromParticipant=sender,
                toParticipant=receiver,
                function=call,
                isReturn=is_return,
                order=order,
            ))

            if not is_return:
                # Check for callback: receiver already in call stack
                if receiver in call_stack:
                    callbacks.append(CallbackPattern(
                        source=source,
                        reEntrantParticipant=receiver,
                        callChain=list(call_stack) + [receiver],
                    ))
                call_stack.append(sender)
            else:
                # Return — pop stack
                if call_stack and call_stack[-1] == receiver:
                    call_stack.pop()

        chains.append(InteractionChain(
            source=source,
            participants=sorted(participants),
            calls=calls,
        ))

    return SequenceDiagramFacts(
        interactionChains=chains,
        callbackPatterns=callbacks,
    )


def extract_cfg_facts(
    cfg_blocks: dict[str, list[tuple[str, str]]],
) -> list[CfgFact]:
    """Extract loop count, unreachable blocks, and complexity per function."""
    facts: list[CfgFact] = []
    for func_name, edges in sorted(cfg_blocks.items()):
        if not edges:
            continue
        adj = build_adjacency(edges)
        nodes = set(adj)
        n_nodes = len(nodes)
        n_edges = sum(len(v) for v in adj.values())

        # Find entry node (typically "0" or the node with in-degree 0)
        entries = find_entry_points(adj)
        entry = entries[0] if entries else next(iter(adj), None)

        # Reachable blocks
        if entry:
            reachable, _ = bfs_reachable(adj, entry)
            reachable.add(entry)
        else:
            reachable = set()
        unreachable = n_nodes - len(reachable)

        # Back-edges (loops): edge where target dominates source in BFS order
        # Simplified: count edges where target appears before source in BFS
        loops = 0
        if entry:
            bfs_order: dict[str, int] = {}
            queue: list[str] = [entry]
            visited: set[str] = {entry}
            idx = 0
            while queue:
                node = queue.pop(0)
                bfs_order[node] = idx
                idx += 1
                for neighbor in adj.get(node, []):
                    if neighbor not in visited:
                        visited.add(neighbor)
                        queue.append(neighbor)
            for src, targets in adj.items():
                for tgt in targets:
                    if (
                        tgt in bfs_order
                        and src in bfs_order
                        and bfs_order[tgt] <= bfs_order[src]
                    ):
                        loops += 1

        cc = cyclomatic_complexity(n_edges, n_nodes)

        # Split function name into contract.function
        contract = _contract_of(func_name)
        facts.append(CfgFact(
            function=func_name,
            contract=contract,
            loops=loops,
            unreachableBlocks=unreachable,
            cyclomaticComplexity=cc,
        ))
    return facts


# ── Cross-referencing ──────────────────────────────────────────────────────


def cross_reference(
    call_facts: CallGraphFacts,
    inheritance_facts: InheritanceGraphFacts,
    attack_surface: dict,
    actors: dict,
    value_flow: dict,
    fingerprint: dict,
    scope_contracts: set[str],
) -> CrossReferences:
    """Join graph facts against pipeline artifacts."""

    # 1. Entry points × attack surface
    ep_coverage = _xref_entry_points(call_facts, attack_surface)

    # 2. External calls × actors
    ext_trust = _xref_external_calls(call_facts, actors)

    # 3. Cycles × value flow
    val_cycles = _xref_value_cycles(call_facts, value_flow)

    # 4. Fan-in × auth model
    unprotected = _xref_fan_in_auth(call_facts, fingerprint)

    # 5. Diamond × upgrade model
    diamond_risks = _xref_diamond_upgrade(inheritance_facts, fingerprint)

    # 6. Reachability × scope
    contract_reach = _xref_reachability(call_facts, scope_contracts)

    # Summary
    unknown_ext = sum(
        1 for e in ext_trust if e.trustLevel == "unknown"
    )
    summary = CrossReferenceSummary(
        entryPointGaps=len(ep_coverage.gaps),
        unknownExternals=unknown_ext,
        valueCycles=len(val_cycles),
        unprotectedHighFanIn=len(unprotected),
        diamondUpgradeRisks=len(diamond_risks),
        unexpectedReachability=sum(
            len(r.unexpectedReach) for r in contract_reach
        ),
    )
    summary.totalCorrelations = (
        summary.entryPointGaps
        + summary.unknownExternals
        + summary.valueCycles
        + summary.unprotectedHighFanIn
        + summary.diamondUpgradeRisks
        + summary.unexpectedReachability
    )
    # Simple severity assignment
    summary.criticalCount = summary.valueCycles
    summary.highCount = (
        summary.entryPointGaps
        + summary.diamondUpgradeRisks
    )
    summary.mediumCount = (
        summary.unknownExternals + summary.unprotectedHighFanIn
    )
    summary.lowCount = summary.unexpectedReachability

    return CrossReferences(
        entryPointCoverage=ep_coverage,
        externalCallTrust=ext_trust,
        valueCycles=val_cycles,
        unprotectedHighFanIn=unprotected,
        diamondUpgradeRisks=diamond_risks,
        contractReachability=contract_reach,
        summary=summary,
    )


def _xref_entry_points(
    call_facts: CallGraphFacts, attack_surface: dict
) -> EntryPointCoverage:
    """Match graph entry points against attack-surface.json."""
    graph_entries = {ep.function for ep in call_facts.entryPoints}

    # Collect functions from attack surface
    surface_funcs: set[str] = set()
    for entry in attack_surface.get("attackSurface", []):
        for func in entry.get("functions", []):
            if isinstance(func, str):
                surface_funcs.add(func)
            elif isinstance(func, dict):
                surface_funcs.add(func.get("name", ""))

    gaps = [
        EntryPointGap(
            function=f,
            reason="entry-point in call graph but missing from attack-surface.json",
            severity="high",
        )
        for f in sorted(graph_entries - surface_funcs)
    ]
    stale = [
        StaleEntry(
            function=f,
            reason="in attack-surface.json but unreachable from call graph",
        )
        for f in sorted(surface_funcs - graph_entries)
        if f  # skip empty strings
    ]
    covered = len(graph_entries & surface_funcs)
    return EntryPointCoverage(
        gaps=gaps,
        stale=stale,
        covered=covered,
        total=len(graph_entries),
    )


def _xref_external_calls(
    call_facts: CallGraphFacts, actors: dict
) -> list[ExternalCallTrust]:
    """Resolve trust level of each external call via actors.json."""
    # Build contract → actor mapping
    contract_to_actor: dict[str, tuple[str, str]] = {}
    for actor in actors.get("actors", []):
        name = actor.get("name", "")
        trust = actor.get("trustLevel", "unknown")
        for c in actor.get("contracts", []):
            contract_to_actor[c.lower()] = (name, trust)

    results: list[ExternalCallTrust] = []
    for ext in call_facts.externalCalls:
        tgt_contract = _contract_of(ext.toFunction).lower()
        actor_name, trust = contract_to_actor.get(
            tgt_contract, ("", "unknown")
        )
        note = ""
        if not actor_name:
            note = "no matching actor in actors.json"
        results.append(ExternalCallTrust(
            fromFunction=ext.fromFunction,
            toFunction=ext.toFunction,
            resolvedActor=actor_name,
            trustLevel=trust,
            note=note,
        ))
    return results


def _xref_value_cycles(
    call_facts: CallGraphFacts, value_flow: dict
) -> list[ValueCycle]:
    """Overlay value-flow onto call graph cycles."""
    flow_functions: set[str] = set()
    flows = value_flow.get("flows", [])
    for flow in flows:
        flow_functions.add(flow.get("from", ""))
        flow_functions.add(flow.get("to", ""))

    results: list[ValueCycle] = []
    for cycle in call_facts.cycles:
        cycle_set = set(cycle.nodes)
        overlap = cycle_set & flow_functions
        if overlap:
            related_flows = [
                f for f in flows
                if f.get("from", "") in cycle_set or f.get("to", "") in cycle_set
            ]
            results.append(ValueCycle(
                cycle=cycle.nodes,
                valueFlows=related_flows,
                riskLevel="critical",
                note="cycle involves value transfer",
            ))
    return results


def _xref_fan_in_auth(
    call_facts: CallGraphFacts, fingerprint: dict
) -> list[UnprotectedHighFanIn]:
    """Flag high-fan-in functions without access control."""
    auth = fingerprint.get("authModel", {})
    # auth may be a dict mapping function → modifier/role
    protected: set[str] = set()
    if isinstance(auth, dict):
        for func, info in auth.items():
            if info:
                protected.add(func)
    elif isinstance(auth, str) and auth:
        # Simple string — assume all have some auth
        return []

    # Build caller map
    caller_map: dict[str, list[str]] = defaultdict(list)
    for fm in call_facts.fanMetrics:
        if fm.fanIn >= _FAN_IN_THRESHOLD:
            # Find callers from reachability data
            for r in call_facts.reachability:
                if fm.function in r.reachable:
                    caller_map[fm.function].append(r.entryPoint)

    results: list[UnprotectedHighFanIn] = []
    for fm in call_facts.fanMetrics:
        if fm.fanIn < _FAN_IN_THRESHOLD:
            continue
        has_auth = fm.function in protected
        if not has_auth:
            results.append(UnprotectedHighFanIn(
                function=fm.function,
                fanIn=fm.fanIn,
                hasAccessControl=False,
                callers=caller_map.get(fm.function, []),
                note=f"called from {fm.fanIn} functions without access control",
            ))
    return results


def _xref_diamond_upgrade(
    inheritance_facts: InheritanceGraphFacts, fingerprint: dict
) -> list[DiamondUpgradeRisk]:
    """Flag diamond patterns in upgradeable contracts."""
    upgrade = fingerprint.get("upgradeModel", {})
    if isinstance(upgrade, str):
        upgrade_type = upgrade
        upgrade_contracts: set[str] = set()
    elif isinstance(upgrade, dict):
        upgrade_type = upgrade.get("type", "none")
        proxies = upgrade.get("proxies", [])
        impls = upgrade.get("implementations", [])
        upgrade_contracts = set(proxies) | set(impls)
    else:
        return []

    if upgrade_type == "none":
        return []

    results: list[DiamondUpgradeRisk] = []
    for dp in inheritance_facts.diamondPatterns:
        is_upgradeable = (
            not upgrade_contracts  # all contracts are upgradeable
            or dp.descendant in upgrade_contracts
        )
        if is_upgradeable:
            results.append(DiamondUpgradeRisk(
                contract=dp.descendant,
                sharedAncestor=dp.sharedAncestor,
                upgradeType=upgrade_type,
                riskLevel="high",
                note="diamond inheritance + upgradeable — storage collision risk",
            ))
    return results


def _xref_reachability(
    call_facts: CallGraphFacts, scope_contracts: set[str]
) -> list[ContractReachability]:
    """Check which scope contracts are reachable from each entry point."""
    scope_lower = {c.lower() for c in scope_contracts}
    results: list[ContractReachability] = []

    for r in call_facts.reachability:
        reachable_contracts: set[str] = set()
        for func in r.reachable:
            c = _contract_of(func)
            if c.lower() in scope_lower:
                reachable_contracts.add(c)

        # Check for unexpected reach: contracts not expected from the
        # entry point's own contract
        ep_contract = _contract_of(r.entryPoint)
        unexpected = sorted(
            c for c in reachable_contracts if c != ep_contract
        )

        if reachable_contracts:
            results.append(ContractReachability(
                entryPoint=r.entryPoint,
                reachableContracts=sorted(reachable_contracts),
                unexpectedReach=unexpected,
            ))
    return results


# ── Orchestrator ───────────────────────────────────────────────────────────


def _extract_scope_contracts(scope: dict) -> set[str]:
    """Pull contract names from scope.json."""
    contracts: set[str] = set()
    target = scope.get("target", {})
    for c in target.get("contracts", []):
        if isinstance(c, str):
            # Could be a path like "src/Vault.sol" — extract stem
            name = Path(c).stem if "/" in c else c
            contracts.add(name)
    return contracts


def run_graph_analysis(
    visualizations: dict,
    scope: dict,
    fingerprint: dict,
    actors: dict,
    attack_surface: dict,
    value_flow: dict,
    *,
    output_dir: Path | None = None,
) -> GraphAnalysis:
    """Phase 1.7.5 — parse graph artifacts and extract structural facts."""
    _log("starting graph analysis")

    viz_dir = output_dir / "visualizations" if output_dir else Path(".")
    scope_contracts = _extract_scope_contracts(scope)
    parsed_graphs: list[ParsedGraphMeta] = []
    warnings: list[str] = []

    # ── 1. Parse call graphs ───────────────────────────────────────────
    all_call_edges: list[tuple[str, str]] = []
    for entry in visualizations.get("callGraphs", []):
        fmt = entry.get("format", "")
        if fmt != "dot":
            continue
        rel_path = entry.get("path", "")
        if not rel_path:
            continue
        path = viz_dir / rel_path
        if not path.exists():
            w = f"call graph not found: {rel_path}"
            warnings.append(w)
            _log(w)
            continue
        edges = parse_dot_file(path)
        all_call_edges.extend(edges)
        parsed_graphs.append(ParsedGraphMeta(
            source=rel_path,
            tool=entry.get("tool", ""),
            graphType="callGraph",
            nodeCount=len({n for e in edges for n in e}),
            edgeCount=len(edges),
        ))
        _log(f"parsed call graph: {rel_path} ({len(edges)} edges)")

    # ── 2. Parse inheritance graphs ────────────────────────────────────
    all_inheritance_edges: list[tuple[str, str]] = []
    for entry in visualizations.get("inheritanceGraphs", []):
        fmt = entry.get("format", "")
        if fmt != "dot":
            continue
        rel_path = entry.get("path", "")
        if not rel_path:
            continue
        path = viz_dir / rel_path
        if not path.exists():
            w = f"inheritance graph not found: {rel_path}"
            warnings.append(w)
            _log(w)
            continue
        edges = parse_dot_file(path)
        all_inheritance_edges.extend(edges)
        parsed_graphs.append(ParsedGraphMeta(
            source=rel_path,
            tool=entry.get("tool", ""),
            graphType="inheritanceGraph",
            nodeCount=len({n for e in edges for n in e}),
            edgeCount=len(edges),
        ))
        _log(f"parsed inheritance graph: {rel_path} ({len(edges)} edges)")

    # ── 3. Parse sequence diagrams ─────────────────────────────────────
    all_sequences: list[list[tuple[str, str, str, bool]]] = []
    seq_sources: list[str] = []
    for entry in visualizations.get("sequenceDiagrams", []):
        fmt = entry.get("format", "")
        if fmt != "mermaid":
            continue
        rel_path = entry.get("path", "")
        if not rel_path:
            continue
        path = viz_dir / rel_path
        if not path.exists():
            w = f"sequence diagram not found: {rel_path}"
            warnings.append(w)
            _log(w)
            continue
        tuples = parse_mermaid_file(path)
        if tuples:
            all_sequences.append(tuples)
            seq_sources.append(rel_path)
            parsed_graphs.append(ParsedGraphMeta(
                source=rel_path,
                tool=entry.get("tool", ""),
                graphType="sequenceDiagram",
                nodeCount=len({s for t in tuples for s in (t[0], t[1])}),
                edgeCount=len(tuples),
            ))
            _log(f"parsed sequence diagram: {rel_path} ({len(tuples)} calls)")

    # ── 4. Parse CFGs ──────────────────────────────────────────────────
    all_cfg_blocks: dict[str, list[tuple[str, str]]] = {}
    for entry in visualizations.get("cfgs", []):
        fmt = entry.get("format", "")
        if fmt != "dot":
            continue
        rel_path = entry.get("path", "")
        if not rel_path:
            continue
        path = viz_dir / rel_path
        if not path.exists():
            w = f"CFG not found: {rel_path}"
            warnings.append(w)
            _log(w)
            continue
        blocks = parse_dot_blocks(path.read_text(errors="replace"))
        for name, edges in blocks.items():
            # Prefix block nodes with function name
            key = name or rel_path
            all_cfg_blocks[key] = edges
        total_edges = sum(len(e) for e in blocks.values())
        parsed_graphs.append(ParsedGraphMeta(
            source=rel_path,
            tool=entry.get("tool", ""),
            graphType="cfg",
            nodeCount=len(blocks),
            edgeCount=total_edges,
        ))
        _log(f"parsed CFG: {rel_path} ({len(blocks)} functions)")

    # ── 5. Extract facts ───────────────────────────────────────────────
    _log("extracting structural facts")
    call_facts = extract_call_graph_facts(all_call_edges, scope_contracts)
    inheritance_facts = extract_inheritance_facts(all_inheritance_edges)
    sequence_facts = extract_sequence_facts(all_sequences, seq_sources)
    cfg_facts = extract_cfg_facts(all_cfg_blocks)

    # ── 6. Cross-reference ─────────────────────────────────────────────
    _log("cross-referencing against pipeline artifacts")
    xrefs = cross_reference(
        call_facts,
        inheritance_facts,
        attack_surface,
        actors,
        value_flow,
        fingerprint,
        scope_contracts,
    )

    summary = xrefs.summary
    _log(
        f"done — {summary.totalCorrelations} correlations "
        f"(C:{summary.criticalCount} H:{summary.highCount} "
        f"M:{summary.mediumCount} L:{summary.lowCount})"
    )

    notes = "; ".join(warnings) if warnings else ""
    result = GraphAnalysis(
        callGraph=call_facts,
        inheritanceGraph=inheritance_facts,
        sequenceDiagrams=sequence_facts,
        cfgFacts=cfg_facts,
        crossReferences=xrefs,
        parsedGraphs=parsed_graphs,
        notes=notes,
    )

    if output_dir:
        save_raw(
            output_dir,
            "graph-analysis",
            f"parsed {len(parsed_graphs)} graph files, "
            f"{summary.totalCorrelations} correlations",
        )

    return result
