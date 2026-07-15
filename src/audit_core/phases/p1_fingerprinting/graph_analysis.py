"""
Phase 1.7.5 — Graph Analysis

Parses DOT / Mermaid graph artifacts produced by Phases 1.7.1–1.7.4,
extracts security-relevant structural facts, and cross-references them
against existing pipeline artifacts.

→ produces ``graph-analysis.json``
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.models import (
    AccessControlPath,
    AuthTraitEntry,
    AuthTraitGraph,
    CallbackPattern,
    CallGraphEntryPoint,
    CallGraphFacts,
    CallGraphSink,
    CentralityScore,
    CfgComplexityHotspot,
    CfgFact,
    ContractReachability,
    CrossContractChain,
    CrossContractTrustEntry,
    CrossReferences,
    CrossReferenceSummary,
    Cycle,
    DeadCodeHotspot,
    DfgFact,
    DiamondPattern,
    DiamondUpgradeRisk,
    EntryPointCoverage,
    EntryPointGap,
    ExternalCallCycle,
    ExternalCallTrust,
    FanMetric,
    GraphAnalysis,
    GraphExternalCall,
    GuardDominatorVerdict,
    HookInventoryEntry,
    InheritanceGraphFacts,
    InteractionChain,
    InterfaceCompletenessEntry,
    InvariantCandidate,
    MermaidClassDiagram,
    MultiParentEntry,
    OverrideDepthEntry,
    ParsedGraphMeta,
    PrivilegeEscalationEntry,
    ReachabilityEntry,
    ReadOnlyReentrancyDirtyWindow,
    ReadOnlyReentrancyEntry,
    ReentrancyPath,
    SensitiveSink,
    SequenceCall,
    SequenceDiagramFacts,
    StaleEntry,
    StateCouplingEntry,
    SubsystemCluster,
    TaintedValueFlow,
    TraitAnalysis,
    TraitHierarchyFacts,
    TraitSurfaceEntry,
    TrustBoundaryEdge,
    UnprotectedHighFanIn,
    UpgradeTopologyEntry,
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
    # Strip only the trailing argument list (a single balanced paren group at the
    # end), then an interface-cast `(addr)` sitting before the method dot. A
    # greedy `\(.*\)$` spanned BOTH paren groups of a Slither cast, collapsing
    # `IERC20(token).transferFrom(address,uint256)` to bare `IERC20` (dotless,
    # so it was dropped from externalCalls / cross-reference). (#927)
    normalized = re.sub(r"\((?:[^()]|\([^()]*\))*\)$", "", full)
    normalized = re.sub(r"\([^()]*\)(?=\.)", "", normalized).strip()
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


# ── Mermaid flowchart parsing ──────────────────────────────────────────────

# Node declarations: id["label"]  or  id(["label"])  or bare id
_MERMAID_FC_NODE = re.compile(
    r'^\s*(\w[\w.]*)\s*\["([^"]+)"\]', re.MULTILINE
)
# Edges: A --> B  or  A-->B  or  A -->|label| B  or  A -- text --> B.
# Surrounding whitespace is optional (compact `A-->B` was dropped by requiring
# `\s+`), and the `-- text -->` labeled form is now matched. (#940)
_MERMAID_FC_EDGE = re.compile(
    r'^\s*(\w[\w.]*)\s*'                # source node
    r'(?:--\s*[^\s\->|][^\->|]*\s*)?'   # optional "-- label" (real text)
    r'--+>'                            # arrow head
    r'(?:\|[^|]*\|)?\s*'               # optional |label|
    r'(\w[\w.]*)',                     # target node
    re.MULTILINE,
)


def parse_mermaid_flowchart(content: str) -> list[tuple[str, str]]:
    """Parse a Mermaid ``flowchart`` into ``(source, target)`` edge tuples.

    Node labels (``id["label"]``) are resolved so edges use human-readable
    names rather than raw Mermaid identifiers.
    """
    # Build label map from node declarations
    labels: dict[str, str] = {}
    for m in _MERMAID_FC_NODE.finditer(content):
        labels[m.group(1)] = m.group(2)

    edges: list[tuple[str, str]] = []
    for m in _MERMAID_FC_EDGE.finditer(content):
        src_id, tgt_id = m.group(1), m.group(2)
        src = labels.get(src_id, src_id)
        tgt = labels.get(tgt_id, tgt_id)
        edges.append((src, tgt))
    return edges


def parse_mermaid_flowchart_file(path: Path) -> list[tuple[str, str]]:
    """Read a Mermaid file and parse as flowchart. Returns empty on error."""
    try:
        content = path.read_text(errors="replace")
    except OSError:
        return []
    if not re.search(r"flowchart\b|graph\b", content, re.IGNORECASE):
        return []
    return parse_mermaid_flowchart(content)


# ── Graph algorithms ───────────────────────────────────────────────────────


def build_adjacency(
    edges: list[tuple[str, str]],
) -> dict[str, list[str]]:
    """Build an adjacency list from edge tuples.

    De-duplicates ``(src, tgt)`` edges (preserving first-seen order) — multi-tool
    merged call graphs repeat the same edge, which double-counted fan-in/out and
    CFG edge totals. (#938)
    """
    adj: dict[str, list[str]] = defaultdict(list)
    seen: set[tuple[str, str]] = set()
    for src, tgt in edges:
        if (src, tgt) not in seen:
            seen.add((src, tgt))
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


def find_reachability_seeds(
    adj: dict[str, list[str]],
) -> list[tuple[str, bool]]:
    """Return ``(node, is_cyclic_root)`` seeds that together reach every node.

    True entry points are in-degree-0 nodes, but a call graph can hold cyclic
    clusters with no in-degree-0 member (mutually-recursive contracts) or whole
    cyclic islands disconnected from any clean root. BFS seeded only from
    in-degree-0 nodes then silently skips those clusters, so reachability,
    cross-contract chains, and everything downstream produce nothing for them
    (the same class of blind spot ``longest_path_dag`` handled for cycles).
    Seed additionally from the *source* components of the SCC condensation — the
    components no cross-component edge enters — so every node is covered. On a
    pure DAG this is exactly ``find_entry_points`` (all cyclic flags False). (#941)
    """
    if not adj:
        return []

    # Map each node to a component id (non-trivial SCCs first, then singletons).
    sccs = tarjan_scc(adj)
    comp: dict[str, int] = {}
    comp_nodes: dict[int, list[str]] = {}
    for i, scc in enumerate(sccs):
        for node in scc:
            comp[node] = i
        comp_nodes[i] = list(scc)
    next_id = len(sccs)
    for node in adj:
        if node not in comp:
            comp[node] = next_id
            comp_nodes[next_id] = [node]
            next_id += 1

    # A component is a source iff no edge enters it from a different component.
    has_incoming: set[int] = set()
    for src, targets in adj.items():
        cs = comp[src]
        for tgt in targets:
            ct = comp[tgt]
            if cs != ct:
                has_incoming.add(ct)

    seeds: list[tuple[str, bool]] = []
    for cid, nodes in comp_nodes.items():
        if cid in has_incoming:
            continue
        rep = min(nodes)
        is_cyclic = len(nodes) > 1 or rep in adj.get(rep, [])
        seeds.append((rep, is_cyclic))
    return sorted(seeds)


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


def compute_centrality_scores(
    adj: dict[str, list[str]],
) -> list[CentralityScore]:
    """Compute degree centrality and approximate betweenness for all nodes.

    Betweenness is approximated via BFS-based shortest-path counting from
    every node (Brandes algorithm, unweighted).  For very large graphs
    (>500 nodes) only a random sample of sources is used.
    """
    degrees = compute_degrees(adj)
    n = len(degrees)
    if n == 0:
        return []

    # Build reverse adjacency for undirected-style BFS (betweenness uses
    # the directed graph as-is).
    reverse_adj: dict[str, list[str]] = defaultdict(list)
    for src, targets in adj.items():
        for tgt in targets:
            reverse_adj[tgt].append(src)

    # ── Brandes betweenness (directed, unweighted) ─────────────────────
    betweenness: dict[str, float] = dict.fromkeys(degrees, 0.0)
    all_nodes = sorted(degrees.keys())

    # Sample sources for large graphs to keep runtime manageable. Seed the RNG
    # deterministically (from the node count) so re-running fingerprinting on the
    # same repo yields identical centrality/rank — the docs guarantee idempotency
    # and an unseeded random.sample broke it. (#928)
    import random
    sources = all_nodes
    if len(all_nodes) > 500:
        rng = random.Random(len(all_nodes))
        sources = rng.sample(all_nodes, min(200, len(all_nodes)))

    for s in sources:
        # BFS from s
        stack: list[str] = []
        pred: dict[str, list[str]] = {node: [] for node in all_nodes}
        sigma: dict[str, int] = dict.fromkeys(all_nodes, 0)
        sigma[s] = 1
        dist: dict[str, int] = dict.fromkeys(all_nodes, -1)
        dist[s] = 0
        queue: deque[str] = deque([s])

        while queue:
            v = queue.popleft()
            stack.append(v)
            for w in adj.get(v, []):
                if dist[w] < 0:
                    dist[w] = dist[v] + 1
                    queue.append(w)
                if dist[w] == dist[v] + 1:
                    sigma[w] += sigma[v]
                    pred[w].append(v)

        delta: dict[str, float] = dict.fromkeys(all_nodes, 0.0)
        while stack:
            w = stack.pop()
            for v in pred[w]:
                if sigma[w] > 0:
                    delta[v] += (sigma[v] / sigma[w]) * (1 + delta[w])
            if w != s:
                betweenness[w] += delta[w]

    # Normalize betweenness
    if n > 2:
        norm = 1.0 / ((n - 1) * (n - 2))
    else:
        norm = 1.0
    # If we sampled, scale up
    if len(sources) < len(all_nodes):
        norm *= len(all_nodes) / len(sources)
    for node in betweenness:
        betweenness[node] *= norm

    # ── PageRank (systemic importance; power iteration, damping 0.85) ──
    pagerank = _compute_pagerank(adj, degrees)

    # ── Build CentralityScore list ─────────────────────────────────────
    max_degree = max((fi + fo for fi, fo in degrees.values()), default=1) or 1
    scores: list[CentralityScore] = []
    for node in sorted(degrees.keys()):
        fi, fo = degrees[node]
        dc = (fi + fo) / max_degree
        bw = betweenness.get(node, 0.0)

        # Classification
        if fi >= _FAN_IN_THRESHOLD and fo >= _FAN_OUT_THRESHOLD:
            classification = "hub"
        elif fi >= _FAN_IN_THRESHOLD:
            classification = "authority"
        elif bw > 0.1:
            classification = "bridge"
        else:
            classification = "peripheral"

        scores.append(CentralityScore(
            node=node,
            inDegree=fi,
            outDegree=fo,
            degreeCentrality=round(dc, 4),
            betweenness=round(bw, 6),
            pageRank=round(pagerank.get(node, 0.0), 6),
            rank=0,
            classification=classification,
        ))

    # Assign ranks by combined score (degree + betweenness)
    scores.sort(key=lambda s: s.degreeCentrality + s.betweenness, reverse=True)
    for i, sc in enumerate(scores):
        sc.rank = i + 1

    return scores


def _compute_pagerank(
    adj: dict[str, list[str]],
    degrees: dict[str, tuple[int, int]],
    *,
    damping: float = 0.85,
    max_iter: int = 100,
    tol: float = 1.0e-9,
) -> dict[str, float]:
    """PageRank via power iteration (deterministic, unweighted directed graph).

    Complements degree/betweenness centrality: a function ranked highly by
    PageRank is called by many *important* callers, not merely many callers —
    the systemically load-bearing nodes whose compromise ripples furthest.
    Dangling nodes (out-degree 0) redistribute their mass uniformly.
    """
    nodes = sorted(degrees.keys())
    n = len(nodes)
    if n == 0:
        return {}
    rank = dict.fromkeys(nodes, 1.0 / n)
    base = (1.0 - damping) / n
    for _ in range(max_iter):
        dangling = damping * sum(
            rank[nd] for nd in nodes if not adj.get(nd)
        ) / n
        nxt = {nd: base + dangling for nd in nodes}
        for src in nodes:
            targets = adj.get(src, [])
            if not targets:
                continue
            share = damping * rank[src] / len(targets)
            for tgt in targets:
                if tgt in nxt:
                    nxt[tgt] += share
        delta = sum(abs(nxt[nd] - rank[nd]) for nd in nodes)
        rank = nxt
        if delta < tol:
            break
    return rank


def tarjan_scc(adj: dict[str, list[str]]) -> list[list[str]]:
    """Tarjan's SCC algorithm (iterative). Returns SCCs with >1 node or
    self-loops.

    Uses an explicit work stack rather than recursive DFS so a call chain / SCC
    deeper than the recursion limit (~1000) does not raise RecursionError and
    kill the whole graph-analysis phase on a large real codebase. (#929)
    """
    index_counter = 0
    stack: list[str] = []
    lowlink: dict[str, int] = {}
    index: dict[str, int] = {}
    on_stack: dict[str, bool] = {}
    sccs: list[list[str]] = []

    for root in sorted(adj):
        if root in index:
            continue
        # Each work-stack frame is (node, iterator over its out-neighbours).
        index[root] = lowlink[root] = index_counter
        index_counter += 1
        stack.append(root)
        on_stack[root] = True
        work: list[tuple[str, Iterator[str]]] = [(root, iter(adj.get(root, [])))]

        while work:
            v, it = work[-1]
            descended = False
            for w in it:  # resumes where the iterator left off
                if w not in index:
                    index[w] = lowlink[w] = index_counter
                    index_counter += 1
                    stack.append(w)
                    on_stack[w] = True
                    work.append((w, iter(adj.get(w, []))))
                    descended = True
                    break
                if on_stack.get(w, False):
                    lowlink[v] = min(lowlink[v], index[w])
            if descended:
                continue

            # v's neighbours are exhausted — close it out.
            work.pop()
            if lowlink[v] == index[v]:
                scc: list[str] = []
                while True:
                    w2 = stack.pop()
                    on_stack[w2] = False
                    scc.append(w2)
                    if w2 == v:
                        break
                # Keep SCCs with >1 node or self-loops
                if len(scc) > 1 or (len(scc) == 1 and scc[0] in adj.get(scc[0], [])):
                    sccs.append(sorted(scc))
            if work:  # propagate lowlink to the parent frame
                parent = work[-1][0]
                lowlink[parent] = min(lowlink[parent], lowlink[v])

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
        # Cycles present — condense SCCs and take the longest path over the
        # acyclic condensation. BFS shortest-depth understated it and a
        # fully-cyclic graph returned 0. (#936)
        sccs = tarjan_scc(adj)
        comp: dict[str, int] = {}
        for i, scc in enumerate(sccs):
            for node in scc:
                comp[node] = i
        next_id = len(sccs)
        for node in adj:
            if node not in comp:
                comp[node] = next_id
                next_id += 1
        cond: dict[str, list[str]] = defaultdict(list)
        cond_seen: set[tuple[int, int]] = set()
        for src, targets in adj.items():
            for tgt in targets:
                cs, ct = comp[src], comp[tgt]
                if cs != ct and (cs, ct) not in cond_seen:
                    cond_seen.add((cs, ct))
                    cond[str(cs)].append(str(ct))
        for c in set(comp.values()):
            cond.setdefault(str(c), [])
        return longest_path_dag(dict(cond))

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


def _num_weak_components(adj: dict[str, list[str]], nodes: set[str]) -> int:
    """Number of weakly-connected components of *adj* over *nodes* (union-find)."""
    if not nodes:
        return 0
    parent: dict[str, str] = {n: n for n in nodes}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for u, vs in adj.items():
        for v in vs:
            if u in parent and v in parent:
                ru, rv = find(u), find(v)
                if ru != rv:
                    parent[ru] = rv
    return len({find(n) for n in nodes})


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

    # Entry points & sinks. Seed reachability from condensation source
    # components so cyclic clusters / islands with no in-degree-0 member are
    # still covered (not just clean roots). (#941)
    seeds = find_reachability_seeds(adj)
    sink_names = find_sinks(adj)

    # Reachability from each seed
    reachability: list[ReachabilityEntry] = []
    entry_points: list[CallGraphEntryPoint] = []
    for ep, is_cyclic in seeds:
        reachable, depth = bfs_reachable(adj, ep)
        entry_points.append(CallGraphEntryPoint(
            function=ep,
            contract=_contract_of(ep),
            reachableCount=len(reachable),
            maxDepth=depth,
            isCyclicRoot=is_cyclic,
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
    for ep, _is_cyclic in seeds:
        _find_cross_contract_paths(adj, ep, scope_contracts, cross_chains)

    # Critical path depth
    crit_depth = longest_path_dag(adj)

    # Centrality scoring
    centrality = compute_centrality_scores(adj)

    return CallGraphFacts(
        entryPoints=entry_points,
        sinks=sinks,
        externalCalls=external_calls,
        fanMetrics=fan_metrics,
        cycles=cycles,
        reachability=reachability,
        crossContractChains=cross_chains,
        criticalPathDepth=crit_depth,
        centralityScores=centrality,
    )


def _find_cross_contract_paths(
    adj: dict[str, list[str]],
    start: str,
    scope_contracts: set[str],
    results: list[CrossContractChain],
    *,
    max_depth: int = 20,
    max_paths: int = 200,
    max_expansions: int = 20000,
) -> None:
    """DFS to find paths crossing ≥2 contract boundaries.

    Bounded: enumerating *all* simple paths is exponential on dense
    within-contract subgraphs, so cap both the total chains recorded
    (``max_paths``, shared across entry points via ``results``) and the node
    expansions per entry point (``max_expansions``), stopping early with partial
    output rather than hanging / OOMing. (#931)
    """
    start_contract = _contract_of(start)
    stack: list[tuple[str, list[str], list[str], set[str]]] = [
        (start, [start], [start_contract] if start_contract else [], {start})
    ]
    expansions = 0
    while stack:
        if len(results) >= max_paths or expansions >= max_expansions:
            return
        expansions += 1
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

        # Back-edges (loops): a DFS tree edge (u -> v) where v is an ancestor of
        # u (v still on the DFS stack / "grey"). Counting BFS-order pairs
        # miscounted cross-edges as loops and missed true back-edges. (#934)
        loops = 0
        if entry:
            grey: set[str] = {entry}
            done_dfs: set[str] = set()
            dfs: list[tuple[str, Iterator[str]]] = [
                (entry, iter(adj.get(entry, [])))
            ]
            while dfs:
                u, it = dfs[-1]
                descended = False
                for v in it:
                    if v in grey:
                        loops += 1  # back-edge to an ancestor on the stack
                    elif v not in done_dfs:
                        grey.add(v)
                        dfs.append((v, iter(adj.get(v, []))))
                        descended = True
                        break
                if descended:
                    continue
                grey.discard(u)
                done_dfs.add(u)
                dfs.pop()

        # P = weakly-connected components (docs formula E - N + 2P). Dead blocks
        # form extra components; hardcoding P=1 understated CC. (#935)
        cc = cyclomatic_complexity(n_edges, n_nodes, _num_weak_components(adj, nodes))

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


# ── DFG (data-dependency) parsing ──────────────────────────────────────────

# Slither data-dependency output format:
#   Contract ContractName
#   	Function funcName(uint256,address)
#   		varA (uint256) -> [ varB, varC ]
#   		...
# We also handle the "is dependent on" variant:
#   varA is dependent on: varB, varC

_DEP_CONTRACT_RE = re.compile(r"^Contract\s+(\S+)", re.IGNORECASE)
_DEP_FUNCTION_RE = re.compile(
    r"^\s+Function\s+(\S+)", re.IGNORECASE,
)
_DEP_ARROW_RE = re.compile(
    r"^\s+(\S+)(?:\s+\([^)]*\))?\s*->\s*\[\s*(.*?)\s*\]",
)
_DEP_DEPENDENT_RE = re.compile(
    r"^\s+(\S+)(?:\s+\([^)]*\))?\s+is\s+dependent\s+on:\s*(.*)",
    re.IGNORECASE,
)


def parse_slither_data_dependency(text: str) -> list[DfgFact]:
    """Parse slither ``--print data-dependency`` text output into :class:`DfgFact` entries."""
    facts: list[DfgFact] = []
    current_contract = ""
    current_function = ""

    for line in text.splitlines():
        # Contract header
        cm = _DEP_CONTRACT_RE.match(line)
        if cm:
            current_contract = cm.group(1)
            current_function = ""
            continue

        # Function header
        fm = _DEP_FUNCTION_RE.match(line)
        if fm:
            raw_fn = fm.group(1)
            # Strip parameter list for the function name
            current_function = re.sub(r"\(.*\)$", "", raw_fn)
            continue

        # Arrow format: var -> [ dep1, dep2 ]
        am = _DEP_ARROW_RE.match(line)
        if am:
            var_name = am.group(1).strip()
            deps_str = am.group(2).strip()
            deps = [d.strip() for d in deps_str.split(",") if d.strip()]
            if deps:
                facts.append(DfgFact(
                    contract=current_contract,
                    function=current_function,
                    variable=var_name,
                    dependsOn=deps,
                ))
            continue

        # "is dependent on" format
        dm = _DEP_DEPENDENT_RE.match(line)
        if dm:
            var_name = dm.group(1).strip()
            deps_str = dm.group(2).strip()
            deps = [d.strip() for d in deps_str.split(",") if d.strip()]
            if deps:
                facts.append(DfgFact(
                    contract=current_contract,
                    function=current_function,
                    variable=var_name,
                    dependsOn=deps,
                ))
            continue

    return facts


# Taint sources: variables that come from user-controllable or external inputs
_TAINT_SOURCES = frozenset({
    "msg.sender", "msg.value", "msg.data", "tx.origin",
    "block.timestamp", "block.number", "block.basefee",
    "block.prevrandao", "block.difficulty",
    # Slither often reports parameter names — these are handled
    # dynamically by checking call-site context.
})

# Sink patterns: variable names that indicate value-moving operations
_VALUE_SINK_PATTERNS = re.compile(
    r"(?i)(?:amount|value|balance|shares|assets|price|rate|fee|debt|"
    r"reward|deposit|withdraw|transfer|mint|burn|repay|borrow|"
    r"collateral|liquidity|supply|reserve)",
)


def _xref_dfg_value_flow(
    dfg_facts: list[DfgFact],
    value_flow: dict,
) -> list[TaintedValueFlow]:
    """Cross-reference DFG dependency chains against value-flow artefacts.

    Finds cases where:
    1. A user-controllable input (taint source) flows into a variable
       used in a value-moving operation (taint sink).
    2. An oracle return value flows into accounting/transfer variables
       without evident validation.
    3. Fee parameters depend on external inputs.
    """
    results: list[TaintedValueFlow] = []
    if not dfg_facts:
        return results

    # Build per-contract per-function dependency graph for BFS
    # key = (contract, function), value = {variable: [deps]}
    dep_graph: dict[tuple[str, str], dict[str, list[str]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for f in dfg_facts:
        key = (f.contract, f.function)
        dep_graph[key][f.variable] = f.dependsOn

    # Collect value-flow context for matching
    transfer_sites = set()
    for site in value_flow.get("valueCustody", {}).get("direct", []):
        if isinstance(site, str):
            transfer_sites.add(site)
    fee_vars: set[str] = set()
    for fee in value_flow.get("feeExtractionPoints", []):
        if isinstance(fee, str):
            fee_vars.update(fee.lower().split())
    oracle_funcs: set[str] = set()
    for risk_list in value_flow.get("oracleRisks", {}).values():
        if isinstance(risk_list, list):
            for item in risk_list:
                if isinstance(item, dict):
                    oracle_funcs.add(item.get("function", ""))
                elif isinstance(item, str):
                    oracle_funcs.add(item)

    seen: set[tuple[str, str, str, str]] = set()

    for (contract, function), var_deps in dep_graph.items():
        # For each variable in this function, trace backwards to see
        # if it reaches a taint source.
        for variable, deps in var_deps.items():
            # Only care about sink-like variables
            if not _VALUE_SINK_PATTERNS.search(variable):
                continue

            # BFS backwards through dependency chain
            visited: set[str] = set()
            queue = list(deps)
            chain: list[str] = [variable]

            while queue:
                dep = queue.pop(0)
                if dep in visited:
                    continue
                visited.add(dep)
                chain.append(dep)

                # Check if this dependency is a taint source
                if dep in _TAINT_SOURCES or dep.startswith("_"):
                    dedup_key = (contract, function, variable, dep)
                    if dedup_key not in seen:
                        seen.add(dedup_key)
                        vf_type = _classify_value_flow_type(
                            variable, dep, fee_vars, oracle_funcs, transfer_sites
                        )
                        results.append(TaintedValueFlow(
                            contract=contract,
                            function=function,
                            sinkVariable=variable,
                            taintSource=dep,
                            taintChain=list(chain),
                            valueFlowType=vf_type,
                            risk=_assess_taint_risk(vf_type, dep),
                            note=f"{dep} flows into {variable} in {contract}.{function}",
                        ))

                # Continue tracing through the variable's own deps
                if dep in var_deps:
                    for upstream in var_deps[dep]:
                        if upstream not in visited:
                            queue.append(upstream)

    return results


def _classify_value_flow_type(
    sink: str,
    source: str,
    fee_vars: set[str],
    oracle_funcs: set[str],
    transfer_sites: set[str],
) -> str:
    """Classify the type of value flow a taint path represents."""
    sink_lower = sink.lower()
    source_lower = source.lower()

    if any(kw in sink_lower for kw in ("fee", "commission", "royalty")):
        return "fee"
    if any(kw in source_lower for kw in ("price", "oracle", "latestround", "answer")):
        return "oracle"
    if any(kw in sink_lower for kw in ("transfer", "amount", "value", "mint", "burn")):
        return "transfer"
    return "accounting"


def _assess_taint_risk(vf_type: str, source: str) -> str:
    """Assess risk level based on value-flow type and taint source."""
    if source in ("msg.value", "msg.data"):
        return "high"
    if vf_type == "oracle":
        return "high"
    if vf_type == "transfer" and source in _TAINT_SOURCES:
        return "medium"
    if vf_type == "fee":
        return "medium"
    return "low"


# ── Cross-referencing ──────────────────────────────────────────────────────


def cross_reference(
    call_facts: CallGraphFacts,
    inheritance_facts: InheritanceGraphFacts,
    attack_surface: dict,
    actors: dict,
    value_flow: dict,
    fingerprint: dict,
    scope_contracts: set[str],
    call_edges: list[tuple[str, str]] | None = None,
) -> CrossReferences:
    """Join graph facts against pipeline artifacts."""

    # Direct predecessors per (normalized) function, for fan-in caller lists.
    predecessors: dict[str, list[str]] = defaultdict(list)
    if call_edges:
        seen_pred: set[tuple[str, str]] = set()
        for src, tgt in call_edges:
            ns, _ = normalize_node(src)
            nt, _ = normalize_node(tgt)
            if (ns, nt) not in seen_pred:
                seen_pred.add((ns, nt))
                predecessors[nt].append(ns)

    # 1. Entry points × attack surface
    ep_coverage = _xref_entry_points(call_facts, attack_surface)

    # 2. External calls × actors
    ext_trust = _xref_external_calls(call_facts, actors)

    # 3. Cycles × value flow
    val_cycles = _xref_value_cycles(call_facts, value_flow)

    # 4. Fan-in × auth model
    unprotected = _xref_fan_in_auth(call_facts, fingerprint, dict(predecessors))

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
    # Only genuine in-degree-0 roots are real attack-surface entry points;
    # cyclic-cluster representatives are seeds for reachability, not callable
    # entry points, so excluding them keeps gap/stale detection precise. (#941)
    graph_entries = {
        ep.function for ep in call_facts.entryPoints if not ep.isCyclicRoot
    }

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
    call_facts: CallGraphFacts,
    fingerprint: dict,
    predecessors: dict[str, list[str]] | None = None,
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

    # callers = the function's DIRECT predecessors in the call graph, so the list
    # (and its length) matches fanIn. The old reachability-based population listed
    # entry points that could *reach* the function, diverging from fanIn. (#939)
    preds = predecessors or {}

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
                callers=sorted(preds.get(fm.function, [])),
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


# ── Read-only reentrancy surface scanning ──────────────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")

# Known view functions that are classic read-only reentrancy targets
_KNOWN_RISKY_VIEW_METHODS: set[str] = {
    "convertToAssets", "convertToShares", "totalAssets", "totalSupply",
    "balanceOf", "getReserves", "exchangeRate", "exchangeRateStored",
    "exchangeRateCurrent", "pricePerShare", "pricePerFullShare",
    "get_virtual_price", "getRate", "getRateProviders",
    "slot0", "observe", "price0CumulativeLast", "price1CumulativeLast",
    "getPoolTokens", "getAmountOut", "getAmountIn",
    "previewDeposit", "previewMint", "previewWithdraw", "previewRedeem",
    "maxDeposit", "maxMint", "maxWithdraw", "maxRedeem",
}

# Contract declaration
_RE_CONTRACT_DECL = re.compile(
    r"\b(?:contract|abstract\s+contract)\s+(\w+)"
    r"(?:\s+is\s+([^{]+))?\s*\{",
)

# Function declaration — captures name, params, qualifiers, and opening brace
_RE_FUNC_DECL = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s+"
    r"((?:(?:external|public|internal|private|view|pure|payable"
    r"|virtual|override|returns\s*\([^)]*\))\s*)+)\{",
)

# State variable assignment patterns
_RE_STATE_WRITE = re.compile(
    r"\b(\w+)\s*(?:=(?!=)|(?:\+|-|\*|/|%|\||\&|\^)=)",
)

# External call patterns (the reentrancy window)
_RE_EXTERNAL_CALL = re.compile(
    r"(?:"
    r"\.call\s*[({]"
    r"|\.delegatecall\s*[({]"
    r"|\.transfer\s*\("
    r"|\.send\s*\("
    r"|\.safeTransfer\s*\("
    r"|\.safeTransferFrom\s*\("
    r"|\.transferFrom\s*\("
    r"|\.withdraw\s*\("
    r"|\.deposit\s*\("
    r"|\.mint\s*\("
    r"|\.burn\s*\("
    r"|\.swap\s*\("
    r"|\.flashLoan\s*\("
    r")",
)

# State variable declaration at contract level
_RE_STATE_VAR_DECL = re.compile(
    r"^\s+(?:uint\d*|int\d*|address|bool|bytes\d*|string"
    r"|mapping\s*\([^)]*\))\s+"
    r"(?:(?:public|private|internal|constant|immutable)\s+)*"
    r"(\w+)\s*[;=]",
    re.MULTILINE,
)


def _collect_sol_files(repo: Path) -> list[Path]:
    """Collect in-scope .sol files from the repo, excluding tests and deps."""
    all_sol = list(repo.rglob("*.sol"))
    dep_dirs = [repo / d for d in ("lib", "node_modules") if (repo / d).is_dir()]
    test_dirs = [repo / d for d in ("test", "tests") if (repo / d).is_dir()]
    source_files: list[Path] = []
    for f in all_sol:
        parts = f.relative_to(repo).parts
        if any(f.is_relative_to(d) for d in dep_dirs):
            continue
        if any(f.is_relative_to(d) for d in test_dirs):
            continue
        if any(p in ("test", "tests", "mock", "mocks") for p in parts):
            continue
        if f.name.endswith(".t.sol") or f.name.startswith("Test"):
            continue
        if "script" in parts or "scripts" in parts:
            continue
        source_files.append(f)
    return source_files


def _extract_brace_block(text: str, start: int) -> str:
    """Extract the body between braces starting at *start* (the ``{``)."""
    depth = 0
    i = start
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : i]
        i += 1
    return text[start + 1 :]


def _strip_comments(text: str) -> str:
    """Remove single-line and multi-line comments from Solidity source."""
    # Remove multi-line comments
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    # Remove single-line comments
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _parse_contract_functions(
    contract_body: str,
    state_vars: set[str],
) -> tuple[
    list[tuple[str, set[str]]],
    list[tuple[str, list[str], list[str], list[tuple[str, int]]]],
]:
    """Parse functions in a contract body.

    Returns:
        view_funcs: list of (funcName, {state vars read})
        mutating_funcs: list of (funcName, writes_before_call, writes_after_call,
                                 external_calls_with_line_offsets)
    """
    view_funcs: list[tuple[str, set[str]]] = []
    mutating_funcs: list[tuple[str, list[str], list[str], list[tuple[str, int]]]] = []

    for m in _RE_FUNC_DECL.finditer(contract_body):
        func_name = m.group(1)
        qualifiers = m.group(3).lower()
        # Find the opening brace of this function
        brace_pos = m.end() - 1
        body = _extract_brace_block(contract_body, brace_pos)
        body_stripped = _strip_comments(body)
        is_view = "view" in qualifiers or "pure" in qualifiers
        is_public = "external" in qualifiers or "public" in qualifiers

        if is_view and is_public:
            # Find state variables referenced in this view function body
            reads: set[str] = set()
            # Tokenize identifiers in the body
            identifiers = set(re.findall(r"\b(\w+)\b", body_stripped))
            reads = identifiers & state_vars
            if reads or func_name in _KNOWN_RISKY_VIEW_METHODS:
                view_funcs.append((func_name, reads))
        elif not is_view:
            # Mutating function — find state writes and external calls
            lines = body_stripped.splitlines()
            external_calls: list[tuple[str, int]] = []
            state_writes_before: list[str] = []
            state_writes_after: list[str] = []
            first_ext_call_line: int | None = None

            for line_idx, line in enumerate(lines):
                stripped = line.strip()
                if not stripped:
                    continue
                # Check for external call
                ext_m = _RE_EXTERNAL_CALL.search(stripped)
                if ext_m:
                    call_frag = stripped[:120].strip()
                    external_calls.append((call_frag, line_idx))
                    if first_ext_call_line is None:
                        first_ext_call_line = line_idx

                # Check for state variable writes
                for wm in _RE_STATE_WRITE.finditer(stripped):
                    var_name = wm.group(1)
                    if var_name not in state_vars:
                        continue
                    # Skip declarations (uint, address, etc.)
                    if re.match(
                        r"^\s*(?:uint|int|address|bool|bytes|string|mapping)",
                        stripped,
                    ):
                        continue
                    if first_ext_call_line is None:
                        if var_name not in state_writes_before:
                            state_writes_before.append(var_name)
                    else:
                        if var_name not in state_writes_after:
                            state_writes_after.append(var_name)

            if external_calls and (state_writes_before or state_writes_after):
                mutating_funcs.append((
                    func_name,
                    state_writes_before,
                    state_writes_after,
                    external_calls,
                ))

    return view_funcs, mutating_funcs


def _scan_read_only_reentrancy(
    repo: Path,
) -> list[ReadOnlyReentrancyEntry]:
    """Scan Solidity source files for read-only reentrancy surfaces.

    Finds view/pure functions returning mutable-state-derived values,
    cross-references against mutating functions that modify the same state
    while making external calls — the classic read-only reentrancy pattern.
    """
    sol_files = _collect_sol_files(repo)
    if not sol_files:
        return []

    results: list[ReadOnlyReentrancyEntry] = []

    for sol_file in sol_files:
        try:
            text = sol_file.read_text(errors="replace")
        except OSError:
            continue

        text = _strip_comments(text)

        # Find all contracts in this file
        for cm in _RE_CONTRACT_DECL.finditer(text):
            contract_name = cm.group(1)
            brace_pos = text.index("{", cm.end() - 1)
            contract_body = _extract_brace_block(text, brace_pos)

            # Extract state variable names from contract body
            state_vars: set[str] = set()
            # Only consider lines at the top level (not inside functions)
            # Walk the body and skip function blocks
            depth = 0
            for line in contract_body.splitlines():
                stripped = line.strip()
                depth += stripped.count("{") - stripped.count("}")
                if depth <= 0:
                    sv_m = _RE_STATE_VAR_DECL.match(line)
                    if sv_m:
                        state_vars.add(sv_m.group(1))

            if not state_vars:
                continue

            view_funcs, mutating_funcs = _parse_contract_functions(
                contract_body, state_vars,
            )

            if not view_funcs or not mutating_funcs:
                continue

            # Cross-reference: for each view function, check if any
            # mutating function writes to state vars it reads AND
            # makes external calls
            for view_name, reads in view_funcs:
                for mut_name, before, after, ext_calls in mutating_funcs:
                    written_vars = set(before) | set(after)
                    overlap = reads & written_vars
                    if not overlap:
                        continue

                    # Determine risk level
                    # Critical: state writes on both sides of external call
                    # AND view function reads from both sides
                    before_overlap = reads & set(before)
                    after_overlap = reads & set(after)
                    if before_overlap and after_overlap:
                        risk = "critical"
                        note = (
                            f"composing protocol calling "
                            f"{contract_name}.{view_name} during "
                            f"{contract_name}.{mut_name} callback sees "
                            f"stale {', '.join(sorted(after_overlap))}"
                        )
                    elif before_overlap and after:
                        risk = "critical"
                        note = (
                            f"{contract_name}.{view_name} reads state "
                            f"modified before external call in "
                            f"{contract_name}.{mut_name} — inconsistent "
                            f"view during callback window"
                        )
                    else:
                        risk = "high"
                        note = (
                            f"{contract_name}.{view_name} reads "
                            f"{', '.join(sorted(overlap))} modified by "
                            f"{contract_name}.{mut_name} which makes "
                            f"external calls"
                        )

                    # Boost risk if view function is a known risky method
                    if view_name in _KNOWN_RISKY_VIEW_METHODS and risk == "high":
                        risk = "critical"

                    # Use the first external call as representative
                    ext_call_text = ext_calls[0][0] if ext_calls else ""

                    results.append(ReadOnlyReentrancyEntry(
                        viewFunction=f"{contract_name}.{view_name}",
                        readsSlots=sorted(overlap),
                        dirtyDuring=ReadOnlyReentrancyDirtyWindow(
                            mutatingFunction=(
                                f"{contract_name}.{mut_name}"
                            ),
                            externalCallInWindow=ext_call_text,
                            slotsModifiedBeforeCall=before,
                            slotsModifiedAfterCall=after,
                        ),
                        risk=risk,
                        note=note,
                    ))

    return results


# ── Hook / callback inventory ──────────────────────────────────────────────

# Maps method names to hook type classification.
_HOOK_METHODS: dict[str, str] = {
    # Token transfer hooks (ERC-721, ERC-1155, ERC-777)
    "onERC721Received": "token-transfer",
    "onERC1155Received": "token-transfer",
    "onERC1155BatchReceived": "token-transfer",
    "tokensReceived": "token-transfer",
    "tokensToSend": "token-transfer",
    # Safe-transfer triggers (caller side)
    "safeTransferFrom": "token-transfer",
    "safeTransfer": "token-transfer",
    "_safeMint": "token-transfer",
    "safeBatchTransferFrom": "token-transfer",
    # Flash loan callbacks
    "onFlashLoan": "flash-loan",
    "executeOperation": "flash-loan",
    "receiveFlashLoan": "flash-loan",
    # DEX callbacks
    "uniswapV3SwapCallback": "dex-callback",
    "uniswapV3MintCallback": "dex-callback",
    "uniswapV3FlashCallback": "dex-callback",
    "pancakeV3SwapCallback": "dex-callback",
    # Protocol-specific callbacks
    "afterSwap": "protocol-callback",
    "beforeSwap": "protocol-callback",
    "afterInitialize": "protocol-callback",
    "beforeInitialize": "protocol-callback",
    "afterAddLiquidity": "protocol-callback",
    "afterRemoveLiquidity": "protocol-callback",
    "onRepay": "protocol-callback",
    "checkVault": "protocol-callback",
}

# Patterns that indicate a low-level call to a user-controlled address.
_RE_LOW_LEVEL_CALL = re.compile(
    r"(\w+)\.(call|delegatecall)\s*[({]",
)

# Patterns for fallback/receive hooks.
_RE_FALLBACK_RECEIVE = re.compile(
    r"\b(?:fallback|receive)\s*\(\s*\)\s+"
    r"(?:(?:external|payable|virtual|override)\s*)+\{",
)

# Guard patterns to detect reentrancy protection.
_RE_GUARD = re.compile(
    r"\bnonReentrant\b"
    r"|\bReentrancyGuard\b"
    r"|\b_status\s*!=\s*_ENTERED\b"
    r"|\btstore\b"
    r"|\btload\b"
    r"|\block\b",
    re.IGNORECASE,
)

# Pattern matching hook method calls (receiver.hookMethod(...)).
# Handles both `receiver.method(` and `TypeCast(expr).method(` patterns.
_HOOK_METHOD_ALT = "|".join(re.escape(m) for m in _HOOK_METHODS)
_RE_HOOK_CALL = re.compile(
    r"(?:(\w+)|(\w+)\s*\([^)]*\))\s*\.\s*(" + _HOOK_METHOD_ALT + r")\s*\(",
)

# More permissive function-declaration regex that handles custom modifiers
# (e.g. nonReentrant, onlyOwner) which _RE_FUNC_DECL doesn't capture.
_RE_FUNC_DECL_RELAXED = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)\s+"
    r"([^{;]*)\{",
)


def _detect_guards(func_body: str, contract_body: str, func_qualifiers: str) -> list[str]:
    """Detect reentrancy guards on a function."""
    guards: list[str] = []
    if "nonReentrant" in func_qualifiers or "nonReentrant" in func_body:
        guards.append("nonReentrant")
    if re.search(r"\b_status\s*!=\s*_ENTERED\b", func_body):
        guards.append("ReentrancyGuard (manual check)")
    if re.search(r"\btstore\b|\btload\b", func_body, re.IGNORECASE):
        guards.append("transient-storage-lock")
    if re.search(r"\brequire\s*\(\s*msg\.sender\s*==", func_body):
        guards.append("msg.sender check")
    return guards


def _find_public_functions(contract_body: str) -> list[str]:
    """Return names of public/external non-view functions in a contract."""
    result: list[str] = []
    for m in _RE_FUNC_DECL_RELAXED.finditer(contract_body):
        qualifiers = m.group(3).lower()
        if "view" in qualifiers or "pure" in qualifiers:
            continue
        if "external" in qualifiers or "public" in qualifiers:
            result.append(m.group(1) + "()")
    return result


def _scan_hook_inventory(
    repo: Path,
    value_flow: dict,
) -> list[HookInventoryEntry]:
    """Scan Solidity sources for hook/callback sites where external code gains execution."""
    sol_files = _collect_sol_files(repo)
    if not sol_files:
        return []

    # Gather value-flow transfer sites for cross-reference.
    vf_transfers: set[str] = set()
    for entry in value_flow.get("transferSites", []):
        fn = entry.get("function", "")
        if fn:
            vf_transfers.add(fn)
    for entry in value_flow.get("flowAnalysis", []):
        fn = entry.get("function", "")
        if fn:
            vf_transfers.add(fn)

    results: list[HookInventoryEntry] = []
    seen: set[tuple[str, str, str, int]] = set()

    for sol_file in sol_files:
        try:
            text = sol_file.read_text(errors="replace")
        except OSError:
            continue

        rel = str(sol_file.relative_to(repo))
        clean = _strip_comments(text)
        raw_lines = text.splitlines()

        for cm in _RE_CONTRACT_DECL.finditer(clean):
            contract_name = cm.group(1)
            brace_pos = clean.index("{", cm.end() - 1)
            contract_body = _extract_brace_block(clean, brace_pos)

            # Extract state vars for dirty-state analysis
            state_vars: set[str] = set()
            depth = 0
            for line in contract_body.splitlines():
                stripped = line.strip()
                depth += stripped.count("{") - stripped.count("}")
                if depth <= 0:
                    sv_m = _RE_STATE_VAR_DECL.match(line)
                    if sv_m:
                        state_vars.add(sv_m.group(1))

            # Get callback reach (all public non-view functions)
            callback_reach = _find_public_functions(contract_body)

            # Scan each function for hook sites
            for fm in _RE_FUNC_DECL_RELAXED.finditer(contract_body):
                func_name = fm.group(1)
                func_params = fm.group(2)
                func_qualifiers = fm.group(3)
                brace_start = contract_body.index("{", fm.end() - 1)
                func_body = _extract_brace_block(contract_body, brace_start)
                func_body_stripped = _strip_comments(func_body)

                func_sig = f"{func_name}({func_params})"
                guards = _detect_guards(func_body_stripped, contract_body, func_qualifiers)

                # Find state writes before and after each hook site
                func_lines = func_body_stripped.splitlines()

                # --- Check for hook method calls ---
                for line_idx, line in enumerate(func_lines):
                    stripped_line = line.strip()
                    if not stripped_line:
                        continue

                    # Hook method calls (safeTransfer, onFlashLoan, etc.)
                    for hm in _RE_HOOK_CALL.finditer(stripped_line):
                        receiver = hm.group(1) or hm.group(2)
                        method = hm.group(3)
                        if receiver in ("this", "super"):
                            continue
                        hook_type = _HOOK_METHODS[method]
                        hook_site = stripped_line[:120].strip()

                        # Find approximate line in original file
                        approx_line = _approx_line_number(raw_lines, func_name, stripped_line)

                        key = (rel, func_sig, hook_type, approx_line)
                        if key in seen:
                            continue
                        seen.add(key)

                        dirty = _dirty_state_at(func_lines, line_idx, state_vars)
                        val_at_risk = bool(
                            dirty
                            or func_name in vf_transfers
                            or any(func_name in t for t in vf_transfers)
                        )
                        risk = _hook_risk(hook_type, guards, dirty, val_at_risk)

                        results.append(HookInventoryEntry(
                            file=rel,
                            function=func_sig,
                            hookType=hook_type,
                            hookSite=hook_site,
                            line=approx_line,
                            dirtyState=dirty,
                            guards=guards,
                            callbackReach=callback_reach,
                            valueAtRisk=val_at_risk,
                            risk=risk,
                            note=_hook_note(contract_name, func_name, hook_type, guards, dirty),
                        ))

                    # Low-level .call/.delegatecall to user-controlled address
                    lm = _RE_LOW_LEVEL_CALL.search(stripped_line)
                    if lm:
                        target_var = lm.group(1)
                        call_type = lm.group(2)
                        hook_site = stripped_line[:120].strip()
                        approx_line = _approx_line_number(raw_lines, func_name, stripped_line)

                        key = (rel, func_sig, "low-level-call", approx_line)
                        if key in seen:
                            continue
                        seen.add(key)

                        dirty = _dirty_state_at(func_lines, line_idx, state_vars)
                        val_at_risk = bool(dirty) or func_name in vf_transfers
                        risk = _hook_risk("low-level-call", guards, dirty, val_at_risk)

                        results.append(HookInventoryEntry(
                            file=rel,
                            function=func_sig,
                            hookType="low-level-call",
                            hookSite=hook_site,
                            line=approx_line,
                            dirtyState=dirty,
                            guards=guards,
                            callbackReach=callback_reach,
                            valueAtRisk=val_at_risk,
                            risk=risk,
                            note=f"{target_var}.{call_type}() gives arbitrary execution to target",
                        ))

            # --- Check for fallback/receive as hook surfaces ---
            if _RE_FALLBACK_RECEIVE.search(contract_body):
                for fallback_m in _RE_FALLBACK_RECEIVE.finditer(contract_body):
                    matched = fallback_m.group(0)
                    fn_name = "receive()" if "receive" in matched else "fallback()"
                    approx_line = _approx_line_number(raw_lines, fn_name.replace("()", ""), matched.strip())

                    key = (rel, fn_name, "fallback-receive", approx_line)
                    if key in seen:
                        continue
                    seen.add(key)

                    results.append(HookInventoryEntry(
                        file=rel,
                        function=fn_name,
                        hookType="fallback-receive",
                        hookSite=matched.strip()[:120],
                        line=approx_line,
                        dirtyState=[],
                        guards=[],
                        callbackReach=callback_reach,
                        valueAtRisk=True,
                        risk="medium",
                        note=f"{contract_name}.{fn_name} gives execution to sender on ETH transfer",
                    ))

    return results


def _approx_line_number(raw_lines: list[str], func_name: str, target_line: str) -> int:
    """Find approximate 1-based line number of *target_line* within *func_name*."""
    in_func = False
    target_stripped = target_line.strip()
    for i, line in enumerate(raw_lines):
        if func_name in line and ("function" in line or "receive" in line or "fallback" in line):
            in_func = True
        if in_func and target_stripped and target_stripped in line:
            return i + 1
    # Fallback: search entire file
    for i, line in enumerate(raw_lines):
        if target_stripped and target_stripped in line:
            return i + 1
    return 0


def _dirty_state_at(
    func_lines: list[str],
    hook_line_idx: int,
    state_vars: set[str],
) -> list[str]:
    """Find state variables written before *hook_line_idx* (dirty when callback fires)."""
    dirty: list[str] = []
    for i in range(hook_line_idx):
        stripped = func_lines[i].strip()
        if not stripped:
            continue
        for wm in _RE_STATE_WRITE.finditer(stripped):
            var = wm.group(1)
            if var in state_vars and var not in dirty:
                # Skip local variable declarations
                if re.match(r"^\s*(?:uint|int|address|bool|bytes|string|mapping)", stripped):
                    continue
                dirty.append(var)
    return dirty


def _hook_risk(hook_type: str, guards: list[str], dirty: list[str], value_at_risk: bool) -> str:
    """Classify risk for a hook site."""
    if guards:
        if dirty and value_at_risk:
            return "medium"
        return "low"
    # No guards
    if dirty and value_at_risk:
        return "critical"
    if dirty or value_at_risk:
        return "high"
    if hook_type in ("low-level-call", "flash-loan"):
        return "high"
    return "medium"


def _hook_note(
    contract_name: str,
    func_name: str,
    hook_type: str,
    guards: list[str],
    dirty: list[str],
) -> str:
    """Generate a human-readable note for a hook site."""
    parts: list[str] = []
    if guards:
        parts.append(f"guarded by {', '.join(guards)}")
    else:
        parts.append("no reentrancy guard")
    if dirty:
        parts.append(f"state dirty: {', '.join(dirty)}")
    if hook_type == "token-transfer":
        parts.append("external code gets execution during token transfer")
    elif hook_type == "flash-loan":
        parts.append("borrower gets execution with borrowed funds")
    elif hook_type == "dex-callback":
        parts.append("protocol gets callback during swap")
    elif hook_type == "protocol-callback":
        parts.append("composing protocol triggers callback")
    elif hook_type == "low-level-call":
        parts.append("arbitrary execution to target")
    elif hook_type == "fallback-receive":
        parts.append("receiver gets execution on ETH transfer")
    return " — ".join(parts)


# ── Mermaid classDiagram parsing ───────────────────────────────────────────

_MERMAID_CLASS_IMPL = re.compile(
    r"^\s*(\S+)\s+\.\.\|>\s+(\S+)", re.MULTILINE
)
_MERMAID_CLASS_INHERIT = re.compile(
    r"^\s*(\S+)\s+--\|>\s+(\S+)", re.MULTILINE
)
_MERMAID_CLASS_DECL = re.compile(
    r"^\s*class\s+(\S+)\s*[\{~]", re.MULTILINE
)
_MERMAID_CLASS_ANNOTATION = re.compile(
    r"^\s*<<(\w+)>>\s*$", re.MULTILINE
)


def parse_mermaid_class_diagram(content: str) -> MermaidClassDiagram:
    """Parse a Mermaid ``classDiagram`` into a :class:`MermaidClassDiagram`.

    Edge conventions:
    - ``Struct ..|> Trait``  → struct implements trait (``impl Trait for Struct``)
    - ``Child --|> Parent``  → supertrait bound (``trait Child: Parent``)
    """
    impl_edges: list[tuple[str, str]] = []
    super_edges: list[tuple[str, str]] = []
    trait_set: set[str] = set()
    struct_set: set[str] = set()

    for m in _MERMAID_CLASS_IMPL.finditer(content):
        struct, trait = m.group(1), m.group(2)
        impl_edges.append((struct, trait))
        struct_set.add(struct)
        trait_set.add(trait)

    for m in _MERMAID_CLASS_INHERIT.finditer(content):
        child, parent = m.group(1), m.group(2)
        super_edges.append((child, parent))
        trait_set.add(child)
        trait_set.add(parent)

    # Also pick up class declarations to catch orphan traits/structs
    for m in _MERMAID_CLASS_DECL.finditer(content):
        name = m.group(1)
        # If it's a target of ..|> it's a trait. If a source of ..|> it's a struct..
        # Classes not on any edge: check if <<trait>> annotation follows
        pos = m.end()
        # Scan ahead for <<trait>> or <<struct>>
        block_end = content.find("}", pos)
        if block_end == -1:
            block_end = len(content)
        block = content[pos:block_end]
        if re.search(r"<<trait>>", block) or re.search(r"<<interface>>", block):
            trait_set.add(name)
        elif name not in trait_set:
            struct_set.add(name)

    # Structs that appear as supertrait targets are actually traits
    for child, parent in super_edges:
        struct_set.discard(child)
        struct_set.discard(parent)

    return MermaidClassDiagram(
        traits=sorted(trait_set),
        structs=sorted(struct_set),
        implEdges=impl_edges,
        supertraitEdges=super_edges,
    )


def parse_mermaid_class_file(path: Path) -> MermaidClassDiagram | None:
    """Read a Mermaid file and parse as a classDiagram. Returns ``None`` on error."""
    try:
        content = path.read_text(errors="replace")
    except OSError:
        return None
    if "classDiagram" not in content:
        return None
    return parse_mermaid_class_diagram(content)


# ── Trait analysis functions ───────────────────────────────────────────────

# Auth-related trait names (case-insensitive matching)
_AUTH_TRAITS = {
    "auth", "ownable", "accesscontrol", "rolebasedaccesscontrol",
    "rbac", "multisig", "customaccountinterface", "admin",
    "pausable", "guardian",
}

# Upgrade-related trait names
_UPGRADE_TRAITS = {
    "upgradeable", "upgradeablerbac", "proxy", "migratable",
    "versionable",
}


def extract_trait_hierarchy(diagram: MermaidClassDiagram) -> TraitHierarchyFacts:
    """Build supertrait DAG, compute depths, identify roots and leaves."""
    # supertraits: child → [parents]
    supertraits: dict[str, list[str]] = defaultdict(list)
    children: set[str] = set()
    parents: set[str] = set()
    for child, parent in diagram.supertraitEdges:
        supertraits[child].append(parent)
        children.add(child)
        parents.add(parent)

    all_traits = set(diagram.traits)
    roots = sorted(all_traits - children)  # never a child
    leaves = sorted(all_traits - parents)  # never a parent

    # Compute depth via BFS from roots (depth = longest path from any root)
    depth: dict[str, int] = {}
    # Build child→parents adj already have it. Build parent→children for BFS.
    parent_to_children: dict[str, list[str]] = defaultdict(list)
    for child, parent in diagram.supertraitEdges:
        parent_to_children[parent].append(child)

    # Initialize roots at depth 0
    queue = list(roots)
    for r in roots:
        depth[r] = 0
    # Also set depth 0 for traits with no supertrait edges at all
    for t in all_traits:
        if t not in supertraits and t not in depth:
            depth[t] = 0
            queue.append(t)

    while queue:
        node = queue.pop(0)
        for child in parent_to_children.get(node, []):
            new_depth = depth[node] + 1
            if child not in depth or new_depth > depth[child]:
                depth[child] = new_depth
                queue.append(child)

    return TraitHierarchyFacts(
        supertraits=dict(supertraits),
        depth=depth,
        roots=roots,
        leaves=leaves,
    )


def extract_auth_trait_graph(
    diagram: MermaidClassDiagram,
    hierarchy: TraitHierarchyFacts,
) -> AuthTraitGraph:
    """Identify which structs/traits carry auth semantics (direct or inherited)."""
    # Determine which traits are auth traits
    direct_auth: set[str] = set()
    for t in diagram.traits:
        if t.lower() in _AUTH_TRAITS:
            direct_auth.add(t)

    # Auth traits inherited via supertrait chain
    inherited_auth: set[str] = set()
    # BFS: if a trait has a supertrait that is auth, it inherits auth
    changed = True
    auth_set = set(direct_auth)
    while changed:
        changed = False
        for child, parents in hierarchy.supertraits.items():
            if child not in auth_set:
                for p in parents:
                    if p in auth_set:
                        auth_set.add(child)
                        inherited_auth.add(child)
                        changed = True
                        break

    all_auth = direct_auth | inherited_auth

    entries: list[AuthTraitEntry] = []
    unprotected: list[str] = []

    for s in diagram.structs:
        # What traits does this struct implement?
        impl_traits = [t for st, t in diagram.implEdges if st == s]
        auth_traits = [t for t in impl_traits if t in all_auth]
        if auth_traits:
            entries.append(AuthTraitEntry(
                node=s,
                authTraits=auth_traits,
                inherited=any(t in inherited_auth for t in auth_traits),
                note=f"{s} implements {', '.join(auth_traits)}",
            ))
        else:
            unprotected.append(s)

    # Also tag traits themselves if relevant
    for t in diagram.traits:
        if t in all_auth:
            entries.append(AuthTraitEntry(
                node=t,
                authTraits=[t] if t in direct_auth else [],
                inherited=t in inherited_auth,
                note=f"trait {t} {'is' if t in direct_auth else 'inherits'} auth",
            ))

    return AuthTraitGraph(
        entries=entries,
        unprotectedStructs=sorted(unprotected),
    )


def compute_trait_surface(diagram: MermaidClassDiagram) -> list[TraitSurfaceEntry]:
    """Compute trait-implementation surface for each struct ("blast radius")."""
    struct_traits: dict[str, list[str]] = defaultdict(list)
    for struct, trait in diagram.implEdges:
        struct_traits[struct].append(trait)

    entries: list[TraitSurfaceEntry] = []
    for struct in sorted(struct_traits):
        traits = struct_traits[struct]
        count = len(traits)
        if count >= 10:
            risk = "critical"
        elif count >= 6:
            risk = "high"
        elif count >= 3:
            risk = "medium"
        else:
            risk = "low"
        entries.append(TraitSurfaceEntry(
            struct=struct,
            traits=sorted(traits),
            traitCount=count,
            risk=risk,
        ))

    return sorted(entries, key=lambda e: e.traitCount, reverse=True)


def detect_privilege_escalation_paths(
    diagram: MermaidClassDiagram,
    hierarchy: TraitHierarchyFacts,
) -> list[PrivilegeEscalationEntry]:
    """Find structs that reach auth/upgrade traits through supertrait chains."""
    # Build resolved supertrait closure for each trait
    closure: dict[str, set[str]] = {}

    def _resolve(trait: str, visiting: frozenset[str] = frozenset()) -> set[str]:
        if trait in closure:
            return closure[trait]
        if trait in visiting:
            return {trait}  # cyclic supertrait edge — stop (#930)
        result: set[str] = {trait}
        for parent in hierarchy.supertraits.get(trait, []):
            result |= _resolve(parent, visiting | {trait})
        closure[trait] = result
        return result

    for t in diagram.traits:
        _resolve(t)

    sensitive = _AUTH_TRAITS | _UPGRADE_TRAITS
    entries: list[PrivilegeEscalationEntry] = []

    for struct in diagram.structs:
        impl_traits = [t for s, t in diagram.implEdges if s == struct]
        for trait in impl_traits:
            resolved = closure.get(trait, {trait})
            escalation_targets = [
                r for r in resolved
                if r.lower() in sensitive and r != trait
            ]
            if escalation_targets:
                # Build the path from the impl trait to the sensitive one
                path = [struct, trait] + escalation_targets[:1]
                risk = "high" if any(
                    t.lower() in _UPGRADE_TRAITS for t in escalation_targets
                ) else "medium"
                entries.append(PrivilegeEscalationEntry(
                    struct=struct,
                    path=path,
                    escalationTraits=sorted(escalation_targets),
                    risk=risk,
                    note=f"{struct} via {trait} reaches {', '.join(escalation_targets)}",
                ))

    return entries


def check_interface_completeness(
    diagram: MermaidClassDiagram,
    scope_contracts: set[str] | None = None,
) -> list[InterfaceCompletenessEntry]:
    """For each trait, identify which in-scope structs implement it (and which don't)."""
    # trait → list of implementors
    trait_impls: dict[str, list[str]] = defaultdict(list)
    for struct, trait in diagram.implEdges:
        trait_impls[trait].append(struct)

    all_structs = set(diagram.structs)
    if scope_contracts:
        all_structs &= scope_contracts

    entries: list[InterfaceCompletenessEntry] = []
    for trait in sorted(diagram.traits):
        implementors = sorted(trait_impls.get(trait, []))
        # Only flag traits that are partially implemented (not all, not none)
        impl_set = set(implementors) & all_structs
        missing = sorted(all_structs - impl_set)
        if implementors:  # only report traits with at least one implementor
            note = ""
            if missing and len(impl_set) > 0:
                note = f"partial: {len(impl_set)}/{len(all_structs)} structs"
            entries.append(InterfaceCompletenessEntry(
                trait=trait,
                implementors=implementors,
                implementorCount=len(implementors),
                missing=missing,
                note=note,
            ))

    return entries


def extract_cross_contract_trust(
    diagram: MermaidClassDiagram,
) -> list[CrossContractTrustEntry]:
    """Identify trust boundaries where structs depend on cross-cutting traits."""
    # Traits implemented by multiple structs form cross-contract boundaries
    trait_structs: dict[str, list[str]] = defaultdict(list)
    for struct, trait in diagram.implEdges:
        trait_structs[trait].append(struct)

    cross_traits = {
        t: structs for t, structs in trait_structs.items()
        if len(structs) >= 2
    }

    entries: list[CrossContractTrustEntry] = []
    seen: set[str] = set()

    for struct in diagram.structs:
        impl_traits = [t for s, t in diagram.implEdges if s == struct]
        external = [t for t in impl_traits if t in cross_traits]
        if not external or struct in seen:
            continue
        seen.add(struct)

        boundary_edges: list[TrustBoundaryEdge] = []
        for t in external:
            for other in cross_traits[t]:
                if other != struct:
                    boundary_edges.append(TrustBoundaryEdge(
                        fromNode=struct,
                        toNode=other,
                        edgeType=f"shared-trait:{t}",
                        crossesBoundary=True,
                    ))

        risk = "high" if len(external) >= 3 else (
            "medium" if len(external) >= 2 else "low"
        )
        entries.append(CrossContractTrustEntry(
            struct=struct,
            externalTraits=sorted(external),
            boundaryEdges=boundary_edges,
            risk=risk,
            note=f"{struct} shares {len(external)} traits across contracts",
        ))

    return entries


def analyze_upgrade_topology(
    diagram: MermaidClassDiagram,
    hierarchy: TraitHierarchyFacts,
) -> list[UpgradeTopologyEntry]:
    """Find structs with upgrade capability and who controls them."""
    # Resolve full supertrait closure
    closure: dict[str, set[str]] = {}

    def _resolve(trait: str, visiting: frozenset[str] = frozenset()) -> set[str]:
        if trait in closure:
            return closure[trait]
        if trait in visiting:
            return {trait}  # cyclic supertrait edge — stop (#930)
        result: set[str] = {trait}
        for parent in hierarchy.supertraits.get(trait, []):
            result |= _resolve(parent, visiting | {trait})
        closure[trait] = result
        return result

    for t in diagram.traits:
        _resolve(t)

    entries: list[UpgradeTopologyEntry] = []
    for struct in diagram.structs:
        impl_traits = [t for s, t in diagram.implEdges if s == struct]

        # Check direct and inherited upgrade traits
        upgrade_traits: list[str] = []
        controlling: list[str] = []
        for trait in impl_traits:
            resolved = closure.get(trait, {trait})
            for r in resolved:
                if r.lower() in _UPGRADE_TRAITS and r not in upgrade_traits:
                    upgrade_traits.append(r)
            for r in resolved:
                if r.lower() in _AUTH_TRAITS and r not in controlling:
                    controlling.append(r)

        if not upgrade_traits:
            continue

        risk = "critical" if not controlling else (
            "high" if len(upgrade_traits) > 1 else "medium"
        )
        entries.append(UpgradeTopologyEntry(
            struct=struct,
            upgradeTraits=sorted(upgrade_traits),
            controllingTraits=sorted(controlling),
            risk=risk,
            note=f"{struct} upgradeable via {', '.join(upgrade_traits)}"
                 + (f", controlled by {', '.join(controlling)}" if controlling else ", NO AUTH CONTROL"),
        ))

    return entries


def run_trait_analysis(
    diagram: MermaidClassDiagram,
    scope_contracts: set[str] | None = None,
) -> TraitAnalysis:
    """Run all trait analysis passes on a parsed Mermaid classDiagram."""
    hierarchy = extract_trait_hierarchy(diagram)
    auth_graph = extract_auth_trait_graph(diagram, hierarchy)
    surface = compute_trait_surface(diagram)
    escalation = detect_privilege_escalation_paths(diagram, hierarchy)
    completeness = check_interface_completeness(diagram, scope_contracts)
    trust = extract_cross_contract_trust(diagram)
    upgrade = analyze_upgrade_topology(diagram, hierarchy)

    return TraitAnalysis(
        hierarchy=hierarchy,
        authGraph=auth_graph,
        traitSurface=surface,
        privilegeEscalation=escalation,
        interfaceCompleteness=completeness,
        crossContractTrust=trust,
        upgradeTopology=upgrade,
    )


# ── Orchestrator ───────────────────────────────────────────────────────────


# ── CFG security analysis ─────────────────────────────────────────────────

_CC_HIGH_THRESHOLD = 6
_CC_CRITICAL_THRESHOLD = 10
_LOOP_THRESHOLD = 3
_UNREACHABLE_THRESHOLD = 3

_RE_VALUE_FN = re.compile(
    r"(?i)(?:transfer|mint|burn|redeem|withdraw|deposit|liquidat|repay|borrow"
    r"|swap|stake|unstake|claim|collect|harvest)"
)
_RE_GOVERNANCE_FN = re.compile(
    r"(?i)(?:propose|execute|queue|cancel|vote|timelock|schedule|approve)"
)
_RE_AUTH_FN = re.compile(
    r"(?i)(?:initialize|upgrade|setOwner|setAdmin|grant|revoke|renounce|pause|unpause)"
)

_CFG_PREFIX_RE = re.compile(r"^cfg/\.-?|\.dot$")


def _clean_cfg_name(raw: str) -> str:
    """Strip ``cfg/.-`` prefix and ``.dot`` suffix from a cfgFact function name."""
    return _CFG_PREFIX_RE.sub("", raw)


def analyze_cfg_hotspots(
    cfg_facts: list[CfgFact],
    call_facts: CallGraphFacts,
    hook_facts: list[HookInventoryEntry],
) -> list[CfgComplexityHotspot]:
    """Identify security-relevant CFG complexity hotspots.

    Flags functions with high cyclomatic complexity (CC ≥ 6), excessive
    back-edges (loops ≥ 3), significant unreachable blocks (≥ 3), or risky
    combinations thereof — cross-referenced against the hook inventory and
    call-graph fan-in data for further context.
    """
    hook_functions: set[str] = {h.function.split("(")[0] for h in hook_facts}
    high_fanin: set[str] = {
        fm.function for fm in call_facts.fanMetrics if fm.fanIn >= _FAN_IN_THRESHOLD
    }

    results: list[CfgComplexityHotspot] = []

    for fact in cfg_facts:
        # Only real-function CFGs; call-graph overview files lack ".-" in name
        if ".-" not in fact.function:
            continue

        clean = _clean_cfg_name(fact.function)
        fn_only = (
            clean.split("-", 1)[-1].split("(")[0] if "-" in clean else clean
        )

        cc = fact.cyclomaticComplexity
        loops = fact.loops
        unreachable = fact.unreachableBlocks

        if (
            cc < _CC_HIGH_THRESHOLD
            and loops < _LOOP_THRESHOLD
            and unreachable < _UNREACHABLE_THRESHOLD
        ):
            continue

        reasons: list[str] = []
        tier = "medium"

        if cc >= _CC_CRITICAL_THRESHOLD:
            reasons.append(f"very high cyclomatic complexity (CC={cc})")
            tier = "critical"
        elif cc >= _CC_HIGH_THRESHOLD:
            reasons.append(f"high cyclomatic complexity (CC={cc})")
            tier = "high"

        if loops >= _LOOP_THRESHOLD:
            reasons.append(f"{loops} back-edges (loop risk)")
            if tier == "medium":
                tier = "high"

        if unreachable >= _UNREACHABLE_THRESHOLD:
            reasons.append(f"{unreachable} unreachable blocks")
            # Unreachable + high CC escalates to critical
            if cc >= _CC_HIGH_THRESHOLD and tier != "critical":
                tier = "critical"
            elif tier == "medium":
                tier = "high"

        # Escalate medium → high for security-sensitive function names
        is_value = bool(_RE_VALUE_FN.search(fn_only))
        is_gov = bool(_RE_GOVERNANCE_FN.search(fn_only))
        is_auth = bool(_RE_AUTH_FN.search(fn_only))
        if (is_value or is_gov or is_auth) and tier == "medium":
            tier = "high"
            reasons.append("security-sensitive function name")

        has_hook = fn_only in hook_functions or fact.contract in hook_functions
        is_hi_fi = clean in high_fanin or fact.contract in high_fanin

        note_parts: list[str] = []
        if fact.contract:
            note_parts.append(f"{fact.contract}.{fn_only}")
        else:
            note_parts.append(fn_only)
        if is_value:
            note_parts.append("value-moving")
        if is_gov:
            note_parts.append("governance")
        if is_auth:
            note_parts.append("auth-critical")
        if has_hook:
            note_parts.append("has-hook-callback")

        results.append(
            CfgComplexityHotspot(
                function=clean,
                contract=fact.contract,
                cyclomaticComplexity=cc,
                loops=loops,
                unreachableBlocks=unreachable,
                riskTier=tier,
                riskReasons=reasons,
                hasHookCallback=has_hook,
                isHighFanIn=is_hi_fi,
                note=" — ".join(note_parts),
            )
        )

    _tier_order = {"critical": 0, "high": 1, "medium": 2}
    results.sort(
        key=lambda h: (_tier_order.get(h.riskTier, 9), -h.cyclomaticComplexity)
    )
    return results


def find_external_call_cycles(
    call_facts: CallGraphFacts,
    cfg_facts: list[CfgFact],
) -> list[ExternalCallCycle]:
    """Extract multi-hop call cycles that involve external calls.

    Single-node self-loops are excluded.  Each returned entry is enriched
    with CFG-level complexity data (max CC, presence of unreachable blocks)
    for the nodes in the cycle.
    """
    # Build a CFG lookup keyed by clean name and by contract.function
    cfg_by_name: dict[str, CfgFact] = {}
    for f in cfg_facts:
        if ".-" not in f.function:
            continue
        clean = _clean_cfg_name(f.function)
        cfg_by_name[clean] = f
        fn_part = clean.split("-", 1)[-1] if "-" in clean else clean
        contract_part = clean.split("-")[0] if "-" in clean else ""
        if contract_part:
            cfg_by_name[f"{contract_part}.{fn_part.split('(')[0]}"] = f

    results: list[ExternalCallCycle] = []
    for cycle in call_facts.cycles:
        if len(cycle.nodes) < 2:
            continue
        if not cycle.involvesExternalCall:
            continue

        cycle_set = set(cycle.nodes)
        ext_in_cycle = [
            e.toFunction
            for e in call_facts.externalCalls
            if e.fromFunction in cycle_set
        ]

        max_cc = 0
        has_unreachable = False
        for node in cycle.nodes:
            fact = cfg_by_name.get(node)
            if fact:
                max_cc = max(max_cc, fact.cyclomaticComplexity)
                if fact.unreachableBlocks > 0:
                    has_unreachable = True

        hop_count = len(cycle.nodes)
        if hop_count >= 3 and max_cc >= _CC_HIGH_THRESHOLD:
            risk = "critical"
        elif hop_count >= 3 or max_cc >= _CC_HIGH_THRESHOLD:
            risk = "high"
        else:
            risk = "medium"

        note = (
            f"{hop_count}-hop cycle with external call(s); "
            f"max node CC={max_cc}"
        )
        if has_unreachable:
            note += "; unreachable blocks present in cycle path"

        results.append(
            ExternalCallCycle(
                cycleNodes=cycle.nodes,
                hopCount=hop_count,
                externalCallsInCycle=ext_in_cycle[:5],
                maxNodeComplexity=max_cc,
                hasUnreachableInCycle=has_unreachable,
                riskLevel=risk,
                note=note,
            )
        )

    results.sort(key=lambda c: (-c.hopCount, -c.maxNodeComplexity))
    return results


def analyze_dead_code_hotspots(
    cfg_facts: list[CfgFact],
    call_facts: CallGraphFacts,
) -> list[DeadCodeHotspot]:
    """Flag functions with unreachable CFG blocks in security-critical paths.

    Unreachable code in governance, auth, or value-moving functions often
    indicates dead guard logic — branches that can never trigger, leaving
    code permanently without the intended protection.
    """
    high_fanin: set[str] = {
        fm.function for fm in call_facts.fanMetrics if fm.fanIn >= _FAN_IN_THRESHOLD
    }

    results: list[DeadCodeHotspot] = []

    for fact in cfg_facts:
        if ".-" not in fact.function:
            continue
        if fact.unreachableBlocks < _UNREACHABLE_THRESHOLD:
            continue

        clean = _clean_cfg_name(fact.function)
        fn_only = (
            clean.split("-", 1)[-1].split("(")[0] if "-" in clean else clean
        )

        contexts: list[str] = []
        if _RE_VALUE_FN.search(fn_only):
            contexts.append("value-moving")
        if _RE_GOVERNANCE_FN.search(fn_only):
            contexts.append("governance")
        if _RE_AUTH_FN.search(fn_only):
            contexts.append("auth")
        if clean in high_fanin or fact.contract in high_fanin:
            contexts.append("high-fan-in")

        # Report if security context is present OR block count is very high
        if not contexts and fact.unreachableBlocks < 5:
            continue

        if "governance" in contexts or "auth" in contexts or "value-moving" in contexts:
            risk = "high"
        else:
            risk = "medium"

        sec_ctx = ", ".join(contexts) if contexts else "structurally-complex"
        note = (
            f"{fact.unreachableBlocks} unreachable blocks in {clean} "
            f"({sec_ctx}) — dead guard paths may represent permanently-unprotected logic"
        )

        results.append(
            DeadCodeHotspot(
                function=clean,
                contract=fact.contract,
                unreachableBlocks=fact.unreachableBlocks,
                cyclomaticComplexity=fact.cyclomaticComplexity,
                securityContext=sec_ctx,
                riskLevel=risk,
                note=note,
            )
        )

    results.sort(key=lambda d: -d.unreachableBlocks)
    return results


# ── Access-control & reentrancy path analysis ──────────────────────────────
#
# Four graph-security analyses that stitch the source-level guard/sink facts
# onto the call graph:
#   1. access-control reachability — guard-free path from a public entry to a
#      privileged/dangerous sink;
#   2. guard-dominator verdicts    — does a guard dominate *every* path to a
#      sink (a true choke-point) or is it bypassable;
#   3. cross-function reentrancy    — a shared-state write after external
#      execution reachable from an unguarded public entry (CEI violation that
#      spans function/contract boundaries);
#   4. subsystem detection          — tightly-coupled function clusters, a
#      review-lane scoping aid.

# Access-control modifiers (caller restriction). `only<X>` is the dominant
# convention; a denylist drops look-alikes that restrict *context*, not caller.
_RE_ONLY_MODIFIER = re.compile(r"\bonly[A-Z]\w*")
_ACCESS_MODIFIER_DENY = frozenset({"onlyInitializing", "onlyProxy"})
_ACCESS_EXTRA_MODIFIERS = frozenset({
    "auth", "restricted", "requiresAuth", "authorized", "requiresRole",
    "adminOnly", "ownerOnly", "governanceOnly",
})
_RE_ACCESS_BODY = re.compile(
    r"require\s*\(\s*msg\.sender\s*==|"
    r"\bhasRole\s*\(|\b_checkRole\s*\(|\b_checkOwner\s*\(|"
    r"if\s*\(\s*msg\.sender\s*!=|"
    r"_msgSender\(\)\s*==\s*owner",
)

# Indexed (mapping / array) state write: ``bal[x] = v`` / ``bal[x] += v``.
# _RE_STATE_WRITE only catches scalar ``x = v``, so mapping writes — the common
# case in accounting code — were invisible to the reentrancy path analysis.
_RE_STATE_WRITE_INDEXED = re.compile(
    r"\b(\w+)\s*\[[^\]]*\]\s*(?:=(?!=)|(?:\+|-|\*|/|%|\||\&|\^)=)",
)

# Sensitive-sink categories, most-dangerous first (used for risk ordering).
_SINK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("delegatecall", re.compile(r"\.delegatecall\s*[({]")),
    ("selfdestruct", re.compile(r"\bselfdestruct\s*\(|\bsuicide\s*\(")),
    ("upgrade", re.compile(
        r"\b_authorizeUpgrade\b|\bupgradeTo(?:AndCall)?\s*\(|"
        r"\b_upgradeToAndCall\b|\bsetImplementation\s*\(|"
        r"\b_setImplementation\s*\(",
    )),
    ("privilege-grant", re.compile(
        r"\b_?grantRole\s*\(|\b_setupRole\s*\(|\b_?transferOwnership\s*\(|"
        r"\bsetOwner\s*\(|\b_setRoleAdmin\s*\(|\brenounceOwnership\s*\(",
    )),
    ("mint", re.compile(r"\b_mint\s*\(|(?<![.\w])mint\s*\(")),
    ("arbitrary-call", re.compile(r"\.call\s*\{")),
]

_SINK_SEVERITY: dict[str, str] = {
    "delegatecall": "critical",
    "selfdestruct": "critical",
    "upgrade": "critical",
    "privilege-grant": "high",
    "mint": "high",
    "arbitrary-call": "high",
}

_SEV_RANK: dict[str, int] = {"critical": 3, "high": 2, "medium": 1, "low": 0}


@dataclass
class _FnProfile:
    """Source-derived facts about one ``Contract.function`` node."""
    name: str = ""
    contract: str = ""
    visibility: str = ""              # external|public|internal|private
    isView: bool = False
    accessGuards: list[str] = field(default_factory=list)
    reentrancyGuards: list[str] = field(default_factory=list)
    sinkCategories: list[str] = field(default_factory=list)
    extCallLines: list[int] = field(default_factory=list)
    stateWrites: list[tuple[str, int]] = field(default_factory=list)
    stateReads: list[str] = field(default_factory=list)
    internalCalls: list[tuple[str, int]] = field(default_factory=list)

    @property
    def isEntry(self) -> bool:
        return self.visibility in ("external", "public") and not self.isView

    @property
    def isAccessGuarded(self) -> bool:
        return bool(self.accessGuards)

    @property
    def isReentrancyGuarded(self) -> bool:
        return bool(self.reentrancyGuards)

    @property
    def makesExternalCall(self) -> bool:
        return bool(self.extCallLines)


def _visibility_of(qualifiers: str) -> str:
    q = qualifiers.lower()
    for vis in ("external", "public", "internal", "private"):
        if re.search(rf"\b{vis}\b", q):
            return vis
    return ""


def _detect_access_control(qualifiers: str, body: str) -> list[str]:
    """Detect caller-restricting (authorization) guards on a function."""
    guards: list[str] = []
    for m in _RE_ONLY_MODIFIER.finditer(qualifiers):
        mod = m.group(0)
        if mod not in _ACCESS_MODIFIER_DENY and mod not in guards:
            guards.append(mod)
    for mod in _ACCESS_EXTRA_MODIFIERS:
        if re.search(rf"\b{re.escape(mod)}\b", qualifiers) and mod not in guards:
            guards.append(mod)
    if _RE_ACCESS_BODY.search(body) and "msg.sender-check" not in guards:
        guards.append("msg.sender-check")
    return guards


def _classify_sink(body: str) -> list[str]:
    """Return the sensitive-operation categories present in *body*."""
    cats: list[str] = []
    for cat, pat in _SINK_PATTERNS:
        if pat.search(body) and cat not in cats:
            cats.append(cat)
    return cats


def _var_is_read(var: str, body: str) -> bool:
    """True if *var*'s value is read anywhere in *body*.

    An occurrence that is only a plain-assignment target (``x =`` / ``x[i] =``,
    but not ``==`` or a compound ``+=``) does not count as a read; ``x += y``,
    ``if (x ...)``, and ``y = x`` all do. This separates write-only state from
    genuinely-read state (naive identifier presence counts the LHS as a read).
    """
    for m in re.finditer(rf"\b{re.escape(var)}\b", body):
        rest = body[m.end():]
        if re.match(r"\s*(?:\[[^\]]*\]\s*)?=(?!=)", rest):
            continue  # pure write target — not a read of the value
        return True
    return False


def _contract_state_vars(contract_body: str) -> set[str]:
    """Extract top-level state-variable names from a contract body."""
    state_vars: set[str] = set()
    depth = 0
    for line in contract_body.splitlines():
        stripped = line.strip()
        depth += stripped.count("{") - stripped.count("}")
        if depth <= 0:
            sv_m = _RE_STATE_VAR_DECL.match(line)
            if sv_m:
                state_vars.add(sv_m.group(1))
    return state_vars


def _build_function_profiles(repo: Path) -> dict[str, _FnProfile]:
    """Parse in-scope Solidity into per-function guard/sink/flow profiles."""
    profiles: dict[str, _FnProfile] = {}
    for sol_file in _collect_sol_files(repo):
        try:
            text = sol_file.read_text(errors="replace")
        except OSError:
            continue
        clean = _strip_comments(text)
        for cm in _RE_CONTRACT_DECL.finditer(clean):
            contract = cm.group(1)
            try:
                brace_pos = clean.index("{", cm.end() - 1)
            except ValueError:
                continue
            body = _extract_brace_block(clean, brace_pos)
            state_vars = _contract_state_vars(body)

            # Declared function names in this contract (for internal-call
            # resolution).
            declared: set[str] = {
                fm.group(1) for fm in _RE_FUNC_DECL_RELAXED.finditer(body)
            }

            for fm in _RE_FUNC_DECL_RELAXED.finditer(body):
                fname = fm.group(1)
                qualifiers = fm.group(3)
                try:
                    fbrace = body.index("{", fm.end() - 1)
                except ValueError:
                    continue
                fbody = _extract_brace_block(body, fbrace)
                key = f"{contract}.{fname}"
                prof = _FnProfile(
                    name=key,
                    contract=contract,
                    visibility=_visibility_of(qualifiers),
                    isView=bool(re.search(r"\b(view|pure)\b", qualifiers.lower())),
                    accessGuards=_detect_access_control(qualifiers, fbody),
                    reentrancyGuards=_detect_guards(fbody, body, qualifiers),
                    sinkCategories=_classify_sink(fbody),
                )
                for idx, line in enumerate(fbody.splitlines()):
                    if _RE_EXTERNAL_CALL.search(line):
                        prof.extCallLines.append(idx)
                    is_decl = bool(re.match(
                        r"^\s*(?:uint|int|address|bool|bytes|string|mapping)",
                        line,
                    ))
                    for wm in _RE_STATE_WRITE.finditer(line):
                        var = wm.group(1)
                        if var in state_vars and not is_decl:
                            prof.stateWrites.append((var, idx))
                    for wm in _RE_STATE_WRITE_INDEXED.finditer(line):
                        var = wm.group(1)
                        if var in state_vars and (var, idx) not in prof.stateWrites:
                            prof.stateWrites.append((var, idx))
                    for cmatch in re.finditer(r"(?<![.\w])(\w+)\s*\(", line):
                        callee = cmatch.group(1)
                        if callee in declared and callee != fname:
                            prof.internalCalls.append((f"{contract}.{callee}", idx))
                # State reads: state vars whose *value* is read (excludes pure
                # assignment targets so write-only state is distinguishable).
                referenced = set(re.findall(r"\b(\w+)\b", fbody)) & state_vars
                prof.stateReads = sorted(
                    v for v in referenced if _var_is_read(v, fbody)
                )
                # Last profile for a duplicated name wins; acceptable.
                profiles[key] = prof
    return profiles


def _source_call_adjacency(
    profiles: dict[str, _FnProfile],
) -> dict[str, list[str]]:
    """Within-contract call adjacency derived from resolved internal calls."""
    adj: dict[str, list[str]] = defaultdict(list)
    names = set(profiles)
    for name, prof in profiles.items():
        adj.setdefault(name, adj[name])
        for callee, _line in prof.internalCalls:
            if callee in names and callee not in adj[name]:
                adj[name].append(callee)
    return dict(adj)


def _merge_adjacency(
    a: dict[str, list[str]], b: dict[str, list[str]]
) -> dict[str, list[str]]:
    """Union two adjacency lists (de-duplicating targets, preserving order)."""
    merged: dict[str, list[str]] = defaultdict(list)
    for src in set(a) | set(b):
        seen: set[str] = set()
        for tgt in a.get(src, []) + b.get(src, []):
            if tgt not in seen:
                seen.add(tgt)
                merged[src].append(tgt)
        merged.setdefault(src, merged[src])
    return dict(merged)


def _reverse_reachable(adj: dict[str, list[str]], seeds: set[str]) -> set[str]:
    """All nodes from which any node in *seeds* is reachable (incl. seeds)."""
    rev: dict[str, list[str]] = defaultdict(list)
    for src, targets in adj.items():
        for tgt in targets:
            rev[tgt].append(src)
    visited = set(seeds)
    queue = deque(seeds)
    while queue:
        node = queue.popleft()
        for pred in rev.get(node, []):
            if pred not in visited:
                visited.add(pred)
                queue.append(pred)
    return visited


def _shortest_path_pruned(
    adj: dict[str, list[str]],
    start: str,
    targets: set[str],
    blocked: set[str],
    *,
    max_nodes: int = 20000,
) -> dict[str, list[str]]:
    """BFS from *start* (never entering *blocked* nodes past the start).

    Returns ``{target: shortest_path}`` for every reachable node in *targets*.
    The start itself is always explored even if blocked.
    """
    found: dict[str, list[str]] = {}
    parent: dict[str, str] = {start: start}
    queue: deque[str] = deque([start])
    seen = 0
    while queue and seen < max_nodes:
        node = queue.popleft()
        seen += 1
        for nb in adj.get(node, []):
            if nb in parent:
                continue
            parent[nb] = node
            if nb in targets:
                # reconstruct path
                path = [nb]
                cur = nb
                while parent[cur] != cur:
                    cur = parent[cur]
                    path.append(cur)
                found[nb] = list(reversed(path))
            if nb not in blocked:  # don't traverse through a blocked node
                queue.append(nb)
    return found


def analyze_access_control_paths(
    adj: dict[str, list[str]],
    profiles: dict[str, _FnProfile],
    *,
    max_entries: int = 400,
    max_paths: int = 500,
) -> tuple[list[SensitiveSink], list[AccessControlPath]]:
    """Find guard-free call-graph paths from public entries to sensitive sinks.

    A path is reportable when an **unguarded** public/external entry point can
    reach a **sensitive sink** without passing through any access-controlled
    node — i.e. the dangerous operation is callable by anyone. Reaching a
    guarded node gates the path, so guarded nodes are pruned from traversal.
    """
    sinks: list[SensitiveSink] = []
    sink_nodes: set[str] = set()
    for name in sorted(profiles):
        prof = profiles[name]
        if not prof.sinkCategories:
            continue
        sink_nodes.add(name)
        sinks.append(SensitiveSink(
            function=name,
            contract=prof.contract,
            categories=sorted(prof.sinkCategories),
            guarded=prof.isAccessGuarded,
            accessGuards=sorted(prof.accessGuards),
            visibility=prof.visibility,
        ))

    # Only *unguarded* sinks are targets (a guarded sink is already protected).
    unguarded_sinks = {
        n for n in sink_nodes if not profiles[n].isAccessGuarded
    }
    guarded_nodes = {n for n, p in profiles.items() if p.isAccessGuarded}

    paths: list[AccessControlPath] = []
    if not unguarded_sinks:
        return sinks, paths

    entries = [
        n for n in sorted(profiles)
        if profiles[n].isEntry and not profiles[n].isAccessGuarded
    ][:max_entries]

    seen: set[tuple[str, str]] = set()
    for entry in entries:
        if len(paths) >= max_paths:
            break
        reached = _shortest_path_pruned(
            adj, entry, unguarded_sinks, guarded_nodes
        )
        # An unguarded public function that *is* the sink is the most direct
        # access-control gap ("anyone can call it") — record the self-path.
        if entry in unguarded_sinks:
            reached.setdefault(entry, [entry])
        for sink, path in sorted(reached.items()):
            if (entry, sink) in seen:
                continue
            seen.add((entry, sink))
            cats = sorted(profiles[sink].sinkCategories)
            risk = max(
                (_SINK_SEVERITY.get(c, "low") for c in cats),
                key=lambda s: _SEV_RANK.get(s, 0),
                default="low",
            )
            paths.append(AccessControlPath(
                entryPoint=entry,
                entryVisibility=profiles[entry].visibility,
                sink=sink,
                sinkCategories=cats,
                path=path,
                risk=risk,
                note=(
                    f"{entry} ({profiles[entry].visibility or 'unknown'}, no "
                    f"access control) reaches {sink} [{', '.join(cats)}] via "
                    f"{len(path) - 1} hop(s) with no guard on the path"
                ),
            ))
            if len(paths) >= max_paths:
                break

    paths.sort(key=lambda p: (-_SEV_RANK.get(p.risk, 0), len(p.path)))
    return sinks, paths


_DOM_ROOT = "^entry^"


def compute_dominators(
    adj: dict[str, list[str]], root: str
) -> dict[str, str]:
    """Immediate-dominator map over nodes reachable from *root* (CHK).

    Cooper–Harvey–Kennedy iterative dominators. ``idom[root] == root``.
    """
    # Reverse postorder from root.
    visited: set[str] = set()
    stack: list[tuple[str, Iterator[str]]] = [(root, iter(adj.get(root, [])))]
    visited.add(root)
    post: list[str] = []
    while stack:
        node, it = stack[-1]
        advanced = False
        for nb in it:
            if nb not in visited:
                visited.add(nb)
                stack.append((nb, iter(adj.get(nb, []))))
                advanced = True
                break
        if not advanced:
            post.append(node)
            stack.pop()
    order = list(reversed(post))  # reverse postorder
    rpo_index = {n: i for i, n in enumerate(order)}

    preds: dict[str, list[str]] = defaultdict(list)
    for src in visited:
        for tgt in adj.get(src, []):
            if tgt in visited:
                preds[tgt].append(src)

    idom: dict[str, str] = {root: root}

    def _intersect(a: str, b: str) -> str:
        while a != b:
            while rpo_index[a] > rpo_index[b]:
                a = idom[a]
            while rpo_index[b] > rpo_index[a]:
                b = idom[b]
        return a

    changed = True
    while changed:
        changed = False
        for node in order:
            if node == root:
                continue
            new_idom: str | None = None
            for p in preds.get(node, []):
                if p in idom:
                    new_idom = p if new_idom is None else _intersect(p, new_idom)
            if new_idom is not None and idom.get(node) != new_idom:
                idom[node] = new_idom
                changed = True
    return idom


def analyze_guard_dominators(
    adj: dict[str, list[str]],
    profiles: dict[str, _FnProfile],
    sinks: list[SensitiveSink],
) -> list[GuardDominatorVerdict]:
    """For each sensitive sink, decide whether a guard dominates every path.

    Builds a virtual root joined to all public/external entries, computes the
    dominator tree, and checks whether any access-controlled node dominates the
    sink. If one does, the guard is a genuine choke-point; if the sink is
    reachable but no guard dominates it, an unguarded path exists (bypassable).
    """
    if not sinks:
        return []
    entries = [n for n, p in profiles.items() if p.isEntry]
    if not entries:
        return []
    rooted = _merge_adjacency(adj, {_DOM_ROOT: sorted(entries)})
    idom = compute_dominators(rooted, _DOM_ROOT)
    guarded_nodes = {n for n, p in profiles.items() if p.isAccessGuarded}

    verdicts: list[GuardDominatorVerdict] = []
    for sink in sinks:
        node = sink.function
        reachable = node in idom
        dominating_guards: list[str] = []
        if reachable:
            # Walk the dominator chain from the sink up to the root.
            cur = node
            chain: list[str] = [cur]
            while idom.get(cur, cur) != cur:
                cur = idom[cur]
                chain.append(cur)
            dominating_guards = [
                n for n in chain if n in guarded_nodes
            ]
        bypassable = reachable and not dominating_guards
        if not reachable and not sink.guarded:
            # Internal-only sink not reachable from any public entry: low signal.
            continue
        cats = sink.categories
        base = max(
            (_SINK_SEVERITY.get(c, "low") for c in cats),
            key=lambda s: _SEV_RANK.get(s, 0),
            default="low",
        )
        if bypassable:
            risk = base
            note = (
                f"{node} [{', '.join(cats)}] reachable from a public entry with "
                f"no access-control guard dominating all paths — bypassable"
            )
        else:
            risk = "low"
            gtxt = ", ".join(dominating_guards) if dominating_guards else "self"
            note = (
                f"{node} [{', '.join(cats)}] gated on every path by {gtxt}"
            )
        verdicts.append(GuardDominatorVerdict(
            sink=node,
            sinkCategories=cats,
            reachable=reachable,
            dominatingGuards=dominating_guards,
            bypassable=bypassable,
            risk=risk,
            note=note,
        ))
    verdicts.sort(key=lambda v: (not v.bypassable, -_SEV_RANK.get(v.risk, 0)))
    return verdicts


def analyze_cross_function_reentrancy(
    adj: dict[str, list[str]],
    profiles: dict[str, _FnProfile],
    *,
    max_paths: int = 300,
) -> list[ReentrancyPath]:
    """Detect shared-state writes after external execution reachable unguarded.

    Beyond the single-function checks-effects-interactions check, this stitches
    the call graph: a function that writes shared state *after* an external call
    — whether the call is direct or happens inside a callee it invokes — is a
    reentrancy surface when an unguarded public entry can reach it without a
    ``nonReentrant`` guard anywhere on the path.
    """
    direct_ext = {n for n, p in profiles.items() if p.makesExternalCall}
    if not direct_ext:
        return []
    ext_reaching = _reverse_reachable(adj, direct_ext)

    # Functions with a post-external-execution shared-state write.
    write_sites: dict[str, tuple[list[str], bool, str]] = {}
    for name, prof in profiles.items():
        if prof.isReentrancyGuarded or not prof.stateWrites:
            continue
        # Earliest line at which external execution can begin in this function.
        ext_lines = list(prof.extCallLines)
        cross = False
        ext_origin = name
        for callee, line in prof.internalCalls:
            if callee in ext_reaching:
                ext_lines.append(line)
                if not prof.extCallLines or line < min(prof.extCallLines):
                    cross = True
                    ext_origin = callee
        if not ext_lines:
            continue
        earliest = min(ext_lines)
        post = sorted({v for v, ln in prof.stateWrites if ln > earliest})
        if not post:
            continue
        # cross-function iff the earliest external execution is via a callee.
        cross = cross or (bool(prof.internalCalls) and not prof.extCallLines)
        write_sites[name] = (post, cross, ext_origin)

    if not write_sites:
        return []

    entries = [
        n for n, p in profiles.items()
        if p.isEntry and not p.isReentrancyGuarded
    ]
    reentr_guarded = {n for n, p in profiles.items() if p.isReentrancyGuarded}
    targets = set(write_sites)

    results: list[ReentrancyPath] = []
    seen: set[tuple[str, str]] = set()
    for entry in sorted(entries):
        if len(results) >= max_paths:
            break
        reached = _shortest_path_pruned(adj, entry, targets, reentr_guarded)
        # An entry always reaches itself if it is a write site.
        if entry in targets and entry not in reached:
            reached[entry] = [entry]
        for site, path in sorted(reached.items()):
            if (entry, site) in seen:
                continue
            seen.add((entry, site))
            post, cross, ext_origin = write_sites[site]
            value_state = any(_VALUE_SINK_PATTERNS.search(v) for v in post)
            risk = "critical" if (cross and value_state) else (
                "high" if (cross or value_state) else "medium"
            )
            note = (
                f"{entry} reaches {site}, which writes {', '.join(post)} after "
                + ("an external call in " + ext_origin if cross
                   else "its own external call")
                + " with no nonReentrant guard on the path"
            )
            results.append(ReentrancyPath(
                entryPoint=entry,
                externalCallSite=ext_origin,
                stateWriteSite=site,
                sharedState=post,
                path=path,
                guarded=False,
                crossFunction=cross,
                risk=risk,
                note=note,
            ))
            if len(results) >= max_paths:
                break
    results.sort(key=lambda r: (-_SEV_RANK.get(r.risk, 0), len(r.path)))
    return results


def detect_subsystems(
    adj: dict[str, list[str]],
    *,
    ext_call_funcs: set[str] | None = None,
    max_iter: int = 20,
    min_size: int = 2,
    max_clusters: int = 40,
) -> list[SubsystemCluster]:
    """Group tightly-coupled functions via deterministic label propagation.

    Runs over the undirected projection of the call graph. Each node adopts the
    most common label among its neighbours (ties broken by the smallest label)
    until stable — no randomness, so results are reproducible. Clusters are a
    review-lane scoping aid: a subsystem's functions are best reviewed together.
    """
    if not adj:
        return []
    undirected: dict[str, set[str]] = defaultdict(set)
    for src, targets in adj.items():
        undirected.setdefault(src, set())
        for tgt in targets:
            if tgt == src:
                continue
            undirected[src].add(tgt)
            undirected[tgt].add(src)

    nodes = sorted(undirected)
    label: dict[str, str] = {n: n for n in nodes}
    for _ in range(max_iter):
        changed = False
        for node in nodes:
            neigh = undirected.get(node, set())
            if not neigh:
                continue
            counts: dict[str, int] = defaultdict(int)
            for nb in neigh:
                counts[label[nb]] += 1
            best = min(
                counts, key=lambda lb: (-counts[lb], lb)
            )
            if label[node] != best:
                label[node] = best
                changed = True
        if not changed:
            break

    groups: dict[str, list[str]] = defaultdict(list)
    for node in nodes:
        groups[label[node]].append(node)

    ext = ext_call_funcs or set()
    clusters: list[SubsystemCluster] = []
    for members in groups.values():
        if len(members) < min_size:
            continue
        members = sorted(members)
        contracts = sorted({_contract_of(m) for m in members if _contract_of(m)})
        entry_count = sum(
            1 for m in members
            if not any(m in adj.get(o, []) for o in adj if o != m)
        )
        clusters.append(SubsystemCluster(
            id=0,
            label=(contracts[0] if len(contracts) == 1 else min(members)),
            functions=members,
            contracts=contracts,
            size=len(members),
            externalCallCount=sum(1 for m in members if m in ext),
            entryPointCount=entry_count,
        ))
    clusters.sort(key=lambda c: -c.size)
    clusters = clusters[:max_clusters]
    for i, c in enumerate(clusters):
        c.id = i
    return clusters


def analyze_state_coupling(
    profiles: dict[str, _FnProfile],
    *,
    max_candidates: int = 60,
) -> tuple[list[StateCouplingEntry], list[InvariantCandidate]]:
    """Build the state-variable read/write coupling graph + invariant candidates.

    Complements the Phase-3 shared-state *write* conflict detector with the
    read side: for every state variable, which functions write it and which read
    it. Surfaces (a) coupling the call graph can't see — functions that never
    call each other yet both touch a variable, (b) write-only "dead" state, and
    (c) invariant candidates — variables consistently mutated *together* across
    functions (e.g. ``totalSupply`` and ``balanceOf``), the properties most
    worth pinning in Phase 2/5.
    """
    writers: dict[tuple[str, str], list[str]] = defaultdict(list)
    readers: dict[tuple[str, str], list[str]] = defaultdict(list)
    guarded_w: dict[tuple[str, str], list[str]] = defaultdict(list)
    unguarded_w: dict[tuple[str, str], list[str]] = defaultdict(list)
    ext_w: dict[tuple[str, str], bool] = defaultdict(bool)

    for name, prof in profiles.items():
        written = {v for v, _ in prof.stateWrites}
        for var in written:
            key = (prof.contract, var)
            writers[key].append(name)
            (guarded_w if prof.isAccessGuarded else unguarded_w)[key].append(name)
            if prof.makesExternalCall:
                ext_w[key] = True
        for var in prof.stateReads:
            readers[(prof.contract, var)].append(name)

    entries: list[StateCouplingEntry] = []
    for key in sorted(set(writers) | set(readers)):
        contract, var = key
        w = sorted(set(writers.get(key, [])))
        r = sorted(set(readers.get(key, [])))
        if not r and w:
            cls = "write-only"
        elif not w and r:
            cls = "read-only"
        elif len(w) >= 3 or (len(w) >= 2 and len(r) >= 3):
            cls = "hot"
        elif len(w) >= 2:
            cls = "coupled"
        else:
            cls = "local"
        if cls == "local":  # single writer + few readers — not noteworthy
            continue
        with_ext = ext_w.get(key, False)
        if cls == "hot" and with_ext:
            risk = "medium"
        elif cls in ("hot", "write-only", "coupled"):
            risk = "low"
        else:
            risk = "info"
        notes = {
            "hot": f"{var} is written by {len(w)} and read by {len(r)} functions"
                   + (" with an external call in a writer" if with_ext else "")
                   + " — high contention; verify a single invariant governs it",
            "coupled": f"{var} is written by {len(w)} functions that need not call "
                       "each other — check for inconsistent update order",
            "write-only": f"{var} is written but never read — dead/event-only state "
                          "or a missing consumer",
            "read-only": f"{var} is read but never written in scope — immutable-like "
                         "or set out of scope",
        }
        entries.append(StateCouplingEntry(
            variable=var,
            contract=contract,
            writers=w,
            readers=r,
            guardedWriters=sorted(set(guarded_w.get(key, []))),
            unguardedWriters=sorted(set(unguarded_w.get(key, []))),
            writtenWithExternalCall=with_ext,
            classification=cls,
            risk=risk,
            note=notes[cls],
        ))

    _cls_rank = {"hot": 0, "write-only": 1, "coupled": 2, "read-only": 3}
    entries.sort(key=lambda e: (
        -_SEV_RANK.get(e.risk, 0), _cls_rank.get(e.classification, 9), e.variable,
    ))

    # Invariant candidates: pairs of state vars co-written in ≥2 functions.
    pair_funcs: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for name, prof in profiles.items():
        wv = sorted({v for v, _ in prof.stateWrites})
        for i in range(len(wv)):
            for j in range(i + 1, len(wv)):
                pair_funcs[(prof.contract, wv[i], wv[j])].append(name)

    candidates: list[InvariantCandidate] = []
    for (contract, a, b), funcs in pair_funcs.items():
        uniq = sorted(set(funcs))
        if len(uniq) >= 2:
            candidates.append(InvariantCandidate(
                variables=[a, b],
                contract=contract,
                functions=uniq,
                kind="co-mutation",
                coWriteCount=len(uniq),
                note=(
                    f"{a} and {b} are updated together in {len(uniq)} functions — "
                    "likely bound by an invariant; verify it holds on every path"
                ),
            ))
    candidates.sort(key=lambda c: (-c.coWriteCount, c.variables))
    return entries, candidates[:max_candidates]


def _extract_scope_contracts(scope: dict) -> set[str]:
    """Pull contract names from scope.json.

    The in-scope contract paths live in the top-level ``inScope`` list
    (``TargetRepo`` has no ``contracts`` field), e.g. ``"src/Vault.sol"``.
    """
    contracts: set[str] = set()
    in_scope = scope.get("inScope")
    if not isinstance(in_scope, list):
        in_scope = []
    for c in in_scope:
        if isinstance(c, str) and c:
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
    repo: Path | None = None,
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
        rel_path = entry.get("path", "")
        if not rel_path:
            continue
        if fmt not in ("dot", "mermaid"):
            continue
        path = viz_dir / rel_path
        if not path.exists():
            w = f"call graph not found: {rel_path}"
            warnings.append(w)
            _log(w)
            continue
        if fmt == "dot":
            edges = parse_dot_file(path)
        else:
            edges = parse_mermaid_flowchart_file(path)
        # Prefix bare (dotless) function nodes with a contract hint from the file
        # name so solgraph-style call graphs aren't left dotless (which zeroed
        # cross-contract detection). Already-qualified nodes are unchanged. (#937)
        hint = Path(rel_path).name.split(".")[0]
        if hint:
            edges = [
                (normalize_node(s, hint)[0], normalize_node(t, hint)[0])
                for s, t in edges
            ]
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

    # ── 2b. Parse Mermaid classDiagrams (trait diagrams) ────────────────
    class_diagrams: list[MermaidClassDiagram] = []
    for entry in visualizations.get("inheritanceGraphs", []):
        fmt = entry.get("format", "")
        if fmt != "mermaid":
            continue
        rel_path = entry.get("path", "")
        if not rel_path:
            continue
        path = viz_dir / rel_path
        if not path.exists():
            w = f"trait diagram not found: {rel_path}"
            warnings.append(w)
            _log(w)
            continue
        cd = parse_mermaid_class_file(path)
        if cd:
            class_diagrams.append(cd)
            parsed_graphs.append(ParsedGraphMeta(
                source=rel_path,
                tool=entry.get("tool", ""),
                graphType="classDiagram",
                nodeCount=len(cd.traits) + len(cd.structs),
                edgeCount=len(cd.implEdges) + len(cd.supertraitEdges),
            ))
            _log(f"parsed trait diagram: {rel_path} "
                 f"({len(cd.traits)} traits, {len(cd.structs)} structs)")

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

    # ── 4b. Parse DFGs (data-dependency) ───────────────────────────────
    all_dfg_text = ""
    for entry in visualizations.get("dfgs", []):
        fmt = entry.get("format", "")
        rel_path = entry.get("path", "")
        if not rel_path:
            continue
        path = viz_dir / rel_path
        if not path.exists():
            w = f"DFG not found: {rel_path}"
            warnings.append(w)
            _log(w)
            continue
        try:
            content = path.read_text(errors="replace")
        except OSError:
            continue
        all_dfg_text += content + "\n"
        # Count lines for metadata
        dep_lines = [
            ln for ln in content.splitlines()
            if "->" in ln or "dependent on" in ln.lower()
        ]
        parsed_graphs.append(ParsedGraphMeta(
            source=rel_path,
            tool=entry.get("tool", ""),
            graphType="dfg",
            nodeCount=0,
            edgeCount=len(dep_lines),
        ))
        _log(f"parsed DFG: {rel_path} ({len(dep_lines)} dependency edges)")

    # ── 4c. Source-level call graph fallback ──────────────────────────
    #   When no pre-generated graph artifacts are available (e.g. Hardhat
    #   projects without Slither), build a lightweight call graph from
    #   source-level regex: function declarations and external/internal calls.
    if not all_call_edges and repo and repo.is_dir():
        _log("no graph artifacts found — running source-level call graph fallback")
        sol_files = sorted(repo.rglob("*.sol"))
        _fn_decl_re = re.compile(r"function\s+(\w+)\s*\(")
        _fn_call_re = re.compile(r"\b(\w+)\s*\(")
        _exclude_dirs = {"node_modules", "lib", "test", "tests", "artifacts",
                         "typechain-types", "cache", "script", "scripts"}
        for sol in sol_files:
            parts = set(sol.relative_to(repo).parts)
            if parts & _exclude_dirs:
                continue
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            contract = sol.stem
            declared: set[str] = set()
            for m in _fn_decl_re.finditer(text):
                declared.add(m.group(1))

            current_fn = ""
            for line in text.splitlines():
                fn_m = _fn_decl_re.search(line)
                if fn_m:
                    current_fn = f"{contract}.{fn_m.group(1)}"
                elif current_fn:
                    for cm in _fn_call_re.finditer(line):
                        callee = cm.group(1)
                        # Skip common Solidity keywords
                        if callee in ("require", "assert", "revert", "emit",
                                      "if", "for", "while", "return", "new",
                                      "keccak256", "abi", "msg", "block", "tx",
                                      "address", "uint256", "bool", "bytes32"):
                            continue
                        target = callee if callee in declared else callee
                        edge = (current_fn, f"{contract}.{target}")
                        if edge not in all_call_edges:
                            all_call_edges.append(edge)

        if all_call_edges:
            parsed_graphs.append(ParsedGraphMeta(
                source="source-level-fallback",
                tool="regex",
                graphType="callGraph",
                nodeCount=len({n for e in all_call_edges for n in e}),
                edgeCount=len(all_call_edges),
            ))
            _log(f"source-level fallback: {len(all_call_edges)} call edges")

    # ── 5. Extract facts ───────────────────────────────────────────────
    _log("extracting structural facts")
    call_facts = extract_call_graph_facts(all_call_edges, scope_contracts)
    inheritance_facts = extract_inheritance_facts(all_inheritance_edges)
    sequence_facts = extract_sequence_facts(all_sequences, seq_sources)
    cfg_facts = extract_cfg_facts(all_cfg_blocks)
    dfg_facts = parse_slither_data_dependency(all_dfg_text)
    if dfg_facts:
        _log(f"DFG facts: {len(dfg_facts)} variable dependencies")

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
        call_edges=all_call_edges,
    )

    # ── 6b. DFG × value-flow taint cross-reference ────────────────────
    tainted_flows: list[TaintedValueFlow] = []
    if dfg_facts:
        _log("cross-referencing DFG dependencies against value-flow")
        tainted_flows = _xref_dfg_value_flow(dfg_facts, value_flow)
        _log(f"tainted value flows: {len(tainted_flows)}")

    summary = xrefs.summary
    _log(
        f"done — {summary.totalCorrelations} correlations "
        f"(C:{summary.criticalCount} H:{summary.highCount} "
        f"M:{summary.mediumCount} L:{summary.lowCount})"
    )

    # ── 7. Read-only reentrancy surface scan ───────────────────────────
    ro_reentrancy: list[ReadOnlyReentrancyEntry] = []
    if repo and repo.is_dir():
        _log("scanning for read-only reentrancy surfaces")
        ro_reentrancy = _scan_read_only_reentrancy(repo)
        _log(f"read-only reentrancy findings: {len(ro_reentrancy)}")

    # ── 8. Hook / callback inventory ───────────────────────────────────
    hook_inventory: list[HookInventoryEntry] = []
    if repo and repo.is_dir():
        _log("scanning for hook/callback sites")
        hook_inventory = _scan_hook_inventory(repo, value_flow)
        _log(f"hook inventory entries: {len(hook_inventory)}")

    # ── 9. Trait analysis ──────────────────────────────────────────────
    trait_analysis = TraitAnalysis()
    if class_diagrams:
        _log("running trait analysis")
        # Merge all class diagrams into one (usually just one file)
        merged = class_diagrams[0]
        for cd in class_diagrams[1:]:
            merged.traits = sorted(set(merged.traits) | set(cd.traits))
            merged.structs = sorted(set(merged.structs) | set(cd.structs))
            merged.implEdges.extend(cd.implEdges)
            merged.supertraitEdges.extend(cd.supertraitEdges)
        trait_analysis = run_trait_analysis(merged, scope_contracts)
        _log(
            f"trait analysis: {len(trait_analysis.traitSurface)} structs, "
            f"{len(trait_analysis.upgradeTopology)} upgrade entries"
        )

    # ── 10. CFG security analysis ──────────────────────────────────────
    cfg_hotspots: list[CfgComplexityHotspot] = []
    ext_call_cycles: list[ExternalCallCycle] = []
    dead_code_hotspots: list[DeadCodeHotspot] = []
    if cfg_facts:
        _log("analyzing CFG complexity hotspots")
        cfg_hotspots = analyze_cfg_hotspots(cfg_facts, call_facts, hook_inventory)
        _log(
            f"CFG hotspots: {len(cfg_hotspots)} "
            f"(critical={sum(1 for h in cfg_hotspots if h.riskTier == 'critical')}, "
            f"high={sum(1 for h in cfg_hotspots if h.riskTier == 'high')})"
        )

        _log("finding external-call cycles")
        ext_call_cycles = find_external_call_cycles(call_facts, cfg_facts)
        _log(
            f"external-call cycles: {len(ext_call_cycles)} "
            f"(critical={sum(1 for c in ext_call_cycles if c.riskLevel == 'critical')}, "
            f"high={sum(1 for c in ext_call_cycles if c.riskLevel == 'high')})"
        )

        _log("analyzing dead-code hotspots")
        dead_code_hotspots = analyze_dead_code_hotspots(cfg_facts, call_facts)
        _log(
            f"dead-code hotspots: {len(dead_code_hotspots)} "
            f"(high={sum(1 for d in dead_code_hotspots if d.riskLevel == 'high')})"
        )

    # ── 11. Access-control & reentrancy path analysis ──────────────────
    #   Stitch the source-level guard/sink profiles onto the call graph.
    sensitive_sinks: list[SensitiveSink] = []
    access_paths: list[AccessControlPath] = []
    guard_dominators: list[GuardDominatorVerdict] = []
    reentrancy_paths: list[ReentrancyPath] = []
    subsystems: list[SubsystemCluster] = []
    state_coupling: list[StateCouplingEntry] = []
    invariant_candidates: list[InvariantCandidate] = []

    norm_call_edges = [
        (normalize_node(s)[0], normalize_node(t)[0]) for s, t in all_call_edges
    ]
    call_adj = build_adjacency(norm_call_edges)

    if repo and repo.is_dir():
        _log("building source-level function profiles")
        profiles = _build_function_profiles(repo)
        _log(f"function profiles: {len(profiles)}")
        if profiles:
            # Combine the tool-derived call graph with the within-contract
            # source call graph for maximum reachability precision.
            path_adj = _merge_adjacency(call_adj, _source_call_adjacency(profiles))

            _log("analyzing access-control reachability")
            sensitive_sinks, access_paths = analyze_access_control_paths(
                path_adj, profiles
            )
            _log(
                f"sensitive sinks: {len(sensitive_sinks)}, "
                f"unguarded access paths: {len(access_paths)} "
                f"(critical={sum(1 for p in access_paths if p.risk == 'critical')})"
            )

            _log("computing guard-dominator verdicts")
            guard_dominators = analyze_guard_dominators(
                path_adj, profiles, sensitive_sinks
            )
            _log(
                f"guard-dominator verdicts: {len(guard_dominators)} "
                f"(bypassable={sum(1 for v in guard_dominators if v.bypassable)})"
            )

            _log("analyzing cross-function reentrancy paths")
            reentrancy_paths = analyze_cross_function_reentrancy(
                path_adj, profiles
            )
            _log(
                f"reentrancy paths: {len(reentrancy_paths)} "
                f"(cross-function={sum(1 for r in reentrancy_paths if r.crossFunction)})"
            )

            ext_funcs = {n for n, p in profiles.items() if p.makesExternalCall}
            subsystems = detect_subsystems(path_adj, ext_call_funcs=ext_funcs)
            _log(f"subsystems: {len(subsystems)}")

            _log("building state read/write coupling graph")
            state_coupling, invariant_candidates = analyze_state_coupling(profiles)
            _log(
                f"state coupling: {len(state_coupling)} vars "
                f"(hot={sum(1 for e in state_coupling if e.classification == 'hot')}), "
                f"invariant candidates: {len(invariant_candidates)}"
            )
    elif call_adj:
        # No repo source, but a call graph exists — still cluster it.
        subsystems = detect_subsystems(call_adj)
        _log(f"subsystems: {len(subsystems)}")

    notes = "; ".join(warnings) if warnings else ""
    result = GraphAnalysis(
        callGraph=call_facts,
        inheritanceGraph=inheritance_facts,
        sequenceDiagrams=sequence_facts,
        cfgFacts=cfg_facts,
        dfgFacts=dfg_facts,
        taintedValueFlows=tainted_flows,
        crossReferences=xrefs,
        readOnlyReentrancy=ro_reentrancy,
        hookInventory=hook_inventory,
        traitAnalysis=trait_analysis,
        parsedGraphs=parsed_graphs,
        cfgHotspots=cfg_hotspots,
        externalCallCycles=ext_call_cycles,
        deadCodeHotspots=dead_code_hotspots,
        sensitiveSinks=sensitive_sinks,
        accessControlPaths=access_paths,
        guardDominators=guard_dominators,
        reentrancyPaths=reentrancy_paths,
        subsystems=subsystems,
        stateCoupling=state_coupling,
        invariantCandidates=invariant_candidates,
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


# ── Graph cross-referencing / synthesis helpers ───────────────────────────

_GRAPH_SEV_ORDER: dict[str, int] = {
    "critical": 4, "High": 3, "high": 3,
    "Medium": 2, "medium": 2,
    "Low": 1, "low": 1,
    "Informational": 0, "informational": 0,
}

_RISK_TIER_ORDER: dict[str, int] = {
    "critical": 3, "high": 2, "medium": 1, "low": 0,
}


def _graph_custody_labels(value_flow: dict) -> set[str]:
    """Return direct-custody contract labels from *value_flow*."""
    return set(value_flow.get("valueCustody", {}).get("direct", []))


def _label_matches(label: str, candidates: set[str]) -> bool:
    """True if *label* matches any candidate by stem/suffix."""
    lbl_stem = label.split(".")[-1].lower()
    for c in candidates:
        c_stem = c.split(".")[-1].lower()
        if lbl_stem == c_stem or label.endswith(c) or c.endswith(label):
            return True
    return False


def cross_ref_cfg_hotspots_with_triage(
    graph_analysis: dict,
    triage: dict,
) -> list[dict]:
    """Intersect CFG complexity hotspots with Phase 3 triage confirmed leads.

    Functions that are both structurally complex (high cyclomatic complexity,
    loops, hooks) AND carry confirmed static-analysis findings are the highest
    priority review targets.

    Args:
        graph_analysis: Serialised :class:`GraphAnalysis` dict.
        triage: Serialised triage artifact with ``confirmedLeads``.

    Returns:
        List of dicts sorted descending by ``riskTier``, with keys:
            ``contract``, ``function``, ``riskTier``, ``cyclomaticComplexity``,
            ``loops``, ``hasHookCallback``, ``triageDetectors``,
            ``triageFindings``, ``confirmedLeadsCount``.
    """
    confirmed: list[dict] = triage.get("confirmedLeads", [])
    hotspots: list[dict] = graph_analysis.get("cfgHotspots", [])
    if not confirmed or not hotspots:
        return []

    # Build triage index: contract_stem → findings
    triage_by_contract: dict[str, list[dict]] = {}
    for lead in confirmed:
        f = lead.get("file", "")
        stem = f.split(".")[-1].lower() if f else ""
        if stem:
            triage_by_contract.setdefault(stem, []).append(lead)

    results: list[dict] = []
    for hs in hotspots:
        if hs.get("riskTier") not in ("critical", "high"):
            continue
        contract = hs.get("contract", "")
        function = hs.get("function", "")
        c_stem = contract.lower()

        matching: list[dict] = []
        for t_stem, t_findings in triage_by_contract.items():
            if t_stem == c_stem or t_stem in c_stem or c_stem in t_stem:
                matching.extend(t_findings)
        # Also match on function name
        if not matching:
            fn_lower = function.lower()
            for lead in confirmed:
                if fn_lower in lead.get("file", "").lower():
                    matching.append(lead)

        results.append({
            "contract": contract,
            "function": function,
            "riskTier": hs.get("riskTier"),
            "cyclomaticComplexity": hs.get("cyclomaticComplexity", 0),
            "loops": hs.get("loops", 0),
            "hasHookCallback": hs.get("hasHookCallback", False),
            "triageDetectors": sorted({d.get("detector", "") for d in matching}),
            "triageFindings": matching[:10],
            "confirmedLeadsCount": len(matching),
        })

    results.sort(
        key=lambda x: (
            _RISK_TIER_ORDER.get(x["riskTier"], 0),
            x["confirmedLeadsCount"],
            x["cyclomaticComplexity"],
        ),
        reverse=True,
    )
    return results


def find_hook_custody_risks(
    graph_analysis: dict,
    value_flow: dict,
) -> list[dict]:
    """Identify hook/callback sites with dirty state in direct-custody contracts.

    A hook or callback that modifies state variables (``dirtyState`` non-empty)
    or involves a value-at-risk signal inside a contract that holds direct
    custody of funds is a priority reentrancy / griefing candidate.

    Args:
        graph_analysis: Serialised :class:`GraphAnalysis` dict.
        value_flow: Serialised value-flow artifact with ``valueCustody``.

    Returns:
        List of dicts sorted by ``valueAtRisk`` (True first) then risk level,
        with keys: ``contract``, ``function``, ``hookType``, ``hookSite``,
        ``dirtyState``, ``guards``, ``valueAtRisk``, ``risk``, ``inCustody``.
    """
    custody = _graph_custody_labels(value_flow)
    hooks: list[dict] = graph_analysis.get("hookInventory", [])
    if not hooks:
        return []

    results: list[dict] = []
    for hook in hooks:
        dirty = hook.get("dirtyState", [])
        value_at_risk = hook.get("valueAtRisk", False)
        if not dirty and not value_at_risk:
            continue
        file_label = hook.get("file", "")
        contract = hook.get("function", "").split(".")[0] if "." in hook.get("function", "") else file_label
        in_custody = _label_matches(file_label, custody) or _label_matches(contract, custody) if custody else False
        results.append({
            "contract": contract,
            "function": hook.get("function"),
            "hookType": hook.get("hookType"),
            "hookSite": hook.get("hookSite"),
            "dirtyState": dirty,
            "guards": hook.get("guards", []),
            "valueAtRisk": value_at_risk,
            "risk": hook.get("risk", ""),
            "inCustody": in_custody,
        })

    results.sort(
        key=lambda x: (x["inCustody"], x["valueAtRisk"], _GRAPH_SEV_ORDER.get(x["risk"], 0)),
        reverse=True,
    )
    return results


def find_tainted_flows_to_custody(
    graph_analysis: dict,
    value_flow: dict,
) -> list[dict]:
    """Filter DFG tainted flows to value-transfer sinks in custody contracts.

    User-controllable input reaching a ``transfer``, ``fee``, or ``accounting``
    sink (from the DFG × value-flow cross-reference) in a direct-custody
    contract is a high-confidence manipulation path.

    Args:
        graph_analysis: Serialised :class:`GraphAnalysis` dict.
        value_flow: Serialised value-flow artifact with ``valueCustody``.

    Returns:
        List of dicts sorted descending by risk, with keys:
            ``contract``, ``function``, ``sinkVariable``, ``taintSource``,
            ``taintChain``, ``valueFlowType``, ``risk``, ``inCustody``.
    """
    _VALUE_TYPES = frozenset({"transfer", "fee", "oracle", "accounting"})
    custody = _graph_custody_labels(value_flow)
    flows: list[dict] = graph_analysis.get("taintedValueFlows", [])
    if not flows:
        return []

    results: list[dict] = []
    for tf in flows:
        if tf.get("valueFlowType") not in _VALUE_TYPES:
            continue
        contract = tf.get("contract", "")
        in_custody = _label_matches(contract, custody) if custody else False
        results.append({
            "contract": contract,
            "function": tf.get("function"),
            "sinkVariable": tf.get("sinkVariable"),
            "taintSource": tf.get("taintSource"),
            "taintChain": tf.get("taintChain", []),
            "valueFlowType": tf.get("valueFlowType"),
            "risk": tf.get("risk", ""),
            "inCustody": in_custody,
        })

    results.sort(
        key=lambda x: (x["inCustody"], _GRAPH_SEV_ORDER.get(x["risk"], 0)),
        reverse=True,
    )
    return results


def find_ro_reentrancy_with_triage(
    graph_analysis: dict,
    triage: dict,
) -> list[dict]:
    """Cross read-only reentrancy surfaces with triage confirmed leads.

    A read-only reentrancy entry describes a ``view`` function reading storage
    slots that are in a "dirty" window during an external call in another
    function.  When the same contract also has a confirmed triage finding,
    the cross-contract read is actionable.

    Args:
        graph_analysis: Serialised :class:`GraphAnalysis` dict.
        triage: Serialised triage artifact with ``confirmedLeads``.

    Returns:
        List of dicts sorted by risk level (high first), with keys:
            ``viewFunction``, ``risk``, ``readsSlots``, ``dirtyDuring``,
            ``triageFindings``, ``triageDetectors``.
    """
    entries: list[dict] = graph_analysis.get("readOnlyReentrancy", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])
    if not entries:
        return []

    triage_by_contract: dict[str, list[dict]] = {}
    for lead in confirmed:
        f = lead.get("file", "")
        stem = f.split(".")[-1].lower() if f else ""
        if stem:
            triage_by_contract.setdefault(stem, []).append(lead)

    results: list[dict] = []
    for entry in entries:
        risk = entry.get("risk", "")
        if _GRAPH_SEV_ORDER.get(risk, 0) < 1:
            continue
        view_fn = entry.get("viewFunction", "")
        contract_stem = view_fn.split(".")[0].lower() if "." in view_fn else view_fn.lower()
        matching: list[dict] = []
        for t_stem, t_findings in triage_by_contract.items():
            if t_stem == contract_stem or t_stem in contract_stem or contract_stem in t_stem:
                matching.extend(t_findings)
        results.append({
            "viewFunction": view_fn,
            "risk": risk,
            "readsSlots": entry.get("readsSlots", []),
            "dirtyDuring": entry.get("dirtyDuring", {}),
            "triageFindings": matching[:10],
            "triageDetectors": sorted({d.get("detector", "") for d in matching}),
        })

    results.sort(key=lambda x: _GRAPH_SEV_ORDER.get(x["risk"], 0), reverse=True)
    return results


def score_external_call_cycles(
    graph_analysis: dict,
    value_flow: dict,
) -> list[dict]:
    """Score external-call cycles by risk level and custody contract overlap.

    A call cycle that involves an external call AND passes through a
    direct-custody contract is the strongest reentrancy signal available from
    static graph analysis.

    Args:
        graph_analysis: Serialised :class:`GraphAnalysis` dict.
        value_flow: Serialised value-flow artifact with ``valueCustody``.

    Returns:
        List of dicts sorted by custody overlap (True first) then risk level,
        with keys: ``cycleNodes``, ``riskLevel``, ``hopCount``,
        ``externalCallsInCycle``, ``custodyNodes``, ``involvesCustody``.
    """
    cycles: list[dict] = graph_analysis.get("externalCallCycles", [])
    custody = _graph_custody_labels(value_flow)
    if not cycles:
        return []

    results: list[dict] = []
    for cycle in cycles:
        nodes: list[str] = cycle.get("cycleNodes", [])
        custody_nodes: list[str] = []
        if custody:
            for node in nodes:
                contract = node.split(".")[0] if "." in node else node
                if _label_matches(contract, custody):
                    custody_nodes.append(node)
        results.append({
            "cycleNodes": nodes,
            "riskLevel": cycle.get("riskLevel", ""),
            "hopCount": cycle.get("hopCount", 0),
            "externalCallsInCycle": cycle.get("externalCallsInCycle", []),
            "custodyNodes": custody_nodes,
            "involvesCustody": bool(custody_nodes),
        })

    results.sort(
        key=lambda x: (x["involvesCustody"], _RISK_TIER_ORDER.get(x["riskLevel"], 0)),
        reverse=True,
    )
    return results


def find_unprotected_fan_in_with_custody(
    graph_analysis: dict,
    value_flow: dict,
) -> list[dict]:
    """Flag unprotected high-fan-in functions in direct-custody contracts.

    A function callable from many different callers with no access control
    guard inside a contract that custodies funds is a critical entry point
    for unauthorized state manipulation.

    Args:
        graph_analysis: Serialised :class:`GraphAnalysis` dict.
        value_flow: Serialised value-flow artifact with ``valueCustody``.

    Returns:
        List of dicts sorted descending by ``fanIn``, with keys:
            ``function``, ``contract``, ``fanIn``, ``hasAccessControl``,
            ``inCustody``, ``callers``.
    """
    custody = _graph_custody_labels(value_flow)
    unprotected: list[dict] = (
        graph_analysis.get("crossReferences", {}).get("unprotectedHighFanIn", [])
    )
    if not unprotected:
        return []

    results: list[dict] = []
    for entry in unprotected:
        function = entry.get("function", "")
        contract = function.split(".")[0] if "." in function else ""
        in_custody = _label_matches(contract, custody) if (custody and contract) else False
        results.append({
            "function": function,
            "contract": contract,
            "fanIn": entry.get("fanIn", 0),
            "hasAccessControl": entry.get("hasAccessControl", False),
            "inCustody": in_custody,
            "callers": entry.get("callers", []),
        })

    results.sort(
        key=lambda x: (x["inCustody"], x["fanIn"]),
        reverse=True,
    )
    return results


def correlate_taint_flows_with_triage(
    graph_analysis: dict,
    triage: dict,
) -> list[dict]:
    """Cross DFG tainted value flows with triage confirmed leads.

    When a DFG-confirmed tainted path (user-controlled input → value sink)
    is corroborated by a confirmed static-analysis finding on the same
    contract and function, the evidence is strongest.

    Args:
        graph_analysis: Serialised :class:`GraphAnalysis` dict.
        triage: Serialised triage artifact with ``confirmedLeads``.

    Returns:
        List of dicts sorted by risk level then corroboration count, with keys:
            ``contract``, ``function``, ``sinkVariable``, ``taintSource``,
            ``valueFlowType``, ``risk``, ``triageDetectors``,
            ``triageFindings``, ``corroborationCount``.
    """
    flows: list[dict] = graph_analysis.get("taintedValueFlows", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])
    if not flows or not confirmed:
        return []

    triage_by_contract: dict[str, list[dict]] = {}
    for lead in confirmed:
        f = lead.get("file", "")
        stem = f.split(".")[-1].lower() if f else ""
        if stem:
            triage_by_contract.setdefault(stem, []).append(lead)

    results: list[dict] = []
    for tf in flows:
        risk = tf.get("risk", "")
        if _GRAPH_SEV_ORDER.get(risk, 0) < 1:
            continue
        contract = tf.get("contract", "")
        function = tf.get("function", "")
        c_stem = contract.split(".")[-1].lower()
        fn_stem = function.split(".")[-1].lower() if function else ""

        matching: list[dict] = []
        for t_stem, t_findings in triage_by_contract.items():
            if t_stem == c_stem or t_stem in c_stem or c_stem in t_stem:
                # Prefer function-level match
                fn_matches = [
                    tf for tf in t_findings
                    if fn_stem and fn_stem in tf.get("file", "").lower()
                ]
                matching.extend(fn_matches if fn_matches else t_findings)

        results.append({
            "contract": contract,
            "function": function,
            "sinkVariable": tf.get("sinkVariable"),
            "taintSource": tf.get("taintSource"),
            "valueFlowType": tf.get("valueFlowType"),
            "risk": risk,
            "triageDetectors": sorted({d.get("detector", "") for d in matching}),
            "triageFindings": matching[:10],
            "corroborationCount": len(matching),
        })

    results.sort(
        key=lambda x: (_GRAPH_SEV_ORDER.get(x["risk"], 0), x["corroborationCount"]),
        reverse=True,
    )
    return results


def find_dead_code_in_security_context(
    graph_analysis: dict,
    triage: dict,
) -> list[dict]:
    """Flag dead-code hotspots that sit in security-critical functions with triage hits.

    Unreachable CFG blocks in functions tagged as ``governance``, ``value-moving``,
    or ``auth`` contexts warrant review.  Triage corroboration elevates priority.

    Args:
        graph_analysis: Serialised :class:`GraphAnalysis` dict.
        triage: Serialised triage artifact with ``confirmedLeads``.

    Returns:
        List of dicts sorted by risk level then corroboration, with keys:
            ``contract``, ``function``, ``unreachableBlocks``,
            ``securityContext``, ``riskLevel``, ``triageDetectors``,
            ``triageFindings``.
    """
    dead_hotspots: list[dict] = graph_analysis.get("deadCodeHotspots", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])
    if not dead_hotspots:
        return []

    triage_by_contract: dict[str, list[dict]] = {}
    for lead in confirmed:
        f = lead.get("file", "")
        stem = f.split(".")[-1].lower() if f else ""
        if stem:
            triage_by_contract.setdefault(stem, []).append(lead)

    _CRITICAL_CONTEXTS = frozenset({"governance", "value-moving", "auth", "high-fan-in"})

    results: list[dict] = []
    for dh in dead_hotspots:
        ctx = dh.get("securityContext", "")
        risk = dh.get("riskLevel", "")
        # Only flag critical security contexts or explicitly high risk
        if ctx not in _CRITICAL_CONTEXTS and _RISK_TIER_ORDER.get(risk, 0) < 2:
            continue
        contract = dh.get("contract", "")
        c_stem = contract.lower()

        matching: list[dict] = []
        for t_stem, t_findings in triage_by_contract.items():
            if t_stem == c_stem or t_stem in c_stem or c_stem in t_stem:
                matching.extend(t_findings)

        results.append({
            "contract": contract,
            "function": dh.get("function", ""),
            "unreachableBlocks": dh.get("unreachableBlocks", 0),
            "securityContext": ctx,
            "riskLevel": risk,
            "triageDetectors": sorted({d.get("detector", "") for d in matching}),
            "triageFindings": matching[:10],
        })

    results.sort(
        key=lambda x: (_RISK_TIER_ORDER.get(x["riskLevel"], 0), len(x["triageFindings"])),
        reverse=True,
    )
    return results


def find_access_paths_in_custody(
    graph_analysis: dict,
    value_flow: dict,
) -> list[dict]:
    """Prioritise unguarded access-control paths whose sink is in custody.

    A public entry point with no access control that reaches a privileged /
    dangerous sink (delegatecall, upgrade, mint, …) inside a contract that holds
    funds is the highest-severity unauthorized-action path static analysis can
    surface. Custody overlap and sink severity drive the ordering.

    Args:
        graph_analysis: Serialised :class:`GraphAnalysis` dict.
        value_flow: Serialised value-flow artifact with ``valueCustody``.

    Returns:
        List of dicts sorted by custody overlap then risk, with keys:
            ``entryPoint``, ``sink``, ``sinkCategories``, ``risk``, ``path``,
            ``inCustody``.
    """
    custody = _graph_custody_labels(value_flow)
    paths: list[dict] = graph_analysis.get("accessControlPaths", [])
    if not paths:
        return []

    results: list[dict] = []
    for p in paths:
        sink = p.get("sink", "")
        entry = p.get("entryPoint", "")
        sink_c = sink.split(".")[0] if "." in sink else ""
        entry_c = entry.split(".")[0] if "." in entry else ""
        in_custody = bool(custody) and (
            (bool(sink_c) and _label_matches(sink_c, custody))
            or (bool(entry_c) and _label_matches(entry_c, custody))
        )
        results.append({
            "entryPoint": entry,
            "sink": sink,
            "sinkCategories": p.get("sinkCategories", []),
            "risk": p.get("risk", ""),
            "path": p.get("path", []),
            "inCustody": in_custody,
        })

    results.sort(
        key=lambda x: (x["inCustody"], _GRAPH_SEV_ORDER.get(x["risk"], 0)),
        reverse=True,
    )
    return results


def correlate_reentrancy_paths_with_triage(
    graph_analysis: dict,
    triage: dict,
) -> list[dict]:
    """Cross cross-function reentrancy paths with triage confirmed leads.

    A checks-effects-interactions violation reachable from an unguarded public
    entry is corroborated when the same contract carries a confirmed
    static-analysis finding — the strongest evidence a reentrancy write is real.

    Args:
        graph_analysis: Serialised :class:`GraphAnalysis` dict.
        triage: Serialised triage artifact with ``confirmedLeads``.

    Returns:
        List of dicts sorted by risk then corroboration count, with keys:
            ``entryPoint``, ``stateWriteSite``, ``externalCallSite``,
            ``sharedState``, ``crossFunction``, ``risk``, ``triageDetectors``,
            ``triageFindings``, ``corroborationCount``.
    """
    paths: list[dict] = graph_analysis.get("reentrancyPaths", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])
    if not paths:
        return []

    triage_by_contract: dict[str, list[dict]] = {}
    for lead in confirmed:
        f = lead.get("file", "")
        # file is a source path (e.g. "src/Pool.sol"); key by the file stem.
        stem = Path(f).stem.lower() if f else ""
        if stem:
            triage_by_contract.setdefault(stem, []).append(lead)

    results: list[dict] = []
    for rp in paths:
        site = rp.get("stateWriteSite", "")
        c_stem = site.split(".")[0].lower() if "." in site else site.lower()
        matching: list[dict] = []
        for t_stem, t_findings in triage_by_contract.items():
            if t_stem == c_stem or t_stem in c_stem or c_stem in t_stem:
                matching.extend(t_findings)
        results.append({
            "entryPoint": rp.get("entryPoint", ""),
            "stateWriteSite": site,
            "externalCallSite": rp.get("externalCallSite", ""),
            "sharedState": rp.get("sharedState", []),
            "crossFunction": rp.get("crossFunction", False),
            "risk": rp.get("risk", ""),
            "triageDetectors": sorted({d.get("detector", "") for d in matching}),
            "triageFindings": matching[:10],
            "corroborationCount": len(matching),
        })

    results.sort(
        key=lambda x: (_GRAPH_SEV_ORDER.get(x["risk"], 0), x["corroborationCount"]),
        reverse=True,
    )
    return results
