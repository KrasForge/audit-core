"""
Phase 1.7.1 — Source-Level Architecture Visualization

Runs available visualization tools against the Solidity source to produce
call graphs, inheritance graphs, and sequence diagrams.

→ populates ``visualizations.json``
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import VisualizationEntry, Visualizations
from audit_core.runner import log, run, save_raw, which

PHASE = "1.7.1"

# Tools and what they produce.  Each tuple:
#   (binary, output_kind, format, run_args_builder)
# ``output_kind`` is one of "callGraph", "inheritanceGraph", "sequenceDiagram".

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── source root detection ──────────────────────────────────────────────────

def find_source_root(repo: Path, scope: dict | None = None) -> Path:
    """Locate the main Solidity source directory."""
    if scope:
        env_root = scope.get("sourceRoot") or ""
        if env_root:
            candidate = repo / env_root
            if candidate.is_dir():
                return candidate
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _scope_contracts(scope: dict) -> list[str]:
    """Extract target contract list from scope.json."""
    contracts = scope.get("target", {}).get("contracts", [])
    if not contracts:
        contracts = scope.get("scope", {}).get("contracts", [])
    if not contracts:
        contracts = scope.get("contracts", [])
    return contracts


# ── tool runners ────────────────────────────────────────────────────────────

def run_sol2uml_class(
    repo: Path,
    source_root: Path,
    output_dir: Path,
) -> VisualizationEntry | None:
    """Run ``sol2uml class`` to generate a UML class diagram (SVG)."""
    if not which("sol2uml"):
        _log("sol2uml not found, skipping class diagram")
        return None

    out_file = output_dir / "sol2uml-class.svg"
    result = run(
        ["sol2uml", "class", str(source_root), "-o", str(out_file)],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "sol2uml-class", result.stdout + result.stderr)

    if out_file.exists() and out_file.stat().st_size > 0:
        _log("sol2uml class diagram generated")
        return VisualizationEntry(
            tool="sol2uml",
            scope=str(source_root.relative_to(repo)),
            format="svg",
            path=str(out_file.relative_to(output_dir)),
        )
    _log("sol2uml class diagram failed or empty")
    return None


def run_surya_graph(
    repo: Path,
    source_root: Path,
    output_dir: Path,
) -> VisualizationEntry | None:
    """Run ``surya graph`` to produce a DOT call graph."""
    if not which("surya"):
        _log("surya not found, skipping call graph")
        return None

    sol_files = list(source_root.rglob("*.sol"))
    if not sol_files:
        _log("no .sol files for surya graph")
        return None

    out_file = output_dir / "surya-call-graph.dot"
    result = run(
        ["surya", "graph", *(str(f) for f in sol_files)],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "surya-graph", result.stdout + result.stderr)

    if result.stdout.strip():
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(result.stdout)
        _log("surya call graph generated")
        return VisualizationEntry(
            tool="surya",
            scope=str(source_root.relative_to(repo)),
            format="dot",
            path=str(out_file.relative_to(output_dir)),
        )
    _log("surya call graph failed or empty")
    return None


def run_surya_inheritance(
    repo: Path,
    source_root: Path,
    output_dir: Path,
) -> VisualizationEntry | None:
    """Run ``surya inheritance`` to produce a DOT inheritance graph."""
    if not which("surya"):
        _log("surya not found, skipping inheritance graph")
        return None

    sol_files = list(source_root.rglob("*.sol"))
    if not sol_files:
        _log("no .sol files for surya inheritance")
        return None

    out_file = output_dir / "surya-inheritance.dot"
    result = run(
        ["surya", "inheritance", *(str(f) for f in sol_files)],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "surya-inheritance", result.stdout + result.stderr)

    if result.stdout.strip():
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(result.stdout)
        _log("surya inheritance graph generated")
        return VisualizationEntry(
            tool="surya",
            scope=str(source_root.relative_to(repo)),
            format="dot",
            path=str(out_file.relative_to(output_dir)),
        )
    _log("surya inheritance graph failed or empty")
    return None


def run_slither_call_graph(
    repo: Path,
    output_dir: Path,
) -> VisualizationEntry | None:
    """Run ``slither . --print call-graph`` to produce a DOT call graph."""
    if not which("slither"):
        _log("slither not found, skipping call graph printer")
        return None

    result = run(
        ["slither", ".", "--print", "call-graph"],
        cwd=repo,
        timeout=300,
    )
    combined = result.stdout + result.stderr
    save_raw(output_dir, "slither-call-graph", combined)

    # Slither writes .dot files into the cwd
    dot_files = list(repo.glob("*.dot"))
    if dot_files:
        dest = output_dir / "slither-call-graph.dot"
        dest.parent.mkdir(parents=True, exist_ok=True)
        # Combine all dot outputs
        parts = [f.read_text() for f in dot_files]
        dest.write_text("\n".join(parts))
        _log(f"slither call graph: {len(dot_files)} dot files combined")
        return VisualizationEntry(
            tool="slither",
            scope=".",
            format="dot",
            path=str(dest.relative_to(output_dir)),
        )
    _log("slither call graph produced no .dot files")
    return None


def run_slither_inheritance_graph(
    repo: Path,
    output_dir: Path,
) -> VisualizationEntry | None:
    """Run ``slither . --print inheritance-graph``."""
    if not which("slither"):
        _log("slither not found, skipping inheritance-graph printer")
        return None

    result = run(
        ["slither", ".", "--print", "inheritance-graph"],
        cwd=repo,
        timeout=300,
    )
    combined = result.stdout + result.stderr
    save_raw(output_dir, "slither-inheritance-graph", combined)

    dot_files = list(repo.glob("*.dot"))
    if dot_files:
        dest = output_dir / "slither-inheritance-graph.dot"
        dest.parent.mkdir(parents=True, exist_ok=True)
        parts = [f.read_text() for f in dot_files]
        dest.write_text("\n".join(parts))
        _log(f"slither inheritance graph: {len(dot_files)} dot files")
        return VisualizationEntry(
            tool="slither",
            scope=".",
            format="dot",
            path=str(dest.relative_to(output_dir)),
        )
    _log("slither inheritance graph produced no .dot files")
    return None


def run_solgraph(
    repo: Path,
    source_root: Path,
    output_dir: Path,
) -> list[VisualizationEntry]:
    """Run ``solgraph`` per contract to produce per-file DOT call graphs."""
    if not which("solgraph"):
        _log("solgraph not found, skipping")
        return []

    sol_files = list(source_root.rglob("*.sol"))
    if not sol_files:
        return []

    entries: list[VisualizationEntry] = []
    for sol in sol_files:
        out_file = output_dir / "solgraph" / f"{sol.stem}.dot"
        out_file.parent.mkdir(parents=True, exist_ok=True)

        result = run(["solgraph", str(sol)], cwd=repo, timeout=60)
        if result.stdout.strip():
            out_file.write_text(result.stdout)
            entries.append(VisualizationEntry(
                tool="solgraph",
                scope=str(sol.relative_to(repo)),
                format="dot",
                path=str(out_file.relative_to(output_dir)),
            ))

    save_raw(output_dir, "solgraph", f"generated {len(entries)} per-file call graphs")
    _log(f"solgraph: {len(entries)} graphs generated")
    return entries


def run_sol2seq(
    repo: Path,
    source_root: Path,
    output_dir: Path,
) -> list[VisualizationEntry]:
    """Run ``sol2seq`` to generate Mermaid sequence diagrams."""
    if not which("sol2seq"):
        _log("sol2seq not found, skipping sequence diagrams")
        return []

    sol_files = list(source_root.rglob("*.sol"))
    if not sol_files:
        return []

    entries: list[VisualizationEntry] = []
    for sol in sol_files:
        out_file = output_dir / "sol2seq" / f"{sol.stem}.mmd"
        out_file.parent.mkdir(parents=True, exist_ok=True)

        result = run(["sol2seq", str(sol)], cwd=repo, timeout=60)
        if result.stdout.strip():
            out_file.write_text(result.stdout)
            entries.append(VisualizationEntry(
                tool="sol2seq",
                scope=str(sol.relative_to(repo)),
                format="mermaid",
                path=str(out_file.relative_to(output_dir)),
            ))

    save_raw(output_dir, "sol2seq", f"generated {len(entries)} sequence diagrams")
    _log(f"sol2seq: {len(entries)} diagrams generated")
    return entries


# ── forge flatten ──────────────────────────────────────────────────────────


def run_forge_flatten(
    repo: Path,
    source_root: Path,
    output_dir: Path,
    scope_contracts: list[str] | None = None,
) -> list[VisualizationEntry]:
    """Flatten Solidity files via ``forge flatten``."""
    if not which("forge"):
        _log("forge not found, skipping flatten")
        return []

    # Use scope contracts if provided, otherwise all .sol in source_root
    if scope_contracts:
        sol_files = [repo / c for c in scope_contracts if c.endswith(".sol")]
    else:
        sol_files = list(source_root.rglob("*.sol"))

    if not sol_files:
        return []

    entries: list[VisualizationEntry] = []
    flat_dir = output_dir / "flattened"
    flat_dir.mkdir(parents=True, exist_ok=True)

    for sol in sol_files:
        if not sol.exists():
            continue
        out_file = flat_dir / f"{sol.stem}.flat.sol"
        result = run(
            ["forge", "flatten", str(sol), "--output", str(out_file)],
            cwd=repo,
            timeout=60,
        )
        if result.returncode == 0 and out_file.exists():
            try:
                sol_rel = str(sol.relative_to(repo))
            except ValueError:
                sol_rel = sol.name
            entries.append(VisualizationEntry(
                tool="forge-flatten",
                scope=sol_rel,
                format="sol",
                path=str(out_file.relative_to(output_dir)),
            ))

    save_raw(output_dir, "forge-flatten", f"flattened {len(entries)} files")
    _log(f"forge flatten: {len(entries)} files flattened")
    return entries


# ── orchestrator ────────────────────────────────────────────────────────────

def run_source_level_arch_viz(
    repo: Path,
    scope: dict,
    environment: dict,
    fingerprint: dict,
    existing_viz: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Visualizations:
    """Phase 1.7.1 — source-level architecture visualization.

    Returns a :class:`Visualizations` with call graphs, inheritance
    graphs, and sequence diagrams populated from available tools.
    """
    _log("starting source-level architecture visualization")

    source_root = find_source_root(repo, environment)
    _log(f"source root: {source_root}")

    viz_dir = output_dir / "visualizations" if output_dir else repo / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)

    call_graphs: list[VisualizationEntry] = []
    inheritance_graphs: list[VisualizationEntry] = []
    sequence_diagrams: list[VisualizationEntry] = []

    if not skip_tools:
        # ── call graphs ──
        entry = run_sol2uml_class(repo, source_root, viz_dir)
        if entry:
            call_graphs.append(entry)

        entry = run_surya_graph(repo, source_root, viz_dir)
        if entry:
            call_graphs.append(entry)

        entry = run_slither_call_graph(repo, viz_dir)
        if entry:
            call_graphs.append(entry)

        solgraph_entries = run_solgraph(repo, source_root, viz_dir)
        call_graphs.extend(solgraph_entries)

        # ── inheritance graphs ──
        entry = run_surya_inheritance(repo, source_root, viz_dir)
        if entry:
            inheritance_graphs.append(entry)

        entry = run_slither_inheritance_graph(repo, viz_dir)
        if entry:
            inheritance_graphs.append(entry)

        # ── sequence diagrams ──
        seq_entries = run_sol2seq(repo, source_root, viz_dir)
        sequence_diagrams.extend(seq_entries)

        # ── flattened files ──
        contracts = _scope_contracts(scope)
        flatten_entries = run_forge_flatten(repo, source_root, viz_dir, contracts or None)
    else:
        _log("skip-tools: all external tools skipped")
        flatten_entries = []

    result = Visualizations(
        callGraphs=call_graphs,
        inheritanceGraphs=inheritance_graphs,
        sequenceDiagrams=sequence_diagrams,
        flattenedFiles=flatten_entries,
    )

    # Preserve existing fields
    if existing_viz:
        if existing_viz.get("notes"):
            result.notes = existing_viz["notes"]

    # Raw summary
    lines = [
        "=== Phase 1.7.1 — Source-Level Architecture Visualization ===",
        "",
        f"Source root: {source_root}",
        f"Call graphs generated: {len(call_graphs)}",
        f"Inheritance graphs generated: {len(inheritance_graphs)}",
        f"Sequence diagrams generated: {len(sequence_diagrams)}",
        f"Flattened files: {len(flatten_entries)}",
        "",
    ]
    for label, items in [
        ("Call Graphs", call_graphs),
        ("Inheritance Graphs", inheritance_graphs),
        ("Sequence Diagrams", sequence_diagrams),
    ]:
        lines.append(f"--- {label} ---")
        for e in items:
            lines.append(f"  [{e.tool}] {e.scope} → {e.path} ({e.format})")
        if not items:
            lines.append("  (none)")
        lines.append("")
    save_raw(output_dir, "source-level-arch-viz", "\n".join(lines))

    _log("done")
    return result
