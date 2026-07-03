"""
Phase 3.1.4 — Visualization and Architecture Extraction

Re-runs source-level visualization tools if they were not already
generated during Phase 1.7, adds ``surya describe`` and
``slither --print cfg``, and updates ``visualizations.json``.

→ updates ``visualizations.json``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import (
    CfgEntry,
    DecompilationEntry,
    StorageMapEntry,
    VisualizationEntry,
    Visualizations,
)
from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
    find_source_root,
    run_slither_call_graph,
    run_slither_inheritance_graph,
    run_sol2uml_class,
    run_surya_graph,
    run_surya_inheritance,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "3.1.4"

#: Tools that can be skipped via ``--skip-tools``.
TOOL_NAMES = ("sol2uml", "surya", "slither")


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── helpers ─────────────────────────────────────────────────────────────────


def _has_tool(entries: list, tool: str) -> bool:
    """Return True if *entries* already contains an item from *tool*."""
    for e in entries:
        if isinstance(e, dict):
            if e.get("tool") == tool:
                return True
        elif hasattr(e, "tool") and e.tool == tool:
            return True
    return False


# ── new tool runners (not present in Phase 1.7.1) ──────────────────────────


def run_surya_describe(
    repo: Path,
    source_root: Path,
    output_dir: Path,
) -> str | None:
    """Run ``surya describe`` to list functions and modifiers.

    This is informational (not a graph) so only the raw output is saved.
    """
    if not which("surya"):
        _log("surya not found, skipping describe")
        return None

    sol_files = list(source_root.rglob("*.sol"))
    if not sol_files:
        _log("no .sol files for surya describe")
        return None

    result = run(
        ["surya", "describe", *(str(f) for f in sol_files)],
        cwd=repo,
        timeout=120,
    )
    combined = result.stdout + result.stderr
    save_raw(output_dir, "surya-describe", combined)

    if result.stdout.strip():
        _log("surya describe completed")
        return result.stdout
    _log("surya describe produced no output")
    return None


def run_slither_cfg(
    repo: Path,
    output_dir: Path,
) -> list[CfgEntry]:
    """Run ``slither . --print cfg`` to produce per-function CFG DOT files."""
    if not which("slither"):
        _log("slither not found, skipping CFG extraction")
        return []

    result = run(
        ["slither", ".", "--print", "cfg"],
        cwd=repo,
        timeout=300,
    )
    combined = result.stdout + result.stderr
    save_raw(output_dir, "slither-cfg", combined)

    # Slither writes .dot files into the cwd.
    dot_files = list(repo.glob("*.dot"))
    if not dot_files:
        _log("slither cfg produced no .dot files")
        return []

    entries: list[CfgEntry] = []
    cfg_dir = output_dir / "cfg"
    cfg_dir.mkdir(parents=True, exist_ok=True)

    for dot in dot_files:
        dest = cfg_dir / dot.name
        dest.write_text(dot.read_text())
        entries.append(CfgEntry(
            tool="slither",
            address=dot.stem,
            format="dot",
            path=str(dest.relative_to(output_dir)),
        ))

    _log(f"slither cfg: {len(entries)} dot files extracted")
    return entries


# ── orchestrator ────────────────────────────────────────────────────────────


def run_viz_arch_extraction(
    repo: Path,
    scope: dict,
    existing_viz: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Visualizations:
    """Phase 3.1.4 — visualization and architecture extraction.

    Re-runs visualization tools not already present in *existing_viz*,
    adds ``surya describe`` and ``slither --print cfg``.
    Returns an updated :class:`Visualizations`.
    """
    _log("starting visualization and architecture extraction")

    source_root = find_source_root(repo, scope)
    _log(f"source root: {source_root}")

    viz_dir = output_dir / "visualizations" if output_dir else repo / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)

    # Carry forward existing entries.
    call_graphs: list[VisualizationEntry] = [
        VisualizationEntry(**e) if isinstance(e, dict) else e
        for e in existing_viz.get("callGraphs", [])
    ]
    inheritance_graphs: list[VisualizationEntry] = [
        VisualizationEntry(**e) if isinstance(e, dict) else e
        for e in existing_viz.get("inheritanceGraphs", [])
    ]
    sequence_diagrams: list[VisualizationEntry] = [
        VisualizationEntry(**e) if isinstance(e, dict) else e
        for e in existing_viz.get("sequenceDiagrams", [])
    ]
    cfgs: list[CfgEntry] = [
        CfgEntry(**e) if isinstance(e, dict) else e
        for e in existing_viz.get("cfgs", [])
    ]

    if skip_tools:
        _log("skip_tools=True — skipping all external tools")
    else:
        # ── call graphs (skip if tool already present) ──────────────────
        if not _has_tool(call_graphs, "sol2uml"):
            entry = run_sol2uml_class(repo, source_root, viz_dir)
            if entry:
                call_graphs.append(entry)
        else:
            _log("sol2uml class diagram already exists, skipping")

        if not _has_tool(call_graphs, "surya"):
            entry = run_surya_graph(repo, source_root, viz_dir)
            if entry:
                call_graphs.append(entry)
        else:
            _log("surya call graph already exists, skipping")

        if not _has_tool(call_graphs, "slither"):
            entry = run_slither_call_graph(repo, viz_dir)
            if entry:
                call_graphs.append(entry)
        else:
            _log("slither call graph already exists, skipping")

        # ── inheritance graphs ──────────────────────────────────────────
        if not _has_tool(inheritance_graphs, "surya"):
            entry = run_surya_inheritance(repo, source_root, viz_dir)
            if entry:
                inheritance_graphs.append(entry)
        else:
            _log("surya inheritance already exists, skipping")

        if not _has_tool(inheritance_graphs, "slither"):
            entry = run_slither_inheritance_graph(repo, viz_dir)
            if entry:
                inheritance_graphs.append(entry)
        else:
            _log("slither inheritance graph already exists, skipping")

        # ── surya describe (informational, raw-only) ────────────────────
        run_surya_describe(repo, source_root, viz_dir)

        # ── slither CFG ─────────────────────────────────────────────────
        if not cfgs:
            cfg_entries = run_slither_cfg(repo, viz_dir)
            cfgs.extend(cfg_entries)
        else:
            _log("CFG entries already present, skipping slither cfg")

    result = Visualizations(
        callGraphs=call_graphs,
        inheritanceGraphs=inheritance_graphs,
        sequenceDiagrams=sequence_diagrams,
        cfgs=cfgs,
        notes=existing_viz.get("notes", ""),
    )

    # Preserve storageMaps / decompilations / flattenedFiles from existing output.
    storage_maps = existing_viz.get("storageMaps", [])
    if storage_maps:
        result.storageMaps = [
            StorageMapEntry(**e) if isinstance(e, dict) else e
            for e in storage_maps
        ]
    decomps = existing_viz.get("decompilations", [])
    if decomps:
        result.decompilations = [
            DecompilationEntry(**e) if isinstance(e, dict) else e
            for e in decomps
        ]
    flat_files = existing_viz.get("flattenedFiles", [])
    if flat_files:
        result.flattenedFiles = [
            VisualizationEntry(**e) if isinstance(e, dict) else e
            for e in flat_files
        ]

    # ── raw summary ─────────────────────────────────────────────────────
    prev_cg = len(existing_viz.get("callGraphs", []))
    prev_ig = len(existing_viz.get("inheritanceGraphs", []))
    prev_cfg = len(existing_viz.get("cfgs", []))
    lines = [
        "=== Phase 3.1.4 — Visualization and Architecture Extraction ===",
        "",
        f"Source root: {source_root}",
        f"Call graphs: {len(call_graphs)} total ({len(call_graphs) - prev_cg} new)",
        f"Inheritance graphs: {len(inheritance_graphs)} total ({len(inheritance_graphs) - prev_ig} new)",
        f"Sequence diagrams: {len(sequence_diagrams)} (carried forward)",
        f"CFGs: {len(cfgs)} total ({len(cfgs) - prev_cfg} new)",
        "",
    ]
    sections: list[tuple[str, list]] = [
        ("Call Graphs", call_graphs),
        ("Inheritance Graphs", inheritance_graphs),
        ("CFGs", cfgs),
    ]
    for label, items in sections:
        lines.append(f"--- {label} ---")
        for e in items:
            lines.append(f"  [{e.tool}] {e.path} ({e.format})")
        if not items:
            lines.append("  (none)")
        lines.append("")
    save_raw(output_dir, "phase-3.1.4-summary", "\n".join(lines))

    _log("done")
    return result
