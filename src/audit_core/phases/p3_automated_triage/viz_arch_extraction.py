"""
Phase 3.1.4 — Visualization and Architecture Extraction

Re-runs source-level visualization tools if they were not already
generated during Phase 1.7, adds ``surya describe`` and
``slither --print cfg``, and updates ``visualizations.json``.

→ updates ``visualizations.json``
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.models import (
    CfgEntry,
    DfgEntry,
    VisualizationEntry,
    Visualizations,
)
from audit_core.phases.p1_fingerprinting._viz_merge import merge_visualizations
from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
    _collect_rs_source_files_viz,
    _generate_soroban_mermaid_call_graph,
    _generate_soroban_mermaid_trait_diagram,
    find_source_root,
    run_slither_call_graph,
    run_slither_inheritance_graph,
    run_sol2uml_class,
    run_surya_graph,
    run_surya_inheritance,
)
from audit_core.runner import log, run, save_raw, which
from audit_core.slither_multiroot import SlitherUnit, sweep_slither

PHASE = "3.1.4"

#: Tools that can be skipped via ``--skip-tools``.
TOOL_NAMES = ("sol2uml", "surya", "slither", "cargo-call-stack")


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


def _read_artefact(path: Path) -> dict:
    """Best-effort read of an upstream artefact — ``{}`` when unavailable.

    A missing, unreadable or malformed upstream file must degrade the lookup
    that consumes it, never raise. (#2617)
    """
    try:
        data = json.loads(path.read_text(errors="replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _resolve_framework(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    environment: dict | None,
    output_dir: Path | None,
) -> str:
    """Resolve the framework that routes this phase's visualization tools.

    The framework lives on Environment (``detect_framework`` → environment.json),
    not on the Fingerprint, and neither caller of
    :func:`run_viz_arch_extraction` passed ``fingerprint=`` at all — so the
    Soroban branch was unreachable in practice and a Soroban target was always
    driven down the Solidity path (sol2uml / surya / slither on a repo with no
    ``.sol`` files), producing an empty visualization set that read as "nothing
    to graph" rather than "wrong toolchain". Resolve it in decreasing order of
    authority: the explicit arguments, ``scope.target.framework`` (both callers
    do pass ``scope``), environment.json / scope.json from the artefact tree
    around *output_dir*, and finally the repo's own config files. Mirrors the
    chain in ``coverage_analysis`` (#2618) and ``standard_static_analyzers``
    (#1010). (#2617)
    """
    framework = (
        (environment or {}).get("framework")
        or (fingerprint or {}).get("framework")
        or ((scope or {}).get("target") or {}).get("framework")
        or ""
    )
    if not framework and output_dir is not None:
        # ``output_dir`` is the phase dir (``<out>/p3_automated_triage``); the
        # audit-output root is accepted too so a caller that passes it resolves.
        for root in (output_dir.parent, output_dir):
            env = _read_artefact(root / "p1_fingerprinting" / "environment.json")
            scope_art = _read_artefact(root / "p0_scoping" / "scope.json")
            framework = (
                env.get("framework")
                or (scope_art.get("target") or {}).get("framework")
                or ""
            )
            if framework:
                break
    if not framework:
        # Last resort: the detector environment.json is itself built from.
        from audit_core.phases.p1_fingerprinting.environment_setup import (
            detect_framework,
        )
        framework = detect_framework(repo, "")
    return str(framework or "").lower()


# ── new tool runners (not present in Phase 1.7.1) ──────────────────────────


# ── Soroban / Rust equivalents ─────────────────────────────────────────────


def run_soroban_cargo_tree(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Run ``cargo tree`` to describe the crate dependency structure.

    Soroban equivalent of ``surya describe`` — lists workspace crates and
    their dependencies.  Only the raw output is saved; no graph is emitted.
    """
    if not which("cargo"):
        _log("cargo not found, skipping cargo tree")
        return None

    result = run(
        ["cargo", "tree", "--workspace"],
        cwd=repo,
        timeout=120,
    )
    combined = result.stdout + result.stderr
    save_raw(output_dir, "cargo-tree", combined)

    if result.stdout.strip():
        _log("cargo tree completed")
        return result.stdout
    _log("cargo tree produced no output")
    return None


def run_soroban_call_graph(
    repo: Path,
    output_dir: Path,
) -> list[VisualizationEntry]:
    """Generate a Mermaid call graph for a Soroban repository.

    Parses Rust source files to produce a Mermaid flowchart showing
    cross-contract calls (``XxxxClient::new`` invocations) and public
    entry points.  Returns a list with one :class:`VisualizationEntry`
    (or empty if there is nothing to render).

    Optionally supplements with ``cargo-call-stack`` DOT output when
    the tool is present.
    """
    from pathlib import Path as _P

    viz_dir = output_dir / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)

    entries: list[VisualizationEntry] = []
    rs_files = _collect_rs_source_files_viz(_P(str(repo)))

    # Source-parsed Mermaid call graph
    mermaid_cg = _generate_soroban_mermaid_call_graph(_P(str(repo)), rs_files)
    if mermaid_cg:
        out_path = viz_dir / "soroban-call-graph.mmd"
        write_text(out_path, mermaid_cg)
        entries.append(VisualizationEntry(
            tool="source-parse",
            scope="all-contracts",
            # Relative to `viz_dir`, not the base output dir: `graph_analysis`
            # resolves `viz_dir / path`, so the base-relative form produced
            # `visualizations/visualizations/…` and the artefact could not be
            # opened. (#2660)
            path=str(out_path.relative_to(viz_dir)),
            format="mermaid",
        ))
        _log("soroban: generated Mermaid call graph")

    # Optional cargo-call-stack DOT
    if which("cargo-call-stack"):
        result = run(
            ["cargo-call-stack", "--all-targets"],
            cwd=repo, timeout=180,
        )
        raw = (result.stdout or "") + (result.stderr or "")
        save_raw(output_dir, "cargo-call-stack", raw)
        if result.returncode == 0 and result.stdout:
            dot_path = viz_dir / "cargo-call-stack.dot"
            write_text(dot_path, result.stdout)
            entries.append(VisualizationEntry(
                tool="cargo-call-stack",
                scope="all-targets",
                path=str(dot_path.relative_to(viz_dir)),      # (#2660)
                format="dot",
            ))
            _log("soroban: cargo-call-stack DOT graph generated")

    return entries


def run_soroban_trait_diagram(
    repo: Path,
    output_dir: Path,
) -> VisualizationEntry | None:
    """Generate a Mermaid trait/impl diagram for a Soroban repository.

    Soroban equivalent of an inheritance graph — maps ``trait``
    definitions and their ``impl ... for`` relationships.
    """
    from pathlib import Path as _P

    viz_dir = output_dir / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)

    rs_files = _collect_rs_source_files_viz(_P(str(repo)))
    mermaid_td = _generate_soroban_mermaid_trait_diagram(_P(str(repo)), rs_files)
    if not mermaid_td:
        return None

    out_path = viz_dir / "soroban-trait-diagram.mmd"
    write_text(out_path, mermaid_td)
    _log("soroban: generated Mermaid trait diagram")
    return VisualizationEntry(
        tool="source-parse",
        scope="all-contracts",
        path=str(out_path.relative_to(viz_dir)),              # (#2660)
        format="mermaid",
    )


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

    # Once per Solidity project root, not once per repo. `slither .` with
    # cwd=repo is a single compilation unit and a staged multi-project target
    # has none: on the 26-root explorer-export target that reported this, the
    # printer logged `. analyzed (0 contracts)`, wrote no .dot, and `cfgs` came
    # back EMPTY from a phase that reported success. Slither writes .dot into
    # its cwd, which is now the root it ran from, so the snapshot brackets each
    # unit rather than the whole sweep — stale/unrelated dots are still never
    # copied, and the generated ones are still cleaned up. (#1861, #3774)
    seen_dots: dict[Path, set[Path]] = {}
    produced_dots: list[Path] = []

    def _snapshot(root: Path, target: str) -> None:
        # Not `root`: a per-file unit writes its dots BESIDE the source it was
        # given, not into the cwd. And snapshotted BEFORE the run, or the files
        # slither is about to write are counted as pre-existing. (#3774)
        where = SlitherUnit.dot_dir(root, target)
        seen_dots.setdefault(where, set(where.glob("*.dot")))

    def _collect(unit: SlitherUnit) -> None:
        where = unit.dotDir
        known = seen_dots.setdefault(where, set(where.glob("*.dot")))
        fresh = sorted(set(where.glob("*.dot")) - known)
        seen_dots[where] = known | set(fresh)
        produced_dots.extend(fresh)

    sweep = sweep_slither(
        repo, ["--print", "cfg"], before_unit=_snapshot, on_unit=_collect,
    )
    combined = sweep.text()
    if sweep.coverageLimitation:
        _log(f"slither cfg: {sweep.coverageLimitation}")
        combined = f"=== coverage: {sweep.coverageLimitation} ===\n{combined}"
    save_raw(output_dir, "slither-cfg", combined)

    dot_files = sorted(produced_dots)
    if not dot_files:
        _log("slither cfg produced no .dot files")
        return []

    entries: list[CfgEntry] = []
    cfg_dir = output_dir / "cfg"
    cfg_dir.mkdir(parents=True, exist_ok=True)

    # ``errors="replace"`` on the read and cleanup in a ``finally``: a .dot
    # carrying a non-UTF-8 byte (slither echoes contract identifiers verbatim)
    # used to raise UnicodeDecodeError straight out of phase 3.1.4 *and* leave
    # every generated .dot behind in the target repo, where the next run's
    # snapshot would then treat them as pre-existing. A malformed artefact must
    # degrade, not abort the phase. Mirrors ``_run_slither_dot_printer``. (#2779)
    try:
        for dot in dot_files:
            dest = cfg_dir / dot.name
            try:
                write_text(dest, dot.read_text(errors="replace"))
            except OSError:
                _log(f"slither cfg: could not copy {dot.name}, skipping")
                continue
            entries.append(CfgEntry(
                tool="slither",
                address=dot.stem,
                format="dot",
                path=str(dest.relative_to(output_dir)),
            ))
    finally:
        # Don't leave slither's generated .dot files littering the repo root
        # (and don't let them pollute a later run's snapshot). (#1861)
        for dot in dot_files:
            try:
                dot.unlink()
            except OSError:
                pass

    _log(f"slither cfg: {len(entries)} dot files extracted")
    return entries


def run_slither_dfg(
    repo: Path,
    output_dir: Path,
) -> list[DfgEntry]:
    """Run ``slither . --print data-dependency`` and save the text output.

    Slither's data-dependency printer writes human-readable dependency
    information to stdout (not DOT files).  We save the raw text and
    create a single :class:`DfgEntry` pointing at it.
    """
    if not which("slither"):
        _log("slither not found, skipping DFG extraction")
        return []

    # Once per Solidity project root. This is the same `--print
    # data-dependency` shape that made `taint_scan` report UNDECIDED (#3732):
    # `slither .` from cwd=repo compiles nothing on a manifest-less
    # multi-project export, and the dependency text a reviewer opens to trace a
    # variable was `. analyzed (0 contracts)` in full. (#3774)
    sweep = sweep_slither(repo, ["--print", "data-dependency"])
    combined = sweep.text()
    if sweep.coverageLimitation:
        _log(f"slither data-dependency: {sweep.coverageLimitation}")
        combined = f"=== coverage: {sweep.coverageLimitation} ===\n{combined}"
    save_raw(output_dir, "slither-dfg", combined)

    # The useful dependency info is in stdout.
    text = "\n".join(
        f"=== slither: {u.label} :: {u.target} ===\n{u.stdout.strip()}"
        for u in sweep.units if u.stdout.strip()
    ).strip()
    if not text:
        _log("slither data-dependency produced no output")
        return []
    if sweep.coverageLimitation:
        text = f"=== coverage: {sweep.coverageLimitation} ===\n{text}"

    dfg_dir = output_dir / "dfg"
    dfg_dir.mkdir(parents=True, exist_ok=True)
    dest = dfg_dir / "data-dependency.txt"
    write_text(dest, text)

    entries: list[DfgEntry] = [
        DfgEntry(
            tool="slither",
            address="all",
            format="text",
            path=str(dest.relative_to(output_dir)),
        )
    ]

    _log("slither data-dependency: text output saved")
    return entries


# ── orchestrator ────────────────────────────────────────────────────────────


def run_viz_arch_extraction(
    repo: Path,
    scope: dict,
    existing_viz: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    environment: dict | None = None,
) -> Visualizations:
    """Phase 3.1.4 — visualization and architecture extraction.

    Re-runs visualization tools not already present in *existing_viz*.
    For Solidity: adds ``surya describe`` and ``slither --print cfg``.
    For Soroban:  adds source-parsed Mermaid call/trait graphs and
    optionally ``cargo-call-stack``.
    Returns an updated :class:`Visualizations`.
    """
    _log("starting visualization and architecture extraction")

    framework = _resolve_framework(
        repo, scope, fingerprint or {}, environment, output_dir,
    )
    # Substring match, consistent with the P1 dispatchers — a
    # "soroban-workspace" style value must still route to the Rust tools;
    # equality against "soroban" silently dropped those targets onto the
    # Solidity path. (#2617)
    is_soroban = "soroban" in framework

    source_root = find_source_root(repo, scope)
    _log(f"source root: {source_root}")

    # Normalise the output base up front so the ``output_dir=None`` default
    # behaves like ``output_dir=repo`` instead of double-nesting the
    # visualizations dir (the Soroban helpers append their own
    # ``visualizations/``) and silently dropping the summary (``save_raw``
    # no-ops on ``None``). (#1861)
    base_out = output_dir or repo
    viz_dir = base_out / "visualizations"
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
    dfgs: list[DfgEntry] = [
        DfgEntry(**e) if isinstance(e, dict) else e
        for e in existing_viz.get("dfgs", [])
    ]

    if skip_tools:
        _log("skip_tools=True, skipping all external tools")
    elif is_soroban:
        _log("framework=soroban, running Rust/Soroban visualization tools")

        # ── Soroban call graphs ─────────────────────────────────────────
        # The Soroban helpers take the output *base* and append their own
        # ``visualizations/`` — pass ``base_out``, not ``viz_dir``. (#1861)
        if not _has_tool(call_graphs, "source-parse") and not _has_tool(call_graphs, "cargo-call-stack"):
            new_cg = run_soroban_call_graph(repo, base_out)
            call_graphs.extend(new_cg)
        else:
            _log("soroban call graph already exists, skipping")

        # ── Soroban trait/impl diagram (inheritance equivalent) ─────────
        if not _has_tool(inheritance_graphs, "source-parse"):
            entry = run_soroban_trait_diagram(repo, base_out)
            if entry:
                inheritance_graphs.append(entry)
        else:
            _log("soroban trait diagram already exists, skipping")

        # ── cargo tree (informational, raw-only) ────────────────────────
        run_soroban_cargo_tree(repo, base_out)

    else:
        # ── Solidity / EVM tools ────────────────────────────────────────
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

        # ── slither DFG ─────────────────────────────────────────────────
        if not dfgs:
            dfg_entries = run_slither_dfg(repo, viz_dir)
            dfgs.extend(dfg_entries)
        else:
            _log("DFG entries already present, skipping slither dfg")

    result = Visualizations(
        callGraphs=call_graphs,
        inheritanceGraphs=inheritance_graphs,
        sequenceDiagrams=sequence_diagrams,
        cfgs=cfgs,
        dfgs=dfgs,
        notes=existing_viz.get("notes", ""),
    )

    # Carry forward every field this pass did not populate. The hand-written
    # preservation this replaced named storageMaps / decompilations /
    # flattenedFiles and omitted `storageSlotMap`, so p3 erased the symbolic
    # slot map p1 wrote. The shared merge derives the field set from the
    # dataclass. (#3504)
    result = merge_visualizations(
        existing_viz, result, producer="viz_arch_extraction")

    # ── raw summary ─────────────────────────────────────────────────────
    prev_cg = len(existing_viz.get("callGraphs", []))
    prev_ig = len(existing_viz.get("inheritanceGraphs", []))
    prev_cfg = len(existing_viz.get("cfgs", []))
    prev_dfg = len(existing_viz.get("dfgs", []))
    lines = [
        "=== Phase 3.1.4: Visualization and Architecture Extraction ===",
        "",
        f"Source root: {source_root}",
        f"Call graphs: {len(call_graphs)} total ({len(call_graphs) - prev_cg} new)",
        f"Inheritance graphs: {len(inheritance_graphs)} total ({len(inheritance_graphs) - prev_ig} new)",
        f"CFGs: {len(cfgs)} total ({len(cfgs) - prev_cfg} new)",
        f"DFGs: {len(dfgs)} total ({len(dfgs) - prev_dfg} new)",
        f"Sequence diagrams: {len(sequence_diagrams)} (carried forward)",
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
    save_raw(base_out, "phase-3.1.4-summary", "\n".join(lines))

    _log("done")
    return result
