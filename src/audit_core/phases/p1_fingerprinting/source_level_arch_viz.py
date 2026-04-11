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


# ── Soroban / Rust architecture visualization ──────────────────────────────

_RS_SOURCE_DIRS = ("src", "contracts", "crates", "programs")
_RS_FN_DEF = re.compile(r"\bpub\s+fn\s+(\w+)")
_RS_INVOKE_CONTRACT = re.compile(r"\binvoke_contract\b")
_RS_IMPL_BLOCK = re.compile(r"impl\s+(\w+)")
_RS_USE_IMPORT = re.compile(r"use\s+([\w:]+)")
_RS_TRAIT_DEF = re.compile(r"\btrait\s+(\w+)")


def _find_rs_source_root(repo: Path) -> Path:
    for d in _RS_SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    return repo


def _collect_rs_source_files_viz(repo: Path) -> list[Path]:
    root = _find_rs_source_root(repo)
    files: list[Path] = []
    for rs in root.rglob("*.rs"):
        parts = rs.relative_to(repo).parts
        if "target" in parts:
            continue
        if any(p in ("test", "tests") for p in parts):
            continue
        files.append(rs)
    return sorted(files)


def _generate_soroban_mermaid_call_graph(repo: Path, files: list[Path]) -> str:
    """Generate a Mermaid flowchart from Rust pub fn definitions & cross-contract calls."""
    lines = ["flowchart TD"]
    modules: dict[str, list[str]] = {}

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(fpath.relative_to(repo))
        except ValueError:
            rel = fpath.name

        mod_name = fpath.stem
        fns = _RS_FN_DEF.findall(text)
        if fns:
            modules[mod_name] = fns

        # Cross-contract call edges
        if _RS_INVOKE_CONTRACT.search(text):
            for fn_name in fns:
                lines.append(f"    {mod_name}_{fn_name}[{mod_name}::{fn_name}] --> ext_invoke[invoke_contract]")

    for mod, fns in modules.items():
        for fn_name in fns:
            node_id = f"{mod}_{fn_name}"
            lines.append(f"    {node_id}[{mod}::{fn_name}]")

    return "\n".join(lines) if len(lines) > 1 else ""


def _generate_soroban_mermaid_trait_diagram(repo: Path, files: list[Path]) -> str:
    """Generate a Mermaid class diagram showing impl/trait relationships."""
    lines = ["classDiagram"]
    impls: list[tuple[str, str]] = []  # (struct, file)
    traits: list[tuple[str, str]] = []  # (trait, file)

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        mod_name = fpath.stem

        for m in _RS_IMPL_BLOCK.finditer(text):
            impls.append((m.group(1), mod_name))

        for m in _RS_TRAIT_DEF.finditer(text):
            traits.append((m.group(1), mod_name))

    for trait_name, _mod in traits:
        lines.append(f"    class {trait_name} {{ <<trait>> }}")

    for impl_name, mod in impls:
        lines.append(f"    class {impl_name}")

    return "\n".join(lines) if len(lines) > 1 else ""


def _run_soroban_arch_viz(
    repo: Path,
    scope: dict,
    environment: dict,
    existing_viz: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Visualizations:
    """Source-level architecture visualization for Soroban/Rust projects."""
    _log("soroban source-level architecture visualization")

    source_root = _find_rs_source_root(repo)
    _log(f"source root: {source_root}")

    viz_dir = output_dir / "visualizations" if output_dir else repo / "visualizations"
    viz_dir.mkdir(parents=True, exist_ok=True)

    call_graphs: list[VisualizationEntry] = []
    inheritance_graphs: list[VisualizationEntry] = []
    sequence_diagrams: list[VisualizationEntry] = []

    rs_files = _collect_rs_source_files_viz(repo)
    _log(f"found {len(rs_files)} Rust source files")

    # Mermaid call graph from source parsing
    mermaid_cg = _generate_soroban_mermaid_call_graph(repo, rs_files)
    if mermaid_cg:
        out_path = viz_dir / "soroban-call-graph.mmd"
        out_path.write_text(mermaid_cg)
        call_graphs.append(VisualizationEntry(
            tool="source-parse",
            scope="all-contracts",
            path=str(out_path.relative_to(repo) if output_dir else out_path),
            format="mermaid",
        ))
        _log("generated Mermaid call graph")

    # Mermaid trait/impl diagram
    mermaid_td = _generate_soroban_mermaid_trait_diagram(repo, rs_files)
    if mermaid_td:
        out_path = viz_dir / "soroban-trait-diagram.mmd"
        out_path.write_text(mermaid_td)
        inheritance_graphs.append(VisualizationEntry(
            tool="source-parse",
            scope="all-contracts",
            path=str(out_path.relative_to(repo) if output_dir else out_path),
            format="mermaid",
        ))
        _log("generated Mermaid trait diagram")

    # cargo-call-stack (optional)
    if not skip_tools and which("cargo-call-stack"):
        _log("running cargo-call-stack")
        result = run(
            ["cargo-call-stack", "--all-targets"],
            cwd=repo, timeout=120,
        )
        raw = (result.stdout or "") + (result.stderr or "")
        save_raw(output_dir, "cargo-call-stack", raw)
        if result.returncode == 0 and result.stdout:
            out_path = viz_dir / "cargo-call-stack.dot"
            out_path.write_text(result.stdout)
            call_graphs.append(VisualizationEntry(
                tool="cargo-call-stack",
                scope="all-targets",
                path=str(out_path.relative_to(repo) if output_dir else out_path),
                format="dot",
            ))
            _log("cargo-call-stack: generated DOT call graph")

    result = Visualizations(
        callGraphs=call_graphs,
        inheritanceGraphs=inheritance_graphs,
        sequenceDiagrams=sequence_diagrams,
        flattenedFiles=[],
    )

    if existing_viz and existing_viz.get("notes"):
        result.notes = existing_viz["notes"]

    lines = [
        "=== Phase 1.7.1 — Soroban Architecture Visualization ===",
        "",
        f"Source root: {source_root}",
        f"Rust files scanned: {len(rs_files)}",
        f"Call graphs generated: {len(call_graphs)}",
        f"Trait diagrams generated: {len(inheritance_graphs)}",
    ]
    save_raw(output_dir, "source-level-arch-viz", "\n".join(lines))

    _log("done")
    return result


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

    # Soroban dispatch
    framework = environment.get("framework", "")
    if framework == "soroban":
        return _run_soroban_arch_viz(
            repo, scope, environment, existing_viz,
            output_dir=output_dir, skip_tools=skip_tools,
        )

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
