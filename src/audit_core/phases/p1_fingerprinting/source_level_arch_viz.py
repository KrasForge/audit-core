"""
Phase 1.7.1 — Source-Level Architecture Visualization

Runs available visualization tools against the Solidity source to produce
call graphs, inheritance graphs, and sequence diagrams.

→ populates ``visualizations.json``
"""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

from audit_core.models import (
    CfgEntry,
    DecompilationEntry,
    DfgEntry,
    StorageMapEntry,
    VisualizationEntry,
    Visualizations,
)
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
    """Extract target contract list from scope.json.

    The in-scope contract paths live in the top-level ``inScope`` list;
    ``TargetRepo`` has no ``contracts`` field. The remaining lookups are
    defensive fallbacks for non-standard scope shapes.
    """
    contracts = scope.get("inScope") or []
    if not contracts:
        contracts = scope.get("target", {}).get("contracts", [])
    if not contracts:
        contracts = scope.get("scope", {}).get("contracts", [])
    if not contracts:
        contracts = scope.get("contracts", [])
    return contracts


# Vendored-dependency / build-output directories that are out-of-scope noise
# for a graph.  Keeping them off the surya argv both avoids graphing
# dependencies and stops a repo-root fallback from pushing every ``lib/`` /
# ``node_modules`` file onto the command line (which can exceed ``ARG_MAX``,
# making the runner fail with returncode 127 and silently produce no graph).
# (#1768)
_SKIP_DIRS = frozenset({
    "node_modules", "lib", "out", "artifacts", "cache", ".git", "coverage",
    "typechain", "typechain-types", "broadcast", "target",
})


def _in_scope_sol_files(repo: Path, source_root: Path) -> list[Path]:
    """``*.sol`` under *source_root*, minus vendored-dependency / build-output
    directories (see :data:`_SKIP_DIRS`).

    Filtering these keeps out-of-scope dependencies out of the call/inheritance
    graphs and, when ``find_source_root`` has fallen back to *repo*, keeps the
    file list off the argv small enough to stay under ``ARG_MAX``. (#1768)

    ``rglob("*.sol")`` also matches *directories* whose name ends in ``.sol`` —
    Foundry's artifact layout (``out/Vault.sol/Vault.json``) creates exactly
    that — and handing a directory to a per-file tool as if it were a contract
    wasted a subprocess and produced a bogus entry, so non-files are dropped
    here. (#2893)
    """
    files: list[Path] = []
    for f in source_root.rglob("*.sol"):
        try:
            parts = f.relative_to(repo).parts
        except ValueError:
            parts = f.parts
        if _SKIP_DIRS.intersection(parts):
            continue
        if not f.is_file():
            continue
        files.append(f)
    return files


def _rel_out_stem(path: Path, repo: Path) -> str:
    """Collision-free output stem for a per-file diagram.

    Derives the name from *path* relative to *repo* with separators flattened
    to ``_`` (``src/v1/Vault.sol`` → ``src_v1_Vault``), so two in-scope files
    sharing a basename in different directories no longer clobber each other's
    output.  Falls back to the bare stem when *path* is outside *repo*. (#1768)
    """
    try:
        rel = path.relative_to(repo)
    except ValueError:
        return path.stem
    return "_".join(rel.with_suffix("").parts)


# ── visualizations.json merge ──────────────────────────────────────────────

# Every ``Visualizations`` list field and the entry dataclass it holds, so a
# field carried forward from a previously written ``visualizations.json`` is
# re-hydrated into the same model type this run produces.
_VIZ_ENTRY_TYPES: dict[str, type] = {
    "callGraphs": VisualizationEntry,
    "inheritanceGraphs": VisualizationEntry,
    "sequenceDiagrams": VisualizationEntry,
    "flattenedFiles": VisualizationEntry,
    "storageMaps": StorageMapEntry,
    "cfgs": CfgEntry,
    "dfgs": DfgEntry,
    "decompilations": DecompilationEntry,
}


def _coerce_viz_entries(raw: list, entry_type: type) -> list:
    """Re-hydrate serialized entries into *entry_type*, keeping unknown shapes.

    A dict carrying keys the model does not declare (an older or newer artefact
    schema) is passed through verbatim rather than raising — ``to_dict`` handles
    plain dicts, and dropping the entry would lose a real artefact.
    """
    out: list = []
    for e in raw:
        if not isinstance(e, dict):
            out.append(e)
            continue
        try:
            out.append(entry_type(**e))
        except TypeError:
            out.append(e)
    return out


def merge_visualizations(existing: dict, produced: Visualizations) -> Visualizations:
    """Carry forward every ``visualizations.json`` field *produced* left empty.

    ``visualizations.json`` has three writers — Phase 1.7.1 (this module),
    1.7.2 ``storage_layout_viz`` and 1.7.3 ``bytecode_arch_viz`` — plus 3.1.4
    ``viz_arch_extraction``, and each overwrites the whole file. This module
    used to copy only ``notes`` forward, so re-running Phase 1.7.1 (a normal
    thing to do after installing a missing binary) silently wiped the
    ``storageMaps`` / ``cfgs`` / ``dfgs`` / ``decompilations`` written by the
    later phases and, under ``skip_tools``, the ``flattenedFiles`` from the
    previous run too. (#2906, #2909)

    A field this run actually populated wins; a field it left empty falls back
    to whatever the previous artefact recorded — "produced nothing" must never
    read as "there is nothing", which is the same "empty ≠ clean" rule the rest
    of the pipeline follows.
    """
    existing = existing or {}
    for f in dataclasses.fields(Visualizations):
        if getattr(produced, f.name, None):
            continue
        prior = existing.get(f.name)
        if not prior:
            continue
        entry_type = _VIZ_ENTRY_TYPES.get(f.name)
        if entry_type is None:  # ``notes`` — a plain string
            setattr(produced, f.name, prior)
        elif isinstance(prior, list):
            setattr(produced, f.name, _coerce_viz_entries(prior, entry_type))
    return produced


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
    # Success used to be inferred from "the file exists and is non-empty" alone,
    # so a sol2uml that exited 1 on unparseable source left the *previous* run's
    # SVG in place and the phase reported a stale architecture picture as freshly
    # generated — the auditor then reviews a diagram of code that is no longer
    # under review.  Clear the target first and require a clean exit. (#2892)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        out_file.unlink(missing_ok=True)
    except OSError:
        pass
    result = run(
        ["sol2uml", "class", str(source_root), "-o", str(out_file)],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "sol2uml-class", result.stdout + result.stderr)

    if result.returncode != 0:
        _log(f"sol2uml class diagram failed (exit {result.returncode})")
        return None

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

    sol_files = _in_scope_sol_files(repo, source_root)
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

    # A non-zero exit means surya bailed partway through; the partial DOT it had
    # already streamed to stdout is not a complete call graph and must not be
    # recorded as one. (#2892)
    if result.returncode != 0:
        _log(f"surya call graph failed (exit {result.returncode})")
        return None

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

    sol_files = _in_scope_sol_files(repo, source_root)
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

    # Same as the call graph: a partial DOT from a failed run is not a graph.
    # (#2892)
    if result.returncode != 0:
        _log(f"surya inheritance graph failed (exit {result.returncode})")
        return None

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


def _run_slither_dot_printer(
    repo: Path,
    output_dir: Path,
    printer: str,
    dest_name: str,
    raw_label: str,
) -> VisualizationEntry | None:
    """Run a slither ``--print`` DOT printer and collect only the .dot files
    this invocation produces.

    slither writes .dot files into the working directory; snapshotting the
    pre-existing set and diffing after the run keeps one printer's output from
    being re-collected by the next (e.g. call-graph dots polluting the
    inheritance graph), and the produced dots are removed afterwards so they
    do not linger in the target repo. (#955)
    """
    if not which("slither"):
        _log(f"slither not found, skipping {raw_label} printer")
        return None

    before = set(repo.glob("*.dot"))
    result = run(
        ["slither", ".", "--print", printer],
        cwd=repo,
        timeout=300,
    )
    combined = result.stdout + result.stderr
    save_raw(output_dir, raw_label, combined)

    # Only the .dot files that appeared during this run belong to this printer.
    new_dots = sorted(set(repo.glob("*.dot")) - before)
    try:
        if not new_dots:
            _log(f"{raw_label} produced no .dot files")
            return None
        dest = output_dir / dest_name
        dest.parent.mkdir(parents=True, exist_ok=True)
        parts = [f.read_text(errors="replace") for f in new_dots]
        dest.write_text("\n".join(parts))
        _log(f"{raw_label}: {len(new_dots)} dot files combined")
        return VisualizationEntry(
            tool="slither",
            scope=".",
            format="dot",
            path=str(dest.relative_to(output_dir)),
        )
    finally:
        # Remove this printer's dots so they neither linger in the target repo
        # nor get re-collected by a subsequent printer.
        for f in new_dots:
            try:
                f.unlink()
            except OSError:
                pass


def run_slither_call_graph(
    repo: Path,
    output_dir: Path,
) -> VisualizationEntry | None:
    """Run ``slither . --print call-graph`` to produce a DOT call graph."""
    return _run_slither_dot_printer(
        repo, output_dir, "call-graph",
        "slither-call-graph.dot", "slither-call-graph",
    )


def run_slither_inheritance_graph(
    repo: Path,
    output_dir: Path,
) -> VisualizationEntry | None:
    """Run ``slither . --print inheritance-graph``."""
    return _run_slither_dot_printer(
        repo, output_dir, "inheritance-graph",
        "slither-inheritance-graph.dot", "slither-inheritance-graph",
    )


def run_solgraph(
    repo: Path,
    source_root: Path,
    output_dir: Path,
) -> list[VisualizationEntry]:
    """Run ``solgraph`` per contract to produce per-file DOT call graphs."""
    if not which("solgraph"):
        _log("solgraph not found, skipping")
        return []

    # ``_in_scope_sol_files`` rather than a raw rglob: with a repo-root fallback
    # source root this used to spawn one 60-second solgraph per ``lib/`` /
    # ``node_modules/`` / ``out/`` file and fold the resulting dependency graphs
    # into ``callGraphs``, skewing every downstream cross-contract statistic.
    # (#2893)
    sol_files = _in_scope_sol_files(repo, source_root)
    if not sol_files:
        return []

    entries: list[VisualizationEntry] = []
    failed = 0
    for sol in sol_files:
        out_file = output_dir / "solgraph" / f"{_rel_out_stem(sol, repo)}.dot"
        out_file.parent.mkdir(parents=True, exist_ok=True)

        result = run(["solgraph", str(sol)], cwd=repo, timeout=60)
        # A non-zero exit means the DOT on stdout is partial, not a graph. (#2892)
        if result.returncode != 0:
            failed += 1
            continue
        if result.stdout.strip():
            out_file.write_text(result.stdout)
            entries.append(VisualizationEntry(
                tool="solgraph",
                scope=str(sol.relative_to(repo)),
                format="dot",
                path=str(out_file.relative_to(output_dir)),
            ))

    save_raw(
        output_dir, "solgraph",
        f"generated {len(entries)} per-file call graphs "
        f"({len(sol_files)} in-scope files, {failed} failed)",
    )
    _log(f"solgraph: {len(entries)} graphs generated, {failed} failed")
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

    # Same dependency/build-output filter as solgraph — a sequence diagram of
    # ``node_modules/@openzeppelin`` is out-of-scope noise, and one subprocess
    # per dependency file is pure wall time. (#2893)
    sol_files = _in_scope_sol_files(repo, source_root)
    if not sol_files:
        return []

    entries: list[VisualizationEntry] = []
    failed = 0
    for sol in sol_files:
        out_file = output_dir / "sol2seq" / f"{_rel_out_stem(sol, repo)}.mmd"
        out_file.parent.mkdir(parents=True, exist_ok=True)

        result = run(["sol2seq", str(sol)], cwd=repo, timeout=60)
        # A truncated diagram from a failed run is not a diagram. (#2892)
        if result.returncode != 0:
            failed += 1
            continue
        if result.stdout.strip():
            out_file.write_text(result.stdout)
            entries.append(VisualizationEntry(
                tool="sol2seq",
                scope=str(sol.relative_to(repo)),
                format="mermaid",
                path=str(out_file.relative_to(output_dir)),
            ))

    save_raw(
        output_dir, "sol2seq",
        f"generated {len(entries)} sequence diagrams "
        f"({len(sol_files)} in-scope files, {failed} failed)",
    )
    _log(f"sol2seq: {len(entries)} diagrams generated, {failed} failed")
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

    # Use scope contracts if provided, otherwise every in-scope .sol under
    # source_root — flattening ``lib/`` / ``node_modules/`` / ``out/`` costs one
    # forge subprocess per dependency file and emits out-of-scope entries. (#2893)
    if scope_contracts:
        sol_files = [repo / c for c in scope_contracts if c.endswith(".sol")]
    else:
        sol_files = _in_scope_sol_files(repo, source_root)

    if not sol_files:
        return []

    entries: list[VisualizationEntry] = []
    flat_dir = output_dir / "flattened"
    flat_dir.mkdir(parents=True, exist_ok=True)

    for sol in sol_files:
        if not sol.exists():
            continue
        out_file = flat_dir / f"{_rel_out_stem(sol, repo)}.flat.sol"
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
# Matches `impl TraitName for StructName` (with optional generics stripped)
_RS_IMPL_FOR = re.compile(r"impl(?:<[^>]*>)?\s+(\w+)(?:<[^>]*>)?\s+for\s+(\w+)")
# Matches plain `impl StructName` (no trait)
_RS_IMPL_PLAIN = re.compile(r"impl(?:<[^>]*>)?\s+(\w+)(?:<[^>]*>)?\s*\{")
# Matches `SomeClient::new` cross-contract calls
_RS_CLIENT_CALL = re.compile(r"(\w+)Client::new")
# The `Xxx` of `XxxClient::new` for clients the soroban-sdk itself provides.
# These name no module in the target, so they get an explicit external node
# instead of being resolved against local module names. (#2897)
_RS_SDK_CLIENTS = frozenset({"Token", "TokenAdmin", "StellarAsset"})
_RS_USE_IMPORT = re.compile(r"use\s+([\w:]+)")
_RS_TRAIT_DEF = re.compile(r"\btrait\s+(\w+)")
# Matches `trait TraitName: SuperA + SuperB + ...` (supertrait bounds)
_RS_TRAIT_SUPER = re.compile(
    r"\btrait\s+(\w+)(?:<[^>]*>)?\s*:\s*([^{]+)"
)
_RS_COMMENT_LINE = re.compile(r"^\s*//.*$", re.MULTILINE)


def _strip_rs_comments(text: str) -> str:
    """Remove line comments (// ...) from Rust source before regex scanning."""
    return _RS_COMMENT_LINE.sub("", text)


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


# Rust file stems that name a *file role*, not a module: the surrounding
# directory carries the real identity. (#2896)
_RS_ROLE_STEMS = frozenset({"lib", "mod", "main"})


def _rs_module_name(path: Path) -> str:
    """Module/crate identity for a Rust source file.

    The bare file stem used to be the node id, so the canonical Cargo workspace
    layout — every crate is ``contracts/<crate>/src/lib.rs`` — collapsed every
    crate onto the single node ``lib``: no ``XxxClient::new`` could resolve to a
    target, the call graph came out empty, and the callers of two different
    crates were merged into one bucket.  ``lib.rs``/``main.rs`` therefore take
    the crate directory (the parent of ``src/``) and ``mod.rs`` takes its own
    directory. (#2896)
    """
    stem = path.stem
    if stem not in _RS_ROLE_STEMS:
        return stem
    parent = path.parent
    if parent.name == "src":
        return parent.parent.name or stem
    return parent.name or stem


def _pascal_to_snake(name: str) -> str:
    """Convert PascalCase to snake_case: 'SendUln302' → 'send_uln302'."""
    import re as _re
    # Insert _ before an uppercase letter that follows a lowercase/digit,
    # or before a run of uppercase+lowercase (e.g. "DVN" stays together,
    # "DVNFeeLib" → "dvn_fee_lib").
    s = _re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    s = _re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return s.lower()


_MERMAID_ID_UNSAFE = re.compile(r"[^A-Za-z0-9_]")


def _mermaid_node_id(name: str) -> str:
    """Sanitize an arbitrary module name into a Mermaid-safe node id
    (``[A-Za-z0-9_]`` only), so a file stem like ``a"]`` or ``my mod`` cannot
    produce a malformed/injected diagram.  Empty results fall back to ``node``.
    (#1768)
    """
    ident = _MERMAID_ID_UNSAFE.sub("_", name)
    return ident or "node"


def _mermaid_label(text: str) -> str:
    """Escape a string for use inside a Mermaid quoted node label.

    Mermaid renders HTML entities inside quoted labels, so a literal ``"`` must
    be replaced with ``#quot;`` — otherwise a stem containing ``"`` would close
    the label early and corrupt the diagram. (#1768)
    """
    return text.replace('"', "#quot;")


def _generate_soroban_mermaid_call_graph(repo: Path, files: list[Path]) -> str:
    """Generate a Mermaid flowchart at module level showing cross-contract call edges.

    One node per module (see :func:`_rs_module_name`). Edges are drawn when a
    module calls another via ``XxxClient::new`` (Soroban cross-contract client
    pattern) or the low-level ``invoke_contract`` builtin.
    """
    # Collect module → {clients called}
    module_clients: dict[str, set[str]] = {}
    module_uses_invoke: set[str] = set()

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        code = _strip_rs_comments(text)
        mod_name = _rs_module_name(fpath)

        clients = set(_RS_CLIENT_CALL.findall(code))
        if clients:
            module_clients[mod_name] = module_clients.get(mod_name, set()) | clients

        if _RS_INVOKE_CONTRACT.search(code):
            module_uses_invoke.add(mod_name)

    # Build a lookup: snake_case name → module name
    all_mods = {_rs_module_name(fpath) for fpath in files}
    snake_to_mod: dict[str, str] = {}
    for m in all_mods:
        snake_to_mod[m] = m
        # Also index without common prefixes
        for prefix in ("layerzero_", "lz_", "layer_zero_"):
            if m.startswith(prefix):
                snake_to_mod[m[len(prefix):]] = m

    def _resolve_client(client_pascal: str) -> str | None:
        """Map a PascalCase client name to a module name, or ``None``.

        Only exact / prefix-stripped / underscore-collapsed matches count.  A
        loose ``startswith`` fallback used to attach a client to any module
        whose name merely shares a prefix — the ubiquitous soroban-sdk
        ``TokenClient::new`` landed on an unrelated ``token_utils`` module and
        the diagram asserted a cross-contract call, and hence a trust boundary,
        that does not exist.  An unresolvable client is now withheld rather than
        guessed. (#2897)
        """
        snake = _pascal_to_snake(client_pascal)
        # Direct match
        if snake in snake_to_mod:
            return snake_to_mod[snake]
        # Strip common prefixes from the converted name too
        stripped = snake
        for prefix in ("layer_zero_", "layerzero_", "lz_"):
            if snake.startswith(prefix):
                stripped = snake[len(prefix):]
                break
        if stripped != snake and stripped in snake_to_mod:
            return snake_to_mod[stripped]
        # Collapse adjacent underscores for abbreviation mismatches
        # e.g. "o_app_core" → try "oapp_core"
        collapsed = snake.replace("_", "")
        for key, mod in snake_to_mod.items():
            if key.replace("_", "") == collapsed:
                return mod
        return None

    # Build edge set
    edges: list[tuple[str, str]] = []
    for caller, clients in module_clients.items():
        for client_pascal in clients:
            # SDK-provided clients correspond to no local module — give them an
            # explicit external node instead of resolving them locally. (#2897)
            if client_pascal in _RS_SDK_CLIENTS:
                edges.append((caller, f"{client_pascal}Client (soroban-sdk)"))
                continue
            target = _resolve_client(client_pascal)
            if target and target != caller:
                edges.append((caller, target))
    for caller in module_uses_invoke:
        edges.append((caller, "invoke_contract"))

    if not edges:
        return ""

    lines = ["flowchart TD"]
    seen_nodes: set[str] = set()
    for src, dst in sorted(set(edges)):
        src_id = _mermaid_node_id(src)
        dst_id = _mermaid_node_id(dst)
        if src_id not in seen_nodes:
            lines.append(f'    {src_id}["{_mermaid_label(src)}"]')
            seen_nodes.add(src_id)
        if dst_id not in seen_nodes:
            label = dst if dst != "invoke_contract" else "invoke_contract (low-level)"
            lines.append(f'    {dst_id}["{_mermaid_label(label)}"]')
            seen_nodes.add(dst_id)
        lines.append(f"    {src_id} --> {dst_id}")

    return "\n".join(lines)


# English words commonly captured from doc comments; exclude them
_COMMON_WORDS = frozenset({
    "a", "an", "the", "and", "or", "for", "with", "in", "to", "by",
    "of", "on", "at", "is", "as", "be", "if", "it", "no", "so",
    "impl", "that", "can", "are", "has", "was", "not", "but",
    "all", "any", "new", "use", "let", "mut", "pub", "mod", "fn",
    "enum", "type", "this", "self", "each", "into", "from",
    "impls", "definitions", "definition", "implementation",
    "implementations", "method", "methods", "provides", "allows",
})


# A supertrait bound is a single identifier once generics and paths are gone;
# anything else in the captured text (a `where` clause, `Self: Sized`, a
# lifetime) is not a trait name. (#2900)
_RS_TRAIT_IDENT = re.compile(r"[A-Za-z_]\w*")
_RS_WHERE_CLAUSE = re.compile(r"\bwhere\b")


def _parse_supertrait_bounds(bounds_str: str) -> list[str]:
    """Trait identifiers from the bound list of ``trait A: B + C``.

    ``_RS_TRAIT_SUPER`` captures everything up to the opening ``{``, which for
    valid Rust such as ``trait Vault: Base where Self: Sized, { … }`` includes
    the whole ``where`` clause.  The old per-part cleanup only stripped generics
    and ``::`` paths, so that text — spaces, commas and newlines included — was
    written straight into ``class … { <<trait>> }`` and ``--|>``, producing a
    file that no Mermaid renderer will display: the entire inheritance diagram
    was lost while ``inheritanceGraphs`` still advertised it as generated.  Cut
    at the ``where`` and validate each remaining bound as an identifier,
    dropping anything that is not one. (#2900)
    """
    head = _RS_WHERE_CLAUSE.split(bounds_str, maxsplit=1)[0]
    parents: list[str] = []
    for part in head.split("+"):
        parent = part.strip().split("<")[0].strip()
        # Handle fully-qualified paths: take last segment
        if "::" in parent:
            parent = parent.rsplit("::", 1)[-1]
        parent = parent.strip()
        if not _RS_TRAIT_IDENT.fullmatch(parent):
            continue
        parents.append(parent)
    return parents


def _generate_soroban_mermaid_trait_diagram(repo: Path, files: list[Path]) -> str:
    """Generate a Mermaid class diagram showing trait definitions and impl relationships.

    Strips line comments before scanning so doc-comment prose words are not
    mistaken for trait/struct names.  Records ``impl Trait for Struct`` pairs
    to draw inheritance arrows.
    """
    seen_traits: dict[str, None] = {}   # ordered set
    seen_structs: dict[str, None] = {}  # ordered set
    impl_for: list[tuple[str, str]] = []  # (trait, struct)
    supertrait_edges: list[tuple[str, str]] = []  # (child_trait, parent_trait)

    for fpath in files:
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        code = _strip_rs_comments(text)

        # Trait definitions
        for m in _RS_TRAIT_DEF.finditer(code):
            name = m.group(1)
            if name and name[0].isupper() and name not in _COMMON_WORDS:
                seen_traits[name] = None

        # Supertrait bounds: trait A: B + C + D { ... }
        for m in _RS_TRAIT_SUPER.finditer(code):
            child = m.group(1)
            bounds_str = m.group(2)
            if not child or not child[0].isupper() or child in _COMMON_WORDS:
                continue
            for parent in _parse_supertrait_bounds(bounds_str):
                if parent[0].isupper() and parent not in _COMMON_WORDS:
                    seen_traits[child] = None
                    seen_traits[parent] = None
                    supertrait_edges.append((child, parent))

        # impl Trait for Struct
        for m in _RS_IMPL_FOR.finditer(code):
            trait_name, struct_name = m.group(1), m.group(2)
            if (
                trait_name and trait_name[0].isupper()
                and trait_name not in _COMMON_WORDS
                and struct_name and struct_name[0].isupper()
                and struct_name not in _COMMON_WORDS
            ):
                seen_traits[trait_name] = None
                seen_structs[struct_name] = None
                impl_for.append((trait_name, struct_name))

        # plain `impl Struct {` (no trait)
        for m in _RS_IMPL_PLAIN.finditer(code):
            name = m.group(1)
            if name and name[0].isupper() and name not in _COMMON_WORDS:
                seen_structs[name] = None

    if not seen_traits and not seen_structs:
        return ""

    lines = ["classDiagram"]
    # Every classDiagram identifier goes through _mermaid_node_id, exactly as
    # the flowchart path already did — the Rust name regexes use ``\w``, which
    # matches non-ASCII word characters Mermaid will not accept as a class
    # name. (#2900)
    trait_ids = {name: _mermaid_node_id(name) for name in seen_traits}
    struct_ids = {name: _mermaid_node_id(name) for name in seen_structs}
    for trait_name in seen_traits:
        lines.append(f"    class {trait_ids[trait_name]} {{ <<trait>> }}")
    for struct_name in seen_structs:
        if struct_name not in seen_traits:
            lines.append(f"    class {struct_ids[struct_name]}")
    # Inheritance arrows: struct implements trait
    emitted: set[tuple[str, str]] = set()
    for trait_name, struct_name in impl_for:
        key = (trait_name, struct_name)
        if key not in emitted:
            lines.append(f"    {struct_ids[struct_name]} ..|> {trait_ids[trait_name]}")
            emitted.add(key)
    # Supertrait arrows: child trait extends parent trait
    for child, parent in supertrait_edges:
        key = (parent, child)  # reuse same emitted set (parent, child) direction
        if key not in emitted:
            lines.append(f"    {trait_ids[child]} --|> {trait_ids[parent]}")
            emitted.add(key)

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

    # Entry paths below are recorded relative to *viz_dir*, matching every EVM
    # runner (which is handed viz_dir as its ``output_dir``).  They used to be
    # relative to the base output dir, i.e. ``visualizations/soroban-…``, while
    # the only consumer — Phase 1.7.5 ``graph_analysis`` — resolves them as
    # ``<output_dir>/visualizations/<path>``: every Soroban graph resolved to a
    # doubled ``visualizations/visualizations/…``, was logged as "not found",
    # and the whole Soroban architecture/trait analysis silently produced
    # nothing. (#2660, #2903)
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
            path=str(out_path.relative_to(viz_dir)),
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
            path=str(out_path.relative_to(viz_dir)),
            format="mermaid",
        ))
        _log("generated Mermaid trait diagram")

    # cargo-call-stack (optional)
    if not skip_tools and which("cargo-call-stack"):
        _log("running cargo-call-stack")
        proc = run(
            ["cargo-call-stack", "--all-targets"],
            cwd=repo, timeout=120,
        )
        raw = (proc.stdout or "") + (proc.stderr or "")
        save_raw(output_dir, "cargo-call-stack", raw)
        if proc.returncode == 0 and proc.stdout:
            out_path = viz_dir / "cargo-call-stack.dot"
            out_path.write_text(proc.stdout)
            call_graphs.append(VisualizationEntry(
                tool="cargo-call-stack",
                scope="all-targets",
                path=str(out_path.relative_to(viz_dir)),
                format="dot",
            ))
            _log("cargo-call-stack: generated DOT call graph")

    result = Visualizations(
        callGraphs=call_graphs,
        inheritanceGraphs=inheritance_graphs,
        sequenceDiagrams=sequence_diagrams,
    )

    result = merge_visualizations(existing_viz, result)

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

    # Soroban dispatch — substring/lowercase match, consistent with
    # doc_recon / dependency_scan, so "Soroban" / "soroban-sdk" also route to
    # the Rust toolchain instead of running Solidity tools on a Rust repo. (#956)
    framework = environment.get("framework", "")
    if "soroban" in framework.lower():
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

    # Preserve every field this phase did not populate — not just ``notes``.
    # (#2906, #2909)
    result = merge_visualizations(existing_viz, result)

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
