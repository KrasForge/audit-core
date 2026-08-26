"""
Phase 1.7.1 — Source-Level Architecture Visualization

Runs available visualization tools against the Solidity source to produce
call graphs, inheritance graphs, and sequence diagrams.

→ populates ``visualizations.json``
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from audit_core.models import (
    VisualizationEntry,
    Visualizations,
)
from audit_core.runner import (
    log,
    run,
    save_raw,
    tool_skip_reason,
    which,
)
from audit_core.slither_multiroot import SlitherUnit, sweep_slither

PHASE = "1.7.1"

# There is no tool dispatch table in this module: every external tool has its
# own ``run_*`` runner owning its argv, timeout and failure handling, and
# ``run_source_level_arch_viz`` files the entries they return under
# ``callGraphs`` / ``inheritanceGraphs`` / ``sequenceDiagrams`` /
# ``flattenedFiles``.  The header used to describe a
# ``(binary, output_kind, format, run_args_builder)`` tuple table that does not
# exist here, sending a reader looking for a registry that was never written.
# (#3251)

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

    The result is sorted, matching ``_collect_rs_source_files_viz``: ``rglob``
    yields in ``os.scandir`` order, so ``callGraphs`` / ``sequenceDiagrams`` /
    ``flattenedFiles`` and the surya argv came out in a different order on a
    different checkout or filesystem.  A ``git diff`` of committed audit output
    — and the Phase-10 re-audit delta — then reported an architecture change
    where only the list order had moved. (#3149)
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
    return sorted(files)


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


def _rel_or_str(path: Path, repo: Path) -> str:
    """*path* relative to *repo*, or its full path when it lies outside.

    ``environment.json`` may carry an absolute ``sourceRoot`` (a checkout
    mounted outside the repo directory — the only way to use that knob, since
    no pipeline stage writes it), and ``find_source_root`` returns it verbatim.
    Every ``scope=`` field used to call ``relative_to(repo)`` unguarded, so the
    uncaught ``ValueError`` escaped ``run_source_level_arch_viz`` and killed
    Phase 1.7.1 *after* the tool had already produced its diagram:
    ``visualizations.json`` was never written and the generated SVG was left
    orphaned.  An out-of-repo path is now recorded as-is rather than aborting
    the phase. (#3151)
    """
    try:
        return str(path.relative_to(repo))
    except ValueError:
        return str(path)


def _per_file_raw(
    sol: Path, repo: Path, result: subprocess.CompletedProcess,
) -> str:
    """One labelled ``raw/`` block for a per-file tool invocation.

    The per-file runners (sol2seq, forge-flatten) persisted only a
    count, so the exit code and the tool's own explanation — the only things
    that tell an auditor whether the tool failed or had nothing to do — never
    reached the artifact. (#3250)
    """
    out = (result.stdout or "") + (result.stderr or "")
    header = f"--- {_rel_or_str(sol, repo)} (exit {result.returncode}) ---"
    return f"{header}\n{out}" if out.strip() else f"{header}\n(no output)"


# ── visualizations.json merge ──────────────────────────────────────────────

# ONE merge, shared with the four other producers of this artefact. Each used to
# carry the others' fields forward from a hand-maintained list of field names,
# and two entries were missing from two of those lists — so the correct content
# of visualizations.json was a function of tool ORDER. (#3504)
from audit_core.phases.p1_fingerprinting._viz_merge import (  # noqa: E402
    merge_visualizations,
)

__all__ = ["merge_visualizations", "run_source_level_arch_viz"]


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
            scope=_rel_or_str(source_root, repo),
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
            scope=_rel_or_str(source_root, repo),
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
            scope=_rel_or_str(source_root, repo),
            format="dot",
            path=str(out_file.relative_to(output_dir)),
        )
    _log("surya inheritance graph failed or empty")
    return None


def _keep_dots(repo: Path, dots: list[Path], dest_dir: Path) -> int:
    """Move a printer's own .dot files out of the target tree and INTO the
    deliverable, preserving each one's repo-relative path.

    #955's remedy for "slither's dots linger in the audited repo" was to DELETE
    them. That honours the no-write-into-evidence rule by throwing away output
    the audit paid to produce, and it is out of step with every sibling
    printer, whose dots are all collected: ``surya-inheritance.dot``,
    ``slither-inheritance-graph.dot``, and the thousands of per-function CFGs
    under ``visualizations/cfg/``. Only the call graphs were being dropped, so
    they were lost from the DELIVERABLE and present in EVIDENCE, which is
    exactly backwards. Moving satisfies both halves at once: the audited tree
    is left as it was found, and the graphs reach the client.

    The repo-relative path is kept rather than flattened to a basename because
    every project root writes an ``all_contracts.call-graph.dot``, and a
    three-root target would otherwise collapse three different graphs onto one
    name. Disposal never raises: the combined graph has already been written by
    the caller, so a failure here must not fail the phase. (#3789)
    """
    kept = 0
    for f in dots:
        try:
            rel = f.relative_to(repo)
        except ValueError:
            rel = Path(f.name)
        dest = dest_dir / rel
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(f), str(dest))
        except OSError:
            continue
        kept += 1
    return kept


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
    inheritance graph). The produced dots are then MOVED into the phase's
    ``visualizations/<printer>/`` directory, which both leaves the audited tree
    as it was found and keeps the graphs in the deliverable. (#955, #3789)
    """
    if not which("slither"):
        _log(f"slither not found, skipping {raw_label} printer")
        return None

    # Once per Solidity project root, not once per repo. `slither .` with
    # cwd=repo is a single compilation unit and a staged multi-project target
    # has none: on the 26-root explorer-export target that reported this, every
    # DOT printer logged `. analyzed (0 contracts)`, produced no .dot at all and
    # returned None — so `callGraphs` / `inheritanceGraphs` were EMPTY while the
    # phase reported success. The dots land in whichever root slither ran from,
    # so the before/after snapshot brackets each unit rather than the whole
    # sweep, and every root's dots are concatenated into the one destination
    # file this function has always returned. (#3774)
    # The snapshot records (path -> mtime), not just the set of paths, because
    # slither writes DETERMINISTIC filenames and OVERWRITES them in place. A
    # set-difference of directory listings therefore cannot answer "is this
    # file my output": a dot left behind by an earlier interrupted run already
    # occupies the name the printer is about to write, so it is classified as
    # pre-existing forever - never collected into the deliverable, and never
    # disposed of either, because disposal only ever touched the diff. That
    # state is ABSORBING: once one dot leaks, no later run can reclaim it. It
    # is how a three-root target ended up with 65 orphaned *.call-graph.dot in
    # the audited repo and ZERO in audit-output, with `callGraphs` reported as
    # an empty list by a phase that logged success. A file is ours when it is
    # new OR when this run rewrote it; a checked-in .dot the printer never
    # touched keeps its mtime and is left strictly alone. (#3789)
    seen_dots: dict[Path, dict[Path, int]] = {}
    produced_dots: list[Path] = []

    def _mtimes(where: Path) -> dict[Path, int]:
        stamps: dict[Path, int] = {}
        for f in where.glob("*.dot"):
            try:
                stamps[f] = f.stat().st_mtime_ns
            except OSError:
                continue
        return stamps

    def _snapshot(root: Path, target: str) -> None:
        # Not `root`: a per-file unit writes its dots BESIDE the source it was
        # given, not into the cwd. And snapshotted BEFORE the run, or the files
        # slither is about to write are counted as pre-existing. (#3774)
        where = SlitherUnit.dot_dir(root, target)
        seen_dots.setdefault(where, _mtimes(where))

    def _collect(unit: SlitherUnit) -> None:
        where = unit.dotDir
        known = seen_dots.setdefault(where, _mtimes(where))
        for f, stamp in sorted(_mtimes(where).items()):
            if known.get(f) != stamp:
                produced_dots.append(f)
            known[f] = stamp

    sweep = sweep_slither(
        repo, ["--print", printer],
        # A DOT printer says nothing on stdout, so "did it analyse a contract"
        # is the only honest signal that the unit compiled — the .dot files it
        # wrote are collected separately and are not always one per unit.
        before_unit=_snapshot, on_unit=_collect,
    )
    combined = sweep.text()
    if sweep.coverageLimitation:
        _log(f"{raw_label}: {sweep.coverageLimitation}")
        combined = f"=== coverage: {sweep.coverageLimitation} ===\n{combined}"
    save_raw(output_dir, raw_label, combined)

    new_dots = sorted(set(produced_dots))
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
        # Take this printer's dots OUT of the target repo and INTO the
        # deliverable, so they neither linger in evidence nor get re-collected
        # by a subsequent printer. (#3789)
        kept = _keep_dots(repo, new_dots, output_dir / printer)
        if kept:
            _log(f"{raw_label}: {kept} dot files moved into {printer}/")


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


def run_sol2seq(
    repo: Path,
    source_root: Path,
    output_dir: Path,
) -> list[VisualizationEntry]:
    """Run ``sol2seq`` to generate Mermaid sequence diagrams."""
    if not which("sol2seq"):
        _log("sol2seq not found, skipping sequence diagrams")
        return []

    # Same dependency/build-output filter as the other per-file runners — a sequence diagram of
    # ``node_modules/@openzeppelin`` is out-of-scope noise, and one subprocess
    # per dependency file is pure wall time. (#2893)
    sol_files = _in_scope_sol_files(repo, source_root)
    if not sol_files:
        save_raw(output_dir, "sol2seq", "no in-scope .sol files under the source root")
        _log("no in-scope .sol files for sol2seq")
        return []

    entries: list[VisualizationEntry] = []
    failed = 0
    # Keep the per-file diagnostics, not just a count. (#3250)
    raw_chunks: list[str] = []
    for sol in sol_files:
        out_file = output_dir / "sol2seq" / f"{_rel_out_stem(sol, repo)}.mmd"
        out_file.parent.mkdir(parents=True, exist_ok=True)

        result = run(["sol2seq", str(sol)], cwd=repo, timeout=60)
        raw_chunks.append(_per_file_raw(sol, repo, result))
        # A truncated diagram from a failed run is not a diagram. (#2892)
        if result.returncode != 0:
            failed += 1
            continue
        if result.stdout.strip():
            out_file.write_text(result.stdout)
            entries.append(VisualizationEntry(
                tool="sol2seq",
                scope=_rel_or_str(sol, repo),
                format="mermaid",
                path=str(out_file.relative_to(output_dir)),
            ))

    save_raw(
        output_dir, "sol2seq",
        f"generated {len(entries)} sequence diagrams "
        f"({len(sol_files)} in-scope files, {failed} failed)\n\n"
        + "\n".join(raw_chunks),
    )
    _log(f"sol2seq: {len(entries)} diagrams generated, {failed} failed")
    return entries


# ── forge flatten ──────────────────────────────────────────────────────────


def _resolve_scope_sol_files(repo: Path, scope_contracts: list) -> list[Path]:
    """In-repo ``*.sol`` paths from a ``scope.json`` ``inScope`` list.

    ``[repo / c for c in scope_contracts]`` did no containment check, so an
    absolute entry (``repo / "/x.sol"`` is just ``/x.sol``) or a ``../`` entry
    in a scope file fetched or authored from a competition page was handed
    straight to ``forge flatten``, and the flattened *contents* of a file the
    auditor never put in scope were written into ``audit-output/`` — from where
    Phase 8 report assembly can surface them.  Mirrors the containment check
    ``target_profile._resolve_source_files`` already applies to ``inScope``
    (#1749), and drops non-``str`` entries rather than raising on them. (#3153)
    """
    repo_resolved = repo.resolve()
    files: list[Path] = []
    for c in scope_contracts:
        if not isinstance(c, str) or not c.endswith(".sol"):
            continue
        candidate = repo / c
        if not candidate.resolve().is_relative_to(repo_resolved):
            _log(f"scope entry escapes the repo, not flattening: {c}")
            continue
        files.append(candidate)
    return files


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
        sol_files = _resolve_scope_sol_files(repo, scope_contracts)
    else:
        sol_files = _in_scope_sol_files(repo, source_root)

    if not sol_files:
        save_raw(output_dir, "forge-flatten", "no in-scope .sol files to flatten")
        _log("no in-scope .sol files for forge flatten")
        return []

    entries: list[VisualizationEntry] = []
    flat_dir = output_dir / "flattened"
    flat_dir.mkdir(parents=True, exist_ok=True)

    # Same as sol2seq: persist forge's own diagnostics, not a count.
    # (#3250)
    raw_chunks: list[str] = []
    for sol in sol_files:
        if not sol.exists():
            continue
        out_file = flat_dir / f"{_rel_out_stem(sol, repo)}.flat.sol"
        result = run(
            ["forge", "flatten", str(sol), "--output", str(out_file)],
            cwd=repo,
            timeout=60,
        )
        raw_chunks.append(_per_file_raw(sol, repo, result))
        if result.returncode == 0 and out_file.exists():
            entries.append(VisualizationEntry(
                tool="forge-flatten",
                scope=_rel_or_str(sol, repo),
                format="sol",
                path=str(out_file.relative_to(output_dir)),
            ))

    save_raw(
        output_dir, "forge-flatten",
        f"flattened {len(entries)} files\n\n" + "\n".join(raw_chunks),
    )
    _log(f"forge flatten: {len(entries)} files flattened")
    return entries


# ── Soroban / Rust architecture visualization ──────────────────────────────

_RS_SOURCE_DIRS = ("src", "contracts", "crates", "programs")
# ``_RS_FN_DEF`` (``pub fn (\w+)``) and ``_RS_USE_IMPORT`` (``use ([\w:]+)``)
# were compiled here and referenced nowhere in the repo.  The first was the only
# thing behind the call graph's advertised "public entry points": no node in the
# flowchart has ever come from a ``pub fn``, so a reader took the diagram to
# enumerate a contract's entry surface when it enumerates cross-contract call
# edges and nothing else.  Both are deleted and the generator docstrings below
# now claim only the edges actually drawn. (#3251)
_RS_INVOKE_CONTRACT = re.compile(r"\binvoke_contract\b")
# A generic parameter list, tolerating one level of nesting.  The old
# ``<[^>]*>`` could not span a nested ``>``: in ``impl<T: Into<Val>> Trait for
# Struct`` it stopped at the inner ``>``, the following ``\s+`` then failed, the
# optional group was skipped, and nothing matched at all — so a real
# implementation contributed no nodes and no ``..|>`` edge, and a crate whose
# impls all carry bounds produced no trait diagram whatsoever. (#3155)
_RS_GENERICS = r"<(?:[^<>]|<[^<>]*>)*>"
# Matches `impl TraitName for StructName` (with optional generics stripped)
_RS_IMPL_FOR = re.compile(
    rf"impl(?:{_RS_GENERICS})?\s+(\w+)(?:{_RS_GENERICS})?\s+for\s+(\w+)"
)
# Matches plain `impl StructName` (no trait)
_RS_IMPL_PLAIN = re.compile(
    rf"impl(?:{_RS_GENERICS})?\s+(\w+)(?:{_RS_GENERICS})?\s*\{{"
)
# Matches `SomeClient::new` cross-contract calls
_RS_CLIENT_CALL = re.compile(r"(\w+)Client::new")
# The `Xxx` of `XxxClient::new` for clients the soroban-sdk itself provides.
# These name no module in the target, so they get an explicit external node
# instead of being resolved against local module names. (#2897)
_RS_SDK_CLIENTS = frozenset({"Token", "TokenAdmin", "StellarAsset"})
_RS_TRAIT_DEF = re.compile(r"\btrait\s+(\w+)")
# Matches `trait TraitName: SuperA + SuperB + ...` (supertrait bounds)
_RS_TRAIT_SUPER = re.compile(
    rf"\btrait\s+(\w+)(?:{_RS_GENERICS})?\s*:\s*([^{{]+)"
)
#: ``r"``, ``r#"``, ``r##"`` … — a raw string, in which ``\`` does not escape.
_RS_RAW_STR = re.compile(r'r(#*)"')
#: A closed char literal (``'a'``, ``'\n'``) — as opposed to a lifetime ``'a``.
_RS_CHAR_LIT = re.compile(r"'(?:\\.|[^\\'])'")


def _strip_rs_comments(text: str) -> str:
    """Blank out comments and string literals in Rust source before scanning.

    Only whole-line ``//`` comments used to be removed, so a *trailing* comment
    survived and ``/* … */`` was never touched at all — ``pub struct Foo;  //
    impl Ghost for Foo`` and ``/* impl Phantom for Foo */`` each fabricated a
    trait that does not exist plus an ``impl`` edge asserting Foo implements it.
    The Phase-1 inheritance model a reviewer uses to reason about trait dispatch
    and authorization was being built out of prose. (#3157)

    String literals are blanked for the same reason and in the same pass: a
    ``//`` inside ``"https://…"`` must not start a comment, and conversely the
    text of ``"impl Ghost for Foo"`` is data, not code, so neither may reach the
    scanning regexes.  Newlines are preserved throughout so line-oriented
    patterns still see the original line structure.
    """
    out: list[str] = []
    i, n = 0, len(text)
    depth = 0  # nesting level of /* … */, which Rust allows to nest
    while i < n:
        ch = text[i]
        if depth:
            if text.startswith("/*", i):
                depth += 1
                i += 2
            elif text.startswith("*/", i):
                depth -= 1
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if text.startswith("//", i):
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        if text.startswith("/*", i):
            depth = 1
            i += 2
            continue
        if ch == '"':
            i = _skip_rs_string(text, i, out)
            continue
        if ch == "r" and (m := _RS_RAW_STR.match(text, i)):
            i = _skip_rs_raw_string(text, m, out)
            continue
        if ch == "'":
            i = _skip_rs_char(text, i, out)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _append_blanked(text: str, out: list[str]) -> None:
    """Append *text* as whitespace, keeping its newlines (and so line numbers)."""
    out.append("".join("\n" if c == "\n" else " " for c in text))


def _skip_rs_string(text: str, i: int, out: list[str]) -> int:
    """Blank the ``"…"`` literal starting at *i*; return the index after it."""
    j = i + 1
    while j < len(text):
        if text[j] == "\\":
            j += 2
            continue
        if text[j] == '"':
            j += 1
            break
        j += 1
    _append_blanked(text[i:j], out)
    return j


def _skip_rs_raw_string(text: str, m: re.Match, out: list[str]) -> int:
    """Blank the raw string matched by *m*; return the index after it."""
    close = '"' + m.group(1)
    end = text.find(close, m.end())
    j = len(text) if end < 0 else end + len(close)
    _append_blanked(text[m.start():j], out)
    return j


def _skip_rs_char(text: str, i: int, out: list[str]) -> int:
    """Blank a ``'x'`` char literal at *i*, or pass a lifetime through.

    ``'a`` in ``&'a str`` is a lifetime, not an unterminated literal, so only a
    genuinely closed short literal is consumed; anything else is emitted
    verbatim and scanning continues at the next character.
    """
    m = _RS_CHAR_LIT.match(text, i, i + 4)
    if not m:
        out.append(text[i])
        return i + 1
    _append_blanked(m.group(0), out)
    return m.end()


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

    One node per module (see :func:`_rs_module_name`).  Exactly two kinds of
    edge are drawn, and no others: a module calling another via
    ``XxxClient::new`` (the Soroban cross-contract client pattern), and a module
    reaching for the low-level ``invoke_contract`` builtin.  In particular there
    are no entry-point nodes — nothing here reads ``pub fn`` — so a module
    missing from the flowchart means "no cross-contract call found", never "no
    public entry points". (#3251)

    *repo* is unused; it stays in the signature because the Phase-3.1.4 wrapper
    ``viz_arch_extraction.run_soroban_call_graph`` calls this positionally.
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

    # Build a lookup: snake_case name → module name.
    #
    # ``all_mods`` used to be a ``set`` iterated straight into ``snake_to_mod``,
    # so two things depended on Python's string hash order: a prefix-stripped
    # alias could overwrite another module's *exact* name (``lz_endpoint``
    # claiming the key ``endpoint`` that the module ``endpoint`` owns), and two
    # modules sharing an alias (``layerzero_endpoint`` / ``lz_endpoint``) were
    # resolved to whichever the set happened to yield last.  The same repo then
    # produced different ``.mmd`` artifacts on different runs — a re-audit diff
    # reported a spurious architecture change, and one of the two edges was
    # simply wrong.  Exact names win, an alias claimed by more than one module
    # names neither and is dropped, and the sorted iteration keeps the build
    # order fixed. (#3159)
    all_mods = sorted({_rs_module_name(fpath) for fpath in files})
    snake_to_mod: dict[str, str] = {m: m for m in all_mods}
    alias_owners: dict[str, set[str]] = {}
    for m in all_mods:
        for prefix in ("layerzero_", "lz_", "layer_zero_"):
            if m.startswith(prefix):
                alias_owners.setdefault(m[len(prefix):], set()).add(m)
    for alias, owners in alias_owners.items():
        if alias not in snake_to_mod and len(owners) == 1:
            snake_to_mod[alias] = next(iter(owners))

    def _resolve_client(client_pascal: str) -> str | None:
        """Map a PascalCase client name to a module name, or ``None``.

        Only exact / prefix-stripped / underscore-collapsed matches count.  A
        loose ``startswith`` fallback used to attach a client to any module
        whose name merely shares a prefix — the ubiquitous soroban-sdk
        ``TokenClient::new`` landed on an unrelated ``token_utils`` module and
        the diagram asserted a cross-contract call, and hence a trust boundary,
        that does not exist.  An unresolvable client is now withheld rather than
        guessed. (#2897)

        An *ambiguous* client is withheld for the same reason: where two modules
        are equally good candidates, picking one was both a coin flip and, half
        the time, a false edge. (#3159)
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
        # e.g. "o_app_core" → try "oapp_core".  Distinct modules can collapse to
        # the same string ("oapp_core" and "oappcore"); returning whichever the
        # dict yielded first made the edge depend on hash order. (#3159)
        collapsed = snake.replace("_", "")
        candidates = sorted({
            mod for key, mod in snake_to_mod.items()
            if key.replace("_", "") == collapsed
        })
        if len(candidates) == 1:
            return candidates[0]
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


# There is deliberately no English-word deny-list here.  ``_COMMON_WORDS`` held
# 40 entries, every one lowercase, and all four scan sites consulted it as
# ``name[0].isupper() and name not in _COMMON_WORDS`` — the second clause could
# never be False, so the "exclude English words captured from doc comments"
# behaviour it advertised did not exist, and its presence told a maintainer that
# prose was already being handled when the pass that actually handles it is
# :func:`_strip_rs_comments` (#3157).  Reviving the table case-insensitively
# would have been worse than dead code: ``From``, ``Into``, ``Type`` and
# ``Self`` are real Rust traits, so ordinary contract code such as
# ``impl From<Error> for ContractError`` would have lost both its ``..|>`` edge
# and its struct node — a missing relationship in the inheritance model a
# reviewer reasons about, to suppress prose that no longer reaches the regexes.
# The ``name[0].isupper()`` guard stays: every Rust keyword these patterns can
# capture (``dyn``, ``impl``, ``mut``, …) is lowercase. (#3252)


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

    Records ``impl Trait for Struct`` pairs to draw inheritance arrows and
    ``trait A: B`` bounds to draw supertrait arrows.

    Comments *and* string literals are blanked before scanning by
    :func:`_strip_rs_comments`, and that pass alone is what keeps doc-comment
    prose from being read as a trait name.  The docstring used to credit "line
    comments", which stopped being the whole story at #3157 and pointed a
    maintainer at the wrong mechanism. (#3252)

    *repo* is unused; it stays in the signature because the Phase-3.1.4 wrapper
    ``viz_arch_extraction.run_soroban_trait_diagram`` calls this positionally.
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
            if name and name[0].isupper():
                seen_traits[name] = None

        # Supertrait bounds: trait A: B + C + D { ... }
        for m in _RS_TRAIT_SUPER.finditer(code):
            child = m.group(1)
            bounds_str = m.group(2)
            if not child or not child[0].isupper():
                continue
            for parent in _parse_supertrait_bounds(bounds_str):
                if parent[0].isupper():
                    seen_traits[child] = None
                    seen_traits[parent] = None
                    supertrait_edges.append((child, parent))

        # impl Trait for Struct
        for m in _RS_IMPL_FOR.finditer(code):
            trait_name, struct_name = m.group(1), m.group(2)
            if (
                trait_name and trait_name[0].isupper()
                and struct_name and struct_name[0].isupper()
            ):
                seen_traits[trait_name] = None
                seen_structs[struct_name] = None
                impl_for.append((trait_name, struct_name))

        # plain `impl Struct {` (no trait)
        for m in _RS_IMPL_PLAIN.finditer(code):
            name = m.group(1)
            if name and name[0].isupper():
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

    result = merge_visualizations(
        existing_viz, result, producer="source_level_arch_viz")

    skip_note = _skipped_tool_note(_SOROBAN_VIZ_BINARIES, skip_tools=skip_tools)
    result.notes = _record_skip_note(result.notes, skip_note)

    lines = [
        "=== Phase 1.7.1: Soroban Architecture Visualization ===",
        "",
        f"Source root: {source_root}",
        f"Rust files scanned: {len(rs_files)}",
        f"Call graphs generated: {len(call_graphs)}",
        f"Trait diagrams generated: {len(inheritance_graphs)}",
        skip_note or "All Phase 1.7.1 binaries available.",
    ]
    save_raw(output_dir, "source-level-arch-viz", "\n".join(lines))

    _log("done")
    return result


# ── skipped-tool notes ─────────────────────────────────────────────────────

#: The external binaries each orchestrator drives, in the order it runs them.
_EVM_VIZ_BINARIES = ("sol2uml", "surya", "slither", "sol2seq", "forge")
_SOROBAN_VIZ_BINARIES = ("cargo-call-stack",)

_SKIP_NOTE_PREFIX = "Phase 1.7.1 tools skipped:"


def _skipped_tool_note(binaries: tuple[str, ...], *, skip_tools: bool) -> str:
    """The ``skippedReason`` line for every viz binary that could not run.

    No runner in this module recorded a skip anywhere in the artifact — an
    absent binary was logged to stderr and nothing else — so an empty
    ``callGraphs`` was indistinguishable from "the tools ran and the code has no
    call graph".  That is exactly the "empty ≠ clean" rule the rest of the
    pipeline follows, and without it the run / N/A / skipped reconciliation that
    closes a phase cannot be done from ``visualizations.json`` at all. (#3250)
    """
    skipped = [
        f"{b}: {reason}"
        for b in binaries
        if (reason := tool_skip_reason(b, skip_tools=skip_tools))
    ]
    if not skipped:
        return ""
    return f"{_SKIP_NOTE_PREFIX} " + "; ".join(skipped)


def _record_skip_note(notes: str, note: str) -> str:
    """Put *note* into *notes*, replacing this phase's previous skip line.

    ``notes`` is carried forward from the previous ``visualizations.json`` by
    :func:`merge_visualizations`, so appending unconditionally would stack an
    identical line per re-run, and a re-run after installing the missing binary
    would leave the stale "skipped" claim in place. (#3250)
    """
    kept = [
        ln for ln in (notes or "").splitlines()
        if ln.strip() and not ln.startswith(_SKIP_NOTE_PREFIX)
    ]
    if note:
        kept.append(note)
    return "\n".join(kept)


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
    result = merge_visualizations(
        existing_viz, result, producer="source_level_arch_viz")

    # A binary that could not run is recorded in the artifact, not just on
    # stderr, so "no call graphs" is never mistaken for "no call graph to
    # draw". (#3250)
    skip_note = _skipped_tool_note(_EVM_VIZ_BINARIES, skip_tools=skip_tools)
    result.notes = _record_skip_note(result.notes, skip_note)

    # Raw summary
    lines = [
        "=== Phase 1.7.1: Source-Level Architecture Visualization ===",
        "",
        f"Source root: {source_root}",
        skip_note or "All Phase 1.7.1 binaries available.",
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
            lines.append(f"  [{e.tool}] {e.scope}: {e.path} ({e.format})")
        if not items:
            lines.append("  (none)")
        lines.append("")
    save_raw(output_dir, "source-level-arch-viz", "\n".join(lines))

    _log("done")
    return result
