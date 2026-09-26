"""
Phase 0B — Semi-Automated Scoping

Tool-assisted reconciliation of the auto-derived scope before the client
sign-off in 0C:
  0B.1 — Out-of-Scope Conflict Detection   (in-scope code imports excluded files)
  0B.2 — Dependency-Scope Reconciliation   (vendored / submodule deps in/out of scope)
  0B.3 — Scope-Boundary Suggestions        (from the import / call graph)

→ writes ``scope-conflicts.json``
"""

from __future__ import annotations

import json
import posixpath
import re
from collections import deque
from collections.abc import Sequence
from pathlib import Path

from audit_core.models import (
    DependencyScopeReconciliation,
    ScopeConflict,
    ScopeConflicts,
)
from audit_core.phases.p0_scoping.sbom_ingestion import parse_remappings
from audit_core.runner import log, save_raw

PHASE = "0B"

_IMPORT_RE = re.compile(
    r'import\s+'
    r'(?:(?:\{[^}]*\}|\*\s+as\s+\w+)\s+from\s+)?'
    r'["\']([^"\']+)["\']',
)
# Explicit external-dependency markers, matched as a *prefix* (not a substring):
# scoped npm packages and the conventional top-level dependency roots / remappings.
_DEP_PREFIXES = ("@", "lib/", "node_modules/", "forge-std/")

# Globs used to expand a *directory* entry in ``inScope`` into files. Mirrors
# ``target_profile._DEFAULT_SOURCE_EXTS``: the quoted ``import "…"`` grammar
# ``_IMPORT_RE`` understands is Solidity's, so widening this would only add
# files whose imports this module cannot read anyway. (#2622)
_SCAN_GLOBS: tuple[str, ...] = ("*.sol",)

# Cap per-file reads so a hostile/oversized ``inScope`` entry (a 300 MB flattened
# or data-embedding .sol, or a symlink to something like /dev/zero) can't trigger
# an unbounded read that `_strip_comments` then walks one character at a time —
# the same cap the sibling ``target_profile._MAX_READ_BYTES`` puts on the same
# untrusted ``inScope`` input. Only ``import`` statements are extracted and those
# live in the file header, so a bounded prefix is enough. (#3084)
_MAX_READ_BYTES = 5_000_000

# ``rel path → import targets`` memo, shared for the length of one 0B run.
ImportCache = dict[str, list[str]]


def _log(msg: str) -> None:
    log(PHASE, msg)


def _norm_rel(path: str) -> str:
    """Canonical repo-relative posix path (``\\`` → ``/``, ``./`` / ``//`` collapsed)."""
    return posixpath.normpath(path.replace("\\", "/"))


def _within_repo(repo: Path, rel: str) -> Path | None:
    """Join *rel* under *repo*, refusing untrusted paths that are absolute or
    escape the repo tree (``../…``). Returns ``None`` when the path is unsafe, so
    stat/read of scope- and import-derived paths stays contained to the repo."""
    norm = _norm_rel(rel)
    if (
        norm == ".."
        or norm.startswith("../")
        or posixpath.isabs(norm)
        or (len(norm) > 1 and norm[1] == ":")  # windows drive letter
    ):
        return None
    candidate = repo / norm
    # The textual ``..``/absolute check alone did not hold the containment
    # promise: a symlink inside the tree (a file symlinked at out-of-repo
    # source, or ``src/ext -> /outside``) still resolved outside the repo, and
    # its contents were read straight into the artefact. scope.json is
    # semi-untrusted — a bounty competition supplies it — so resolve both sides
    # and re-check, the way ``target_profile._resolve_source_files`` does. (#2848)
    try:
        if not candidate.resolve().is_relative_to(repo.resolve()):
            return None
    except OSError:
        return None
    return candidate


def _safe_is_file(repo: Path, rel: str) -> bool:
    """``is_file`` for a repo-relative path, with the containment guard applied."""
    p = _within_repo(repo, rel)
    return p is not None and p.is_file()


def _read_source(repo: Path, rel: str) -> str | None:
    """Read at most ``_MAX_READ_BYTES`` chars of a repo-relative source file
    through the containment guard. ``None`` when the path is unsafe, missing, or
    unreadable — never raises. The read used to be unbounded (#3084)."""
    f = _within_repo(repo, rel)
    if f is None or not f.is_file():
        return None
    try:
        with f.open("r", errors="replace") as fh:
            return fh.read(_MAX_READ_BYTES)
    except OSError:
        return None


def _scan_seeds(repo: Path, in_scope: list[str]) -> list[str]:
    """The repo-relative source files whose imports 0B walks.

    A *directory* entry in ``inScope`` used to fall through the ``is_file()``
    gate and be silently dropped, so a directory-style scope (``["src/"]``) made
    the whole phase a no-op that reported zero conflicts. Directory entries are
    expanded to the source files beneath them, the way
    ``target_profile._resolve_source_files`` does. (#2622)
    """
    seeds: list[str] = []
    for raw in in_scope:
        if not isinstance(raw, str):
            continue
        rel = _norm_rel(raw)
        p = _within_repo(repo, rel)
        if p is None:
            _log(f"in-scope entry escapes the repo, not scanned: {rel}")
            continue
        if p.is_dir():
            for glob in _SCAN_GLOBS:
                for f in sorted(p.rglob(glob)):
                    seeds.append(_norm_rel(f.relative_to(repo).as_posix()))
        elif p.is_file():
            seeds.append(rel)
    return list(dict.fromkeys(seeds))


def _covered_by_scope(in_scope_set: set[str], target: str) -> bool:
    """True when *target* is in scope — listed exactly, or sitting under a
    *directory* entry in the scope list. Membership was an exact-equality test,
    so a scope of ``["src"]`` reported every file under ``src/`` as an
    out-of-scope conflict the auditor then had to dismiss by hand. (#2622)"""
    for entry in in_scope_set:
        if entry in ("", "."):  # the repo root is in scope — everything is
            return True
        if entry == target or target.startswith(entry + "/"):
            return True
    return False


def _is_dependency_path(path: str) -> bool:
    """A path carrying an explicit external-dependency marker: a scoped npm
    package (``@scope/…``) or one of the conventional top-level dependency roots
    / remappings (``lib/``, ``node_modules/``, ``forge-std/``). Matched as a
    *prefix* — not a substring — so a local ``src/lib/Math.sol`` is not misread
    as a dependency."""
    return path.startswith(_DEP_PREFIXES)


def _load_remappings(repo: Path) -> tuple[tuple[str, str], ...]:
    """Foundry/solc remappings as ``(prefix, target)`` pairs, longest prefix
    first — reused from the 0.7 SBOM parser so 0B resolves an import the way the
    compiler does. Degrades to *no* remappings when the config is absent or
    unreadable; it must never raise out of a scoping run."""
    try:
        parsed = parse_remappings(repo)
    except (OSError, ValueError):
        return ()
    pairs = [
        (r.prefix, r.target)
        for r in parsed
        if isinstance(r.prefix, str) and r.prefix and isinstance(r.target, str)
    ]
    pairs.sort(key=lambda pair: len(pair[0]), reverse=True)
    return tuple(pairs)


def _apply_remappings(target: str, remaps: Sequence[tuple[str, str]]) -> str:
    """Rewrite *target* through the longest matching remapping prefix."""
    for prefix, dest in remaps:
        if target.startswith(prefix):
            return dest + target[len(prefix):]
    return target


def _resolve_import(
    importer_rel: str, target: str, remaps: Sequence[tuple[str, str]] = (),
) -> str:
    """Resolve an import to a canonical repo-relative posix path.

    Non-relative targets go through the Foundry/solc remapping table first: an
    ``@core/Registry.sol`` that ``@core/=src/core/`` lands on a repo-local file
    was read as an external dependency and never reconciled, so a genuine
    "in-scope code imports an excluded file" conflict reported as zero. (#2619)
    """
    if target.startswith("."):
        base = posixpath.dirname(importer_rel)
        return posixpath.normpath(posixpath.join(base, target))
    return posixpath.normpath(_apply_remappings(target, remaps).lstrip("/"))


def _is_import_dependency(
    repo: Path,
    importer_rel: str,
    target: str,
    remaps: Sequence[tuple[str, str]] = (),
) -> bool:
    """Whether *target* names an external dependency rather than a repo-local file.

    Classification is on the *resolved* path, not on the import spelling:

    - A resolved path under a dependency root (see :func:`_is_dependency_path`)
      is a dependency however it was spelled. A relative
      ``../lib/solmate/src/ERC20.sol`` used to short-circuit to "local", so the
      two halves of the artefact contradicted each other — it was reported as an
      out-of-scope conflict to "add to in-scope" while the dependency
      reconciliation said solmate was "not imported by any in-scope file". (#2835)
    - A remapped prefix that lands on an existing repo file (``@core/=src/core/``)
      is local — a possibly out-of-scope source file that must be reconciled. (#2619)
    - A bare, non-relative import that resolves to nothing inside the repo
      (``solmate/tokens/ERC20.sol`` with no remapping) is a dependency.
    """
    resolved = _resolve_import(importer_rel, target, remaps)
    if _is_dependency_path(resolved):
        return True
    if target.startswith("."):
        return False
    return not _safe_is_file(repo, resolved)


def _strip_comments(text: str) -> str:
    """Blank out ``//`` line and ``/* … */`` block comments while preserving
    string literals, so an ``import`` mentioned in a comment is not extracted and
    a real import path containing ``//`` (e.g. ``"src//Lib.sol"``) is kept."""
    out: list[str] = []
    i, n = 0, len(text)
    quote: str | None = None
    while i < n:
        c = text[i]
        if quote is not None:
            out.append(c)
            if c == "\\" and i + 1 < n:  # escape — copy the next char verbatim
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'":
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                i += 1
            i += 2  # skip the closing ``*/``
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _extract_imports(text: str) -> list[str]:
    return [m.group(1) for m in _IMPORT_RE.finditer(_strip_comments(text))]


def _imports_of(repo: Path, rel: str, cache: ImportCache) -> list[str]:
    """The import targets of one repo-relative source file, memoised in *cache*.

    0B.1 and 0B.2 walk the same in-scope file set, so every in-scope file was
    read whole and comment-stripped *twice* per run — and ``_strip_comments`` is
    a per-character Python loop, the dominant cost of the phase. The read+strip
    now happens once per file per run and both halves consume the same result; a
    file that is unreadable (or unsafe) memoises as "no imports", which is what
    the old ``text is None → continue`` did. (#3084)
    """
    hit = cache.get(rel)
    if hit is not None:
        return hit
    text = _read_source(repo, rel)
    imports = [] if text is None else _extract_imports(text)
    cache[rel] = imports
    return imports


# ── 0B.1 / 0B.3  conflict + boundary detection ─────────────────────────


def detect_scope_conflicts(
    repo: Path,
    in_scope: list[str],
    *,
    remaps: Sequence[tuple[str, str]] | None = None,
    cache: ImportCache | None = None,
) -> tuple[list[ScopeConflict], list[ScopeConflict]]:
    """Return (out-of-scope-referenced, boundary-suggestions)."""
    if remaps is None:
        remaps = _load_remappings(repo)
    if cache is None:
        cache = {}
    in_scope_set = {_norm_rel(s) for s in in_scope if isinstance(s, str)}
    seeds = _scan_seeds(repo, in_scope)

    referenced_by: dict[str, list[str]] = {}
    depth_of: dict[str, int] = {}
    # A worklist rather than a single pass over the in-scope files: the imports
    # of a *discovered* out-of-scope file were never walked, so only the first
    # level of an excluded subgraph surfaced. The auditor pulled that level into
    # scope, 0C froze the sign-off, and the code it in turn imports stayed
    # un-reviewed — each re-run of 0B revealed exactly one more level. ``visited``
    # bounds the walk on an import cycle. (#2967)
    visited: set[str] = set(seeds)
    queue: deque[tuple[str, int]] = deque((rel, 0) for rel in seeds)
    while queue:
        rel, depth = queue.popleft()
        for imp in _imports_of(repo, rel, cache):
            # External dependencies are handled by 0B.2, not flagged here.
            if _is_import_dependency(repo, rel, imp, remaps):
                continue
            resolved = _resolve_import(rel, imp, remaps)
            if _covered_by_scope(in_scope_set, resolved):
                continue
            if resolved not in referenced_by:
                depth_of[resolved] = depth + 1  # BFS ⇒ first sighting is shallowest
            referenced_by.setdefault(resolved, []).append(rel)
            if resolved not in visited and _safe_is_file(repo, resolved):
                visited.add(resolved)
                queue.append((resolved, depth + 1))

    out_of_scope: list[ScopeConflict] = []
    boundary: list[ScopeConflict] = []
    for target, importers in sorted(referenced_by.items()):
        exists = _safe_is_file(repo, target)
        depth = depth_of.get(target, 1)
        notes = [] if exists else ["unresolved import target"]
        if depth > 1:
            # The models carry no depth field, so the chain marker rides on
            # ``note`` — a directly-referenced conflict must stay
            # distinguishable from one reached through excluded code. (#2967)
            notes.append(f"transitive (depth {depth}), reached via out-of-scope code")
        if not exists:
            suggestion = "referenced file not found; verify path or exclude"
        elif depth == 1:
            suggestion = "add to in-scope: imported by in-scope code"
        else:
            suggestion = "add to in-scope: pulled in transitively by out-of-scope code"
        conflict = ScopeConflict(
            referencedFile=target,
            referencedBy=sorted(set(importers)),
            kind="out-of-scope-referenced",
            suggestion=suggestion,
            note="; ".join(notes),
        )
        out_of_scope.append(conflict)
        # A local (repo) source file imported by in-scope code is a boundary hint.
        if exists and not _is_dependency_path(target):
            boundary.append(ScopeConflict(
                referencedFile=target,
                referencedBy=sorted(set(importers)),
                kind="boundary-suggestion",
                suggestion="pull into review boundary or justify exclusion",
                note="; ".join(notes),
            ))

    return out_of_scope, boundary


# ── 0B.2  Dependency-Scope Reconciliation ──────────────────────────────


def _guess_dep_path(name: str, dtype: str) -> str:
    """Best-effort on-disk location for a declared dependency by its type."""
    if not name:
        return ""
    if dtype == "git-submodule":
        return f"lib/{name}"
    if dtype == "npm":
        return f"node_modules/{name}"
    return ""


def _covers(paths: set[str], dep_path: str) -> bool:
    """True when the dependency dir equals, contains, or sits under a scope entry."""
    dep = dep_path.rstrip("/")
    for p in paths:
        p = p.rstrip("/")
        if p == dep or p.startswith(dep + "/") or dep.startswith(p + "/"):
            return True
    return False


def _dep_current_scope(
    dep_path: str, in_scope_set: set[str], out_of_scope_set: set[str],
) -> str:
    """Classify a dependency's current scope from the in/out-of-scope file lists."""
    if dep_path and _covers(in_scope_set, dep_path):
        return "in-scope"
    if dep_path and _covers(out_of_scope_set, dep_path):
        return "out-of-scope"
    return "unlisted"


def _dep_recommendation(referenced: bool, current: str) -> tuple[str, str]:
    """(recommendation, reason) for a dependency given whether in-scope code
    imports it and its current scope classification."""
    if not referenced:
        return "exclude", "not imported by any in-scope file"
    if current == "out-of-scope":
        return "include", (
            "imported by in-scope code but currently out of scope. "
            "Include it or justify the exclusion"
        )
    if current == "in-scope":
        return "review", (
            "imported by in-scope code and already in scope. Confirm the "
            "vendored copy is meant to be audited"
        )
    return "review", (
        "imported by in-scope code. Confirm whether the vendored copy "
        "is in or out of audit scope"
    )


def reconcile_dependencies(
    repo: Path,
    scope: dict,
    in_scope: list[str],
    *,
    remaps: Sequence[tuple[str, str]] | None = None,
    cache: ImportCache | None = None,
) -> list[DependencyScopeReconciliation]:
    """Flag vendored / submodule deps that should be in or out of scope."""
    if remaps is None:
        remaps = _load_remappings(repo)
    if cache is None:
        cache = {}
    in_scope_set = {_norm_rel(s) for s in in_scope if isinstance(s, str)}
    out_of_scope_raw = scope.get("outOfScope") if isinstance(scope, dict) else None
    out_of_scope_set = {
        _norm_rel(s)
        for s in (out_of_scope_raw or [])
        if isinstance(s, str)
    }

    # Which dependency paths does in-scope code actually import?
    imported_deps: set[str] = set()
    for rel in _scan_seeds(repo, in_scope):
        for imp in _imports_of(repo, rel, cache):
            if not _is_import_dependency(repo, rel, imp, remaps):
                continue
            imported_deps.add(imp)
            # Match the *resolved* path too, so a dependency reached through a
            # remapping (``solmate/`` → ``lib/solmate/src/``) or spelled
            # relatively (``../lib/solmate/…``) still counts as imported instead
            # of being recommended for exclusion as "not imported". (#2619, #2835)
            imported_deps.add(_resolve_import(rel, imp, remaps))

    deps = scope.get("dependencies") if isinstance(scope, dict) else None
    if not isinstance(deps, list):
        deps = []

    out: list[DependencyScopeReconciliation] = []
    for dep in deps:
        if not isinstance(dep, dict):
            continue
        name = dep.get("name")
        if not isinstance(name, str):
            name = ""
        dtype = dep.get("type")
        if not isinstance(dtype, str):
            dtype = ""
        dep_path = dep.get("path")
        if not isinstance(dep_path, str) or not dep_path:
            dep_path = _guess_dep_path(name, dtype)

        norm_name = re.sub(r"\W", "", name).lower()
        referenced = bool(norm_name) and any(
            norm_name in re.sub(r"\W", "", imp).lower() for imp in imported_deps
        )
        current = _dep_current_scope(dep_path, in_scope_set, out_of_scope_set)
        rec, reason = _dep_recommendation(referenced, current)
        out.append(DependencyScopeReconciliation(
            name=name,
            path=dep_path,
            type=dtype,
            currentScope=current,
            recommendation=rec,
            reason=reason,
        ))
    return out


# ── typed-model (Jev) consumer, row 0.12 (#3712) ─────────────────────────


def apply_dependency_answers(entry: DependencyScopeReconciliation, rec, reason) -> None:
    """Refine one reconciliation row from its two 0.12 Choices. Pure-ish.

    The substring test's ``include`` / ``exclude`` stand: they are what it
    resolves today, and they resolve the same way with the key. Only its
    ``review`` fallback is refined, and only by a Choice that clears
    ``DEPENDENCY_CONFIDENCE``; below it ``review`` stays. The reason label is
    recorded for every row either way, and the substring result is kept as
    ``heuristicValue``.
    """
    from audit_core.phases.p0_scoping import jev_p0

    heuristic = {"recommendation": entry.recommendation, "reason": entry.reason}
    rec_label = rec.label(jev_p0.DEPENDENCY_CONFIDENCE) if rec is not None else "unknown"
    reason_label = (reason.label(jev_p0.DEPENDENCY_CONFIDENCE)
                    if reason is not None else "unknown")
    applied = (entry.recommendation == "review"
               and rec_label in ("include", "exclude"))
    if rec is not None:
        entry.jev["recommendation"] = jev_p0.stamp(rec, heuristic, value=rec_label,
                                                   applied=applied)
    if reason is not None:
        entry.jev["reasonLabel"] = jev_p0.stamp(reason, value=reason_label)
    if applied:
        entry.recommendation = rec_label


def _vendored_status(output_dir: Path | None) -> dict[str, dict]:
    """``path -> vendored-dep row`` from provenance.json, when 0.2 has run."""
    if output_dir is None:
        return {}
    try:
        data = json.loads((output_dir / "provenance.json").read_text(
            encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    rows = data.get("vendoredDeps") if isinstance(data, dict) else None
    return {r["path"]: r for r in rows or []
            if isinstance(r, dict) and isinstance(r.get("path"), str)}


def _jev_dependencies(js, repo: Path, in_scope: list[str],
                      rows: list[DependencyScopeReconciliation], output_dir: Path | None,
                      cache: ImportCache, remaps) -> None:
    """0.12 shell: one request per dependency carrying both Choices."""
    from audit_core.phases.p0_scoping import jev_p0

    vendored = _vendored_status(output_dir)
    imports: dict[str, list[str]] = {}
    for rel in _scan_seeds(repo, in_scope):
        for imp in _imports_of(repo, rel, cache):
            if _is_import_dependency(repo, rel, imp, remaps):
                imports.setdefault(rel, []).append(imp)
    items = []
    for row in rows:
        key = re.sub(r"\W", "", row.name).lower()
        importers = sorted(rel for rel, imps in imports.items()
                           if key and any(key in re.sub(r"\W", "", i).lower() for i in imps))
        v = vendored.get(row.path) or {}
        state = {"dependency": {"name": row.name, "path": row.path, "type": row.type,
                                "currentScope": row.currentScope},
                 "importedBy": importers[:20],
                 "vendoredStatus": {k: v.get(k) for k in ("locallyModified", "jev")
                                    if v.get(k) is not None}}
        items.append((state, jev_p0.dependency_questions()))
    consumer = "p0_scoping/scope-conflicts.json#dependencyReconciliation"
    results = js.ask_many(items, consumers=[
        {"recommendation": f"{consumer}[{r.name}].recommendation",
         "reason": f"{consumer}[{r.name}].reasonLabel"} for r in rows])
    for row, res in zip(rows, results, strict=True):
        if not res.ok:
            row.jev["recommendation"] = {"skippedReason": res.skippedReason,
                                         "heuristicValue": row.recommendation}
            continue
        apply_dependency_answers(row, res.get("recommendation"), res.get("reason"))


# ── orchestrator ───────────────────────────────────────────────────────


def _render_summary(result: ScopeConflicts) -> str:
    """A human-readable digest for ``raw/`` — deliberately *not* the JSON
    artefact (the caller owns the canonical ``scope-conflicts.json`` write)."""
    lines = [
        "Phase 0B: semi-automated scope reconciliation",
        "",
        f"out-of-scope references   : {len(result.outOfScopeReferenced)}",
    ]
    for c in result.outOfScopeReferenced:
        lines.append(f"  - {c.referencedFile}  ({c.suggestion})")
    lines.append(f"dependency reconciliation : {len(result.dependencyReconciliation)}")
    for d in result.dependencyReconciliation:
        lines.append(
            f"  - {d.name} [{d.type or 'unknown'}] "
            f"{d.currentScope or 'unlisted'} -> {d.recommendation}"
        )
    lines.append(f"boundary suggestions      : {len(result.boundarySuggestions)}")
    for b in result.boundarySuggestions:
        lines.append(f"  - {b.referencedFile}")
    return "\n".join(lines) + "\n"


def run_semi_automated_scoping(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ScopeConflicts:
    """Phase 0B — reconcile the auto-derived scope → ScopeConflicts."""
    _log("starting semi-automated scoping reconciliation")

    # 0B is pure static reconciliation over the repo's own source — it shells out
    # to no external binary, so ``skip_tools`` (accepted for signature parity with
    # the other phase runners) is a deliberate no-op here.
    del skip_tools

    if not isinstance(scope, dict):
        scope = {}

    raw_in_scope = scope.get("inScope")
    in_scope = (
        [s for s in raw_in_scope if isinstance(s, str)]
        if isinstance(raw_in_scope, list) else []
    )

    # Parse the remapping table once and share it, so both halves of the
    # artefact classify the same import the same way. (#2619, #2835)
    remaps = _load_remappings(repo)
    # …and share one import cache across both halves for the same reason plus a
    # second one: they walk the same in-scope files, which were read whole and
    # comment-stripped once per half. (#3084)
    cache: ImportCache = {}
    out_of_scope, boundary = detect_scope_conflicts(
        repo, in_scope, remaps=remaps, cache=cache,
    )
    dep_recon = reconcile_dependencies(
        repo, scope, in_scope, remaps=remaps, cache=cache,
    )
    # 0.12: a typed include / exclude / review Choice plus a reason label per
    # dependency, refining only the `review` fallback. Off without the key.
    # (#3781)
    from audit_core.phases.p0_scoping import jev_p0

    with jev_p0.session(output_dir) as js:
        if js.enabled and dep_recon:
            _jev_dependencies(js, repo, in_scope, dep_recon, output_dir, cache, remaps)

    result = ScopeConflicts(
        outOfScopeReferenced=out_of_scope,
        dependencyReconciliation=dep_recon,
        boundarySuggestions=boundary,
    )

    # Persist a human-readable digest under raw/; the caller writes the canonical
    # scope-conflicts.json, so we deliberately do not duplicate that artefact here.
    if output_dir is not None:
        save_raw(output_dir, "scope-conflicts-summary", _render_summary(result))

    _log(
        f"conflicts={len(out_of_scope)} boundary={len(boundary)} "
        f"deps={len(dep_recon)}"
    )
    return result


# ── scope-conflicts.json markdown renderer ─────────────────────────────
# docs/artifacts.md promises every artefact a rendered ``.md`` sibling, but
# scope-conflicts.json had no entry in ``render._RENDERERS``: ``render()``
# returned ``""``, and both the CLI ``_emit`` and the MCP writer treat that as
# "nothing to write", so the artefact an auditor hands the client to argue the
# scope boundary shipped JSON-only. The body lives next to the producer that
# owns the schema; ``render.py`` only has to dispatch to it. (#3078)


def _md_cell(value: object) -> str:
    """One GitHub-Flavored-Markdown table cell. Newlines are flattened and
    ``\\`` / ``|`` escaped (backslash first) so a suggestion or note carrying
    either renders as one intact cell instead of shattering the row — same
    treatment ``render._cell`` gives every other artefact."""
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return text.replace("\\", "\\\\").replace("|", "\\|")


def _md_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    if not rows:
        return "_None._\n"
    lines = [
        "| " + " | ".join(_md_cell(h) for h in headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
    return "\n".join(lines) + "\n"


def _as_json_list(value: object) -> list:
    """A list, or ``[]`` for a present-but-null / wrong-typed field. The artefact
    reaching a renderer has been through ``json.loads`` and may be hand-edited,
    so an explicit ``null`` must degrade rather than raise half-way through the
    markdown — ``.get(k, [])`` would only cover an *absent* key."""
    return value if isinstance(value, list) else []


def _conflict_rows(entries: object) -> list[list[object]]:
    """Table rows for a ``ScopeConflict`` list, tolerating an arbitrary JSON
    shape — a non-object element degrades to a blank row, never an exception."""
    rows: list[list[object]] = []
    for entry in _as_json_list(entries):
        d = entry if isinstance(entry, dict) else {}
        ref = d.get("referencedFile") or ""
        by = _as_json_list(d.get("referencedBy"))
        rows.append([
            f"`{ref}`" if ref else "",
            ", ".join(f"`{b}`" for b in by),
            d.get("suggestion") or "",
            d.get("note") or "",
        ])
    return rows


def _dependency_rows(entries: object) -> list[list[object]]:
    """Table rows for a ``DependencyScopeReconciliation`` list."""
    rows: list[list[object]] = []
    for entry in _as_json_list(entries):
        d = entry if isinstance(entry, dict) else {}
        path = d.get("path") or ""
        rows.append([
            d.get("name") or "",
            f"`{path}`" if path else "",
            d.get("type") or "unknown",
            d.get("currentScope") or "unlisted",
            d.get("recommendation") or "",
            d.get("reason") or "",
        ])
    return rows


def render_scope_conflicts(data: dict) -> str:
    """Markdown for a ``scope-conflicts.json`` artefact dict.

    Registered from ``render._RENDERERS`` under ``"scope-conflicts.json"``.
    A zero-conflict artefact still renders — the counts and an explicit
    ``_None._`` say "0B ran and found nothing", which is not the same signal as
    a missing file, so the reader can tell a clean reconciliation from one that
    never happened.
    """
    d = data if isinstance(data, dict) else {}
    out_of_scope = _as_json_list(d.get("outOfScopeReferenced"))
    deps = _as_json_list(d.get("dependencyReconciliation"))
    boundary = _as_json_list(d.get("boundarySuggestions"))

    parts: list[str] = [
        "# Scope Conflicts\n",
        f"**Out-of-scope references:** {len(out_of_scope)}",
        f"**Dependency reconciliation:** {len(deps)}",
        f"**Boundary suggestions:** {len(boundary)}",
        "\n## Out-of-Scope References\n",
        _md_table(
            ["File", "Referenced by", "Suggestion", "Note"],
            _conflict_rows(out_of_scope),
        ),
        "\n## Dependency Reconciliation\n",
        _md_table(
            ["Dependency", "Path", "Type", "Current scope", "Recommendation",
             "Reason"],
            _dependency_rows(deps),
        ),
        "\n## Boundary Suggestions\n",
        _md_table(
            ["File", "Referenced by", "Suggestion", "Note"],
            _conflict_rows(boundary),
        ),
    ]
    notes = d.get("notes") or ""
    if notes:
        parts.append(f"\n---\n**Notes:** {notes}\n")
    return "\n".join(parts)
