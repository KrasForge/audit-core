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

import posixpath
import re
from pathlib import Path

from audit_core.models import (
    DependencyScopeReconciliation,
    ScopeConflict,
    ScopeConflicts,
)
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
    return repo / norm


def _safe_is_file(repo: Path, rel: str) -> bool:
    """``is_file`` for a repo-relative path, with the containment guard applied."""
    p = _within_repo(repo, rel)
    return p is not None and p.is_file()


def _is_dependency_path(path: str) -> bool:
    """A path carrying an explicit external-dependency marker: a scoped npm
    package (``@scope/…``) or one of the conventional top-level dependency roots
    / remappings (``lib/``, ``node_modules/``, ``forge-std/``). Matched as a
    *prefix* — not a substring — so a local ``src/lib/Math.sol`` is not misread
    as a dependency."""
    return path.startswith(_DEP_PREFIXES)


def _resolve_import(importer_rel: str, target: str) -> str:
    """Resolve an import to a canonical repo-relative posix path."""
    if target.startswith("."):
        base = posixpath.dirname(importer_rel)
        return posixpath.normpath(posixpath.join(base, target))
    return posixpath.normpath(target.lstrip("/"))


def _is_import_dependency(repo: Path, importer_rel: str, target: str) -> bool:
    """Whether *target* names an external dependency rather than a repo-local file.

    - Relative imports (``./``, ``../``) are always local.
    - Explicit dependency markers (see :func:`_is_dependency_path`) are deps.
    - A bare, non-relative import (``solmate/tokens/ERC20.sol`` — the common
      Foundry-remapping form) is a dependency only when it does not resolve to a
      file inside the repo; when it *does* resolve (``src/lib/Math.sol``) it is a
      local — possibly out-of-scope — source file that must still be reconciled.
    """
    if target.startswith("."):
        return False
    if _is_dependency_path(target):
        return True
    return not _safe_is_file(repo, _resolve_import(importer_rel, target))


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


# ── 0B.1 / 0B.3  conflict + boundary detection ─────────────────────────


def detect_scope_conflicts(
    repo: Path, in_scope: list[str],
) -> tuple[list[ScopeConflict], list[ScopeConflict]]:
    """Return (out-of-scope-referenced, boundary-suggestions)."""
    in_scope_set = {_norm_rel(s) for s in in_scope if isinstance(s, str)}
    referenced_by: dict[str, list[str]] = {}

    for raw_rel in in_scope:
        if not isinstance(raw_rel, str):
            continue
        rel = _norm_rel(raw_rel)
        f = _within_repo(repo, rel)
        if f is None or not f.is_file():
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for imp in _extract_imports(text):
            # External dependencies are handled by 0B.2, not flagged here.
            if _is_import_dependency(repo, rel, imp):
                continue
            resolved = _resolve_import(rel, imp)
            if resolved in in_scope_set:
                continue
            referenced_by.setdefault(resolved, []).append(rel)

    out_of_scope: list[ScopeConflict] = []
    boundary: list[ScopeConflict] = []
    for target, importers in sorted(referenced_by.items()):
        exists = _safe_is_file(repo, target)
        conflict = ScopeConflict(
            referencedFile=target,
            referencedBy=sorted(set(importers)),
            kind="out-of-scope-referenced",
            suggestion=(
                "add to in-scope — imported by in-scope code"
                if exists else
                "referenced file not found; verify path or exclude"
            ),
            note="" if exists else "unresolved import target",
        )
        out_of_scope.append(conflict)
        # A local (repo) source file imported by in-scope code is a boundary hint.
        if exists and not _is_dependency_path(target):
            boundary.append(ScopeConflict(
                referencedFile=target,
                referencedBy=sorted(set(importers)),
                kind="boundary-suggestion",
                suggestion="pull into review boundary or justify exclusion",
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
            "imported by in-scope code but currently out of scope — "
            "include it or justify the exclusion"
        )
    if current == "in-scope":
        return "review", (
            "imported by in-scope code and already in scope — confirm the "
            "vendored copy is meant to be audited"
        )
    return "review", (
        "imported by in-scope code — confirm whether the vendored copy "
        "is in or out of audit scope"
    )


def reconcile_dependencies(
    repo: Path, scope: dict, in_scope: list[str],
) -> list[DependencyScopeReconciliation]:
    """Flag vendored / submodule deps that should be in or out of scope."""
    in_scope_set = {_norm_rel(s) for s in in_scope if isinstance(s, str)}
    out_of_scope_raw = scope.get("outOfScope") if isinstance(scope, dict) else None
    out_of_scope_set = {
        _norm_rel(s)
        for s in (out_of_scope_raw or [])
        if isinstance(s, str)
    }

    # Which dependency paths does in-scope code actually import?
    imported_deps: set[str] = set()
    for raw_rel in in_scope:
        if not isinstance(raw_rel, str):
            continue
        rel = _norm_rel(raw_rel)
        f = _within_repo(repo, rel)
        if f is None or not f.is_file():
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for imp in _extract_imports(text):
            if _is_import_dependency(repo, rel, imp):
                imported_deps.add(imp)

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


# ── orchestrator ───────────────────────────────────────────────────────


def _render_summary(result: ScopeConflicts) -> str:
    """A human-readable digest for ``raw/`` — deliberately *not* the JSON
    artefact (the caller owns the canonical ``scope-conflicts.json`` write)."""
    lines = [
        "Phase 0B — semi-automated scope reconciliation",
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

    out_of_scope, boundary = detect_scope_conflicts(repo, in_scope)
    dep_recon = reconcile_dependencies(repo, scope, in_scope)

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
