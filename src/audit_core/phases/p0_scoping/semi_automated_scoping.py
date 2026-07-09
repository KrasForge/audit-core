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
from pathlib import Path

from audit_core.models import (
    DependencyScopeReconciliation,
    ScopeConflict,
    ScopeConflicts,
)
from audit_core.runner import log, save_raw

PHASE = "0B"

_IMPORT_RE = re.compile(
    r'import\s+(?:\{[^}]*\}\s+from\s+)?["\']([^"\']+)["\']',
)
_DEP_PREFIXES = ("@", "lib/", "node_modules/", "forge-std/")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _is_dependency_path(path: str) -> bool:
    p = path.lstrip("./")
    return path.startswith("@") or any(
        seg in path for seg in ("lib/", "node_modules/", "forge-std/")
    ) or p.startswith(_DEP_PREFIXES)


def _resolve_import(importer_rel: str, target: str) -> str:
    """Resolve a relative import to a repo-relative posix path."""
    if target.startswith("."):
        base = posixpath.dirname(importer_rel)
        return posixpath.normpath(posixpath.join(base, target))
    return target.lstrip("/")


def _extract_imports(text: str) -> list[str]:
    return [m.group(1) for m in _IMPORT_RE.finditer(text)]


# ── 0B.1 / 0B.3  conflict + boundary detection ─────────────────────────


def detect_scope_conflicts(
    repo: Path, in_scope: list[str],
) -> tuple[list[ScopeConflict], list[ScopeConflict]]:
    """Return (out-of-scope-referenced, boundary-suggestions)."""
    in_scope_set = {s.replace("\\", "/") for s in in_scope}
    referenced_by: dict[str, list[str]] = {}
    dep_referenced_by: dict[str, list[str]] = {}

    for rel in in_scope:
        rel = rel.replace("\\", "/")
        f = repo / rel
        if not f.is_file():
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for imp in _extract_imports(text):
            if _is_dependency_path(imp):
                dep_referenced_by.setdefault(imp, []).append(rel)
                continue
            resolved = _resolve_import(rel, imp)
            if resolved in in_scope_set:
                continue
            referenced_by.setdefault(resolved, []).append(rel)

    out_of_scope: list[ScopeConflict] = []
    boundary: list[ScopeConflict] = []
    for target, importers in sorted(referenced_by.items()):
        exists = (repo / target).is_file()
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


def reconcile_dependencies(
    repo: Path, scope: dict, in_scope: list[str],
) -> list[DependencyScopeReconciliation]:
    """Flag vendored / submodule deps that should be in or out of scope."""
    # Which dependency paths does in-scope code actually import?
    imported_deps: set[str] = set()
    for rel in in_scope:
        f = repo / rel.replace("\\", "/")
        if not f.is_file():
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for imp in _extract_imports(text):
            if _is_dependency_path(imp):
                imported_deps.add(imp)

    out: list[DependencyScopeReconciliation] = []
    for dep in scope.get("dependencies") or []:
        if not isinstance(dep, dict):
            continue
        name = dep.get("name", "")
        dtype = dep.get("type", "")
        norm_name = re.sub(r"\W", "", name).lower()
        referenced = bool(norm_name) and any(
            norm_name in re.sub(r"\W", "", imp).lower() for imp in imported_deps
        )
        if referenced:
            rec, reason = "review", (
                "imported by in-scope code — confirm whether the vendored copy "
                "is in or out of audit scope"
            )
        else:
            rec, reason = "exclude", "not imported by any in-scope file"
        out.append(DependencyScopeReconciliation(
            name=name,
            path=(f"lib/{name}" if dtype == "git-submodule" else ""),
            type=dtype,
            currentScope="unlisted",
            recommendation=rec,
            reason=reason,
        ))
    return out


# ── orchestrator ───────────────────────────────────────────────────────


def run_semi_automated_scoping(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ScopeConflicts:
    """Phase 0B — reconcile the auto-derived scope → ScopeConflicts."""
    _log("starting semi-automated scoping reconciliation")

    in_scope = [
        s for s in (scope.get("inScope") or []) if isinstance(s, str)
    ]

    out_of_scope, boundary = detect_scope_conflicts(repo, in_scope)
    dep_recon = reconcile_dependencies(repo, scope, in_scope)

    result = ScopeConflicts(
        outOfScopeReferenced=out_of_scope,
        dependencyReconciliation=dep_recon,
        boundarySuggestions=boundary,
    )

    if output_dir:
        save_raw(
            output_dir, "scope-conflicts-summary",
            json.dumps(result.to_dict(), indent=2),
        )

    _log(
        f"conflicts={len(out_of_scope)} boundary={len(boundary)} "
        f"deps={len(dep_recon)}"
    )
    return result
