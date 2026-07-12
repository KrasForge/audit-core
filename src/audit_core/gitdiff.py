"""Diff-aware scoping: narrow an audit to files changed between two commits.

Huge for re-audits and for auditing a PR's diff in CI — the provenance phase
already tracks commits, so this reuses ``git`` to compute the changed set and
narrows ``scope.inScope`` to the Solidity files that actually moved.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import ScopeArtefact
from audit_core.runner import run

_SOL_SUFFIXES = (".sol",)


def changed_files(repo: Path, since: str, until: str | None = None) -> list[str]:
    """Return repo-relative paths changed between *since* and *until*.

    ``git diff --name-only <since>`` (working tree vs *since*) or
    ``<since>..<until>`` when *until* is given. Returns ``[]`` on any git error
    so a bad ref degrades gracefully rather than crashing the phase.
    """
    ref = f"{since}..{until}" if until else since
    result = run(["git", "diff", "--name-only", ref], cwd=repo)
    if result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _is_solidity(path: str) -> bool:
    return path.endswith(_SOL_SUFFIXES)


def apply_diff_scope(
    scope: ScopeArtefact,
    repo: Path,
    since: str,
    until: str | None = None,
    *,
    include_dependents: bool = False,
) -> None:
    """Narrow *scope* in place to the Solidity files changed since *since*.

    Sets ``scope.inScope`` to the intersection of the original scope and the
    changed Solidity files, and records a ``diffScope`` note with the base/head
    refs and the changed set. Mutates and returns nothing.

    When *include_dependents* is set the changed set is widened to its
    reverse-dependency closure — every in-scope file that (transitively) imports
    a changed file — because a change can break its callers, not just the file
    that moved. The closure is intersected with the original scope so it never
    grows beyond what was in scope to begin with.
    """
    changed = changed_files(repo, since, until)
    changed_sol = [p for p in changed if _is_solidity(p)]

    original = list(scope.inScope)
    effective = list(changed_sol)
    dependents: list[str] = []
    if include_dependents and changed_sol:
        from audit_core.reaudit_delta import reverse_dependency_closure

        sources = _read_sources(repo, original)
        closure = reverse_dependency_closure(changed_sol, sources)
        dependents = sorted(set(closure) - set(changed_sol))
        effective = closure

    effective_set = set(effective)
    scope.inScope = [p for p in original if p in effective_set]
    scope.diffScope = {
        "since": since,
        "until": until or "",
        "changedFiles": changed_sol,
        "dependents": [d for d in dependents if d in set(original)],
        "narrowedFrom": len(original),
        "narrowedTo": len(scope.inScope),
    }


def _read_sources(repo: Path, paths: list[str]) -> dict[str, str]:
    """Read repo-relative Solidity *paths* as ``{path: text}`` for graphing."""
    out: dict[str, str] = {}
    for rel in paths:
        if not _is_solidity(rel):
            continue
        try:
            out[rel] = (repo / rel).read_text(errors="replace")
        except OSError:
            continue
    return out
