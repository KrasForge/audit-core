"""Diff-aware scoping: narrow an audit to files changed between two commits.

Huge for re-audits and for auditing a PR's diff in CI — the provenance phase
already tracks commits, so this reuses ``git`` to compute the changed set and
narrows ``scope.inScope`` to the Solidity files that actually moved.
"""

from __future__ import annotations

import tarfile
import tempfile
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
        raise UnresolvableRef(ref, (result.stderr or "").strip())
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def file_hunks(
    repo: Path, since: str, until: str | None, paths: list[str],
) -> dict[str, str]:
    """``{path: unified diff text}`` for each of *paths* between the two refs.

    The per-change re-audit classifier (row 10.7, #3890) judges a change from
    its diff hunk, and ``changed_files`` keeps only the names. A path git
    cannot diff is absent from the result rather than an empty diff, which
    would read as "nothing changed".
    """
    ref = f"{since}..{until}" if until else since
    out: dict[str, str] = {}
    for p in paths:
        result = run(["git", "diff", "--unified=3", ref, "--", p], cwd=repo)
        if result.returncode == 0 and result.stdout.strip():
            out[p] = result.stdout
    return out


def sources_at(repo: Path, ref: str) -> list[tuple[str, str]]:
    """The in-scope ``(path, text)`` sources of *repo* as they were at *ref*."""
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    with tempfile.TemporaryDirectory(prefix="audit-core-") as tmp:
        archive, tree = Path(tmp) / "tree.tar", Path(tmp) / "tree"
        done = run(["git", "archive", "-o", str(archive), ref, "--", ":(glob)**/*.sol"], cwd=repo)
        if done.returncode != 0:
            raise UnresolvableRef(ref, (done.stderr or "").strip())
        with tarfile.open(archive) as tar:
            tar.extractall(tree, filter="data")
        return gather_sources(tree)


class UnresolvableRef(RuntimeError):
    """git could not resolve the diff ref.

    "No files changed" and "that ref does not exist" are different facts, and
    collapsing them to ``[]`` made `scope-recon --since <typo>` narrow the
    in-scope set to nothing, write a valid-looking scope.json with
    ``inScope: []`` and exit 0 — a silent clean verdict over an empty audit.
    Callers decide how loudly to fail; nothing here crashes a phase that did not
    ask for a diff. (#2904)
    """

    def __init__(self, ref: str, detail: str = "") -> None:
        self.ref = ref
        self.detail = detail
        super().__init__(
            f"git could not resolve {ref!r}" + (f": {detail}" if detail else "")
        )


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

        # Build the import graph over the WHOLE repo, not just the in-scope set.
        # A changed file can sit outside scope (a vendored lib, a shared base
        # contract) yet be imported by an in-scope file; the reverse-dependency
        # closure can only link that in-scope caller to the change if the changed
        # file is a graph node. Reading only the in-scope files drops the edge
        # and silently scopes the re-audit to nothing. The closure is intersected
        # back to the original scope below, so it never widens beyond it.
        # (review_diff.py graphs the same way.)
        sources = _read_all_sources(repo)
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


def _read_all_sources(repo: Path) -> dict[str, str]:
    """Every ``.sol`` file under *repo* as ``{repo-relative path: text}``.

    The import graph must span the whole repo, not just the in-scope set: a
    reverse-dependency closure can only link an in-scope caller to a changed
    file when that changed file is a node, even if it is itself out of scope.
    Keys are repo-relative POSIX paths so they share one path space with the
    ``git diff`` output and the closure. Mirrors ``review_diff._gather_sources``.
    """
    out: dict[str, str] = {}
    for p in sorted(repo.rglob("*.sol")):
        try:
            out[p.relative_to(repo).as_posix()] = p.read_text(errors="replace")
        except OSError:
            continue
    return out
