"""From a re-audit delta to the command that re-audits it. (AUDIT-212)

``reaudit_delta`` classifies each change but used to stop there, and somebody
had to read the decisions and work out what to run. The trigger is that step:

* any ``re-scope`` or ``full-reaudit`` → a full audit. A diff review inherits the
  terms and threat model of the engagement before it, and these are the changes
  that invalidate them;
* any ``diff-aware-audit`` → ``/audit --mode pr-diff`` over the pinned range;
* only ``no-op`` → nothing to run.

It names commits, not branches: by the time somebody runs it, the branch has
moved. It launches nothing. The commands are text for an agent, a CI job or a
person, so every value in them is checked or quoted.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable
from pathlib import Path

from audit_core.runner import run

FULL, PR_DIFF, NONE, BLOCKED = "full", "pr-diff", "none", "blocked"

_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
_FULL_ACTIONS = frozenset({"re-scope", "full-reaudit"})
#: Files that choose the code or compiler a contract is built with.
_BUILD_FILES = frozenset({
    "foundry.toml", "foundry.lock", "soldeer.lock", "remappings.txt", ".gitmodules",
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
    "bun.lock", "hardhat.config.js", "hardhat.config.ts"})


def build_inputs(paths: Iterable[str]) -> list[str]:
    """Changed files that alter the build without being Solidity.

    A submodule bump shows in the diff as its bare directory under ``lib/``.
    """
    return sorted({
        p for p in paths
        if p.rsplit("/", 1)[-1] in _BUILD_FILES
        or (p.startswith("lib/") and p.count("/") == 1 and "." not in p.rsplit("/", 1)[-1])})


def resolve_commit(repo: Path, ref: str) -> str:
    """The commit *ref* names now, or ``""``."""
    if not ref or ref.startswith("-"):
        return ""
    done = run(["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], cwd=repo)
    commit = (done.stdout or "").strip()
    return commit if done.returncode == 0 and _COMMIT.match(commit) else ""


def decide(decisions: Iterable[dict], build: Iterable[str] = ()) -> tuple[str, list[str]]:
    """``(trigger mode, reasons)`` for a delta's change decisions. Pure."""
    rows = [d for d in decisions if isinstance(d, dict)]
    build = list(build)
    full = [d for d in rows if d.get("action") in _FULL_ACTIONS]
    # An action this version does not know must not read as "nothing to do".
    diff = [d for d in rows if d.get("action") not in _FULL_ACTIONS | {"no-op"}]
    reasons = [f"{d.get('change')}: {d.get('action')} ({d.get('reason')})"
               for d in full + diff]
    reasons += [f"{p}: changes what the contracts are built from" for p in build]
    if full:
        return FULL, reasons
    if diff or build:
        return PR_DIFF, reasons
    return NONE, reasons


def make_trigger(
    decisions: Iterable[dict], *, repo: str, base: str, head: str = "",
    build: Iterable[str] = (),
) -> dict:
    """The ``trigger`` record of ``reaudit-delta.json``. Pure.

    *base* and *head* are commit ids. An empty *head* is the working tree,
    which a later run may find changed, so the record says it is not pinned.
    """
    mode, reasons = decide(decisions, build)
    out: dict = {"mode": mode, "base": base, "head": head, "pinned": bool(base and head),
                 "reasons": reasons, "commands": []}
    if mode == NONE:
        return out
    where = shlex.quote(repo)
    if mode == FULL:
        out["commands"] = [f"/audit {where} --mode formal"]
        return out
    if not _COMMIT.match(base) or (head and not _COMMIT.match(head)):
        out["mode"] = BLOCKED
        out["reasons"].append("no base commit: run reaudit-delta with --since <audited commit>")
        return out
    span = f"--base {base}" + (f" --head {head}" if head else "")
    out["commands"] = [
        f"/review-diff {where} {base}" + (f" {head}" if head else ""),
        f"/audit {where} --mode pr-diff {span}"]
    return out


def attach_trigger(artefact: dict, repo: Path, since: str | None, until: str | None,
                   all_changed: Iterable[str]) -> dict:
    """*artefact* with its trigger. Shared by the CLI and the MCP tool."""
    artefact["trigger"] = make_trigger(
        artefact.get("changeDecisions") or [], repo=str(repo),
        base=resolve_commit(repo, since or ""), head=resolve_commit(repo, until or ""),
        build=build_inputs(all_changed))
    return artefact
