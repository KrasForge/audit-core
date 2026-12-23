"""PR-native diff-review: scope the source-level detectors to a PR's diff.

Engagement audits run the whole tree; a PR guardrail wants the opposite — run
only what the pull request touched and report findings *on the changed lines*.
This module assembles that flow from pieces the framework already has:

* ``gitdiff.changed_files`` — the ``.sol`` files a diff touched;
* ``reaudit_delta.reverse_dependency_closure`` — widen the changed set to its
  callers, because a change can break a file that imports it, not just the file
  that moved;
* ``scan_all.run_findings`` — the curated, zero-false-positive detector set.

A finding is **hunk-anchored**: it carries ``onChangedLine`` (its line is inside
an added hunk of that file) so a CI bot can post it as an inline review comment,
and ``dependent`` (it sits in a caller pulled in by the closure, not a file the
PR edited). Every string that leaves the module is passed through the secrets
redaction guard, since review comments are outward-facing.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.gitdiff import changed_files
from audit_core.redact import redact, redact_obj
from audit_core.runner import run

_SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]
_SEVERITY_RANK = {s: i for i, s in enumerate(_SEVERITY_ORDER)}
# `informational` is emitted by some passes under a few spellings.
_SEVERITY_ALIASES = {"info": "informational", "gas": "informational",
                     "optimization": "informational", "": "low"}

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.MULTILINE)
_SOL = ".sol"


def _norm_severity(sev: str) -> str:
    s = (sev or "").strip().lower()
    return _SEVERITY_ALIASES.get(s, s)


def changed_line_ranges(
    repo: Path, base: str, head: str | None = None,
) -> dict[str, set[int]]:
    """Map each changed ``.sol`` file to the set of its added/changed line numbers.

    Parses ``git diff --unified=0`` hunk headers (``@@ -a,b +c,d @@``): the
    ``+c,d`` side names the new-file lines ``c .. c+d-1``. Returns ``{}`` on any
    git error so a bad ref degrades gracefully.
    """
    ref = f"{base}..{head}" if head else base
    result = run(["git", "diff", "--unified=0", ref], cwd=repo)
    if result.returncode != 0:
        return {}
    ranges: dict[str, set[int]] = {}
    current: str | None = None
    for line in result.stdout.splitlines():
        if line.startswith("+++ b/"):
            path = line[len("+++ b/"):].strip()
            current = path if path.endswith(_SOL) else None
        elif current and line.startswith("@@"):
            m = _HUNK_RE.match(line)
            if not m:
                continue
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            if count == 0:  # pure deletion — no new lines to anchor to
                continue
            ranges.setdefault(current, set()).update(range(start, start + count))
    return ranges


def _gather_worktree_sources(repo: Path) -> dict[str, str]:
    """Every ``.sol`` file in the *working tree* as ``{repo-relative-path: text}``."""
    out: dict[str, str] = {}
    for p in sorted(repo.rglob("*.sol")):
        try:
            out[p.relative_to(repo).as_posix()] = p.read_text(errors="replace")
        except OSError:
            continue
    return out


def _gather_sources(repo: Path, ref: str | None = None) -> dict[str, str]:
    """Every ``.sol`` file as ``{repo-relative-path: text}``.

    With ``ref is None`` the *working tree* is read — the version ``git diff
    <base>`` (and hence :func:`changed_line_ranges` with ``head=None``) compares
    against, so a finding's line number lines up with the diff.

    With an explicit *ref* the contents are read **at that commit** (``git
    ls-tree`` + ``git show``), because :func:`changed_line_ranges` then diffs
    ``base..ref`` and its hunk line numbers are *ref*-versioned. Reading the
    working tree for an arbitrary *ref* would anchor every finding against a
    different version of the file, so ``onChangedLine`` — and the inline comments
    derived from it — would be computed against mismatched line numbers (a
    finding on a genuinely changed line reads as off-diff and is dropped). Falls
    back to the working tree if *ref* cannot be listed, matching the module's
    degrade-gracefully contract.

    Repo-relative posix paths match what ``git diff`` reports, so the changed
    set, the import-graph closure, and the finding locations share one path space.
    """
    if ref is None:
        return _gather_worktree_sources(repo)
    listing = run(["git", "ls-tree", "-r", "--name-only", ref], cwd=repo)
    if listing.returncode != 0:
        return _gather_worktree_sources(repo)
    out: dict[str, str] = {}
    for rel in listing.stdout.splitlines():
        rel = rel.strip()
        if not rel.endswith(_SOL):
            continue
        blob = run(["git", "show", f"{ref}:{rel}"], cwd=repo)
        if blob.returncode == 0:
            out[rel] = blob.stdout
    return out


@dataclass
class DiffReview:
    """The diff-review artefact."""

    base: str
    head: str
    changedFiles: list[str] = field(default_factory=list)
    dependents: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def review_diff(
    repo: Path,
    base: str,
    head: str | None = None,
    *,
    include_dependents: bool = True,
    severity_min: str = "low",
) -> dict:
    """Run the curated detectors over a PR's diff and hunk-anchor the findings.

    Only the changed ``.sol`` files (optionally widened to their reverse-import
    closure) are scanned. Each finding is tagged ``onChangedLine`` (inside an
    added hunk) and ``dependent`` (in a caller, not an edited file), filtered to
    ``severity_min`` and above, and redacted. Returns the artefact dict.
    """
    from audit_core.phases.p3_automated_triage.scan_all import run_findings

    all_sources = _gather_sources(repo, head)
    # `UnresolvableRef` propagates: a PR-review over a base ref that does not
    # exist must fail loudly, not report "no changed Solidity". (#2904)
    changed = [p for p in changed_files(repo, base, head) if p.endswith(_SOL)]
    changed_set = set(changed)

    scoped = list(changed)
    dependents: list[str] = []
    if include_dependents and changed:
        from audit_core.reaudit_delta import reverse_dependency_closure

        closure = reverse_dependency_closure(changed, all_sources)
        dependents = sorted(set(closure) - changed_set)
        scoped = closure

    line_ranges = changed_line_ranges(repo, base, head)
    min_rank = _SEVERITY_RANK.get(_norm_severity(severity_min), 0)

    sources = [(p, all_sources[p]) for p in scoped if p in all_sources]
    findings: list[dict] = []
    for _tool, run_findings_list in run_findings(sources):
        for f in run_findings_list:
            if _SEVERITY_RANK.get(_norm_severity(f.severity), 1) < min_rank:
                continue
            on_changed = f.line in line_ranges.get(f.file, set())
            findings.append({
                "detector": f.detector,
                "severity": f.severity,
                "confidence": f.confidence,
                "file": f.file,
                "line": f.line,
                "description": redact(f.description),
                "onChangedLine": on_changed,
                "dependent": f.file not in changed_set,
            })

    # Deterministic, reviewer-useful order: severity desc, on-changed-line first.
    findings.sort(key=lambda r: (
        -_SEVERITY_RANK.get(_norm_severity(r["severity"]), 1),
        not r["onChangedLine"], r["file"], r["line"]))

    counts = {
        "total": len(findings),
        "onChangedLine": sum(1 for r in findings if r["onChangedLine"]),
        "dependent": sum(1 for r in findings if r["dependent"]),
        "changedFiles": len(changed),
    }
    artefact = DiffReview(
        base=base, head=head or "", changedFiles=changed,
        dependents=dependents, findings=findings, counts=counts,
    ).to_dict()
    return redact_obj(artefact)  # type: ignore[return-value]


def inline_comments(review: dict) -> list[dict]:
    """Project a review into GitHub inline-review-comment payloads.

    GitHub inline comments must sit on a line that is part of the PR diff, so
    only ``onChangedLine`` findings qualify. Each payload is ``{path, line,
    body}`` with a redacted, severity-prefixed body.
    """
    out: list[dict] = []
    for f in review.get("findings", []):
        if not f.get("onChangedLine"):
            continue
        sev = str(f.get("severity", "")).upper()
        body = (f"**[audit-core] {sev}: {f.get('detector', '')}**\n\n"
                f"{f.get('description', '')}")
        out.append({
            "path": f.get("file", ""),
            "line": int(f.get("line", 0) or 0),
            "body": redact(body),
        })
    return out


def write_review(output_dir: Path, review: dict) -> Path:
    """Write the review artefact to ``<output_dir>/review-diff.json``."""
    import json

    out_path = output_dir / "review-diff.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    write_text(out_path, json.dumps(review, indent=2))
    return out_path
