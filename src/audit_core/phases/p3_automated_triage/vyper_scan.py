"""Phase 3 - Vyper compiler version-advisory pass.

`pragma-scan` covers solc; this is its Vyper sibling. A Vyper contract compiled
with an advisory-affected compiler can be miscompiled even when the source is
correct — most notably the `@nonreentrant` reentrancy-guard miscompilation across
Vyper 0.2.15-0.3.0, where a source-correct guard did *not* lock in the emitted
bytecode (the July-2023 Curve / Vyper exploit that drained several pools).

Two shapes, mirroring `pragma-scan`:

* `vyper-known-bad-version`: a Vyper contract pinned to a version in a known
  advisory range (the reentrancy-lock family 0.2.15 / 0.2.16 / 0.3.0);
* `vyper-floating-version`: a floating / unpinned Vyper version pragma, so the
  contract can compile under an unintended (possibly advisory-affected) compiler.

Vyper sources are `.vy`, which the Solidity source gatherer skips, so this pass
gathers its own files and is *not* part of the Solidity `scan-all` aggregate.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

# `# @version 0.3.7`, `# @version ^0.3.0`, `# pragma version 0.3.7`,
# `#pragma version ~=0.3.0`, `# @version ==0.3.7`.
_VERSION_RE = re.compile(r"#\s*(?:@version|pragma\s+version)\s+([^\s#]+)")
# The Vyper versions carrying a published codegen advisory. The load-bearing
# family is the `@nonreentrant(...)` reentrancy-lock miscompilation — the guard
# compiled but did not lock — across 0.2.15, 0.2.16 and 0.3.0 (Curve, July 2023).
_BAD_VERSIONS = {"0.2.15", "0.2.16", "0.3.0"}
# Any version-range operator makes the pin floating.
_FLOATING_RE = re.compile(r"[\^~<>*]|,")
_PINNED_RE = re.compile(r"v?(\d+\.\d+\.\d+)$")
# The reentrancy-lock guard whose miscompilation motivates the `_BAD_VERSIONS`
# family; its presence is what makes the advisory load-bearing for a contract.
_NONREENTRANT_RE = re.compile(r"@nonreentrant\b")

# Directories whose sources are vendored or test-only, not the audited target.
_SKIP_DIRS = {
    "node_modules", "lib", "libs", "test", "tests", ".git", "out", "cache",
    "artifacts", "vendor", ".venv", "venv",
}


@dataclass(frozen=True)
class VyperIssue:
    """A Vyper compiler version-advisory exposure."""

    shape: str      # vyper-known-bad-version | vyper-floating-version
    file: str
    line: int
    snippet: str
    rationale: str
    confidence: str = ""   # per-issue confidence override; "" -> use _META

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
            "confidence": self.confidence,
        }


def _pinned_version(spec: str) -> str | None:
    """The exact pinned version if the spec pins one (`0.3.7`, `v0.3.7`,
    `==0.3.7`), else None."""
    s = spec.strip()
    if s.startswith("=="):
        s = s[2:].strip()
    m = _PINNED_RE.fullmatch(s)
    return m.group(1) if m else None


def _uses_nonreentrant(text: str) -> bool:
    """Whether the source actually applies a ``@nonreentrant`` lock decorator,
    ignoring mentions inside ``#`` line comments (Vyper's comment syntax)."""
    for raw in text.splitlines():
        # `@nonreentrant` is a decorator: the comment-stripped line must START
        # with it, so a docstring / string-literal / comment mention does not
        # count as an applied lock. (re-review of #1879)
        code = raw.split("#", 1)[0].lstrip()
        if code.startswith("@nonreentrant") and _NONREENTRANT_RE.search(code):
            return True
    return False


def find_vyper_issues(sources: list[tuple[str, str]]) -> list[VyperIssue]:
    """Flag advisory-affected and floating Vyper version pragmas."""
    issues: list[VyperIssue] = []
    for path, text in sources:
        has_lock = _uses_nonreentrant(text)
        for i, raw in enumerate(text.splitlines(), 1):
            m = _VERSION_RE.search(raw)
            if not m:
                continue
            spec = m.group(1)
            pinned = _pinned_version(spec)
            if pinned is not None:
                if pinned in _BAD_VERSIONS:
                    # The `_BAD_VERSIONS` family is flagged for the @nonreentrant
                    # reentrancy-lock miscompilation. Only blame that specific bug
                    # (at high confidence) when the contract actually applies the
                    # guard; otherwise state the advisory without over-claiming and
                    # lower confidence, since the load-bearing exposure is absent.
                    if has_lock:
                        rationale = (
                            f"Vyper {pinned} carries a known codegen advisory (the "
                            "@nonreentrant reentrancy-lock miscompilation, 0.2.15-0.3.0, "
                            "behind the July-2023 Curve exploit); this contract's "
                            "source-correct @nonreentrant guard may not hold in "
                            "bytecode — pin an advisory-clean version")
                        conf = "high"
                    else:
                        rationale = (
                            f"Vyper {pinned} is in the advisory range whose "
                            "load-bearing bug is the @nonreentrant reentrancy-lock "
                            "miscompilation (0.2.15-0.3.0, July-2023 Curve exploit); "
                            "this contract declares no @nonreentrant guard, so that "
                            "specific exposure does not apply, but the pinned version "
                            "still carries the advisory — pin an advisory-clean version")
                        conf = "medium"
                    issues.append(VyperIssue(
                        "vyper-known-bad-version", path, i, raw.strip()[:80],
                        rationale, conf))
            elif _FLOATING_RE.search(spec):
                issues.append(VyperIssue(
                    "vyper-floating-version", path, i, raw.strip()[:80],
                    f"floating Vyper version pragma ({spec}); the contract can "
                    "compile under an unintended compiler, including an "
                    "advisory-affected one — pin an exact, advisory-clean version",
                ))
    return issues


def _gather_vyper_sources(repo: Path) -> list[tuple[str, str]]:
    """Read the repo's Vyper sources as ``(relpath, text)``, skipping vendored
    and test directories."""
    out: list[tuple[str, str]] = []
    for p in sorted(repo.rglob("*.vy")):
        # Only path components INSIDE the repo may prune. Testing the absolute
        # ``p.parts`` let a *parent* directory named lib/test/out/vendor/… (e.g. a
        # checkout under /audits/lib/myrepo) match _SKIP_DIRS and silently drop
        # every in-scope .vy source, so the pass returned an empty — i.e. clean —
        # result for a whole repo. Same bug fork_delta.gather_sources fixed. (#2572)
        try:
            rel_parts = set(p.relative_to(repo).parts)
        except ValueError:
            rel_parts = set(p.parts)
        if _SKIP_DIRS & rel_parts:
            continue
        try:
            out.append((str(p.relative_to(repo)), p.read_text(errors="replace")))
        except OSError:
            continue
    return out


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "compiler-safety"
_META = {
    "vyper-known-bad-version": ("medium", "high"),
    "vyper-floating-version": ("low", "high"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_vyper_issues(sources):
        sev, conf = _META.get(issue.shape, ("low", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}",
            confidence=issue.confidence or conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    return scan_findings(_gather_vyper_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="vyper-scan", command="audit-core vyper-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
