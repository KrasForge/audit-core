"""Phase 3 - SELFDESTRUCT semantics pass (EIP-6780).

The Dencun hard fork's EIP-6780 changed ``SELFDESTRUCT``: it only deletes the
account's code and storage when it runs **in the same transaction as the
contract's creation**. In every other case it merely forwards the account's ETH
balance to the recipient and leaves the code and storage untouched. Any contract
that relies on ``SELFDESTRUCT`` to

* disable itself (a "kill switch" that is expected to make the contract
  non-functional afterwards),
* wipe its storage back to a pristine state, or
* clear the way for a ``CREATE2`` redeploy of *different* code at the same
  address (the "metamorphic" pattern),

is now broken: the code stays live and callable and the storage persists.

This source-level pass flags each ``selfdestruct`` (and the legacy ``suicide``)
call that is reachable **outside a constructor** — from a named function, a
``modifier``, or a ``receive`` / ``fallback`` special function — and tiers the
finding by how the surrounding code appears to depend on the removal it no longer
gets. A constructor-time self-destruction still runs in the creation transaction,
so it keeps the old delete semantics and is deliberately *not* flagged. Folds
into triage.

Complements the *bytecode*-level ``CREATE2`` + ``SELFDESTRUCT`` metamorphic
detector in :mod:`audit_core.phases.p3_automated_triage.bytecode_evm_analysis`
with a *source*-level signal, and does not overlap the ``locked-ether`` /
``msgvalue-in-loop`` shapes in ``ethvalue_scan`` (which only reads
``selfdestruct`` as an ether-egress signal, never as a finding of its own).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_SELFDESTRUCT_RE = re.compile(r"\b(?:selfdestruct|suicide)\s*\(")
# Every body a `selfdestruct` can sit in that is *not* the creation transaction:
# a named function, a `modifier` (parameter list optional — `modifier m { ... }`
# is legal), and the nameless special functions `receive()` / `fallback()`. The
# latter two carry no `function` keyword, so a header regex that required one
# dropped them entirely (#2752). `constructor` is deliberately absent — a
# constructor-time self-destruction still runs in the creation transaction and
# keeps the pre-EIP-6780 delete semantics.
_MEMBER_RE = re.compile(
    r"\bfunction\s+(?P<fn>\w+)\s*\("
    r"|\bmodifier\s+(?P<mod>\w+)\b"
    # not preceded by `.`/an identifier char, so `x.fallback(...)` is not a header
    r"|(?<![.\w$])(?P<special>receive|fallback)\s*\(")
# A CREATE2 deployment in the same file: a `new X{salt: ...}(...)` salted-new,
# a raw `create2` opcode in assembly, or an OpenZeppelin `Create2.` helper.
_CREATE2_RE = re.compile(r"\{\s*salt\s*:|\bcreate2\b|\bCreate2\s*\.")
# A function whose name signals a kill-switch / teardown / storage-reset that
# expects the contract to be removed or wiped — the assumptions EIP-6780 breaks.
_REMOVAL_NAME_RE = re.compile(
    r"kill|destroy|destruct|terminate|shutdown|shut_down|deactivate|"
    r"decommission|retire|teardown|obliterate|nuke|selfdestruct|suicide|"
    r"\breset\b|\bwipe\b|\bclose\b|\bremove\b",
    re.IGNORECASE)


@dataclass(frozen=True)
class SelfdestructIssue:
    """A SELFDESTRUCT-semantics (EIP-6780) exposure."""

    shape: str      # selfdestruct-removal-reliance | selfdestruct-redeploy-reliance | deprecated-selfdestruct
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class _Func:
    name: str
    open_pos: int   # index of the body's opening brace
    close_pos: int  # index of the body's matching closing brace
    kind: str       # function | modifier | receive | fallback

    @property
    def label(self) -> str:
        """How the body is named in a rationale — ``receive()`` has no keyword."""
        if self.kind in ("receive", "fallback"):
            return f"{self.name}()"
        return f"{self.kind} {self.name}()"


def _functions(text: str) -> list[_Func]:
    """Every executable body with the byte span it occupies.

    Covers ``function NAME(...) { ... }``, ``modifier NAME { ... }`` (with or
    without a parameter list) and the nameless ``receive() { ... }`` /
    ``fallback() { ... }`` special functions. The last three used to be invisible
    here, so a ``selfdestruct`` in a receive/fallback/modifier body matched no
    span and was silently dropped as if it were constructor-time — it is not, and
    it is exactly as broken by EIP-6780 as one in a named function (#2752).

    ``constructor`` bodies and interface/abstract declarations stay unmatched, so
    a ``selfdestruct`` reachable only from a constructor falls outside every
    returned span and is left unflagged — exactly the EIP-6780-safe case."""
    funcs: list[_Func] = []
    for m in _MEMBER_RE.finditer(text):
        kind = "function" if m.group("fn") else (
            "modifier" if m.group("mod") else m.group("special"))
        name = m.group("fn") or m.group("mod") or m.group("special")
        j = m.end("fn" if m.group("fn") else
                  "mod" if m.group("mod") else "special")
        while j < len(text) and text[j].isspace():
            j += 1
        if j < len(text) and text[j] == "(":
            # a parameter list — skip past its matching `)` before hunting the
            # body brace. A parameterless `modifier m { ... }` has none.
            depth = 0
            while j < len(text):
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
        brace = text.find("{", j)
        semi = text.find(";", j)
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # interface / abstract declaration with no body
        depth, k = 0, brace
        while k < len(text):
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        funcs.append(_Func(name, brace, k, kind))
    return funcs


def _enclosing(funcs: list[_Func], pos: int) -> _Func | None:
    """The body containing byte offset *pos*.

    Function / modifier / receive / fallback bodies do not nest in valid
    Solidity, so at most one real span matches; spans are in source order, so the
    earliest (outermost) header wins if a header-shaped construct inside a body
    ever produced a spurious inner span."""
    for f in funcs:
        if f.open_pos < pos < f.close_pos:
            return f
    return None


def find_selfdestruct_issues(
    sources: list[tuple[str, str]],
) -> list[SelfdestructIssue]:
    """Flag SELFDESTRUCT calls that rely on the pre-EIP-6780 removal semantics."""
    issues: list[SelfdestructIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)
        if not _SELFDESTRUCT_RE.search(text):
            continue
        funcs = _functions(text)
        has_create2 = bool(_CREATE2_RE.search(text))
        raw_lines = raw.splitlines()
        for m in _SELFDESTRUCT_RE.finditer(text):
            fn = _enclosing(funcs, m.start())
            if fn is None:
                continue  # constructor-time (EIP-6780-safe) or non-function context
            line = _line_of(text, m.start())
            snippet = raw_lines[line - 1].strip()[:120] if 0 <= line - 1 < len(raw_lines) else "selfdestruct("
            if _REMOVAL_NAME_RE.search(fn.name):
                issues.append(SelfdestructIssue(
                    "selfdestruct-removal-reliance", path, line, snippet,
                    f"{fn.label} uses SELFDESTRUCT as a kill-switch / "
                    "state-reset, but after EIP-6780 (Dencun) SELFDESTRUCT no "
                    "longer deletes code or storage unless it runs in the same "
                    "transaction as contract creation; the contract stays live "
                    "and callable and its storage persists, so the teardown does "
                    "not take effect — use an explicit disabled/paused flag and "
                    "an explicit balance withdrawal instead"))
            elif has_create2:
                issues.append(SelfdestructIssue(
                    "selfdestruct-redeploy-reliance", path, line, snippet,
                    "this file deploys with CREATE2 and calls SELFDESTRUCT; the "
                    "destroy-then-redeploy-different-code pattern relied on "
                    "SELFDESTRUCT clearing the account, which EIP-6780 (Dencun) no "
                    "longer does outside the creation transaction, so the address "
                    "can no longer be reused with new code"))
            else:
                issues.append(SelfdestructIssue(
                    "deprecated-selfdestruct", path, line, snippet,
                    "SELFDESTRUCT no longer deletes the contract's code or storage "
                    "after EIP-6780 (Dencun) — it only forwards the ETH balance — "
                    "and the opcode is deprecated and slated for removal; confirm "
                    "no logic depends on the contract being removed, and prefer an "
                    "explicit withdrawal for fund recovery"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "selfdestruct-semantics"
_META = {
    "selfdestruct-removal-reliance": ("medium", "medium"),
    "selfdestruct-redeploy-reliance": ("medium", "low"),
    "deprecated-selfdestruct": ("low", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_selfdestruct_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="selfdestruct-scan", command="audit-core selfdestruct-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
