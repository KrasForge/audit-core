"""Phase 3 - Transient-storage (EIP-1153) failure-mode pass.

EIP-1153 `TSTORE` / `TLOAD` gives contracts transaction-scoped storage that is
zeroed automatically only at the *end* of the transaction — never between the
internal or external calls inside it. That single property is the root of a
recurring family of bugs distinct from the reentrancy-guard bypass already
covered elsewhere (taxonomy 1.5, `TSTORE` lock defeated by a `try/catch`
revert). The shapes this pass flags are the *not-cleared-on-exit* and
*double-count* surfaces:

* **13.13 — transient lock/flag not reset on an exit path.** A `tstore(slot, 1)`
  reentrancy / flash-accounting lock that the function never zeroes (`tstore(slot,
  0)` absent) stays set for the rest of the transaction — later calls that check
  it are bricked (a griefing DoS) or the guard is bypassable within the tx. A
  sibling shape sets *and* clears the lock but takes an **early `return`** between
  the two, so the reset is skipped on that path and the lock leaks.
* **13.14 — transient approval / auth surviving intra-tx.** A transient allowance
  / callback-auth / "unlocked" flag set for one call and never zeroed at the end
  of its operation stays live for every later call in the same transaction (or a
  bundled `multicall`) that the design assumed isolated — same-tx cross-contract
  authorization leakage.

Scoped to files that touch the transient-storage opcodes. Heuristic, folds into
triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.logic import Datalog

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# Shape-1 decision (negation-as-failure + auth split): a transient slot set with
# no clear in its body or the contract scope leaks (auth vs lock shape); a
# body-cleared slot with an early return between set and clear leaks on that
# path. The tstore/clear/early-return facts are extracted below. (#2000)
_RULES = """
leak_not_cleared(S)  :- sets(S), not auth(S), not clears_body(S), not clears_scope(S).
leak_approval(S)     :- sets(S), auth(S), not clears_body(S), not clears_scope(S).
leak_partial_exit(S) :- sets(S), not auth(S), clears_body(S), early_return(S).
"""

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# The file uses transient storage at all.
_SCOPE_RE = re.compile(r"\bt(?:store|load)\b", re.IGNORECASE)

# A transient-storage write, `tstore(<slot>, <value>)`.
_TSTORE_RE = re.compile(r"\btstore\s*\(", re.IGNORECASE)

# An early exit that can skip a trailing reset.
_RETURN_RE = re.compile(r"\breturn\b")

# The slot / function names that read as a transient *approval / auth* (13.14)
# rather than a plain reentrancy lock (13.13).
_AUTH_NAME_RE = re.compile(
    r"approv|allow|auth|unlock|credit|permit|callback|delegat", re.IGNORECASE)


@dataclass(frozen=True)
class TransientIssue:
    """A transient-storage (EIP-1153) failure-mode exposure."""

    shape: str  # transient-lock-not-cleared | transient-lock-cleared-on-partial-exit
    #             | transient-approval-survives-tx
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


def _match_paren(text: str, open_pos: int) -> int:
    """Index of the `)` matching the `(` at *open_pos*."""
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _split_top_comma(args: str) -> list[str]:
    """Split *args* on top-level commas (ignoring nested parens)."""
    parts: list[str] = []
    depth, last = 0, 0
    for i, c in enumerate(args):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(args[last:i])
            last = i + 1
    parts.append(args[last:])
    return [p.strip() for p in parts]


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    """Each function's (name, body-including-braces, absolute char offset of the
    body's opening `{`).

    The brace offset — not the `function`-keyword line — anchors finding lines:
    ``_line_of(text, brace + body_offset)`` is exact even when the signature spans
    several lines, whereas adding ``body.count("\\n", ...)`` to the keyword line
    silently drops the newlines between the keyword and the `{`.
    """
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), text[brace:j + 1], brace))
    return out


def _tstores(body: str) -> list[tuple[str, str, int]]:
    """Every `tstore(slot, value)` in *body* as (slot, value, char-offset)."""
    out: list[tuple[str, str, int]] = []
    for m in _TSTORE_RE.finditer(body):
        paren = body.find("(", m.end() - 1)
        close = _match_paren(body, paren)
        args = _split_top_comma(body[paren + 1:close])
        if len(args) < 2:
            continue
        out.append((args[0], args[1], m.start()))
    return out


_CONTRACT_HEADER_RE = re.compile(r"\b(?:contract|library|interface)\s+\w+[^{;]*\{")


def _brace_end(text: str, brace: int) -> int:
    """Absolute offset of the ``}`` matching the ``{`` at *brace*."""
    depth, j = 0, brace
    while j < len(text):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _contract_clear_sets(text: str) -> list[tuple[int, int, set[str]]]:
    """``(start, end, cleared-slots)`` per top-level contract/library body.

    A ``tstore(slot, 0)`` only counts as an out-of-function reset within its OWN
    contract — a clear in a *different* contract in the same file must not
    suppress a genuine leak. (re-review of #1913)
    """
    spans: list[tuple[int, int, set[str]]] = []
    for m in _CONTRACT_HEADER_RE.finditer(text):
        brace = text.find("{", m.end() - 1)
        if brace == -1:
            continue
        end = _brace_end(text, brace)
        cleared = {
            re.sub(r"\s+", "", slot)
            for slot, value, _off in _tstores(text[brace:end + 1])
            if value == "0"
        }
        spans.append((brace, end, cleared))
    return spans


def find_transient_issues(sources: list[tuple[str, str]]) -> list[TransientIssue]:
    """Flag transient-storage (EIP-1153) not-cleared-on-exit / double-count shapes."""
    issues: list[TransientIssue] = []
    for path, text in sources:
        # Strip comments / string literals first so a `// tstore(slot, 0)` cannot
        # register a phantom clear (a false negative that suppresses a real leak)
        # and a `// tstore(slot, 1)` cannot register a phantom set (a false
        # positive). strip_noncode preserves every offset, so line math is intact.
        text = strip_noncode(text)
        if not _SCOPE_RE.search(text):
            continue

        # A `tstore(slot, 0)` in a sibling modifier / `_clearLock()` helper (not
        # scanned as a `function` body) resets the slot before the tx ends. Those
        # out-of-body clears are collected PER CONTRACT — a clear in a different
        # contract in the same file must not suppress a genuine leak. Functions
        # outside any detected contract fall back to the file-wide set.
        contract_spans = _contract_clear_sets(text)
        file_cleared: set[str] = {
            re.sub(r"\s+", "", slot)
            for slot, value, _off in _tstores(text)
            if value == "0"
        }

        def _cleared_for(
            off: int,
            contract_spans: list[tuple[int, int, set[str]]] = contract_spans,
            file_cleared: set[str] = file_cleared,
        ) -> set[str]:
            for start, end, cleared in contract_spans:
                if start <= off <= end:
                    return cleared
            return file_cleared

        for name, body, brace in _func_bodies(text):
            writes = _tstores(body)
            if not writes:
                continue

            # Group writes per slot: earliest non-zero "set" and any "clear".
            set_pos: dict[str, int] = {}
            clear_pos: dict[str, int] = {}
            for slot, value, off in writes:
                key = re.sub(r"\s+", "", slot)
                if value == "0":
                    clear_pos.setdefault(key, off)
                elif key not in set_pos:
                    set_pos[key] = off

            # Build set/clear/scope/early-return facts for this body; the rules
            # (_RULES) decide the leak shape. Extraction is unchanged, so a clear
            # in a sibling modifier/helper of the SAME contract still suppresses.
            scope_cleared = _cleared_for(brace)
            engine = Datalog().add_rules(_RULES)
            for key, spos in set_pos.items():
                is_auth = bool(_AUTH_NAME_RE.search(key) or _AUTH_NAME_RE.search(name))
                engine.add_fact("sets", (key,))
                if is_auth:
                    engine.add_fact("auth", (key,))
                if key in scope_cleared:
                    engine.add_fact("clears_scope", (key,))
                if key in clear_pos:
                    engine.add_fact("clears_body", (key,))
                    cpos = clear_pos[key]
                    if cpos > spos and _RETURN_RE.search(body[spos:cpos]):
                        engine.add_fact("early_return", (key,))
            model = engine.run()

            for key, spos in set_pos.items():
                line = _line_of(text, brace + spos)
                if model.contains("leak_approval", (key,)):
                    # Set but never cleared → survives to the end of the tx.
                    issues.append(TransientIssue(
                        "transient-approval-survives-tx", path, line,
                        f"tstore({key}, ...)",
                        f"{name} sets a transient approval/auth flag "
                        f"(tstore into {key}) but never zeroes it; EIP-1153 "
                        "transient state clears only at the *end* of the "
                        "transaction, so the authorization stays live for "
                        "every later call in the same tx (or a bundled "
                        "multicall) the design assumed isolated. Clear the "
                        "flag at the end of the operation that set it (13.14)"))
                elif model.contains("leak_not_cleared", (key,)):
                    issues.append(TransientIssue(
                        "transient-lock-not-cleared", path, line,
                        f"tstore({key}, ...)",
                        f"{name} sets a transient lock/flag (tstore into "
                        f"{key}) but no matching tstore({key}, 0) resets it on "
                        "exit; the guard persists for the rest of the "
                        "transaction, bricking later calls that check it or "
                        "leaving it bypassable within the tx. Reset the lock "
                        "on every exit path (13.13)"))
                elif model.contains("leak_partial_exit", (key,)):
                    # Set and cleared, but an early return between the two skips
                    # the reset → the lock leaks on that path.
                    issues.append(TransientIssue(
                        "transient-lock-cleared-on-partial-exit", path, line,
                        f"tstore({key}, ...)",
                        f"{name} resets its transient lock ({key}) only at the "
                        "end, but an early `return` sits between the set and the "
                        "reset, so an exit through that path leaves the lock set "
                        "for the rest of the transaction. Clear the lock on every "
                        "exit path (a try/finally-style reset), not just the "
                        "happy path (13.13)"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "transient-storage"
_META = {
    "transient-lock-not-cleared": ("high", "medium"),
    "transient-lock-cleared-on-partial-exit": ("high", "medium"),
    "transient-approval-survives-tx": ("high", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_transient_issues(sources):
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
        tool="transient-scan", command="audit-core transient-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
