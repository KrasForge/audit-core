"""Phase 3 - pause-coverage pass ("the pause misses a drain path").

A contract that ships an emergency pause is only as safe as the set of functions
that actually consult it. This pass flags a **permissionless, value-moving**
external/public function that omits the pause guard **in a contract that
pause-gates at least one other function** — i.e. the author's own convention is
"value paths are pausable" and this path was missed. When the emergency stop is
pulled during an incident, the un-gated ``withdraw`` / ``redeem`` / ``borrow``
stays live and the exploited path keeps draining.

Precision gates (any one missing → silent):

* the contract must show pause-gating intent — at least one function carries
  ``whenNotPaused`` or an inline ``require(!paused())`` — so a contract with no
  pause mechanism is never touched;
* the flagged function must be ``external`` / ``public`` and **not** ``view`` /
  ``pure``, and must move value (``transfer`` / ``safeTransfer(From)`` /
  ``call{value:}`` / ``mint`` / ``burn`` / ``sendValue``);
* it must be **permissionless** — an ``only*`` / role / owner-checked function is
  an admin path that is *meant* to run while paused (rescue, sweep), so
  access-controlled functions are excluded, as are the ``unpause`` / ``rescue`` /
  ``recover`` / ``emergency`` / initializer names;
* and it must itself lack ``whenNotPaused`` / an inline pause check.

Complements ``emergency_scan`` (which reasons about the pause *mechanism* —
missing unpause, unprotected pause) with per-function *coverage*. Source-level
pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.logic import Datalog

from ._solparse import strip_noncode

# Shape 1+2 decision: a permissionless external value path (over the resolved
# call chain) not gated by the pause convention the contract uses elsewhere,
# and not privileged/exempt. (#2003)
_RULES = """
unpausable(F) :- candidate(F), moves_value(F), not paused(F),
                 not privileged(F), not exempt(F).
"""

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
# Evidence of pause-gating: the modifier applied to a function, or an inline
# not-paused assertion.
_PAUSE_MOD_RE = re.compile(r"\bwhenNotPaused\b")
_PAUSE_BODY_RE = re.compile(
    r"require\s*\(\s*!\s*_?paused|!\s*paused\s*\(\)|paused\s*\(\)\s*==\s*false|"
    r"_requireNotPaused\s*\(")
# A value-moving statement.
_VALUE_MOVE_RE = re.compile(
    r"\.(?:safeTransferFrom|safeTransfer|transferFrom|transfer|sendValue)\s*\(|"
    r"\.call\s*\{[^}]*value\s*:|"
    r"\b(?:_mint|_burn|mint|burn)\s*\(")
# Privileged: an access-control modifier or an inline owner/role check. Such a
# function is an admin path meant to be usable while paused.
_AUTH_MOD_RE = re.compile(r"\bonly[A-Z]\w*|\brestricted\b|\brequiresAuth\b")
_AUTH_BODY_RE = re.compile(
    r"msg\.sender\s*==\s*(?:owner|admin|governance|_owner)|"
    r"_checkOwner\s*\(|_checkRole\s*\(|hasRole\s*\(|require\s*\(\s*hasRole")
# Names that are intentionally usable while paused (or are not value paths).
_EXEMPT_NAME_RE = re.compile(
    r"unpause|rescue|recover|sweep|emergency|skim|salvage|initialize|"
    r"__\w+_init", re.IGNORECASE)
_EXTERNAL_RE = re.compile(r"\b(?:external|public)\b")
_VIEW_RE = re.compile(r"\b(?:view|pure)\b")
# An intra-file call to a bare (non-method) identifier, e.g. an internal helper
# ``_withdraw(...)``. Method calls (``token.transfer(...)``) are excluded via the
# lookbehind so we only resolve delegation to functions defined in this source.
_CALL_RE = re.compile(r"(?<!\.)\b(\w+)\s*\(")


@dataclass(frozen=True)
class PauseCoverageIssue:
    """A permissionless value path a pausable contract does not pause."""

    shape: str      # unpausable-value-path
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
    mods: str
    body: str
    line: int


def _functions(text: str) -> list[_Func]:
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end() - 1)
        depth, j = 0, paren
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
            continue
        mods = text[j + 1:brace]
        depth, k = 0, brace
        while k < len(text):
            if text[k] == "{":
                depth += 1
            elif text[k] == "}":
                depth -= 1
                if depth == 0:
                    break
            k += 1
        funcs.append(_Func(m.group(1), mods, text[brace:k + 1],
                           text.count("\n", 0, m.start()) + 1))
    return funcs


def _is_paused_guarded(f: _Func) -> bool:
    return bool(_PAUSE_MOD_RE.search(f.mods) or _PAUSE_BODY_RE.search(f.body))


def _is_auth_guarded(f: _Func) -> bool:
    return bool(_AUTH_MOD_RE.search(f.mods) or _AUTH_BODY_RE.search(f.body))


def _call_chain(f: _Func, by_name: dict[str, list[_Func]]) -> list[_Func]:
    """``f`` plus every same-file function it transitively calls.

    Value moves, pause checks and access-control checks are frequently
    delegated to an internal helper (``withdraw`` -> ``_withdraw``); walking the
    intra-file call graph lets the per-function checks see through that
    delegation instead of inspecting only the immediate body. Cycles (mutual /
    self recursion) terminate via ``seen``, keyed by function name.
    """
    chain: list[_Func] = []
    seen: set[str] = {f.name}
    stack: list[_Func] = [f]
    while stack:
        g = stack.pop()
        chain.append(g)
        for name in _CALL_RE.findall(g.body):
            if name in seen:
                continue
            callees = by_name.get(name)
            if not callees:
                continue
            seen.add(name)
            stack.extend(callees)
    return chain


def _chain_moves_value(chain: list[_Func]) -> bool:
    return any(_VALUE_MOVE_RE.search(g.body) for g in chain)


def _chain_paused_guarded(chain: list[_Func]) -> bool:
    # Path-sensitive: the chain is pause-covered only when EVERY value-moving
    # function in it is itself guarded. A pause guard on a non-value helper must
    # not suppress an unguarded value-moving entrypoint. (re-review of #1878)
    return all(
        _PAUSE_MOD_RE.search(g.mods) or _PAUSE_BODY_RE.search(g.body)
        for g in chain if _VALUE_MOVE_RE.search(g.body))


def _chain_privileged(chain: list[_Func]) -> bool:
    # Privilege is a property of the *entrypoint*, not of every value-mover it
    # reaches: an ``onlyOwner`` external function that hands the transfer to an
    # unguarded internal helper is still an admin path, and callers cannot reach
    # the helper any other way. The old all()-over-value-movers shape looked
    # only at the helper — so it reported the very delegation case
    # ``_call_chain`` exists to see through as "permissionless". Keep the
    # all(...) fallback for the reverse shape (bare entrypoint, auth check
    # pushed down into the helper). (#2652)
    if chain and _is_auth_guarded(chain[0]):
        return True
    return all(
        _is_auth_guarded(g)
        for g in chain if _VALUE_MOVE_RE.search(g.body))


def unpausable_contracts(sources: list[tuple[str, str]]) -> list[str]:
    """The in-scope sources with **no pause mechanism at all**. (#3419)

    Out of this detector's scope by construction — it checks *consistency* with
    the author's own convention, and "you have no pause button" is a design
    opinion rather than an inconsistency. That gate is right and stays. What was
    wrong is that the gate short-circuited in silence: the artefact reported `0`
    for a target with no `Pausable`, no pause, no rescue, no sweep and no admin
    recovery of any kind, identically to a target that pauses everything it
    should. Read alongside 71 other detectors, `pause-coverage-scan: 0` is
    naturally read as "pause coverage is fine". It was the opposite: that target
    had five distinct permanent-lock paths and no mechanism to pause, rescue or
    recover from any of them, which is what turns each from an incident into an
    unrecoverable loss.
    """
    out: list[str] = []
    for entry in sources or ():
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            continue
        path, raw = entry
        if not isinstance(raw, str):
            continue
        text = strip_noncode(raw)
        funcs = _functions(text)
        if funcs and not any(_is_paused_guarded(f) for f in funcs):
            out.append(str(path))
    return out


def coverage_limitation(sources: list[tuple[str, str]]) -> str:
    """Why this detector said nothing about part of the target, or ``""``.

    The convention `taint_scan` already applies well ("an empty result is
    UNDECIDED, not clean") and `mythril_analysis` uses in its message ("This is
    UNKNOWN, not clean"). (#3419)
    """
    unpausable = unpausable_contracts(sources)
    if not unpausable:
        return ""
    total = len([
        e for e in (sources or ())
        if isinstance(e, (tuple, list)) and len(e) == 2 and isinstance(e[1], str)
    ])
    shown = ", ".join(unpausable[:8]) + (", …" if len(unpausable) > 8 else "")
    return (
        f"{len(unpausable)} of {total} in-scope contract(s) have no pause "
        f"mechanism, so pause-coverage consistency was not evaluated for them: "
        f"{shown}. This is UNKNOWN, not clean: a contract with no pause is out "
        f"of this detector's scope by construction. If the protocol has no "
        f"emergency stop and no recovery path at all, every permanent-lock bug "
        f"in it is unrecoverable rather than an incident"
    )


def coverage_limitation_for(repo: Path) -> str:
    """The optional per-detector hook both entrypoints call. (#3419)

    A detector whose precondition excludes part of the target implements this to
    say so; the CLI and MCP scan registrars stamp the result onto this
    producer's run, so the reason lands in the field every consumer already
    reads instead of dying in a log line.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return coverage_limitation(gather_sources(Path(repo)))


def find_pause_coverage_issues(
    sources: list[tuple[str, str]],
) -> list[PauseCoverageIssue]:
    """Flag permissionless value paths that a pausable contract fails to pause."""
    issues: list[PauseCoverageIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)
        funcs = _functions(text)
        # Gate: the contract must pause-gate at least one function, so we only
        # flag an *inconsistency* with the author's own convention. When it
        # short-circuits, `coverage_limitation` records it — see #3419.
        if not any(_is_paused_guarded(f) for f in funcs):
            continue
        # Resolve intra-file delegation so a value move / pause check / auth
        # check reached through an internal helper is attributed to its caller;
        # a bare ``withdraw()`` that hands the transfer to ``_withdraw()`` is
        # still a value path, and a helper that carries the pause/auth guard
        # still protects it.
        by_name: dict[str, list[_Func]] = {}
        for f in funcs:
            by_name.setdefault(f.name, []).append(f)
        engine = Datalog().add_rules(_RULES)
        fn_meta: dict[str, _Func] = {}
        for f in funcs:
            if not _EXTERNAL_RE.search(f.mods) or _VIEW_RE.search(f.mods):
                continue
            chain = _call_chain(f, by_name)
            key = f"{f.line}:{f.name}"
            engine.add_fact("candidate", (key,))
            if _chain_moves_value(chain):
                engine.add_fact("moves_value", (key,))
            if _chain_paused_guarded(chain):
                engine.add_fact("paused", (key,))
            if _chain_privileged(chain):
                engine.add_fact("privileged", (key,))
            if _EXEMPT_NAME_RE.search(f.name):
                engine.add_fact("exempt", (key,))
            fn_meta[key] = f
        model = engine.run()
        for key, f in fn_meta.items():
            if not model.contains("unpausable", (key,)):
                continue
            issues.append(PauseCoverageIssue(
                "unpausable-value-path", path, f.line, f"function {f.name}",
                f"function {f.name}(...) moves value and is permissionless, but "
                f"is not gated by the pause this contract uses elsewhere "
                f"(no whenNotPaused / require(!paused())); triggering the "
                f"emergency stop does not halt this path, so it keeps draining "
                f"during an incident. Add whenNotPaused (or exempt it "
                f"deliberately if it must stay live)"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "pause-coverage"


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_pause_coverage_issues(sources):
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity="medium", file=issue.file,
            line=issue.line, description=f"[{_TAG}] {issue.rationale}",
            confidence="low"))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None,
    findings: list[StaticAnalysisFinding],
    sources: list[tuple[str, str]] | None = None,
) -> dict:
    """Fold the findings in, carrying why the gate stayed shut where it did.

    *sources* is optional so the shared fold signature still works; without it
    the run records findings only, as before. (#3419)
    """
    limitation = coverage_limitation(sources or [])
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="pause-coverage-scan", command="audit-core pause-coverage-scan",
        pathFilters=[], findings=findings,
        coverageLimitation=limitation)))
    data["runs"] = runs
    return data
