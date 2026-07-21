"""Phase 3 - flash-loan & DEX pool callback authentication ("receiver-side").

A flash-loan lender or an AMM pool calls back into the *borrower / receiver*
contract mid-operation, handing it control with attacker-influenced arguments.
The receiver's callback is therefore a privileged entry point: the lender / pool
trusts whatever it does, and the receiver in turn must prove the caller really is
that lender / pool before acting on the callback data. Two receiver-side checks
are load-bearing and cheap to flag from source:

* **Caller authentication.** The callback must verify ``msg.sender`` is the
  expected lender / pool. A callback with no caller check at all is directly
  callable by anyone, who can forge every argument — draining the receiver's
  token approvals, minting against it, or paying out its balance. This is the
  receiver-side twin of the Uniswap-V4 ``unlockCallback`` check (``hook_scan``),
  for the far more common ERC-3156 / Aave / Balancer / Morpho flash-loan
  callbacks and the Uniswap-V2 / V3 swap / mint / flash callbacks.
* **Initiator binding (flash loans).** ERC-3156 ``onFlashLoan`` and Aave
  ``executeOperation`` carry an ``initiator`` argument. Even when the caller is
  the real lender, a third party can start a flash loan naming the victim as the
  receiver; the victim's callback then runs with attacker-chosen ``data``. The
  callback must require ``initiator == address(this)`` (or an allow-listed
  initiator), or the loan is attacker-initiatable.

The class is behind real losses — unprotected flash-loan callbacks and pool
callbacks that let a direct caller move the receiver's funds.

Source-level, folds into triage. **Fingerprint-gated**: a file is inspected only
when it *defines* one of the distinctive callback functions by name, so ordinary
contracts never trip it. A callback is flagged only when it (1) is one of the
known callback entry points and (2) its body carries no caller guard — a
``msg.sender`` comparison, a caller-authority modifier, or the Uniswap-V3
periphery ``CallbackValidation.verifyCallback`` helper (which does the
``msg.sender == pool`` check internally). Flash-loan callbacks that pass (2) but
never bind the ``initiator`` get the lower-severity initiator finding instead.

A caller check delegated to a helper or custom modifier is resolved: the
callback's applied-modifier and called-helper bodies are inlined (they run in
the same ``msg.sender`` context) before the guard regexes run, so
``_checkCaller();`` or an ``onlyTrustedSource`` modifier whose body compares
``msg.sender`` no longer reads as unguarded. Resolution is **scoped to the
callback's own contract** — its own members, the members it *inherits* from its
same-file base contracts (parsed from the ``is Base1, Base2`` clause), and
ambient library / file-level free functions, which also run in the caller's
``msg.sender`` context. A same-named helper or modifier defined in an *unrelated*
contract in the same file (not a base the callback's contract inherits) is not
credited, so a guard never crosses a non-inheritance contract boundary.

A guard reached only through a ``this.foo()`` self-call is **not** credited: the
self-call runs with ``msg.sender == address(this)``, so such a check does not
authenticate the original caller — the callback reads as unguarded (correctly).

Known v1 blind spots (documented, not bugs): a guard delegated to a helper or
library defined in an **imported** file whose source is not in the analysed set
(a helper / modifier in the callback's *own* contract or in a **same-file base
contract** it inherits, and a library or file-level free function anywhere in the
same file, are inlined; a guard inherited from a base contract whose source is in
an imported, unanalysed file is not; the named ``CallbackValidation`` periphery
helper is special-cased); and the *semantic* correctness of a guard —
that it checks against the **right** pool / lender address, not merely *some*
address, and with the right comparator — stays manual review.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from audit_core.logic import Datalog
from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
# Every function/modifier definition — for resolving a guard that is delegated
# to a referenced modifier or internal helper rather than written inline.
_DEF_RE = re.compile(r"\b(?:function|modifier)\s+(\w+)\b")
_WORD_RE = re.compile(r"\b(\w+)\b")
_CALL_TOK_RE = re.compile(r"\b(\w+)\s*\(")
# A ``this.`` immediately before a call — an external self-call. It runs in a
# fresh message context where ``msg.sender`` becomes ``address(this)``, so a
# caller check reached only through it does not authenticate the callback's
# original caller and must not be inlined as a guard.
_THIS_PREFIX_RE = re.compile(r"\bthis\s*\.\s*$")
# A contract-like construct header. Guard resolution is scoped to the construct
# that *contains* a callback (so a same-named helper / modifier in an *unrelated*
# contract in the same file is never credited to it); ``library`` bodies and
# file-level free functions stay ambient — they run in the caller's
# ``msg.sender`` context, so their guard is real from any contract. The name is
# captured so a contract's ``is Base1, Base2`` clause can be resolved to its
# same-file base contracts, whose inherited members *are* credited.
_SCOPE_RE = re.compile(
    r"\b(?:abstract\s+)?(contract|library|interface)\s+(\w+)")
# Base-contract identifiers in an ``is Base1, Base2(arg)`` inheritance clause.
_IS_KW_RE = re.compile(r"\bis\b")
_IDENT_RE = re.compile(r"[A-Za-z_$]\w*")

# Flash-loan receiver callbacks that carry an ``initiator`` the receiver must
# bind to itself (ERC-3156 onFlashLoan, Aave executeOperation).
_FLASHLOAN_INITIATOR_CBS = frozenset({"onFlashLoan", "executeOperation"})
# Flash-loan receiver callbacks with no initiator argument (Balancer / Morpho
# and the Uniswap-V3 flash callback); caller authentication is the whole defence.
_FLASHLOAN_PLAIN_CBS = frozenset({
    "receiveFlashLoan", "onMorphoFlashLoan", "uniswapV3FlashCallback",
    "pancakeV3FlashCallback", "algebraFlashCallback",
})
# AMM swap / mint callbacks the pool invokes; the receiver must verify the caller
# is the canonical pool (usually a factory-derived address / verifyCallback).
_DEX_CBS = frozenset({
    "uniswapV3SwapCallback", "uniswapV3MintCallback",
    "pancakeV3SwapCallback", "pancakeV3MintCallback",
    "algebraSwapCallback", "algebraMintCallback",
    "uniswapV2Call", "pancakeCall",
})
_ALL_CBS = _FLASHLOAN_INITIATOR_CBS | _FLASHLOAN_PLAIN_CBS | _DEX_CBS
# Fingerprint gate: the file must *define* one of the callbacks by name.
_CALLBACK_RE = re.compile(
    r"\bfunction\s+(?:" + "|".join(sorted(_ALL_CBS)) + r")\s*\(")

# A caller guard inside a callback body / signature: a ``msg.sender`` comparison,
# a require/if on ``msg.sender``, the Uniswap-V3 periphery CallbackValidation
# helper (its verifyCallback does ``msg.sender == pool`` internally), or a
# caller-authority modifier (onlyPool / onlyVault / onlyBalancerVault / ...).
_CALLER_GUARD_RE = re.compile(
    r"msg\.sender\s*(?:==|!=)"
    r"|(?:==|!=)\s*msg\.sender"
    r"|require\s*\(\s*msg\.sender"
    r"|if\s*\(\s*msg\.sender"
    r"|verifyCallback|CallbackValidation"
    r"|only[A-Za-z]*(?:Pool|Vault|Lender|Pair|Manager|Factory|Morpho|Aave|"
    r"Balancer|Trusted)\w*")
# The initiator is bound to this contract (or an allow-listed initiator): a
# comparison involving ``initiator``, a require/if referencing it, or its use as
# an allow-list mapping key.
_INITIATOR_GUARD_RE = re.compile(
    r"\binitiator\b[^;{}]*(?:==|!=)"
    r"|(?:==|!=)[^;{}]*\binitiator\b"
    r"|require\s*\([^;]*\binitiator\b"
    r"|if\s*\([^;{}]*\binitiator\b"
    r"|\[\s*initiator\s*\]")


@dataclass(frozen=True)
class CallbackAuthIssue:
    """A pool / lender callback that does not authenticate its caller."""

    shape: str      # unauthenticated-callback | unverified-flashloan-initiator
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


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    """Yield ``(name, signature+body, line)`` for every function with a body.

    The returned text spans ``function`` .. the closing ``}`` so it carries both
    the modifier list (in the signature) and the body — a caller guard may live
    in either. Interface / abstract declarations (a ``;`` before any ``{``) are
    skipped. Mirrors ``hook_scan._func_bodies``.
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
        out.append((m.group(1), text[m.start():j + 1], _line_of(text, m.start())))
    return out


def _all_defs(text: str) -> dict[str, str]:
    """``name -> body`` (outer braces stripped) for every function / modifier.

    A caller guard is frequently delegated to a referenced construct — a custom
    modifier (``onlyTrustedSource``) or an internal helper (``_checkCaller()``)
    — rather than written inline in the callback. Both run in the callback's
    ``msg.sender`` context, so a ``msg.sender`` check in their body genuinely
    authenticates the callback. Duplicate names (overloads) concatenate so no
    body is lost.
    """
    defs: dict[str, str] = {}
    for m in _DEF_RE.finditer(text):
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
        defs[m.group(1)] = defs.get(m.group(1), "") + " " + text[brace + 1:j]
    return defs


def _strip_parens(s: str) -> str:
    """Drop every parenthesised group (constructor-argument lists in an
    inheritance clause) so their identifiers aren't mistaken for base names and
    their commas don't split the base list."""
    out: list[str] = []
    depth = 0
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth > 0:
                depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def _parse_bases(header: str) -> list[str]:
    """Base-contract names from a contract header's ``is Base1, Base2(arg)``
    clause. *header* is the text between the contract name and its opening brace;
    an empty list means no inheritance clause.
    """
    m = _IS_KW_RE.search(header)
    if not m:
        return []
    bases: list[str] = []
    for part in _strip_parens(header[m.end():]).split(","):
        ids = _IDENT_RE.findall(part)
        if ids:
            bases.append(ids[0])
    return bases


def _scope_spans(text: str) -> list[tuple[str, str, list[str], int, int]]:
    """``(kind, name, bases, body_start, body_end)`` for each top-level contract /
    library / interface, where ``body_start`` is the offset just after the opening
    ``{``, ``body_end`` the offset of the matching ``}``, and ``bases`` the names
    in the header's ``is ...`` inheritance clause (empty for library / interface
    or a contract with no bases).

    Guard resolution is scoped per contract using these spans so a helper /
    modifier of the same name in an *unrelated* contract is not cross-credited;
    the ``bases`` let a contract still pull in members it *inherits* from a
    same-file base contract. Constructs do not nest in Solidity, so a header whose
    start falls inside an already-captured body is a stray keyword and is skipped;
    an unbalanced body (truncated source) is dropped and left to the whole-file
    fallback.
    """
    spans: list[tuple[str, str, list[str], int, int]] = []
    last_end = 0
    for m in _SCOPE_RE.finditer(text):
        if m.start() < last_end:
            continue
        brace = text.find("{", m.end())
        if brace == -1:
            continue
        bases = _parse_bases(text[m.end():brace]) if m.group(1) == "contract" else []
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth != 0:
            continue
        spans.append((m.group(1), m.group(2), bases, brace + 1, j))
        last_end = j + 1
    return spans


def _ambient_defs(
    text: str, spans: list[tuple[str, str, list[str], int, int]],
) -> dict[str, str]:
    """``name -> body`` for the *ambient* scope: library definitions plus
    file-level free functions, both of which run in the caller's ``msg.sender``
    context and so may legitimately hold a callback's guard from any contract.

    Every non-``library`` construct body is blanked to spaces (newlines kept, so
    offsets are preserved) before the definitions are collected, which drops
    contract / interface members — those are resolved per contract instead.
    """
    masked = list(text)
    for kind, _name, _bases, start, end in spans:
        if kind == "library":
            continue
        for i in range(start, end):
            if masked[i] != "\n":
                masked[i] = " "
    return _all_defs("".join(masked))


def _inherited_defs(
    name: str, base_map: dict[str, list[str]], own_defs: dict[str, dict[str, str]],
) -> dict[str, str]:
    """``name -> body`` for a contract's own members merged with those it inherits
    from its transitive **same-file** base contracts, so a guard delegated to an
    inherited modifier / helper is inlined. Bases outside the analysed file (not
    in ``own_defs``) are skipped — a documented blind spot. A derived contract's
    own definition overrides a same-named base member (Solidity override
    semantics), so the empty override of a guarded base helper reads as unguarded.
    """
    seen: set[str] = set()
    order: list[str] = []
    stack = [name]
    while stack:
        n = stack.pop()
        if n in seen or n not in own_defs:
            continue
        seen.add(n)
        order.append(n)
        stack.extend(base_map.get(n, ()))
    merged: dict[str, str] = {}
    # Merge bases first, the contract itself last, so own defs win on collision.
    for n in reversed(order):
        merged.update(own_defs[n])
    return merged


def _local_calls(text: str, defs: dict[str, str]) -> list[str]:
    """Names of local functions called in *text*, excluding ``this.foo()``.

    A bare internal call (``_checkCaller()``) and a library/modifier call
    preserve the callback's ``msg.sender``, so a guard in them is real; a
    ``this.``-prefixed self-call does not (see ``_THIS_PREFIX_RE``) and is left
    out so its guard is not credited to the callback.
    """
    out: list[str] = []
    for m in _CALL_TOK_RE.finditer(text):
        if m.group(1) in defs and not _THIS_PREFIX_RE.search(text[:m.start()]):
            out.append(m.group(1))
    return out


def _guard_text(combined: str, defs: dict[str, str]) -> str:
    """The callback text plus the bodies of the modifiers it applies and the
    local helpers it calls (resolved transitively), so a delegated caller /
    initiator guard is visible to the same regexes as an inline one.

    Modifiers are collected from the signature (applied by name), helper calls
    from the body and from each expanded body — but a ``this.foo()`` self-call
    is excluded, since it does not preserve ``msg.sender``. Each referenced name
    is inlined at most once, which bounds recursion / cycles.
    """
    brace = combined.find("{")
    sig = combined[:brace] if brace != -1 else combined
    body = combined[brace + 1:] if brace != -1 else ""
    frontier = [t for t in _WORD_RE.findall(sig) if t in defs]
    frontier += _local_calls(body, defs)
    seen: set[str] = set()
    parts = [combined]
    while frontier:
        name = frontier.pop()
        if name in seen:
            continue
        seen.add(name)
        b = defs[name]
        parts.append(b)
        frontier += [t for t in _local_calls(b, defs) if t not in seen]
    return "\n".join(parts)


_FLASHLOAN_RATIONALE = (
    "{name} is a flash-loan callback that never verifies msg.sender is the "
    "lender/pool (no msg.sender comparison, caller-authority modifier or "
    "verifyCallback); anyone can call it directly with forged arguments and "
    "drive the contract's approvals/balances")
_DEX_RATIONALE = (
    "{name} is an AMM pool callback that never verifies msg.sender is the "
    "canonical pool (no msg.sender comparison, factory check or verifyCallback); "
    "a direct caller can forge the callback and move the contract's funds")
_INITIATOR_RATIONALE = (
    "{name} verifies the caller but never binds initiator to address(this); a "
    "third party can start a flash loan naming this contract as receiver, so the "
    "callback runs on attacker-chosen data — require initiator == address(this)")


# Shape-1 decision (negation-as-failure) over the inheritance-resolved guard
# text: a known callback with no caller guard is unauthenticated; a flash-loan
# callback that has a caller guard but no initiator guard is unverified. The
# guard text is resolved (modifier/helper/inheritance inlining) below. (#2002)
_RULES = """
unauth_callback(CB)       :- callback(CB), not caller_guard(CB).
unverified_initiator(CB)  :- callback(CB), caller_guard(CB), initiator_cb(CB),
                             not initiator_guard(CB).
"""


def find_callback_auth_issues(
    sources: list[tuple[str, str]],
) -> list[CallbackAuthIssue]:
    """Flag pool / lender callbacks that skip caller (or initiator) authentication."""
    issues: list[CallbackAuthIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        if not _CALLBACK_RE.search(text):
            continue
        spans = _scope_spans(text)
        # Each contract is scanned as its own scope: a callback resolves a
        # delegated guard against its own members, the members it *inherits* from
        # its same-file base contracts, and the ambient (library / free-function)
        # defs — so a same-named helper in an *unrelated* contract cannot be
        # cross-credited, while an inherited modifier / helper still is. If no
        # contract header parses (unusual / truncated source), fall back to the
        # whole file as one scope with file-wide defs.
        contracts = [(name, bases, s, e)
                     for kind, name, bases, s, e in spans if kind == "contract"]
        regions: list[tuple[str | None, int, int]]
        if contracts:
            ambient = _ambient_defs(text, spans)
            base_map = {name: bases for name, bases, _s, _e in contracts}
            own_defs = {name: _all_defs(text[s:e])
                        for name, _bases, s, e in contracts}
            regions = [(name, s, e) for name, _bases, s, e in contracts]
        else:
            ambient = {}
            base_map = {}
            own_defs = {}
            regions = [(None, 0, len(text))]
        for cname, body_start, body_end in regions:
            region = text[body_start:body_end]
            local = (_inherited_defs(cname, base_map, own_defs)
                     if cname is not None else _all_defs(region))
            defs = {**ambient, **local}
            base_line = _line_of(text, body_start)
            # Resolve each callback's guard text, record facts, let the rules
            # decide the shape. Guard resolution (inlining) is unchanged.
            engine = Datalog().add_rules(_RULES)
            cb_meta: dict[str, tuple[str, int]] = {}
            for name, body, local_line in _func_bodies(region):
                if name not in _ALL_CBS:
                    continue
                line = base_line + local_line - 1  # region offset -> file line
                # Inline the applied modifiers' and called helpers' bodies so a
                # delegated guard reads the same as an inline one.
                guarded = _guard_text(body, defs)
                cb = f"{line}:{name}"
                engine.add_fact("callback", (cb,))
                if _CALLER_GUARD_RE.search(guarded):
                    engine.add_fact("caller_guard", (cb,))
                if name in _FLASHLOAN_INITIATOR_CBS:
                    engine.add_fact("initiator_cb", (cb,))
                if _INITIATOR_GUARD_RE.search(guarded):
                    engine.add_fact("initiator_guard", (cb,))
                cb_meta[cb] = (name, line)
            model = engine.run()
            for cb, (name, line) in cb_meta.items():
                if model.contains("unauth_callback", (cb,)):
                    rationale = (
                        _DEX_RATIONALE if name in _DEX_CBS else _FLASHLOAN_RATIONALE
                    ).format(name=name)
                    issues.append(CallbackAuthIssue(
                        "unauthenticated-callback", path, line,
                        f"function {name}", rationale))
                elif model.contains("unverified_initiator", (cb,)):
                    issues.append(CallbackAuthIssue(
                        "unverified-flashloan-initiator", path, line,
                        f"function {name}", _INITIATOR_RATIONALE.format(name=name)))
    return issues


# -- static-analysis output --------------------------------------------------

_TAG = "callback-auth"
_META = {
    "unauthenticated-callback": ("high", "medium"),
    "unverified-flashloan-initiator": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_callback_auth_issues(sources):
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
        tool="callback-auth-scan", command="audit-core callback-auth-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
