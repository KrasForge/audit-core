"""Phase 3 - spoofable (on-chain-computed) slippage-bound pass.

``mev_scan`` flags a swap whose slippage / minimum-out bound is a literal ``0``
(the trade accepts any output). The far more common — and more insidious — shape
is a *non-zero* bound that is **computed in the same transaction from a
manipulable on-chain source**::

    uint256 minOut = router.getAmountsOut(amtIn, path)[1];   // spot quote
    router.swapExactTokensForTokens(amtIn, minOut, path, to, deadline);

The protection is illusory: an attacker's sandwich moves the pool and the
in-transaction quote *together*, so ``minOut`` tracks the manipulated price and
the trade still clears at the attacker's price. The same holds for a bound taken
from ``pool.slot0()``, a Uniswap V3 quoter, or an ERC-4626
``previewRedeem`` / ``convertToAssets`` read (donation-inflatable). A bound
derived from a **user parameter** (the caller sets the floor off-chain) or from
an **oracle / TWAP** read (Chainlink ``latestRoundData``, Uniswap ``observe``)
is the correct pattern and is deliberately NOT flagged.

Source-level pass, folds into triage. It is strictly *sink-anchored*: only the
minimum-out argument of a known swap sink (or a named ``amountOutMinimum:``
struct field) is inspected, resolved through at most one local assignment in the
enclosing function — so an ERC-4626 vault that merely *defines* ``previewRedeem``
does not trip it, only a swap that *uses* such a read as its bound. The one-hop
resolver recognises both a scalar ``minOut = spotRead();`` and a tuple
destructuring ``(uint256 amountOut,,,) = quoter.quoteExactInputSingle(p)`` /
``(uint160 sqrtPriceX96,,,,,,) = pool.slot0()`` / ``(uint112 r0, uint112 r1,) =
pair.getReserves()`` — the idiomatic V3/V2 spot reads return tuples, so the
destructured name inherits the same spot classification when used directly as
the bound. A bound *computed by arithmetic* from a destructured spot local
(``minOut = amountIn * r1 / r0``) is resolved through a second hop — each local
the bound reads is itself checked for a spot read — so the arithmetic-over-
reserves shape is caught while an oracle-anchored ``minOut = amountIn *
uint256(px) / 1e8`` stays quiet. A bound produced by a **local** helper
(``minOut = _quote(...)``) is resolved by classifying that helper's body, so a
helper that reads a spot source is caught and one that reads an oracle stays
quiet. Resolution is transitive up to a small hop bound — through chained local
assignments (``a = reserve; b = a; minOut = f(b)``) and forwarding helpers
(``_quote`` -> ``_inner`` -> ``slot0()``). The remaining blind spot is a spot
read in an **imported** file whose source is not in the analysed set (a helper
or library defined in the same file *is* resolved) — an inherent limit of
single-file analysis, not a resolution-depth gap.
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

# Built on mev_scan's swap-site model: the swap-name matcher, the paren/arg
# splitters, and the router-name -> minimum-out arg-index map are shared so the
# two passes agree on what a "swap sink" is and where its bound sits.
from .mev_scan import (
    _MIN_OUT_ARG_INDEX,
    _SWAP_RE,
    _match_paren,
    _split_top_level,
)

# Named minimum-out struct fields (Uniswap V3 ExactInput/OutputParams, 1inch,
# custom routers). Unlike mev_scan's ``: 0`` matcher this captures the field
# VALUE so it can be classified.
_MIN_OUT_FIELD_RE = re.compile(
    r"\b(amountOutMinimum|amountOutMin|minAmountOut|minReturn|"
    r"minReturnAmount|minOut|minTokensOut)\s*:\s*([^,)}\n]+)")

# In-transaction spot / preview reads: current-state prices that a sandwich
# moves within the same block. Matched as calls (``name(``) so a same-named
# variable is not mistaken for the read.
_SPOT_RE = re.compile(
    r"\b(?:getAmountsOut|getAmountOut|getAmountsIn|getReserves|slot0|"
    r"previewRedeem|previewMint|previewWithdraw|previewDeposit|"
    r"convertToAssets|convertToShares|quoteExactInputSingle|quoteExactInput|"
    r"quoteExactOutputSingle|quoteExactOutput|getSpotPrice|spotPrice)\s*\(")

# Oracle / TWAP reads: a bound anchored to one of these is the *correct* pattern
# (an off-pool reference price), so an expression that reads one is never
# flagged even if it also touches a spot source.
_ORACLE_RE = re.compile(
    r"\b(?:latestRoundData|latestAnswer|getRoundData|consult|observe|"
    r"getTwap|getTWAP|latestPrice)\s*\(")

# Leading identifier of a bound expression, e.g. ``minOut`` from ``minOut`` or
# ``amounts`` from ``amounts[1]`` — the handle we try to resolve to a local
# assignment.
_IDENT_RE = re.compile(r"^([A-Za-z_$][A-Za-z0-9_$]*)")

# Every identifier occurring in an expression — used for the second resolution
# hop (a bound computed by arithmetic over locals, each of which may itself be a
# spot read). Type-cast / keyword tokens (``uint256``) simply resolve to nothing.
_ANY_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")

# Tuple-destructuring binding: ``( <lhs> ) = <rhs>;`` where <lhs> holds no
# parens / ``=`` / ``;`` (so ``require(x == y)`` and a plain grouped call can't
# match, and the outer group never swallows the RHS call's own parens). The
# idiomatic V3/V2 spot reads return tuples, so this is how ``amountOut`` /
# ``sqrtPriceX96`` / a reserve actually gets bound at the call site. Nested
# tuples (``(a, (b, c)) = ...``) are a rarer, still-uncovered shape.
_TUPLE_ASSIGN_RE = re.compile(r"\(([^()=;]*)\)\s*=(?!=)\s*([^;]+);")


def _tuple_elem_name(elem: str) -> str:
    """Trailing declared identifier of one tuple-destructuring element.

    ``uint256 amountOut`` -> ``amountOut``; ``uint256[] memory a`` -> ``a``;
    a bare ``amountOut`` -> ``amountOut``; an empty ``,,`` gap -> ``""``.
    """
    toks = elem.split()
    return toks[-1] if toks else ""


def _field_value(text: str, start: int) -> str:
    """Value of a ``field:`` struct entry beginning at offset *start*.

    ``_MIN_OUT_FIELD_RE``'s value group (``[^,)}\\n]+``) stops at the first
    ``)``/``,``, so a value that nests them — ``amountOutMinimum: max(1,
    quoter.quoteExactInputSingle(qp))`` — is truncated to ``max(1`` and its spot
    read is lost. This scan is paren/bracket-aware: it consumes balanced
    ``()``/``[]``/``{}`` and only ends at a **top-level** ``,``, ``)``, ``}`` or
    newline, so the whole field value (including a spot read past an inner comma)
    is returned. For a flat value it matches the regex exactly.
    """
    depth, j, n = 0, start, len(text)
    while j < n:
        c = text[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and c in ",\n":
            break
        j += 1
    return text[start:j]


@dataclass(frozen=True)
class SlippageIssue:
    """A swap whose minimum-out bound is derived from a manipulable spot read."""

    shape: str      # spoofable-slippage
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


def _spot_derived(expr: str) -> bool:
    """True when *expr* reads an in-tx spot/preview source and no oracle/TWAP."""
    return bool(_SPOT_RE.search(expr)) and not _ORACLE_RE.search(expr)


def _resolve_local(ident: str, text: str, lo: int, hi: int) -> str | None:
    """RHS of the last binding of ``ident`` in ``text[lo:hi]``.

    Recognises a scalar ``ident = RHS;`` assignment and a tuple destructuring
    ``(..., ident, ...) = RHS;`` (the common shape for the tuple-returning spot
    reads: ``(uint256 amountOut,,,) = quoter.quoteExactInputSingle(p)``,
    ``(uint160 sqrtPriceX96,,,,,,) = pool.slot0()``); the destructured name
    binds to the call's return, so the same spot-read classification applies to
    the RHS. ``=(?!=)`` with a preceding-operator-free identifier keeps this to
    real bindings — ``==`` / ``>=`` / ``+=`` and a ``require(ident > 0)`` are not
    assignments and must not be treated as the variable's definition. When both
    forms bind the name, the last one by position wins.
    """
    rhs: str | None = None
    best = -1
    scalar = re.compile(r"\b" + re.escape(ident) + r"\s*=(?!=)\s*([^;]+);")
    for m in scalar.finditer(text, lo, hi):
        if m.start() > best:
            best, rhs = m.start(), m.group(1)
    for m in _TUPLE_ASSIGN_RE.finditer(text, lo, hi):
        if m.start() > best and ident in (
            _tuple_elem_name(e) for e in m.group(1).split(",")
        ):
            best, rhs = m.start(), m.group(2)
    return rhs


def _local_func_bodies(text: str) -> dict[str, str]:
    """``name -> body`` (outer braces stripped) for every function in *text*.

    Used to resolve a bound produced by a **local** helper
    (``minOut = _quote(...)``): if the helper reads an in-tx spot source, the
    value it returns is spot-derived even though the call site names neither a
    spot function nor a spot local. Interface/abstract declarations (``;`` before
    any ``{``) are skipped.
    """
    out: dict[str, str] = {}
    for m in re.finditer(r"\bfunction\s+(\w+)\s*\(", text):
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
        out.setdefault(m.group(1), text[brace + 1:j])
    return out


# Bound on transitive resolution — through forwarding helpers and chained local
# assignments. Realistic min-out code is a short chain; the bound also stops
# runaway recursion on cyclic helpers / self-referential assignments.
_MAX_HOPS = 4


def _calls_spot_helper(expr: str, funcs: dict[str, str], depth: int = 0) -> bool:
    """True when *expr* calls a local function that (transitively) reads a spot.

    Only bare local calls (``_quote(...)``) are resolved; a member call
    (``vault.previewRedeem(...)``) is left to the spot-name classifier, and a
    ``this.foo()`` self-call is a member call too. A helper that merely forwards
    to another local helper (``_quote`` -> ``_inner`` -> ``slot0()``) is followed
    up to ``_MAX_HOPS`` deep; a helper that reads an oracle/TWAP stays quiet
    (same spot-vs-oracle rule).
    """
    if depth >= _MAX_HOPS:
        return False
    for m in re.finditer(r"\b(\w+)\s*\(", expr):
        if m.start() > 0 and expr[m.start() - 1] == ".":
            continue  # member / this. call, not a local helper
        body = funcs.get(m.group(1))
        if body is None:
            continue
        if _spot_derived(body) or _calls_spot_helper(body, funcs, depth + 1):
            return True
    return False


def _rhs_is_spot(
    rhs: str, text: str, lo: int, hi: int, funcs: dict[str, str],
    depth: int, seen: dict[str, int],
) -> bool:
    """Is *rhs* (transitively, bounded) derived from an in-tx spot read?

    Resolves a spot read reached through chained local assignments
    (``a = reserve; b = a; minOut = amountIn * b``) and forwarding helpers, up
    to ``_MAX_HOPS`` hops. Each step reuses the spot-vs-oracle rule, so an
    oracle-anchored chain resolves to a non-spot source and stays quiet.

    ``seen`` maps a local to the shallowest depth it has been explored at. It
    used to be a plain ``set`` iterated in hash order, which made the pass
    order-dependent in two ways: the walk visited a bound's identifiers in a
    hash-randomised order, and a branch that ran out of hop budget still marked
    every local it touched as visited — so a *shorter* path to the same spot
    read was skipped. The same file then flagged a spoofable bound on one
    process and stayed silent on the next (a missed sandwich bug, not a false
    alarm). Identifiers are now walked in source order and a local is
    re-explored whenever it is reached with more budget left. (#2633)
    """
    if _spot_derived(rhs) or ("(" in rhs and _calls_spot_helper(rhs, funcs)):
        return True
    if depth >= _MAX_HOPS:
        return False
    # ``dict.fromkeys`` dedupes while preserving source order (``set`` did not).
    for ident in dict.fromkeys(_ANY_IDENT_RE.findall(rhs)):
        if ident in seen and seen[ident] <= depth:
            continue  # already explored with at least this much budget left
        seen[ident] = depth
        inner = _resolve_local(ident, text, lo, hi)
        if inner is not None and _rhs_is_spot(
            inner, text, lo, hi, funcs, depth + 1, seen
        ):
            return True
    return False


def _bound_is_spoofable(
    expr: str, text: str, lo: int, hi: int, funcs: dict[str, str],
) -> bool:
    """Is the minimum-out *expr* (at a swap sink) a manipulable spot bound?

    A literal ``0`` (mev_scan's ``missing-slippage``) and a bound with no spot
    read — a user parameter, a stored config, an oracle-anchored value — return
    ``False``. An inline spot read, a local variable that resolves to a
    spot-derived assignment in ``[lo, hi)``, or a call to a local helper that
    reads a spot source, returns ``True``. An inline *arithmetic* bound with no
    call (``amtIn * r1 / r0`` used directly at the sink) is resolved the same
    way the named-local ``minOut = amtIn * r1 / r0`` form is — each identifier
    it reads is checked for a spot source.
    """
    expr = expr.strip()
    if not expr or expr == "0":
        return False
    if "(" in expr and (_spot_derived(expr) or _calls_spot_helper(expr, funcs)):
        return True  # inline spot read, or a local spot-reading helper, in the bound
    m = _IDENT_RE.match(expr)
    if m and m.group(0) == expr.split("[")[0].split(".")[0]:
        rhs = _resolve_local(m.group(1), text, lo, hi)
        if rhs is None:
            return False
        # Resolve the bound transitively: a spot read reached through chained
        # locals (``(uint112 r0, uint112 r1,) = pair.getReserves(); a = r1;
        # minOut = amountIn * a / r0``) or a forwarding helper. Oracle-anchored
        # chains resolve to a non-spot source and stay quiet.
        # The handle itself is pinned at depth 0 so a self-referential binding
        # (``minOut = minOut + 1``) is never re-entered. (#2633)
        return _rhs_is_spot(rhs, text, lo, hi, funcs, 1, {m.group(1): 0})
    # Inline arithmetic bound: not a call and not a plain handle, so neither
    # branch above resolves it — ``swapExactTokensForTokens(amtIn, amtIn * r1 /
    # r0, ...)`` with ``(uint112 r0, uint112 r1,) = pair.getReserves()`` sits
    # directly at the sink. It is spot-derived exactly as the named-local
    # ``minOut = amtIn * r1 / r0`` form is, so run each identifier it reads
    # through the same one-hop resolver (an oracle-anchored arithmetic bound
    # resolves to a non-spot source and stays quiet).
    # Resolve the bound expression with the paren-tolerant resolver even when it
    # contains a cast/call (`uint256(reserveIn) * ...`): the `if "(" not in expr`
    # guard previously dropped every inline arithmetic min-out bound that used a
    # cast, letting a spoofable spot-derived bound pass unflagged. (re-review)
    return _rhs_is_spot(expr, text, lo, hi, funcs, 0, {})


_POS_RATIONALE = (
    "{name} derives its minimum-out bound from an in-transaction spot/preview "
    "read; a sandwich moves that quote with the pool, so the bound tracks the "
    "manipulated price and provides no real slippage protection (use a caller "
    "parameter or an oracle/TWAP reference)")
_FIELD_RATIONALE = (
    "{field} is set from an in-transaction spot/preview read; a sandwich moves "
    "that quote with the pool, so the bound provides no real slippage "
    "protection (use a caller parameter or an oracle/TWAP reference)")


# Shape 3: a swap sink whose minimum-out bound is spot-tainted is flagged. The
# backward taint (_bound_is_spoofable, recursively through spot-reading helpers)
# supplies the spot_bound fact; the rule performs the sink×taint join. (#2008)
_RULES = "flagged(S) :- swap_sink(S), spot_bound(S).\n"


def find_slippage_issues(sources: list[tuple[str, str]]) -> list[SlippageIssue]:
    """Flag swap sinks whose minimum-out bound is a manipulable spot read."""
    issues: list[SlippageIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments + strings; offsets preserved
        seen: set[tuple[int, str]] = set()
        funcs = _local_func_bodies(text)  # for local spot-reading-helper bounds
        engine = Datalog().add_rules(_RULES)
        pending: list[tuple[str, int, str, str]] = []

        # Positional swap sinks (Uniswap V2-style routers with a mapped index).
        for m in _SWAP_RE.finditer(text):
            pre = text[max(0, m.start() - 12):m.start()]
            if "function" in pre:
                continue  # a swap-like function *definition*, not a call
            name = m.group(1)
            idxs = _MIN_OUT_ARG_INDEX.get(name, ())
            if not idxs:
                continue
            paren = text.find("(", m.end() - 1)
            close = _match_paren(text, paren)
            args = _split_top_level(text[paren + 1:close])
            func_start = max(text.rfind("function", 0, m.start()), 0)
            line = _line_of(text, m.start())
            for i in idxs:
                if i < len(args) and _bound_is_spoofable(
                    args[i], text, func_start, m.start(), funcs
                ):
                    site = f"pos:{line}"
                    engine.add_fact("swap_sink", (site,))
                    engine.add_fact("spot_bound", (site,))
                    if (line, "pos") not in seen:
                        seen.add((line, "pos"))
                        pending.append((site, line, f"{name}(...)",
                                        _POS_RATIONALE.format(name=name)))
                    break

        # Named minimum-out struct fields (Uniswap V3-style params).
        for m in _MIN_OUT_FIELD_RE.finditer(text):
            # Re-extract the value paren-aware from the group-2 offset: the regex
            # value group truncates at the first ``)``/``,``, dropping a spot
            # read nested past an inner comma (``max(1, quoteExactInput(qp))``).
            field, value = m.group(1), _field_value(text, m.start(2))
            func_start = max(text.rfind("function", 0, m.start()), 0)
            line = _line_of(text, m.start())
            if (line, "field") in seen:
                continue
            if _bound_is_spoofable(value, text, func_start, m.start(), funcs):
                seen.add((line, "field"))
                site = f"field:{line}"
                engine.add_fact("swap_sink", (site,))
                engine.add_fact("spot_bound", (site,))
                pending.append((site, line, f"{field}: ...",
                                _FIELD_RATIONALE.format(field=field)))

        model = engine.run()
        for site, line, snippet, rationale in pending:
            if model.contains("flagged", (site,)):
                issues.append(SlippageIssue(
                    "spoofable-slippage", path, line, snippet, rationale))
    return issues


# -- static-analysis output --------------------------------------------------

_TAG = "mev-ordering"
_META = {"spoofable-slippage": ("high", "medium")}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_slippage_issues(sources):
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
        tool="slippage-scan", command="audit-core slippage-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
