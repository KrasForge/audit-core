"""Phase 3 — sound interval/bounds pass over arithmetic sites (F2, #2103).

``arithmetic_scan`` is precision-oriented: it flags a narrowing cast and by
construction can miss everything else. The interval domain (#2103) computes
value ranges *soundly*, so an overflow is either **proven impossible** or
reported rather than guessed — but the domain shipped without the pass that uses
it. ``prove_no_overflow`` had no caller anywhere in the tree, so no arithmetic
site in any audit was ever proven safe and the benefit the ticket promised
("``arithmetic_scan``'s heuristic becomes a proof for the sites it covers") was
never delivered. (#3080)

This is that pass. For every ``a + b`` / ``a - b`` / ``a * b`` site it runs the
abstract-interpretation fixpoint (#2100) with the interval domain over the
enclosing function, reads the operands' ranges off the resulting in-states, and
classifies the site **proven-safe / violable / unknown**. It folds into
``static-analysis.json`` alongside ``arithmetic_scan``, not in place of it.

Two rules keep a sound pass from trading a missed bug for a false alarm:

* a ``violable`` site is only *reported* where the wrap would be **silent** —
  inside an ``unchecked`` block, or under a pragma that admits a pre-0.8
  compiler. Under 0.8 checked arithmetic the same site reverts, which is a
  liveness question and not silent value loss.
* a site whose operands are both still full-range for their width establishes
  nothing — every such addition "overflows" in the abstract — so it stays
  ``unknown`` and is withheld rather than emitted as a guess. Branch-condition
  filtering (K5) is what would narrow those; until it lands this pass proves
  what unconditional ``require`` bounds, literals, ``constant`` declarations and
  declared widths give it, and leaves the rest as the manual queue.

Like ``conservation_scan`` / ``effect_scan`` this is a sound pass, so it is
deliberately **not** part of the curated zero-false-positive ``scan_all``
aggregate: it is opt-in and folded in via :func:`fold_into_static_analysis`.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from audit_core.frontend import ContractNode, FunctionNode, parse
from audit_core.kernel import strip_noncode
from audit_core.logic.absint.engine import CFG, fixpoint_result
from audit_core.logic.absint.interval import Interval, IntervalDomain, prove_no_overflow
from audit_core.models import StaticAnalysis, StaticAnalysisFinding, StaticAnalysisRun

_DASP = "DASP-3 Arithmetic"
_DEFAULT_BITS = 256

# A function body longer than this is not analysed: the per-line fixpoint is
# cheap but not free, and a degraded verdict must read as `unknown`, never as a
# clean/proven result (empty != clean).
_MAX_BODY_LINES = 500

# ── Lexical shapes ──────────────────────────────────────────────────────────

# An operand atom: a (possibly dotted) identifier or an integer literal. Dotted
# and indexed operands are matched so the site is still *counted* — they simply
# resolve to no interval and land in the `unknown` residue.
_ATOM = r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|0[xX][0-9a-fA-F_]+|\d[\d_]*(?:e\d+)?"

# `a + b` / `a - b` / `a * b`. Each operator excludes its doubled and compound
# forms, so `i++`, `a ** b` and `a *= b` are not matched here.
_SITE_RE = re.compile(
    r"(?<![\w.$])(?P<a>" + _ATOM + r")"
    r"\s*(?P<op>\+(?![+=])|-(?![-=>])|\*(?![*=]))\s*"
    r"(?P<b>" + _ATOM + r")"
)

# `a += b` / `a -= b` / `a *= b`, desugared to the site `a + b` / `a - b` /
# `a * b`.
#
# `_SITE_RE` excludes the compound forms and the comment above it used to say
# that was deliberate, on the grounds that `i++` and `x += 1` are "mutations …
# not binary arithmetic sites". That reasoning holds for `i++` on a loop
# counter and is wrong for `a -= b`, which IS the arithmetic site — it is
# `a = a - b` written short, and it is the DOMINANT form of a deliberate wrap
# in 0.8 code, where the wrap has to be spelled `unchecked { a -= b; }`.
#
# On a staking target with 13 `unchecked` blocks, ~20 wrap sites were excluded
# by this — including the audit's flagship bug, `unchecked { s.shares -=
# validatorSharesRemove; }`. The pass whose whole reason for existing is the
# `require(x >= n); unchecked { x - n; }` idiom could not see it, and could not
# report it as unseen either, because a non-site is not in `coverage()`'s
# denominator: 0 findings, 0 sites, `status: ok`. (#3646)
#
# `/=`, `%=`, `&=`, `|=`, `^=`, `<<=`, `>>=` stay out (not overflow sites in
# this domain), and `**=` cannot match because the `=` never follows the first
# `*`.
_COMPOUND_RE = re.compile(
    r"(?<![\w.$])(?P<a>" + _ATOM + r")"
    r"\s*(?P<op>[-+*])=(?!=)\s*"
    r"(?P<b>" + _ATOM + r")"
)

_IDENT_RE = re.compile(r"[A-Za-z_]\w*")
_HEX_RE = re.compile(r"0[xX][0-9a-fA-F]+")
_DEC_RE = re.compile(r"\d+")
_SCI_RE = re.compile(r"(\d+)e(\d+)")

# Integer declarations (params, locals, state vars). Only the width and the
# signedness are needed here; `int` is tracked purely so a *signed* operand can
# be refused — the domain is unsigned, so reasoning about `int256` with it would
# be wrong, not merely imprecise.
_INT_DECL_RE = re.compile(
    r"\b(?P<sign>u?)int(?P<bits>\d{1,3})?\b"
    r"(?:\s+(?:public|private|internal|external|constant|immutable|memory"
    r"|storage|calldata|override))*"
    r"\s+(?P<name>[A-Za-z_]\w*)\b"
)

# `uint256 constant CAP = 1e18;` — a compile-time literal bound, which is the
# cheapest real precision this pass gets before K5 lands.
_CONST_DECL_RE = re.compile(
    r"\bu?int\d{0,3}\s+(?:(?:public|private|internal|override)\s+)*"
    r"(?:constant|immutable)\s+(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<value>[^;]+);"
)

# `require(v <op> bound)` / `require(bound <op> v)` — the only guards read, and
# only where they are unconditional (see `_line_flags`).
_REQUIRE_RE = re.compile(r"\brequire\s*\(\s*(?P<cond>[^;]*?)\s*[,)]")
_CMP_RE = re.compile(
    r"^(?P<lhs>[A-Za-z_]\w*|\d[\w]*)\s*(?P<op><=|>=|==|<|>)\s*(?P<rhs>[A-Za-z_]\w*|\d[\w]*)$"
)

_ASSIGN_RE = re.compile(
    r"(?:\bu?int\d{0,3}\s+(?:memory\s+|storage\s+|calldata\s+)?)?"
    r"(?<![\w.\]])(?P<name>[A-Za-z_]\w*)\s*=(?!=)\s*(?P<expr>[^;]+)"
)
_MUTATE_RE = re.compile(
    r"(?<![\w.\]])(?P<post>[A-Za-z_]\w*)\s*(?:\+\+|--|(?:[-+*/%|&^]|<<|>>)=)"
    r"|(?:\+\+|--)\s*(?P<pre>[A-Za-z_]\w*)"
)

_LOOP_RE = re.compile(r"\b(?:for|while)\s*\(")
_COND_RE = re.compile(r"\b(?:if|else|for|while|do|try|catch)\b")
_UNCHECKED_RE = re.compile(r"\bunchecked\b")
_VERSION_RE = re.compile(r"(\d+)\.(\d+)")


# ── Types ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class SiteVerdict:
    """One arithmetic site and what the interval domain could establish about it."""

    file: str
    contract: str
    function: str
    line: int
    expr: str
    verdict: str        # proven-safe | violable | unknown
    silent: bool        # a wrap here is silent (unchecked block / pre-0.8 pragma)
    detail: str

    def to_dict(self) -> dict:
        return {"file": self.file, "contract": self.contract,
                "function": self.function, "line": self.line, "expr": self.expr,
                "verdict": self.verdict, "silent": self.silent,
                "detail": self.detail}


# An abstract environment: variable -> interval. A variable that is absent is
# unconstrained (top), and ``None`` is bottom / unreachable.
_Env = dict[str, Interval] | None


class _EnvDomain:
    """The interval domain lifted point-wise to variable environments.

    Absence encodes top, so joining drops the keys the two sides disagree about
    having — the over-approximation the engine's ``Lattice`` protocol needs.
    """

    def __init__(self, bits: int = _DEFAULT_BITS) -> None:
        self._iv = IntervalDomain(bits)

    def bottom(self) -> _Env:
        return None

    def join(self, x: _Env, y: _Env) -> _Env:
        if x is None:
            return y
        if y is None:
            return x
        return {k: self._iv.join(v, y[k]) for k, v in x.items() if k in y}

    def leq(self, x: _Env, y: _Env) -> bool:
        if x is None:
            return True
        if y is None:
            return False
        return all(k in x and self._iv.leq(x[k], v) for k, v in y.items())

    def widen(self, old: _Env, new: _Env) -> _Env:
        if old is None:
            return new
        if new is None:
            return old
        return {k: self._iv.widen(v, new[k]) for k, v in old.items() if k in new}

    def narrow(self, old: _Env, new: _Env) -> _Env:
        """The descending companion of :meth:`widen`, lifted point-wise.

        The engine's ``Lattice`` protocol gained `narrow` with the descending
        phase (#3090); this point-wise lift never grew the companion, so
        `_EnvDomain` silently stopped satisfying the protocol it is passed as.
        Absence still encodes top, so a key either side lacks is dropped.
        """
        if old is None:
            return new
        if new is None:
            return old
        return {k: self._iv.narrow(v, new[k]) for k, v in old.items() if k in new}


@dataclass(frozen=True, slots=True)
class _Types:
    """Declared integer types in scope: unsigned widths, and the signed names."""

    widths: dict[str, int]
    signed: frozenset[str]
    consts: dict[str, Interval]


# ── Source facts ────────────────────────────────────────────────────────────


def _literal(tok: str) -> int | None:
    """The non-negative integer value of *tok*, or None when it is not a literal."""
    t = tok.strip().replace("_", "")
    if _HEX_RE.fullmatch(t):
        return int(t, 16)
    if _DEC_RE.fullmatch(t):
        return int(t)
    m = _SCI_RE.fullmatch(t)
    if m:
        return int(m.group(1)) * 10 ** int(m.group(2))
    return None


def _declared(text: str) -> tuple[dict[str, int], set[str]]:
    """Unsigned bit widths declared in *text*, plus the names declared signed.

    The *widest* declaration wins when a name is declared more than once in the
    same text: the width feeds an operand's top interval, so understating it
    would shrink a sound over-approximation and could "prove" a site safe that
    is not. Any signed declaration poisons the name outright — the domain is
    unsigned, so analysing an ``int256`` with it would be wrong rather than
    merely imprecise.
    """
    widths: dict[str, int] = {}
    signed: set[str] = set()
    for m in _INT_DECL_RE.finditer(text):
        name = m.group("name")
        bits = int(m.group("bits")) if m.group("bits") else 256
        if not m.group("sign"):
            signed.add(name)
            continue
        widths[name] = max(widths.get(name, bits), bits)
    return widths, signed


def _constants(text: str, widths: dict[str, int]) -> dict[str, Interval]:
    """`constant` / `immutable` integer declarations whose initialiser is a literal."""
    out: dict[str, Interval] = {}
    for m in _CONST_DECL_RE.finditer(text):
        value = _literal(m.group("value"))
        if value is not None and value <= (1 << widths.get(m.group("name"), 256)) - 1:
            out[m.group("name")] = Interval(value, value)
    return out


def _pragma_allows_pre_08(pragmas: tuple[str, ...]) -> bool:
    """Whether any pragma admits a compiler older than 0.8 (i.e. wraps silently).

    A file with no pragma is *not* assumed pre-0.8: guessing "silent wrap" there
    would manufacture findings, so the unknown is resolved against reporting.
    """
    for pragma in pragmas:
        if not pragma.strip().startswith("solidity"):
            continue
        versions = [(int(a), int(b)) for a, b in _VERSION_RE.findall(pragma)]
        if versions and min(versions) < (0, 8):
            return True
    return False


def _line_flags(lines: list[str]) -> tuple[list[bool], list[bool], list[tuple[int, int]]]:
    """Per-line ``(conditional, unchecked)`` flags plus the loop back edges.

    *conditional* marks a line whose execution is guarded by an ``if`` / loop /
    ``try`` block, so neither its ``require`` bounds nor its assignments may be
    applied as facts on the straight-line path — doing so would be unsound.
    *unchecked* marks a line inside (or opening) an ``unchecked`` block, where a
    wrap is silent. The back edges turn each loop into a real cycle in the CFG,
    so the engine widens at its head and a counter incremented in a loop goes to
    top instead of being "proven" from its first iteration.
    """
    conditional: list[bool] = []
    unchecked: list[bool] = []
    edges: list[tuple[int, int]] = []
    # Each open brace records (opening line, is a loop header, is conditional,
    # is unchecked) so the flags are read off the stack rather than recomputed.
    stack: list[tuple[int, bool, bool, bool]] = []
    for i, line in enumerate(lines):
        in_cond = any(c for _o, _l, c, _u in stack)
        in_unchecked = any(u for _o, _l, _c, u in stack)
        # A one-line `unchecked { ++i; }` / `if (x) { ... }` carries its own
        # flag: the brace opens on the same line the site sits on.
        conditional.append(in_cond or bool(_COND_RE.search(line)))
        unchecked.append(in_unchecked or bool(_UNCHECKED_RE.search(line)))
        opens_loop = bool(_LOOP_RE.search(line))
        opens_cond = bool(_COND_RE.search(line))
        opens_unchecked = bool(_UNCHECKED_RE.search(line))
        for ch in line:
            if ch == "{":
                stack.append((i, opens_loop, in_cond or opens_cond,
                              in_unchecked or opens_unchecked))
                opens_loop = False  # only the header's own brace closes the loop
            elif ch == "}" and stack:
                opened, was_loop, _c, _u = stack.pop()
                if was_loop:
                    edges.append((i, opened))
    return conditional, unchecked, edges


# ── Abstract semantics ──────────────────────────────────────────────────────


def _eval(tok: str, tail: str, env: dict[str, Interval], types: _Types) -> Interval | None:
    """The interval of operand *tok*, or None when it cannot be resolved soundly.

    *tail* is the source immediately after the token: a following ``(`` or ``[``
    makes it a call or an index rather than a plain variable, which this pass
    does not model and therefore refuses to bound.
    """
    t = tok.strip()
    value = _literal(t)
    if value is not None:
        return Interval(value, value)
    if tail.lstrip()[:1] in ("(", "["):
        return None
    if not _IDENT_RE.fullmatch(t) or t in types.signed:
        return None
    if t in env:
        return env[t]
    if t in types.consts:
        return types.consts[t]
    bits = types.widths.get(t)
    return Interval(0, (1 << bits) - 1) if bits else None


def _narrow(iv: Interval, op: str, bound: int) -> Interval:
    """Apply ``v <op> bound`` to *iv* (the comparison holds on the guarded path)."""
    lo, hi = iv.lo, iv.hi
    if op == "<":
        hi = min(hi, bound - 1)
    elif op == "<=":
        hi = min(hi, bound)
    elif op == ">":
        lo = max(lo, bound + 1)
    elif op == ">=":
        lo = max(lo, bound)
    elif op == "==":
        lo, hi = max(lo, bound), min(hi, bound)
    return Interval(lo, hi)


_FLIP = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "=="}


def _apply_require(line: str, env: dict[str, Interval], types: _Types) -> None:
    """Fold each unconditional ``require(v <op> literal)`` on *line* into *env*."""
    for m in _REQUIRE_RE.finditer(line):
        for clause in m.group("cond").split("&&"):
            cmp_m = _CMP_RE.match(clause.strip())
            if not cmp_m:
                continue
            lhs, op, rhs = cmp_m.group("lhs"), cmp_m.group("op"), cmp_m.group("rhs")
            var, bound_tok = lhs, rhs
            if _literal(lhs) is not None:
                var, bound_tok, op = rhs, lhs, _FLIP[op]
            bound = _literal(bound_tok)
            if bound is None and bound_tok in types.consts:
                bound = types.consts[bound_tok].lo
            if bound is None or var in types.signed or not _IDENT_RE.fullmatch(var):
                continue
            bits = types.widths.get(var, _DEFAULT_BITS)
            current = env.get(var, Interval(0, (1 << bits) - 1))
            env[var] = _narrow(current, op, bound)


def _transfer_for(
    lines: list[str], conditional: list[bool], types: _Types,
) -> Callable[[str, _Env], _Env]:
    """Build the per-line transfer function used by the fixpoint engine."""

    def transfer(node: str, env: _Env) -> _Env:
        if env is None:
            return None
        idx = int(node[1:])
        line = lines[idx]
        out = dict(env)
        guarded = conditional[idx]
        if not guarded:
            _apply_require(line, out, types)
        for m in _ASSIGN_RE.finditer(line):
            name = m.group("name")
            value = None if guarded else _eval(m.group("expr"), "", out, types)
            if value is None:
                out.pop(name, None)   # unknown assignment -> top, never stale
            else:
                out[name] = value
        for m in _MUTATE_RE.finditer(line):
            out.pop(m.group("post") or m.group("pre"), None)
        return out

    return transfer


# ── The pass ────────────────────────────────────────────────────────────────


def _site_bits(a: str, b: str, types: _Types) -> int:
    """The result width of ``a op b`` — Solidity widens to the wider operand."""
    widths = [types.widths[t] for t in (a, b) if t in types.widths]
    return max(widths) if widths else _DEFAULT_BITS


def _clamp(iv: Interval, bits: int) -> Interval:
    """Intersect a sound over-approximation with the operand's declared range."""
    top = (1 << bits) - 1
    return Interval(max(iv.lo, 0), min(iv.hi, top))


def _analyse_function(
    path: str, contract: str, fn: FunctionNode, body_line: int,
    file_types: _Types, silent_pragma: bool,
) -> list[SiteVerdict]:
    """Classify every arithmetic site in one function body."""
    lines = fn.body.splitlines()
    if not lines:
        return []
    # Declarations in this function's own scope (params, returns, locals) override
    # the file-wide reading, which merges every function's names and so may be
    # wider than it is here. Where the two local sources disagree the wider wins,
    # so a width is never understated and an operand's top stays sound.
    scope_widths = dict(file_types.widths)
    scope_signed = set(file_types.signed)
    local_widths, local_signed = _declared(fn.body)
    for p in fn.params + fn.returns:
        if not p.name:
            continue
        param_widths, param_signed = _declared(f"{p.type} {p.name}")
        for name, bits in param_widths.items():
            local_widths[name] = max(local_widths.get(name, bits), bits)
        local_signed |= param_signed
    scope_widths.update(local_widths)
    scope_signed |= local_signed
    types = _Types(scope_widths, frozenset(scope_signed), file_types.consts)

    conditional, unchecked, edges = _line_flags(lines)
    degraded = len(lines) > _MAX_BODY_LINES
    states: dict[str, dict[str, Interval]] = {}
    converged = False
    if not degraded:
        successors: dict[str, tuple[str, ...]] = {
            f"n{i}": (f"n{i + 1}",) for i in range(len(lines) - 1)
        }
        for close, head in edges:
            successors[f"n{close}"] = successors.get(f"n{close}", ()) + (f"n{head}",)
        cfg = CFG(start="n0", successors=successors)
        domain = _EnvDomain()
        entry: _Env = {}
        result = fixpoint_result(
            cfg, domain, _transfer_for(lines, conditional, types), entry)
        converged = result.converged
        # The engine returns *out*-states; a site is evaluated in its line's
        # *in*-state, which is the join of its predecessors' out-states. A
        # post-fixpoint's out-states make that join sound.
        preds = cfg.preds()
        for i in range(len(lines)):
            node = f"n{i}"
            env: _Env = {} if node == cfg.start else None
            for pred in preds.get(node, []):
                env = domain.join(env, result.states[pred])
            states[node] = {} if env is None else env

    out: list[SiteVerdict] = []
    for i, line in enumerate(lines):
        env = states.get(f"n{i}", {})
        matches = sorted(
            list(_SITE_RE.finditer(line)) + list(_COMPOUND_RE.finditer(line)),
            key=lambda m: m.start())
        for m in matches:
            a, op, b = m.group("a"), m.group("op"), m.group("b")
            silent = silent_pragma or unchecked[i]
            verdict, detail = _classify(
                a, op, b, line[m.end("a"):], line[m.end("b"):], env, types,
                converged and not degraded,
            )
            out.append(SiteVerdict(
                file=path, contract=contract, function=fn.name or fn.kind,
                line=body_line + i, expr=f"{a} {op} {b}", verdict=verdict,
                silent=silent, detail=detail,
            ))
    return out


def _classify(
    a: str, op: str, b: str, a_tail: str, b_tail: str,
    env: dict[str, Interval], types: _Types, usable: bool,
) -> tuple[str, str]:
    """The ``proven-safe / violable / unknown`` verdict for one site."""
    if not usable:
        return "unknown", ("the fixpoint did not reach a post-fixpoint for this "
                           "function, so no range here is a proof")
    ia = _eval(a, a_tail, env, types)
    ib = _eval(b, b_tail, env, types)
    if ia is None or ib is None:
        return "unknown", "at least one operand has no sound range"
    bits = _site_bits(a, b, types)
    ia, ib = _clamp(ia, bits), _clamp(ib, bits)
    if ia.is_empty or ib.is_empty:
        return "unknown", "an operand range is unsatisfiable (contradictory guards)"
    ranges = f"{a}∈{ia}, {b}∈{ib} over uint{bits}"
    if prove_no_overflow(op, ia, ib, bits=bits):
        return "proven-safe", f"proven in-range: {ranges}"
    # Not provable is not the same as violable. The verdict only carries weight
    # when the analysis actually bounded a *variable* below its full range: a
    # full-range pair "overflows" in the abstract no matter what the code does,
    # and a bare literal beside an unconstrained variable bounds nothing. Both
    # of those are `unknown` — withheld, not emitted as a guess dressed up as a
    # proof (K5 branch-condition filtering is what will shrink this residue).
    #
    # The bound must also point the RIGHT WAY. This tested `iv != top`, so any
    # narrowing at all counted — and `require(amount > 0)` narrows the LOWER
    # bound, which says nothing whatever about whether `total + amount`
    # overflows. That is how the idiomatic `require(amount_ > 0); totalDeposits
    # += amount_` in the clean corpus came out `violable`: a verdict resting on
    # a bound irrelevant to the direction of the failure. Overflow is ruled out
    # by upper bounds; underflow (`a - b`) is ruled out by a lower bound on `a`
    # or an upper bound on `b`. (#3646)
    #
    # For `+` / `*` that means BOTH upper bounds: overflow is ruled out by
    # `a.hi + b.hi <= MAX`, so while either operand is still top the verdict is
    # driven by the unbounded one and a bound on the other changed nothing.
    # `totalShares + virtualShares` with a `constant virtualShares = 1000` is
    # the clean-corpus case — a perfectly informative bound on the operand that
    # was never the problem.
    hi = (1 << bits) - 1
    if op == "-":
        informative = ((_literal(a) is None and ia.lo > 0)
                       or (_literal(b) is None and ib.hi < hi))
    else:
        informative = (ia.hi < hi and ib.hi < hi
                       and any(_literal(tok) is None and iv.hi < hi
                               for tok, iv in ((a, ia), (b, ib))))
    if not informative:
        return "unknown", (f"no operand carries a bound that constrains this "
                           f"direction ({ranges})")
    kind = "underflow" if op == "-" else "overflow"
    return "violable", f"{kind} is reachable within the proven ranges: {ranges}"


def classify_sites(sources: list[tuple[str, str]]) -> list[SiteVerdict]:
    """Classify every arithmetic site in *sources* as proven-safe/violable/unknown."""
    out: list[SiteVerdict] = []
    for path, text in sources:
        code = strip_noncode(text)
        unit = parse(text, path)
        widths, signed = _declared(code)
        file_types = _Types(widths, frozenset(signed), _constants(code, widths))
        silent_pragma = _pragma_allows_pre_08(unit.pragmas)
        for contract in unit.contracts:
            out.extend(_analyse_contract(
                path, code, contract, file_types, silent_pragma))
    return out


def _analyse_contract(
    path: str, code: str, contract: ContractNode, file_types: _Types,
    silent_pragma: bool,
) -> list[SiteVerdict]:
    out: list[SiteVerdict] = []
    for fn in contract.functions:
        if not fn.body.strip():
            continue
        out.extend(_analyse_function(
            path, contract.name, fn, _body_line(code, fn), file_types, silent_pragma))
    return out


def _body_line(code: str, fn: FunctionNode) -> int:
    """1-based line of the first line of *fn*'s body within the stripped source.

    The AST carries the body text but not its offset, so it is located from the
    function's own declaration line onward — an identical body earlier in the
    file can therefore never claim the line numbers of a later overload.
    """
    start = 0
    for _ in range(fn.line - 1):
        nl = code.find("\n", start)
        if nl < 0:
            break
        start = nl + 1
    pos = code.find(fn.body, start)
    return code.count("\n", 0, pos) + 1 if pos >= 0 else fn.line


def coverage(verdicts: list[SiteVerdict]) -> dict[str, int]:
    """How much of the arithmetic surface the pass actually proved.

    ``proven-safe`` is the part of the manual queue this pass removes; the
    ``unknown`` residue *is* the remaining queue and must stay visible, since a
    site nobody could bound is not a site nobody needs to read.
    """
    counts = {"sites": len(verdicts), "proven-safe": 0, "violable": 0, "unknown": 0}
    for v in verdicts:
        counts[v.verdict] += 1
    return counts


def find_interval_issues(sources: list[tuple[str, str]]) -> list[SiteVerdict]:
    """Every site the domain **decided** against: the violable ones.

    This used to AND `violable` with `silent`, and that conjunction threw away
    the only verdict the pass reached on a real run. `silent` and `verdict` are
    computed independently and CAN co-occur — the `VIOLABLE` fixture below is
    exactly that case — but on real 0.8 code they rarely do, because `violable`
    requires the domain to have BOUNDED an operand (so a guard was read), and a
    guarded site is usually the one the developer wrapped on purpose.

    On a staking target the pass decided one site out of 28 and dropped it,
    reporting `[]`. SMTChecker independently flagged the same line five times.
    A non-silent violable underflow reverts rather than wrapping, so it is a
    liveness question and not silent value loss — that is an argument for a
    different severity, not for silence. `interval_scan` is the only pass that
    can say "reachable within these proven ranges", and that sentence is the
    finding. :func:`scan_findings` splits the two. (#3646)
    """
    return [v for v in classify_sites(sources) if v.verdict == "violable"]


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for v in find_interval_issues(sources):
        if v.silent:
            out.append(StaticAnalysisFinding(
                detector="interval-wraparound",
                severity="medium",
                file=v.file,
                line=v.line,
                description=(f"[{_DASP}] {v.contract}.{v.function}: `{v.expr}` "
                             f"wraps silently (unchecked / pre-0.8) and "
                             f"{v.detail}"),
                confidence="medium",
            ))
        else:
            out.append(StaticAnalysisFinding(
                detector="interval-revert",
                severity="low",
                file=v.file,
                line=v.line,
                description=(f"[{_DASP}] {v.contract}.{v.function}: `{v.expr}` "
                             f"is reachable out of range and {v.detail}. Under "
                             f"checked arithmetic it reverts rather than "
                             f"wrapping, so this is a liveness / DoS question "
                             f"rather than silent value loss"),
                confidence="medium",
            ))
    return out


def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(tool="interval-scan",
                             command="audit-core interval-scan",
                             pathFilters=[], findings=findings)


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def coverage_limitation_for(repo: Path) -> str:
    """The undecided residue, stated in the artefact rather than nowhere.

    A sound pass that proves nothing still reports `findings: []`, and on a
    real target that is what happens: 24 of 28 sites came back `unknown` and
    the folded row said `status: ok, coverageLimitation: ""`. Nothing in the
    artefact distinguished "the domain bounded every site and they are all
    safe" from "the domain could bound almost nothing". This is the
    `pause_coverage_scan` pattern (#3419): say the limit out loud. (#3646)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    try:
        counts = coverage(classify_sites(gather_sources(Path(repo))))
    except (OSError, ValueError):
        return ""
    unknown, sites = counts["unknown"], counts["sites"]
    if not unknown:
        return ""
    return (
        f"the interval domain reached no verdict on {unknown} of {sites} "
        f"arithmetic site(s): an operand had no sound range, or the fixpoint "
        f"did not converge. Absence of a finding at those sites is UNKNOWN, "
        f"not proven safe; {counts['proven-safe']} site(s) were proven safe "
        f"and {counts['violable']} reported"
    )


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    """Append an interval-scan run to a static-analysis artefact dict."""
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(build_run(findings)))
    data["runs"] = runs
    return data
