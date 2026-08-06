"""Phase 3/5 — taint-guided constraint mining: the bound, not just the reach (#3361).

``taint.py`` (#548) answers "does an untrusted value reach a state write?" and
stops there. The answer a reviewer actually needs is the next one: **what bound
should have gated that write?** ``amount <= balances[u]`` before
``balances[u] -= amount``; ``index < length`` before an indexed store;
``block.timestamp <= deadline`` before acting on a signed order. That required
precondition *is* a checkable invariant, and its absence *is* the bug class
(unchecked subtraction, out-of-bounds write, expired-order execution). Today the
taint layer flags the reach and a human infers the missing bound.

This turns the existing forward taint from a **detector** into a **deriver**. It
emits *candidate preconditions*, never findings: an emitted bound is the property
whose violation a p5 harness or a manual lane confirms. The seeds it produces go
into ``derive_invariants``' ``seeds=`` channel, which routes them through the
Houdini inductiveness filter and ``invariant_discharge`` exactly like every other
candidate, and every one carries ``verified: False``.

What counts as already guarded
------------------------------
Three things establish a bound, and the issue names all three: an explicit
``require`` / early-revert, a dominating comparison on the path, and a
**checked-math context**. The third is the one that decides most Solidity:

* On solc >= 0.8 a ``-=`` outside ``unchecked`` reverts on underflow, so the
  compiler already enforces ``rhs <= lhs``. Emitting the bound there would be
  noise on virtually every modern contract.
* Solidity bounds-checks array indexing the same way. So ``index < length`` is
  a *language* guarantee unless the access sits inside ``unchecked`` or the
  function drops into inline assembly, where it does not hold.

That is the issue's own rule ("a bound already guarded on every path is not
emitted") applied to the guard the compiler supplies, rather than a special case.

Where the model cannot decide, it emits
---------------------------------------
A guard behind an opaque assembly block, or one established in a callee this
model does not follow, resolves to *emit as candidate* — never to silent
suppression. A false positive costs a reviewer one glance; a missed unchecked
write costs the audit. Houdini / discharge is the downstream filter, and a bound
that survives them is worth a harness assertion.

Pure: every function here takes source text and returns value objects. The p3
detector shell and the p5 seed supplier both call :func:`mine_preconditions`.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from audit_core.phases.p3_automated_triage.taint import (
    Function,
    TaintEngine,
    _is_assembly_header,
    _lhs_names,
    _match_brace,
    _split_top_level,
    _uses_any,
)

PHASE = "3.x"

#: Comparison operators, longest first so ``<=`` is not split as ``<``.
_COMPARATORS = ("<=", ">=", "==", "!=", "<", ">")

#: How each operator reads when the guard it came from is negated.
_NEGATED = {"<=": ">", ">=": "<", "<": ">=", ">": "<=", "==": "!=", "!=": "=="}

#: Operators that establish "left is at or below right".
_AT_MOST = frozenset({"<=", "<"})
#: Operators that establish "left is strictly below right".
_BELOW = frozenset({"<"})

#: Block headers that open a *statement* block rather than a call-option brace.
_BLOCK_KEYWORDS = frozenset({"unchecked", "else", "do", "try", "catch"})

_PRAGMA_RE = re.compile(r"pragma\s+solidity\s*([^;]+);")
_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")

#: A parameter whose name says it carries an expiry the caller signed.
_DEADLINE_RE = re.compile(
    r"deadline|expiry|expires|expiration|validuntil|validbefore|validthrough",
    re.IGNORECASE)
#: The freshness comparison a deadline needs, however it is spelled.
_TIME_RE = re.compile(r"block\.timestamp|\bnow\b")

#: A state-variable declaration at contract level, captured with its type text.
_STATEVAR_DECL_RE = re.compile(
    r"^(?P<type>mapping\s*\(.*\)|[A-Za-z_][\w.]*(?:\s*\[[^\]]*\])*)\s+"
    r"(?:(?:public|private|internal|constant|immutable|override|transient)\s+)*"
    r"(?P<name>\w+)\s*(?:=[^;]*)?;$")
_SKIP_DECL = (
    "using", "event", "error", "modifier", "function", "struct", "enum",
    "import", "pragma", "constructor", "return", "emit", "if", "for", "while",
    "require", "assembly",
)

#: ``name[index]`` — the indexed access whose base decides whether a bound is
#: needed at all (a mapping accepts every key; an array does not).
_INDEX_RE = re.compile(r"(?<![.\w])([A-Za-z_]\w*)\s*\[([^\[\]]*)\]")

#: ``x -= y`` and the ``x = x - y`` it desugars from.
_COMPOUND_SUB_RE = re.compile(r"(?P<lhs>.+?)-=(?P<rhs>.+)", re.DOTALL)


@dataclass(frozen=True, slots=True)
class Precondition:
    """A bound a tainted operand must satisfy for a state write to be safe."""

    id: str
    predicate: str          # e.g. "amount <= balances[user]"
    kind: str               # ledger-subtraction | index-bound | freshness
    function: str
    file: str
    line: int
    operand: str = ""       # the tainted operand the bound constrains
    sink: str = ""          # the statement the bound has to hold before
    guardedBy: str = ""     # "" when unguarded; else what establishes it
    entryPoint: bool = False
    rationale: str = ""

    @property
    def guarded(self) -> bool:
        return bool(self.guardedBy)

    def to_seed(self) -> dict:
        """The candidate-invariant seed shape ``derive_invariants`` consumes.

        ``verified: False`` without exception. This layer is heuristic on top of
        a heuristic taint model, so an emitted bound is the property a p5 harness
        or a review lane confirms — never a fact, and never a finding.
        """
        return {
            "invariant": self.predicate,
            "kind": f"precondition-{self.kind}",
            "source": "taint-constraint-mining",
            "verified": False,
            "confidence": "low",
            "locus": f"{self.file}:{self.line}",
            "function": self.function,
            "rationale": self.rationale,
        }

    def to_dict(self) -> dict:
        return {
            "id": self.id, "predicate": self.predicate, "kind": self.kind,
            "function": self.function, "file": self.file, "line": self.line,
            "operand": self.operand, "sink": self.sink,
            "guardedBy": self.guardedBy, "entryPoint": self.entryPoint,
            "rationale": self.rationale,
        }


@dataclass(frozen=True, slots=True)
class ConstraintMining:
    """What the pass derived, and what it decided was already guaranteed."""

    candidates: tuple[Precondition, ...] = ()
    guarded: tuple[Precondition, ...] = ()
    functionsScanned: int = 0
    status: str = "run"       # run | skipped
    skippedReason: str = ""
    notes: str = ""

    def seeds(self) -> list[dict]:
        """Only the UNGUARDED bounds. A guaranteed bound asserts nothing."""
        return [c.to_seed() for c in self.candidates]

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "skippedReason": self.skippedReason,
            "functionsScanned": self.functionsScanned,
            "candidates": [c.to_dict() for c in self.candidates],
            # Reported, not dropped: "the compiler already enforces this" is the
            # answer to "why is there no bound here?", and an empty candidate
            # list with no guarded list beside it reads as "nothing was looked
            # at" rather than "everything checked out".
            "guarded": [c.to_dict() for c in self.guarded],
            "notes": self.notes or (
                f"{len(self.candidates)} unguarded precondition(s) derived over "
                f"{self.functionsScanned} function(s); {len(self.guarded)} bound(s) "
                f"are already established by a guard or by the compiler. Each "
                f"candidate is a property to check, not a finding"),
        }


# ── the guard model ─────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Comparison:
    """One atomic comparison a guard establishes."""

    left: str
    op: str
    right: str


def _norm(expr: str) -> str:
    """An expression flattened for comparison — whitespace is not meaning."""
    text = " ".join(str(expr or "").split())
    while text.startswith("(") and text.endswith(")"):
        inner = text[1:-1]
        depth = 0
        for ch in inner:
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
                if depth < 0:
                    return text
        if depth != 0:
            return text
        text = inner.strip()
    return text


def _split_top(expr: str, ops: Sequence[str]) -> tuple[str, str, str] | None:
    """Split *expr* on its first paren-depth-0 operator drawn from *ops*."""
    depth = 0
    i = 0
    while i < len(expr):
        ch = expr[i]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif depth == 0:
            for op in ops:
                if expr.startswith(op, i):
                    return expr[:i], op, expr[i + len(op):]
        i += 1
    return None


def _split_logical(expr: str, sep: str) -> list[str]:
    """Split on a top-level ``&&`` / ``||``."""
    parts: list[str] = []
    depth = start = 0
    i = 0
    while i < len(expr):
        ch = expr[i]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif depth == 0 and expr.startswith(sep, i):
            parts.append(expr[start:i])
            i += len(sep)
            start = i
            continue
        i += 1
    parts.append(expr[start:])
    return [p for p in (p.strip() for p in parts) if p]


def _comparison(expr: str) -> Comparison | None:
    text = _norm(expr)
    split = _split_top(text, _COMPARATORS)
    if split is None:
        return None
    left, op, right = split
    left, right = _norm(left), _norm(right)
    if not left or not right:
        return None
    return Comparison(left, op, right)


def guard_facts(expr: str, *, negated: bool = False) -> list[Comparison]:
    """The comparisons *expr* establishes when it holds (or when it fails).

    ``require(a <= b && c > 0)`` establishes both conjuncts. A negated guard —
    ``if (a > b) revert()`` — establishes the negation, and De Morgan makes the
    negation of a top-level ``||`` a conjunction, which is the shape a
    multi-condition early revert takes. Anything outside that fragment
    establishes nothing, which leaves the bound unguarded and therefore emitted:
    the direction the discipline requires.
    """
    text = _norm(expr)
    if not text:
        return []
    if text.startswith("!"):
        return guard_facts(text[1:], negated=not negated)
    joiner = "||" if negated else "&&"
    parts = _split_logical(text, joiner)
    if len(parts) > 1:
        out: list[Comparison] = []
        for part in parts:
            out.extend(guard_facts(part, negated=negated))
        return out
    cmp_ = _comparison(text)
    if cmp_ is None:
        return []
    return [Comparison(cmp_.left, _NEGATED[cmp_.op] if negated else cmp_.op,
                       cmp_.right)]


def establishes(facts: Iterable[Comparison], left: str, op: str, right: str) -> str:
    """The guard fact that establishes ``left op right``, or ``""``.

    ``a <= b`` is established by ``a <= b``, by the strictly stronger ``a < b``,
    and by either written the other way round (``b >= a`` / ``b > a``).
    """
    want_strict = op in _BELOW
    left, right = _norm(left), _norm(right)
    for fact in facts:
        forward = fact.left == left and fact.right == right
        mirrored = fact.left == right and fact.right == left
        if forward:
            ok = fact.op in (_BELOW if want_strict else _AT_MOST)
        elif mirrored:
            ok = fact.op in ({">"} if want_strict else {">", ">="})
        else:
            continue
        if ok:
            return f"{fact.left} {fact.op} {fact.right}"
    return ""


# ── the statement walk: which guards dominate which statement ───────────────


@dataclass(frozen=True, slots=True)
class Site:
    """One statement, with the guards that dominate it on this path."""

    statement: str
    guards: tuple[Comparison, ...]
    unchecked: bool
    offset: int


_IF_HEADER_RE = re.compile(r"(?:^|\W)if\s*\(", re.DOTALL)
_REQUIRE_RE = re.compile(r"(?<![.\w])require\s*\(", re.DOTALL)
_EARLY_EXIT_RE = re.compile(r"\b(?:revert|return)\b")


def _condition(header: str) -> str:
    """The condition of an ``if (...)`` header, or ``""``."""
    m = _IF_HEADER_RE.search(header)
    if m is None:
        return ""
    close = _match_paren_from(header, m.end() - 1)
    return header[m.end():close] if close > m.end() else ""


def _match_paren_from(text: str, open_pos: int) -> int:
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


def _require_condition(stmt: str) -> str:
    m = _REQUIRE_RE.search(stmt)
    if m is None:
        return ""
    close = _match_paren_from(stmt, m.end() - 1)
    if close <= m.end():
        return ""
    args = _split_top_level(stmt[m.end():close])
    return args[0] if args else ""


def guarded_sites(body: str) -> list[Site]:
    """Every statement in *body*, each with the guards dominating it.

    A ``require`` earlier in the same block dominates everything after it, and an
    ``if (c) { … }`` condition dominates its own block. An ``else`` block keeps
    the outer guards but not the ``if`` condition: inverting it correctly is
    possible only for the fragment :func:`guard_facts` parses, and claiming a
    guard the model did not establish is the one error direction that SUPPRESSES
    a candidate.

    Inline ``assembly`` bodies are Yul, not Solidity statements, so they are
    stepped over — and a function containing one is reported as a place the guard
    model could not follow rather than as a clean one.
    """
    inner, shift = _strip_outer_braces(body)
    return _walk(inner, (), unchecked=False, base=shift)


def _strip_outer_braces(body: str) -> tuple[str, int]:
    """The body without its wrapping braces, and where that text starts in *body*.

    The shift is not cosmetic: every reported line is computed by counting
    newlines from the start of ``fn.body``, so dropping it moves every derived
    bound one character — and eventually one line — away from the statement it
    is about.
    """
    lead = len(body) - len(body.lstrip())
    inner = body.strip()
    if inner.startswith("{"):
        close = _match_brace(inner, 0)
        return inner[1:close], lead + 1
    return inner, lead


def _site_offset(text: str, start: int, end: int, base: int) -> int:
    """Where the STRIPPED statement begins, in the enclosing body's coordinates.

    ``text[start:end]`` carries the newline and indent that separate it from the
    previous statement. Recording that as the position puts the statement on the
    previous line.
    """
    raw = text[start:end]
    return base + start + (len(raw) - len(raw.lstrip()))


def _walk(
    text: str, guards: tuple[Comparison, ...], *, unchecked: bool, base: int,
) -> list[Site]:
    out: list[Site] = []
    depth = start = i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "{" and depth == 0:
            close = _match_brace(text, i)
            header = text[start:i].strip()
            after = text[close + 1:].lstrip()
            trailing = re.search(r"\w+$", header)
            if (after[:1] == "(" and trailing is not None
                    and trailing.group(0) not in _BLOCK_KEYWORDS):
                i = close + 1          # call-option brace: still one statement
                continue
            if header:
                out.append(Site(
                    header, guards, unchecked, _site_offset(text, start, i, base)))
                guards = _extend(guards, header)
            if not _is_assembly_header(header):
                inner_guards = guards
                cond = _condition(header)
                if cond:
                    inner_guards = guards + tuple(guard_facts(cond))
                out.extend(_walk(
                    text[i + 1:close], inner_guards,
                    unchecked=unchecked or _opens_unchecked(header),
                    base=base + i + 1))
            i = close + 1
            start = i
            continue
        elif ch == ";" and depth == 0:
            stmt = text[start:i].strip()
            if stmt:
                out.append(Site(
                    stmt, guards, unchecked, _site_offset(text, start, i, base)))
                guards = _extend(guards, stmt)
            start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        out.append(Site(
            tail, guards, unchecked, _site_offset(text, start, n, base)))
    return out


def _opens_unchecked(header: str) -> bool:
    return re.search(r"(?:^|\W)unchecked\s*$", header) is not None


def _extend(
    guards: tuple[Comparison, ...], stmt: str,
) -> tuple[Comparison, ...]:
    """Guards after *stmt* runs: a ``require``, or a one-line early revert."""
    cond = _require_condition(stmt)
    if cond:
        return guards + tuple(guard_facts(cond))
    cond = _condition(stmt)
    if cond and _EARLY_EXIT_RE.search(stmt[stmt.find(cond) + len(cond):]):
        # `if (a > b) revert();` — reaching the next statement means the
        # condition was false, so its negation holds from here on.
        return guards + tuple(guard_facts(cond, negated=True))
    return guards


# ── the source model: state variables with their declared types ─────────────


def state_var_types(text: str) -> dict[str, str]:
    """``{state variable: declared type}`` at contract level, best effort.

    The type is what says whether an index needs a bound at all: a mapping
    accepts every key, so ``ledger[caller]`` needs no ``key < length`` and
    emitting one would be pure noise.
    """
    from audit_core.phases.p3_automated_triage._solparse import strip_noncode

    out: dict[str, str] = {}
    depth = 0
    for line in strip_noncode(text, strings=True).splitlines():
        stripped = line.strip()
        if depth == 1 and stripped and not stripped.startswith(_SKIP_DECL):
            m = _STATEVAR_DECL_RE.match(stripped)
            if m:
                out[m.group("name")] = " ".join(m.group("type").split())
        depth += line.count("{") - line.count("}")
    return out


def solidity_is_checked(text: str) -> bool:
    """Whether this file's pragma admits only solc >= 0.8 (checked arithmetic).

    Conservative in the direction that emits: an absent or open-ended pragma
    reads as *not* guaranteed checked, so the bound is derived rather than
    assumed away. A pragma that cannot admit anything below 0.8 is the only case
    where the compiler's own revert is a guard.
    """
    m = _PRAGMA_RE.search(text or "")
    if not m:
        return False
    versions = _VERSION_RE.findall(m.group(1))
    if not versions:
        return False
    return min((int(a), int(b)) for a, b, _c in versions) >= (0, 8)


# ── the derivation ──────────────────────────────────────────────────────────


def _base_of(lvalue: str) -> str:
    names = _lhs_names(lvalue)
    return names[0] if names else ""


def _is_array(decl_type: str) -> bool:
    return decl_type.rstrip().endswith("]") and not decl_type.startswith("mapping")


def _is_mapping(decl_type: str) -> bool:
    return decl_type.startswith("mapping")


def _line_of(fn: Function, offset: int) -> int:
    """1-based source line of a body offset."""
    return fn.body_line + fn.body.count("\n", 0, max(offset, 0))


def _subtraction(stmt: str) -> tuple[str, str] | None:
    """``(lhs, rhs)`` for ``lhs -= rhs`` or ``lhs = lhs - rhs``, else None."""
    m = _COMPOUND_SUB_RE.match(stmt) if "-=" in stmt else None
    if m and not m.group("lhs").rstrip().endswith(("=", "!", "<", ">")):
        return _norm(m.group("lhs")), _norm(m.group("rhs"))
    assign = _split_top(stmt, ("=",))
    if assign is None:
        return None
    lhs, _op, rhs = assign
    if lhs.rstrip().endswith(("=", "!", "<", ">", "+", "-", "*", "/", "%")):
        return None
    sub = _split_top(rhs, ("-",))
    if sub is None:
        return None
    minuend, _minus, subtrahend = sub
    if _norm(minuend) != _norm(lhs) or not _norm(subtrahend):
        return None
    return _norm(lhs), _norm(subtrahend)


def _ledger_bound(
    fn: Function, site: Site, tainted: set[str], state: dict[str, str],
    checked: bool, next_id,  # noqa: ANN001
) -> Precondition | None:
    parts = _subtraction(site.statement)
    if parts is None:
        return None
    lhs, rhs = parts
    if _base_of(lhs) not in state or not _uses_any(rhs, tainted):
        return None
    guard = establishes(site.guards, rhs, "<=", lhs)
    if not guard and checked and not site.unchecked:
        guard = ("solc >= 0.8 checked arithmetic: this subtraction reverts on "
                 "underflow, so the compiler enforces the bound")
    return Precondition(
        id=next_id("PRE"), predicate=f"{rhs} <= {lhs}", kind="ledger-subtraction",
        function=fn.name, file=fn.file, line=_line_of(fn, site.offset),
        operand=rhs, sink=" ".join(site.statement.split())[:160],
        guardedBy=guard, entryPoint=fn.is_external,
        rationale=(
            f"an untrusted value reaches `{lhs} -= {rhs}`. Subtracting more than "
            f"the ledger holds is the unchecked-subtraction bug class, so "
            f"{rhs} <= {lhs} is the precondition the write needs"),
    )


def _index_bound(
    fn: Function, site: Site, tainted: set[str], state: dict[str, str],
    checked: bool, next_id,  # noqa: ANN001
) -> list[Precondition]:
    out: list[Precondition] = []
    assign = _split_top(site.statement, ("=",))
    if assign is None:
        return out
    lhs = assign[0]
    if lhs.rstrip().endswith(("=", "!", "<", ">")):
        return out
    for m in _INDEX_RE.finditer(lhs):
        base, index = m.group(1), _norm(m.group(2))
        decl = state.get(base)
        # A mapping takes every key, so there is no bound to derive. Deriving one
        # anyway would put `caller < ledger.length` in front of every ledger
        # write in the corpus.
        if decl is None or _is_mapping(decl) or not _is_array(decl):
            continue
        if not _uses_any(index, tainted):
            continue
        guard = establishes(site.guards, index, "<", f"{base}.length")
        if not guard and checked and not site.unchecked and not _has_assembly(fn):
            guard = ("Solidity bounds-checks array indexing: an out-of-range "
                     "access reverts, so the compiler enforces the bound")
        out.append(Precondition(
            id=next_id("PRE"), predicate=f"{index} < {base}.length",
            kind="index-bound", function=fn.name, file=fn.file,
            line=_line_of(fn, site.offset), operand=index,
            sink=" ".join(site.statement.split())[:160], guardedBy=guard,
            entryPoint=fn.is_external,
            rationale=(
                f"an untrusted value indexes `{base}` on the written side. "
                f"Without {index} < {base}.length the store lands out of range"),
        ))
    return out


def _has_assembly(fn: Function) -> bool:
    return re.search(r"(?:^|\W)assembly\s*(?:\([^)]*\))?\s*\{", fn.body) is not None


def _freshness_bound(
    fn: Function, sites: Sequence[Site], tainted: set[str], next_id,  # noqa: ANN001
) -> list[Precondition]:
    """``block.timestamp <= deadline`` for a caller-supplied expiry.

    Emitted per *function*, not per statement: a deadline gates the whole call,
    and one bound per write would say the same thing many times over.
    """
    out: list[Precondition] = []
    for p in fn.params:
        if not p.name or p.name not in tainted or not _DEADLINE_RE.search(p.name):
            continue
        facts = [f for site in sites for f in site.guards]
        guard = establishes(facts, "block.timestamp", "<=", p.name)
        if not guard:
            # Any comparison relating the two is enough to say the author thought
            # about freshness; the exact direction is the reviewer's call, and
            # claiming a specific one we did not parse would suppress wrongly.
            guard = next(
                (f"{f.left} {f.op} {f.right}" for f in facts
                 if (_TIME_RE.search(f.left) and f.right == p.name)
                 or (_TIME_RE.search(f.right) and f.left == p.name)),
                "")
        out.append(Precondition(
            id=next_id("PRE"), predicate=f"block.timestamp <= {p.name}",
            kind="freshness", function=fn.name, file=fn.file, line=fn.line,
            operand=p.name, sink=f"{fn.name}(...)", guardedBy=guard,
            entryPoint=fn.is_external,
            rationale=(
                f"`{p.name}` is a caller-supplied expiry. Acting on it without "
                f"block.timestamp <= {p.name} executes an order the signer "
                f"already let lapse"),
        ))
    return out


def _counter():  # noqa: ANN202
    n = 0

    def _next(prefix: str) -> str:
        nonlocal n
        n += 1
        return f"{prefix}-{n:03d}"

    return _next


def mine_preconditions(
    sources: list[tuple[str, str]], *, max_depth: int = 6,
) -> ConstraintMining:
    """Derive the validation bounds a target's tainted state writes need. Pure.

    *sources* is the p3 ``list[(path, text)]`` model. Every function is treated
    as an entry point and its own parameters seeded as tainted — the same
    assumption ``taint.any_param()`` makes — so an internal helper's arguments
    count as untrusted. That over-approximates, in the direction that emits.
    """
    if not sources:
        return ConstraintMining(
            status="skipped",
            skippedReason="no Solidity source to derive preconditions from")
    engine = TaintEngine(sources, max_depth=max_depth)
    types_by_file = {path: state_var_types(text) for path, text in sources}
    checked_by_file = {path: solidity_is_checked(text) for path, text in sources}
    next_id = _counter()

    candidates: list[Precondition] = []
    guarded: list[Precondition] = []
    scanned = 0
    for fn in engine.functions():
        seeds = {n for n in fn.param_names if n}
        if not seeds:
            continue
        scanned += 1
        tainted = engine._propagate(fn, seeds, max_depth)  # noqa: SLF001
        state = types_by_file.get(fn.file, {})
        checked = checked_by_file.get(fn.file, False)
        sites = guarded_sites(fn.body)
        derived: list[Precondition] = []
        for site in sites:
            ledger = _ledger_bound(fn, site, tainted, state, checked, next_id)
            if ledger is not None:
                derived.append(ledger)
            derived.extend(
                _index_bound(fn, site, tainted, state, checked, next_id))
        derived.extend(_freshness_bound(fn, sites, tainted, next_id))
        for pre in derived:
            (guarded if pre.guarded else candidates).append(pre)

    return ConstraintMining(
        candidates=tuple(candidates), guarded=tuple(guarded),
        functionsScanned=scanned)


def precondition_seeds(sources: list[tuple[str, str]]) -> list[dict]:
    """The unguarded bounds as ``derive_invariants`` seeds (#3361)."""
    return mine_preconditions(sources).seeds()
