"""A small, dependency-free Datalog engine (#1985).

Scope (deliberately minimal, so it stays auditable and binary-free):

* **Facts** — ``pred("C", "F").`` — ground atoms whose arguments are string,
  integer or float constants.
* **Horn rules** — ``h(X) :- b1(X, Y), b2(Y).`` — with **stratified negation**
  (``not p(X)`` or ``!p(X)``).
* **Semi-naive** bottom-up evaluation to a fixpoint, stratum by stratum.
* **Safety / range restriction** — every variable in a rule head, and every
  variable under negation, must be bound by a positive body literal.
* **Why-provenance** — each derived tuple can carry the rule + the ground body
  facts that produced it (a proof tree), for #1989.

Syntax notes
------------
* A **variable** is an identifier starting with an uppercase letter or an
  underscore (``C``, ``Fn``, ``_x``); a lone ``_`` is a fresh anonymous variable.
* A **symbolic constant** is a bare lowercase identifier (``chainlink``); it is
  interned as its own string, so ``chainlink`` and ``"chainlink"`` denote the
  same value.
* Strings use double quotes with ``\\`` escapes; numbers are ``int`` or ``float``.
* Comments run to end of line after ``//`` or ``%``.

There are no built-in/arithmetic predicates: ranking and numeric handling stay in
Python (the derivation engine reads a severity constant out of a derived tuple),
which keeps evaluation pure and total. That is a deliberate v1 boundary — a
comparison builtin can be added behind a guard later if a rule needs one.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, cast

# A ground constant: the value domain of the engine.
Const = str | int | float


class DatalogError(Exception):
    """Raised for a malformed program, an unsafe rule, or non-stratifiable negation."""


@dataclass(frozen=True)
class Var:
    """A logical variable (unbound until a rule binds it during evaluation)."""

    name: str


@dataclass(frozen=True)
class Atom:
    """A predicate applied to terms, e.g. ``candidate_invariant(C, "x", 9)``."""

    pred: str
    args: tuple[Var | Const, ...]

    @property
    def is_ground(self) -> bool:
        return all(not isinstance(a, Var) for a in self.args)


@dataclass(frozen=True)
class Literal:
    """A body literal — a (possibly negated) atom."""

    atom: Atom
    negated: bool = False


@dataclass(frozen=True)
class Rule:
    """A Horn rule ``head :- body`` (a fact is a rule with an empty body)."""

    head: Atom
    body: tuple[Literal, ...] = ()
    # The original source text, kept for provenance rendering.
    source: str = ""


# ── Derivation / provenance ─────────────────────────────────────────────────


@dataclass
class Derivation:
    """A proof that a fact holds: the rule that fired and the premises it used.

    A base (EDB) fact has ``rule is None`` and no premises; a derived (IDB) fact
    names the rule and lists the derivations of the ground body facts that
    satisfied it. This is the why-provenance a reviewer inspects (#1989).
    """

    pred: str
    args: tuple[Const, ...]
    rule: str | None = None
    premises: list[Derivation] = field(default_factory=list)

    def explain(self, indent: int = 0) -> str:
        """A human-readable multi-line proof tree."""
        pad = "  " * indent
        head = f"{pad}{self.pred}({', '.join(_fmt(a) for a in self.args)})"
        if self.rule is None:
            return f"{head}  [fact]"
        lines = [f"{head}  [via {self.rule}]"]
        lines += [p.explain(indent + 1) for p in self.premises]
        return "\n".join(lines)


def _fmt(v: Const) -> str:
    return f'"{v}"' if isinstance(v, str) else str(v)


# ── Parser ──────────────────────────────────────────────────────────────────

_TOKEN_RE = re.compile(
    r"""
      (?P<WS>\s+)
    | (?P<COMMENT>//[^\n]*|%[^\n]*)
    | (?P<STRING>"(?:\\.|[^"\\])*")
    | (?P<NUMBER>-?\d+\.\d+|-?\d+)
    | (?P<IMPLIES>:-)
    | (?P<IDENT>[A-Za-z_][A-Za-z0-9_]*)
    | (?P<LPAREN>\()
    | (?P<RPAREN>\))
    | (?P<COMMA>,)
    | (?P<DOT>\.)
    | (?P<BANG>!)
    """,
    re.VERBOSE,
)


@dataclass
class _Tok:
    kind: str
    value: str
    pos: int


def _tokenize(text: str) -> list[_Tok]:
    toks: list[_Tok] = []
    i = 0
    n = len(text)
    while i < n:
        m = _TOKEN_RE.match(text, i)
        if not m:
            raise DatalogError(f"unexpected character {text[i]!r} at offset {i}")
        i = m.end()
        kind = m.lastgroup or ""
        if kind in ("WS", "COMMENT"):
            continue
        toks.append(_Tok(kind, m.group(), m.start()))
    return toks


def _unescape(s: str) -> str:
    # s includes the surrounding quotes.
    return s[1:-1].encode().decode("unicode_escape")


class _Parser:
    def __init__(self, toks: list[_Tok]) -> None:
        self.toks = toks
        self.i = 0
        self._anon = 0

    def _peek(self) -> _Tok | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def _next(self) -> _Tok:
        if self.i >= len(self.toks):
            raise DatalogError("unexpected end of program")
        t = self.toks[self.i]
        self.i += 1
        return t

    def _expect(self, kind: str) -> _Tok:
        t = self._next()
        if t.kind != kind:
            raise DatalogError(f"expected {kind}, got {t.kind} ({t.value!r}) at offset {t.pos}")
        return t

    def _term(self) -> Var | Const:
        t = self._next()
        if t.kind == "STRING":
            return _unescape(t.value)
        if t.kind == "NUMBER":
            return float(t.value) if ("." in t.value) else int(t.value)
        if t.kind == "IDENT":
            if t.value == "_":
                self._anon += 1
                return Var(f"_ANON_{self._anon}")
            if t.value[0].isupper() or t.value[0] == "_":
                return Var(t.value)
            return t.value  # bare lowercase identifier → symbolic constant
        raise DatalogError(f"expected a term, got {t.kind} ({t.value!r}) at offset {t.pos}")

    def _atom(self) -> Atom:
        name = self._expect("IDENT")
        if name.value == "not":
            raise DatalogError(f"'not' cannot be a predicate name at offset {name.pos}")
        self._expect("LPAREN")
        args: list[Var | Const] = [self._term()]
        while True:
            t = self._peek()
            if t is None or t.kind != "COMMA":
                break
            self._next()
            args.append(self._term())
        self._expect("RPAREN")
        return Atom(name.value, tuple(args))

    def _literal(self) -> Literal:
        t = self._peek()
        negated = False
        if t is not None and t.kind == "BANG":
            self._next()
            negated = True
        elif t is not None and t.kind == "IDENT" and t.value == "not":
            self._next()
            negated = True
        return Literal(self._atom(), negated)

    def parse(self) -> tuple[list[Atom], list[Rule]]:
        facts: list[Atom] = []
        rules: list[Rule] = []
        while self._peek() is not None:
            head = self._atom()
            t = self._next()
            if t.kind == "DOT":
                if not head.is_ground:
                    raise DatalogError(
                        f"a fact must be ground: {head.pred}(...) at offset {t.pos}")
                facts.append(head)
                continue
            if t.kind != "IMPLIES":
                raise DatalogError(
                    f"expected '.' or ':-' after head, got {t.kind} at offset {t.pos}")
            body: list[Literal] = [self._literal()]
            while True:
                nt = self._next()
                if nt.kind == "DOT":
                    break
                if nt.kind != "COMMA":
                    raise DatalogError(
                        f"expected ',' or '.' in rule body, got {nt.kind} at offset {nt.pos}")
                body.append(self._literal())
            src = _render_rule(head, body)
            _check_safety(head, body, src)
            rules.append(Rule(head, tuple(body), src))
        return facts, rules


def _render_atom(a: Atom) -> str:
    parts = [x.name if isinstance(x, Var) else _fmt(x) for x in a.args]
    return f"{a.pred}({', '.join(parts)})"


def _render_rule(head: Atom, body: list[Literal]) -> str:
    body_s = ", ".join(
        ("!" if lit.negated else "") + _render_atom(lit.atom) for lit in body)
    return f"{_render_atom(head)} :- {body_s}"


def _vars_of(atom: Atom) -> set[str]:
    return {a.name for a in atom.args if isinstance(a, Var)}


def _check_safety(head: Atom, body: list[Literal], src: str) -> None:
    if head.pred in _BUILTIN_PREDS:
        raise DatalogError(
            f"'{head.pred}' is a reserved comparison builtin and cannot be a rule head: {src}")
    # Only positive, non-builtin literals bind variables (builtins test bound values).
    pos_vars: set[str] = set()
    for lit in body:
        if not lit.negated and lit.atom.pred not in _BUILTIN_PREDS:
            pos_vars |= _vars_of(lit.atom)
    unbound_head = _vars_of(head) - pos_vars
    if unbound_head:
        raise DatalogError(
            f"unsafe rule (head variable(s) {sorted(unbound_head)} not bound by a "
            f"positive body literal): {src}")
    for lit in body:
        is_builtin = lit.atom.pred in _BUILTIN_PREDS
        if is_builtin and len(lit.atom.args) != 2:
            raise DatalogError(
                f"comparison builtin '{lit.atom.pred}' takes exactly 2 arguments: {src}")
        if lit.negated or is_builtin:
            unbound = _vars_of(lit.atom) - pos_vars
            if unbound:
                kind = "negated" if lit.negated else "comparison"
                raise DatalogError(
                    f"unsafe rule ({kind} variable(s) {sorted(unbound)} not bound "
                    f"by a positive body literal): {src}")


def parse_program(text: str) -> tuple[list[Atom], list[Rule]]:
    """Parse Datalog source into ``(ground_facts, rules)``."""
    return _Parser(_tokenize(text)).parse()


# ── Comparison builtins ─────────────────────────────────────────────────────
#
# ``lt``/``le``/``gt``/``ge``/``eq``/``ne`` are body *constraints*, not fact
# predicates: they test values already bound by the positive body literals
# (range restriction still requires every variable bound by a positive literal),
# so evaluation stays safe and total. They are reserved names — a rule cannot use
# them as a head or a fact predicate. Added for detectors that need a numeric
# threshold (operand width in arithmetic_scan, solc version ranges in pragma). (#2010)
_BUILTIN_PREDS = frozenset({"lt", "le", "gt", "ge", "eq", "ne"})


def _eval_builtin(pred: str, a: Const, b: Const) -> bool:
    # Cross-type comparison (str vs int) is intentional — the try/except turns an
    # incomparable ordering into "does not hold" rather than a crash — so the
    # operands are compared as Any and a TypeError is caught.
    x = cast("Any", a)
    y = cast("Any", b)
    try:
        if pred == "lt":
            return bool(x < y)
        if pred == "le":
            return bool(x <= y)
        if pred == "gt":
            return bool(x > y)
        if pred == "ge":
            return bool(x >= y)
        if pred == "eq":
            return bool(x == y)
        return bool(x != y)  # ne
    except TypeError:
        # incomparable operands (e.g. str vs int) — the ordering does not hold
        return False


def _arg_value(term: Var | Const, subst: dict[str, Const]) -> Const:
    return subst[term.name] if isinstance(term, Var) else term


# ── Evaluation ──────────────────────────────────────────────────────────────


def _stratify(rules: list[Rule], preds: set[str]) -> dict[str, int]:
    """Assign each predicate a stratum; raise on negation inside a recursive cycle.

    A positive body edge keeps the head at least at the body's stratum; a negated
    edge forces it strictly higher. If that never settles (more passes than
    predicates), negation is tangled in a recursive cycle and the program has no
    stratified least model.
    """
    stratum: dict[str, int] = dict.fromkeys(preds, 0)
    n = len(preds)
    changed = True
    passes = 0
    while changed:
        changed = False
        passes += 1
        for rule in rules:
            hp = rule.head.pred
            for lit in rule.body:
                if lit.atom.pred in _BUILTIN_PREDS:
                    continue  # a constraint, not a predicate edge
                need = stratum[lit.atom.pred] + (1 if lit.negated else 0)
                if need > stratum[hp]:
                    stratum[hp] = need
                    changed = True
        if passes > n + 1:
            raise DatalogError(
                "program is not stratifiable: negation appears inside a recursive cycle")
    return stratum


def _unify(
    pattern: tuple[Var | Const, ...],
    fact: tuple[Const, ...],
    subst: dict[str, Const],
) -> dict[str, Const] | None:
    if len(pattern) != len(fact):
        return None
    out = subst
    copied = False
    for p, v in zip(pattern, fact, strict=True):
        if isinstance(p, Var):
            if p.name in out:
                if out[p.name] != v:
                    return None
            else:
                if not copied:
                    out = dict(out)
                    copied = True
                out[p.name] = v
        elif p != v:
            return None
    return out


def _ground(atom: Atom, subst: dict[str, Const]) -> tuple[Const, ...]:
    return tuple(subst[a.name] if isinstance(a, Var) else a for a in atom.args)


# A single derivation result: the ground head args + the positive premises used.
_Premise = tuple[str, tuple[Const, ...]]
_Derived = tuple[tuple[Const, ...], list[_Premise]]


class _Evaluator:
    def __init__(
        self,
        rules: list[Rule],
        facts: dict[str, set[tuple[Const, ...]]],
        provenance: bool,
    ) -> None:
        self.rules = rules
        self.facts = facts
        self.provenance = provenance
        self.prov: dict[tuple[str, tuple[Const, ...]], Derivation] = {}

    def _record(
        self, head_pred: str, head_args: tuple[Const, ...], rule: Rule,
        premises: list[_Premise],
    ) -> None:
        if not self.provenance:
            return
        key = (head_pred, head_args)
        if key in self.prov:
            return  # first derivation wins (one proof is enough)
        self.prov[key] = Derivation(
            head_pred, head_args, rule.source,
            [self.prov[p] for p in premises if p in self.prov],
        )

    def _derive(
        self, rule: Rule, delta_index: int | None, delta_source: set[tuple[Const, ...]] | None,
    ) -> list[_Derived]:
        """All head instantiations of *rule* over current facts.

        When *delta_index* is set, positive body literal #delta_index draws only
        from *delta_source* (the semi-naive incremental join); the rest draw from
        the full fact set. Negated literals are checked last, against full facts.
        """
        pos = [lit for lit in rule.body
               if not lit.negated and lit.atom.pred not in _BUILTIN_PREDS]
        neg = [lit for lit in rule.body
               if lit.negated and lit.atom.pred not in _BUILTIN_PREDS]
        builtins = [lit for lit in rule.body if lit.atom.pred in _BUILTIN_PREDS]
        out: list[_Derived] = []

        def rec(i: int, subst: dict[str, Const], used: list[_Premise]) -> None:
            if i == len(pos):
                # Comparison constraints — all operands are bound by now.
                for bl in builtins:
                    ok = _eval_builtin(
                        bl.atom.pred, _arg_value(bl.atom.args[0], subst),
                        _arg_value(bl.atom.args[1], subst))
                    if bl.negated:
                        ok = not ok
                    if not ok:
                        return
                for nl in neg:
                    if _ground(nl.atom, subst) in self.facts.get(nl.atom.pred, set()):
                        return
                out.append((_ground(rule.head, subst), list(used)))
                return
            lit = pos[i]
            if delta_index is not None and i == delta_index:
                source = delta_source or set()
            else:
                source = self.facts.get(lit.atom.pred, set())
            for fact_args in source:
                new_subst = _unify(lit.atom.args, fact_args, subst)
                if new_subst is not None:
                    used.append((lit.atom.pred, fact_args))
                    rec(i + 1, new_subst, used)
                    used.pop()

        rec(0, {}, [])
        return out

    def _add(self, rule: Rule, results: list[_Derived], delta: dict[str, set[tuple[Const, ...]]]) -> None:
        known = self.facts.setdefault(rule.head.pred, set())
        for hargs, premises in results:
            if hargs not in known:
                known.add(hargs)
                delta[rule.head.pred].add(hargs)
                self._record(rule.head.pred, hargs, rule, premises)

    def run(self, stratum: dict[str, int]) -> None:
        max_s = max(stratum.values(), default=0)
        for s in range(max_s + 1):
            rules_s = [r for r in self.rules if stratum[r.head.pred] == s]
            recursive_preds = {p for p, st in stratum.items() if st == s}
            # Naive first pass seeds the deltas.
            delta: dict[str, set[tuple[Const, ...]]] = defaultdict(set)
            for rule in rules_s:
                self._add(rule, self._derive(rule, None, None), delta)
            # Semi-naive iteration: a new fact must use at least one delta fact.
            while any(delta.values()):
                cur = delta
                delta = defaultdict(set)
                for rule in rules_s:
                    pos = [lit for lit in rule.body
                           if not lit.negated and lit.atom.pred not in _BUILTIN_PREDS]
                    for j, lit in enumerate(pos):
                        if lit.atom.pred not in recursive_preds:
                            continue
                        src = cur.get(lit.atom.pred)
                        if not src:
                            continue
                        self._add(rule, self._derive(rule, j, src), delta)


def _sort_key(t: tuple[Const, ...]) -> tuple[str, ...]:
    return tuple(repr(x) for x in t)


@dataclass
class Model:
    """The materialised least model: all derived facts, plus optional provenance."""

    facts: dict[str, set[tuple[Const, ...]]]
    provenance: dict[tuple[str, tuple[Const, ...]], Derivation] = field(default_factory=dict)

    def query(self, pred: str) -> list[tuple[Const, ...]]:
        """All tuples of *pred*, in a deterministic order."""
        return sorted(self.facts.get(pred, set()), key=_sort_key)

    def contains(self, pred: str, args: tuple[Const, ...]) -> bool:
        return args in self.facts.get(pred, set())

    def why(self, pred: str, args: tuple[Const, ...]) -> Derivation | None:
        """The proof tree for a derived tuple, if provenance was requested."""
        return self.provenance.get((pred, args))


class Datalog:
    """Programmatic engine: add facts (from Python) and rules (from text), then run.

    Facts usually come from an audit-core fact extractor (structured artefacts),
    rules from a ``.dl`` ruleset file — so a phase's policy lives in the rules,
    not in Python control flow.
    """

    def __init__(self) -> None:
        self._facts: dict[str, set[tuple[Const, ...]]] = defaultdict(set)
        self._rules: list[Rule] = []

    def add_program(self, text: str) -> Datalog:
        """Parse *text* and add its facts and rules."""
        facts, rules = parse_program(text)
        for a in facts:
            self._facts[a.pred].add(cast("tuple[Const, ...]", tuple(a.args)))
        self._rules.extend(rules)
        return self

    def add_rules(self, text: str) -> Datalog:
        """Alias for :meth:`add_program` (reads naturally for a rules-only file)."""
        return self.add_program(text)

    def add_fact(self, pred: str, args: tuple[Const, ...] | list[Const]) -> Datalog:
        """Add a single ground fact programmatically."""
        self._facts[pred].add(tuple(args))
        return self

    def add_facts(self, pred: str, rows: list[tuple[Const, ...]]) -> Datalog:
        for r in rows:
            self._facts[pred].add(tuple(r))
        return self

    def run(self, *, provenance: bool = False) -> Model:
        facts: dict[str, set[tuple[Const, ...]]] = {k: set(v) for k, v in self._facts.items()}
        preds: set[str] = set(facts)
        for rule in self._rules:
            preds.add(rule.head.pred)
            for lit in rule.body:
                if lit.atom.pred not in _BUILTIN_PREDS:
                    preds.add(lit.atom.pred)
        for p in preds:
            facts.setdefault(p, set())
        stratum = _stratify(self._rules, preds)
        ev = _Evaluator(self._rules, facts, provenance)
        # Seed provenance for base facts so derived proofs can reference them.
        if provenance:
            for pred, rows in self._facts.items():
                for row in rows:
                    ev.prov[(pred, row)] = Derivation(pred, row, None, [])
        ev.run(stratum)
        return Model(ev.facts, ev.prov)


def solve(
    text: str,
    *,
    facts: dict[str, list[tuple[Const, ...]]] | None = None,
    provenance: bool = False,
) -> Model:
    """One-shot convenience: build an engine from *text* (+ optional *facts*) and run."""
    engine = Datalog().add_program(text)
    for pred, rows in (facts or {}).items():
        engine.add_facts(pred, rows)
    return engine.run(provenance=provenance)
