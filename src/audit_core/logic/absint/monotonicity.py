"""Monotonicity domain over the transition relation (#3101).

A large family of high-signal contract invariants are monotonicity properties
over storage: a reward index that only grows, a ``lastUpdateTime`` that never
rewinds, a nonce that only increments, a mint-only supply. They are unusually
informative because the *expected* monotonicity is frequently exactly what a bug
breaks — an index that can move backwards, a timestamp that can be rewound, a
nonce that can be reused.

``invariant_synth.monotonic`` (#2104) already mines monotonicity, but only over
an ordered *concrete* trace: it catches a rewindable index only if the fuzzer
happened to produce the decreasing sequence. This decides the same property
statically, and it needs a different shape to do it. Monotonicity is not a
property of a state but of a **transition** — it relates pre-state to post-state
— so it cannot be expressed as a plain state lattice. What is abstracted here is
the transition relation itself: per storage variable a four-point lattice
``const ⊑ {non-decreasing, non-increasing} ⊑ ⊤``, derived for each entry point
from the typed IR's storage writes (#2101) and joined across all of them to get
the contract-level verdict.

Nothing here guesses. Everything the classifier cannot read soundly is ⊤:
assembly (an ``sstore`` writes a slot this analysis cannot name), a delegatecall
(the callee writes our storage), an ``unchecked`` block (wrapping arithmetic is
not monotone), unchecked-by-pragma arithmetic, and any right-hand side outside
the recognised fragment. A verdict is also only as complete as the function set
it was given — which is why a variable nothing writes stays ``const`` and emits
*no* candidate: "nothing writes it" is exactly the shape an incomplete function
list takes, and a proof read off a partial list is a false green.

Three consumers, all cheap:

* **Generation** — ``non-decreasing`` / ``non-increasing`` verdicts become
  candidate invariants for the Houdini pool (#3093), carrying the entry points
  they were read off as provenance.
* **Expectation mismatch** — a variable whose *name* promises monotonicity
  (``...Index``, ``...Nonce``, ``last...``, ``cumulative...``, ``total...``) but
  whose verdict is not the promised direction is a p4 review lead, reported with
  the entry point and line that breaks it — not a fuzz target.
* **Monitors** — a decided direction lowers to a p10 per-block runtime monitor
  through ``invariant_monitor.lower_invariants`` (#2115): fire on any block where
  the value moved the wrong way.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from audit_core.logic.absint.engine import Lattice
from audit_core.logic.typed_ir import TypedFunction

#: The four points of the transition lattice.
CONST = "const"
NONDEC = "non-decreasing"
NONINC = "non-increasing"
TOP = "unknown"

_NO_FUNCTIONS = (
    "no functions supplied, so every variable would join to 'const', which reads "
    "as a proof that nothing moves rather than as an analysis that never ran")
_NO_STATE_VARS = "no state variables supplied, so there is no transition to abstract"
_WRAPPING_ARITHMETIC = (
    "arithmetic is unchecked for this target (pragma <0.8 without SafeMath). "
    "An addition that wraps is not monotone, so no direction can be established")

# Why a whole function's effect on *any* variable is ⊤.
_ASSEMBLY = (
    "writes through assembly. An sstore names a slot, not a variable, so a write "
    "this analysis cannot see may move any of them")
_DELEGATECALL = (
    "delegatecalls. The callee writes this contract's storage, and its transition "
    "relation is not part of the supplied function set")
# Why a function's recognised writes are ⊤ even though they parse.
_UNCHECKED = (
    "writes inside an unchecked block. Wrapping arithmetic can move a value in "
    "either direction, and the line-oriented IR cannot tell which writes are in it")

_ASSEMBLY_RE = re.compile(r"\bassembly\b|\bsstore\s*\(")
_DELEGATECALL_RE = re.compile(r"\.delegatecall\b")
_UNCHECKED_RE = re.compile(r"\bunchecked\b")

# Only an unsigned integer *scalar* is analysable: the order is total, and every
# operation below either saturates by reverting or provably cannot grow the cell.
# A mapping or array is withheld rather than approximated — its monotonicity is
# per key, which is a different claim from the one the verdict would state and
# not one the per-block monitor could check.
_UINT_TYPE_RE = re.compile(r"^uint(?:\d+)?$")

# Compound assignments whose direction is decided for an unsigned cell under
# checked arithmetic: `+=`/`-=` revert rather than wrap, `|=` only sets bits and
# `&=` only clears them, and `/=` `%=` `>>=` can never grow an unsigned value (a
# zero divisor reverts). `*=` shrinks on a zero factor, `<<=` *truncates* instead
# of reverting, and `^=` does either — all three stay ⊤.
_COMPOUND = {
    "+=": NONDEC, "|=": NONDEC,
    "-=": NONINC, "/=": NONINC, "%=": NONINC, "&=": NONINC, ">>=": NONINC,
    "*=": TOP, "^=": TOP, "<<=": TOP,
}

# Longest-first, so `<<=` wins over `<` and `=` never matches the tail of `==`.
_OPS_ALT = r"<<=|>>=|\+=|-=|\*=|/=|%=|\|=|&=|\^=|=(?!=)"

# Environment values the EVM itself keeps non-decreasing across blocks (and equal
# within one). `lastUpdateTime = block.timestamp` is the standard checkpoint
# idiom, so reading it as ⊤ would produce a name/behaviour mismatch lead on
# essentially every staking contract — a false alarm costs an auditor as much as
# a missed bug.
_MONOTONE_ENV_RE = re.compile(r"block\.(?:timestamp|number)")

# Names that promise a non-decreasing quantity. Deliberately the five families
# from the issue and nothing else — a wider net here costs an auditor a review
# lead per false match.
_MONOTONE_PREFIXES = ("last", "cumulative", "total")
_MONOTONE_SUFFIXES = ("index", "nonce")

# Entry points whose *name* says the decrease is the design, not the bug: the
# burn side of a mint-only supply, the loss report a share price is allowed to
# drop in. A mismatch reported on those would fire on every burnable token, and a
# lead that fires on every target is worth exactly nothing to the auditor.
_SANCTIONED_RE = re.compile(
    r"burn|slash|withdraw|redeem|loss|liquidat|decrease|remove|unstake|consume|"
    r"spend|reset|clear|refund", re.IGNORECASE)


class MonotonicityDomain(Lattice[str]):
    """The four-point lattice ``const ⊑ {non-decreasing, non-increasing} ⊑ ⊤``.

    ``const`` — the identity relation — is the least element: a transition that
    leaves the variable alone is both non-decreasing and non-increasing. The two
    directions are incomparable, so a contract with one growing and one shrinking
    path joins to ⊤, which is the correct answer and not a failure to analyse.
    Finite height, so ``widen`` coincides with ``join``.

    This is a lattice over the *transition* relation, not over states, so it does
    not describe the abstract values the engine's fixpoint carries — it is the
    smallest useful instance of that framing and reuses only the interface.
    """

    def bottom(self) -> str:
        return CONST

    def top(self) -> str:
        return TOP

    def join(self, x: str, y: str) -> str:
        if x == y:
            return x
        if x == CONST:
            return y
        if y == CONST:
            return x
        return TOP

    def leq(self, x: str, y: str) -> bool:
        return x == CONST or y == TOP or x == y

    def widen(self, old: str, new: str) -> str:
        # Finite height → widening is join (always terminates).
        return self.join(old, new)


@dataclass(frozen=True, slots=True)
class Write:
    """One recognised write to a storage variable, and what it does to its value."""

    function: str
    line: int
    statement: str
    direction: str

    def to_dict(self) -> dict:
        return {
            "function": self.function,
            "line": self.line,
            "statement": self.statement,
            "direction": self.direction,
        }


@dataclass(frozen=True, slots=True)
class EntryEffect:
    """One entry point's abstract effect on one storage variable."""

    function: str
    effect: str
    writes: tuple[Write, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict:
        out: dict = {
            "function": self.function,
            "effect": self.effect,
            "writes": [w.to_dict() for w in self.writes],
        }
        if self.reason:
            out["reason"] = self.reason
        return out


@dataclass(frozen=True, slots=True)
class VariableVerdict:
    """The contract-level verdict for one storage variable.

    :attr:`entries` holds only the entry points that are not ``const`` — the
    ones that actually move the variable (or that could not be read). A function
    that leaves it alone contributes ⊥ to the join and nothing to the evidence.
    """

    variable: str
    declared_type: str
    verdict: str
    entries: tuple[EntryEffect, ...] = ()

    def opaque(self) -> tuple[EntryEffect, ...]:
        """The entry points whose effect could not be read (⊤ with a reason)."""
        return tuple(e for e in self.entries if e.effect == TOP)

    def against(self, expected: str) -> tuple[EntryEffect, ...]:
        """The entry points that are not *expected* — the mismatch evidence."""
        return tuple(e for e in self.entries if e.effect != expected)

    def to_dict(self) -> dict:
        return {
            "variable": self.variable,
            "type": self.declared_type,
            "verdict": self.verdict,
            "entries": [e.to_dict() for e in self.entries],
        }


@dataclass(frozen=True, slots=True)
class MonotonicityResult:
    """Every variable's transition verdict, plus how the run went."""

    verdicts: tuple[VariableVerdict, ...] = ()
    entry_points: tuple[str, ...] = ()
    withheld: tuple[tuple[str, str], ...] = ()
    status: str = "run"
    skipped_reason: str = ""

    def decided(self) -> tuple[VariableVerdict, ...]:
        """The variables with a direction — the only ones that produce output."""
        return tuple(v for v in self.verdicts if v.verdict in (NONDEC, NONINC))

    def candidates(self) -> list[dict]:
        """The decided directions as candidate invariants for the Houdini pool.

        The ``invariant`` key and the ``monotonic`` kind match what
        ``invariant_synth`` emits, so both producers feed one pool; the entry
        points the direction was read off travel with the candidate as
        provenance, because a monotonicity is only as good as the function set
        it was joined over.
        """
        return [
            {
                "invariant": f"{v.variable} is {v.verdict}",
                "kind": "monotonic",
                "source": "monotonicity-domain",
                "variable": v.variable,
                "direction": v.verdict,
                "entryPoints": [e.function for e in v.entries],
            }
            for v in self.decided()
        ]

    def monitor_seeds(self) -> list[dict]:
        """The decided directions as p10 monitor seeds (#2115).

        A monotonicity is a two-state property, so the per-block predicate
        compares the value against ``prev_<var>`` — the same cell in the previous
        block. ``lower_invariants`` reads this dict shape directly and negates the
        comparison, so the monitor fires exactly on a block where the value moved
        the wrong way.
        """
        return [
            {
                "invariant": (f"{v.variable} >= prev_{v.variable}"
                              if v.verdict == NONDEC
                              else f"{v.variable} <= prev_{v.variable}"),
                "kind": "monotonic",
                "source": "monotonicity-domain",
            }
            for v in self.decided()
        ]

    def review_leads(self) -> list[dict]:
        """Variables whose *name* promises monotonicity the analysis cannot back.

        This goes to p4, not to the fuzz queue: a named-monotone quantity with a
        path that decreases it is a question for a reviewer, and the lead names
        the entry point and line to look at. A decrease in a function whose own
        name says it is the designed counterpart (``burn``, ``reportLoss``, …) is
        not reported — that is the protocol working, and the alarm would fire on
        every burnable token.
        """
        leads: list[dict] = []
        for v in self.verdicts:
            if v.verdict == NONDEC or not _promises_growth(v.variable):
                continue
            evidence = [e for e in v.against(NONDEC)
                        if not _SANCTIONED_RE.search(e.function)]
            if not evidence:
                continue
            decreasing = any(e.effect == NONINC for e in evidence)
            leads.append({
                "variable": v.variable,
                "expected": NONDEC,
                "verdict": v.verdict,
                "reason": (
                    f"the name of {v.variable} promises a non-decreasing quantity, "
                    + ("but an entry point decreases it"
                       if decreasing else
                       "and no entry point was shown to preserve that")),
                "evidence": [e.to_dict() for e in evidence],
            })
        return leads

    @property
    def notes(self) -> str:
        if self.status != "run":
            return f"monotonicity domain not run: {self.skipped_reason}"
        decided = self.decided()
        note = (
            f"monotonicity over {len(self.entry_points)} entry point(s): "
            f"{len(decided)} of {len(self.verdicts)} analysable variable(s) have a "
            f"direction, {len(self.review_leads())} name/behaviour mismatch(es) for p4")
        if self.withheld:
            note += (f"; {len(self.withheld)} variable(s) withheld as outside the "
                     "domain rather than approximated")
        note += ("; a direction is relative to the supplied function set, and a "
                 "write in a function that was not passed in is not accounted for")
        return note

    def to_dict(self) -> dict:
        out: dict = {
            "status": self.status,
            "entryPoints": list(self.entry_points),
            "variables": [v.to_dict() for v in self.verdicts],
            "candidates": self.candidates(),
            "reviewLeads": self.review_leads(),
            "monitorSeeds": self.monitor_seeds(),
            "withheld": [{"variable": n, "reason": r} for n, r in self.withheld],
            "notes": self.notes,
        }
        if self.skipped_reason:
            out["skippedReason"] = self.skipped_reason
        return out


def _promises_growth(name: str) -> bool:
    """Whether *name* is one of the families that promises a non-decreasing value."""
    lowered = name.lstrip("_").lower()
    return (lowered.startswith(_MONOTONE_PREFIXES)
            or lowered.endswith(_MONOTONE_SUFFIXES))


def _var_fields(var: object) -> tuple[str, str, bool]:
    """``(name, type, constant)`` from a ``StateVarNode`` or its dict form."""
    if isinstance(var, Mapping):
        return (str(var.get("name") or ""), str(var.get("type") or ""),
                bool(var.get("constant")))
    return (str(getattr(var, "name", "") or ""),
            str(getattr(var, "type", "") or ""),
            bool(getattr(var, "constant", False)))


def _unanalysable(name: str, vtype: str, is_const: bool) -> str:
    """Why *name* is outside the domain, or ``""`` when it is inside it."""
    if not name:
        return "unnamed declaration"
    if is_const:
        return "constant / immutable, not storage, so there is no transition"
    if not _UINT_TYPE_RE.match(vtype.strip()):
        return (f"declared {vtype or 'without a type'}. The domain is defined for "
                "unsigned integer scalars, whose order is total and whose "
                "arithmetic reverts instead of wrapping")
    return ""


def _opacity(fn: TypedFunction) -> tuple[str, str]:
    """``(blind_reason, wrapping_reason)`` for one function.

    A *blind* function is ⊤ for every variable whether or not it names one: an
    ``sstore`` or a delegatecall writes storage this analysis cannot attribute.
    A *wrapping* function is ⊤ only for the variables it does write, since an
    ``unchecked`` block cannot move a value the function never mentions.
    """
    blind = ""
    wrapping = ""
    for instr in fn.instrs:
        text = instr.text
        if not blind and _ASSEMBLY_RE.search(text):
            blind = _ASSEMBLY
        elif not blind and _DELEGATECALL_RE.search(text):
            blind = _DELEGATECALL
        if not wrapping and _UNCHECKED_RE.search(text):
            wrapping = _UNCHECKED
    return blind, wrapping


def _assign_direction(rhs: str, var: str) -> str:
    """The direction of ``var = rhs`` for an unsigned cell, or ⊤.

    Only the self-referential fragment is decided: ``v + t`` / ``t + v`` grows,
    ``v - t`` shrinks, and a reset to zero shrinks (0 is the bottom of an
    unsigned range). A right-hand side that mixes ``+`` and ``-``, or that does
    not mention the variable at all, is ⊤ — the analysis has no idea which way it
    moves, and reading it either way would manufacture a proof. The one
    non-self-referential exception is an environment value the chain already
    keeps non-decreasing.
    """
    rhs = rhs.strip()
    v = re.escape(var)
    if rhs == "0":
        return NONINC
    if _MONOTONE_ENV_RE.fullmatch(rhs):
        return NONDEC
    tail = r"[^+\-?,]+"
    if (re.fullmatch(rf"{v}\s*\+\s*{tail}", rhs)
            or re.fullmatch(rf"{tail}\+\s*{v}", rhs)):
        return NONDEC
    if re.fullmatch(rf"{v}\s*-\s*{tail}", rhs):
        return NONINC
    return TOP


def _writes_in(fn: TypedFunction, var: str) -> tuple[Write, ...]:
    """Every recognised write to *var* in *fn*, with its direction.

    Every instruction's text is scanned, not only the ones tagged
    ``Effect.SWRITE``: the typed IR classifies a line by the *first* effect it
    matches, so ``require(ok); v -= a;`` on one line is tagged ``REVERT`` and a
    write filtered on the tag would be dropped. Missing a write is the unsound
    direction here — it is what turns a decreasing path into a "non-decreasing"
    proof.
    """
    v = re.escape(var)
    assign_re = re.compile(rf"(?<![\w$.]){v}\s*(?P<op>{_OPS_ALT})\s*(?P<rhs>[^;]*)")
    incdec_re = re.compile(
        rf"(?<![\w$.]){v}\s*(?P<post>\+\+|--)|(?P<pre>\+\+|--)\s*{v}(?![\w$.])")
    delete_re = re.compile(rf"\bdelete\s+{v}(?![\w$.])")
    out: list[Write] = []
    for instr in fn.instrs:
        text = instr.text
        for m in incdec_re.finditer(text):
            op = m.group("post") or m.group("pre")
            out.append(Write(fn.name, instr.line, text,
                             NONDEC if op == "++" else NONINC))
        for m in assign_re.finditer(text):
            op = m.group("op")
            direction = (_assign_direction(m.group("rhs"), var) if op == "="
                         else _COMPOUND.get(op, TOP))
            out.append(Write(fn.name, instr.line, text, direction))
        if delete_re.search(text):
            # `delete v` zeroes the cell; 0 is the bottom of an unsigned range.
            out.append(Write(fn.name, instr.line, text, NONINC))
    return tuple(out)


def _entry_effect(
    fn: TypedFunction,
    var: str,
    opacity: tuple[str, str],
    dom: MonotonicityDomain,
) -> EntryEffect:
    """One function's effect on one variable: the join of its writes."""
    blind, wrapping = opacity
    if blind:
        return EntryEffect(fn.name, TOP, (), blind)
    writes = _writes_in(fn, var)
    if not writes:
        return EntryEffect(fn.name, CONST)
    if wrapping:
        return EntryEffect(fn.name, TOP, writes, _UNCHECKED)
    effect = dom.bottom()
    for w in writes:
        effect = dom.join(effect, w.direction)
    return EntryEffect(fn.name, effect, writes)


def analyze(
    functions: Sequence[TypedFunction],
    state_vars: Sequence[object],
    *,
    checked_arithmetic: bool = True,
) -> MonotonicityResult:
    """Abstract every entry point's transition relation, per storage variable.

    *functions* must be **every** function of the contract, not only the
    externally reachable ones: a write inside an internal helper is still a
    transition, and a join taken over a subset would report a direction the
    contract does not have. *state_vars* are ``StateVarNode``s (or their dict
    form) — the declared type decides what the domain can speak about.

    *checked_arithmetic* is the caller's reading of the pragma. Under a pre-0.8
    pragma without SafeMath an addition wraps, so no direction survives and the
    whole run is skipped with a reason rather than reporting directions that hold
    only until an overflow.
    """
    fns = list(functions)
    names = tuple(f.name for f in fns)
    if not fns:
        # An empty function set joins every variable to ⊥ = `const`, which would
        # read as "nothing in this contract moves" — the loudest possible false
        # green. Empty is not clean. (#3101)
        return MonotonicityResult(status="skipped", skipped_reason=_NO_FUNCTIONS)
    if not checked_arithmetic:
        return MonotonicityResult(
            entry_points=names, status="skipped",
            skipped_reason=_WRAPPING_ARITHMETIC)
    declared = [_var_fields(v) for v in state_vars]
    if not declared:
        return MonotonicityResult(
            entry_points=names, status="skipped", skipped_reason=_NO_STATE_VARS)

    dom = MonotonicityDomain()
    opacity = {f.name: _opacity(f) for f in fns}
    verdicts: list[VariableVerdict] = []
    withheld: list[tuple[str, str]] = []
    for name, vtype, is_const in declared:
        reason = _unanalysable(name, vtype, is_const)
        if reason:
            withheld.append((name, reason))
            continue
        verdict = dom.bottom()
        entries: list[EntryEffect] = []
        for fn in fns:
            effect = _entry_effect(fn, name, opacity[fn.name], dom)
            verdict = dom.join(verdict, effect.effect)
            if effect.effect != CONST:
                entries.append(effect)
        verdicts.append(VariableVerdict(name, vtype, verdict, tuple(entries)))
    return MonotonicityResult(
        verdicts=tuple(verdicts), entry_points=names, withheld=tuple(withheld))
