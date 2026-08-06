"""Phase 3 - backward slice / dependency cone over the def-use model (#3360).

audit-core had only the *forward* half of slicing. ``taint.py`` (#548) answers
"does a tainted source reach a sink?" — source to sink, forward def-use — and
``graph_analysis`` builds *call*-graph reachability, not variable-level data
dependency. The backward question was absent: given a high-value target storage
variable (``totalSupply``, a custody ledger, a suspicious site), which variables
and statements can affect it?

That question has a concrete consumer. The relational domains are O(n^2) to
O(n^3) — the octagon (#3351) *refuses* to be built over more than
``MAX_PACK_VARIABLES`` slots, and relational Houdini (#3356) caps its zone the
same way — so all of them need a **minimal variable pack**, and the only supplier
was ``pack_from_custody``. But ``custody_structure`` (#3323) yields the
*ledgers*; a pack needs the transitive set of variables that **influence** them,
which is a different set and usually a more useful one: the other half of an
accounting relation is frequently a counter or a config knob that custody ranks
last or drops.

How it works
------------
The forward pass propagates taint along ``lhs := rhs``; this runs the same
relation in reverse. A **frame** pairs a variable with the function it is scoped
to (a storage cell is scoped to no function and so is global), and the worklist
expands a frame into everything an assignment to it reads:

- a storage cell is written from *any* function, so every function is searched;
- a local or parameter is resolved inside its own function;
- a **parameter** additionally pulls in the argument expressions at every call
  site of its function, which is the reverse of ``TaintEngine._seed_params`` and
  is how the cone crosses a call boundary *backwards*;
- an internal call on the right-hand side pulls in what the callee **returns**,
  so ``total = _quote(x)`` reaches whatever ``_quote`` reads.

The soundness line, which is not negotiable
-------------------------------------------
The taint model "trades soundness for zero-dependency, best-effort
inter-procedural reasoning" — regex plus brace matching, no compiler. A slice
built on it is **unsound**: it can miss a dependency through inline assembly, a
``delegatecall``, or a storage-pointer alias.

So this is a **scoping heuristic and never a soundness boundary**. Packing a
relational domain with an incomplete slice derives *fewer* candidates, which is a
false negative in derivation and is acceptable. It must never back a claim that
"nothing outside the slice can affect this" — that would be unsound, and it is
why nothing here is named ``unaffected`` and why :attr:`BackwardSlice.incomplete`
records every construct the walk could not follow. Candidates and leads, never
proofs, exactly like every other heuristic pass here.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from audit_core.phases.p3_automated_triage.taint import (
    Function,
    TaintEngine,
    _assignments,
    _calls_in,
    _statements,
)

__all__ = [
    "ConeVariable",
    "BackwardSlice",
    "backward_slice",
    "slice_sources",
    "slice_repo",
]

#: A storage cell belongs to no function frame: it is written from anywhere.
_GLOBAL = ""

#: The pseudo-variable standing for "whatever this function returns". Giving the
#: return value a frame keeps the worklist uniform instead of needing a second
#: kind of expansion for a call on the right-hand side.
_RETURN = "<return>"

#: Frames expanded before the walk stops. The same bound ``TaintEngine`` uses for
#: its forward hops, for the same reason: a cone that never terminates is not a
#: pack, and a truncated one is recorded rather than passed off as complete.
_MAX_DEPTH = 6

#: Hard cap on cone size. A pack is the point of this pass; a cone of 400 names
#: is not one, and silently returning it would push the cap decision onto a
#: consumer that has already declared it cannot take one.
_MAX_VARIABLES = 64

_IDENT_RE = re.compile(r"[A-Za-z_]\w*")
#: A member tail (``.sender``, ``.length``). Dropped before reading identifiers
#: so ``msg.sender`` contributes ``msg`` (then filtered) and not ``sender``.
_MEMBER_RE = re.compile(r"\.\s*[A-Za-z_]\w*")
#: A callee token. Removed before reading identifiers, because a call's *name* is
#: not a variable that influences anything; the call itself is followed
#: separately, through the callee's returns.
_CALLEE_RE = re.compile(r"\b[A-Za-z_]\w*\s*\(")

#: Tokens that look like identifiers in an expression but name no variable.
_NOT_A_VARIABLE = frozenset({
    "msg", "block", "tx", "this", "super", "abi", "type", "new", "delete",
    "payable", "address", "bool", "string", "bytes", "byte", "mapping",
    "memory", "calldata", "storage", "true", "false", "wei", "gwei", "ether",
    "seconds", "minutes", "hours", "days", "weeks", "return", "if", "else",
    "for", "while", "require", "assert", "revert", "emit", "unchecked",
    "assembly", "constant", "immutable", "public", "private", "internal",
    "external", "view", "pure",
})
_SIZED_TYPE_RE = re.compile(r"u?int\d*|bytes\d+|u?fixed(?:\d+x\d+)?")

#: Constructs the def-use walk cannot follow, and what each one costs.
_OPAQUE = (
    (re.compile(r"(?:^|\W)assembly\s*(?:\([^)]*\))?\s*\{"),
     "uses inline assembly, whose storage writes the def-use model does not read"),
    (re.compile(r"\.delegatecall\b"),
     "delegatecalls, so another contract's code can write this storage"),
    (re.compile(r"\bstorage\s+[A-Za-z_]\w*\s*="),
     "takes a storage pointer, and a write through the alias is not tracked"),
)


@dataclass(frozen=True, slots=True)
class ConeVariable:
    """One variable in the dependency cone, and how far from the target it is.

    ``depth`` is the number of def-use hops from the target, so 0 is the target
    itself and the ordering by depth is the pack priority a relational domain
    wants: the nearest influence first.
    """

    name: str
    kind: str  # target | state | param | local
    depth: int
    functions: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "depth": self.depth,
            "functions": list(self.functions),
        }


@dataclass(frozen=True, slots=True)
class BackwardSlice:
    """The transitive data-dependency closure of one target variable.

    An empty ``variables`` with ``status == "skipped"`` is a walk that never
    started (no such variable in the sources); an empty one with
    ``status == "run"`` is a target nothing writes. Collapsing the two would let
    an unparsed contract read as one with no dependencies, which is the "empty is
    not clean" rule this repo applies to every pass.
    """

    target: str = ""
    variables: tuple[ConeVariable, ...] = ()
    statements: tuple[str, ...] = ()
    functions: tuple[str, ...] = ()
    incomplete: tuple[str, ...] = ()
    status: str = "run"  # run | skipped
    skippedReason: str = ""

    @property
    def names(self) -> tuple[str, ...]:
        """Every cone variable, nearest first."""
        return tuple(v.name for v in self.variables)

    def pack(self, limit: int = 0) -> tuple[str, ...]:
        """The cone's **storage** cells, nearest first — the variable pack.

        Only storage survives, because that is what a contract invariant relates
        and what a state sample carries; a local that shuttles a value between
        two slots is in the cone and is not a pack member. The target leads, so a
        consumer that caps the pack keeps the cell the slice was taken for.
        """
        cells = tuple(v.name for v in self.variables if v.kind in ("target", "state"))
        return cells[:limit] if limit > 0 else cells

    @property
    def notes(self) -> str:
        if self.status != "run":
            return f"backward slice not run: {self.skippedReason}"
        note = (
            f"backward slice of {self.target}: {len(self.variables)} variable(s) "
            f"in the dependency cone across {len(self.functions)} function(s), "
            f"{len(self.pack())} of them storage cells. This is a scoping "
            "heuristic built on a best-effort def-use model, so it bounds where "
            "to look and never establishes that anything outside it is unable to "
            "affect the target")
        if self.incomplete:
            note += (f"; {len(self.incomplete)} dependency path(s) the model "
                     f"cannot follow: {'; '.join(self.incomplete)}")
        return note

    def to_dict(self) -> dict:
        out = {
            "status": self.status,
            "target": self.target,
            "variables": [v.to_dict() for v in self.variables],
            "pack": list(self.pack()),
            "statements": list(self.statements),
            "functions": list(self.functions),
            "incomplete": list(self.incomplete),
            "notes": self.notes,
        }
        if self.skippedReason:
            out["skippedReason"] = self.skippedReason
        return out


@dataclass(frozen=True, slots=True)
class _Frame:
    """A variable in the scope it is resolved in; ``function`` is ``""`` for storage."""

    function: str
    variable: str


def _reads(expression: str) -> list[str]:
    """The variable names *expression* reads, in written order.

    Callee tokens and member tails go first, so ``rate(msg.sender) * base``
    contributes ``base`` and not ``rate``, ``msg`` or ``sender``. A name this
    drops is either followed separately (a call) or is not a variable at all.
    """
    text = _CALLEE_RE.sub("(", str(expression or ""))
    text = _MEMBER_RE.sub("", text)
    out: dict[str, None] = {}
    for name in _IDENT_RE.findall(text):
        if name in _NOT_A_VARIABLE or _SIZED_TYPE_RE.fullmatch(name):
            continue
        out.setdefault(name, None)
    return list(out)


def _incomplete_notes(functions: Sequence[Function]) -> list[str]:
    """What the def-use walk cannot follow anywhere in the model.

    Scanned over **every** parsed function, not only the ones the cone reached,
    and that is the point. A function that writes the target through inline
    assembly is invisible to the walk *precisely because* the walk never sees it
    write anything, so restricting the scan to touched functions would report a
    clean slice on the one contract shape where the slice is least trustworthy.
    Incompleteness is a property of the model, not of the path taken through it.
    """
    out: list[str] = []
    for fn in functions:
        out.extend(f"{fn.name} {why}" for pattern, why in _OPAQUE
                   if pattern.search(fn.body))
    return out


class _Model:
    """The parsed source model the walk queries; built once, then only read."""

    def __init__(self, functions: Sequence[Function], state: Iterable[str]) -> None:
        self.functions = tuple(functions)
        self.state = frozenset(state)
        self.known = frozenset(fn.name for fn in self.functions)
        self.assigns = {id(fn): _assignments(fn.body) for fn in self.functions}
        self.returns = {id(fn): _return_expressions(fn) for fn in self.functions}

    def named(self, name: str) -> list[Function]:
        return [fn for fn in self.functions if fn.name == name]

    def scope(self, frame: _Frame) -> list[Function]:
        """Where an assignment to *frame*'s variable can live.

        A storage cell is written from anywhere, so every function is searched.
        Scoping a local to its own function is what keeps an unrelated variable
        that happens to share a name out of the cone.
        """
        return list(self.functions) if frame.function == _GLOBAL \
            else self.named(frame.function)

    def resolve(self, fn: Function, name: str) -> tuple[_Frame, str]:
        """*name* read inside *fn*, as a frame and its kind."""
        if name in self.state:
            return _Frame(_GLOBAL, name), "state"
        if name in fn.param_names:
            return _Frame(fn.name, name), "param"
        return _Frame(fn.name, name), "local"


def _return_expressions(fn: Function) -> list[str]:
    """Every expression *fn* returns, plus its named returns as bare reads."""
    out = [m.group(1) for m in
           (re.match(r"\s*return\b(.*)", stmt) for stmt in _statements(fn.body))
           if m is not None]
    out.extend(fn.return_names)
    return out


def backward_slice(
    functions: Sequence[Function],
    state_vars: Iterable[str],
    target: str,
    *,
    max_depth: int = _MAX_DEPTH,
    max_variables: int = _MAX_VARIABLES,
) -> BackwardSlice:
    """The transitive data-dependency closure of *target* (#3360). Pure.

    *target* is a storage cell name. The walk is breadth-first, so ``depth`` is
    the shortest def-use distance and the result is ordered nearest-influence
    first, which is exactly the priority a capped variable pack needs.

    Nothing here raises. An unknown target, an unparsed body and a cone that hits
    a cap all come back as a recorded status or an ``incomplete`` note, because
    this feeds a derivation lane and a slice that blew up would take the lane with
    it.
    """
    cell = str(target or "").strip()
    model = _Model(functions, state_vars)
    if not cell:
        return BackwardSlice(
            status="skipped",
            skippedReason="no target variable was named, so there is no cone to walk")
    if not model.functions:
        return BackwardSlice(
            target=cell, status="skipped",
            skippedReason=("no function bodies were parsed from the sources, so "
                           "the def-use relation is empty and a cone would be a "
                           "statement about the parser rather than the contract"))

    seed = _Frame(_GLOBAL, cell) if cell in model.state else None
    if seed is None:
        # A local scoped to one function is a legitimate slice target too, but it
        # has to be found rather than assumed: naming a cell no function declares
        # would otherwise walk nothing and report a clean, empty cone.
        holder = next((fn for fn in model.functions
                       if cell in fn.param_names
                       or any(cell in names
                              for names, _ in model.assigns[id(fn)])), None)
        if holder is None:
            return BackwardSlice(
                target=cell, status="skipped",
                skippedReason=(f"{cell} is neither a state variable nor assigned "
                               "in any parsed function, so nothing in the "
                               "def-use relation reaches it"))
        seed = _Frame(holder.name, cell)

    found: dict[str, ConeVariable] = {
        cell: ConeVariable(cell, "target", 0, ())}
    frames: dict[str, tuple[str, ...]] = {cell: ()}
    statements: dict[str, None] = {}
    touched: dict[str, None] = {}
    incomplete: dict[str, None] = dict.fromkeys(
        _incomplete_notes(model.functions))
    seen: set[_Frame] = {seed}
    frontier: list[_Frame] = [seed]
    over_cap = False
    over_depth = False

    for depth in range(1, max_depth + 1):
        nxt: list[_Frame] = []
        for frame in frontier:
            for child, kind, fn, statement in _expand(frame, model):
                if fn is not None:
                    touched.setdefault(fn.name, None)
                if statement:
                    statements.setdefault(statement, None)
                if child in seen:
                    continue
                seen.add(child)
                if child.variable == _RETURN:
                    nxt.append(child)
                    continue
                if child.variable not in found:
                    if len(found) >= max_variables:
                        over_cap = True
                        continue
                    found[child.variable] = ConeVariable(
                        child.variable, kind, depth, ())
                where = frames.get(child.variable, ())
                if child.function and child.function not in where:
                    frames[child.variable] = (*where, child.function)
                nxt.append(child)
        if not nxt:
            break
        frontier = nxt
        over_depth = depth == max_depth
    if over_depth:
        incomplete.setdefault(
            f"the walk stopped at {max_depth} def-use hop(s), so an influence "
            "further out is not in the cone", None)
    if over_cap:
        incomplete.setdefault(
            f"the cone hit its {max_variables}-variable cap, so it is a prefix of "
            "the real dependency set", None)

    ordered = sorted(found.values(), key=lambda v: v.depth)
    return BackwardSlice(
        target=cell,
        variables=tuple(
            ConeVariable(v.name, v.kind, v.depth, frames.get(v.name, ()))
            for v in ordered),
        statements=tuple(statements),
        functions=tuple(sorted(touched)),
        incomplete=tuple(incomplete))


def _expand(
    frame: _Frame, model: _Model,
) -> list[tuple[_Frame, str, Function | None, str]]:
    """Everything that can flow into *frame*: ``(child, kind, function, statement)``."""
    out: list[tuple[_Frame, str, Function | None, str]] = []
    if frame.variable == _RETURN:
        for fn in model.named(frame.function):
            for expression in model.returns[id(fn)]:
                for name in _reads(expression):
                    child, kind = model.resolve(fn, name)
                    out.append((child, kind, fn, f"{fn.name}: return {expression.strip()}"))
        return out
    for fn in model.scope(frame):
        for names, rhs in model.assigns[id(fn)]:
            if frame.variable not in names:
                continue
            statement = f"{fn.name}: {frame.variable} = {rhs.strip()}"
            for name in _reads(rhs):
                child, kind = model.resolve(fn, name)
                out.append((child, kind, fn, statement))
            for call in _calls_in(rhs, model.known):
                out.append((_Frame(call.callee, _RETURN), "local", fn, statement))
    out.extend(_expand_parameter(frame, model))
    return out


def _expand_parameter(
    frame: _Frame, model: _Model,
) -> list[tuple[_Frame, str, Function | None, str]]:
    """A parameter's influences are the arguments at every call site of its function.

    This is ``TaintEngine._seed_params`` run backwards, and it is what makes the
    cone cross a call boundary: without it a slice of ``totalShares`` stops at the
    helper's parameter and never reaches the caller's variable that supplied it.
    """
    out: list[tuple[_Frame, str, Function | None, str]] = []
    if frame.function == _GLOBAL:
        return out
    for callee in model.named(frame.function):
        params = callee.param_names
        if frame.variable not in params:
            continue
        slot = params.index(frame.variable)
        for caller in model.functions:
            for call in _calls_in(caller.body, model.known):
                if call.callee != callee.name or slot >= len(call.args):
                    continue
                argument = call.args[slot]
                statement = (f"{caller.name}: {callee.name}(... {argument.strip()} "
                             f"...) binds {frame.variable}")
                for name in _reads(argument):
                    child, kind = model.resolve(caller, name)
                    out.append((child, kind, caller, statement))
    return out


def slice_sources(
    sources: Sequence[tuple[str, str]],
    target: str,
    *,
    max_depth: int = _MAX_DEPTH,
    max_variables: int = _MAX_VARIABLES,
) -> BackwardSlice:
    """The cone of *target* over a p3 ``list[(path, text)]`` source model.

    The parse is ``TaintEngine``'s, so the forward and backward halves of the
    slice read exactly the same def-use model rather than two that drift.
    """
    engine = TaintEngine(list(sources))
    state: set[str] = set()
    for path, _text in sources:
        state |= engine.state_vars(path)
    return backward_slice(engine.functions(), state, target,
                          max_depth=max_depth, max_variables=max_variables)


def slice_repo(repo: Path, target: str, **kwargs) -> BackwardSlice:
    """The shell: gather a repo's Solidity, then slice. All I/O lives here."""
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return slice_sources(gather_sources(Path(repo)), target, **kwargs)
