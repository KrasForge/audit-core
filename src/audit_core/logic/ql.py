"""A friendly QL-like query surface over the Datalog engine (#2080).

``proposal-solql.md`` notes the MVP starts on raw Datalog and adds "a friendlier
surface only if adoption warrants it." Raw Datalog text is a barrier for occasional
rule authors, so this is a small **Python-embedded DSL** that compiles down to the
existing engine — no new runtime, no parser to maintain.

Write rules with operators instead of string concatenation::

    edge, reach = Rel("edge"), Rel("reach")
    prog = Program([
        reach("A", "B") <= edge("A", "B"),
        reach("A", "C") <= (edge("A", "B") & reach("B", "C")),
    ])
    prog.run({"edge": [("a", "b"), ("b", "c")]}, outputs=["reach"])

An argument that starts uppercase is a **variable** (Datalog convention); anything
else is a literal. ``&`` conjoins body atoms and ``~`` negates one. ``Program``
renders to the same ``.dl`` the engine already runs and evaluates via the shared
:func:`~audit_core.logic.souffle.solve_datalog` (so it inherits the Soufflé/Python
backend choice too).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from audit_core.logic.datalog import Const
from audit_core.logic.souffle import solve_datalog


def _is_var(arg: object) -> bool:
    return isinstance(arg, str) and bool(arg) and arg[0].isupper()


def _render_term(arg: object) -> str:
    if _is_var(arg):
        return str(arg)
    if isinstance(arg, str):
        escaped = arg.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return str(arg)


@dataclass(frozen=True, slots=True)
class QLAtom:
    """A predicate applied to variables/literals, optionally negated."""

    pred: str
    args: tuple[object, ...]
    negated: bool = False

    def __invert__(self) -> QLAtom:
        return QLAtom(self.pred, self.args, not self.negated)

    def __and__(self, other: QLAtom | QLBody) -> QLBody:
        return QLBody((self,)) & other

    def __le__(self, body: QLAtom | QLBody) -> QLClause:
        return QLClause(self, _as_body(body))

    def render(self) -> str:
        inner = ", ".join(_render_term(a) for a in self.args)
        return ("!" if self.negated else "") + f"{self.pred}({inner})"


@dataclass(frozen=True, slots=True)
class QLBody:
    atoms: tuple[QLAtom, ...]

    def __and__(self, other: QLAtom | QLBody) -> QLBody:
        return QLBody(self.atoms + _as_body(other).atoms)


def _as_body(x: QLAtom | QLBody) -> QLBody:
    return QLBody((x,)) if isinstance(x, QLAtom) else x


@dataclass(frozen=True, slots=True)
class QLClause:
    head: QLAtom
    body: QLBody

    def render(self) -> str:
        return f"{self.head.render()} :- {', '.join(a.render() for a in self.body.atoms)}."


class Rel:
    """A named relation; call it to build an atom."""

    def __init__(self, name: str) -> None:
        self.name = name

    def __call__(self, *args: object) -> QLAtom:
        return QLAtom(self.name, tuple(args))


@dataclass
class Program:
    """A set of QL clauses that compiles to Datalog and runs on the engine."""

    clauses: list[QLClause] = field(default_factory=list)

    def datalog(self) -> str:
        """Render to the ``.dl`` text the engine already runs."""
        return "\n".join(c.render() for c in self.clauses) + ("\n" if self.clauses else "")

    def run(
        self,
        facts: dict[str, list[tuple[Const, ...]]] | None = None,
        outputs: list[str] | None = None,
        *,
        backend: str = "auto",
    ) -> dict[str, set[tuple[Const, ...]]]:
        """Evaluate the compiled program via the shared Datalog solver."""
        return solve_datalog(self.datalog(), facts or {}, outputs or [], backend=backend)
