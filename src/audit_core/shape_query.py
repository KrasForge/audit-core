"""Portable shape queries over the cross-pack shape AST, folded through pack_bridge (#2070).

Express a structural detector **once** as a query over the normalized shape IR
(#2069), and run it wherever a per-language adapter can provide the shape nodes —
instead of N per-pack reimplementations. The findings emit the standard pack
finding shape (``detector``/``category``/``severity``/``confidence``/``message``/
``file``/``line``), so they fold into the reused p7→p10 pipeline via
:mod:`audit_core.pack_bridge`, exactly like native pack findings.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from audit_core.shape_ast import Shape, ShapeFunction, from_sources

#: A predicate over a (module, function) shape.
ShapePredicate = Callable[[Shape, ShapeFunction], bool]


@dataclass(frozen=True, slots=True)
class ShapeQuery:
    """A structural detector expressed as a predicate over the shape IR."""

    id: str
    category: str
    severity: str
    message: str
    predicate: ShapePredicate


@dataclass(frozen=True, slots=True)
class ShapeMatch:
    query_id: str
    module: str
    function: str
    line: int


def run_query(shapes: list[Shape], query: ShapeQuery) -> list[ShapeMatch]:
    """Every (module, function) in *shapes* that satisfies *query*."""
    out: list[ShapeMatch] = []
    for shape in shapes:
        for fn in shape.functions:
            if query.predicate(shape, fn):
                out.append(ShapeMatch(query.id, shape.module, fn.name, fn.line))
    return out


# ── Standard shape-query library ────────────────────────────────────────────


def _reentrancy(_: Shape, fn: ShapeFunction) -> bool:
    # external call, then a state write, with no declared reentrancy guard. A
    # require(ok) return-value check is not a reentrancy guard, so key on
    # has_modifier (nonReentrant / onlyOwner), not the broader `guarded`.
    return fn.external and fn.write_after_call and not fn.has_modifier


def _unguarded_state_mutation(_: Shape, fn: ShapeFunction) -> bool:
    # a public/external entry that writes state with no declared access guard and
    # no reentrancy angle (kept distinct from the reentrancy shape).
    return (
        fn.external
        and bool(fn.writes)
        and not fn.has_modifier
        and not fn.write_after_call
    )


STDLIB: tuple[ShapeQuery, ...] = (
    ShapeQuery(
        "shape.reentrancy",
        "reentrancy",
        "high",
        "external call followed by an unguarded state write (reentrancy shape)",
        _reentrancy,
    ),
    ShapeQuery(
        "shape.unguarded-state-mutation",
        "access-control",
        "medium",
        "externally-reachable state mutation with no access guard",
        _unguarded_state_mutation,
    ),
)


def to_findings(
    shapes: list[Shape],
    queries: tuple[ShapeQuery, ...] = STDLIB,
    *,
    file: str = "",
) -> list[dict]:
    """Run *queries* over *shapes*, emitting pack-finding-shaped dicts."""
    findings: list[dict] = []
    for query in queries:
        for match in run_query(shapes, query):
            findings.append({
                "detector": query.id,
                "category": query.category,
                "severity": query.severity,
                "confidence": 0.5,
                "message": f"{match.module}.{match.function}: {query.message}",
                "file": file,
                "line": match.line,
            })
    return findings


def scan_sources(
    sources: list[tuple[str, str]],
    queries: tuple[ShapeQuery, ...] = STDLIB,
) -> list[dict]:
    """Shape the sources and run the query library, one finding list per source."""
    findings: list[dict] = []
    for path, text in sources:
        findings.extend(to_findings(from_sources([(path, text)]), queries, file=path))
    return findings


def as_pack_payload(findings: list[dict], *, pack: str = "shape") -> dict:
    """Wrap shape findings as a pack ``findings.json`` payload for ``pack_bridge``."""
    return {"pack": pack, "findings": findings}
