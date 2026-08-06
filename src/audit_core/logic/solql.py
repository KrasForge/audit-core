"""SolQL-lite MVP — declarative detectors over an AST fact schema (#2067).

``proposal-solql.md`` scopes a CodeQL-for-Solidity layer and recommends validating
it evolutionarily. The engine (``logic/datalog.py``), provenance, SARIF, and the
fact extraction (#2055) already exist; this lands the missing M2 piece — a curated
predicate std-library (``rules/solql_stdlib.dl``) — and **ports three detectors**
(reentrancy, missing-access-control, unchecked-transfer) from bespoke regex to
declarative queries over semantic facts, at parity with the heuristic versions.

Facts are extracted from the normalized shape AST (#2069), so the queries reason
over structure, not regex proximity, and each result carries why-provenance.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.frontend import parse_sources
from audit_core.logic import Datalog
from audit_core.logic.datalog import Const
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset
from audit_core.shape_ast import Shape, from_frontend

RULESET = "solql_stdlib"

# The detector queries the std-lib derives, and the label each maps to.
_DETECTORS: dict[str, str] = {
    "reentrancy": "solql.reentrancy",
    "missing_access_control": "solql.missing-access-control",
    "unchecked_transfer_finding": "solql.unchecked-transfer",
}

# A low-level send/transfer whose boolean return is not consumed on the same line.
_UNCHECKED_TRANSFER_RE = re.compile(r"(?<![=(])\b\w+\.(?:send|call)\s*[({]")

# The same construct, matched without the receiver-position lookbehind, for the
# body scan below.
_LOWLEVEL_SEND_RE = re.compile(r"\b\w+\.(?:send|call)\s*[({]")

# Statement separators: the scan for "is this call's result consumed" starts at
# the nearest one before the call site.
_STATEMENT_BREAK = ";{}"

# Constructs that consume a low-level call's boolean return.
_CONSUMES_RETURN = ("=", "require", "assert", "if", "return")


def _unchecked_transfer(body: str) -> bool:
    """Whether *body* makes a low-level ``send``/``call`` and drops its return.

    ``_UNCHECKED_TRANSFER_RE`` was applied to ``ShapeFunction.calls``, which
    holds the *matched call fragments* (``.send(``, ``.call{``) rather than the
    surrounding text, so the receiver-position lookbehind could never match and
    the ``unchecked_transfer`` fact was never produced by anything. The detector
    was live in the ruleset and dead in practice, which is the worst shape a
    detector can take: it reports zero and reads as clean.

    The fact needs statement context, so it is derived from the function body:
    a call whose statement (back to the nearest ``;`` / brace) contains an
    assignment or a ``require``/``assert``/``if``/``return`` has its result
    consumed. ``(bool ok, ) = msg.sender.call{…}`` is consumed; a bare
    ``to.send(1);`` is not. (#3367)
    """
    for m in _LOWLEVEL_SEND_RE.finditer(body):
        start = max(body.rfind(ch, 0, m.start()) for ch in _STATEMENT_BREAK)
        statement = body[start + 1:m.start()]
        if any(token in statement for token in _CONSUMES_RETURN):
            continue
        return True
    return False


@dataclass(frozen=True, slots=True)
class SolqlFinding:
    detector: str
    function: str
    because: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"detector": self.detector, "function": self.function, "because": list(self.because)}


def extract_facts(
    shapes: list[Shape], bodies: dict[str, str] | None = None,
) -> dict[str, list[tuple[Const, ...]]]:
    """Build the SolQL fact schema from the shape AST.

    *bodies* maps ``Module.function`` to the function's source body. It is
    optional so a caller holding only the shape IR (including a non-EVM pack
    adapter, which has no Solidity body to give) still gets every other fact;
    where it is supplied, the ``unchecked_transfer`` fact is derived from the
    statement context the shape IR does not keep. (#3367)
    """
    bodies = bodies or {}
    facts: dict[str, list[tuple[Const, ...]]] = {
        "func": [], "external": [], "calls_external": [], "writes_state": [],
        "write_after_call": [], "guarded": [], "unchecked_transfer": [],
    }
    for shape in shapes:
        for fn in shape.functions:
            fkey = f"{shape.module}.{fn.name}"
            facts["func"].append((fkey,))
            if fn.external:
                facts["external"].append((fkey,))
            if fn.calls:
                facts["calls_external"].append((fkey,))
            if fn.writes:
                facts["writes_state"].append((fkey,))
            if fn.write_after_call:
                facts["write_after_call"].append((fkey,))
            if fn.has_modifier:
                facts["guarded"].append((fkey,))
            body = bodies.get(fkey)
            unchecked = (
                _unchecked_transfer(body) if body is not None
                else any(_UNCHECKED_TRANSFER_RE.search(c) for c in fn.calls)
            )
            if unchecked:
                facts["unchecked_transfer"].append((fkey,))
    return facts


def shape_the_sources(
    sources: list[tuple[str, str]],
) -> tuple[list[Shape], dict[str, str]]:
    """Parse *sources* once into the shape IR plus a ``Module.function -> body`` map.

    One parse for both, because the fact schema needs the shapes and the
    unchecked-transfer fact needs the bodies, and parsing twice would let the two
    disagree about which functions exist.
    """
    shapes: list[Shape] = []
    bodies: dict[str, str] = {}
    for unit in parse_sources(sources):
        shapes.extend(from_frontend(unit))
        for contract in unit.contracts:
            for fn in contract.functions:
                bodies.setdefault(f"{contract.name}.{fn.name}", fn.body)
    return shapes, bodies


def query(sources: list[tuple[str, str]]) -> list[SolqlFinding]:
    """Run the SolQL std-library over *sources* and return the declarative findings."""
    shapes, bodies = shape_the_sources(sources)
    facts = extract_facts(shapes, bodies)
    engine = Datalog().add_rules(load_ruleset(RULESET))
    for pred, rows in facts.items():
        engine.add_facts(pred, rows)
    model = engine.run(provenance=True)

    findings: list[SolqlFinding] = []
    for pred, label in _DETECTORS.items():
        for row in model.query(pred):
            why = leaf_facts(model.why(pred, row))
            findings.append(SolqlFinding(label, str(row[0]), tuple(why)))
    findings.sort(key=lambda f: (f.detector, f.function))
    return findings


def functions_flagged(sources: list[tuple[str, str]], detector: str) -> set[str]:
    """The set of functions a given SolQL *detector* flags (for parity checks)."""
    return {f.function for f in query(sources) if f.detector == detector}
