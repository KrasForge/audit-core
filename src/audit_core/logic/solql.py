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

from audit_core.logic import Datalog
from audit_core.logic.datalog import Const
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset
from audit_core.shape_ast import Shape, from_sources

RULESET = "solql_stdlib"

# The detector queries the std-lib derives, and the label each maps to.
_DETECTORS: dict[str, str] = {
    "reentrancy": "solql.reentrancy",
    "missing_access_control": "solql.missing-access-control",
    "unchecked_transfer_finding": "solql.unchecked-transfer",
}

# A low-level send/transfer whose boolean return is not consumed on the same line.
_UNCHECKED_TRANSFER_RE = re.compile(r"(?<![=(])\b\w+\.(?:send|call)\s*[({]")


@dataclass(frozen=True, slots=True)
class SolqlFinding:
    detector: str
    function: str
    because: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"detector": self.detector, "function": self.function, "because": list(self.because)}


def extract_facts(shapes: list[Shape]) -> dict[str, list[tuple[Const, ...]]]:
    """Build the SolQL fact schema from the shape AST."""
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
            if any(_UNCHECKED_TRANSFER_RE.search(c) for c in fn.calls):
                facts["unchecked_transfer"].append((fkey,))
    return facts


def query(sources: list[tuple[str, str]]) -> list[SolqlFinding]:
    """Run the SolQL std-library over *sources* and return the declarative findings."""
    facts = extract_facts(from_sources(sources))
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
