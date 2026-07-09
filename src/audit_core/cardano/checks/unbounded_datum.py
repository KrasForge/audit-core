"""Detector: unbounded datum/redeemer-driven iteration.

Aiken has no imperative loop; iteration over a list is either a stdlib
combinator (``list.map``/``list.foldl``/``list.filter``/``list.all``/
``list.any``) or a hand-written recursive function that pattern-matches the
list's cons cell (``when xs is { [] -> ... [x, ..rest] -> ... }``). A datum or
redeemer is attacker-supplied (the redeemer always; the datum whenever the
UTXO being spent was produced by a prior attacker-controlled transaction), so
a list field inside either can be grown arbitrarily. Iterating it with no
``list.length(...)`` bound risks the validator's execution-unit budget being
exhausted mid-script, bricking the UTXO for good (nothing can ever satisfy the
validator's cost limit again). We flag handlers that iterate a list-shaped
parameter with no visible length guard anywhere in the body.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "unbounded-datum"

# `list.<combinator>(<first-arg>` -- captured so we can tell a datum/redeemer
# list apart from a transaction-context field (self.inputs/self.outputs/...),
# which is the dos-griefing detector's territory instead.
_ITER_CALL_RE = re.compile(
    r"\blist\.(?:map|foldl|foldr|filter|all|any|indexed_map)\s*\(\s*(?P<arg>[\w.]+)"
)
_CONS_RECURSION = re.compile(r"\[\s*\w+\s*,\s*\.\.\s*\w+\s*\]")
_LENGTH_BOUND = re.compile(
    r"list\.length\s*\([^)]*\)\s*(?:<=|<)"
    r"|\.take\(|MAX_\w+|_LIMIT\b|\blimit\b",
    re.IGNORECASE,
)


def _iterates_non_tx_list(body: str) -> bool:
    for m in _ITER_CALL_RE.finditer(body):
        if not m.group("arg").startswith("self."):
            return True
    return bool(_CONS_RECURSION.search(body))


class UnboundedDatum:
    id = "cardano.unbounded-datum"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if not _iterates_non_tx_list(fn.body):
                continue
            if _LENGTH_BOUND.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.4,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' iterates "
                    f"a datum/redeemer-sourced list with no list.length(...) bound "
                    f"(execution-unit budget exhaustion risk)"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = UnboundedDatum()
register(DETECTOR)
