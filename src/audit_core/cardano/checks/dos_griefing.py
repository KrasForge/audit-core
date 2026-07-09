"""Detector: denial of service & griefing.

A transaction is built by whoever submits it, not by the validator, so
``self.inputs``/``self.outputs``/``self.redeemers``/``reference_inputs`` are
all attacker-sized: nothing stops a transaction from carrying hundreds of tiny
UTXOs. A handler that folds/filters/maps one of these transaction-context
lists with no upper bound risks the *entire transaction* -- not just this
validator's own logic -- being pushed past the execution-unit budget, which
can be used to grief a shared UTXO (e.g. an order book or auction) into being
unspendable by anyone building an honestly-sized transaction. This is the
transaction-context sibling of the unbounded-datum detector, which instead
covers datum/redeemer-sourced (non-tx-context) lists.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "dos-griefing"

_TX_ITER_CALL_RE = re.compile(
    r"\blist\.(?:map|foldl|foldr|filter|all|any|indexed_map)\s*\(\s*(?P<arg>[\w.]+)"
)
_LENGTH_BOUND = re.compile(
    r"list\.length\s*\([^)]*\)\s*(?:<=|<)"
    r"|\.take\(|MAX_\w+|_LIMIT\b|\blimit\b",
    re.IGNORECASE,
)
_TX_FIELDS = ("self.inputs", "self.outputs", "self.redeemers", "self.mint",
              "reference_inputs")


def _iterates_tx_field(body: str) -> bool:
    for m in _TX_ITER_CALL_RE.finditer(body):
        arg = m.group("arg")
        if arg.startswith("self.") or arg in _TX_FIELDS or "reference_inputs" in arg:
            return True
    return False


class DosGriefing:
    id = "cardano.dos-griefing"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if not _iterates_tx_field(fn.body):
                continue
            if _LENGTH_BOUND.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.4,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' folds/"
                    f"filters a transaction-context list with no length bound "
                    f"(execution-unit griefing risk)"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = DosGriefing()
register(DETECTOR)
