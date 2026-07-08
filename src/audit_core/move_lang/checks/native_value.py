"""Detector: native-asset value & resource-leak accounting (#613).

A ``Coin<T>`` / ``Balance<T>`` taken by value is a linear asset: the function
must account for every unit — deposit it, merge it into a store, transfer it, or
destroy a zero coin. A function that receives a coin by value and only reads its
amount (``coin::value``) without ever re-homing it silently leaks (or, in
review, hides) the funds. Companion to ``resource-leak``.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "native-value-accounting"

# A Coin/Balance parameter passed by value (no leading & reference).
_VALUE_PARAM = re.compile(r"(?<![&\w])(?P<name>\w+)\s*:\s*(?:Coin|Balance|FungibleAsset)\s*<")
_RECONCILE = re.compile(
    r"\b(deposit|merge|join|transfer|public_transfer|destroy_zero|destroy|"
    r"burn|return|extract_all|store)\b"
)


class NativeValueAccounting:
    id = "move.native-value-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m, body in _common.iter_functions(sf.text):
                params = m.group("params")
                pm = _VALUE_PARAM.search(params)
                if pm is None:
                    continue
                # It is returned by value (re-homed by the caller): fine.
                if re.search(r"(?:Coin|Balance|FungibleAsset)\s*<", m.group("header") or ""):
                    continue
                if _RECONCILE.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"'{m.group('name')}' takes a Coin/Balance by value but never "
                        f"deposits, merges, transfers, or destroys it (leaked value)"
                    ),
                    file=sf.path,
                    line=_common.line_of(sf.text, m.start()),
                    function=m.group("name"),
                ))
        return findings


DETECTOR = NativeValueAccounting()
register(DETECTOR)
