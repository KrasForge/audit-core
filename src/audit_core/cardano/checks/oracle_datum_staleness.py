"""Detector: oracle datum staleness.

An oracle price feed on Cardano is typically a reference-input UTXO whose
datum carries a price and a timestamp/validity window. A handler that reads
that datum's price and drives a fund-moving decision from it, but never checks
the datum's timestamp against the spending transaction's ``validity_range``,
can be fed a stale (or, if the oracle UTXO can be recreated cheaply,
manipulated) price. We flag handlers that read an oracle-shaped datum field
with no reference to the transaction's validity range.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "oracle-datum-staleness"

_ORACLE_READ = re.compile(
    r"\boracle_datum\b|\boracle\w*\.(?:price|rate)\b|\bprice_feed\b|"
    r"\bexchange_rate\b|\.price\b",
    re.IGNORECASE,
)


class OracleDatumStaleness:
    id = "cardano.oracle-datum-staleness"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if not _ORACLE_READ.search(fn.body):
                continue
            if _common.VALIDITY_RANGE_RE.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' reads "
                    f"an oracle price/rate from a datum with no freshness check "
                    f"against self.validity_range"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = OracleDatumStaleness()
register(DETECTOR)
