"""Detector: oracle / price-feed validation (#578).

A price read that is not bounded by a staleness (and, ideally, confidence) check
lets a stale or manipulated feed drive protocol math. On Aptos and Sui the Pyth
integration exposes both an unchecked read (``get_price_unsafe`` / plain
``get_price``) and a bounded one (``get_price_no_older_than``). A module that
reads a price without any freshness marker in scope is flagged.
"""

from __future__ import annotations

import re

from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "oracle-validation"

# Unchecked price reads. The bounded reads (``*_no_older_than``) are excluded by
# the word boundary: ``get_price`` will not match ``get_price_no_older_than``.
_PRICE_READ = re.compile(
    r"\b(get_price_unsafe|get_ema_price_unsafe|get_price|get_ema_price|price_unsafe)\b"
)
# Any of these in the source means freshness/confidence is being considered.
_FRESH = re.compile(
    r"no_older_than|staleness|max_age|get_timestamp|timestamp|confidence|\bconf\b|price_age"
)


class OracleValidation:
    id = "move.oracle-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            if _FRESH.search(sf.text):
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _PRICE_READ.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.5,
                        message=(
                            "price feed read without a staleness/confidence check "
                            "(use get_price_no_older_than or validate the timestamp)"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = OracleValidation()
register(DETECTOR)
