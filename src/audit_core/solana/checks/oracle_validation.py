"""Detector: oracle / price-feed validation (#549).

Pyth / Switchboard price reads must be checked for freshness (a stale
``publish_time`` / round) and, ideally, confidence interval before the price is
trusted. Loading a feed with ``get_price_unchecked`` / ``get_price`` and using
the value directly - with no ``get_price_no_older_than`` / ``publish_time`` /
staleness guard - lets an attacker act on a stale or wide-confidence price.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "oracle-validation"

# A price-feed read from a supported oracle.
_ORACLE_READ = re.compile(
    r"\bget_price_unchecked\b|\bget_price\b|\bload_price_feed_from_account_info\b"
    r"|\bSwitchboardDecimal\b|\baggregator\.get_result\b|\bget_price_no_older_than\b"
)
# Any freshness / confidence guard present in the file lowers the risk to zero.
_STALENESS_GUARD = re.compile(
    r"\bget_price_no_older_than\b|\bpublish_time\b|\bstaleness\b|\bmax_age\b"
    r"|\bMAX_AGE\b|\bvalid_slot\b|\blatest_confirmed_round\b|\bconf\b"
)


class OracleValidation:
    id = "solana.oracle-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            if not _ORACLE_READ.search(sf.text):
                continue
            if _STALENESS_GUARD.search(sf.text):
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _ORACLE_READ.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.55,
                        message=(
                            "oracle price read without a staleness / confidence "
                            "check (use get_price_no_older_than and verify conf)"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                    break
        return findings


DETECTOR = OracleValidation()
register(DETECTOR)
