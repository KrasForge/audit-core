"""Detector: oracle / price-feed validation (#569).

A price read from an oracle query must be checked for staleness (an
``updated_at`` / block-time comparison) and, ideally, confidence, before it is
used to value collateral or size a payout. A handler that consumes an oracle
``PriceResponse`` with no staleness / freshness guard trusts an arbitrarily old
(or manipulated) price. This detector flags a function that reads an oracle
price with no staleness / confidence check.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "oracle-validation"

_ORACLE = re.compile(
    r"PriceResponse|query_price|price_feed|latest_round|LatestPrice|oracle"
)
_FRESH = re.compile(
    r"updated_at|last_updated|staleness|stale|confidence|max_age|MAX_AGE|"
    r"block\.time|env\.block|publish_time|round_id"
)


class OracleValidation:
    id = "cosmwasm.oracle-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for name, body, line in _common.iter_functions(sf.text):
                if not _ORACLE.search(body):
                    continue
                if _FRESH.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"'{name}' uses an oracle price with no staleness / "
                        f"confidence check; a stale or manipulated price is trusted"
                    ),
                    file=sf.path,
                    line=line,
                    handler=name,
                ))
        return findings


DETECTOR = OracleValidation()
register(DETECTOR)
