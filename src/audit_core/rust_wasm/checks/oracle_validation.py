"""Detector: oracle / price-feed validation (#602).

A price or oracle read consumed without a staleness / confidence check (or from
a single source) lets an attacker act on a stale or manipulated price. We flag
functions that read a feed but carry no freshness guard.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "oracle-validation"

_ORACLE_READ = re.compile(
    r"\b(latest_price|get_price|latest_answer|latest_round(?:_data)?|price_feed|"
    r"read_price|peek_price|query_price|oracle|price_of|get_rate|exchange_rate)\b",
    re.IGNORECASE,
)
_FRESHNESS = re.compile(
    r"\b(staleness|updated_at|last_update(?:d)?|stale|round_id|answered_in_round|"
    r"timestamp|max_age|freshness|confidence|heartbeat|deviation)\b",
    re.IGNORECASE,
)


class OracleValidation:
    id = "rust_wasm.oracle-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not _ORACLE_READ.search(fn.body):
                continue
            if _FRESHNESS.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.55,
                message=(
                    f"'{fn.name}' reads an oracle/price feed without a staleness "
                    f"or confidence check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = OracleValidation()
register(DETECTOR)
