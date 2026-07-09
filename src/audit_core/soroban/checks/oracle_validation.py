"""Detector: oracle / price-feed validation.

A price read (e.g. a Reflector ``lastprice`` feed) consumed without a staleness
or confidence check lets an attacker act on a stale or manipulated price. We
flag functions that read a feed but carry no freshness guard.

Mirrors the rust_wasm oracle detector, tuned for Soroban oracle idioms
(Reflector ``lastprice`` / ``price``, ledger-timestamp freshness checks).
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "oracle-validation"

_ORACLE_READ = re.compile(
    r"\b(lastprice|last_price|get_price|price_of|read_price|peek_price|"
    r"query_price|get_rate|exchange_rate|price_feed|oracle|twap)\b",
    re.IGNORECASE,
)
_FRESHNESS = re.compile(
    r"\b(timestamp|updated_at|last_update(?:d)?|stale|staleness|max_age|"
    r"freshness|confidence|heartbeat|deviation|resolution)\b|"
    r"ledger\(\)\.timestamp\(\)",
    re.IGNORECASE,
)


class OracleValidation:
    id = "soroban.oracle-validation"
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
