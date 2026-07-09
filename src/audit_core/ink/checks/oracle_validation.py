"""Detector: oracle / price-feed validation (#600).

A message that reads a price from an oracle and uses it without a staleness or
confidence check trusts a value that may be stale or manipulated (single-source
price). This flags an oracle/price read in a message body that has no
timestamp/staleness/confidence guard.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "oracle-validation"

_ORACLE_READ = re.compile(
    r"get_price|latest_price|price_feed|\.price\s*\(|read_price|oracle"
)
_FRESHNESS = re.compile(
    r"(?i)block_timestamp|updated_at|staleness|stale|confidence|\bage\b|"
    r"max_age|last_update|round_id|heartbeat"
)


class OracleValidation:
    id = "ink.oracle-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if not _ORACLE_READ.search(body):
                    continue
                if _FRESHNESS.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.45,
                    message=(
                        f"message '{m.group('name')}' reads an oracle/price feed "
                        f"without a staleness or confidence check"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = OracleValidation()
register(DETECTOR)
