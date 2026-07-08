"""Detector: oracle / price-feed validation (#564).

Starknet protocols read prices from Pragma / Empiric oracles. A read that
consumes the returned price without checking the entry's freshness
(``last_updated_timestamp``) or confidence, or that trusts a single source,
lets a stale or manipulated price drive value math. This detector flags an
oracle read whose function performs no staleness / confidence check.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "oracle-validation"

_ORACLE_READ = re.compile(
    r"(?i)get_data_median|get_data\b|get_spot_median|get_spot\b|PragmaOracle"
    r"|IPragma|Empiric|SpotEntry|DataType::"
)
_FRESHNESS = re.compile(
    r"(?i)last_updated_timestamp|staleness|stale|confidence|num_sources_aggregated"
    r"|get_block_timestamp|max_age"
)


class OracleValidation:
    id = "cairo.oracle-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            if not _ORACLE_READ.search(fn.body):
                continue
            if _FRESHNESS.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"'{fn.name}' consumes a Pragma/Empiric oracle price with no "
                    f"staleness/confidence check"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = OracleValidation()
register(DETECTOR)
