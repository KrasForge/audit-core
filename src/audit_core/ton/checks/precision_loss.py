"""Detector: precision loss via a narrow-width coin/amount store or load (#741).

Sibling of ``unchecked-arithmetic`` (raw ``+``/``-``/``*`` with no muldiv
guard) and ``rounding-direction`` (truncating division): this one targets a
narrowing serialization of an amount-like value. TON's ``Coins`` wire type
(``store_coins``/``load_coins``) is a variable-length integer that can hold up
to ~120 bits -- comfortably more than the total supply ever needs -- but FunC
also lets a program serialize *any* value with a fixed bit width via
``store_uint``/``store_int``/``load_uint``/``load_int``. Picking a narrow
fixed width (32 bits or fewer) for a value whose name reads as an amount
either throws once real balances exceed that width (TVM's ``STU``/``STI``
range-check) or, worse, is masked/re-derived elsewhere in a way that silently
drops the high bits. Tact has the same footgun via a field's serialization
annotation (``Int as uint32`` and narrower) instead of ``coins``/``uint64`` or
wider. We flag either shape applied to an amount-like name.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "precision-loss"

_NARROW_WIDTH = 32

_FUNC_NARROW_STORE = re.compile(
    r"[~.]\s*store_(?:uint|int)\s*\(\s*(?P<val>[^,()]+),\s*(?P<width>\d+)\s*\)"
)
_FUNC_NARROW_LOAD = re.compile(
    r"load_(?:uint|int)\s*\(\s*(?P<width>\d+)\s*\)"
)
_TACT_NARROW_FIELD = re.compile(
    r"(?P<name>[A-Za-z_]\w*)\s*:\s*Int\s+as\s+(?P<kind>u?int)(?P<width>8|16|32)\b"
)
_COINS_HINT = re.compile(r"store_coins\s*\(|load_coins\s*\(|\bas\s+coins\b", re.IGNORECASE)


def _is_noise(line: str) -> bool:
    s = line.strip()
    return not s or s.startswith(("//", ";;", "*"))


class PrecisionLoss:
    id = "ton.precision-loss"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, raw in enumerate(sf.text.splitlines(), start=1):
                if _is_noise(raw):
                    continue
                code = _common.strip_literals(raw)
                if _COINS_HINT.search(code):
                    continue
                if not _common.AMOUNT_HINT.search(code):
                    continue

                m = _FUNC_NARROW_STORE.search(code)
                if m and int(m.group("width")) <= _NARROW_WIDTH:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            f"narrowing store_uint/store_int of an amount-like "
                            f"value into a {m.group('width')}-bit field; use "
                            f"store_coins (or a wider fixed width) instead of "
                            f"silently capping a coin amount"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                    continue

                m = _FUNC_NARROW_LOAD.search(code)
                if m and int(m.group("width")) <= _NARROW_WIDTH:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.35,
                        message=(
                            f"parsing an amount-like value with load_uint/"
                            f"load_int({m.group('width')}) instead of "
                            f"load_coins; a wider on-wire amount is truncated "
                            f"to {m.group('width')} bits"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                    continue

                m = _TACT_NARROW_FIELD.search(code)
                if m:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            f"field '{m.group('name')}' is an amount-like "
                            f"value serialized as a narrow 'Int as "
                            f"{m.group('kind')}{m.group('width')}'; use "
                            f"'coins' or a wider width instead of capping a "
                            f"coin amount"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = PrecisionLoss()
register(DETECTOR)
