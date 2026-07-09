"""Detector: vault / share-accounting (#624).

Deriving share math from the vault's *raw* on-chain balance
(``self.env().balance()`` or a token ``balance_of(self)``) instead of a tracked
total exposes the first-depositor / donation inflation attack: an attacker
donates directly to the vault to skew the share price. This flags a message that
computes ``shares`` from a raw balance read.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "vault-share-accounting"

_SHARES = re.compile(r"(?i)\bshares?\b")
_RAW_BALANCE = re.compile(
    r"self\.env\(\)\.balance\s*\(\)|balance_of\s*\(\s*(?:self\.env\(\)\.account_id\(\)|Self::env\(\))"
)


class VaultShareAccounting:
    id = "ink.vault-share-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if not (_SHARES.search(body) and _RAW_BALANCE.search(body)):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"message '{m.group('name')}' derives shares from the raw "
                        f"vault balance; vulnerable to first-depositor/donation inflation"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = VaultShareAccounting()
register(DETECTOR)
