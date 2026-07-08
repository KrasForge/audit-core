"""Detector: vault / share-accounting (#598).

A deposit that mints shares as ``amount * total_shares / total_assets`` without
special-casing the empty vault (``total_shares == 0``) is vulnerable to the
first-depositor / inflation attack: the first depositor donates assets to skew
the ratio and later depositors round down to zero shares. A zero-supply branch
(or a minimum/dead-shares mint) closes it.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "vault-share-accounting"

_MINT_NAME = re.compile(r"deposit|mint|issue|stake|add_liquidity")
_SHARE_MATH = re.compile(r"\*[^;/]*?/")  # amount * total_shares / total_assets
_ZERO_GUARD = re.compile(r"==\s*0|is_empty|total_(?:shares|supply)\s*==\s*0|MIN_|dead_shares")


class VaultShareAccounting:
    id = "move.vault-share-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m, body in _common.iter_functions(sf.text):
                if not _MINT_NAME.search(m.group("name")):
                    continue
                if not _SHARE_MATH.search(body):
                    continue
                if _ZERO_GUARD.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"share mint in '{m.group('name')}' has no empty-vault "
                        f"(total_shares == 0) branch; first-depositor inflation risk"
                    ),
                    file=sf.path,
                    line=_common.line_of(sf.text, m.start()),
                    function=m.group("name"),
                ))
        return findings


DETECTOR = VaultShareAccounting()
register(DETECTOR)
