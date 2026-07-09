"""Detector: unvalidated address (Addr::unchecked on user input).

A user-supplied address string turned into an ``Addr`` via ``Addr::unchecked``
skips bech32 validation and normalization that ``deps.api.addr_validate`` /
``addr_canonicalize`` perform. An unnormalized or malformed address stored as an
authority or recipient can bypass later equality checks or misroute funds. We
flag ``Addr::unchecked`` applied to a non-literal argument.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "unchecked-address"

_ADDR_UNCHECKED = re.compile(r"Addr::unchecked\s*\(\s*(?P<arg>[^)]*)\)")


class UncheckedAddress:
    id = "cosmwasm.unchecked-address"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m in _ADDR_UNCHECKED.finditer(sf.text):
                arg = m.group("arg").strip()
                # A string / byte literal is a constant, not attacker input.
                if arg.startswith(('"', "b\"", "r#\"")):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message=(
                        f"Addr::unchecked({arg}) skips validation; use "
                        f"deps.api.addr_validate for a user-supplied address"
                    ),
                    file=sf.path,
                    line=sf.text.count("\n", 0, m.start()) + 1,
                ))
        return findings


DETECTOR = UncheckedAddress()
register(DETECTOR)
