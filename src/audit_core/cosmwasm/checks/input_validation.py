"""Detector: input validation (#595).

An address that arrives as an untrusted ``String`` must go through
``deps.api.addr_validate`` (which checks bech32 and normalizes) before it is
stored or used; wrapping it in ``Addr::unchecked`` bypasses that and lets a
malformed or attacker-chosen address be trusted as canonical. This detector
flags ``Addr::unchecked`` applied to a non-literal (a variable / field), which
is the untrusted-input case.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "input-validation"

_UNCHECKED = re.compile(r"Addr::unchecked\s*\(\s*(?P<arg>[^)]*)\)")


class InputValidation:
    id = "cosmwasm.input-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _UNCHECKED.finditer(text):
                arg = m.group("arg").strip().lstrip("&")
                # A string literal (e.g. in a test or a known constant) is fine;
                # a variable / field is untrusted input.
                if arg.startswith('"'):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.45,
                    message=(
                        "Addr::unchecked on non-literal input; validate untrusted "
                        "addresses with deps.api.addr_validate"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                ))
        return findings


DETECTOR = InputValidation()
register(DETECTOR)
