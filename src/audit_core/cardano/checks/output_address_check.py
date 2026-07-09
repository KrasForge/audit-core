"""Detector: value-checked but address-unchecked continuing/payout output.

A ``spend`` handler that reads a value quantity off one of the transaction's
outputs (``assets.lovelace_of(out.value)`` / ``value.quantity_of(...)``) has
established *how much* moves, but that says nothing about *where* it goes. If
the same output's destination address is never constrained -- no
``out.address == <expected>`` and no ``payment_credential ==`` check -- then an
attacker-constructed transaction can satisfy the value check while redirecting
the funds to an address they control (a continuing/vault output paid back to
the attacker, or a payout sent anywhere). This is the value-side sibling of
``missing-value-check`` (which flags *not inspecting outputs at all*): here the
handler does check the amount but leaves the recipient wide open. We keep the
heuristic conservative -- the handler must read a value quantity off the
outputs and contain no address/credential check whatsoever -- so validators
that already pin the destination stay quiet.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "output-address-check"

# A value quantity read off an output (the amount is constrained).
_VALUE_READ = re.compile(
    r"assets\.lovelace_of\s*\(|value\.lovelace_of\s*\(|"
    r"assets\.quantity_of\s*\(|value\.quantity_of\s*\(|"
    r"\.value\s*(?:==|>=|<=|>|<)",
    re.IGNORECASE,
)
# Any evidence the destination address / payment credential is constrained.
_ADDRESS_CHECK = re.compile(r"\.address\b|payment_credential", re.IGNORECASE)


class OutputAddressCheck:
    id = "cardano.output-address-check"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if fn.purpose != "spend":
                continue
            if not _common.references_outputs(fn.body):
                continue
            if not _VALUE_READ.search(fn.body):
                continue  # no amount is constrained on an output at all
            if _ADDRESS_CHECK.search(fn.body):
                continue  # destination is pinned
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.4,
                message=(
                    f"spend handler on validator '{fn.validator}' constrains a "
                    f"continuing/payout output's value but never checks its "
                    f"destination address / payment_credential; the funds can "
                    f"be redirected to an attacker-chosen address"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = OutputAddressCheck()
register(DETECTOR)
