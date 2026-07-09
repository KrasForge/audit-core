"""Detector: improper outbound message mode (TON-specific).

``send_raw_message(msg, mode)``'s mode is a bitmask: bit 0 (1) pays forwarding
fees separately, bit 1 (2) ignores errors during the action phase, bit 5 (32)
destroys the contract if its resulting balance is zero, and bit 6 (64) carries
the *entire remaining balance* of the inbound message. A literal mode that
does not set bit 2 means a failed send (insufficient balance, an invalid
destination, ...) aborts the whole transaction instead of being tolerated,
which can leave the contract permanently stuck on a message it cannot ever
successfully retry. We flag a ``send_raw_message`` whose mode is a simple
integer literal with bit 2 unset.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "improper-message-mode"

_SEND_RAW = re.compile(r"send_raw_message\s*\([^,]+,\s*(?P<mode>[^)]+)\)")

_IGNORE_ERRORS_BIT = 2


def _literal_mode(text: str) -> int | None:
    """Parse *text* as a bare integer literal (decimal or ``0x`` hex, ``_``
    separators allowed); returns None for anything that isn't a simple
    literal (a computed/variable mode expression is left alone -- we cannot
    reason about its value statically)."""
    stripped = text.strip().replace("_", "")
    try:
        return int(stripped, 0)
    except ValueError:
        return None


class ImproperMessageMode:
    id = "ton.improper-message-mode"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.language != "func":
                continue
            for m in _SEND_RAW.finditer(fn.body):
                mode_val = _literal_mode(m.group("mode"))
                if mode_val is None:
                    continue
                if mode_val & _IGNORE_ERRORS_BIT:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.5,
                    message=(
                        f"'{fn.name}' calls send_raw_message with mode "
                        f"{mode_val} (bit 2 / ignore-errors not set); a "
                        f"failed send can leave the contract stuck"
                    ),
                    file=fn.file,
                    line=fn.line + fn.body.count("\n", 0, m.start()),
                    context=fn.name,
                ))
        return findings


DETECTOR = ImproperMessageMode()
register(DETECTOR)
