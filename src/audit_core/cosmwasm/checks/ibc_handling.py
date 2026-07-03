"""Detector: IBC packet replay / timeout / ack handling.

Two IBC mistakes: an ``ibc_packet_receive`` that credits state without a
sequence / replay guard (a replayed packet double-credits), and a contract that
handles ``ibc_packet_receive`` but not ``ibc_packet_timeout`` (a timed-out packet
leaves funds stuck, since the sender is never refunded).
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding
from audit_core.cosmwasm.source import entry_points

_CATEGORY = "ibc-handling"

_MUTATE = re.compile(r"\.save\s*\(|\.update\s*\(|BankMsg")
_REPLAY_GUARD = re.compile(r"(?i)sequence|nonce|processed|replay|already|\back\b|dedup")


class IbcHandling:
    id = "cosmwasm.ibc-handling"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        eps = entry_points(ctx.sources)
        if "ibc_packet_receive" not in eps:
            return []

        # Missing timeout handler leaves timed-out packets unrefunded.
        if "ibc_packet_timeout" not in eps:
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.55,
                message=(
                    "ibc_packet_receive present but no ibc_packet_timeout handler; "
                    "timed-out packets are never refunded"
                ),
                handler="ibc_packet_timeout",
            ))

        # Replayable receive: mutates state with no sequence/replay guard.
        for sf in ctx.sources:
            found = _common.fn_body(sf.text, "ibc_packet_receive")
            if found is None:
                continue
            body, line = found
            if _MUTATE.search(body) and not _REPLAY_GUARD.search(body):
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        "ibc_packet_receive mutates state without a sequence/replay "
                        "guard; a replayed packet can be processed twice"
                    ),
                    file=sf.path,
                    line=line,
                    handler="ibc_packet_receive",
                ))
        return findings


DETECTOR = IbcHandling()
register(DETECTOR)
