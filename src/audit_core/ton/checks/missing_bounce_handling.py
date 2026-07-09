"""Detector: missing bounce handling (TON-specific).

TON delivers a failed internal message back to its *sender* as a "bounced"
message (the ``bounced`` bit set in the inbound message flags, body truncated
to the original opcode + up to 256 bits). A contract that sends a message but
never checks for a bounce silently drops delivery failures -- fees are still
charged and the counterparty never receives the funds, but the contract's own
accounting proceeds as if the send had succeeded. In FunC the check is the
``flags & 1`` idiom at the top of ``recv_internal``; in Tact it is a
``bounced(msg: bounced<...>)`` receiver on the contract. We flag a program
(FunC) / contract (Tact) that sends a message but defines no bounce handling
anywhere.
"""

from __future__ import annotations

import re

from audit_core.ton import source
from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "missing-bounce-handling"

_FUNC_SEND = re.compile(r"\bsend_raw_message\s*\(")
_FUNC_BOUNCE_FLAG = re.compile(r"flags\s*&\s*1\b|\bbounced\b", re.IGNORECASE)
_TACT_SEND = re.compile(
    r"self\s*\.\s*(?:send|reply|forward)\s*\(|\bsend\s*\("
)


class MissingBounceHandling:
    id = "ton.missing-bounce-handling"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        fns = _common.functions(ctx)

        # FunC: bounce handling is examined once at the top of recv_internal,
        # not per send call, so this is a whole-program check.
        func_recv = [fn for fn in fns if fn.language == "func" and fn.kind == "recv_internal"]
        func_sends = [fn for fn in func_recv if _FUNC_SEND.search(fn.body)]
        if func_sends and not any(_FUNC_BOUNCE_FLAG.search(fn.body) for fn in func_recv):
            fn = func_sends[0]
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.4,
                message=(
                    "recv_internal sends a message via send_raw_message() "
                    "but no recv_internal in the program checks the bounced "
                    "flag (flags & 1); a failed delivery is never handled"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))

        # Tact: bounce handling is a `bounced(...)` receiver, checked per contract.
        by_contract: dict[str, list[source.TonFn]] = {}
        for fn in fns:
            if fn.language == "tact":
                by_contract.setdefault(fn.contract, []).append(fn)
        for cfns in by_contract.values():
            sends = [
                fn for fn in cfns
                if fn.kind in ("receive", "init") and _TACT_SEND.search(fn.body)
            ]
            if not sends:
                continue
            if any(fn.kind == "bounced" for fn in cfns):
                continue
            fn = sends[0]
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.4,
                message=(
                    f"'{fn.contract}' sends a message but declares no "
                    f"bounced(...) receiver; a failed delivery is never "
                    f"handled"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = MissingBounceHandling()
register(DETECTOR)
