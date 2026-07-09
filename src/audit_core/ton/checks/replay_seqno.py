"""Detector: missing external-message replay protection (TON-specific).

An external message (handled by ``recv_external``) has no built-in sender
verification the way an internal message does -- it is only as trustworthy as
whatever the contract itself checks before calling ``accept_message()``
(which commits the transaction's gas to the message and, past that point, a
throw no longer reverts it for free). The standard wallet idiom loads a
``seqno``, compares it against the stored value, and only then accepts and
bumps it. A ``recv_external`` that calls ``accept_message()`` with no
seqno/nonce check first accepts *any* external message and can be replayed
(the same signed message resubmitted) or forged.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "replay-seqno"

_ACCEPT = re.compile(r"\baccept_message\s*\(\s*\)")
_SEQNO = re.compile(r"\bseqno\b|\bnonce\b", re.IGNORECASE)


class ReplaySeqno:
    id = "ton.replay-seqno"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.kind != "recv_external":
                continue
            seen_seqno = False
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith(("//", ";;")):
                    continue
                if _SEQNO.search(line):
                    seen_seqno = True
                if _ACCEPT.search(line):
                    if not seen_seqno:
                        findings.append(Finding(
                            detector=self.id,
                            category=self.category,
                            severity="high",
                            confidence=0.5,
                            message=(
                                f"'{fn.name}' calls accept_message() with no "
                                f"seqno/nonce check beforehand; any external "
                                f"message is accepted"
                            ),
                            file=fn.file,
                            line=fn.line + i,
                            context=fn.name,
                        ))
                    break
        return findings


DETECTOR = ReplaySeqno()
register(DETECTOR)
