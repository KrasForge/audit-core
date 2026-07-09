"""Detector: unchecked syscall result.

A low-level Starknet syscall (``call_contract_syscall``, ``library_call_syscall``,
``deploy_syscall``, ``send_message_to_l1_syscall``, ...) returns a
``SyscallResult``. Discarding it with ``let _ = ...;`` silently swallows a failed
call, so the contract proceeds as if it succeeded. We flag a discarded binding
whose right-hand side makes a syscall.
"""

from __future__ import annotations

import re

from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "unchecked-syscall-result"

# `let _ = <expr up to ;>` — the statement may span lines.
_DISCARD = re.compile(r"let\s+_\s*=\s*(?P<expr>[^;]*?);", re.DOTALL)
_SYSCALL = re.compile(r"\b\w+_syscall\s*\(")


class UncheckedSyscallResult:
    id = "cairo.unchecked-syscall-result"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _DISCARD.finditer(text):
                if not _SYSCALL.search(m.group("expr")):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.5,
                    message=(
                        "syscall result discarded (let _ = ...); a failed syscall "
                        "is silently ignored"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                ))
        return findings


DETECTOR = UncheckedSyscallResult()
register(DETECTOR)
