"""Detector: arbitrary CPI / unchecked target program id.

A cross-program invocation (``invoke`` / ``invoke_signed``) must target a known
program. When the target program is passed in as a raw account with no address
check, an attacker can point it at a program they control and have the caller
invoke it with the caller's signer seeds or account set. Anchor's
``Program<'info, T>`` type pins the id; a raw ``AccountInfo`` program account
with an ``address =`` constraint or a ``require_keys_eq!`` also closes it.
"""

from __future__ import annotations

import re

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "arbitrary-cpi"

_CPI_CALL = re.compile(r"\b(invoke|invoke_signed)\s*\(")
_PROGRAM_NAME = re.compile(r"program", re.IGNORECASE)
# An explicit id check anywhere in the source lowers the confidence of a hit.
_KEY_CHECK = re.compile(r"require_keys_eq!|require!\s*\([^)]*\.key\(\)\s*==")


class ArbitraryCpi:
    id = "solana.arbitrary-cpi"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        full = "\n".join(sf.text for sf in ctx.sources)
        if not _CPI_CALL.search(full):
            return []  # no CPI performed, nothing to target
        has_key_check = bool(_KEY_CHECK.search(full))

        findings: list[Finding] = []
        for st in _common.structs(ctx):
            for fld in st.fields:
                if not _PROGRAM_NAME.search(fld.name):
                    continue
                if fld.name.lower() in ("system_program", "token_program",
                                        "associated_token_program", "rent"):
                    continue
                if not fld.is_unchecked:
                    continue  # Program<'info, T> pins the id
                if fld.address_checked or has_key_check:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message=(
                        f"CPI target program '{fld.name}' in '{st.name}' is an "
                        f"unchecked account with no address constraint"
                    ),
                    file=st.file,
                    line=st.line,
                    instruction=st.name,
                ))
        return findings


DETECTOR = ArbitraryCpi()
register(DETECTOR)
