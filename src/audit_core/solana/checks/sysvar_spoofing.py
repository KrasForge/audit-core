"""Detector: sysvar spoofing.

Sysvars (clock, rent, instructions, slot_hashes, ...) have fixed canonical
addresses. Accepting one as a raw ``AccountInfo`` / ``UncheckedAccount`` without
checking its address lets a caller substitute a fake account and feed the
program bogus values (a forged clock, a spoofed instructions sysvar for
introspection bypass). Anchor's ``Sysvar<'info, Clock>`` type pins the address.
"""

from __future__ import annotations

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "sysvar-spoofing"


class SysvarSpoofing:
    id = "solana.sysvar-spoofing"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for st in _common.structs(ctx):
            for fld in st.fields:
                if fld.name.lower() not in _common.SYSVAR_NAMES:
                    continue
                if fld.wrapper == "Sysvar":
                    continue  # Sysvar<'info, T> pins the canonical address
                if not fld.is_unchecked:
                    continue
                if fld.address_checked:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.55,
                    message=(
                        f"sysvar '{fld.name}' in '{st.name}' is a raw account "
                        f"with no address check; use Sysvar<> or verify the id"
                    ),
                    file=st.file,
                    line=st.line,
                    instruction=st.name,
                ))
        return findings


DETECTOR = SysvarSpoofing()
register(DETECTOR)
