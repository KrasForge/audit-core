"""Detector: access control & authorization (#551).

Beyond the struct-level missing-signer check, this looks at the whole account
set of a handler: an Accounts struct that mutates privileged state (a ``mut``
account) but carries no authorization gate at all - no ``Signer`` field, no
``has_one``, and no authority ``constraint`` - lets anyone drive the
instruction. Anchor closes this with a ``Signer`` plus ``has_one``/constraint
tying the mutated account to that signer.
"""

from __future__ import annotations

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "access-control"


class AccessControl:
    id = "solana.access-control"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for st in _common.structs(ctx):
            has_mut = any(f.is_mut for f in st.fields)
            if not has_mut:
                continue
            has_signer = any(f.is_signer for f in st.fields)
            has_link = any(
                f.has_one or f.constraints or f.address_checked for f in st.fields
            )
            if has_signer or has_link:
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"'{st.name}' mutates state but has no authorization gate "
                    f"(no Signer, has_one, or authority constraint)"
                ),
                file=st.file,
                line=st.line,
                instruction=st.name,
            ))
        return findings


DETECTOR = AccessControl()
register(DETECTOR)
