"""Detector: missing owner / is_writable check.

Raw account handles (``UncheckedAccount`` / ``AccountInfo``) skip Anchor's
owner-program and type checks, so using one without an ``owner =`` or
``address =`` constraint lets a caller substitute an account owned by any
program. When such an account is also mutated, the missing check is more
serious. Typed wrappers (``Account<'info, T>``) or an explicit owner constraint
resolve it.
"""

from __future__ import annotations

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "missing-owner-check"

# Sysvar/program handles that are validated by a different mechanism; excluding
# them keeps this detector from overlapping the sysvar-spoofing detector.
_EXEMPT_NAMES = _common.SYSVAR_NAMES | {"system_program", "token_program", "rent"}


class MissingOwnerCheck:
    id = "solana.missing-owner-check"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for st in _common.structs(ctx):
            for fld in st.fields:
                if not fld.is_unchecked:
                    continue
                if fld.name.lower() in _EXEMPT_NAMES:
                    continue
                if fld.owner_checked or fld.address_checked or fld.seeds:
                    continue
                sev = "high" if fld.is_mut else "medium"
                conf = 0.6 if fld.is_mut else 0.45
                mutated = " and is mutated" if fld.is_mut else ""
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity=sev,
                    confidence=conf,
                    message=(
                        f"raw account '{fld.name}' in '{st.name}' has no owner "
                        f"or address constraint{mutated}"
                    ),
                    file=st.file,
                    line=st.line,
                    instruction=st.name,
                ))
        return findings


DETECTOR = MissingOwnerCheck()
register(DETECTOR)
