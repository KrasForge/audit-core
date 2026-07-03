"""Detector: missing signer check.

An account that authorizes an instruction (an authority, owner, admin, ...) must
be required to sign. When such a field is declared as a plain or unchecked
account with no ``signer`` constraint, anyone can pass an arbitrary address in
its place. Anchor's ``Signer<'info>`` type or a ``signer`` constraint closes it.
"""

from __future__ import annotations

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "missing-signer-check"

# Wrappers that never enforce a signature on their own.
_NON_SIGNING = {"UncheckedAccount", "AccountInfo", "Account", "SystemAccount"}


class MissingSignerCheck:
    id = "solana.missing-signer-check"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for st in _common.structs(ctx):
            for fld in st.fields:
                if fld.name.lower() not in _common.AUTHORITY_NAMES:
                    continue
                if fld.is_signer:
                    continue  # Signer<> or #[account(signer)] present
                if fld.seeds:
                    continue  # a PDA authority is program-controlled, not a signer
                if fld.wrapper not in _NON_SIGNING:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.6,
                    message=(
                        f"account '{fld.name}' in '{st.name}' authorizes the "
                        f"instruction but is not required to sign"
                    ),
                    file=st.file,
                    line=st.line,
                    instruction=st.name,
                ))
        return findings


DETECTOR = MissingSignerCheck()
register(DETECTOR)
