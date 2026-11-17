"""Detector: missing has_one / constraint validation.

When an instruction has a signing authority and a mutable state account, the two
usually need to be linked: the account should belong to that authority. Anchor
expresses this with ``has_one = authority`` or a ``constraint``. A mutable state
account with a signer authority present but no such link means anyone who signs
can mutate anyone's account.
"""

from __future__ import annotations

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "missing-constraint"


class MissingConstraint:
    id = "solana.missing-constraint"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for st in _common.structs(ctx):
            authorities = [
                f.name for f in st.fields
                if f.is_signer and f.name.lower() in _common.AUTHORITY_NAMES
            ]
            if not authorities:
                continue
            for fld in st.fields:
                if fld.wrapper != "Account" or not fld.inner:
                    continue
                if not fld.is_mut:
                    continue
                if fld.seeds:
                    continue  # a PDA typically binds the authority via its seeds
                if fld.has_one:
                    continue  # relationship is enforced
                if any(a in " ".join(fld.constraints) for a in authorities):
                    continue  # a constraint references the authority
                if any(a in fld.token_authority for a in authorities):
                    continue  # token::authority = <signer> binds it to the authority
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"mutable account '{fld.name}' in '{st.name}' is not "
                        f"linked to signer {authorities} via has_one/constraint"
                    ),
                    file=st.file,
                    line=st.line,
                    instruction=st.name,
                ))
        return findings


DETECTOR = MissingConstraint()
register(DETECTOR)
