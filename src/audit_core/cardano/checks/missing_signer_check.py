"""Detector: missing signer check.

Cardano validators have no implicit caller. A privileged action -- one whose
name/body reads as owner/admin/beneficiary-gated -- must explicitly assert
that the transaction is signed by the expected key via ``must_be_signed_by``
or ``list.has(self.extra_signatories, ...)``; the ledger itself only proves
that whoever is listed in ``extra_signatories`` actually signed, not that any
particular principal is listed at all. We flag handlers that reference a
privileged-principal term with no signer-membership check anywhere in the body.
"""

from __future__ import annotations

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "missing-signer-check"


class MissingSignerCheck:
    id = "cardano.missing-signer-check"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            hay = fn.params + "\n" + fn.body
            if not _common.has_principal_hint(hay):
                continue
            if _common.has_signer_check(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' guards a "
                    f"privileged action but has no must_be_signed_by / "
                    f"extra_signatories membership check"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = MissingSignerCheck()
register(DETECTOR)
