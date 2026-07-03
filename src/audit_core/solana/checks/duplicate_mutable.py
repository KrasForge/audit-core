"""Detector: duplicate mutable accounts.

If an instruction takes two mutable accounts of the same type and does not check
they are distinct, a caller can pass the same account for both. A classic case
is a transfer with ``from`` and ``to`` of the same account type: passing one
account as both can double a balance or bypass a debit. Anchor programs guard
this with a ``constraint = from.key() != to.key()``.
"""

from __future__ import annotations

from collections import defaultdict

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "duplicate-mutable-accounts"


def _has_distinctness_check(struct) -> bool:
    for fld in struct.fields:
        for c in fld.constraints:
            if "!=" in c:
                return True
    return False


class DuplicateMutableAccounts:
    id = "solana.duplicate-mutable-accounts"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for st in _common.structs(ctx):
            groups: dict[str, list[str]] = defaultdict(list)
            for fld in st.fields:
                if fld.is_mut and fld.inner:
                    groups[fld.inner].append(fld.name)
            duplicated = {ty: names for ty, names in groups.items() if len(names) >= 2}
            if not duplicated:
                continue
            if _has_distinctness_check(st):
                continue
            for ty, names in duplicated.items():
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.5,
                    message=(
                        f"'{st.name}' takes mutable accounts {names} of the same "
                        f"type '{ty}' with no distinctness constraint"
                    ),
                    file=st.file,
                    line=st.line,
                    instruction=st.name,
                ))
        return findings


DETECTOR = DuplicateMutableAccounts()
register(DETECTOR)
