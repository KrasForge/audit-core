"""Detector: unchecked non-spend (staking / governance) purpose.

An Aiken validator is multi-purpose: besides ``spend`` it can carry
``withdraw`` (reward withdrawal / stake), ``publish`` (certificate
registration/delegation) and ``vote`` (Conway governance) handlers. These
non-spend purposes gate real authority -- who may withdraw the script's staking
rewards, (de)register or delegate its stake credential, or cast its governance
vote -- yet they are easy to leave as a stub that approves unconditionally
(``True``/``Void``) because the "interesting" logic lives in ``spend``. A
non-spend handler that performs no signer check, no ``expect``/``when is``/``if``
guard and no value check lets *anyone* trigger that action. We flag
``withdraw``/``publish``/``vote`` handlers whose body carries no authorization
or validation signal at all.
"""

from __future__ import annotations

import re

from audit_core.cardano import source
from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "staking-control"

# The non-spend, non-mint purposes this detector governs (mint is covered by
# unchecked-mint). "propose" is not yet recovered by the source scanner.
_NONSPEND_PURPOSES = ("withdraw", "publish", "vote")

_VALUE_CHECK = re.compile(
    r"assets\.(?:lovelace_of|quantity_of)\s*\(|"
    r"value\.(?:lovelace_of|quantity_of)\s*\(|\.value\s*(?:==|>=|<=|>|<)",
    re.IGNORECASE,
)


def _has_any_check(body: str) -> bool:
    """True if the handler body carries *some* authorization/validation signal."""
    return bool(
        _common.has_signer_check(body)
        or source.EXPECT_RE.search(body)
        or source.WHEN_IS_RE.search(body)
        or source.IF_RE.search(body)
        or _VALUE_CHECK.search(body)
    )


class StakingControl:
    id = "cardano.staking-control"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if fn.purpose not in _NONSPEND_PURPOSES:
                continue
            if _has_any_check(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.45,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' is "
                    f"trivially permissive (no signer / expect / value check); "
                    f"anyone can withdraw rewards, (de)register/delegate the "
                    f"stake credential, or cast this script's governance vote"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = StakingControl()
register(DETECTOR)
