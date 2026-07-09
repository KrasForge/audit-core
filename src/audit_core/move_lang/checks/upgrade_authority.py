"""Detector: upgrade / module-publish authority (#587).

Publishing or upgrading code at an address is the most privileged operation a
package can perform. A function that calls ``code::publish_package_txn`` (or
otherwise flips the upgrade policy to arbitrary) without gating the caller lets
anyone replace the module bytecode. The publish path must be behind a signer
assertion, a capability, or an abort.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "upgrade-authority"

_PUBLISH = re.compile(
    r"\b(publish_package_txn|code::publish|request_publish|upgrade_policy_arbitrary)\b"
)
_AUTHORIZED = re.compile(r"assert!|abort\b|signer::address_of|\bassert_|\b\w*[Cc]ap\b")


class UpgradeAuthority:
    id = "move.upgrade-authority"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m, body in _common.iter_functions(sf.text):
                if not _PUBLISH.search(body):
                    continue
                if _AUTHORIZED.search(m.group("params")) or _AUTHORIZED.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.55,
                    message=(
                        f"function '{m.group('name')}' publishes/upgrades module code "
                        f"with no authorization check"
                    ),
                    file=sf.path,
                    line=_common.line_of(sf.text, m.start()),
                    function=m.group("name"),
                ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
