"""Detector: program-upgrade authority & data-account migration (#552).

Two related risks:

* A retained, mutable **upgrade authority** (calling ``set_upgrade_authority``
  with ``Some(new)`` rather than renouncing to ``None``) means the program can be
  swapped under users at any time.
* A **migration** handler that reinterprets an existing data account as a new
  layout without checking a ``version`` field can be run against the wrong
  version, corrupting state.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "upgrade-authority"

_SET_UPGRADE = re.compile(r"\bset_upgrade_authority\b")
_MIGRATE_FN = re.compile(r"\bfn\s+\w*migrate\w*\s*\(")
_VERSION_GUARD = re.compile(r"\bversion\b|\bschema_version\b|\bVERSION\b")


class UpgradeAuthority:
    id = "solana.upgrade-authority"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            has_version = bool(_VERSION_GUARD.search(text))
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _SET_UPGRADE.search(line) and "None" not in line:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.5,
                        message=(
                            "upgrade authority reassigned but not renounced "
                            "(Some(...) not None); program stays mutable"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                if _MIGRATE_FN.search(line) and not has_version:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.45,
                        message=(
                            "data-account migration without a version check; a "
                            "wrong-version account may be reinterpreted"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
