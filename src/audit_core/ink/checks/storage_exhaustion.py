"""Detector: storage exhaustion / trapping.

Iterating an unbounded storage collection (a ``Vec`` grown by callers) loads it
all into the contract's bounded memory and traps once it is large enough,
bricking the contract (a DoS). Unbounded growth without a size cap enables the
same. This detector flags iteration over a storage field and uncapped pushes in
a message body. Using ``Mapping`` (which cannot be iterated) avoids both.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "storage-exhaustion"

_ITER = re.compile(r"self\.\w+\.iter\s*\(|for\s+\w+\s+in\s+(?:&\s*)?self\.\w+")
_PUSH = re.compile(r"self\.\w+\.push\s*\(")
_CAP = re.compile(r"\.len\s*\(\)|MAX|LIMIT|CAP|assert!")


class StorageExhaustion:
    id = "ink.storage-exhaustion"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                line = text.count("\n", 0, m.start()) + 1
                if _ITER.search(body):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.45,
                        message=(
                            f"message '{m.group('name')}' iterates an unbounded "
                            f"storage collection; large data can trap the contract"
                        ),
                        file=sf.path,
                        line=line,
                        message_name=m.group("name"),
                    ))
                elif _PUSH.search(body) and not _CAP.search(body):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            f"message '{m.group('name')}' grows storage with no "
                            f"size cap (unbounded growth)"
                        ),
                        file=sf.path,
                        line=line,
                        message_name=m.group("name"),
                    ))
        return findings


DETECTOR = StorageExhaustion()
register(DETECTOR)
