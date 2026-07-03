"""Detector: public entry over-exposure.

A ``public entry`` function is callable directly in a transaction, so if it
performs a privileged operation (writing global storage, moving resources) it
must gate that behind an authorization check: a capability parameter, a signer
address assertion, or an explicit abort. An entry function that mutates state
with no such check exposes the operation to anyone.
"""

from __future__ import annotations

import re

from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "public-entry-exposure"

_ENTRY_FN = re.compile(
    r"(?:public\s+entry|entry\s+public|public\(\w+\)\s+entry)\s+fun\s+"
    r"(?P<name>\w+)\s*(?:<[^>]*>)?\s*\((?P<params>[^)]*)\)(?P<header>[^{;]*)\{"
)
_PRIVILEGED = re.compile(r"\b(borrow_global_mut|move_to|move_from)\b")
_AUTHORIZED = re.compile(r"assert!|abort\b|signer::address_of|\bassert_|\b\w*[Cc]ap\b")


def _body_end(text: str, brace_pos: int) -> int:
    depth = 0
    for i in range(brace_pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


class PublicEntryExposure:
    id = "move.public-entry-exposure"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _ENTRY_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_body_end(text, brace)]
                params = m.group("params")
                if not _PRIVILEGED.search(body):
                    continue
                if _AUTHORIZED.search(params) or _AUTHORIZED.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message=(
                        f"public entry '{m.group('name')}' mutates state with no "
                        f"authorization check (capability, signer assert, or abort)"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    function=m.group("name"),
                ))
        return findings


DETECTOR = PublicEntryExposure()
register(DETECTOR)
