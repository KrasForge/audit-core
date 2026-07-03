"""Detector: unchecked library_call / class-hash upgrade.

``replace_class_syscall`` swaps the contract's code and ``library_call_syscall``
delegates to another class; both take a class hash. If that class hash comes
from a caller-supplied argument with no owner/authorization check, an attacker
upgrades or hijacks the contract to code they control. This detector flags a
function that performs such a call using a ``ClassHash`` parameter without an
authorization guard.
"""

from __future__ import annotations

import re

from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "library-call-upgrade"

_FN = re.compile(r"(?:pub\s+)?fn\s+(?P<name>\w+)\s*\((?P<params>[^)]*)\)[^{]*\{")
_UPGRADE_CALL = re.compile(r"replace_class_syscall|library_call_syscall")
_CLASS_HASH_PARAM = re.compile(r":\s*ClassHash\b")
_AUTH = re.compile(r"(?i)\bassert\b|only_owner|owner|get_caller_address|require|ownable")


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


class LibraryCallUpgrade:
    id = "cairo.library-call-upgrade"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _FN.finditer(text):
                if not _CLASS_HASH_PARAM.search(m.group("params")):
                    continue
                brace = m.end() - 1
                body = text[brace + 1:_body_end(text, brace)]
                if not _UPGRADE_CALL.search(body):
                    continue
                if _AUTH.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.55,
                    message=(
                        f"'{m.group('name')}' upgrades via a caller-supplied class "
                        f"hash with no authorization check"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    function=m.group("name"),
                ))
        return findings


DETECTOR = LibraryCallUpgrade()
register(DETECTOR)
