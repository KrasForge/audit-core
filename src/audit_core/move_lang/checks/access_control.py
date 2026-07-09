"""Detector: access control & authorization (#585).

Companion to ``public-entry-exposure`` and ``capability-leak``, aimed at the
``public(friend)`` / ``public(package)`` surface: a friend/package-visible
function that mutates privileged global state (``borrow_global_mut`` / ``move_to``
/ ``move_from``) must still verify the caller (a signer assertion, a capability
parameter, or an abort). A friend function is only as safe as the modules it
trusts, so an unchecked one is a latent authorization hole.
"""

from __future__ import annotations

import re

from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "access-control"

_FRIEND_FN = re.compile(
    r"public\s*\(\s*(?:friend|package)\s*\)\s*(?:entry\s+)?fun\s+(?P<name>\w+)\s*"
    r"(?:<[^>]*>)?\s*\((?P<params>[^)]*)\)(?P<header>[^{;]*)\{"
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


class AccessControl:
    id = "move.access-control"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _FRIEND_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_body_end(text, brace)]
                if not _PRIVILEGED.search(body):
                    continue
                if _AUTHORIZED.search(m.group("params")) or _AUTHORIZED.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message=(
                        f"public(friend)/package function '{m.group('name')}' mutates "
                        f"privileged state with no signer or capability check"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    function=m.group("name"),
                ))
        return findings


DETECTOR = AccessControl()
register(DETECTOR)
