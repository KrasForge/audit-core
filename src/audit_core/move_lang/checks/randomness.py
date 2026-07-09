"""Detector: randomness in a public entry function (Aptos).

Aptos on-chain randomness (``aptos_framework::randomness``) is only safe inside a
*private* ``entry`` function annotated ``#[randomness]``. In a ``public entry``
function the caller can compose the call and control its gas, enabling
**test-and-abort** and **undergasing** attacks — the attacker aborts the
transaction when the random outcome is unfavourable. We flag a ``public entry``
function that reads randomness without the ``#[randomness]`` gate.
"""

from __future__ import annotations

import re

from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "randomness-undergasing"

_ENTRY_FN = re.compile(
    r"(?:public\s+entry|entry\s+public|public\(\w+\)\s+entry)\s+fun\s+"
    r"(?P<name>\w+)\s*(?:<[^>]*>)?\s*\((?P<params>[^)]*)\)(?P<header>[^{;]*)\{"
)
_RANDOMNESS = re.compile(r"\brandomness\s*::")
_RANDOMNESS_ATTR = re.compile(r"#\[\s*randomness")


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


class RandomnessUndergasing:
    id = "move.randomness-undergasing"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _ENTRY_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_body_end(text, brace)]
                if not _RANDOMNESS.search(body):
                    continue
                # `#[randomness]` on the (possibly public) entry fun makes it safe.
                preceding = text[max(0, m.start() - 120):m.start()]
                if _RANDOMNESS_ATTR.search(preceding):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.6,
                    message=(
                        f"public entry '{m.group('name')}' uses randomness without "
                        f"the #[randomness] gate (test-and-abort / undergasing)"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    function=m.group("name"),
                ))
        return findings


DETECTOR = RandomnessUndergasing()
register(DETECTOR)
