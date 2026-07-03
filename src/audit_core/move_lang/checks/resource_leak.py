"""Detector: resource leak / missing acquires (Aptos).

Two Aptos global-storage mistakes: a function that reads global storage with
``borrow_global`` / ``move_from`` for a resource it does not list in its
``acquires`` clause, and a function that unpacks a resource read from storage
without moving something back (a leak). The first is the common one this
detector reports; both feed the same taxonomy category.
"""

from __future__ import annotations

import re

from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "resource-leak"

_FUN_START = re.compile(r"fun\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\([^)]*\)(?P<header>[^{;]*)\{")
_ACQUIRES = re.compile(r"acquires\s+([\w:,\s]+)")
_GLOBAL_READ = re.compile(r"(?:borrow_global(?:_mut)?|move_from)\s*<\s*([\w:]+)")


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


class ResourceLeak:
    id = "move.resource-leak"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _FUN_START.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_body_end(text, brace)]
                acq_m = _ACQUIRES.search(m.group("header"))
                acquired = set()
                if acq_m:
                    acquired = {a.strip().split("::")[-1] for a in acq_m.group(1).split(",")}
                reads = {r.split("::")[-1] for r in _GLOBAL_READ.findall(body)}
                missing = reads - acquired
                if missing:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.5,
                        message=(
                            f"function '{m.group('name')}' reads global "
                            f"{sorted(missing)} without a matching acquires"
                        ),
                        file=sf.path,
                        line=text.count("\n", 0, m.start()) + 1,
                        function=m.group("name"),
                    ))
        return findings


DETECTOR = ResourceLeak()
register(DETECTOR)
