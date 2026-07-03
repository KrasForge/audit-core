"""Detector: account-abstraction __validate__ / __execute__ gaps.

A Starknet account contract authorizes transactions in ``__validate__`` (which
must verify the signature) before ``__execute__`` runs. Two mistakes: a
``__validate__`` that returns VALIDATED without actually checking a signature,
and an account exposing ``__execute__`` with no ``__validate__`` at all.
"""

from __future__ import annotations

import re

from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "account-abstraction"

_FN = re.compile(r"(?:pub\s+)?fn\s+(?P<name>__\w+__)\s*\([^)]*\)[^{]*\{")
_SIG_CHECK = re.compile(
    r"(?i)check_ecdsa_signature|is_valid_signature|verify_sig|\bsignature\b|\becdsa\b|validate_signature"
)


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


class AccountAbstraction:
    id = "cairo.account-abstraction"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            entry_fns: dict[str, tuple[int, str]] = {}
            for m in _FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_body_end(text, brace)]
                entry_fns[m.group("name")] = (m.start(), body)

            # __validate__ without a signature check.
            for name in ("__validate__", "__validate_declare__", "__validate_deploy__"):
                if name in entry_fns:
                    start, body = entry_fns[name]
                    if not _SIG_CHECK.search(body):
                        findings.append(Finding(
                            detector=self.id,
                            category=self.category,
                            severity="high",
                            confidence=0.5,
                            message=f"{name} does not verify a signature",
                            file=sf.path,
                            line=text.count("\n", 0, start) + 1,
                            function=name,
                        ))

            # __execute__ present but no __validate__ (validate/execute mismatch).
            if "__execute__" in entry_fns and "__validate__" not in entry_fns:
                start, _ = entry_fns["__execute__"]
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message="__execute__ has no corresponding __validate__",
                    file=sf.path,
                    line=text.count("\n", 0, start) + 1,
                    function="__execute__",
                ))
        return findings


DETECTOR = AccountAbstraction()
register(DETECTOR)
