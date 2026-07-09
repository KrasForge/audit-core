"""Detector: unsafe cross-contract invocation.

A cross-contract call (a generated ``<Name>Client::new`` or a raw
``env.invoke_contract``) must target a trusted contract. When the target
``Address`` is taken straight from a function argument and used as the call
target with no validation - no ``require_auth`` on it, no equality check against
a stored/expected id, no allowlist ``require!`` - an attacker can point the call
at a contract they control. A target read from storage (a configured id) is not
caller-controlled and is left quiet.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "unsafe-cross-contract"

_CROSS_CALL = re.compile(r"\w*Client\s*::\s*new\s*\(|invoke_contract\s*(?:::\s*<[^>]*>)?\s*\(")


def _uses_target(body: str, name: str) -> bool:
    esc = re.escape(name)
    call = re.compile(
        rf"\w*Client\s*::\s*new\s*\([^)]*\b{esc}\b"
        rf"|invoke_contract\s*(?:::\s*<[^>]*>)?\s*\([^)]*\b{esc}\b"
    )
    return bool(call.search(body))


def _is_validated(body: str, name: str) -> bool:
    esc = re.escape(name)
    guard = re.compile(
        rf"{esc}\s*\.\s*require_auth"
        rf"|==\s*{esc}\b|{esc}\s*==|!=\s*{esc}\b|{esc}\s*!="
        rf"|require!\s*\([^)]*{esc}"
    )
    return bool(guard.search(body))


class UnsafeCrossContract:
    id = "soroban.unsafe-cross-contract"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not _CROSS_CALL.search(fn.body):
                continue
            for name, ty in _common.params(fn):
                if ty != "Address":
                    continue
                if not _uses_target(fn.body, name):
                    continue
                if _is_validated(fn.body, name):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message=(
                        f"cross-contract call in '{fn.name}' targets caller-"
                        f"supplied address '{name}' with no validation"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=fn.name,
                ))
        return findings


DETECTOR = UnsafeCrossContract()
register(DETECTOR)
