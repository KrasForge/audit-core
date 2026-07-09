"""Detector: missing require_auth authorization.

A Soroban contract has no implicit caller: authorization is opt-in via
``Address::require_auth`` / ``require_auth_for_args``. An exported
``#[contractimpl]`` function that mutates persistent state or moves value on
behalf of an address, yet never calls ``require_auth`` on that address, lets any
caller act as anyone. This flags such state-changing exported functions that
carry no authorization site at all.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "missing-require-auth"

# A body that writes storage, moves tokens, or swaps code is state-changing.
_STATE_CHANGE = re.compile(
    r"storage\s*\(\s*\)[^;{}]*\.\s*(?:set|remove|update)\s*\("
    r"|\.\s*transfer(?:_from)?\s*\("
    r"|\.\s*(?:mint|burn|clawback)\s*\("
    r"|update_current_contract_wasm\s*\("
)


class MissingRequireAuth:
    id = "soroban.missing-require-auth"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not fn.is_pub or not fn.has_env:
                continue
            if fn.requires_auth:
                continue  # require_auth / require_auth_for_args present
            if not _STATE_CHANGE.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"exported '{fn.name}' changes state / moves value but never "
                    f"calls require_auth; any caller can act as the owner"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = MissingRequireAuth()
register(DETECTOR)
