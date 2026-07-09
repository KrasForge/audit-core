"""Detector: native / token value accounting (#725, common-core parity).

A contract that takes custody of funds through a deposit-shaped entrypoint (a
token ``transfer`` into ``current_contract_address()``) but exposes no
withdrawal path traps those funds forever. Soroban has no attached-value
``payable`` call — the native asset is moved as a token via the Stellar Asset
Contract — so the trapped-funds shape here is a one-way deposit: custody in,
with no ``withdraw`` / ``claim`` / ``redeem`` counterpart.

Mirrors the rust_wasm ``native-value`` sibling, adapted to the Soroban token
model. Reported once, at the first custody-taking function.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "native-value-accounting"

# A deposit-shaped entrypoint name (matched against the function name only).
_DEPOSIT_FN = re.compile(
    r"deposit|\bfund\b|\bstake\b|\block\b|donate|contribute|\bbond\b|"
    r"\bmint\b|\bwrap\b",
    re.IGNORECASE,
)
# A withdrawal-shaped entrypoint name anywhere in the contract.
_WITHDRAW_FN = re.compile(
    r"withdraw|claim|redeem|payout|unstake|refund|sweep|rescue|\bexit\b|"
    r"distribute|release|unlock|\bunwrap\b|\bburn\b",
    re.IGNORECASE,
)
# A token movement (evidence the deposit fn actually takes custody).
_TOKEN_MOVE = re.compile(r"\.transfer(_from)?\(|\.xfer\(")


class NativeValue:
    id = "soroban.native-value-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        funcs = _common.functions(ctx)
        if not funcs:
            return []
        # Any withdrawal-shaped entrypoint means funds have a way out.
        if any(_WITHDRAW_FN.search(fn.name) for fn in funcs):
            return []
        # Report at the first deposit-shaped function that actually moves tokens.
        for fn in funcs:
            if _DEPOSIT_FN.search(fn.name) and _TOKEN_MOVE.search(fn.body):
                return [Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"'{fn.name}' takes custody of tokens but the contract "
                        f"exposes no withdrawal path; funds can be trapped"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=fn.name,
                )]
        return []


DETECTOR = NativeValue()
register(DETECTOR)
