"""
Sliding-Window Rate-Limit Boundary Bypass detector  (bug-class 14.12)

Finds rate-limit / daily-limit implementations where:
  1. A counter is compared against a cap, AND
  2. The counter is reset to zero when ``block.timestamp - lastReset > period``,
  3. BUT the reset does not carry over the excess from the previous window.

This hard-reset pattern allows an attacker to spend limit-1 at the end
of window N, wait for the reset, then spend the full limit again at the
start of window N+1 — effectively extracting ~2x the intended limit in
a short time span.

Derived from: Whitechain Bridge V2 F-007 (daily limit reset allows 2x
extraction at sliding-window boundary).
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from slither.detectors.abstract_detector import (
    AbstractDetector,
    DetectorClassification,
)
from slither.core.declarations import Function
from slither.core.variables.state_variable import StateVariable
from slither.slithir.operations import (
    Assignment,
    Binary,
    BinaryType,
    SolidityCall,
    InternalCall,
)
from slither.core.declarations.solidity_variables import SolidityVariable

if TYPE_CHECKING:
    from slither.core.declarations import Contract


# Heuristic patterns for rate-limit-related variable names
_LIMIT_NAME_RE = re.compile(
    r"(limit|cap|quota|max|rate|daily|hourly|budget|threshold|allowance)",
    re.IGNORECASE,
)
_COUNTER_NAME_RE = re.compile(
    r"(spent|used|consumed|total|current|accumulated|count|amount|volume|withdrawn|transferred)",
    re.IGNORECASE,
)
_TIMESTAMP_NAME_RE = re.compile(
    r"(last|prev|start|reset|begin|window|period|epoch|day|time)",
    re.IGNORECASE,
)


class SlidingWindowRateLimit(AbstractDetector):
    """Detect rate-limit resets that discard the previous-window remainder."""

    ARGUMENT = "audit-core-sliding-window-rate-limit"
    HELP = "Rate-limit counter is hard-reset to zero at window boundary (2x bypass)"
    IMPACT = DetectorClassification.MEDIUM
    CONFIDENCE = DetectorClassification.MEDIUM

    WIKI = "https://github.com/example/audit-core/docs/bug%20classes/14-logic-errors.md#1412"
    WIKI_TITLE = "Sliding-Window Rate-Limit Boundary Bypass (14.12)"
    WIKI_DESCRIPTION = (
        "A rate-limit implementation resets its counter to zero when the "
        "time window elapses, instead of carrying over the unused portion. "
        "An attacker can spend up to limit-1 just before the boundary and "
        "the full limit immediately after, extracting ~2x the cap."
    )
    WIKI_EXPLOIT_SCENARIO = (
        "1. Daily limit is 100 ETH.\n"
        "2. Attacker withdraws 99 ETH at T = window_end - 1 second.\n"
        "3. At T = window_end the counter resets to 0.\n"
        "4. Attacker withdraws 100 ETH immediately.\n"
        "5. 199 ETH extracted in seconds — nearly 2x the intended cap."
    )
    WIKI_RECOMMENDATION = (
        "Use a true sliding window (e.g. EMA or circular buffer) that "
        "considers spend from the trailing period, or add a cooldown "
        "after reset that prevents immediate full-limit withdrawal."
    )

    def _detect(self) -> list:
        results = []
        for contract in self.compilation_unit.contracts_derived:
            results.extend(self._check_contract(contract))
        return results

    def _check_contract(self, contract: "Contract") -> list:
        results = []

        # Step 1: Find state vars that look like rate-limit components
        counter_vars = set()
        limit_vars = set()
        timestamp_vars = set()

        for var in contract.state_variables:
            name = var.name
            typ = str(var.type)
            if _COUNTER_NAME_RE.search(name) and "int" in typ:
                counter_vars.add(var)
            if _LIMIT_NAME_RE.search(name) and "int" in typ:
                limit_vars.add(var)
            if _TIMESTAMP_NAME_RE.search(name) and "int" in typ:
                timestamp_vars.add(var)

        if not counter_vars or not timestamp_vars:
            return results

        # Step 2: For each function, check if it resets a counter to 0
        #         after comparing a timestamp difference
        for fn in contract.functions:
            if fn.is_constructor or fn.is_fallback or fn.is_receive:
                continue

            fn_reads = set(fn.all_state_variables_read())
            fn_writes = set(fn.all_state_variables_written())

            # Does this function read a timestamp var and write a counter var?
            reads_ts = fn_reads & timestamp_vars
            writes_counter = fn_writes & counter_vars

            if not reads_ts or not writes_counter:
                continue

            # Check for hard-reset pattern: counter = 0
            has_hard_reset = self._has_counter_zero_reset(fn, writes_counter)
            if not has_hard_reset:
                continue

            # Check for timestamp comparison (block.timestamp - lastX > period)
            has_ts_compare = self._reads_block_timestamp(fn)
            if not has_ts_compare:
                continue

            # Additional check: does it also read a limit var?
            reads_limit = fn_reads & limit_vars

            # We have a function that:
            # - Reads block.timestamp and a stored timestamp
            # - Writes a counter var to 0 (hard reset)
            # - Optionally reads a limit var
            info = [
                "Sliding-window rate-limit bypass in ",
                fn,
                ".\n",
                f"Counter(s) hard-reset to zero: "
                f"{', '.join(v.name for v in writes_counter)}.\n",
                f"Timestamp var(s): "
                f"{', '.join(v.name for v in reads_ts)}.\n",
            ]
            if reads_limit:
                info.append(
                    f"Limit var(s): "
                    f"{', '.join(v.name for v in reads_limit)}.\n"
                )
            info.append(
                "The counter is reset to zero at window boundary — "
                "an attacker can extract ~2x the limit around the reset.\n"
            )
            res = self.generate_result(info)
            results.append(res)

        return results

    # ── helpers ────────────────────────────────────────────────────────

    @staticmethod
    def _has_counter_zero_reset(
        fn: Function, counter_vars: set[StateVariable]
    ) -> bool:
        """Check if any counter var is assigned the literal 0."""
        for node in fn.nodes:
            for ir in node.irs:
                if isinstance(ir, Assignment):
                    lvalue = ir.lvalue
                    # Check if lvalue is one of our counter vars
                    if hasattr(lvalue, "name"):
                        for cv in counter_vars:
                            if lvalue.name == cv.name:
                                rvalue = ir.rvalue
                                if hasattr(rvalue, "value") and rvalue.value == 0:
                                    return True
        return False

    @staticmethod
    def _reads_block_timestamp(fn: Function) -> bool:
        """Check if the function reads block.timestamp."""
        for node in fn.nodes:
            for ir in node.irs:
                if hasattr(ir, "read"):
                    for v in ir.read:
                        if isinstance(v, SolidityVariable) and v.name == "block.timestamp":
                            return True
        return False
