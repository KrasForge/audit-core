"""
Dual-Path State Conflict detector  (bug-class 14.7)

Finds function pairs where:
  1. Both write to overlapping state variables, AND
  2. Neither reads a shared boolean guard that prevents concurrent execution.

Classic pattern: an ``emergency*`` function zeroes aggregate storage but
leaves per-entry mappings intact.  The "normal" path (e.g. ``closeEpoch``)
later iterates those ghost entries, causing a double-spend.

Derived from: LendVest F-009 (emergencyWithdrawLenderAaveForEpoch vs
_withdrawAaveDepositsForEpochClose).
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from slither.core.declarations import Function
from slither.core.variables.state_variable import StateVariable
from slither.detectors.abstract_detector import (
    AbstractDetector,
    DetectorClassification,
)

if TYPE_CHECKING:
    from slither.core.declarations import Contract

_EMERGENCY_RE = re.compile(r"emergency", re.IGNORECASE)


class DualPathStateConflict(AbstractDetector):
    """Detect overlapping state writes between emergency and normal paths."""

    ARGUMENT = "audit-core-dual-path-conflict"
    HELP = "Emergency and normal paths write overlapping state without a shared boolean guard"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.MEDIUM

    WIKI = "https://github.com/example/audit-core/docs/bug%20classes/14-logic-errors.md#147"
    WIKI_TITLE = "Dual-Path State Conflict (14.7)"
    WIKI_DESCRIPTION = (
        "An emergency function and its normal-path counterpart both modify "
        "overlapping state variables but share no boolean mutex.  This allows "
        "both paths to execute against the same epoch/round, causing ghost "
        "entries and double-spend."
    )
    WIKI_EXPLOIT_SCENARIO = (
        "1. emergencyWithdraw() zeroes aggregate mapping but not per-user entries.\n"
        "2. Normal close() fires and iterates ghost per-user entries.\n"
        "3. Sum of payouts exceeds actual balance → insolvency."
    )
    WIKI_RECOMMENDATION = (
        "Add a per-key boolean flag (e.g. `epochEmergencyWithdrawn[epoch]`) "
        "set by the emergency function and checked by the normal path."
    )

    def _detect(self) -> list:
        results = []
        for contract in self.compilation_unit.contracts_derived:
            results.extend(self._check_contract(contract))
        return results

    # ── per-contract analysis ──────────────────────────────────────────

    def _check_contract(self, contract: Contract) -> list:
        results = []

        emergency_fns = [
            f for f in contract.functions
            if _EMERGENCY_RE.search(f.name) and not f.is_constructor
        ]
        normal_fns = [
            f for f in contract.functions
            if not _EMERGENCY_RE.search(f.name)
            and not f.is_constructor
            and f.visibility in ("public", "external", "internal")
        ]

        if not emergency_fns:
            return results

        for efn in emergency_fns:
            e_writes = self._state_writes(efn)
            if not e_writes:
                continue

            for nfn in normal_fns:
                n_writes = self._state_writes(nfn)
                overlap = e_writes & n_writes
                if not overlap:
                    continue

                # Check whether they share a boolean guard
                if self._shares_bool_guard(efn, nfn):
                    continue

                info = [
                    "Dual-path state conflict between ",
                    efn,
                    " (emergency) and ",
                    nfn,
                    " (normal).\n",
                    f"Overlapping state writes: {', '.join(v.name for v in overlap)}.\n",
                    "Neither function reads/writes a shared boolean guard.\n",
                ]
                res = self.generate_result(info)
                results.append(res)

        return results

    # ── helpers ────────────────────────────────────────────────────────

    @staticmethod
    def _state_writes(fn: Function) -> set[StateVariable]:
        """Collect all state variables written by *fn* (including internal calls)."""
        written: set[StateVariable] = set()
        for var in fn.all_state_variables_written():
            if isinstance(var, StateVariable):
                written.add(var)
        return written

    @staticmethod
    def _state_reads(fn: Function) -> set[StateVariable]:
        """Collect all state variables read by *fn* (including internal calls)."""
        read: set[StateVariable] = set()
        for var in fn.all_state_variables_read():
            if isinstance(var, StateVariable):
                read.add(var)
        return read

    @staticmethod
    def _shares_bool_guard(fn_a: Function, fn_b: Function) -> bool:
        """Return True if both functions read or write the same boolean state variable."""
        a_vars = set(fn_a.all_state_variables_read()) | set(fn_a.all_state_variables_written())
        b_vars = set(fn_b.all_state_variables_read()) | set(fn_b.all_state_variables_written())
        shared = a_vars & b_vars
        for var in shared:
            if isinstance(var, StateVariable) and str(var.type) == "bool":
                return True
        return False
