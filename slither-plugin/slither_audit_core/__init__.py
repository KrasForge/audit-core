"""audit-core custom Slither detectors plugin."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from slither.detectors.abstract_detector import AbstractDetector
    from slither.printers.abstract_printer import AbstractPrinter

from slither_audit_core.detectors.callback_auth import CallbackAuth
from slither_audit_core.detectors.dual_path_state_conflict import (
    DualPathStateConflict,
)
from slither_audit_core.detectors.read_only_reentrancy import ReadOnlyReentrancy
from slither_audit_core.detectors.sliding_window_rate_limit import (
    SlidingWindowRateLimit,
)
from slither_audit_core.detectors.unsynced_accumulator import UnsyncedAccumulator


def make_plugin() -> tuple[list[type[AbstractDetector]], list[type[AbstractPrinter]]]:
    """Return detectors and printers for Slither's plugin system."""
    detectors: list[type[AbstractDetector]] = [
        DualPathStateConflict,
        SlidingWindowRateLimit,
        ReadOnlyReentrancy,
        CallbackAuth,
        UnsyncedAccumulator,
    ]
    printers: list[type[AbstractPrinter]] = []
    return detectors, printers
