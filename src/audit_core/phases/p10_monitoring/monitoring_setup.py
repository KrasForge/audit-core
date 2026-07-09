"""
Phase 10 — Monitoring setup (backward-compatibility shim).

The monitor-derivation logic moved to :mod:`automated_monitoring` (Phase 10A)
when Phase 10 was split into automated / semi-automated / manual layers. This
module re-exports the public names so existing imports keep working.
"""

from __future__ import annotations

from audit_core.phases.p10_monitoring.automated_monitoring import (  # noqa: F401
    PHASE,
    _default_diff_triggers,
    _derive_monitors,
    _derive_watched_contracts,
    run_automated_monitoring,
    run_monitoring_setup,
)

__all__ = [
    "run_monitoring_setup",
    "run_automated_monitoring",
    "_derive_monitors",
    "_derive_watched_contracts",
    "_default_diff_triggers",
    "PHASE",
]
