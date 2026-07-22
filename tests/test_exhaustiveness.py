"""Exhaustiveness / totality over the ADTs, and the tightened mypy contract (#2047).

The `assert_never` idiom turns a forgotten enum case into a *type* error at every
match site that must handle it. These tests exercise the runtime side of that
contract and guard the mypy configuration that enforces the compile-time side.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from audit_core.phases.p3_automated_triage.reentrancy_pass import (
    ReentrancyKind,
    _detector_for,
)


class TestExhaustiveMapping:
    def test_every_kind_is_mapped(self):
        # Every ReentrancyKind resolves to a detector id — no fall-through.
        for kind in ReentrancyKind:
            assert _detector_for(kind).endswith("-reentrancy")

    def test_specific_ids(self):
        assert _detector_for(ReentrancyKind.READ_ONLY) == "read-only-reentrancy"
        assert _detector_for(ReentrancyKind.CROSS_FUNCTION) == "cross-function-reentrancy"


class TestMypyContract:
    """Guard the per-module strict overrides so a migrated core cannot silently
    lose its exhaustiveness enforcement."""

    def _config(self) -> dict:
        root = Path(__file__).resolve().parents[1]
        return tomllib.loads((root / "pyproject.toml").read_text())

    def test_global_totality_flags_enabled(self):
        mypy = self._config()["tool"]["mypy"]
        assert mypy["strict_equality"] is True
        assert mypy["no_implicit_optional"] is True
        assert mypy["warn_redundant_casts"] is True

    def test_migrated_cores_are_strictly_typed(self):
        overrides = self._config()["tool"]["mypy"]["overrides"]
        strict_modules: set[str] = set()
        for block in overrides:
            if block.get("disallow_untyped_defs") and block.get("warn_unreachable"):
                mods = block["module"]
                strict_modules.update(mods if isinstance(mods, list) else [mods])
        assert "audit_core.outcome" in strict_modules
        assert "audit_core.phases.p3_automated_triage.rounding_scan" in strict_modules
        assert "audit_core.phases.p3_automated_triage.reentrancy_pass" in strict_modules
