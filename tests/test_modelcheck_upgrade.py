"""Upgrade/migration design model — old→new transition safety (#2089)."""

from __future__ import annotations

from audit_core.modelcheck.upgrade_model import (
    is_migration_safe,
    migration_breaks,
    upgrade_spec,
)


class TestUpgradeSpec:
    def test_version_and_upgrade_action(self):
        spec = upgrade_spec("Vault", {"total": "int"}, {"solvent": "total >= 0"})
        assert "module Vault {" in spec
        assert 'var version: str' in spec
        assert "action upgrade = all {" in spec
        assert 'version == "old"' in spec
        assert 'version\' = "new"' in spec

    def test_state_vars_and_invariants(self):
        spec = upgrade_spec("V", {"bal": "int"}, {"nonneg": "bal >= 0"})
        assert "var bal: int" in spec
        assert "val nonneg = bal >= 0" in spec

    def test_init_starts_old(self):
        spec = upgrade_spec("V", {}, {})
        assert 'version\' = "old"' in spec


class TestMigrationSafety:
    def test_preserved_invariants_are_safe(self):
        pre = {"solvent", "access_controlled"}
        post = {"solvent", "access_controlled"}
        assert is_migration_safe(pre, post)
        assert migration_breaks(pre, post) == []

    def test_broken_invariant_detected(self):
        # access_controlled held before, but the migration opened the path.
        pre = {"solvent", "access_controlled"}
        post = {"solvent"}
        breaks = migration_breaks(pre, post)
        assert not is_migration_safe(pre, post)
        assert len(breaks) == 1
        assert breaks[0].invariant == "access_controlled"

    def test_new_invariants_dont_count_as_breaks(self):
        pre = {"solvent"}
        post = {"solvent", "extra_new"}
        assert is_migration_safe(pre, post)

    def test_to_dict(self):
        d = migration_breaks({"a"}, set())[0].to_dict()
        assert d["invariant"] == "a" and "post-migration" in d["reason"]
