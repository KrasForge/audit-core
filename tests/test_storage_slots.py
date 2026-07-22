"""Storage-layout aliasing / upgrade-safety (#2097)."""

from __future__ import annotations

from audit_core.logic.storage_slots import (
    Var,
    check_upgrade,
    compute_slots,
    is_upgrade_safe,
)


class TestSlotComputation:
    def test_packing_small_types(self):
        # address(20) + bool(1) pack into slot 0; uint256 goes to slot 1.
        layout = [Var("owner", "address", 20), Var("paused", "bool", 1),
                  Var("total", "uint256", 32)]
        slots = {s.name: (s.slot, s.offset) for s in compute_slots(layout)}
        assert slots["owner"] == (0, 0)
        assert slots["paused"] == (0, 20)
        assert slots["total"] == (1, 0)

    def test_mapping_takes_whole_slot(self):
        layout = [Var("flag", "bool", 1), Var("balances", "mapping(address=>uint256)", 32),
                  Var("count", "uint256", 32)]
        slots = {s.name: s.slot for s in compute_slots(layout)}
        assert slots["flag"] == 0
        assert slots["balances"] == 1  # whole slot, flushes the partial slot 0
        assert slots["count"] == 2

    def test_overflow_to_next_slot(self):
        layout = [Var("a", "uint128", 16), Var("b", "uint128", 16), Var("c", "uint128", 16)]
        slots = {s.name: (s.slot, s.offset) for s in compute_slots(layout)}
        assert slots["a"] == (0, 0) and slots["b"] == (0, 16)
        assert slots["c"] == (1, 0)  # doesn't fit in slot 0


class TestUpgradeSafety:
    def test_append_only_is_safe(self):
        old = [Var("owner", "address", 20), Var("total", "uint256", 32)]
        new = old + [Var("extra", "uint256", 32)]
        assert is_upgrade_safe(old, new)
        assert check_upgrade(old, new) == []

    def test_reorder_is_a_collision(self):
        old = [Var("a", "uint256", 32), Var("b", "uint256", 32)]
        new = [Var("b", "uint256", 32), Var("a", "uint256", 32)]
        collisions = check_upgrade(old, new)
        assert collisions
        assert not is_upgrade_safe(old, new)
        assert any("renamed" in c.reason for c in collisions)

    def test_type_change_is_a_collision(self):
        old = [Var("x", "uint256", 32)]
        new = [Var("x", "address", 20)]
        collisions = check_upgrade(old, new)
        assert any("type changed" in c.reason for c in collisions)

    def test_collision_to_dict(self):
        old = [Var("a", "uint256", 32)]
        new = [Var("b", "uint256", 32)]
        d = check_upgrade(old, new)[0].to_dict()
        assert d["slot"] == 0 and "a" in d["old"] and "b" in d["new"]
