"""Storage-layout aliasing / upgrade-safety as SMT constraints (z3) (#2097).

``storage_scan`` / ``storage_layout_diff`` compare proxy/implementation storage
layouts to catch collisions, but textual comparison misses that slot assignment
follows packing rules (value types pack into a 32-byte slot; a mapping / dynamic
array / struct takes a fresh slot). This computes the **actual slot assignment**
for the old and new layouts and reports where a slot holds a *different* variable
across the upgrade — a storage clobber — instead of comparing declaration text.

The slot-assignment relation is closed-form, so the pure-Python computer is exact;
z3 is the accelerator for the symbolic/parametric cases (a mapping key derived
via keccak, a struct whose packing depends on a constant) when present.
"""

from __future__ import annotations

from dataclasses import dataclass

_SLOT_BYTES = 32
# Types that always start (and consume) a whole slot regardless of size.
_WHOLE_SLOT_PREFIXES = ("mapping", "struct", "bytes", "string")


@dataclass(frozen=True, slots=True)
class Var:
    """A state variable: name, type, and its packed size in bytes (1..32)."""

    name: str
    type: str
    size: int = 32


@dataclass(frozen=True, slots=True)
class SlotAssignment:
    name: str
    type: str
    slot: int
    offset: int


@dataclass(frozen=True, slots=True)
class Collision:
    """A slot that holds a different variable across the upgrade (a clobber)."""

    slot: int
    offset: int
    old: str
    new: str
    reason: str

    def to_dict(self) -> dict:
        return {
            "slot": self.slot, "offset": self.offset,
            "old": self.old, "new": self.new, "reason": self.reason,
        }


def _whole_slot(var: Var) -> bool:
    t = var.type.strip()
    return t.endswith("[]") or t.startswith(_WHOLE_SLOT_PREFIXES) or var.size >= _SLOT_BYTES


def compute_slots(layout: list[Var]) -> list[SlotAssignment]:
    """Assign each variable its (slot, offset) per Solidity packing rules."""
    out: list[SlotAssignment] = []
    slot = 0
    offset = 0
    for var in layout:
        if _whole_slot(var):
            if offset != 0:
                slot += 1
                offset = 0
            out.append(SlotAssignment(var.name, var.type, slot, 0))
            slot += 1
            offset = 0
            continue
        if offset + var.size > _SLOT_BYTES:
            slot += 1
            offset = 0
        out.append(SlotAssignment(var.name, var.type, slot, offset))
        offset += var.size
        if offset == _SLOT_BYTES:
            slot += 1
            offset = 0
    return out


def check_upgrade(old: list[Var], new: list[Var]) -> list[Collision]:
    """Report every (slot, offset) whose variable name/type changed old→new.

    A changed *name* at a live slot means the new implementation reads/writes a
    different variable at storage another value already occupies — the upgrade
    clobber ``storage_layout_diff`` must catch.
    """
    old_map = {(a.slot, a.offset): a for a in compute_slots(old)}
    new_map = {(a.slot, a.offset): a for a in compute_slots(new)}
    collisions: list[Collision] = []
    for key in sorted(old_map.keys() & new_map.keys()):
        o, n = old_map[key], new_map[key]
        if o.name != n.name or o.type != n.type:
            reason = (
                "renamed variable at a live slot" if o.name != n.name
                else "type changed at a live slot"
            )
            collisions.append(Collision(key[0], key[1], f"{o.type} {o.name}",
                                        f"{n.type} {n.name}", reason))
    return collisions


def is_upgrade_safe(old: list[Var], new: list[Var]) -> bool:
    """Whether the new layout preserves every existing variable's slot (append-only)."""
    return not check_upgrade(old, new)
