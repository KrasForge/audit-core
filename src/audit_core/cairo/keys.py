"""Starknet entry-point selectors, the Cairo analog of an EVM function selector.

Starknet derives an entry-point selector from the function name as
``starknet_keccak``: the Keccak-256 hash of the name interpreted as a big-endian
integer and masked to 250 bits (so it fits in a ``felt252`` with margin). This
reuses the pure-Python Keccak-256 in :mod:`audit_core.keccak`, mirroring how the
EVM selector is derived.
"""

from __future__ import annotations

from audit_core.keccak import keccak256

# Keccak output is masked to the low 250 bits for a Starknet selector.
_MASK_250 = (1 << 250) - 1


def starknet_keccak(data: bytes) -> int:
    """Return the 250-bit ``starknet_keccak`` of *data* as an integer."""
    return int.from_bytes(keccak256(data), "big") & _MASK_250


def entry_point_selector(name: str) -> str:
    """Return the entry-point selector for a function *name* as a hex string.

    The result is ``0x``-prefixed and not zero-padded, matching the Starknet
    ``get_selector_from_name`` convention.
    """
    return hex(starknet_keccak(name.encode("utf-8")))
