"""ink! message selectors, the ink! analog of an EVM function selector.

ink! identifies each message and constructor by a 4-byte selector: by default
the first four bytes of ``blake2b-256`` over the message identifier. A trait
message is namespaced as ``Trait::message``. This uses stdlib ``hashlib.blake2b``
so it needs no third-party dependency, mirroring the EVM selector approach.
"""

from __future__ import annotations

import hashlib

_SELECTOR_LEN = 4


def blake2b_256(data: bytes) -> bytes:
    """Return the 32-byte blake2b-256 digest of *data*."""
    return hashlib.blake2b(data, digest_size=32).digest()


def ink_selector(name: str, *, trait: str | None = None) -> str:
    """Return the 4-byte ink! selector (``0x`` + 8 hex chars) for a message.

    Pass ``trait`` for a trait message, whose preimage is ``"Trait::message"``.
    """
    preimage = f"{trait}::{name}" if trait else name
    return "0x" + blake2b_256(preimage.encode("utf-8"))[:_SELECTOR_LEN].hex()
