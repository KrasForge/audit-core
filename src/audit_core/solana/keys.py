"""Anchor discriminators, the Solana analog of an EVM function selector.

Anchor identifies each instruction and account type by an 8-byte
discriminator: the first 8 bytes of sha256 over a namespaced preimage
``"<namespace>:<name>"``. Instructions use the ``global`` namespace and
account types use the ``account`` namespace.

This is pure stdlib (sha256), so it needs no third-party dependency, mirroring
the approach taken for EVM selectors.
"""

from __future__ import annotations

import hashlib

_DISCRIMINATOR_LEN = 8


def discriminator(namespace: str, name: str) -> bytes:
    """Return the 8-byte Anchor discriminator for a namespaced name.

    ``discriminator("global", "initialize")`` yields the instruction
    discriminator; ``discriminator("account", "Vault")`` yields the account
    discriminator.
    """
    preimage = f"{namespace}:{name}".encode()
    return hashlib.sha256(preimage).digest()[:_DISCRIMINATOR_LEN]


def instruction_discriminator(name: str) -> str:
    """8-byte instruction discriminator (16 hex chars) for an Anchor handler."""
    return discriminator("global", name).hex()


def account_discriminator(name: str) -> str:
    """8-byte account discriminator (16 hex chars) for an Anchor account type."""
    return discriminator("account", name).hex()
