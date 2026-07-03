"""Pure-Python Keccak-256 (the Ethereum variant) — no third-party deps.

``hashlib.sha3_256`` implements *NIST* SHA-3, which uses a different domain
padding byte (0x06) than the original Keccak-256 (0x01) that Ethereum adopted.
Function selectors are ``keccak256(signature)[:4]``, so we need real Keccak-256
to derive them. This keeps audit-core dependency-light (selector derivation
runs over a handful of short strings, so pure Python is fast enough).

Public API:
    keccak256(data: bytes) -> bytes          # 32-byte digest
    function_selector(signature: str) -> str # 8-hex-char (4-byte) selector
"""

from __future__ import annotations

_MASK = (1 << 64) - 1
_RATE = 136  # bytes, for Keccak-256 (1600 - 2*256 bits)

_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

# Rotation offsets r[x][y].
_ROTATION = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def _rotl(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK


def _keccak_f(state: list[list[int]]) -> None:
    """In-place Keccak-f[1600] permutation (24 rounds)."""
    for rc in _ROUND_CONSTANTS:
        # θ (theta)
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x][y] ^= d[x]
        # ρ (rho) and π (pi)
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl(state[x][y], _ROTATION[x][y])
        # χ (chi)
        for x in range(5):
            for y in range(5):
                state[x][y] = b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y])
        # ι (iota)
        state[0][0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Return the 32-byte Keccak-256 digest of *data*."""
    msg = bytearray(data)
    # pad10*1 with Keccak domain (0x01 ... 0x80)
    msg.append(0x01)
    while len(msg) % _RATE != 0:
        msg.append(0x00)
    msg[-1] ^= 0x80

    state = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(msg), _RATE):
        block = msg[offset:offset + _RATE]
        for i in range(_RATE // 8):  # 17 lanes per block
            lane = int.from_bytes(block[i * 8:(i + 1) * 8], "little")
            state[i % 5][i // 5] ^= lane
        _keccak_f(state)

    out = bytearray()
    for i in range(4):  # 32 bytes fit in the first four lanes
        out += state[i % 5][i // 5].to_bytes(8, "little")
    return bytes(out[:32])


def function_selector(signature: str) -> str:
    """Return the 4-byte selector (8 lowercase hex chars) for a function
    signature such as ``"transfer(address,uint256)"``."""
    return keccak256(signature.encode("utf-8"))[:4].hex()
