"""The versioned seam between audit-core and the companion ``audit-packs`` repo.

The non-EVM toolchains used to live under ``src/audit_core/<pack>/`` and were
imported by name from a dozen places, so core could not be tested, versioned or
installed without all twelve. They now ship from ``audit-packs`` and reach core
only through this module (AUDIT-209):

* a pack announces itself through the ``audit_core.packs`` entry-point group,
  whose value is a :class:`PackDescriptor`;
* the descriptor states the bridge contract it was written against
  (``api == PACK_BRIDGE_API``). A mismatch is refused rather than attempted: a
  pack built for another contract could route a static hit somewhere this
  version no longer polices;
* an absent pack is an ordinary degradation. :func:`pack_module` raises
  :class:`PackUnavailable`, whose text is the ``skippedReason`` to record.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass, field
from importlib import metadata
from types import ModuleType

#: The bridge contract this core implements. Bump it only with a change to what
#: `pack_bridge` accepts or where it routes; `audit-packs/pack-lock.toml` pins it.
PACK_BRIDGE_API = "v1"

ENTRY_POINT_GROUP = "audit_core.packs"

#: Every pack audit-packs publishes, by tier. Kept here so an absent pack can be
#: told apart from a misspelt one.
ACTIVE_PACKS: tuple[str, ...] = (
    "solana", "cairo", "move", "circom", "cosmwasm", "soroban", "stylus", "rust_wasm",
)
COLD_PACKS: tuple[str, ...] = ("ton", "sway", "ink", "cardano")
KNOWN_PACKS: tuple[str, ...] = ACTIVE_PACKS + COLD_PACKS


class PackUnavailable(ImportError):
    """The pack is not installed, or speaks another bridge contract."""


@dataclass(frozen=True, slots=True)
class PocRunner:
    """How a pack executes one named PoC test, and how to read the outcome.

    *argv* may use ``{test}``. *passed* and *executed* are regexes over the
    combined output. Both must hold: a runner that matched no test exits 0 on
    several of these toolchains, and an exit code alone would certify it.
    """

    kind: str  # "dynamic" | "prove"
    argv: tuple[str, ...]
    passed: str
    executed: str
    #: ``(file, regex)`` the program root must match, for a pack whose one
    #: language has several toolchains (Sui and Aptos both read ``Move.toml``).
    when: tuple[str, str] | None = None


@dataclass(frozen=True, slots=True)
class PackDescriptor:
    """What a pack tells core about itself."""

    name: str
    module: str            # import root, e.g. "audit_packs.solana"
    out_dir: str           # directory under the audit output, e.g. "solana"
    tier: str              # "active" | "cold"
    api: str = PACK_BRIDGE_API
    runners: tuple[PocRunner, ...] = field(default=())


def installed_packs() -> dict[str, PackDescriptor]:
    """``{name: descriptor}`` for every installed, contract-compatible pack."""
    out: dict[str, PackDescriptor] = {}
    for ep in sorted(metadata.entry_points(group=ENTRY_POINT_GROUP), key=lambda e: e.name):
        try:
            desc = ep.load()
        except Exception:  # noqa: BLE001 - one broken pack must not hide the others
            continue
        if isinstance(desc, PackDescriptor) and desc.api == PACK_BRIDGE_API:
            out[desc.name] = desc
    return out


def _absent_reason(pack: str) -> str:
    for ep in metadata.entry_points(group=ENTRY_POINT_GROUP):
        if ep.name != pack:
            continue
        try:
            desc = ep.load()
        except Exception as exc:  # noqa: BLE001 - reported, not swallowed
            return f"the '{pack}' pack is installed but failed to load: {exc}"
        api = getattr(desc, "api", "unknown")
        return (f"the '{pack}' pack speaks pack_bridge_api={api!r} and this "
                f"audit-core speaks {PACK_BRIDGE_API!r}")
    if pack not in KNOWN_PACKS:
        return f"unknown pack '{pack}' (known: {', '.join(KNOWN_PACKS)})"
    return (f"the '{pack}' pack is not installed. It ships in the companion "
            f"audit-packs repository: pip install audit-packs")


def get_pack(pack: str) -> PackDescriptor:
    """The descriptor for *pack*, or :class:`PackUnavailable` saying why not."""
    desc = installed_packs().get(pack)
    if desc is None:
        raise PackUnavailable(_absent_reason(pack))
    return desc


def pack_module(pack: str, submodule: str = "") -> ModuleType:
    """Import ``<pack>[.<submodule>]`` through the seam."""
    root = get_pack(pack).module
    return importlib.import_module(f"{root}.{submodule}" if submodule else root)


def pack_skip_reason(pack: str) -> str:
    """``""`` when *pack* is usable, else the ``skippedReason`` to record."""
    return "" if pack in installed_packs() else _absent_reason(pack)
