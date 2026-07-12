"""Parse the Sway/Fuel ABI JSON emitted by ``forc build``.

``forc build`` writes a machine-readable ABI (``out/*/<name>-abi.json``) — the
Fuel analog of an EVM ABI or an Anchor IDL — describing the contract's exported
functions (name, typed inputs, output), logged types and configurables. This
module parses it into a structured shape so fingerprinting and detection can
reason about the real interface, resolving the ABI's ``types`` table so inputs
and outputs read as type strings rather than opaque ids. Offline and defensive:
malformed or partial input yields an empty/partial spec, never a raise. Handles
both the legacy (``types`` + integer ``type`` ids) and v1 (``concreteTypes`` +
``concreteTypeId``) ABI layouts.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AbiInput:
    name: str
    type: str


@dataclass(frozen=True)
class AbiFunction:
    name: str
    inputs: list[AbiInput] = field(default_factory=list)
    output: str = ""
    attributes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SwayAbi:
    program_type: str = ""
    functions: list[AbiFunction] = field(default_factory=list)
    logged_types: int = 0
    configurables: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _type_map(data: dict[str, Any]) -> dict[str, str]:
    """Map every type id (concrete or legacy) → a readable type string."""
    out: dict[str, str] = {}
    for entry in data.get("concreteTypes") or []:
        if isinstance(entry, dict):
            tid = entry.get("concreteTypeId")
            if tid is not None:
                out[str(tid)] = str(entry.get("type", tid))
    for entry in data.get("metadataTypes") or []:
        if isinstance(entry, dict):
            tid = entry.get("metadataTypeId")
            if tid is not None:
                out[str(tid)] = str(entry.get("type", tid))
    for entry in data.get("types") or []:
        if isinstance(entry, dict):
            tid = entry.get("typeId")
            if tid is not None:
                out[str(tid)] = str(entry.get("type", tid))
    return out


def _resolve(ref: object, types: dict[str, str]) -> str:
    if isinstance(ref, dict):
        ref = ref.get("concreteTypeId") or ref.get("type")
    if ref is None:
        return ""
    return types.get(str(ref), str(ref))


def parse_abi(data: dict[str, Any]) -> SwayAbi:
    """Parse a Fuel ABI JSON object into a :class:`SwayAbi`."""
    if not isinstance(data, dict):
        return SwayAbi()
    types = _type_map(data)
    functions: list[AbiFunction] = []
    for fn in data.get("functions") or []:
        if not isinstance(fn, dict):
            continue
        inputs = []
        for inp in fn.get("inputs") or []:
            if isinstance(inp, dict):
                inputs.append(AbiInput(
                    name=str(inp.get("name", "")),
                    type=_resolve(inp.get("concreteTypeId") or inp.get("type"), types),
                ))
        attrs = [
            str(a.get("name", "")) for a in (fn.get("attributes") or [])
            if isinstance(a, dict) and a.get("name")
        ]
        functions.append(AbiFunction(
            name=str(fn.get("name", "")),
            inputs=inputs,
            output=_resolve(fn.get("output"), types),
            attributes=attrs,
        ))
    configurables = [
        str(c.get("name", "")) for c in (data.get("configurables") or [])
        if isinstance(c, dict) and c.get("name")
    ]
    logged = data.get("loggedTypes") or []
    return SwayAbi(
        program_type=str(data.get("programType", "")),
        functions=functions,
        logged_types=len(logged) if isinstance(logged, list) else 0,
        configurables=configurables,
    )


def find_abi(program_dir: Path) -> Path | None:
    """Locate the ``*-abi.json`` emitted by ``forc build``."""
    for pattern in ("out/*/*-abi.json", "out/**/*-abi.json", "**/*-abi.json"):
        hits = sorted(program_dir.glob(pattern))
        if hits:
            return hits[0]
    return None


def load_abi(program_dir: Path, abi_path: Path | None = None) -> SwayAbi | None:
    """Load + parse the Sway ABI from a built project, or ``None`` if absent."""
    path = abi_path or find_abi(program_dir)
    if path is None or not path.is_file():
        return None
    try:
        return parse_abi(json.loads(path.read_text()))
    except (json.JSONDecodeError, OSError, ValueError):
        return None
