"""Parse the Ethereum ABI emitted by ``cargo stylus export-abi --json``.

A Stylus contract compiles to an EVM contract and exports a standard Ethereum
JSON ABI — the machine-readable interface describing its functions (name, typed
inputs/outputs, state mutability), events and custom errors. This module parses
that ABI into a structured shape so fingerprinting and detection can reason about
the real selector surface (including which functions are payable / mutating)
rather than only the Rust source. Offline and defensive: malformed or partial
input yields an empty/partial spec, never a raise.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class AbiParam:
    name: str
    type: str


@dataclass(frozen=True)
class AbiFunction:
    name: str
    inputs: list[AbiParam] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    state_mutability: str = "nonpayable"


@dataclass(frozen=True)
class StylusAbi:
    functions: list[AbiFunction] = field(default_factory=list)
    events: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    has_constructor: bool = False
    payable: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _params(entries: object) -> list[AbiParam]:
    out: list[AbiParam] = []
    if isinstance(entries, list):
        for e in entries:
            if isinstance(e, dict):
                out.append(AbiParam(name=str(e.get("name", "")), type=str(e.get("type", ""))))
    return out


def parse_abi(data: object) -> StylusAbi:
    """Parse an Ethereum JSON ABI (list, or ``{"abi": [...]}``) into a StylusAbi."""
    if isinstance(data, dict):
        data = data.get("abi", [])
    if not isinstance(data, list):
        return StylusAbi()

    functions: list[AbiFunction] = []
    events: list[str] = []
    errors: list[str] = []
    payable: list[str] = []
    has_ctor = False

    for entry in data:
        if not isinstance(entry, dict):
            continue
        kind = entry.get("type")
        if kind == "function":
            mut = str(entry.get("stateMutability", "nonpayable"))
            name = str(entry.get("name", ""))
            functions.append(AbiFunction(
                name=name,
                inputs=_params(entry.get("inputs")),
                outputs=[p.type for p in _params(entry.get("outputs"))],
                state_mutability=mut,
            ))
            if mut == "payable":
                payable.append(name)
        elif kind == "event":
            events.append(str(entry.get("name", "")))
        elif kind == "error":
            errors.append(str(entry.get("name", "")))
        elif kind == "constructor":
            has_ctor = True
            if str(entry.get("stateMutability", "")) == "payable":
                payable.append("constructor")

    return StylusAbi(
        functions=functions,
        events=events,
        errors=errors,
        has_constructor=has_ctor,
        payable=payable,
    )


def find_abi(program_dir: Path) -> Path | None:
    """Locate an exported Ethereum ABI JSON under a Stylus project."""
    for pattern in ("abi.json", "*.abi.json", "out/*.json", "**/*abi*.json"):
        hits = sorted(
            p for p in program_dir.glob(pattern)
            if p.is_file() and not p.name.endswith("-abi.json")  # skip Sway-style
        )
        if hits:
            return hits[0]
    return None


def load_abi(program_dir: Path, abi_path: Path | None = None) -> StylusAbi | None:
    """Load + parse the Stylus ABI from a project, or ``None`` if absent."""
    path = abi_path or find_abi(program_dir)
    if path is None or not path.is_file():
        return None
    try:
        return parse_abi(json.loads(path.read_text()))
    except (json.JSONDecodeError, OSError, ValueError):
        return None
