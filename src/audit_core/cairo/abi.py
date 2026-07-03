"""Parse a Starknet contract ABI into a structured model.

The Starknet ABI is a JSON array of entries. Cairo 1 groups functions inside
``interface`` items (with ``impl`` entries pointing at them), and also carries
``struct``, ``event``, ``constructor``, and ``l1_handler`` entries at the top
level. This parser flattens all of that into a single :class:`Abi` model,
regardless of whether the functions are inline or nested in interfaces, and
derives each function's entry-point selector.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from audit_core.cairo.keys import entry_point_selector


@dataclass(frozen=True)
class AbiParam:
    name: str
    type: str


@dataclass(frozen=True)
class AbiFunction:
    name: str
    selector: str
    inputs: list[AbiParam] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    state_mutability: str = ""
    kind: str = "function"  # function | constructor | l1_handler


@dataclass(frozen=True)
class AbiEvent:
    name: str
    members: list[AbiParam] = field(default_factory=list)


@dataclass(frozen=True)
class AbiStruct:
    name: str
    members: list[AbiParam] = field(default_factory=list)


@dataclass(frozen=True)
class Abi:
    functions: list[AbiFunction] = field(default_factory=list)
    events: list[AbiEvent] = field(default_factory=list)
    structs: list[AbiStruct] = field(default_factory=list)
    interfaces: list[str] = field(default_factory=list)

    @property
    def l1_handlers(self) -> list[AbiFunction]:
        return [f for f in self.functions if f.kind == "l1_handler"]

    @property
    def externals(self) -> list[AbiFunction]:
        return [f for f in self.functions if f.state_mutability == "external"]


def _params(entries: list[dict[str, Any]] | None) -> list[AbiParam]:
    out: list[AbiParam] = []
    for e in entries or []:
        out.append(AbiParam(name=str(e.get("name", "")), type=str(e.get("type", ""))))
    return out


def _outputs(entries: list[dict[str, Any]] | None) -> list[str]:
    return [str(e.get("type", "")) for e in (entries or [])]


def _function(entry: dict[str, Any], kind: str) -> AbiFunction:
    name = str(entry.get("name", ""))
    # l1_handler's first input is the from_address; its selector still derives
    # from the name.
    return AbiFunction(
        name=name,
        selector=entry_point_selector(name) if name else "",
        inputs=_params(entry.get("inputs")),
        outputs=_outputs(entry.get("outputs")),
        state_mutability=str(entry.get("state_mutability", "")),
        kind=kind,
    )


def parse_abi(data: Any) -> Abi:
    """Parse a decoded Starknet ABI (list or ``{"abi": [...]}``) into an Abi."""
    if isinstance(data, dict):
        data = data.get("abi", [])
    if not isinstance(data, list):
        return Abi()

    functions: list[AbiFunction] = []
    events: list[AbiEvent] = []
    structs: list[AbiStruct] = []
    interfaces: list[str] = []

    def handle(entry: dict[str, Any]) -> None:
        etype = entry.get("type")
        if etype == "function":
            functions.append(_function(entry, "function"))
        elif etype == "constructor":
            functions.append(_function(entry, "constructor"))
        elif etype == "l1_handler":
            functions.append(_function(entry, "l1_handler"))
        elif etype == "event":
            members = entry.get("members") or entry.get("inputs")
            events.append(AbiEvent(name=str(entry.get("name", "")), members=_params(members)))
        elif etype == "struct":
            structs.append(AbiStruct(
                name=str(entry.get("name", "")), members=_params(entry.get("members"))))
        elif etype == "interface":
            interfaces.append(str(entry.get("name", "")))
            for item in entry.get("items", []) or []:
                if isinstance(item, dict):
                    handle(item)

    for entry in data:
        if isinstance(entry, dict):
            handle(entry)

    return Abi(functions=functions, events=events, structs=structs, interfaces=interfaces)
