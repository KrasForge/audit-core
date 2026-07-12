"""Parse the Tact ABI JSON emitted by the Tact compiler.

A Tact contract compiles to a machine-readable ABI (``<name>.abi``) — TON's
analog of an EVM ABI — describing the contract's message receivers (typed /
text / empty), off-chain getters (name, typed arguments, return type), declared
message types and error codes. This module parses it into a structured shape so
fingerprinting and detection can reason about the real message surface (which
opcodes/messages the contract accepts and which state it exposes) rather than
only the FunC/Tact source. Offline and defensive: malformed or partial input
yields an empty/partial spec, never a raise.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AbiArg:
    name: str
    type: str


@dataclass(frozen=True)
class AbiGetter:
    name: str
    arguments: list[AbiArg] = field(default_factory=list)
    return_type: str = ""


@dataclass(frozen=True)
class AbiReceiver:
    receiver: str   # internal | external
    kind: str       # typed | text | empty | ...
    message: str    # type name, text body, or ""


@dataclass(frozen=True)
class TactAbi:
    name: str = ""
    receivers: list[AbiReceiver] = field(default_factory=list)
    getters: list[AbiGetter] = field(default_factory=list)
    types: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _render_type(t: object) -> str:
    if isinstance(t, dict):
        kind = t.get("kind")
        if kind == "simple":
            base = str(t.get("type", ""))
            return f"{base}?" if t.get("optional") else base
        if kind == "dict":
            return "map"
        return str(t.get("type") or kind or "")
    return str(t or "")


def _args(entries: object) -> list[AbiArg]:
    out: list[AbiArg] = []
    if isinstance(entries, list):
        for e in entries:
            if isinstance(e, dict):
                out.append(AbiArg(name=str(e.get("name", "")), type=_render_type(e.get("type"))))
    return out


def _message(msg: object) -> tuple[str, str]:
    """Return (kind, rendered-body) for a receiver message descriptor."""
    if not isinstance(msg, dict):
        return "", ""
    kind = str(msg.get("kind", ""))
    if kind == "typed":
        return kind, str(msg.get("type", ""))
    if kind == "text":
        return kind, str(msg.get("text", ""))
    return kind, ""


def parse_abi(data: dict[str, Any]) -> TactAbi:
    """Parse a Tact ABI JSON object into a :class:`TactAbi`."""
    if not isinstance(data, dict):
        return TactAbi()

    receivers: list[AbiReceiver] = []
    for r in data.get("receivers") or []:
        if isinstance(r, dict):
            kind, body = _message(r.get("message"))
            receivers.append(AbiReceiver(
                receiver=str(r.get("receiver", "")), kind=kind, message=body))

    getters: list[AbiGetter] = []
    for g in data.get("getters") or []:
        if isinstance(g, dict):
            getters.append(AbiGetter(
                name=str(g.get("name", "")),
                arguments=_args(g.get("arguments")),
                return_type=_render_type(g.get("returnType")),
            ))

    types = [
        str(t.get("name", "")) for t in (data.get("types") or [])
        if isinstance(t, dict) and t.get("name")
    ]
    raw_errors = data.get("errors")
    errors = sorted(raw_errors.keys()) if isinstance(raw_errors, dict) else []

    return TactAbi(
        name=str(data.get("name", "")),
        receivers=receivers,
        getters=getters,
        types=types,
        errors=[str(e) for e in errors],
    )


def find_abi(program_dir: Path) -> Path | None:
    """Locate a Tact ``.abi`` JSON under a TON project."""
    for pattern in ("*.abi", "build/*.abi", "**/*.abi"):
        for hit in sorted(program_dir.glob(pattern)):
            if hit.is_file():
                return hit
    return None


def load_abi(program_dir: Path, abi_path: Path | None = None) -> TactAbi | None:
    """Load + parse the Tact ABI from a project, or ``None`` if absent."""
    path = abi_path or find_abi(program_dir)
    if path is None or not path.is_file():
        return None
    try:
        return parse_abi(json.loads(path.read_text()))
    except (json.JSONDecodeError, OSError, ValueError):
        return None
