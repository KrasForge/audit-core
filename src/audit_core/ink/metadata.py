"""Parse an ink! ``.contract`` metadata bundle into a structured model.

The ``.contract`` file is JSON: ``source`` (code hash, language), ``contract``
(name, version), and ``spec`` (constructors, messages, events). This parser
flattens it into an :class:`InkMetadata` model, using the selectors the bundle
carries and falling back to :func:`audit_core.ink.keys.ink_selector` when a
selector is absent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from audit_core.ink.keys import ink_selector


@dataclass(frozen=True)
class InkMessage:
    label: str
    selector: str
    mutates: bool = False
    payable: bool = False
    args: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class InkConstructor:
    label: str
    selector: str
    payable: bool = False
    args: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class InkEvent:
    label: str
    args: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class InkMetadata:
    name: str
    version: str
    ink_version: str
    code_hash: str
    messages: list[InkMessage] = field(default_factory=list)
    constructors: list[InkConstructor] = field(default_factory=list)
    events: list[InkEvent] = field(default_factory=list)


def _arg_names(entries: list[dict[str, Any]] | None) -> list[str]:
    return [str(a.get("label", "")) for a in (entries or [])]


def _selector(entry: dict[str, Any], label: str) -> str:
    sel = entry.get("selector")
    if isinstance(sel, str) and sel:
        return sel
    return ink_selector(label) if label else ""


def parse_contract(data: Any) -> InkMetadata:
    """Parse a decoded ``.contract`` bundle into :class:`InkMetadata`."""
    if not isinstance(data, dict):
        return InkMetadata("", "", "", "")

    source = data.get("source", {}) or {}
    contract = data.get("contract", {}) or {}
    spec = data.get("spec", {}) or {}

    messages = []
    for m in spec.get("messages", []) or []:
        label = str(m.get("label", ""))
        messages.append(InkMessage(
            label=label,
            selector=_selector(m, label),
            mutates=bool(m.get("mutates", False)),
            payable=bool(m.get("payable", False)),
            args=_arg_names(m.get("args")),
        ))

    constructors = []
    for c in spec.get("constructors", []) or []:
        label = str(c.get("label", ""))
        constructors.append(InkConstructor(
            label=label,
            selector=_selector(c, label),
            payable=bool(c.get("payable", False)),
            args=_arg_names(c.get("args")),
        ))

    events = [
        InkEvent(label=str(e.get("label", "")), args=_arg_names(e.get("args")))
        for e in (spec.get("events", []) or [])
    ]

    return InkMetadata(
        name=str(contract.get("name", "")),
        version=str(contract.get("version", "")),
        ink_version=str(source.get("language", "")),
        code_hash=str(source.get("hash", "")),
        messages=messages,
        constructors=constructors,
        events=events,
    )
