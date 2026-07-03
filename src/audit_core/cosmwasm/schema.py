"""Parse CosmWasm message JSON schemas into a structured model.

``cosmwasm-schema`` emits a JSON Schema per message type. ``ExecuteMsg`` /
``QueryMsg`` are enums: each variant is an object with a single required key (the
snake_case variant name) whose value carries the fields. ``InstantiateMsg`` is
usually a plain struct. This parser normalises both into a list of
:class:`MsgVariant`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class MsgVariant:
    name: str
    fields: list[str] = field(default_factory=list)


def _fields_of(obj: dict[str, Any]) -> list[str]:
    props = obj.get("properties")
    if isinstance(props, dict):
        return sorted(props.keys())
    return []


def parse_msg_schema(data: Any) -> list[MsgVariant]:
    """Parse one message JSON schema into its variants.

    An enum schema (``oneOf`` / ``anyOf``) yields one :class:`MsgVariant` per
    variant; a struct schema yields a single variant named after the schema
    title with the struct's fields.
    """
    if not isinstance(data, dict):
        return []

    variants: list[MsgVariant] = []
    choices = data.get("oneOf") or data.get("anyOf")
    if isinstance(choices, list):
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            props = choice.get("properties")
            if isinstance(props, dict) and len(props) == 1:
                name, body = next(iter(props.items()))
                fields = _fields_of(body) if isinstance(body, dict) else []
                variants.append(MsgVariant(name=str(name), fields=fields))
            elif isinstance(choice.get("enum"), list) and choice["enum"]:
                # A unit variant serialised as a bare string.
                variants.append(MsgVariant(name=str(choice["enum"][0])))
            elif isinstance(choice.get("required"), list) and choice["required"]:
                variants.append(MsgVariant(name=str(choice["required"][0])))
        return variants

    # A struct schema (e.g. InstantiateMsg).
    if data.get("type") == "object":
        title = str(data.get("title", ""))
        return [MsgVariant(name=title, fields=_fields_of(data))]

    return variants
