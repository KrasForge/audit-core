"""Pure resolution of explicit Solidity storage-pointer bindings.

Consumers supply one callable body, never a whole repository. Only initialized
``storage`` references are aliases; memory copies and unresolved calls are not.
"""

from __future__ import annotations

import re

from audit_core.phases.p3_automated_triage._solparse import strip_noncode

_BINDING = re.compile(r"\bstorage\s+(\w+)\s*=\s*([^;]+);")
_PATH = re.compile(r"[A-Za-z_]\w*(?:\s*\[[^;{}]*?\]|\s*\.\s*\w+)*")


def storage_references(body: str, position: int | None = None) -> dict[str, str]:
    """Return visible storage aliases and their backing paths at *position*.

    With no position, return only bindings unambiguous throughout the body,
    suitable for conservative whole-function effect summaries. Aliases of
    aliases resolve in declaration order. Rebinding makes a summary ambiguous.
    """
    text = strip_noncode(body)
    end = len(text) if position is None else position
    text = text[:end]
    active: list[int] = []
    scopes: dict[int, tuple[int, ...]] = {}
    bindings = list(_BINDING.finditer(text))
    offsets = {m.start() for m in bindings}
    for i, char in enumerate(text):
        if i in offsets:
            scopes[i] = tuple(active)
        if char == "{":
            active.append(i)
        elif char == "}" and active:
            active.pop()
    visible = tuple(active)
    aliases: dict[str, str] = {}
    ambiguous: set[str] = set()
    for match in bindings:
        scope = scopes.get(match.start(), ())
        if position is not None and visible[:len(scope)] != scope:
            continue
        alias, path = match.groups()
        path = path.strip()
        if not _PATH.fullmatch(path):
            ambiguous.add(alias)
            continue
        path = re.sub(r"\s+", "", path)
        base = re.match(r"\w+", path)
        assert base is not None
        name = base.group()
        if name in ambiguous:
            ambiguous.add(alias)
            continue
        path = aliases.get(name, name) + path[len(name):]
        if alias in aliases and aliases[alias] != path:
            ambiguous.add(alias)
        aliases[alias] = path
        if re.search(rf"\b{re.escape(alias)}\s*=(?!=)", text[match.end():]):
            ambiguous.add(alias)
    return {name: path for name, path in aliases.items() if name not in ambiguous}


def storage_alias_bases(body: str, state: set[str]) -> dict[str, str]:
    """Unambiguous alias-to-state names, preserving Solidity's case sensitivity."""
    out = {}
    for alias, path in storage_references(body).items():
        base = re.match(r"\w+", path)
        if base and base.group() in state:
            out[alias] = base.group()
    return out
