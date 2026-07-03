"""Heuristic ink! source scanner.

Recovers the structures auditing needs from ink! Rust source with targeted regex
passes: the ``#[ink::contract]`` module, ``#[ink(message)]`` /
``#[ink(constructor)]`` entry points (with their mutability and payability),
``#[ink(storage)]`` struct, and ``#[ink(event)]`` structs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from audit_core.ink.detectors import SourceFile


@dataclass
class InkFn:
    name: str
    kind: str  # message | constructor
    mutates: bool
    payable: bool
    params: str
    file: str = ""
    line: int = 0


_CONTRACT_MOD = re.compile(r"#\[ink::contract[^\]]*\]\s*(?:pub\s+)?mod\s+(\w+)")
_STORAGE = re.compile(r"#\[ink\(storage\)\]\s*(?:pub\s+)?struct\s+(\w+)")
_EVENT = re.compile(r"#\[ink\(event\)\]\s*(?:pub\s+)?struct\s+(\w+)")
# A #[ink(message)] / #[ink(constructor)] fn, capturing attribute flags and self.
_ENTRY = re.compile(
    r"#\[ink\((?P<attr>message|constructor)(?P<flags>[^\]]*)\)\]\s*"
    r"(?:pub\s+)?fn\s+(?P<name>\w+)\s*\((?P<params>[^)]*)\)"
)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def load_contract(contract_dir: Path) -> list[SourceFile]:
    contract_dir = Path(contract_dir)
    sources: list[SourceFile] = []
    for path in sorted(contract_dir.rglob("*.rs")):
        parts = set(path.parts)
        if "target" in parts or ".git" in parts:
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        sources.append(SourceFile(str(path.relative_to(contract_dir)), text))
    return sources


def contract_name(sources: list[SourceFile]) -> str:
    for sf in sources:
        m = _CONTRACT_MOD.search(sf.text)
        if m:
            return m.group(1)
    return ""


def parse_entry_points(sources: list[SourceFile]) -> list[InkFn]:
    out: list[InkFn] = []
    for sf in sources:
        for m in _ENTRY.finditer(sf.text):
            params = m.group("params") or ""
            flags = m.group("flags") or ""
            out.append(InkFn(
                name=m.group("name"),
                kind=m.group("attr"),
                mutates="&mut self" in params,
                payable="payable" in flags,
                params=params.strip(),
                file=sf.path,
                line=_line_of(sf.text, m.start()),
            ))
    return out


def parse_events(sources: list[SourceFile]) -> list[str]:
    out: list[str] = []
    for sf in sources:
        out.extend(_EVENT.findall(sf.text))
    return out


def parse_storage(sources: list[SourceFile]) -> list[str]:
    out: list[str] = []
    for sf in sources:
        out.extend(_STORAGE.findall(sf.text))
    return out
