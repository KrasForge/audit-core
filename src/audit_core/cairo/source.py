"""Heuristic Cairo (Starknet) source scanner.

Recovers the structures auditing needs from ``.cairo`` source with targeted
regex passes: ``#[starknet::contract]`` modules, storage variables, functions
(classified as external / view / l1_handler / constructor / internal by their
attributes and ``self`` receiver), and events. Full Cairo parsing is out of
scope; every field is a hint.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.cairo.detectors import SourceFile


@dataclass
class CairoFunction:
    name: str
    kind: str  # external | view | l1_handler | constructor | internal
    contract: str
    params: str
    file: str = ""
    line: int = 0


@dataclass
class CairoContract:
    name: str
    file: str
    line: int
    storage_vars: list[str] = field(default_factory=list)


_CONTRACT_RE = re.compile(r"#\[starknet::contract\]\s*(?:pub\s+)?mod\s+(\w+)")
_STORAGE_RE = re.compile(r"#\[storage\]\s*(?:pub\s+)?struct\s+Storage\s*\{(?P<body>[^}]*)\}")
_STORAGE_FIELD = re.compile(r"(\w+)\s*:")
_EVENT_RE = re.compile(r"#\[event\]\s*(?:#\[[^\]]*\]\s*)*(?:pub\s+)?enum\s+Event\s*\{(?P<body>[^}]*)\}")
# A function optionally preceded by attributes on prior lines.
_FUNC_RE = re.compile(
    r"(?P<attrs>(?:#\[[^\]]*\]\s*)*)"
    r"(?:pub\s+)?fn\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\((?P<params>[^)]*)\)"
)
# An externally-exposed impl block: functions inside it are entry points.
_EMBED_IMPL = re.compile(r"#\[abi\(embed_v0\)\]\s*(?:pub\s+)?impl\s+\w+[^{]*\{")


def _brace_end(text: str, open_pos: int) -> int:
    depth = 0
    for i in range(open_pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def _embed_ranges(text: str) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    for m in _EMBED_IMPL.finditer(text):
        brace = m.end() - 1
        ranges.append((brace, _brace_end(text, brace)))
    return ranges


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def load_contract(contract_dir: Path) -> list[SourceFile]:
    contract_dir = Path(contract_dir)
    sources: list[SourceFile] = []
    for path in sorted(contract_dir.rglob("*.cairo")):
        parts = set(path.parts)
        if "target" in parts or ".git" in parts:
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        sources.append(SourceFile(str(path.relative_to(contract_dir)), text))
    return sources


def _module_index(sf: SourceFile) -> list[tuple[int, str]]:
    return [(m.start(), m.group(1)) for m in _CONTRACT_RE.finditer(sf.text)]


def _module_at(index: list[tuple[int, str]], offset: int) -> str:
    name = ""
    for pos, n in index:
        if pos <= offset:
            name = n
        else:
            break
    return name


def parse_contracts(sources: list[SourceFile]) -> list[CairoContract]:
    contracts: list[CairoContract] = []
    for sf in sources:
        for m in _CONTRACT_RE.finditer(sf.text):
            storage_vars: list[str] = []
            sm = _STORAGE_RE.search(sf.text, m.end())
            if sm:
                storage_vars = _STORAGE_FIELD.findall(sm.group("body"))
            contracts.append(CairoContract(
                name=m.group(1),
                file=sf.path,
                line=_line_of(sf.text, m.start()),
                storage_vars=storage_vars,
            ))
    return contracts


def _classify(attrs: str, params: str, in_embed: bool) -> str:
    if "#[l1_handler]" in attrs:
        return "l1_handler"
    if "#[constructor]" in attrs:
        return "constructor"
    if "#[external(v0)]" in attrs:
        return "external"
    # Only functions inside an #[abi(embed_v0)] impl are entry points; there the
    # receiver decides: `ref self` mutates (external), `@ContractState` is a view.
    if in_embed:
        if re.search(r"self\s*:\s*@ContractState", params):
            return "view"
        return "external"
    return "internal"


def parse_functions(sources: list[SourceFile]) -> list[CairoFunction]:
    funcs: list[CairoFunction] = []
    for sf in sources:
        idx = _module_index(sf)
        embed = _embed_ranges(sf.text)
        for m in _FUNC_RE.finditer(sf.text):
            pos = m.start("name")
            in_embed = any(s <= pos <= e for s, e in embed)
            funcs.append(CairoFunction(
                name=m.group("name"),
                kind=_classify(m.group("attrs") or "", m.group("params") or "", in_embed),
                contract=_module_at(idx, m.start()),
                params=(m.group("params") or "").strip(),
                file=sf.path,
                line=_line_of(sf.text, m.start()),
            ))
    return funcs


def parse_storage_vars(sources: list[SourceFile]) -> list[str]:
    out: list[str] = []
    for sf in sources:
        for m in _STORAGE_RE.finditer(sf.text):
            out.extend(_STORAGE_FIELD.findall(m.group("body")))
    return out


def parse_events(sources: list[SourceFile]) -> list[str]:
    out: list[str] = []
    for sf in sources:
        for m in _EVENT_RE.finditer(sf.text):
            for variant in m.group("body").split(","):
                name = variant.strip().split(":")[0].strip()
                if name:
                    out.append(name)
    return out


def detect_edition(sources: list[SourceFile]) -> str:
    """Cairo 1 uses attributes like #[starknet::contract]; Cairo 0 uses %lang."""
    blob = "\n".join(sf.text for sf in sources)
    if "%lang starknet" in blob or "@external" in blob or "%builtins" in blob:
        return "cairo0"
    return "cairo1"
