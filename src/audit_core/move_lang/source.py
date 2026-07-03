"""Heuristic Move source scanner (Aptos and Sui).

Recovers the structures auditing needs from ``.move`` source with targeted regex
passes: modules and their addresses, function signatures (visibility, ``entry``,
params, return, ``acquires``), and struct declarations with their ability set
(``copy`` / ``drop`` / ``store`` / ``key``). A ``key`` struct is a resource
(Aptos global storage) or, when it carries a ``UID`` field, a Sui object.

Full Move parsing is out of scope; every field is a hint, not ground truth.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.move_lang.detectors import SourceFile


@dataclass
class MoveFunction:
    name: str
    module: str
    visibility: str  # public | friend | package | private
    is_entry: bool
    params: str
    ret: str
    acquires: list[str] = field(default_factory=list)
    file: str = ""
    line: int = 0


@dataclass
class MoveStruct:
    name: str
    module: str
    abilities: list[str] = field(default_factory=list)
    fields: list[str] = field(default_factory=list)
    file: str = ""
    line: int = 0

    @property
    def is_resource(self) -> bool:
        return "key" in self.abilities

    @property
    def is_sui_object(self) -> bool:
        return "key" in self.abilities and any(
            f.split(":")[-1].strip().startswith("UID") for f in self.fields
        )


@dataclass
class MoveModule:
    name: str
    address: str
    file: str
    line: int


_MODULE_RE = re.compile(r"module\s+(?:([\w:]+)::)?(\w+)\s*\{")
_STRUCT_RE = re.compile(
    r"struct\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*"
    r"(?:has\s+(?P<abilities>[\w,\s]+?))?\s*\{(?P<body>[^}]*)\}",
)
_FUN_RE = re.compile(
    r"(?P<mods>(?:(?:public(?:\s*\([^)]*\))?|entry|native|inline)\s+)*)"
    r"fun\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\((?P<params>[^)]*)\)"
    r"(?P<sig>[^{;]*)"
)
_ACQUIRES_RE = re.compile(r"acquires\s+([\w:,\s]+)")


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def parse_modules(sources: list[SourceFile]) -> list[MoveModule]:
    mods: list[MoveModule] = []
    for sf in sources:
        for m in _MODULE_RE.finditer(sf.text):
            mods.append(MoveModule(
                name=m.group(2),
                address=m.group(1) or "",
                file=sf.path,
                line=_line_of(sf.text, m.start()),
            ))
    return mods


def _module_at(mods: list[tuple[int, str]], offset: int) -> str:
    """Return the name of the module whose header precedes *offset*."""
    name = ""
    for pos, mod_name in mods:
        if pos <= offset:
            name = mod_name
        else:
            break
    return name


def _module_index(sf: SourceFile) -> list[tuple[int, str]]:
    return [(m.start(), m.group(2)) for m in _MODULE_RE.finditer(sf.text)]


def _visibility(mods: str) -> str:
    if "public(friend)" in mods.replace(" ", ""):
        return "friend"
    if "public(package)" in mods.replace(" ", ""):
        return "package"
    if "public" in mods:
        return "public"
    return "private"


def parse_functions(sources: list[SourceFile]) -> list[MoveFunction]:
    funcs: list[MoveFunction] = []
    for sf in sources:
        mod_index = _module_index(sf)
        for m in _FUN_RE.finditer(sf.text):
            mods = m.group("mods") or ""
            sig = m.group("sig") or ""
            acq_m = _ACQUIRES_RE.search(sig)
            acquires = []
            if acq_m:
                acquires = [a.strip().split("::")[-1] for a in acq_m.group(1).split(",") if a.strip()]
            ret = sig.split("acquires")[0].strip()
            if ret.startswith(":"):
                ret = ret[1:].strip()
            funcs.append(MoveFunction(
                name=m.group("name"),
                module=_module_at(mod_index, m.start()),
                visibility=_visibility(mods),
                is_entry="entry" in mods,
                params=(m.group("params") or "").strip(),
                ret=ret,
                acquires=acquires,
                file=sf.path,
                line=_line_of(sf.text, m.start()),
            ))
    return funcs


def parse_structs(sources: list[SourceFile]) -> list[MoveStruct]:
    structs: list[MoveStruct] = []
    for sf in sources:
        mod_index = _module_index(sf)
        for m in _STRUCT_RE.finditer(sf.text):
            abilities_raw = m.group("abilities") or ""
            abilities = [a.strip() for a in abilities_raw.split(",") if a.strip()]
            body = m.group("body") or ""
            fields = [f.strip() for f in body.split(",") if f.strip() and ":" in f]
            structs.append(MoveStruct(
                name=m.group("name"),
                module=_module_at(mod_index, m.start()),
                abilities=abilities,
                fields=fields,
                file=sf.path,
                line=_line_of(sf.text, m.start()),
            ))
    return structs


def load_package(package_dir: Path) -> list[SourceFile]:
    """Read every ``.move`` file under *package_dir*, skipping build output."""
    package_dir = Path(package_dir)
    sources: list[SourceFile] = []
    for path in sorted(package_dir.rglob("*.move")):
        parts = set(path.parts)
        if "build" in parts or ".git" in parts:
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        sources.append(SourceFile(str(path.relative_to(package_dir)), text))
    return sources


_TRANSFER_RE = re.compile(
    r"(?:transfer::)?(?P<kind>public_transfer|public_share_object|public_freeze_object"
    r"|share_object|freeze_object|transfer)\s*\("
)

# Ownership category implied by each Sui transfer operation.
_OWNERSHIP = {
    "share_object": "shared",
    "public_share_object": "shared",
    "freeze_object": "immutable",
    "public_freeze_object": "immutable",
    "transfer": "owned",
    "public_transfer": "owned",
}


def parse_sui_objects(structs: list[MoveStruct]) -> list[MoveStruct]:
    """Sui objects are key-ability structs that carry a UID field."""
    return [s for s in structs if s.is_sui_object]


def parse_transfers(sources: list[SourceFile]) -> list[dict]:
    """Ownership operations per module, as ``{module, kind, ownership}``."""
    ops: list[dict] = []
    for sf in sources:
        mod_index = _module_index(sf)
        for m in _TRANSFER_RE.finditer(sf.text):
            kind = m.group("kind")
            ops.append({
                "module": _module_at(mod_index, m.start()),
                "kind": kind,
                "ownership": _OWNERSHIP.get(kind, "owned"),
            })
    return ops


def detect_chain(sources: list[SourceFile]) -> str:
    """Guess the target chain from imports/usage."""
    blob = "\n".join(sf.text for sf in sources)
    if "sui::" in blob or "use sui" in blob or "TxContext" in blob:
        return "sui"
    aptos_markers = (
        "aptos_framework", "aptos_std", "0x1::",
        "borrow_global", "move_to", "move_from", "acquires ",
    )
    if any(marker in blob for marker in aptos_markers):
        return "aptos"
    return "generic"
