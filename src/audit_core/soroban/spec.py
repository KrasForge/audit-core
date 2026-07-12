"""Parse the Soroban contract spec embedded in a compiled ``.wasm``.

A Soroban contract carries a machine-readable interface — the analog of an
Anchor IDL or an EVM ABI — as XDR-encoded ``ScSpecEntry`` records in the wasm
``contractspecv0`` custom section. This module extracts that section and walks
the XDR to recover the exported functions (name, inputs, output type) and the
user-defined types (structs / unions / enums / error enums), so fingerprinting
and detection can reason about the real interface rather than only the source.

Everything here is offline and defensive: a truncated or unrecognised record
stops the walk and returns what was parsed so far rather than raising. It
targets the ScSpec **v0** wire format (stellar-xdr): big-endian, 4-byte aligned.
"""

from __future__ import annotations

import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path

# ── ScSpecEntry kinds ───────────────────────────────────────────────────────
_FUNCTION_V0 = 0
_UDT_STRUCT_V0 = 1
_UDT_UNION_V0 = 2
_UDT_ENUM_V0 = 3
_UDT_ERROR_ENUM_V0 = 4
_EVENT_V0 = 5

_UDT_KIND_NAME = {
    _UDT_STRUCT_V0: "struct",
    _UDT_UNION_V0: "union",
    _UDT_ENUM_V0: "enum",
    _UDT_ERROR_ENUM_V0: "error_enum",
}

# ── ScSpecType primitive discriminants → rendered name ──────────────────────
_PRIMITIVE = {
    0: "val", 1: "bool", 2: "void", 3: "error", 4: "u32", 5: "i32", 6: "u64",
    7: "i64", 8: "timepoint", 9: "duration", 10: "u128", 11: "i128", 12: "u256",
    13: "i256", 14: "bytes", 16: "string", 17: "symbol", 19: "address",
}
# Composite discriminants
_OPTION, _RESULT, _VEC, _MAP, _TUPLE, _BYTESN, _UDT = 1000, 1001, 1002, 1004, 1005, 1006, 2000


class _ParseError(Exception):
    pass


@dataclass(frozen=True)
class SpecInput:
    name: str
    type: str


@dataclass(frozen=True)
class SpecFunction:
    name: str
    inputs: list[SpecInput] = field(default_factory=list)
    output: str = "void"


@dataclass(frozen=True)
class SpecUdt:
    kind: str      # struct | union | enum | error_enum
    name: str
    cases: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ContractSpec:
    functions: list[SpecFunction] = field(default_factory=list)
    udts: list[SpecUdt] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# ── XDR cursor ──────────────────────────────────────────────────────────────
class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def eof(self) -> bool:
        return self.pos >= len(self.data)

    def u32(self) -> int:
        if self.pos + 4 > len(self.data):
            raise _ParseError("truncated u32")
        (v,) = struct.unpack_from(">I", self.data, self.pos)
        self.pos += 4
        return v

    def opaque(self) -> bytes:
        n = self.u32()
        padded = (n + 3) & ~3
        if self.pos + padded > len(self.data):
            raise _ParseError("truncated opaque")
        out = self.data[self.pos:self.pos + n]
        self.pos += padded
        return out

    def string(self) -> str:
        return self.opaque().decode("utf-8", "replace")


def _read_type(r: _Reader, depth: int = 0) -> str:
    """Read one ScSpecTypeDef, returning a rendered type string."""
    if depth > 16:
        raise _ParseError("type nesting too deep")
    kind = r.u32()
    if kind in _PRIMITIVE:
        return _PRIMITIVE[kind]
    if kind == _OPTION:
        return f"option<{_read_type(r, depth + 1)}>"
    if kind == _RESULT:
        ok = _read_type(r, depth + 1)
        err = _read_type(r, depth + 1)
        return f"result<{ok},{err}>"
    if kind == _VEC:
        return f"vec<{_read_type(r, depth + 1)}>"
    if kind == _MAP:
        k = _read_type(r, depth + 1)
        v = _read_type(r, depth + 1)
        return f"map<{k},{v}>"
    if kind == _TUPLE:
        n = r.u32()
        parts = [_read_type(r, depth + 1) for _ in range(n)]
        return f"tuple<{','.join(parts)}>"
    if kind == _BYTESN:
        n = r.u32()
        return f"bytesN<{n}>"
    if kind == _UDT:
        return r.string() or "udt"
    raise _ParseError(f"unknown ScSpecType {kind}")


def _read_entry(r: _Reader) -> tuple[str, object] | None:
    kind = r.u32()
    if kind == _FUNCTION_V0:
        r.string()                       # doc
        name = r.string()                # ScSymbol
        n_inputs = r.u32()
        inputs = []
        for _ in range(n_inputs):
            r.string()                   # input doc
            in_name = r.string()
            in_type = _read_type(r)
            inputs.append(SpecInput(name=in_name, type=in_type))
        n_out = r.u32()
        output = _read_type(r) if n_out else "void"
        for _ in range(1, n_out):        # spec allows <=1, tolerate more
            _read_type(r)
        return "function", SpecFunction(name=name, inputs=inputs, output=output)

    if kind in _UDT_KIND_NAME:
        r.string()                       # doc
        lib = r.string()                 # lib
        name = r.string()                # name
        _ = lib
        cases: list[str] = []
        n = r.u32()
        for _ in range(n):
            # Every UDT case/field/variant begins with doc + name; the remaining
            # payload differs per kind. We recover the case name and skip the
            # rest structurally where the shape is known.
            r.string()                   # doc
            cname = r.string()           # field / case / variant name
            cases.append(cname)
            if kind == _UDT_STRUCT_V0:
                _read_type(r)            # field type
            elif kind == _UDT_UNION_V0:
                n_types = r.u32()
                for _ in range(n_types):
                    _read_type(r)
            elif kind == _UDT_ENUM_V0:
                r.u32()                  # u32 value
            elif kind == _UDT_ERROR_ENUM_V0:
                r.u32()                  # u32 value
        return "udt", SpecUdt(kind=_UDT_KIND_NAME[kind], name=name, cases=cases)

    if kind == _EVENT_V0:
        raise _ParseError("event entries not decoded")
    raise _ParseError(f"unknown ScSpecEntry kind {kind}")


def parse_spec(payload: bytes) -> ContractSpec:
    """Walk concatenated ``ScSpecEntry`` records into a :class:`ContractSpec`."""
    r = _Reader(payload)
    functions: list[SpecFunction] = []
    udts: list[SpecUdt] = []
    while not r.eof():
        try:
            result = _read_entry(r)
        except _ParseError:
            break
        if result is None:
            break
        tag, value = result
        if tag == "function" and isinstance(value, SpecFunction):
            functions.append(value)
        elif tag == "udt" and isinstance(value, SpecUdt):
            udts.append(value)
    return ContractSpec(functions=functions, udts=udts)


# ── wasm custom-section extraction ──────────────────────────────────────────
_WASM_MAGIC = b"\x00asm"
_SPEC_SECTION = "contractspecv0"


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        if pos >= len(data):
            raise _ParseError("truncated LEB128")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def extract_contractspec(wasm: bytes) -> bytes | None:
    """Return the ``contractspecv0`` custom-section payload, or ``None``."""
    if wasm[:4] != _WASM_MAGIC or len(wasm) < 8:
        return None
    pos = 8  # magic + version
    try:
        while pos < len(wasm):
            section_id = wasm[pos]
            pos += 1
            size, pos = _read_uleb128(wasm, pos)
            end = pos + size
            if end > len(wasm):
                return None
            if section_id == 0:  # custom section
                name_len, npos = _read_uleb128(wasm, pos)
                name = wasm[npos:npos + name_len].decode("utf-8", "replace")
                if name == _SPEC_SECTION:
                    return wasm[npos + name_len:end]
            pos = end
    except _ParseError:
        return None
    return None


def find_wasm(program_dir: Path) -> Path | None:
    """Locate the built contract ``.wasm`` under a Soroban project."""
    globs = (
        "target/wasm32-unknown-unknown/release/*.wasm",
        "target/wasm32-unknown-unknown/*/*.wasm",
        "**/*.wasm",
    )
    for pattern in globs:
        hits = sorted(program_dir.glob(pattern))
        if hits:
            return hits[0]
    return None


def load_spec(program_dir: Path, wasm_path: Path | None = None) -> ContractSpec | None:
    """Load + parse the contract spec from a built wasm, or ``None`` if absent."""
    path = wasm_path or find_wasm(program_dir)
    if path is None or not path.is_file():
        return None
    try:
        payload = extract_contractspec(path.read_bytes())
    except OSError:
        return None
    if payload is None:
        return None
    return parse_spec(payload)
