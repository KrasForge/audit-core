"""``macro_and_layout_expand`` read-only lens (BASANOS-222).

Analyzes:
1. Rust ``#[repr(C)]`` / ``#[repr(packed)]`` / ``#[repr(transparent)]`` and C/C++
   ``struct`` byte offsets, padding holes, alignment, and total size (64-bit
   LP64 ABI rules)—detecting exact C-to-Rust FFI padding/alignment mismatches
   (e.g., a 4-byte padding divergence).
2. Rust declarative/proc macros (``macro_rules!``, ``#[derive(...)]``, proc-macro
   attributes) and C ``#define`` macros, flagging hidden panic paths
   (``unwrap()``, ``expect(``, ``panic!(``, ``unreachable!(``, ``todo!(``,
   ``assert!(``) inside expanded code.
3. Solidity storage slot layout packing (32-byte EVM slots, byte offsets).
4. Wraps all extracted target code in ``<untrusted_target_code sha256="...">``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.agent_tools.envelope import wrap_untrusted_code

# 64-bit LP64 / Rust x86-64 primitive (size, align) table
_PRIMITIVE_LAYOUT: dict[str, tuple[int, int]] = {
    # Rust primitives
    "u8": (1, 1), "i8": (1, 1), "bool": (1, 1),
    "u16": (2, 2), "i16": (2, 2),
    "u32": (4, 4), "i32": (4, 4), "f32": (4, 4), "char": (4, 4),
    "u64": (8, 8), "i64": (8, 8), "f64": (8, 8),
    "usize": (8, 8), "isize": (8, 8),
    "u128": (16, 16), "i128": (16, 16),
    "c_char": (1, 1), "c_schar": (1, 1), "c_uchar": (1, 1),
    "c_short": (2, 2), "c_ushort": (2, 2),
    "c_int": (4, 4), "c_uint": (4, 4),
    "c_long": (8, 8), "c_ulong": (8, 8),
    "c_longlong": (8, 8), "c_ulonglong": (8, 8),
    # C / C++ primitives (LP64)
    "uint8_t": (1, 1), "int8_t": (1, 1), "unsigned char": (1, 1), "signed char": (1, 1),
    "uint16_t": (2, 2), "int16_t": (2, 2), "short": (2, 2), "unsigned short": (2, 2),
    "uint32_t": (4, 4), "int32_t": (4, 4), "int": (4, 4), "unsigned int": (4, 4),
    "unsigned": (4, 4), "float": (4, 4),
    "uint64_t": (8, 8), "int64_t": (8, 8), "long": (8, 8), "unsigned long": (8, 8),
    "long long": (8, 8), "unsigned long long": (8, 8), "double": (8, 8),
    "size_t": (8, 8), "ssize_t": (8, 8), "uintptr_t": (8, 8), "intptr_t": (8, 8),
    "void*": (8, 8),
}

_RUST_STRUCT_RE = re.compile(
    r"(?P<attrs>(?:^[ \t]*#\[[^\]]+\][ \t]*\n)*)"
    r"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?struct\s+(?P<name>[A-Za-z_]\w*)\s*\{(?P<body>[^}]*)\}",
    re.MULTILINE | re.DOTALL,
)
_C_STRUCT_RE = re.compile(
    r"(?P<attrs>(?:__attribute__\s*\(\([^)]*\)\)\s*)*)"
    r"(?:typedef\s+)?struct\s*(?P<tag>[A-Za-z_]\w*)?\s*\{(?P<body>[^}]*)\}"
    r"\s*(?P<post_attrs>(?:__attribute__\s*\(\([^)]*\)\)\s*)*)(?P<alias>[A-Za-z_]\w*)?\s*;",
    re.MULTILINE | re.DOTALL,
)
_RUST_MACRO_RULES_RE = re.compile(
    r"macro_rules!\s+([A-Za-z_]\w*)\s*\{(?P<body>.*?)\n\}",
    re.DOTALL,
)
_RUST_PROC_MACRO_FN_RE = re.compile(
    r"#\[proc_macro(?:_derive|_attribute)?[^\]]*\]\s*(?:pub\s+)?fn\s+([A-Za-z_]\w*)[^{]*\{",
    re.DOTALL,
)
_C_DEFINE_RE = re.compile(r"^[ \t]*#define\s+([A-Za-z_]\w*)(?:\(([^)]*)\))?[ \t]+(.+)$", re.MULTILINE)
_PANIC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("unwrap", re.compile(r"\.unwrap\s*\(")),
    ("expect", re.compile(r"\.expect\s*\(")),
    ("panic_macro", re.compile(r"\bpanic!\s*\(")),
    ("unreachable_macro", re.compile(r"\bunreachable!\s*\(")),
    ("todo_macro", re.compile(r"\btodo!\s*\(")),
    ("unimplemented_macro", re.compile(r"\bunimplemented!\s*\(")),
    ("assert_macro", re.compile(r"\bassert(?:_eq|_ne)?!\s*\(")),
)
_SOL_STATE_VAR_RE = re.compile(
    r"^[ \t]*(mapping\s*\([^;]+\)|(?:uint\d*|int\d*|address|bool|bytes\d*|string))"
    r"(?:\s+(?:public|private|internal|override))*\s+(\w+)\s*(?:=|;)",
    re.MULTILINE,
)


@dataclass(frozen=True, slots=True)
class FieldLayout:
    name: str
    type_name: str
    offset: int
    size: int
    align: int
    padding_before: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.type_name,
            "offset": self.offset,
            "size": self.size,
            "align": self.align,
            "paddingBefore": self.padding_before,
        }


@dataclass(frozen=True, slots=True)
class StructLayout:
    name: str
    language: str
    repr_mode: str
    size: int
    align: int
    tail_padding: int
    fields: tuple[FieldLayout, ...]
    line: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "language": self.language,
            "repr": self.repr_mode,
            "size": self.size,
            "align": self.align,
            "tailPadding": self.tail_padding,
            "line": self.line,
            "fields": [f.to_dict() for f in self.fields],
        }


def _type_size_align(type_str: str, *, is_rust: bool) -> tuple[int, int]:
    t = " ".join(type_str.strip().split())
    # Rust pointers & references
    if is_rust:
        if t.startswith(("*const", "*mut", "&")):
            return (8, 8)
        arr_m = re.match(r"^\[\s*([^;]+?)\s*;\s*(\d+)\s*\]$", t)
        if arr_m:
            elem_sz, elem_al = _type_size_align(arr_m.group(1), is_rust=True)
            return (elem_sz * int(arr_m.group(2)), elem_al)
        base = t.rsplit("::", 1)[-1]
        if base in _PRIMITIVE_LAYOUT:
            return _PRIMITIVE_LAYOUT[base]
        return (8, 8)

    # C pointers
    if "*" in t:
        return (8, 8)
    clean = re.sub(r"\b(?:const|volatile|struct)\b", "", t).strip()
    clean = " ".join(clean.split())
    if clean in _PRIMITIVE_LAYOUT:
        return _PRIMITIVE_LAYOUT[clean]
    if clean == "char":
        return (1, 1)
    return (8, 8)


def _compute_layout(
    name: str,
    language: str,
    repr_mode: str,
    raw_fields: list[tuple[str, str, int]],  # (name, type_str, array_len)
    *,
    is_rust: bool,
    packed: bool,
    line: int,
) -> StructLayout:
    offset = 0
    max_align = 1
    laid_out: list[FieldLayout] = []
    for fname, tstr, arr_len in raw_fields:
        sz, al = _type_size_align(tstr, is_rust=is_rust)
        if arr_len > 1:
            sz *= arr_len
        eff_align = 1 if packed else al
        max_align = max(max_align, eff_align)
        pad = (eff_align - (offset % eff_align)) % eff_align
        offset += pad
        laid_out.append(FieldLayout(
            name=fname,
            type_name=f"{tstr}[{arr_len}]" if arr_len > 1 else tstr,
            offset=offset,
            size=sz,
            align=eff_align,
            padding_before=pad,
        ))
        offset += sz
    tail_pad = 0 if packed else (max_align - (offset % max_align)) % max_align
    total_size = offset + tail_pad
    return StructLayout(
        name=name,
        language=language,
        repr_mode=repr_mode,
        size=total_size,
        align=1 if packed else max_align,
        tail_padding=tail_pad,
        fields=tuple(laid_out),
        line=line,
    )


def parse_rust_structs(src: str) -> list[StructLayout]:
    """Parse Rust struct declarations and compute ``#[repr(C)]``/``packed`` layouts."""
    out: list[StructLayout] = []
    for m in _RUST_STRUCT_RE.finditer(src):
        attrs = m.group("attrs") or ""
        name = m.group("name")
        body = m.group("body") or ""
        line = src.count("\n", 0, m.start("name")) + 1
        repr_m = re.search(r"#\[repr\(([^)]+)\)\]", attrs)
        repr_mode = repr_m.group(1).strip() if repr_m else "Rust"
        packed = "packed" in repr_mode
        fields: list[tuple[str, str, int]] = []
        for raw_ln in body.split(","):
            ln = re.sub(r"//.*", "", raw_ln).strip()
            if not ln or ":" not in ln:
                continue
            lhs, rhs = ln.split(":", 1)
            fname = lhs.strip().split()[-1]
            ftype = rhs.strip()
            fields.append((fname, ftype, 1))
        out.append(_compute_layout(
            name=name,
            language="rust",
            repr_mode=repr_mode,
            raw_fields=fields,
            is_rust=True,
            packed=packed,
            line=line,
        ))
    return out


def parse_c_structs(src: str) -> list[StructLayout]:
    """Parse C/C++ struct declarations and compute LP64 ABI layouts."""
    out: list[StructLayout] = []
    for m in _C_STRUCT_RE.finditer(src):
        name = m.group("alias") or m.group("tag") or "anonymous"
        attrs = (m.group("attrs") or "") + " " + (m.group("post_attrs") or "")
        packed = "packed" in attrs or "#pragma pack(1)" in src[: m.start()]
        repr_mode = "packed" if packed else "C"
        body = m.group("body") or ""
        line = src.count("\n", 0, m.start()) + 1
        fields: list[tuple[str, str, int]] = []
        for stmt in body.split(";"):
            clean = re.sub(r"//.*|/\*.*?\*/", "", stmt, flags=re.DOTALL).strip()
            if not clean:
                continue
            arr_m = re.match(r"^(.*?)\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]$", clean)
            if arr_m:
                fields.append((arr_m.group(2), arr_m.group(1).strip(), int(arr_m.group(3))))
                continue
            ptr_m = re.match(r"^(.*?\*+)\s*([A-Za-z_]\w*)$", clean)
            if ptr_m:
                fields.append((ptr_m.group(2), ptr_m.group(1).strip(), 1))
                continue
            parts = clean.rsplit(None, 1)
            if len(parts) == 2:
                fields.append((parts[1], parts[0], 1))
        out.append(_compute_layout(
            name=name,
            language="c",
            repr_mode=repr_mode,
            raw_fields=fields,
            is_rust=False,
            packed=packed,
            line=line,
        ))
    return out


def compare_struct_layouts(
    left: StructLayout, right: StructLayout
) -> list[dict[str, Any]]:
    """Detect ABI size, alignment, padding, and field-offset mismatches between two structs."""
    mismatches: list[dict[str, Any]] = []
    if left.size != right.size:
        mismatches.append({
            "kind": "size_mismatch",
            "struct": left.name,
            "leftLanguage": left.language,
            "rightLanguage": right.language,
            "leftSize": left.size,
            "rightSize": right.size,
            "deltaBytes": abs(left.size - right.size),
        })
    if left.align != right.align:
        mismatches.append({
            "kind": "alignment_mismatch",
            "struct": left.name,
            "leftAlign": left.align,
            "rightAlign": right.align,
        })
    for idx in range(min(len(left.fields), len(right.fields))):
        lf = left.fields[idx]
        rf = right.fields[idx]
        if lf.offset != rf.offset or lf.size != rf.size or lf.padding_before != rf.padding_before:
            mismatches.append({
                "kind": "field_offset_or_padding_mismatch",
                "struct": left.name,
                "fieldIndex": idx,
                "leftField": lf.name,
                "rightField": rf.name,
                "leftOffset": lf.offset,
                "rightOffset": rf.offset,
                "offsetDeltaBytes": abs(lf.offset - rf.offset),
                "leftPadding": lf.padding_before,
                "rightPadding": rf.padding_before,
                "leftSize": lf.size,
                "rightSize": rf.size,
            })
    return mismatches


def _extract_solidity_storage_layout(src: str) -> list[dict[str, Any]]:
    """Compute EVM 32-byte storage slot packing for Solidity state variables."""
    def _sol_size(t: str) -> int:
        if t.startswith("mapping") or t == "string":
            return 32
        if t == "address":
            return 20
        if t == "bool":
            return 1
        m_u = re.match(r"^(?:uint|int)(\d+)$", t)
        if m_u:
            return max(1, int(m_u.group(1)) // 8)
        if t in ("uint", "int"):
            return 32
        m_b = re.match(r"^bytes(\d+)$", t)
        if m_b:
            return int(m_b.group(1))
        return 32

    layout: list[dict[str, Any]] = []
    slot = 0
    byte_offset = 0
    for m in _SOL_STATE_VAR_RE.finditer(src):
        if re.search(r"\b(?:constant|immutable)\b", m.group(0)):
            continue
        tname = m.group(1).strip()
        vname = m.group(2)
        sz = _sol_size(tname)
        if byte_offset + sz > 32:
            slot += 1
            byte_offset = 0
        layout.append({
            "name": vname,
            "type": tname,
            "slot": slot,
            "offset": byte_offset,
            "bytes": sz,
            "line": src.count("\n", 0, m.start()) + 1,
        })
        byte_offset += sz
        if byte_offset >= 32:
            slot += 1
            byte_offset = 0
    return layout


def _detect_macro_expansions_and_panics(src: str, ext: str, rel: str) -> dict[str, Any]:
    macros: list[dict[str, Any]] = []
    hidden_panics: list[dict[str, Any]] = []

    if ext == ".rs":
        for m in _RUST_MACRO_RULES_RE.finditer(src):
            mname = m.group(1)
            body = m.group("body")
            line = src.count("\n", 0, m.start()) + 1
            panics: list[str] = []
            for pkind, ppat in _PANIC_PATTERNS:
                if ppat.search(body):
                    panics.append(pkind)
                    hidden_panics.append({
                        "macro": mname,
                        "kind": pkind,
                        "file": rel,
                        "line": line,
                        "reason": f"macro_rules! {mname} contains hidden panic path ({pkind})",
                    })
            macros.append({
                "name": mname,
                "kind": "macro_rules",
                "line": line,
                "hiddenPanics": panics,
                "expanded": wrap_untrusted_code(m.group(0), source=f"{rel}:{line}"),
            })
        for pm in _RUST_PROC_MACRO_FN_RE.finditer(src):
            mname = pm.group(1)
            line = src.count("\n", 0, pm.start()) + 1
            window = src[pm.end() : min(len(src), pm.end() + 2500)]
            panics = []
            for pkind, ppat in _PANIC_PATTERNS:
                if ppat.search(window):
                    panics.append(pkind)
                    hidden_panics.append({
                        "macro": mname,
                        "kind": pkind,
                        "file": rel,
                        "line": line,
                        "reason": f"proc-macro {mname} emits or invokes hidden panic path ({pkind})",
                    })
            macros.append({
                "name": mname,
                "kind": "proc_macro",
                "line": line,
                "hiddenPanics": panics,
                "expanded": wrap_untrusted_code(window[:600], source=f"{rel}:{line}"),
            })
    elif ext in (".c", ".h", ".cc", ".cpp", ".hpp"):
        for dm in _C_DEFINE_RE.finditer(src):
            mname = dm.group(1)
            body = dm.group(3).strip()
            line = src.count("\n", 0, dm.start()) + 1
            macros.append({
                "name": mname,
                "kind": "c_define",
                "line": line,
                "hiddenPanics": ["abort_or_assert"] if re.search(r"\b(?:abort|assert)\s*\(", body) else [],
                "expanded": wrap_untrusted_code(dm.group(0), source=f"{rel}:{line}"),
            })

    return {"macros": macros, "hiddenPanics": hidden_panics}


def macro_and_layout_expand(
    file: Path,
    *,
    compare_file: Path | None = None,
    struct_name: str = "",
) -> dict[str, Any]:
    """Expand macros and compute ABI / storage layouts for *file* (and optional FFI *compare_file*)."""
    path = Path(file)
    src = path.read_text(encoding="utf-8", errors="replace")
    ext = path.suffix.lower()
    rel = path.name

    layouts: list[StructLayout] = []
    sol_storage: list[dict[str, Any]] = []
    if ext == ".rs":
        layouts = parse_rust_structs(src)
    elif ext in (".c", ".h", ".cc", ".cpp", ".hpp"):
        layouts = parse_c_structs(src)
    elif ext == ".sol":
        sol_storage = _extract_solidity_storage_layout(src)

    if struct_name:
        layouts = [s for s in layouts if s.name == struct_name]

    macro_info = _detect_macro_expansions_and_panics(src, ext, rel)

    ffi_mismatches: list[dict[str, Any]] = []
    peer_layouts: list[StructLayout] = []
    if compare_file is not None:
        cpath = Path(compare_file)
        csrc = cpath.read_text(encoding="utf-8", errors="replace")
        cext = cpath.suffix.lower()
        if cext == ".rs":
            peer_layouts = parse_rust_structs(csrc)
        elif cext in (".c", ".h", ".cc", ".cpp", ".hpp"):
            peer_layouts = parse_c_structs(csrc)
        if struct_name:
            peer_layouts = [s for s in peer_layouts if s.name == struct_name]
        peer_by_name = {p.name: p for p in peer_layouts}
        for s in layouts:
            peer = peer_by_name.get(s.name)
            if peer is None and len(layouts) == 1 and len(peer_layouts) == 1:
                peer = peer_layouts[0]
            if peer is not None:
                ffi_mismatches.extend(compare_struct_layouts(s, peer))

    return {
        "tool": "macro_and_layout_expand",
        "file": str(path),
        "structs": [s.to_dict() for s in layouts],
        "peerStructs": [s.to_dict() for s in peer_layouts],
        "ffiMismatches": ffi_mismatches,
        "solidityStorageLayout": sol_storage,
        "macros": macro_info["macros"],
        "hiddenPanics": macro_info["hiddenPanics"],
    }
