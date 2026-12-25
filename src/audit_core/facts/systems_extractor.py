"""``systems_native`` CPG & body-less ``skeleton.json`` extractor (BASANOS-218).

Covers Rust (``.rs``), C/C++ (``.c``, ``.h``, ``.cc``, ``.cpp``, ``.hpp``), and
Go (``.go``):
- Emits a body-less ``skeleton.json`` omitting 100% of function bodies while
  preserving every ``pub`` / ``extern "C"`` / C++ signature, struct/enum/trait
  declaration, ``#[repr(...)]`` attribute, and ``unsafe`` block inventory.
- Populates ``basanos.facts-v1`` with ``symbols``, ``entrypoints``, ``unsafe``
  flags, FFI ``trust_boundaries``, ``Drop``/lifetime ``call_edges``, and raw
  pointer / memory ``external_sinks``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core.facts.schema import FactBundle
from audit_core.phases.p1_fingerprinting.skeleton import _blank_noncode, _match_brace

_SKIP_DIRS = frozenset({
    "third_party", "vendor", "node_modules", "lib", ".git", "target", "build",
    "dist", "out", "test", "tests", "bench", "benches", "benchmarks", "testdata",
    "fixtures", "generated", "bindings",
})

_RUST_EXTS = frozenset({".rs"})
_CPP_EXTS = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh"})
_GO_EXTS = frozenset({".go"})
_NATIVE_EXTS = _RUST_EXTS | _CPP_EXTS | _GO_EXTS

_RS_FN_RE = re.compile(
    r"(?P<attrs>(?:^[ \t]*#\[[^\]]+\][ \t]*\n)*)"
    r"^[ \t]*(?P<vis>pub(?:\([^)]*\))?\s+)?"
    r"(?P<const>const\s+)?(?P<async>async\s+)?(?P<unsafe>unsafe\s+)?"
    r"(?P<extern>extern\s+)?"
    r"fn\s+(?P<name>[A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\((?P<params>[^)]*)\)"
    r"(?P<ret>[^{;]*)",
    re.MULTILINE,
)
_RS_UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
_RS_DROP_IMPL_RE = re.compile(r"\bimpl(?:<[^>]*>)?\s+Drop\s+for\s+([A-Za-z_]\w*)")
_RS_DECL_RE = re.compile(
    r"^[ \t]*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|mod|union)\s+([A-Za-z_]\w*)",
    re.MULTILINE,
)
_RS_SINK_RE = re.compile(
    r"\b(transmute|from_raw_parts(?:_mut)?|ptr::write|ptr::read|ptr::copy|"
    r"Command::new|TcpStream::connect|get_unchecked(?:_mut)?)\b"
)

# C/C++ top-level / method function definition matcher (matches blanked code
# where string literals like "C" in `extern "C"` are replaced by spaces)
_CPP_FN_RE = re.compile(
    r"^[ \t]*(?P<extern>extern\s+)?"
    r"(?P<quals>(?:(?:static|inline|virtual|constexpr|explicit|friend|unsigned|signed|const|struct)\s+)*)"
    r"(?P<ret>[A-Za-z_][\w:<>*&\s]*?)\s+"
    r"(?P<name>[A-Za-z_][\w:~]*)\s*\((?P<params>[^;{}]*)\)\s*(?:const\s*)?(?:noexcept\s*)?(?=\{)",
    re.MULTILINE,
)
_CPP_NON_FN = frozenset({"if", "for", "while", "switch", "catch", "else", "namespace", "class", "struct", "enum", "union"})
_CPP_SINK_RE = re.compile(
    r"\b(memcpy|memmove|strcpy|strcat|sprintf|gets|system|popen|execve|dlopen|mmap)\s*\("
)
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_CALL_IGNORE = frozenset({
    "if", "for", "while", "match", "return", "Some", "None", "Ok", "Err",
    "sizeof", "alignof", "switch", "catch", "println", "format",
})


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _iter_native_files(repo: Path, scope: Mapping[str, Any] | None = None) -> list[Path]:
    repo = Path(repo)
    if scope and isinstance(scope.get("inScope"), list) and scope["inScope"]:
        out: list[Path] = []
        for entry in scope["inScope"]:
            if isinstance(entry, str) and Path(entry).suffix.lower() in _NATIVE_EXTS:
                p = repo / entry
                if p.is_file():
                    out.append(p)
        if out:
            return sorted(set(out))
    files: list[Path] = []
    for path in repo.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix.lower() not in _NATIVE_EXTS:
            continue
        rel_parts = path.relative_to(repo).parts
        if any(part in _SKIP_DIRS for part in rel_parts[:-1]):
            continue
        if path.name.endswith(("_test.rs", "_test.go", "_test.c", "_test.cpp")):
            continue
        files.append(path)
    return sorted(set(files))


def _elide_function_bodies(src: str, ext: str) -> tuple[str, int]:
    """Return *src* with 100% of function bodies replaced by ``{ /* N lines */ }``."""
    nested = ext in _RUST_EXTS
    code = _blank_noncode(src, squote_string=(ext in _CPP_EXTS), nested_block_comments=nested)
    spans: list[tuple[int, int]] = []

    if ext in _RUST_EXTS:
        for m in re.finditer(r"\bfn\b", code):
            # Walk forward to first '{' or ';' (skipping -> return types and where clauses)
            i = m.end()
            n = len(code)
            paren_depth = 0
            while i < n:
                ch = code[i]
                if ch == "(":
                    paren_depth += 1
                elif ch == ")":
                    paren_depth = max(0, paren_depth - 1)
                elif ch == ";" and paren_depth == 0:
                    break
                elif ch == "{" and paren_depth == 0:
                    end = _match_brace(code, i)
                    if end >= 0:
                        spans.append((i, end))
                    break
                i += 1
    elif ext in _CPP_EXTS:
        for m in _CPP_FN_RE.finditer(code):
            name = m.group("name").split("::")[-1]
            if name in _CPP_NON_FN:
                continue
            brace_pos = m.end()
            if brace_pos < len(code) and code[brace_pos] == "{":
                end = _match_brace(code, brace_pos)
                if end >= 0:
                    spans.append((brace_pos, end))
    elif ext in _GO_EXTS:
        for m in re.finditer(r"\bfunc\b", code):
            brace_pos = code.find("{", m.end())
            semi_pos = code.find("\n", m.end())
            if brace_pos != -1 and (semi_pos == -1 or brace_pos < semi_pos + 200):
                end = _match_brace(code, brace_pos)
                if end >= 0:
                    spans.append((brace_pos, end))

    if not spans:
        return src, 0

    # Keep only outermost non-overlapping function bodies (elides nested fns too)
    spans.sort()
    outer: list[tuple[int, int]] = []
    for start, end in spans:
        if outer and start < outer[-1][1]:
            continue
        outer.append((start, end))

    out: list[str] = []
    cursor = 0
    for start, end in outer:
        out.append(src[cursor:start])
        line_count = max(1, src[start:end].count("\n"))
        out.append(f"{{ /* {line_count} lines */ }}")
        cursor = end
    out.append(src[cursor:])
    return "".join(out), len(outer)


def _extract_rust_file(
    rel: str, src: str, bundle: FactBundle
) -> dict[str, Any]:
    code = _blank_noncode(src, squote_string=False, nested_block_comments=True)
    unsafe_blocks: list[dict[str, Any]] = []
    pub_signatures: list[dict[str, Any]] = []
    extern_signatures: list[dict[str, Any]] = []
    drop_types: set[str] = set()

    for dm in _RS_DROP_IMPL_RE.finditer(code):
        drop_types.add(dm.group(1))

    # Extract top-level struct/enum/trait declarations
    for d in _RS_DECL_RE.finditer(code):
        dname = d.group(1)
        dline = _line_of(src, d.start())
        bundle.add("symbols", {
            "symbol_id": f"native:{rel}:decl:{dname}:{dline}",
            "substrate": "systems_native",
            "name": dname,
            "qualified_name": f"{rel}::{dname}",
            "kind": "type_decl",
            "file": rel,
            "line_start": dline,
            "line_end": dline,
            "signature": " ".join(src[d.start() : d.end()].split()),
            "visibility": "pub" if "pub" in src[d.start() : d.end()] else "private",
            "is_unsafe": False,
        })

    defined_fns: dict[str, str] = {}
    fn_records: list[tuple[str, str, str, str, int, int]] = []
    tb_seq = 0
    sink_seq = 0
    edge_seq = 0
    mut_seq = 0

    for fm in _RS_FN_RE.finditer(code):
        attrs = src[fm.start("attrs") : fm.end("attrs")] if fm.group("attrs") else ""
        vis = (fm.group("vis") or "").strip()
        is_unsafe_fn = bool(fm.group("unsafe"))
        extern_str = (
            " ".join(src[fm.start("extern") : fm.end("extern")].split())
            if fm.group("extern")
            else ""
        )
        is_extern = bool(extern_str) or "#[no_mangle]" in attrs
        name = fm.group("name")
        params = " ".join(src[fm.start("params") : fm.end("params")].split())
        ret = " ".join(src[fm.start("ret") : fm.end("ret")].split())
        f_start = _line_of(src, fm.start("name"))

        # Find body span
        body_start = code.find("{", fm.end())
        semi_pos = code.find(";", fm.end())
        f_body = ""
        f_end = f_start
        if body_start != -1 and (semi_pos == -1 or body_start < semi_pos):
            body_end = _match_brace(code, body_start)
            if body_end > body_start:
                f_body = src[body_start + 1 : body_end - 1]
                f_end = _line_of(src, body_end - 1)

        sig_parts = [p for p in (vis, "unsafe" if is_unsafe_fn else "", extern_str, f"fn {name}({params})", ret) if p]
        sig = " ".join(sig_parts).strip()
        f_sym = f"native:{rel}:{name}:{f_start}"

        # Detect unsafe blocks inside this function
        fn_unsafe_blocks: list[int] = []
        if f_body:
            body_code = _blank_noncode(f_body, squote_string=False, nested_block_comments=True)
            for ub in _RS_UNSAFE_BLOCK_RE.finditer(body_code):
                u_line = f_start + f_body.count("\n", 0, ub.start())
                fn_unsafe_blocks.append(u_line)
                unsafe_blocks.append({
                    "file": rel,
                    "line": u_line,
                    "enclosingSymbol": name,
                    "kind": "unsafe_block",
                })
                ub_sym = f"native:{rel}:{name}:unsafe:{u_line}"
                bundle.add("symbols", {
                    "symbol_id": ub_sym,
                    "substrate": "systems_native",
                    "name": f"{name}::unsafe@{u_line}",
                    "qualified_name": f"{rel}::{name}::unsafe@{u_line}",
                    "kind": "unsafe_block",
                    "file": rel,
                    "line_start": u_line,
                    "line_end": u_line,
                    "signature": "unsafe { ... }",
                    "visibility": "private",
                    "is_unsafe": True,
                })
                tb_seq += 1
                bundle.add("trust_boundaries", {
                    "boundary_id": f"native:tb:{rel}:{tb_seq}",
                    "symbol_id": ub_sym,
                    "src_zone": "safe_rust",
                    "dst_zone": "unsafe_memory",
                    "mechanism": "unsafe_block",
                    "file": rel,
                    "line": u_line,
                })

        bundle.add("symbols", {
            "symbol_id": f_sym,
            "substrate": "systems_native",
            "name": name,
            "qualified_name": f"{rel}::{name}",
            "kind": "extern_fn" if is_extern else "fn",
            "file": rel,
            "line_start": f_start,
            "line_end": f_end,
            "signature": sig,
            "visibility": vis or "private",
            "is_unsafe": is_unsafe_fn or bool(fn_unsafe_blocks),
        })
        defined_fns[name] = f_sym

        if is_unsafe_fn:
            unsafe_blocks.append({
                "file": rel,
                "line": f_start,
                "enclosingSymbol": name,
                "kind": "unsafe_fn",
            })

        if vis.startswith("pub") or is_extern or name == "main":
            rec = {"file": rel, "line": f_start, "name": name, "signature": sig, "isExtern": is_extern, "isUnsafe": is_unsafe_fn}
            if vis.startswith("pub"):
                pub_signatures.append(rec)
            if is_extern:
                extern_signatures.append(rec)
            bundle.add("entrypoints", {
                "entrypoint_id": f"native:ep:{rel}:{name}:{f_start}",
                "symbol_id": f_sym,
                "substrate": "systems_native",
                "kind": "ffi_extern_c" if is_extern else "rust_pub_fn",
                "protocol": "c_abi" if is_extern else "rust_api",
                "route_or_selector": name,
                "file": rel,
                "line": f_start,
                "visibility": vis or ("extern" if is_extern else "public"),
                "auth_required": False,
            })

        if is_extern:
            tb_seq += 1
            bundle.add("trust_boundaries", {
                "boundary_id": f"native:tb:{rel}:{tb_seq}",
                "symbol_id": f_sym,
                "src_zone": "foreign_ffi_abi",
                "dst_zone": "rust_native",
                "mechanism": extern_str or "#[no_mangle]",
                "file": rel,
                "line": f_start,
            })

        for sm in _RS_SINK_RE.finditer(f_body):
            sink_seq += 1
            s_line = f_start + f_body.count("\n", 0, sm.start())
            bundle.add("external_sinks", {
                "sink_id": f"native:sink:{rel}:{sink_seq}",
                "symbol_id": f_sym,
                "sink_kind": "unsafe_memory_op",
                "target": sm.group(1),
                "file": rel,
                "line": s_line,
            })

        if re.search(r"\*[A-Za-z_]\w*\s*=|store\s*\(", f_body):
            mut_seq += 1
            bundle.add("state_mutations", {
                "mutation_id": f"native:mut:{rel}:{mut_seq}",
                "symbol_id": f_sym,
                "target_resource": f"{rel}::{name}",
                "slot_or_table": "raw_memory",
                "mutation_kind": "pointer_or_atomic_write",
                "file": rel,
                "line": f_start,
            })

        fn_records.append((f_sym, name, params, f_body, f_start, f_end))

    # Call edges & Drop edges
    for f_sym, fname, f_params, f_body, f_start, _f_end in fn_records:
        for cm in _CALL_RE.finditer(f_body):
            callee = cm.group(1)
            if callee == fname or callee in _CALL_IGNORE:
                continue
            callee_sym = defined_fns.get(callee, "")
            c_line = f_start + f_body.count("\n", 0, cm.start())
            edge_seq += 1
            bundle.add("call_edges", {
                "edge_id": f"native:call:{rel}:{edge_seq}",
                "caller_symbol_id": f_sym,
                "callee_symbol_id": callee_sym,
                "callee_name": callee,
                "file": rel,
                "line": c_line,
                "call_kind": "drop" if callee == "drop" else ("internal" if callee_sym else "external"),
            })
        for dtype in sorted(drop_types):
            if fname != "drop" and (
                re.search(rf"\b{re.escape(dtype)}\b", f_params)
                or re.search(rf"\b{re.escape(dtype)}\b", f_body)
            ):
                edge_seq += 1
                bundle.add("call_edges", {
                    "edge_id": f"native:call:{rel}:{edge_seq}",
                    "caller_symbol_id": f_sym,
                    "callee_symbol_id": defined_fns.get("drop", ""),
                    "callee_name": f"{dtype}::drop",
                    "file": rel,
                    "line": f_start,
                    "call_kind": "drop_implicit",
                })

    skel_text, elided = _elide_function_bodies(src, ".rs")
    return {
        "path": rel,
        "language": "rust",
        "functions": elided,
        "pubSignatures": pub_signatures,
        "externSignatures": extern_signatures,
        "unsafeBlocks": unsafe_blocks,
        "skeleton": skel_text,
    }


def _extract_cpp_file(
    rel: str, src: str, ext: str, bundle: FactBundle
) -> dict[str, Any]:
    code = _blank_noncode(src, squote_string=True, nested_block_comments=False)
    pub_signatures: list[dict[str, Any]] = []
    extern_signatures: list[dict[str, Any]] = []
    defined_fns: dict[str, str] = {}
    fn_records: list[tuple[str, str, str, int]] = []
    tb_seq = 0
    sink_seq = 0
    edge_seq = 0

    for fm in _CPP_FN_RE.finditer(code):
        name = fm.group("name")
        short = name.split("::")[-1]
        if short in _CPP_NON_FN:
            continue
        is_extern = bool(fm.group("extern"))
        quals = (fm.group("quals") or "").strip()
        is_static = "static" in quals.split()
        ret = " ".join(src[fm.start("ret") : fm.end("ret")].split())
        params = " ".join(src[fm.start("params") : fm.end("params")].split())
        f_start = _line_of(src, fm.start("name"))
        brace_pos = fm.end()
        f_body = ""
        f_end = f_start
        if brace_pos < len(code) and code[brace_pos] == "{":
            end = _match_brace(code, brace_pos)
            if end > brace_pos:
                f_body = src[brace_pos + 1 : end - 1]
                f_end = _line_of(src, end - 1)

        sig = " ".join(p for p in ("extern \"C\"" if is_extern else "", quals, ret, f"{name}({params})") if p)
        f_sym = f"native:{rel}:{name}:{f_start}"
        bundle.add("symbols", {
            "symbol_id": f_sym,
            "substrate": "systems_native",
            "name": name,
            "qualified_name": f"{rel}::{name}",
            "kind": "extern_c_fn" if is_extern else "cpp_fn",
            "file": rel,
            "line_start": f_start,
            "line_end": f_end,
            "signature": sig,
            "visibility": "static" if is_static else "public",
            "is_unsafe": True,  # C/C++ raw memory semantics
        })
        defined_fns[short] = f_sym
        fn_records.append((f_sym, short, f_body, f_start))

        if not is_static or is_extern:
            rec = {"file": rel, "line": f_start, "name": name, "signature": sig, "isExtern": is_extern, "isUnsafe": True}
            pub_signatures.append(rec)
            if is_extern:
                extern_signatures.append(rec)
            bundle.add("entrypoints", {
                "entrypoint_id": f"native:ep:{rel}:{name}:{f_start}",
                "symbol_id": f_sym,
                "substrate": "systems_native",
                "kind": "ffi_extern_c" if is_extern else "c_exported_fn",
                "protocol": "c_abi",
                "route_or_selector": name,
                "file": rel,
                "line": f_start,
                "visibility": "public",
                "auth_required": False,
            })
        if is_extern:
            tb_seq += 1
            bundle.add("trust_boundaries", {
                "boundary_id": f"native:tb:{rel}:{tb_seq}",
                "symbol_id": f_sym,
                "src_zone": "foreign_ffi_abi",
                "dst_zone": "cpp_native",
                "mechanism": "extern_c",
                "file": rel,
                "line": f_start,
            })
        for sm in _CPP_SINK_RE.finditer(f_body):
            sink_seq += 1
            s_line = f_start + f_body.count("\n", 0, sm.start())
            bundle.add("external_sinks", {
                "sink_id": f"native:sink:{rel}:{sink_seq}",
                "symbol_id": f_sym,
                "sink_kind": "c_memory_or_exec",
                "target": sm.group(1),
                "file": rel,
                "line": s_line,
            })

    for f_sym, short, f_body, f_start in fn_records:
        for cm in _CALL_RE.finditer(f_body):
            callee = cm.group(1)
            if callee == short or callee in _CALL_IGNORE:
                continue
            callee_sym = defined_fns.get(callee, "")
            c_line = f_start + f_body.count("\n", 0, cm.start())
            edge_seq += 1
            bundle.add("call_edges", {
                "edge_id": f"native:call:{rel}:{edge_seq}",
                "caller_symbol_id": f_sym,
                "callee_symbol_id": callee_sym,
                "callee_name": callee,
                "file": rel,
                "line": c_line,
                "call_kind": "internal" if callee_sym else "external",
            })

    skel_text, elided = _elide_function_bodies(src, ext)
    return {
        "path": rel,
        "language": "cpp" if ext in (".cc", ".cpp", ".cxx", ".hpp", ".hh") else "c",
        "functions": elided,
        "pubSignatures": pub_signatures,
        "externSignatures": extern_signatures,
        "unsafeBlocks": [],
        "skeleton": skel_text,
    }


def extract_systems_skeleton(
    repo: Path, scope: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Build body-less ``skeleton.json`` for Rust and C/C++ sources in *repo*."""
    repo = Path(repo)
    bundle = FactBundle()
    file_entries: list[dict[str, Any]] = []
    total_unsafe = 0
    for path in _iter_native_files(repo, scope):
        rel = path.relative_to(repo).as_posix()
        try:
            src = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        ext = path.suffix.lower()
        if ext in _RUST_EXTS:
            entry = _extract_rust_file(rel, src, bundle)
        elif ext in _CPP_EXTS:
            entry = _extract_cpp_file(rel, src, ext, bundle)
        else:
            skel_text, elided = _elide_function_bodies(src, ext)
            entry = {
                "path": rel,
                "language": "go",
                "functions": elided,
                "pubSignatures": [],
                "externSignatures": [],
                "unsafeBlocks": [],
                "skeleton": skel_text,
            }
        total_unsafe += len(entry["unsafeBlocks"])
        file_entries.append(entry)

    return {
        "substrate": "systems_native",
        "files": file_entries,
        "totalFiles": len(file_entries),
        "totalUnsafeBlocks": total_unsafe,
    }


def extract_systems_facts(
    repo: Path, scope: Mapping[str, Any] | None = None
) -> FactBundle:
    """Extract ``basanos.facts-v1`` tables from Rust / C / C++ sources in *repo*."""
    repo = Path(repo)
    bundle = FactBundle()
    for path in _iter_native_files(repo, scope):
        rel = path.relative_to(repo).as_posix()
        try:
            src = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        ext = path.suffix.lower()
        if ext in _RUST_EXTS:
            _extract_rust_file(rel, src, bundle)
        elif ext in _CPP_EXTS:
            _extract_cpp_file(rel, src, ext, bundle)
    bundle.validate()
    return bundle
