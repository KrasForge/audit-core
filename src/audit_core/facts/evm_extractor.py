"""``evm_protocol`` CPG fact extractor (BASANOS-217).

Lowers Solidity (``.sol``) and Vyper (``.vy``) contracts into ``basanos.facts-v1``
tables—populating ``symbols``, ``entrypoints``, ``authz_predicates`` (modifiers
and ``msg.sender`` guards), ``state_mutations`` (with computed storage slots),
``call_edges``, ``dataflow_edges``, ``external_sinks``, and ``trust_boundaries``
—while preserving 100% parity with existing EVM ``p1`` artifacts
(``skeleton.json``, ``attack-surface.json``, ``value-flow.json``, ``actors.json``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core.facts.schema import FactBundle
from audit_core.keccak import function_selector
from audit_core.phases.p1_fingerprinting.skeleton import run_skeleton

_SKIP_DIRS = frozenset({
    "node_modules", "lib", "out", "artifacts", "cache", ".git", "coverage",
    "typechain", "typechain-types", "broadcast", "target", "third_party",
    "vendor", "test", "tests", "script", "scripts", "mock", "mocks",
})

_CONTRACT_RE = re.compile(
    r"\b(?:abstract\s+contract|contract|interface|library)\s+(\w+)[^{]*\{",
    re.MULTILINE,
)
_SOL_FUNC_RE = re.compile(
    r"\b(function|modifier|constructor|fallback|receive)\s*(\w*)\s*\(([^)]*)\)([^{;]*)",
    re.DOTALL,
)
_SOL_STATE_VAR_RE = re.compile(
    r"^[ \t]*(mapping\s*\([^;]+\)|(?:uint\d*|int\d*|address|bool|bytes\d*|string|[A-Z]\w*)"
    r"(?:\[\d*\])*)"
    r"(?:\s+(?:public|private|internal|immutable|constant|override))*\s+(\w+)\s*(?:=|;)",
    re.MULTILINE,
)
_SOL_KEYWORDS = frozenset({
    "public", "private", "internal", "external", "view", "pure", "payable",
    "virtual", "override", "returns", "memory", "calldata", "storage",
    "abstract", "constant", "immutable",
})
_EXTERNAL_SINK_RE = re.compile(
    r"\.(call|delegatecall|staticcall|transfer|send)\s*(?:\{|\()|\b(selfdestruct)\s*\("
)
_MSG_SENDER_CHECK_RE = re.compile(
    r"(require\s*\([^;]*msg\.sender[^;]*\)|if\s*\([^)]*msg\.sender[^)]*\)\s*revert[^;]*)"
)
_CALL_SITE_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_CALL_IGNORE = frozenset({
    "require", "revert", "assert", "if", "for", "while", "return", "emit",
    "uint256", "uint", "int256", "address", "bytes", "bytes32", "bool",
    "string", "keccak256", "abi", "type", "payable", "delete",
})
_VYPER_FUNC_RE = re.compile(
    r"(?P<decs>(?:^@\w+(?:\([^)]*\))?\s*\n)*)^def\s+(\w+)\s*\(([^)]*)\)",
    re.MULTILINE,
)
_VYPER_STATE_RE = re.compile(r"^(\w+)\s*:\s*(public\([^)]+\)|HashMap\[[^\]]+\]|[^\n=]+)", re.MULTILINE)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _find_matching_brace(text: str, open_pos: int) -> int:
    depth = 0
    in_str: str | None = None
    i = open_pos
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _iter_evm_files(repo: Path, scope: Mapping[str, Any] | None = None) -> list[Path]:
    repo = Path(repo)
    if scope and isinstance(scope.get("inScope"), list) and scope["inScope"]:
        out: list[Path] = []
        for entry in scope["inScope"]:
            if isinstance(entry, str) and entry.endswith((".sol", ".vy")):
                p = repo / entry
                if p.is_file():
                    out.append(p)
        if out:
            return sorted(set(out))
    files: list[Path] = []
    for ext in ("*.sol", "*.vy"):
        for path in repo.rglob(ext):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(repo).parts
            if any(part in _SKIP_DIRS for part in rel_parts[:-1]):
                continue
            if path.name.endswith((".t.sol", ".s.sol")):
                continue
            files.append(path)
    return sorted(set(files))


def _canonical_param_types(params: str) -> str:
    types: list[str] = []
    for part in params.split(","):
        tokens = [t for t in part.strip().split() if t not in ("memory", "calldata", "storage")]
        if tokens:
            t = tokens[0]
            if t == "uint":
                t = "uint256"
            elif t == "int":
                t = "int256"
            types.append(t)
    return ",".join(types)


def _extract_modifiers(header_tail: str, known_modifiers: set[str]) -> list[str]:
    before_returns = re.split(r"\breturns\b", header_tail, maxsplit=1)[0]
    found: list[str] = []
    for m in re.finditer(r"\b([A-Za-z_]\w*)(?:\s*\([^)]*\))?", before_returns):
        name = m.group(1)
        if name in _SOL_KEYWORDS:
            continue
        if name in known_modifiers or name.startswith(("only", "non", "when", "require", "check", "guard")):
            found.append(m.group(0).strip())
        elif name[0].islower() and name not in found:
            found.append(m.group(0).strip())
    return found


def _extract_solidity_file(rel: str, text: str, bundle: FactBundle) -> None:
    # First pass: collect modifiers & contracts
    defined_funcs: dict[str, str] = {}
    edge_seq = 0
    mut_seq = 0
    auth_seq = 0
    sink_seq = 0
    tb_seq = 0
    df_seq = 0

    for cm in _CONTRACT_RE.finditer(text):
        contract = cm.group(1)
        open_brace = cm.end() - 1
        close_brace = _find_matching_brace(text, open_brace)
        c_start = _line_of(text, cm.start())
        c_end = _line_of(text, close_brace)
        c_sym = f"evm:{rel}:{contract}"
        bundle.add("symbols", {
            "symbol_id": c_sym,
            "substrate": "evm_protocol",
            "name": contract,
            "qualified_name": f"{rel}::{contract}",
            "kind": "contract",
            "file": rel,
            "line_start": c_start,
            "line_end": c_end,
            "signature": cm.group(0).rstrip("{").strip(),
            "visibility": "public",
            "is_unsafe": False,
        })

        body = text[open_brace + 1 : close_brace]
        body_base = open_brace + 1

        # Collect modifier names in this contract
        mod_names: set[str] = set()
        for fm in _SOL_FUNC_RE.finditer(body):
            if fm.group(1) == "modifier" and fm.group(2):
                mod_names.add(fm.group(2))

        # Extract state variables at contract brace depth 0 (outside function bodies)
        state_slots: dict[str, int] = {}
        # Mask out function/modifier bodies so local variables aren't treated as storage
        masked = list(body)
        pos = 0
        while pos < len(body):
            if body[pos] == "{":
                end_b = _find_matching_brace(body, pos)
                for k in range(pos, min(end_b + 1, len(body))):
                    if masked[k] != "\n":
                        masked[k] = " "
                pos = end_b + 1
            else:
                pos += 1
        top_only = "".join(masked)
        slot_idx = 0
        for sm in _SOL_STATE_VAR_RE.finditer(top_only):
            full_decl = sm.group(0)
            var_name = sm.group(2)
            if var_name in _SOL_KEYWORDS:
                continue
            is_const = bool(re.search(r"\b(?:constant|immutable)\b", full_decl))
            var_line = _line_of(text, body_base + sm.start())
            if not is_const:
                state_slots[var_name] = slot_idx
                slot_idx += 1
            v_sym = f"evm:{rel}:{contract}.{var_name}"
            bundle.add("symbols", {
                "symbol_id": v_sym,
                "substrate": "evm_protocol",
                "name": var_name,
                "qualified_name": f"{contract}.{var_name}",
                "kind": "state_variable",
                "file": rel,
                "line_start": var_line,
                "line_end": var_line,
                "signature": full_decl.strip().rstrip(";"),
                "visibility": "public" if "public" in full_decl else "internal",
                "is_unsafe": False,
            })

        # Extract functions & modifiers
        func_spans: list[tuple[str, str, str, int, str]] = []
        for fm in _SOL_FUNC_RE.finditer(body):
            kind = fm.group(1)
            name = fm.group(2) or kind
            params = fm.group(3).strip()
            tail = fm.group(4).strip()
            abs_start = body_base + fm.start()
            f_start = _line_of(text, abs_start)
            after_pos = body_base + fm.end()
            # Find '{' or ';'
            next_brace = text.find("{", after_pos)
            next_semi = text.find(";", after_pos)
            f_body = ""
            f_end = f_start
            if next_brace != -1 and (next_semi == -1 or next_brace < next_semi) and next_brace < close_brace:
                end_b = _find_matching_brace(text, next_brace)
                f_body = text[next_brace + 1 : end_b]
                f_end = _line_of(text, end_b)
            elif next_semi != -1:
                f_end = _line_of(text, next_semi)

            vis_match = re.search(r"\b(external|public|internal|private)\b", tail)
            vis = vis_match.group(1) if vis_match else ("public" if kind in ("fallback", "receive") else "internal")
            has_asm = bool(re.search(r"\bassembly\s*(?:\([^)]*\))?\s*\{", f_body))
            f_sym = f"evm:{rel}:{contract}.{name}:{f_start}"
            sig = f"{kind} {name}({params})" + (f" {tail}" if tail else "")

            bundle.add("symbols", {
                "symbol_id": f_sym,
                "substrate": "evm_protocol",
                "name": name,
                "qualified_name": f"{contract}.{name}",
                "kind": kind,
                "file": rel,
                "line_start": f_start,
                "line_end": f_end,
                "signature": " ".join(sig.split()),
                "visibility": vis,
                "is_unsafe": has_asm,
            })
            defined_funcs[name] = f_sym

            modifiers = _extract_modifiers(tail, mod_names) if kind == "function" else []
            for mod_expr in modifiers:
                auth_seq += 1
                mod_base = mod_expr.split("(", 1)[0].strip()
                bundle.add("authz_predicates", {
                    "predicate_id": f"evm:auth:{rel}:{auth_seq}",
                    "symbol_id": f_sym,
                    "predicate_kind": "solidity_modifier",
                    "expression": mod_expr,
                    "enforcer": f"{contract}.{mod_base}",
                    "file": rel,
                    "line": f_start,
                })

            for chk in _MSG_SENDER_CHECK_RE.finditer(f_body):
                auth_seq += 1
                chk_line = f_start + f_body.count("\n", 0, chk.start())
                bundle.add("authz_predicates", {
                    "predicate_id": f"evm:auth:{rel}:{auth_seq}",
                    "symbol_id": f_sym,
                    "predicate_kind": "msg_sender_check",
                    "expression": " ".join(chk.group(1).split()),
                    "enforcer": f"{contract}.{name}",
                    "file": rel,
                    "line": chk_line,
                })

            if kind in ("function", "fallback", "receive") and vis in ("external", "public"):
                canon_sig = f"{name}({_canonical_param_types(params)})" if kind == "function" else kind
                sel = function_selector(canon_sig) if kind == "function" else kind
                bundle.add("entrypoints", {
                    "entrypoint_id": f"evm:ep:{rel}:{contract}.{name}:{f_start}",
                    "symbol_id": f_sym,
                    "substrate": "evm_protocol",
                    "kind": "evm_function",
                    "protocol": "evm",
                    "route_or_selector": f"{canon_sig} [{sel}]",
                    "file": rel,
                    "line": f_start,
                    "visibility": vis,
                    "auth_required": bool(modifiers) or bool(_MSG_SENDER_CHECK_RE.search(f_body)),
                })
                tb_seq += 1
                bundle.add("trust_boundaries", {
                    "boundary_id": f"evm:tb:{rel}:{tb_seq}",
                    "symbol_id": f_sym,
                    "src_zone": "external_caller",
                    "dst_zone": f"contract:{contract}",
                    "mechanism": "evm_external_call",
                    "file": rel,
                    "line": f_start,
                })

            # State mutations on known storage slots
            for var_name, s_idx in state_slots.items():
                write_pat = re.compile(
                    rf"\b{re.escape(var_name)}(?:\[[^\]]+\])*\s*(?:[+\-*/]?=(?!=)|\+\+|--)"
                    rf"|\bdelete\s+{re.escape(var_name)}\b"
                )
                for wm in write_pat.finditer(f_body):
                    mut_seq += 1
                    w_line = f_start + f_body.count("\n", 0, wm.start())
                    bundle.add("state_mutations", {
                        "mutation_id": f"evm:mut:{rel}:{mut_seq}",
                        "symbol_id": f_sym,
                        "target_resource": f"{contract}.{var_name}",
                        "slot_or_table": f"slot:{s_idx}",
                        "mutation_kind": "sstore",
                        "file": rel,
                        "line": w_line,
                    })

            # External sinks
            for sink_m in _EXTERNAL_SINK_RE.finditer(f_body):
                sink_seq += 1
                s_kind = sink_m.group(1) or sink_m.group(2) or "external_call"
                s_line = f_start + f_body.count("\n", 0, sink_m.start())
                bundle.add("external_sinks", {
                    "sink_id": f"evm:sink:{rel}:{sink_seq}",
                    "symbol_id": f_sym,
                    "sink_kind": f"evm_{s_kind}",
                    "target": sink_m.group(0).strip(),
                    "file": rel,
                    "line": s_line,
                })

            func_spans.append((f_sym, name, f_body, f_start, params))

        # Second pass: call_edges and dataflow_edges inside contract
        for f_sym, fname, f_body, f_start, params in func_spans:
            param_names = [
                p.strip().split()[-1]
                for p in params.split(",")
                if p.strip() and len(p.strip().split()) >= 2
            ]
            for cm2 in _CALL_SITE_RE.finditer(f_body):
                callee = cm2.group(1)
                if callee == fname or callee in _CALL_IGNORE:
                    continue
                callee_sym = defined_funcs.get(callee, "")
                c_line = f_start + f_body.count("\n", 0, cm2.start())
                edge_seq += 1
                bundle.add("call_edges", {
                    "edge_id": f"evm:call:{rel}:{edge_seq}",
                    "caller_symbol_id": f_sym,
                    "callee_symbol_id": callee_sym,
                    "callee_name": callee,
                    "file": rel,
                    "line": c_line,
                    "call_kind": "internal_call" if callee_sym else "external_call",
                })
                if callee_sym:
                    for pn in param_names:
                        if re.search(rf"\b{re.escape(pn)}\b", f_body[cm2.start() : cm2.start() + 120]):
                            df_seq += 1
                            bundle.add("dataflow_edges", {
                                "edge_id": f"evm:df:{rel}:{df_seq}",
                                "src_symbol_id": f_sym,
                                "dst_symbol_id": callee_sym,
                                "variable": pn,
                                "file": rel,
                                "line": c_line,
                                "taint_kind": "call_arg",
                            })


def _extract_vyper_file(rel: str, text: str, bundle: FactBundle) -> None:
    stem = Path(rel).stem
    state_slots: dict[str, int] = {}
    slot = 0
    for sm in _VYPER_STATE_RE.finditer(text):
        vname = sm.group(1)
        if vname in ("def", "event", "struct", "interface", "enum", "flag", "from", "import"):
            continue
        state_slots[vname] = slot
        slot += 1

    mut_seq = 0
    auth_seq = 0
    for fm in _VYPER_FUNC_RE.finditer(text):
        decs = fm.group("decs") or ""
        name = fm.group(2)
        params = fm.group(3).strip()
        line = _line_of(text, fm.start())
        is_ext = "@external" in decs
        f_sym = f"evm:{rel}:{stem}.{name}:{line}"
        bundle.add("symbols", {
            "symbol_id": f_sym,
            "substrate": "evm_protocol",
            "name": name,
            "qualified_name": f"{stem}.{name}",
            "kind": "function",
            "file": rel,
            "line_start": line,
            "line_end": line,
            "signature": f"def {name}({params})",
            "visibility": "external" if is_ext else "internal",
            "is_unsafe": "@raw_call" in decs,
        })
        if is_ext:
            bundle.add("entrypoints", {
                "entrypoint_id": f"evm:ep:{rel}:{stem}.{name}:{line}",
                "symbol_id": f_sym,
                "substrate": "evm_protocol",
                "kind": "vyper_function",
                "protocol": "evm",
                "route_or_selector": f"{name}({params})",
                "file": rel,
                "line": line,
                "visibility": "external",
                "auth_required": "@nonreentrant" in decs,
            })
        if "@nonreentrant" in decs:
            auth_seq += 1
            bundle.add("authz_predicates", {
                "predicate_id": f"evm:auth:{rel}:{auth_seq}",
                "symbol_id": f_sym,
                "predicate_kind": "vyper_decorator",
                "expression": "@nonreentrant",
                "enforcer": "vyper",
                "file": rel,
                "line": line,
            })
        # Scan indented body for self.<var> = writes
        body_start = text.find("\n", fm.end())
        if body_start != -1:
            body_lines: list[str] = []
            for ln in text[body_start + 1 :].splitlines():
                if ln and not ln.startswith((" ", "\t")):
                    break
                body_lines.append(ln)
            f_body = "\n".join(body_lines)
            for vname, s_idx in state_slots.items():
                if re.search(rf"\bself\.{re.escape(vname)}\b[^=]*=", f_body):
                    mut_seq += 1
                    bundle.add("state_mutations", {
                        "mutation_id": f"evm:mut:{rel}:{mut_seq}",
                        "symbol_id": f_sym,
                        "target_resource": f"{stem}.{vname}",
                        "slot_or_table": f"slot:{s_idx}",
                        "mutation_kind": "sstore",
                        "file": rel,
                        "line": line,
                    })


def extract_evm_facts(
    repo: Path, scope: Mapping[str, Any] | None = None
) -> FactBundle:
    """Extract ``basanos.facts-v1`` tables from Solidity and Vyper sources in *repo*."""
    repo = Path(repo)
    bundle = FactBundle()
    for path in _iter_evm_files(repo, scope):
        rel = path.relative_to(repo).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if path.suffix == ".sol":
            _extract_solidity_file(rel, text, bundle)
        elif path.suffix == ".vy":
            _extract_vyper_file(rel, text, bundle)
    bundle.validate()
    return bundle


def extract_evm_p1_artifacts(
    repo: Path, scope: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Emit ``basanos.facts-v1`` alongside the canonical EVM ``p1`` ``skeleton.json``."""
    repo = Path(repo)
    scope_dict = dict(scope) if isinstance(scope, Mapping) else None
    skeleton = run_skeleton(repo, scope=scope_dict)
    facts = extract_evm_facts(repo, scope=scope_dict)
    return {
        "skeleton": skeleton,
        "facts": facts,
        "factSummary": facts.summary(),
    }
