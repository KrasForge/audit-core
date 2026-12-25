"""``semantic_variant_sweep`` — parameterized AST/CPG sibling outlier lens (BASANOS-234).

Operates in ``p4`` (manual review) and ``p9`` (remediation root-cause review):
- Synthesizes a parameterized structural AST/CPG query from either a seed site
  ``(file, line, symbol)`` or a unified ``patch_diff``.
- Scans sibling REST/RPC/HTTP/MCP/Solidity/Rust handlers across the target
  repository and ``basanos.facts-v1``.
- Identifies asymmetric guard/annotation outliers (e.g. 1 of 8 sibling REST/RPC
  handlers omitting ``@require_auth`` / ``@PreAuthorize`` / ``Depends(...)`` /
  ``onlyOwner``) whether seeded with a checked OR unchecked handler.
- Wraps all returned code snippets in ``<untrusted_target_code sha256="...">``
  envelopes (``BASANOS-INV-03``).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.agent_tools.envelope import strip_control_chars, wrap_untrusted_code
from audit_core.facts.schema import FactBundle

_SKIP_DIRS = frozenset({
    ".git", "target", "build", "dist", "node_modules", "vendor", "third_party",
    "lib", ".venv", "venv", "__pycache__", "audit-output",
})

_AUTHZ_DECORATOR_HINTS = re.compile(
    r"(?:auth|perm|role|admin|guard|owner|jwt|token|login|tenant|secure|preauthorize|protected|require_)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class HandlerRecord:
    """Normalized structural representation of one REST/RPC/contract handler."""

    symbol_id: str
    name: str
    file: str
    line_start: int
    line_end: int
    language: str
    handler_family: str  # "http_rest" | "rpc" | "mcp_tool" | "solidity_external" | "rust_handler"
    route_or_selector: str
    guards: tuple[str, ...]
    snippet: str


# ── Language-Specific Structural Handler Extractors ──────────────────────────


def _python_handlers(rel: str, text: str) -> list[HandlerRecord]:
    handlers: list[HandlerRecord] = []
    lines = text.splitlines()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return handlers

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        dec_texts: list[str] = []
        route = ""
        family = ""
        guards: list[str] = []

        for dec in node.decorator_list:
            seg = (ast.get_source_segment(text, dec) or "").strip()
            if not seg:
                continue
            dec_texts.append(seg)
            m_http = re.search(
                r"""\.(get|post|put|patch|delete|route|api_route)\s*\(\s*["']([^"']+)["']""",
                seg,
                re.IGNORECASE,
            )
            m_rpc = re.search(r"""\.(?:rpc|method|handler|endpoint)\s*\(\s*["']?([^"')]+)?""", seg, re.IGNORECASE)
            m_mcp = re.search(r"""\.tool\s*\(\s*["']([^"']+)["']""", seg, re.IGNORECASE)
            if m_http:
                family = "http_rest"
                route = f"{m_http.group(1).upper()} {m_http.group(2)}"
            elif m_mcp:
                family = "mcp_tool"
                route = m_mcp.group(1)
            elif m_rpc:
                family = "rpc"
                route = (m_rpc.group(1) or node.name).strip()
            elif _AUTHZ_DECORATOR_HINTS.search(seg):
                # Normalize decorator name e.g. @require_auth("admin") -> @require_auth
                norm = re.sub(r"\(.*\)$", "", seg).strip()
                guards.append(f"@{norm.lstrip('@')}")

        # Inspect FastAPI Depends(...) default parameters
        for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)):
            seg = (ast.get_source_segment(text, default) or "").strip()
            m_dep = re.match(r"Depends\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)", seg)
            if m_dep:
                guards.append(f"Depends({m_dep.group(1)})")

        # Also inspect inline guard calls in the first 3 body statements
        for stmt in node.body[:3]:
            seg = (ast.get_source_segment(text, stmt) or "").strip()
            m_call = re.match(r"(?:await\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*\(", seg)
            if m_call and _AUTHZ_DECORATOR_HINTS.search(m_call.group(1)):
                guards.append(f"call:{m_call.group(1)}")

        if not family:
            continue

        start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
        end = getattr(node, "end_lineno", node.lineno) or node.lineno
        raw_snip = "\n".join(lines[max(0, start - 1) : min(len(lines), end)])
        handlers.append(HandlerRecord(
            symbol_id=f"py:{rel}:{node.name}",
            name=node.name,
            file=rel,
            line_start=start,
            line_end=end,
            language="python",
            handler_family=family,
            route_or_selector=route or node.name,
            guards=tuple(sorted(set(guards))),
            snippet=raw_snip,
        ))
    return handlers


_JAVA_MAPPING_RE = re.compile(
    r"""@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*(?:\(\s*(?:value\s*=\s*)?["']([^"']+)["']\s*\))?"""
)
_JAVA_AUTHZ_RE = re.compile(r"@(PreAuthorize|Secured|RolesAllowed|RequireAuth)\b(?:\([^)]*\))?")
_JAVA_METHOD_RE = re.compile(r"^\s*public\s+[A-Za-z0-9_<>\[\], ?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")


def _java_handlers(rel: str, text: str) -> list[HandlerRecord]:
    handlers: list[HandlerRecord] = []
    lines = text.splitlines()
    pending_annotations: list[tuple[int, str]] = []
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("@"):
            pending_annotations.append((idx, stripped))
            continue
        m_meth = _JAVA_METHOD_RE.match(line)
        if m_meth and pending_annotations:
            route = ""
            family = ""
            guards: list[str] = []
            for _aln, ann in pending_annotations:
                m_map = _JAVA_MAPPING_RE.search(ann)
                if m_map:
                    family = "http_rest"
                    route = f"{m_map.group(1)} {m_map.group(2) or ''}".strip()
                m_auth = _JAVA_AUTHZ_RE.search(ann)
                if m_auth:
                    guards.append(f"@{m_auth.group(1)}")
            if family:
                start = pending_annotations[0][0]
                end = min(len(lines), idx + 4)
                handlers.append(HandlerRecord(
                    symbol_id=f"java:{rel}:{m_meth.group(1)}",
                    name=m_meth.group(1),
                    file=rel,
                    line_start=start,
                    line_end=end,
                    language="java",
                    handler_family=family,
                    route_or_selector=route or m_meth.group(1),
                    guards=tuple(sorted(set(guards))),
                    snippet="\n".join(lines[start - 1 : end]),
                ))
            pending_annotations = []
        elif stripped and not stripped.startswith("//"):
            pending_annotations = []
    return handlers


_JS_ROUTE_RE = re.compile(
    r"""\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']\s*,\s*(.+)\)"""
)


def _js_ts_handlers(rel: str, text: str) -> list[HandlerRecord]:
    handlers: list[HandlerRecord] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        m = _JS_ROUTE_RE.search(line)
        if not m:
            continue
        method, path, rest = m.group(1).upper(), m.group(2), m.group(3)
        args = [a.strip() for a in rest.split(",")]
        middlewares = args[:-1] if len(args) > 1 else []
        guards = [
            mw for mw in middlewares
            if re.match(r"^[A-Za-z_][A-Za-z0-9_.]*$", mw) and _AUTHZ_DECORATOR_HINTS.search(mw)
        ]
        end = min(len(lines), idx + 3)
        handlers.append(HandlerRecord(
            symbol_id=f"ts:{rel}:{method.lower()}_{idx}",
            name=f"{method}_{path}",
            file=rel,
            line_start=idx,
            line_end=end,
            language="typescript" if rel.endswith((".ts", ".tsx")) else "javascript",
            handler_family="http_rest",
            route_or_selector=f"{method} {path}",
            guards=tuple(sorted(set(guards))),
            snippet="\n".join(lines[idx - 1 : end]),
        ))
    return handlers


_SOL_FN_RE = re.compile(
    r"^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*([^{;]+)"
)
_SOL_KEYWORDS = frozenset({
    "public", "external", "internal", "private", "view", "pure", "payable",
    "virtual", "override", "returns",
})


def _solidity_handlers(rel: str, text: str) -> list[HandlerRecord]:
    handlers: list[HandlerRecord] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines, start=1):
        m = _SOL_FN_RE.match(line)
        if not m:
            continue
        fn_name, tail = m.group(1), m.group(2)
        if "external" not in tail and "public" not in tail:
            continue
        if "view" in tail or "pure" in tail:
            continue
        before_returns = re.split(r"\breturns\b", tail, maxsplit=1)[0]
        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", before_returns)
        modifiers = [t for t in tokens if t not in _SOL_KEYWORDS]
        end = min(len(lines), idx + 4)
        handlers.append(HandlerRecord(
            symbol_id=f"sol:{rel}:{fn_name}",
            name=fn_name,
            file=rel,
            line_start=idx,
            line_end=end,
            language="solidity",
            handler_family="solidity_external",
            route_or_selector=fn_name,
            guards=tuple(sorted(set(modifiers))),
            snippet="\n".join(lines[idx - 1 : end]),
        ))
    return handlers


def _collect_all_handlers(bundle: FactBundle, repo: Path | None) -> list[HandlerRecord]:
    handlers: list[HandlerRecord] = []
    if repo is not None and Path(repo).is_dir():
        root = Path(repo)
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            parts = path.relative_to(root).parts
            if any(p in _SKIP_DIRS for p in parts[:-1]):
                continue
            rel = path.relative_to(root).as_posix()
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            suf = path.suffix.lower()
            if suf == ".py":
                handlers.extend(_python_handlers(rel, text))
            elif suf in (".java", ".kt"):
                handlers.extend(_java_handlers(rel, text))
            elif suf in (".ts", ".tsx", ".js", ".jsx", ".mjs"):
                handlers.extend(_js_ts_handlers(rel, text))
            elif suf == ".sol":
                handlers.extend(_solidity_handlers(rel, text))

    if handlers:
        return handlers

    # Fallback: synthesize handlers directly from basanos.facts-v1 when repo isn't supplied
    authz_by_sym: dict[str, list[str]] = {}
    for p in bundle.rows("authz_predicates"):
        authz_by_sym.setdefault(p["symbol_id"], []).append(str(p.get("expression") or p.get("enforcer") or ""))
    sym_by_id = {s["symbol_id"]: s for s in bundle.rows("symbols")}
    for ep in bundle.rows("entrypoints"):
        sid = ep["symbol_id"]
        sym = sym_by_id.get(sid, {})
        handlers.append(HandlerRecord(
            symbol_id=sid,
            name=str(sym.get("name") or ep["route_or_selector"]),
            file=str(ep["file"]),
            line_start=int(ep["line"]),
            line_end=int(sym.get("line_end") or ep["line"]),
            language=str(ep["substrate"]),
            handler_family=str(ep["kind"] or "http_rest"),
            route_or_selector=str(ep["route_or_selector"]),
            guards=tuple(sorted(set(authz_by_sym.get(sid, ())))),
            snippet=str(sym.get("signature") or ep["route_or_selector"]),
        ))
    return handlers


# ── Patch Diff Parser ────────────────────────────────────────────────────────


def _parse_patch_diff(patch_diff: str) -> dict[str, Any]:
    """Extract target file, hunk start line, and added guard hints from a unified diff."""
    target_file = ""
    hunk_line: int | None = None
    added_guards: list[str] = []
    for raw in patch_diff.splitlines():
        if raw.startswith("+++ "):
            path = raw[4:].strip()
            if path.startswith("b/"):
                path = path[2:]
            target_file = path
        elif raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            if m and hunk_line is None:
                hunk_line = int(m.group(1))
        elif raw.startswith("+") and not raw.startswith("+++"):
            added = raw[1:].strip()
            if _AUTHZ_DECORATOR_HINTS.search(added):
                if added.startswith("@"):
                    added_guards.append(re.sub(r"\(.*\)$", "", added).strip())
                else:
                    m_dep = re.search(r"Depends\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)", added)
                    if m_dep:
                        added_guards.append(f"Depends({m_dep.group(1)})")
                    else:
                        added_guards.append(added[:60])
    return {
        "file": target_file,
        "line": hunk_line,
        "addedGuards": sorted(set(added_guards)),
    }


def _find_seed(
    handlers: Sequence[HandlerRecord],
    *,
    seed_symbol: str = "",
    seed_file: str = "",
    seed_line: int | None = None,
) -> HandlerRecord | None:
    if seed_symbol:
        for h in handlers:
            if seed_symbol in (h.symbol_id, h.name, h.route_or_selector):
                if not seed_file or h.file == seed_file:
                    return h
    if seed_file:
        in_file = [h for h in handlers if h.file == seed_file or h.file.endswith(f"/{seed_file}")]
        if seed_line is not None and in_file:
            for h in in_file:
                if h.line_start <= seed_line <= max(h.line_end, h.line_start + 5):
                    return h
            return min(in_file, key=lambda h: abs(h.line_start - seed_line))
        if in_file:
            return in_file[0]
    return handlers[0] if handlers else None


# ── Main Lens Entry Point ────────────────────────────────────────────────────


def semantic_variant_sweep(
    bundle: FactBundle,
    *,
    repo: Path | None = None,
    seed_symbol: str = "",
    seed_file: str = "",
    seed_line: int | None = None,
    patch_diff: str = "",
    max_variants: int = 50,
) -> dict[str, Any]:
    """Synthesize a structural AST/CPG query from a seed site or patch diff and highlight sibling outliers.

    Sabotage gate (BASANOS-234): Given 8 sibling REST/RPC handlers where 1 omits
    an authz annotation, seeding with EITHER a checked handler OR the 1 unchecked
    handler surfaces the 7 siblings and highlights the 1 asymmetric outlier,
    wrapping all returned snippets in ``<untrusted_target_code sha256="...">``.
    """
    diff_info = _parse_patch_diff(patch_diff) if patch_diff else {}
    eff_file = seed_file or str(diff_info.get("file") or "")
    eff_line = seed_line if seed_line is not None else diff_info.get("line")

    all_handlers = _collect_all_handlers(bundle, repo)
    seed = _find_seed(
        all_handlers,
        seed_symbol=seed_symbol,
        seed_file=eff_file,
        seed_line=eff_line,
    )
    if seed is None:
        return {
            "tool": "semantic_variant_sweep",
            "seed": None,
            "synthesizedQuery": None,
            "siblingCount": 0,
            "siblings": [],
            "outlierCount": 0,
            "outliers": [],
        }

    # Siblings: same structural handler_family & language
    cohort = [
        h for h in all_handlers
        if h.handler_family == seed.handler_family and h.language == seed.language
    ]
    siblings_only = [h for h in cohort if h.symbol_id != seed.symbol_id][:max_variants]

    # Compute peer guard baseline across the entire cohort (seed + siblings)
    guard_counts: dict[str, int] = {}
    for h in cohort:
        for g in h.guards:
            guard_counts[g] = guard_counts.get(g, 0) + 1

    cohort_size = len(cohort)
    expected_guards: list[str] = []
    for g, cnt in sorted(guard_counts.items(), key=lambda item: (-item[1], item[0])):
        if cohort_size >= 2 and cnt >= max(2, (cohort_size + 1) // 2):
            expected_guards.append(g)

    # Also incorporate any guard explicitly added by a p9 patch_diff
    for ag in diff_info.get("addedGuards") or ():
        if ag not in expected_guards:
            expected_guards.append(ag)

    synthesized_query = {
        "schema": "basanos.cpg-variant-query/v1",
        "language": seed.language,
        "handlerFamily": seed.handler_family,
        "seedSymbol": seed.name,
        "seedFile": seed.file,
        "expectedGuards": expected_guards,
        "fromPatchDiff": bool(patch_diff),
        "astPattern": (
            f"match {seed.language}:{seed.handler_family} handlers "
            f"where guards NOT CONTAINS {expected_guards or ['<authz_guard>']}"
        ),
    }

    def _serialize(h: HandlerRecord, *, is_seed: bool) -> dict[str, Any]:
        missing = [g for g in expected_guards if g not in h.guards]
        return {
            "symbolId": h.symbol_id,
            "name": h.name,
            "file": h.file,
            "lineStart": h.line_start,
            "lineEnd": h.line_end,
            "handlerFamily": h.handler_family,
            "route": strip_control_chars(h.route_or_selector),
            "guards": list(h.guards),
            "missingGuards": missing,
            "isOutlier": bool(missing),
            "isSeed": is_seed,
            "snippet": wrap_untrusted_code(
                h.snippet, source=f"{h.file}:{h.line_start}-{h.line_end}"
            ),
        }

    serialized_seed = _serialize(seed, is_seed=True)
    serialized_siblings = [_serialize(h, is_seed=False) for h in siblings_only]

    outliers: list[dict[str, Any]] = []
    for entry in (serialized_seed, *serialized_siblings):
        if entry["isOutlier"]:
            outliers.append({
                **entry,
                "asymmetryKind": (
                    "unpatched_sibling_outlier" if patch_diff else "missing_guard_outlier"
                ),
                "peerCoverage": f"{cohort_size - len([h for h in cohort if not set(expected_guards) <= set(h.guards)])}/{cohort_size}",
            })

    outliers.sort(key=lambda o: (o["file"], int(o["lineStart"]), o["name"]))

    return {
        "tool": "semantic_variant_sweep",
        "seed": serialized_seed,
        "synthesizedQuery": synthesized_query,
        "cohortSize": cohort_size,
        "siblingCount": len(serialized_siblings),
        "siblings": serialized_siblings,
        "outlierCount": len(outliers),
        "outliers": outliers,
    }
