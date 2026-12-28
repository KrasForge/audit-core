"""``app_service`` CPG & ``skeleton.json`` extractor (BASANOS-219).

Covers:
- Python / FastAPI / Starlette / MCP tool servers (using Python's ``ast`` module
  for exact file & line spans, ``Depends(...)`` auth chains, and SQL/ORM writes).
- Java / Spring Boot (``@RestController``, ``@*Mapping``, ``@PreAuthorize`` /
  ``@Secured``, ``@Query`` / JPQL / Repository writes).
- Node / TypeScript (Express/Fastify routes, MCP ``server.tool(...)`` handlers,
  Prisma/Knex/SQL table writes).
- PostgreSQL / SQL RLS policy definitions (``CREATE POLICY ... ON <table>``).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core.facts.python_sinks import PythonSinkFinder, config_literals
from audit_core.facts.schema import FactBundle

_SKIP_DIRS = frozenset({
    "third_party", "vendor", "node_modules", "lib", ".git", "target", "build",
    "dist", "out", ".venv", "venv", "__pycache__", "test", "tests", "__tests__",
    "fixtures", "testdata", "generated",
})

_APP_EXTS = frozenset({".py", ".java", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".sql"})
_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "options", "head", "route", "api_route"})

_SQL_WRITE_RE = re.compile(
    r"\b(INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+[\"`']?([A-Za-z_][\w.]*)[\"`']?",
    re.IGNORECASE,
)
_PG_RLS_POLICY_RE = re.compile(
    r"CREATE\s+POLICY\s+[\"`']?(\w+)[\"`']?\s+ON\s+[\"`']?([\w.]+)[\"`']?([^;]*);",
    re.IGNORECASE | re.DOTALL,
)
_JAVA_CLASS_RE = re.compile(r"\b(?:public\s+)?(?:class|interface|record)\s+(\w+)")
_JAVA_MAPPING_RE = re.compile(
    r"@(?P<verb>Get|Post|Put|Delete|Patch|Request)Mapping\s*(?:\((?P<args>[^)]*)\))?"
)
_JAVA_AUTHZ_RE = re.compile(r"@(?P<kind>PreAuthorize|Secured|RolesAllowed)\s*\((?P<expr>[^\n]+)\)")
_JAVA_METHOD_RE = re.compile(
    r"(?P<ann>(?:^[ \t]*@[^\n]+\n)+)"
    r"^[ \t]*(?P<vis>public|protected|private)?\s*(?:static\s+)?(?:final\s+)?"
    r"(?P<ret>[\w<>?,\[\]\s]+?)\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)",
    re.MULTILINE,
)
_JAVA_REPO_WRITE_RE = re.compile(r"\b(\w+(?:Repository|Repo|Dao))\.(save|saveAll|delete|deleteById|update\w*)\s*\(")
_TS_ROUTE_RE = re.compile(
    r"\b(?P<obj>app|router|fastify|server)\.(?P<verb>get|post|put|delete|patch|all|tool)\s*\(\s*[\"'`](?P<route>[^\"'`]+)[\"'`](?P<rest>[^\n{]*)",
)
_TS_PRISMA_RE = re.compile(r"\bprisma\.(\w+)\.(create|update|upsert|delete|deleteMany|updateMany)\s*\(")


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _iter_app_files(repo: Path, scope: Mapping[str, Any] | None = None) -> list[Path]:
    repo = Path(repo)
    if scope and isinstance(scope.get("inScope"), list) and scope["inScope"]:
        out: list[Path] = []
        for entry in scope["inScope"]:
            if isinstance(entry, str) and Path(entry).suffix.lower() in _APP_EXTS:
                p = repo / entry
                if p.is_file():
                    out.append(p)
        if out:
            return sorted(set(out))
    files: list[Path] = []
    for path in repo.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in _APP_EXTS:
            continue
        rel_parts = path.relative_to(repo).parts
        if any(part in _SKIP_DIRS for part in rel_parts[:-1]):
            continue
        if path.name.startswith("test_") or path.name.endswith(
            ("_test.py", ".test.ts", ".spec.ts", ".test.js", "Test.java")
        ):
            continue
        files.append(path)
    return sorted(set(files))


def _unparse_safe(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def _extract_python_file(
    rel: str, src: str, bundle: FactBundle, config: Mapping[str, str] | None = None
) -> dict[str, Any]:
    try:
        tree = ast.parse(src, filename=rel)
    except SyntaxError:
        return {"path": rel, "language": "python", "functions": 0, "routes": [], "mcpTools": [], "skeleton": ""}

    sinks = PythonSinkFinder(tree, config)
    defined: dict[str, str] = {}
    func_nodes: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    routes: list[dict[str, Any]] = []
    mcp_tools: list[dict[str, Any]] = []
    skel_lines: list[str] = []
    auth_seq = 0
    mut_seq = 0
    sink_seq = 0
    edge_seq = 0
    tb_seq = 0

    def _visit_fn(node: ast.FunctionDef | ast.AsyncFunctionDef, prefix: str = "") -> None:
        nonlocal auth_seq, mut_seq, sink_seq, tb_seq
        qname = f"{prefix}.{node.name}" if prefix else node.name
        line_start = node.lineno
        line_end = node.end_lineno or line_start
        args_str = _unparse_safe(node.args)
        ret_str = f" -> {_unparse_safe(node.returns)}" if node.returns else ""
        async_kw = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
        sig = f"{async_kw}def {node.name}({args_str}){ret_str}:"
        body_lines = max(1, line_end - line_start)
        skel_lines.append(f"{'    ' if prefix else ''}{sig} ...  # {body_lines} lines")

        f_sym = f"app:{rel}:{qname}:{line_start}"
        defined[node.name] = f_sym
        func_nodes.append((f_sym, node))

        bundle.add("symbols", {
            "symbol_id": f_sym,
            "substrate": "app_service",
            "name": node.name,
            "qualified_name": f"{rel}::{qname}",
            "kind": "async_function" if isinstance(node, ast.AsyncFunctionDef) else "function",
            "file": rel,
            "line_start": line_start,
            "line_end": line_end,
            "signature": sig,
            "visibility": "private" if node.name.startswith("_") else "public",
            "is_unsafe": False,
        })

        # Extract Depends(...) defaults for FastAPI guard chains
        auth_preds: list[str] = []
        for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)):
            if isinstance(default, ast.Call):
                cname = _unparse_safe(default.func)
                if cname.endswith("Depends") or cname.endswith("Security"):
                    dep_expr = _unparse_safe(default)
                    auth_preds.append(dep_expr)
                    auth_seq += 1
                    bundle.add("authz_predicates", {
                        "predicate_id": f"app:auth:{rel}:{auth_seq}",
                        "symbol_id": f_sym,
                        "predicate_kind": "fastapi_depends",
                        "expression": dep_expr,
                        "enforcer": cname,
                        "file": rel,
                        "line": getattr(default, "lineno", line_start),
                    })

        # Inspect decorators for FastAPI routes, MCP tools, and auth decorators
        for dec in node.decorator_list:
            dec_line = getattr(dec, "lineno", line_start)
            dec_call = dec if isinstance(dec, ast.Call) else None
            dec_func = dec.func if isinstance(dec, ast.Call) else dec
            attr = dec_func.attr if isinstance(dec_func, ast.Attribute) else (
                dec_func.id if isinstance(dec_func, ast.Name) else ""
            )
            full_dec = _unparse_safe(dec)

            if attr in _HTTP_METHODS:
                route_path = "/"
                if dec_call and dec_call.args and isinstance(dec_call.args[0], ast.Constant) and isinstance(dec_call.args[0].value, str):
                    route_path = dec_call.args[0].value
                # Check dependencies=[Depends(...)] kwarg on route decorator
                if dec_call:
                    for kw in dec_call.keywords:
                        if kw.arg == "dependencies":
                            dep_str = _unparse_safe(kw.value)
                            auth_preds.append(dep_str)
                            auth_seq += 1
                            bundle.add("authz_predicates", {
                                "predicate_id": f"app:auth:{rel}:{auth_seq}",
                                "symbol_id": f_sym,
                                "predicate_kind": "fastapi_route_dependency",
                                "expression": dep_str,
                                "enforcer": f"@{attr}",
                                "file": rel,
                                "line": dec_line,
                            })
                routes.append({"method": attr.upper(), "path": route_path, "handler": qname, "file": rel, "line": line_start})
                bundle.add("entrypoints", {
                    "entrypoint_id": f"app:ep:{rel}:{qname}:{line_start}",
                    "symbol_id": f_sym,
                    "substrate": "app_service",
                    "kind": "http_route",
                    "protocol": "http",
                    "route_or_selector": f"{attr.upper()} {route_path}",
                    "file": rel,
                    "line": line_start,
                    "visibility": "public",
                    "auth_required": bool(auth_preds),
                })
                tb_seq += 1
                bundle.add("trust_boundaries", {
                    "boundary_id": f"app:tb:{rel}:{tb_seq}",
                    "symbol_id": f_sym,
                    "src_zone": "http_client",
                    "dst_zone": "app_handler",
                    "mechanism": f"fastapi_{attr}",
                    "file": rel,
                    "line": line_start,
                })
            elif attr == "tool" or full_dec.startswith(("mcp.tool", "server.tool")):
                tool_name = node.name
                if dec_call:
                    if dec_call.args and isinstance(dec_call.args[0], ast.Constant) and isinstance(dec_call.args[0].value, str):
                        tool_name = dec_call.args[0].value
                    for kw in dec_call.keywords:
                        if kw.arg == "name" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                            tool_name = kw.value.value
                mcp_tools.append({"tool": tool_name, "handler": qname, "file": rel, "line": line_start})
                bundle.add("entrypoints", {
                    "entrypoint_id": f"app:mcp:{rel}:{tool_name}:{line_start}",
                    "symbol_id": f_sym,
                    "substrate": "app_service",
                    "kind": "mcp_tool",
                    "protocol": "mcp",
                    "route_or_selector": tool_name,
                    "file": rel,
                    "line": line_start,
                    "visibility": "public",
                    "auth_required": bool(auth_preds),
                })
                tb_seq += 1
                bundle.add("trust_boundaries", {
                    "boundary_id": f"app:tb:{rel}:{tb_seq}",
                    "symbol_id": f_sym,
                    "src_zone": "mcp_caller",
                    "dst_zone": "mcp_tool_handler",
                    "mechanism": "mcp_tool",
                    "file": rel,
                    "line": line_start,
                })
            elif any(k in attr.lower() for k in ("auth", "perm", "role", "login", "require", "guard")):
                auth_preds.append(full_dec)
                auth_seq += 1
                bundle.add("authz_predicates", {
                    "predicate_id": f"app:auth:{rel}:{auth_seq}",
                    "symbol_id": f_sym,
                    "predicate_kind": "python_decorator",
                    "expression": full_dec,
                    "enforcer": attr,
                    "file": rel,
                    "line": dec_line,
                })

        # Walk function body for SQL mutations and external sinks
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                for sqm in _SQL_WRITE_RE.finditer(sub.value):
                    mut_seq += 1
                    verb = sqm.group(1).upper().split()[0]
                    table = sqm.group(2)
                    bundle.add("state_mutations", {
                        "mutation_id": f"app:mut:{rel}:{mut_seq}",
                        "symbol_id": f_sym,
                        "target_resource": table,
                        "slot_or_table": table,
                        "mutation_kind": f"sql_{verb.lower()}",
                        "file": rel,
                        "line": getattr(sub, "lineno", line_start),
                    })
            elif isinstance(sub, ast.Call):
                call_attr = sub.func.attr if isinstance(sub.func, ast.Attribute) else (
                    sub.func.id if isinstance(sub.func, ast.Name) else ""
                )
                if call_attr in ("add", "merge", "delete", "bulk_save_objects", "commit"):
                    target_obj = _unparse_safe(sub.args[0]) if sub.args else _unparse_safe(sub.func)
                    if call_attr != "commit":
                        mut_seq += 1
                        bundle.add("state_mutations", {
                            "mutation_id": f"app:mut:{rel}:{mut_seq}",
                            "symbol_id": f_sym,
                            "target_resource": target_obj[:120],
                            "slot_or_table": target_obj.split("(", 1)[0][:80],
                            "mutation_kind": f"orm_{call_attr}",
                            "file": rel,
                            "line": getattr(sub, "lineno", line_start),
                        })
        for sink in sinks.find(node):
            sink_seq += 1
            bundle.add("external_sinks", {
                "sink_id": f"app:sink:{rel}:{sink_seq}",
                "symbol_id": f_sym,
                "sink_kind": sink.kind,
                "target": sink.target,
                "file": rel,
                "line": sink.line,
            })

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _visit_fn(stmt)
        elif isinstance(stmt, ast.ClassDef):
            skel_lines.append(f"class {stmt.name}:")
            bundle.add("symbols", {
                "symbol_id": f"app:{rel}:class:{stmt.name}:{stmt.lineno}",
                "substrate": "app_service",
                "name": stmt.name,
                "qualified_name": f"{rel}::{stmt.name}",
                "kind": "class",
                "file": rel,
                "line_start": stmt.lineno,
                "line_end": stmt.end_lineno or stmt.lineno,
                "signature": f"class {stmt.name}:",
                "visibility": "public",
                "is_unsafe": False,
            })
            for item in stmt.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _visit_fn(item, prefix=stmt.name)

    # Call edges between functions in this module
    for f_sym, node in func_nodes:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                callee = sub.func.attr if isinstance(sub.func, ast.Attribute) else (
                    sub.func.id if isinstance(sub.func, ast.Name) else ""
                )
                if not callee or callee == node.name:
                    continue
                callee_sym = defined.get(callee, "")
                if callee_sym:
                    edge_seq += 1
                    bundle.add("call_edges", {
                        "edge_id": f"app:call:{rel}:{edge_seq}",
                        "caller_symbol_id": f_sym,
                        "callee_symbol_id": callee_sym,
                        "callee_name": callee,
                        "file": rel,
                        "line": getattr(sub, "lineno", node.lineno),
                        "call_kind": "internal_call",
                    })

    return {
        "path": rel,
        "language": "python",
        "functions": len(func_nodes),
        "routes": routes,
        "mcpTools": mcp_tools,
        "skeleton": "\n".join(skel_lines),
    }


def _extract_java_file(rel: str, src: str, bundle: FactBundle) -> dict[str, Any]:
    cls_m = _JAVA_CLASS_RE.search(src)
    cls_name = cls_m.group(1) if cls_m else Path(rel).stem
    base_prefix = ""
    # Class-level @RequestMapping("/api/...")
    if cls_m:
        before_cls = src[: cls_m.start()]
        rm = _JAVA_MAPPING_RE.search(before_cls)
        if rm and rm.group("args"):
            str_m = re.search(r'"([^"]+)"', rm.group("args"))
            if str_m:
                base_prefix = str_m.group(1).rstrip("/")

    routes: list[dict[str, Any]] = []
    skel_lines: list[str] = [f"class {cls_name} {{"]
    auth_seq = 0
    mut_seq = 0
    tb_seq = 0
    fn_count = 0

    for mm in _JAVA_METHOD_RE.finditer(src):
        ann = mm.group("ann") or ""
        name = mm.group("name")
        ret = " ".join((mm.group("ret") or "").split())
        params = " ".join((mm.group("params") or "").split())
        vis = mm.group("vis") or "package"
        line = _line_of(src, mm.start("name"))
        fn_count += 1
        sig = f"{vis} {ret} {name}({params})"
        skel_lines.append(f"    {sig} {{ /* body elided */ }}")
        f_sym = f"app:{rel}:{cls_name}.{name}:{line}"
        bundle.add("symbols", {
            "symbol_id": f_sym,
            "substrate": "app_service",
            "name": name,
            "qualified_name": f"{cls_name}.{name}",
            "kind": "java_method",
            "file": rel,
            "line_start": line,
            "line_end": line,
            "signature": sig,
            "visibility": vis,
            "is_unsafe": False,
        })

        auth_found = False
        for am in _JAVA_AUTHZ_RE.finditer(ann):
            auth_found = True
            auth_seq += 1
            bundle.add("authz_predicates", {
                "predicate_id": f"app:auth:{rel}:{auth_seq}",
                "symbol_id": f_sym,
                "predicate_kind": f"spring_{am.group('kind').lower()}",
                "expression": am.group("expr").strip(),
                "enforcer": f"@{am.group('kind')}",
                "file": rel,
                "line": _line_of(src, mm.start("ann") + am.start()),
            })

        map_m = _JAVA_MAPPING_RE.search(ann)
        if map_m:
            verb = map_m.group("verb").upper()
            sub_path = ""
            if map_m.group("args"):
                sm = re.search(r'"([^"]+)"', map_m.group("args"))
                if sm:
                    sub_path = sm.group(1)
            full_path = f"{base_prefix}{sub_path}" or "/"
            routes.append({"method": verb, "path": full_path, "handler": f"{cls_name}.{name}", "file": rel, "line": line})
            bundle.add("entrypoints", {
                "entrypoint_id": f"app:ep:{rel}:{cls_name}.{name}:{line}",
                "symbol_id": f_sym,
                "substrate": "app_service",
                "kind": "spring_http_route",
                "protocol": "http",
                "route_or_selector": f"{verb} {full_path}",
                "file": rel,
                "line": line,
                "visibility": vis,
                "auth_required": auth_found,
            })
            tb_seq += 1
            bundle.add("trust_boundaries", {
                "boundary_id": f"app:tb:{rel}:{tb_seq}",
                "symbol_id": f_sym,
                "src_zone": "http_client",
                "dst_zone": "spring_controller",
                "mechanism": f"spring_{verb.lower()}_mapping",
                "file": rel,
                "line": line,
            })

        # Extract SQL/JPQL in @Query(...) or method body window
        body_window = src[mm.end() : min(len(src), mm.end() + 1500)]
        for sqm in _SQL_WRITE_RE.finditer(ann + "\n" + body_window):
            mut_seq += 1
            verb = sqm.group(1).upper().split()[0]
            table = sqm.group(2)
            bundle.add("state_mutations", {
                "mutation_id": f"app:mut:{rel}:{mut_seq}",
                "symbol_id": f_sym,
                "target_resource": table,
                "slot_or_table": table,
                "mutation_kind": f"jpql_or_sql_{verb.lower()}",
                "file": rel,
                "line": line,
            })
        for rm in _JAVA_REPO_WRITE_RE.finditer(body_window):
            mut_seq += 1
            bundle.add("state_mutations", {
                "mutation_id": f"app:mut:{rel}:{mut_seq}",
                "symbol_id": f_sym,
                "target_resource": rm.group(1),
                "slot_or_table": rm.group(1),
                "mutation_kind": f"spring_repo_{rm.group(2)}",
                "file": rel,
                "line": line + body_window.count("\n", 0, rm.start()),
            })

    skel_lines.append("}")
    return {
        "path": rel,
        "language": "java",
        "functions": fn_count,
        "routes": routes,
        "mcpTools": [],
        "skeleton": "\n".join(skel_lines),
    }


def _extract_ts_file(rel: str, src: str, bundle: FactBundle) -> dict[str, Any]:
    routes: list[dict[str, Any]] = []
    mcp_tools: list[dict[str, Any]] = []
    skel_lines: list[str] = []
    auth_seq = 0
    mut_seq = 0

    for rm in _TS_ROUTE_RE.finditer(src):
        verb = rm.group("verb")
        route = rm.group("route")
        rest = rm.group("rest") or ""
        line = _line_of(src, rm.start())
        is_mcp = verb == "tool"
        sym_name = route if is_mcp else f"{verb}_{route}"
        f_sym = f"app:{rel}:{sym_name}:{line}"
        skel_lines.append(f"{rm.group('obj')}.{verb}({route!r}, ...) // line {line}")

        bundle.add("symbols", {
            "symbol_id": f_sym,
            "substrate": "app_service",
            "name": sym_name,
            "qualified_name": f"{rel}::{sym_name}",
            "kind": "mcp_tool" if is_mcp else "http_handler",
            "file": rel,
            "line_start": line,
            "line_end": line,
            "signature": rm.group(0).strip(),
            "visibility": "public",
            "is_unsafe": False,
        })

        auth_found = bool(re.search(r"\b(?:requireAuth|authenticate|authorize|authMiddleware|verifyJwt)\b", rest))
        if auth_found:
            auth_seq += 1
            bundle.add("authz_predicates", {
                "predicate_id": f"app:auth:{rel}:{auth_seq}",
                "symbol_id": f_sym,
                "predicate_kind": "express_middleware",
                "expression": rest.strip(),
                "enforcer": "middleware",
                "file": rel,
                "line": line,
            })

        if is_mcp:
            mcp_tools.append({"tool": route, "handler": sym_name, "file": rel, "line": line})
            bundle.add("entrypoints", {
                "entrypoint_id": f"app:mcp:{rel}:{route}:{line}",
                "symbol_id": f_sym,
                "substrate": "app_service",
                "kind": "mcp_tool",
                "protocol": "mcp",
                "route_or_selector": route,
                "file": rel,
                "line": line,
                "visibility": "public",
                "auth_required": auth_found,
            })
        else:
            routes.append({"method": verb.upper(), "path": route, "handler": sym_name, "file": rel, "line": line})
            bundle.add("entrypoints", {
                "entrypoint_id": f"app:ep:{rel}:{sym_name}:{line}",
                "symbol_id": f_sym,
                "substrate": "app_service",
                "kind": "http_route",
                "protocol": "http",
                "route_or_selector": f"{verb.upper()} {route}",
                "file": rel,
                "line": line,
                "visibility": "public",
                "auth_required": auth_found,
            })

        window = src[rm.end() : min(len(src), rm.end() + 1000)]
        for pm in _TS_PRISMA_RE.finditer(window):
            mut_seq += 1
            bundle.add("state_mutations", {
                "mutation_id": f"app:mut:{rel}:{mut_seq}",
                "symbol_id": f_sym,
                "target_resource": pm.group(1),
                "slot_or_table": pm.group(1),
                "mutation_kind": f"prisma_{pm.group(2)}",
                "file": rel,
                "line": line + window.count("\n", 0, pm.start()),
            })
        for sqm in _SQL_WRITE_RE.finditer(window):
            mut_seq += 1
            verb_sql = sqm.group(1).upper().split()[0]
            bundle.add("state_mutations", {
                "mutation_id": f"app:mut:{rel}:{mut_seq}",
                "symbol_id": f_sym,
                "target_resource": sqm.group(2),
                "slot_or_table": sqm.group(2),
                "mutation_kind": f"sql_{verb_sql.lower()}",
                "file": rel,
                "line": line + window.count("\n", 0, sqm.start()),
            })

    return {
        "path": rel,
        "language": "typescript" if rel.endswith((".ts", ".tsx")) else "javascript",
        "functions": len(routes) + len(mcp_tools),
        "routes": routes,
        "mcpTools": mcp_tools,
        "skeleton": "\n".join(skel_lines),
    }


def _extract_sql_file(rel: str, src: str, bundle: FactBundle) -> dict[str, Any]:
    rls_count = 0
    for pm in _PG_RLS_POLICY_RE.finditer(src):
        rls_count += 1
        policy = pm.group(1)
        table = pm.group(2)
        expr = " ".join(pm.group(3).split())
        line = _line_of(src, pm.start())
        p_sym = f"app:{rel}:rls:{table}.{policy}:{line}"
        bundle.add("symbols", {
            "symbol_id": p_sym,
            "substrate": "app_service",
            "name": policy,
            "qualified_name": f"{table}::{policy}",
            "kind": "postgres_rls_policy",
            "file": rel,
            "line_start": line,
            "line_end": _line_of(src, pm.end()),
            "signature": f"CREATE POLICY {policy} ON {table}",
            "visibility": "public",
            "is_unsafe": False,
        })
        bundle.add("authz_predicates", {
            "predicate_id": f"app:rls:{rel}:{rls_count}",
            "symbol_id": p_sym,
            "predicate_kind": "postgres_rls",
            "expression": expr,
            "enforcer": f"postgresql_rls:{table}",
            "file": rel,
            "line": line,
        })
    return {
        "path": rel,
        "language": "sql",
        "functions": rls_count,
        "routes": [],
        "mcpTools": [],
        "skeleton": "",
    }


def _python_config_literals(
    repo: Path, scope: Mapping[str, Any] | None = None
) -> dict[str, str]:
    """``app.config["KEY"] = "literal"`` across the repo.

    The key a token is checked with is set in ``config.py`` and read in a model,
    so one file at a time never sees that it is a six-letter constant.
    """
    out: dict[str, str] = {}
    for path in _iter_app_files(repo, scope):
        if path.suffix.lower() != ".py":
            continue
        try:
            out.update(config_literals(
                ast.parse(path.read_text(encoding="utf-8", errors="replace"))))
        except (OSError, SyntaxError, ValueError):
            continue
    return out


def extract_app_skeleton(
    repo: Path, scope: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Build body-less ``skeleton.json`` for ``app_service`` sources in *repo*."""
    repo = Path(repo)
    bundle = FactBundle()
    files: list[dict[str, Any]] = []
    for path in _iter_app_files(repo, scope):
        rel = path.relative_to(repo).as_posix()
        try:
            src = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        ext = path.suffix.lower()
        if ext == ".py":
            files.append(_extract_python_file(rel, src, bundle))
        elif ext == ".java":
            files.append(_extract_java_file(rel, src, bundle))
        elif ext in (".ts", ".tsx", ".js", ".jsx", ".mjs"):
            files.append(_extract_ts_file(rel, src, bundle))
        elif ext == ".sql":
            files.append(_extract_sql_file(rel, src, bundle))
    return {
        "substrate": "app_service",
        "files": files,
        "totalFiles": len(files),
    }


def extract_app_facts(
    repo: Path, scope: Mapping[str, Any] | None = None
) -> FactBundle:
    """Extract ``basanos.facts-v1`` tables from Python/Java/TS/SQL sources in *repo*."""
    repo = Path(repo)
    bundle = FactBundle()
    config = _python_config_literals(repo, scope)
    for path in _iter_app_files(repo, scope):
        rel = path.relative_to(repo).as_posix()
        try:
            src = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        ext = path.suffix.lower()
        if ext == ".py":
            _extract_python_file(rel, src, bundle, config)
        elif ext == ".java":
            _extract_java_file(rel, src, bundle)
        elif ext in (".ts", ".tsx", ".js", ".jsx", ".mjs"):
            _extract_ts_file(rel, src, bundle)
        elif ext == ".sql":
            _extract_sql_file(rel, src, bundle)
    bundle.validate()
    return bundle
