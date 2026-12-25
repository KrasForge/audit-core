"""Surgical read-only CPG lenses: ``cpg_slice`` & ``guard_chain_inspect`` (BASANOS-221).

- ``cpg_slice``: backward or forward interprocedural slice around ``(file, line, symbol)``
  over ``basanos.facts-v1`` (traversing ``call_edges`` & ``dataflow_edges``).
- ``guard_chain_inspect``: resolves implicit pre-execution guards on an entrypoint
  (Solidity modifiers, Spring ``@PreAuthorize``/``@Secured``, FastAPI ``Depends``,
  Axum middleware, PostgreSQL RLS policies linked via mutated tables, and
  K8s/Kyverno/OPA admission policies).
- Every extracted target code snippet or guard expression is sanitized and
  wrapped in ``<untrusted_target_code sha256="...">`` (``BASANOS-INV-03``).
"""

from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Any, Literal

from audit_core.agent_tools.envelope import strip_control_chars, wrap_untrusted_code
from audit_core.facts.schema import FactBundle


def _read_snippet(repo: Path | None, rel_file: str, line_start: int, line_end: int) -> str:
    if repo is None or not rel_file:
        return ""
    path = Path(repo) / rel_file
    if not path.is_file():
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    lo = max(0, line_start - 1)
    hi = min(len(lines), max(line_end, line_start) + 1)
    return "\n".join(lines[lo:hi])


def _resolve_seed_symbols(
    bundle: FactBundle,
    *,
    symbol: str = "",
    file: str = "",
    line: int | None = None,
) -> list[dict[str, Any]]:
    symbols = bundle.rows("symbols")
    matches: list[dict[str, Any]] = []
    for sym in symbols:
        if symbol:
            if (
                sym["symbol_id"] == symbol
                or sym["name"] == symbol
                or sym["qualified_name"] == symbol
                or sym["qualified_name"].endswith(f".{symbol}")
                or sym["qualified_name"].endswith(f"::{symbol}")
            ):
                if not file or sym["file"] == file:
                    matches.append(sym)
        elif file:
            if sym["file"] != file:
                continue
            if line is None:
                matches.append(sym)
            elif sym["line_start"] <= line <= max(sym["line_end"], sym["line_start"]):
                matches.append(sym)
    return matches


def cpg_slice(
    bundle: FactBundle,
    *,
    file: str = "",
    line: int | None = None,
    symbol: str = "",
    direction: Literal["backward", "forward"] = "backward",
    max_hops: int = 3,
    repo: Path | None = None,
) -> dict[str, Any]:
    """Compute a backward or forward interprocedural slice over ``basanos.facts-v1``.

    Returns ranked hops, involved symbols, mutations, authz predicates,
    external sinks, and ``BASANOS-INV-03`` fenced target snippets.
    """
    if direction not in ("backward", "forward"):
        raise ValueError(f"direction must be 'backward' or 'forward', got {direction!r}")

    sym_by_id = {s["symbol_id"]: s for s in bundle.rows("symbols")}
    seeds = _resolve_seed_symbols(bundle, symbol=symbol, file=file, line=line)
    if not seeds:
        return {
            "tool": "cpg_slice",
            "direction": direction,
            "seeds": [],
            "hops": [],
            "symbols": [],
            "authzPredicates": [],
            "stateMutations": [],
            "externalSinks": [],
            "snippets": [],
        }

    # Build adjacency maps for both call_edges and dataflow_edges
    adj: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for edge in bundle.rows("call_edges"):
        caller = edge["caller_symbol_id"]
        callee = edge["callee_symbol_id"]
        if not caller or not callee:
            continue
        if direction == "forward":
            adj.setdefault(caller, []).append((callee, {"kind": "call", **edge}))
        else:
            adj.setdefault(callee, []).append((caller, {"kind": "call", **edge}))
    for edge in bundle.rows("dataflow_edges"):
        src = edge["src_symbol_id"]
        dst = edge["dst_symbol_id"]
        if not src or not dst:
            continue
        if direction == "forward":
            adj.setdefault(src, []).append((dst, {"kind": "dataflow", **edge}))
        else:
            adj.setdefault(dst, []).append((src, {"kind": "dataflow", **edge}))

    visited_hop: dict[str, int] = {}
    queue: deque[tuple[str, int]] = deque()
    for s in seeds:
        sid = s["symbol_id"]
        visited_hop[sid] = 0
        queue.append((sid, 0))

    traversed_edges: list[dict[str, Any]] = []
    while queue:
        cur, hop = queue.popleft()
        if hop >= max_hops:
            continue
        for nxt, edge_info in adj.get(cur, ()):
            traversed_edges.append({"hop": hop + 1, **edge_info})
            if nxt not in visited_hop:
                visited_hop[nxt] = hop + 1
                queue.append((nxt, hop + 1))

    included_ids = set(visited_hop.keys())
    ranked_symbols = sorted(
        (
            {
                "hop": visited_hop[sid],
                "symbolId": sid,
                "name": sym_by_id[sid]["name"],
                "qualifiedName": sym_by_id[sid]["qualified_name"],
                "file": sym_by_id[sid]["file"],
                "lineStart": sym_by_id[sid]["line_start"],
                "lineEnd": sym_by_id[sid]["line_end"],
                "signature": wrap_untrusted_code(
                    sym_by_id[sid]["signature"],
                    source=f"{sym_by_id[sid]['file']}:{sym_by_id[sid]['line_start']}",
                ),
            }
            for sid in included_ids
            if sid in sym_by_id
        ),
        key=lambda item: (item["hop"], item["file"], item["lineStart"]),
    )

    authz = [
        {
            **p,
            "expression": wrap_untrusted_code(p["expression"], source=f"{p['file']}:{p['line']}"),
        }
        for p in bundle.rows("authz_predicates")
        if p["symbol_id"] in included_ids
    ]
    mutations = [m for m in bundle.rows("state_mutations") if m["symbol_id"] in included_ids]
    sinks = [s for s in bundle.rows("external_sinks") if s["symbol_id"] in included_ids]

    snippets: list[dict[str, Any]] = []
    if repo is not None:
        for item in ranked_symbols:
            raw_snip = _read_snippet(repo, item["file"], item["lineStart"], item["lineEnd"])
            if raw_snip:
                snippets.append({
                    "symbolId": item["symbolId"],
                    "file": item["file"],
                    "lineStart": item["lineStart"],
                    "lineEnd": item["lineEnd"],
                    "code": wrap_untrusted_code(
                        raw_snip, source=f"{item['file']}:{item['lineStart']}-{item['lineEnd']}"
                    ),
                })

    return {
        "tool": "cpg_slice",
        "direction": direction,
        "maxHops": max_hops,
        "seeds": [s["symbol_id"] for s in seeds],
        "hops": traversed_edges,
        "symbols": ranked_symbols,
        "authzPredicates": authz,
        "stateMutations": mutations,
        "externalSinks": sinks,
        "snippets": snippets,
    }


def guard_chain_inspect(
    bundle: FactBundle,
    *,
    symbol: str = "",
    file: str = "",
    line: int | None = None,
    repo: Path | None = None,
) -> dict[str, Any]:
    """Resolve implicit pre-execution guard chains across substrates (BASANOS-221).

    Resolves:
    - Direct ``authz_predicates`` attached to the target symbol (Solidity
      modifiers, Spring ``@PreAuthorize``/``@Secured``, FastAPI ``Depends``,
      Express middleware, Axum layers).
    - Solidity modifier definitions (resolved from matching ``modifier`` symbols).
    - PostgreSQL RLS policies (``predicate_kind == "postgres_rls"``) governing
      tables mutated by the target symbol via ``state_mutations``.
    - Kubernetes/Kyverno/OPA admission policies for ``infra_policy`` targets.
    """
    seeds = _resolve_seed_symbols(bundle, symbol=symbol, file=file, line=line)
    seed_ids = {s["symbol_id"] for s in seeds}
    all_authz = bundle.rows("authz_predicates")
    all_mutations = bundle.rows("state_mutations")
    all_symbols = bundle.rows("symbols")

    # Map modifier names -> modifier symbol for Solidity modifier body resolution
    modifier_syms = {
        s["name"]: s for s in all_symbols if s["kind"] == "modifier"
    }

    direct_guards: list[dict[str, Any]] = []
    mutated_tables: set[str] = set()
    for m in all_mutations:
        if m["symbol_id"] in seed_ids and m.get("slot_or_table"):
            mutated_tables.add(m["slot_or_table"].lower())
            mutated_tables.add(m["target_resource"].lower())

    for pred in all_authz:
        if pred["symbol_id"] in seed_ids:
            entry: dict[str, Any] = {
                "layer": "entrypoint_guard",
                "predicateKind": pred["predicate_kind"],
                "enforcer": strip_control_chars(pred["enforcer"]),
                "file": pred["file"],
                "line": pred["line"],
                "expression": wrap_untrusted_code(
                    pred["expression"], source=f"{pred['file']}:{pred['line']}"
                ),
            }
            if pred["predicate_kind"] == "solidity_modifier":
                mod_name = pred["expression"].split("(", 1)[0].strip()
                mod_sym = modifier_syms.get(mod_name)
                if mod_sym is not None:
                    entry["modifierDefinition"] = {
                        "symbolId": mod_sym["symbol_id"],
                        "file": mod_sym["file"],
                        "lineStart": mod_sym["line_start"],
                        "lineEnd": mod_sym["line_end"],
                    }
                    if repo is not None:
                        snip = _read_snippet(repo, mod_sym["file"], mod_sym["line_start"], mod_sym["line_end"])
                        if snip:
                            entry["modifierCode"] = wrap_untrusted_code(
                                snip, source=f"{mod_sym['file']}:{mod_sym['line_start']}-{mod_sym['line_end']}"
                            )
            direct_guards.append(entry)

    # Implicit PostgreSQL RLS policies linked via mutated tables
    implicit_rls: list[dict[str, Any]] = []
    for pred in all_authz:
        if pred["predicate_kind"] != "postgres_rls":
            continue
        enforcer = pred["enforcer"]
        table_name = enforcer.split(":", 1)[-1].lower() if ":" in enforcer else ""
        if not mutated_tables or table_name in mutated_tables or any(
            table_name and table_name in mt for mt in mutated_tables
        ):
            implicit_rls.append({
                "layer": "database_rls",
                "predicateKind": "postgres_rls",
                "enforcer": strip_control_chars(enforcer),
                "table": table_name,
                "file": pred["file"],
                "line": pred["line"],
                "expression": wrap_untrusted_code(
                    pred["expression"], source=f"{pred['file']}:{pred['line']}"
                ),
            })

    # Implicit K8s/Kyverno/OPA admission guards when inspecting infra symbols
    admission_guards: list[dict[str, Any]] = []
    if any(s["substrate"] == "infra_policy" for s in seeds):
        for pred in all_authz:
            if pred["predicate_kind"] in ("kyverno_admission", "opa_rego"):
                admission_guards.append({
                    "layer": "admission_policy",
                    "predicateKind": pred["predicate_kind"],
                    "enforcer": strip_control_chars(pred["enforcer"]),
                    "file": pred["file"],
                    "line": pred["line"],
                    "expression": wrap_untrusted_code(
                        pred["expression"], source=f"{pred['file']}:{pred['line']}"
                    ),
                })

    chain = [*admission_guards, *direct_guards, *implicit_rls]
    return {
        "tool": "guard_chain_inspect",
        "seeds": [s["symbol_id"] for s in seeds],
        "guardChain": chain,
        "guardCount": len(chain),
        "hasImplicitRls": bool(implicit_rls),
        "hasModifiers": any(g["predicateKind"] == "solidity_modifier" for g in direct_guards),
        "hasSpringAuthz": any(g["predicateKind"].startswith("spring_") for g in direct_guards),
        "hasFastApiDepends": any(g["predicateKind"].startswith("fastapi_") for g in direct_guards),
    }
