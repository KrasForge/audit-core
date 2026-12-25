"""Call-Reachable CVE Triage (BASANOS-229).

Joins:
1. ``dependencies.parquet`` (or ``FactBundle.rows("dependencies")``),
2. ``Noesis`` ``d005_software_security`` advisories (OSV / NVD / CISA KEV), and
3. ``call_edges.parquet`` (plus ``entrypoints`` & ``symbols``)

to separate **reachable vulnerable library calls** (promoted to ``p4`` briefing
leads) from dead transitive dependencies (downgraded to ``unreachable_dep``).
"""

from __future__ import annotations

import json
import re
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text
from audit_core.facts.parquet_io import read_parquet
from audit_core.facts.schema import FactBundle

STATUS_REACHABLE_LEAD = "reachable_lead"
STATUS_UNREACHABLE_DEP = "unreachable_dep"

_SEMVER_RE = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_CONSTRAINT_RE = re.compile(r"^(<=|>=|<|>|==|=)?\s*(.+)$")


@dataclass(frozen=True, slots=True)
class SecurityAdvisory:
    """Normalized ``Noesis`` ``d005_software_security`` advisory record (OSV/NVD/KEV)."""

    advisory_id: str
    cve: str
    package: str
    ecosystem: str
    affected_range: str
    vulnerable_symbols: tuple[str, ...]
    severity: str = "high"
    kev: bool = False
    summary: str = ""


def _parse_version(raw: str) -> tuple[int, int, int] | None:
    m = _SEMVER_RE.search(raw.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))


def version_matches_range(version: str, affected_range: str | Sequence[str]) -> bool:
    """Return True if *version* falls within *affected_range* (semver constraints or explicit list)."""
    if isinstance(affected_range, (list, tuple, set)):
        return any(version_matches_range(version, str(item)) for item in affected_range)

    spec = str(affected_range or "").strip()
    if not spec or spec == "*":
        return True

    ver_t = _parse_version(version)
    if ver_t is None:
        return version.strip() == spec

    # Support comma-separated AND clauses (e.g. ">=1.0.0, <1.4.2")
    clauses = [c.strip() for c in spec.split(",") if c.strip()]
    for clause in clauses:
        m = _CONSTRAINT_RE.match(clause)
        if not m:
            continue
        op = m.group(1) or "=="
        bound = _parse_version(m.group(2))
        if bound is None:
            if version.strip() != m.group(2).strip():
                return False
            continue
        if op in ("==", "=") and ver_t != bound:
            return False
        if op == "<" and not (ver_t < bound):
            return False
        if op == "<=" and not (ver_t <= bound):
            return False
        if op == ">" and not (ver_t > bound):
            return False
        if op == ">=" and not (ver_t >= bound):
            return False
    return True


def _coerce_advisory(raw: SecurityAdvisory | Mapping[str, Any]) -> SecurityAdvisory:
    if isinstance(raw, SecurityAdvisory):
        return raw
    raw_syms = raw.get("vulnerableSymbols") or raw.get("vulnerable_symbols") or raw.get("symbols") or ()
    syms: tuple[str, ...]
    if isinstance(raw_syms, str):
        syms = (raw_syms,)
    else:
        syms = tuple(str(s).strip() for s in raw_syms if str(s).strip())
    return SecurityAdvisory(
        advisory_id=str(raw.get("advisoryId") or raw.get("advisory_id") or raw.get("id") or ""),
        cve=str(raw.get("cve") or raw.get("cveId") or ""),
        package=str(raw.get("package") or raw.get("name") or "").strip(),
        ecosystem=str(raw.get("ecosystem") or "").strip().lower(),
        affected_range=str(
            raw.get("affectedRange") or raw.get("affected_range") or raw.get("affected_versions") or "*"
        ),
        vulnerable_symbols=syms,
        severity=str(raw.get("severity") or "high").lower(),
        kev=bool(raw.get("kev", False)),
        summary=str(raw.get("summary") or ""),
    )


def _symbol_matches_vulnerable(callee: str, package: str, vuln_symbol: str) -> bool:
    """Return True if *callee* (symbol name or qualified call) invokes *vuln_symbol* of *package*."""
    c = callee.strip().lower()
    v = vuln_symbol.strip().lower()
    pkg = package.strip().lower()
    pkg_under = pkg.replace("-", "_")
    if not c or not v:
        return False
    if c == v:
        return True
    if c.endswith(f"::{v}") or c.endswith(f".{v}") or c.endswith(f"/{v}"):
        return True
    # Qualified match such as `vuln_crate::parse_packet` when vuln_symbol is `parse_packet`
    if (pkg in c or pkg_under in c) and (v in c):
        return True
    return False


def _compute_reachable_calls(
    symbols: Sequence[Mapping[str, Any]],
    entrypoints: Sequence[Mapping[str, Any]],
    call_edges: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, list[str]], list[tuple[str, str, dict[str, Any]]]]:
    """BFS from entrypoints (or root callers) returning shortest symbol call paths & reachable edges."""
    sym_by_id = {str(s["symbol_id"]): s for s in symbols if s.get("symbol_id")}
    adj: dict[str, list[dict[str, Any]]] = {}
    in_degree: dict[str, int] = {}

    for edge in call_edges:
        caller = str(edge.get("caller_symbol_id") or "")
        callee_id = str(edge.get("callee_symbol_id") or "")
        if caller:
            adj.setdefault(caller, []).append(dict(edge))
            in_degree.setdefault(caller, 0)
        if callee_id:
            in_degree[callee_id] = in_degree.get(callee_id, 0) + 1

    roots: list[str] = []
    for ep in entrypoints:
        sid = str(ep.get("symbol_id") or "")
        if sid and sid not in roots:
            roots.append(sid)
    if not roots:
        # Fall back to public symbols, then root callers with in-degree 0
        for s in symbols:
            if str(s.get("visibility") or "") in ("public", "external") and s["symbol_id"] not in roots:
                roots.append(str(s["symbol_id"]))
    if not roots:
        roots = sorted(sid for sid, deg in in_degree.items() if deg == 0)

    def _label(sid: str) -> str:
        s = sym_by_id.get(sid)
        return str(s.get("qualified_name") or s.get("name") or sid) if s else sid

    paths: dict[str, list[str]] = {}
    queue: deque[str] = deque()
    for root in roots:
        paths[root] = [_label(root)]
        queue.append(root)

    reachable_edges: list[tuple[str, str, dict[str, Any]]] = []
    while queue:
        cur = queue.popleft()
        cur_path = paths[cur]
        for edge in adj.get(cur, ()):
            callee_id = str(edge.get("callee_symbol_id") or "")
            callee_name = str(edge.get("callee_name") or "")
            reachable_edges.append((cur, callee_name or _label(callee_id), edge))
            if callee_id and callee_id not in paths:
                paths[callee_id] = [*cur_path, _label(callee_id)]
                queue.append(callee_id)

    return paths, reachable_edges


def run_call_reachable_cve_triage(
    bundle: FactBundle,
    advisories: Sequence[SecurityAdvisory | Mapping[str, Any]],
    *,
    output_dir: Path | None = None,
    dependencies_parquet: Path | None = None,
    call_edges_parquet: Path | None = None,
) -> dict[str, Any]:
    """Join ``dependencies.parquet`` + ``Noesis`` ``d005`` advisories + ``call_edges.parquet``.

    - Vulnerable dependency whose vulnerable function is unreachable from
      entrypoints downgrades to ``unreachable_dep``.
    - Vulnerable dependency with a concrete reachable call path promotes to
      ``reachable_lead`` in ``p4BriefingLeads``.
    """
    if dependencies_parquet is not None and Path(dependencies_parquet).is_file():
        _, deps = read_parquet(Path(dependencies_parquet))
    else:
        deps = bundle.rows("dependencies")

    if call_edges_parquet is not None and Path(call_edges_parquet).is_file():
        _, call_edges = read_parquet(Path(call_edges_parquet))
    else:
        call_edges = bundle.rows("call_edges")

    symbols = bundle.rows("symbols")
    entrypoints = bundle.rows("entrypoints")
    sym_by_id = {str(s["symbol_id"]): s for s in symbols if s.get("symbol_id")}

    paths, reachable_edges = _compute_reachable_calls(symbols, entrypoints, call_edges)
    parsed_advisories = [_coerce_advisory(a) for a in advisories]

    records: list[dict[str, Any]] = []
    p4_leads: list[dict[str, Any]] = []
    downgraded: list[dict[str, Any]] = []

    for dep in deps:
        dep_name = str(dep.get("name") or "").strip()
        dep_ver = str(dep.get("version") or "").strip()
        dep_eco = str(dep.get("ecosystem") or "").strip().lower()
        if not dep_name:
            continue

        for adv in parsed_advisories:
            if adv.package.lower() != dep_name.lower():
                continue
            if adv.ecosystem and dep_eco and adv.ecosystem != dep_eco:
                continue
            if not version_matches_range(dep_ver, adv.affected_range):
                continue

            # Check reachability of any vulnerable symbol along reachable call edges
            matched_call_path: list[str] = []
            matched_symbol = ""
            matched_file = ""
            matched_line = 0

            for caller_id, callee_label, edge in reachable_edges:
                callee_id = str(edge.get("callee_symbol_id") or "")
                callee_sym = sym_by_id.get(callee_id, {})
                candidates = [
                    callee_label,
                    str(edge.get("callee_name") or ""),
                    str(callee_sym.get("name") or ""),
                    str(callee_sym.get("qualified_name") or ""),
                ]
                for vsym in adv.vulnerable_symbols:
                    if any(_symbol_matches_vulnerable(c, adv.package, vsym) for c in candidates):
                        base_path = list(paths.get(caller_id, [caller_id]))
                        if not base_path or base_path[-1] != callee_label:
                            base_path.append(callee_label)
                        matched_call_path = base_path
                        matched_symbol = vsym
                        matched_file = str(edge.get("file") or "")
                        matched_line = int(edge.get("line") or 0)
                        break
                if matched_call_path:
                    break

            if matched_call_path:
                rec: dict[str, Any] = {
                    "advisoryId": adv.advisory_id,
                    "cve": adv.cve,
                    "package": dep_name,
                    "version": dep_ver,
                    "ecosystem": dep_eco,
                    "lockfile": str(dep.get("lockfile") or ""),
                    "status": STATUS_REACHABLE_LEAD,
                    "reachable": True,
                    "promotedToP4": True,
                    "originalSeverity": adv.severity,
                    "effectiveSeverity": "critical" if adv.kev else adv.severity,
                    "kev": adv.kev,
                    "vulnerableSymbol": matched_symbol,
                    "callPath": matched_call_path,
                    "callSiteFile": matched_file,
                    "callSiteLine": matched_line,
                    "summary": adv.summary,
                    "source": "noesis:d005_software_security",
                }
                records.append(rec)
                p4_leads.append(rec)
            else:
                rec = {
                    "advisoryId": adv.advisory_id,
                    "cve": adv.cve,
                    "package": dep_name,
                    "version": dep_ver,
                    "ecosystem": dep_eco,
                    "lockfile": str(dep.get("lockfile") or ""),
                    "status": STATUS_UNREACHABLE_DEP,
                    "reachable": False,
                    "promotedToP4": False,
                    "originalSeverity": adv.severity,
                    "effectiveSeverity": "informational",
                    "kev": adv.kev,
                    "vulnerableSymbols": list(adv.vulnerable_symbols),
                    "callPath": [],
                    "summary": adv.summary,
                    "downgradeReason": (
                        f"no call path from entrypoints to vulnerable symbol(s) "
                        f"{list(adv.vulnerable_symbols)} of {dep_name}@{dep_ver}"
                    ),
                    "source": "noesis:d005_software_security",
                }
                records.append(rec)
                downgraded.append(rec)

    payload: dict[str, Any] = {
        "schema": "basanos.p3-cve-triage/v1",
        "dependenciesEvaluated": len(deps),
        "advisoriesEvaluated": len(parsed_advisories),
        "matchedCount": len(records),
        "reachableLeadCount": len(p4_leads),
        "unreachableDepCount": len(downgraded),
        "records": records,
        "p4BriefingLeads": p4_leads,
        "downgradedDeps": downgraded,
    }

    if output_dir is not None:
        p3_dir = Path(output_dir) / "p3_automated_triage"
        p3_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p3_dir / "known-exploits.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )

    return payload
