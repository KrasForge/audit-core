"""Typed-model (Jev) answers for dependency bug families: row 1.11. (#3857)

Two questions, both per call site and one request per file:

1. "is this import / interface really the <dependency> integration, not a
   same-named local interface?" — the #2821 case, where a generic ``IPool``
   made a dependency-free contract look like an Aave integrator;
2. "is the guard for hazard H present at this call site?" — every matched
   dependency used to receive its whole fixed hazard list whether or not the
   code guards against it.

Both are ranking signals. A hazard whose guard is observed is kept with its
probability and marked ``guardObserved``, never dropped. The one removal is a
source-detected file the identity answer is sure is NOT the integration, and a
dependency left with no such file and no scope.json entry: that is the #2821
false dependency, not a hazard. The fixed-list answer is kept as
``heuristicValue`` in every case. Callers invoke this only when the model is
available, so a keyless artefact is unchanged.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.jev import JevSession, Noul
from audit_core.models import Dependency
from audit_core.phases.p1_fingerprinting import jev_p1


def _identity_q(dep: str, evidence: str) -> Noul:
    return Noul(
        f"Is the `{evidence}` this file uses really the {dep} integration, rather than a "
        f"same-named local interface, a mock, or an import the code never calls?")


def _guard_q(hazard: str, guard: str) -> Noul:
    return Noul(
        f"Is the guard for this hazard present at the call site: {hazard}"
        + (f" (required guard: {guard})" if guard else "")
        + "? Judge from the function bodies, including checks in helpers they call.")


def _evidence(pattern: re.Pattern, text: str) -> str:
    m = pattern.search(text)
    return m.group(0) if m else ""


def apply_dependencies(js: JevSession, repo: Path, texts: dict[str, str],
                       deps: list[Dependency], scope_names: set[str]) -> list[Dependency]:
    """Row 1.11 over the fixed-list dependencies. Imperative shell."""
    from audit_core.phases.p1_fingerprinting.dependency_scan import _DEP_DEFS

    defs = {d.name: d for d in _DEP_DEFS}
    items: list[tuple[str, dict, dict, list[tuple[str, str, str]]]] = []
    for rel in sorted(texts):
        qs: dict = {}
        keys: list[tuple[str, str, str]] = []  # (dep, kind, family)
        for dep in deps:
            dd = defs.get(dep.name)
            if dd is None or rel not in dep.files:
                continue
            ev = _evidence(dd.pattern, texts[rel])
            if ev:
                qs[f"{dep.name}::identity"] = _identity_q(dep.name, ev)
                keys.append((dep.name, "identity", ""))
            for fam in dep.bugFamilies:
                qs[f"{dep.name}::{fam}"] = _guard_q(fam, "")
                keys.append((dep.name, "guard", fam))
        if not qs:
            continue
        st = jev_p1.file_state(repo, rel)
        if "skippedReason" not in st:
            items.append((rel, st, qs, keys))
    results = js.ask_many([(st, qs) for _r, st, qs, _k in items], consumers=[
        jev_p1.consumer("fingerprint.json", f"dependencies[{rel}]") for rel, *_ in items])
    by_name = {d.name: d for d in deps}
    dropped_files: dict[str, list[str]] = {}
    for (rel, _st, _qs, keys), res in zip(items, results, strict=True):
        for dep_name, kind, fam in keys:
            dep = by_name[dep_name]
            ans = res.get(f"{dep_name}::identity" if kind == "identity" else f"{dep_name}::{fam}")
            if ans is None:
                continue
            p = float(ans.value)
            if kind == "identity":
                keep = p > jev_p1.DEP_IDENTITY_TAU
                dep.jev.setdefault("identity", {})[rel] = jev_p1.stamp(
                    ans, value=keep, heuristicValue=True)
                if not keep:
                    dropped_files.setdefault(dep_name, []).append(rel)
            else:
                row = dep.jev.setdefault("bugFamilies", {}).setdefault(
                    fam, {"heuristicValue": "applies", "files": {}})
                row["files"][rel] = jev_p1.stamp(
                    ans, guardObserved=p >= jev_p1.GUARD_OBSERVED_TAU)
    out: list[Dependency] = []
    for dep in deps:
        gone = dropped_files.get(dep.name, [])
        if gone:
            dep.jev["files"] = {"heuristicValue": list(dep.files)}
            dep.files = [f for f in dep.files if f not in gone]
            dep.jev["files"]["value"] = list(dep.files)
            if not dep.files and dep.name not in scope_names:
                continue  # the #2821 false dependency: no file really uses it
        fams = dep.jev.get("bugFamilies") or {}
        for fam, row in fams.items():
            row["guardObserved"] = bool(row["files"]) and all(
                r["guardObserved"] for r in row["files"].values())
        if fams:
            # Rank, never drop: a family whose guard is observed everywhere it
            # was asked sorts after the ones still unguarded.
            dep.jev["bugFamiliesOrder"] = {"heuristicValue": list(dep.bugFamilies)}
            dep.bugFamilies = sorted(
                dep.bugFamilies,
                key=lambda f: bool((fams.get(f) or {}).get("guardObserved")))
        out.append(dep)
    return out


def apply_hazards(js: JevSession, repo: Path, rows: list[dict]) -> list[dict]:
    """Row 1.11 over integration-hazard rows (plain dicts). Imperative shell.

    Each row gets both probabilities, their decision ids and ``guardObserved``
    under ``jev``; the regex ``guardFound`` stays as it was and is the
    ``heuristicValue``. No row is removed.
    """
    from audit_core.jev_state import function_body

    by_file: dict[str, list[int]] = {}
    for i, r in enumerate(rows):
        by_file.setdefault(str(r.get("file") or ""), []).append(i)
    items: list[tuple[list[int], dict, dict]] = []
    for rel, idxs in sorted(by_file.items()):
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            continue
        st = jev_p1.file_state(repo, rel)
        if "skippedReason" in st:
            continue
        sites: dict[str, str] = {}
        qs: dict = {}
        for i in idxs:
            r = rows[i]
            fn = function_body(text, int(r.get("line") or 0))
            if fn is not None:
                sites[f"h{i}"] = fn["source"]
            qs[f"h{i}.identity"] = Noul(
                f"Is the interface or import this call goes through really the "
                f"{r.get('protocol')} {r.get('version')} integration, not a same-named "
                f"local interface?")
            qs[f"h{i}.guard"] = _guard_q(str(r.get("hazard") or ""),
                                         str(r.get("requiredGuard") or ""))
        st["callSites"] = sites
        items.append((idxs, st, qs))
    results = js.ask_many([(st, qs) for _i, st, qs in items], consumers=[
        jev_p1.consumer("integration-hazards.json", "integrationHazards") for _ in items])
    for (idxs, _st, _qs), res in zip(items, results, strict=True):
        for i in idxs:
            ident, guard = res.get(f"h{i}.identity"), res.get(f"h{i}.guard")
            ann: dict = {}
            if ident is not None:
                ann["identity"] = jev_p1.stamp(ident)
            if guard is not None:
                ann["guard"] = jev_p1.stamp(guard, heuristicValue=bool(rows[i].get("guardFound")))
                ann["guardObserved"] = float(guard.value) >= jev_p1.GUARD_OBSERVED_TAU
            if ann:
                rows[i]["jev"] = ann
    return rows
