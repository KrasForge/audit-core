"""Multi-language ``p1`` ``fork-delta`` ranking (BASANOS-223).

Compares a multi-language repository against a git ``base_ref`` OR an upstream
``base_dir`` / vendor tarball tree across Rust, C/C++, Python, Java, TS/JS, Go,
Solidity, Vyper, and infra manifests.

Ranks modified files (tier 1) and their direct 1-hop callers (tier 2) strictly
at the top of ``attack-surface.json`` so ``p3``/``p4`` focus on custom fork
modifications and their immediate callers first.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core.facts.schema import FactBundle
from audit_core.substrates.scoping import is_excluded_path

_CODE_EXTS = frozenset({
    ".sol", ".vy", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp", ".go",
    ".py", ".java", ".kt", ".ts", ".tsx", ".js", ".jsx", ".mjs",
    ".yaml", ".yml", ".tf", ".rego",
})

_DEF_RE = re.compile(
    r"\b(?:fn|def|function|func)\s+([A-Za-z_]\w*)\s*\("
    r"|(?:public|private|protected)\s+[\w<>]+\s+([A-Za-z_]\w*)\s*\("
)


def _file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _list_repo_code_files(root: Path) -> list[str]:
    root = Path(root)
    files: list[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if p.suffix.lower() not in _CODE_EXTS and not p.name.startswith("Dockerfile"):
            continue
        rel = p.relative_to(root).as_posix()
        excluded, _ = is_excluded_path(rel)
        if not excluded:
            files.append(rel)
    return files


def _modified_via_git(repo: Path, base_ref: str) -> list[str]:
    proc = subprocess.run(
        ["git", "diff", "--name-only", base_ref, "HEAD"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    out: list[str] = []
    for ln in proc.stdout.splitlines():
        rel = ln.strip()
        if not rel:
            continue
        excluded, _ = is_excluded_path(rel)
        if not excluded and (repo / rel).is_file():
            out.append(rel)
    return sorted(set(out))


def _modified_via_base_dir(repo: Path, base_dir: Path) -> list[str]:
    repo = Path(repo)
    base_dir = Path(base_dir)
    modified: list[str] = []
    for rel in _list_repo_code_files(repo):
        cur = repo / rel
        orig = base_dir / rel
        if not orig.is_file() or _file_hash(cur) != _file_hash(orig):
            modified.append(rel)
    return sorted(modified)


def _find_1hop_callers(
    repo: Path,
    all_files: list[str],
    modified_files: set[str],
    fact_bundle: FactBundle | None,
) -> tuple[list[str], dict[str, list[str]]]:
    """Find files containing 1-hop callers of symbols defined in *modified_files*."""
    caller_map: dict[str, set[str]] = {}

    # 1. Use basanos.facts-v1 call_edges when available
    if fact_bundle is not None:
        sym_by_id = {s["symbol_id"]: s for s in fact_bundle.rows("symbols")}
        mod_sym_ids = {
            s["symbol_id"] for s in sym_by_id.values() if s["file"] in modified_files
        }
        mod_sym_names = {
            s["name"] for s in sym_by_id.values() if s["file"] in modified_files and len(s["name"]) >= 3
        }
        for edge in fact_bundle.rows("call_edges"):
            caller_sym = sym_by_id.get(edge["caller_symbol_id"])
            if caller_sym is None:
                continue
            caller_file = caller_sym["file"]
            if caller_file in modified_files:
                continue
            callee_id = edge["callee_symbol_id"]
            callee_name = edge["callee_name"]
            if callee_id in mod_sym_ids or callee_name in mod_sym_names:
                caller_map.setdefault(caller_file, set()).add(callee_name or callee_id)

    # 2. Lightweight lexical 1-hop fallback across all languages (catches cross-file calls)
    exported_names: dict[str, str] = {}
    for mrel in modified_files:
        p = repo / mrel
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for dm in _DEF_RE.finditer(text):
            name = dm.group(1) or dm.group(2) or ""
            if len(name) >= 3 and name not in ("main", "new", "get", "set", "run", "init"):
                exported_names[name] = mrel

    if exported_names:
        call_pat = re.compile(
            r"\b(" + "|".join(re.escape(n) for n in sorted(exported_names)) + r")\s*\("
        )
        for rel in all_files:
            if rel in modified_files:
                continue
            p = repo / rel
            if not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for hit in call_pat.finditer(text):
                caller_map.setdefault(rel, set()).add(hit.group(1))

    direct_callers = sorted(caller_map.keys())
    return direct_callers, {k: sorted(v) for k, v in sorted(caller_map.items())}


def run_multi_language_fork_delta(
    repo: Path,
    *,
    base_ref: str = "",
    base_dir: Path | None = None,
    modified_files: list[str] | None = None,
    fact_bundle: FactBundle | None = None,
    attack_surface: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Rank modified files and their 1-hop callers at the top of ``attack-surface.json``."""
    repo = Path(repo)
    all_files = _list_repo_code_files(repo)

    if modified_files is not None:
        mod_list = sorted(set(modified_files))
    elif base_dir is not None:
        mod_list = _modified_via_base_dir(repo, base_dir)
    elif base_ref:
        mod_list = _modified_via_git(repo, base_ref)
    else:
        mod_list = []

    mod_set = set(mod_list)
    direct_callers, caller_reasons = _find_1hop_callers(repo, all_files, mod_set, fact_bundle)
    caller_set = set(direct_callers)
    unchanged = [f for f in all_files if f not in mod_set and f not in caller_set]

    ranked_files: list[dict[str, Any]] = []
    for f in mod_list:
        ranked_files.append({
            "file": f,
            "tier": "modified",
            "priorityScore": 100,
            "reason": "modified relative to fork baseline",
        })
    for f in direct_callers:
        ranked_files.append({
            "file": f,
            "tier": "direct_caller_1hop",
            "priorityScore": 70,
            "calledModifiedSymbols": caller_reasons.get(f, []),
            "reason": f"1-hop caller of modified symbol(s): {', '.join(caller_reasons.get(f, []))}",
        })
    for f in unchanged:
        ranked_files.append({
            "file": f,
            "tier": "unchanged",
            "priorityScore": 10,
            "reason": "unchanged from fork baseline",
        })

    # Merge into attack-surface.json if provided, re-ranking entrypoints too
    surface_out: dict[str, Any] = dict(attack_surface) if isinstance(attack_surface, Mapping) else {}
    existing_eps = list(surface_out.get("entrypoints") or [])
    if existing_eps:
        def _ep_key(ep: Mapping[str, Any]) -> tuple[int, str, int]:
            ef = str(ep.get("file") or "")
            rank = 0 if ef in mod_set else (1 if ef in caller_set else 2)
            return (rank, ef, int(ep.get("line") or 0))
        existing_eps.sort(key=_ep_key)
        surface_out["entrypoints"] = existing_eps

    surface_out["forkDelta"] = {
        "modifiedFiles": mod_list,
        "directCallers": direct_callers,
        "totalFiles": len(all_files),
        "modifiedCount": len(mod_list),
        "directCallerCount": len(direct_callers),
    }
    surface_out["rankedFiles"] = ranked_files
    return surface_out
