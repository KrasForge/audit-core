"""
Phase 0.7 — SBOM & Lockfile Ingestion

Replaces the hand-typed dependency list with lockfile ingestion: parse the
lockfile(s), resolve remappings to learn what the compiler *actually* pulls in,
record pinned versions, and flag everything unpinned. Emits ``sbom.json``.

Offline-first: parses files already in the repo (package.json, lockfiles,
remappings.txt, foundry.toml, .gitmodules). External tools (npm ls, osv-scanner)
are optional; their absence degrades gracefully to the static parse.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    AdvisoryMatch,
    DependencyPin,
    Remapping,
    Sbom,
    UnpinnedDep,
)
from audit_core.runner import log

PHASE = "0.7"

# A small offline slice of the official solc known-bugs list, keyed by the
# exact compiler version. Cross-referenced when the pragma/foundry pin resolves.
# (Distilled from soljson bugs.json — high-impact entries only.)
_SOLC_KNOWN_BUGS: dict[str, list[str]] = {
    "0.8.13": ["Head-overflow bug in calldata tuple ABI-reencoding "
               "(fixed in 0.8.16)"],
    "0.8.14": ["ABI-reencoding of calldata head-overflow (fixed in 0.8.16)"],
    "0.8.15": ["ABI-reencoding calldata head-overflow; "
               "inline-assembly memory side-effect stripping (fixed 0.8.16)"],
    "0.8.20": ["PUSH0 emitted by default — breaks chains without the Shanghai "
               "opcode (set evmVersion=paris)"],
}


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── lockfile discovery ──────────────────────────────────────────────────────

_LOCKFILES = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "soldeer.lock",
    "bun.lockb",
)


def find_lockfiles(repo: Path) -> list[str]:
    found = [name for name in _LOCKFILES if (repo / name).is_file()]
    if (repo / ".gitmodules").is_file():
        found.append(".gitmodules")
    return found


# ── remapping resolution ────────────────────────────────────────────────────

def parse_remappings(repo: Path) -> list[Remapping]:
    """Read remappings.txt and foundry.toml remappings — prefix → concrete path."""
    entries: dict[str, str] = {}

    rt = repo / "remappings.txt"
    if rt.is_file():
        for line in rt.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            prefix, _, target = line.partition("=")
            entries[prefix.strip()] = target.strip()

    ft = repo / "foundry.toml"
    if ft.is_file():
        text = ft.read_text(errors="replace")
        m = re.search(r"remappings\s*=\s*\[(.*?)\]", text, re.DOTALL)
        if m:
            for raw in re.findall(r'["\']([^"\']+)["\']', m.group(1)):
                if "=" in raw:
                    prefix, _, target = raw.partition("=")
                    entries.setdefault(prefix.strip(), target.strip())

    remaps: list[Remapping] = []
    for prefix, target in sorted(entries.items()):
        remaps.append(Remapping(
            prefix=prefix,
            target=target,
            resolvesToSubmodule=target.startswith("lib/"),
        ))
    return remaps


# ── npm/js dependencies ─────────────────────────────────────────────────────

_RANGE_RE = re.compile(r"^[\^~]|[\*x]|\s-\s|\|\||>|<")


def parse_package_json(repo: Path) -> tuple[list[DependencyPin], list[UnpinnedDep]]:
    """Direct JS deps from package.json + range detection (unpinned)."""
    pkg = repo / "package.json"
    if not pkg.is_file():
        return [], []
    try:
        data = json.loads(pkg.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError):
        return [], []

    direct: list[DependencyPin] = []
    unpinned: list[UnpinnedDep] = []
    for section in ("dependencies", "devDependencies"):
        for name, spec in (data.get(section) or {}).items():
            spec = str(spec)
            direct.append(DependencyPin(
                name=name, version=spec, source="npm"))
            if _RANGE_RE.search(spec) or spec in ("latest", "*"):
                reason = "wildcard" if spec in ("*", "latest") else (
                    "tilde-range" if spec.startswith("~") else "caret-range")
                unpinned.append(UnpinnedDep(
                    name=name, declared=spec, reason=reason, source="npm"))
    return direct, unpinned


def _resolve_lock_versions(repo: Path, direct: list[DependencyPin]) -> None:
    """Best-effort: replace declared ranges with the locked exact version."""
    lock = repo / "package-lock.json"
    if not lock.is_file():
        return
    try:
        data = json.loads(lock.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError):
        return
    packages = data.get("packages", {}) or {}
    deps_map = data.get("dependencies", {}) or {}
    for pin in direct:
        node = packages.get(f"node_modules/{pin.name}")
        if node and node.get("version"):
            pin.version = node["version"]
            pin.integrity = node.get("integrity", "")
            pin.source = "npm-locked"
        elif pin.name in deps_map and deps_map[pin.name].get("version"):
            pin.version = deps_map[pin.name]["version"]
            pin.integrity = deps_map[pin.name].get("integrity", "")
            pin.source = "npm-locked"


# ── foundry submodules ──────────────────────────────────────────────────────

def parse_submodules(repo: Path) -> tuple[list[DependencyPin], list[UnpinnedDep]]:
    """Foundry lib/ pins from .gitmodules + git submodule status."""
    gm = repo / ".gitmodules"
    if not gm.is_file():
        return [], []

    # Parse .gitmodules for path + optional branch (branch => unpinned).
    text = gm.read_text(errors="replace")
    branches: dict[str, str] = {}
    paths: list[str] = []
    cur_path = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("path"):
            cur_path = line.partition("=")[2].strip()
            paths.append(cur_path)
        elif line.startswith("branch") and cur_path:
            branches[cur_path] = line.partition("=")[2].strip()

    # git submodule status gives the pinned commit SHA per path.
    shas: dict[str, str] = {}
    from audit_core.runner import run, which

    if which("git"):
        r = run(["git", "submodule", "status"], cwd=repo)
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                parts = line.strip().lstrip("-+U").split()
                if len(parts) >= 2:
                    shas[parts[1]] = parts[0]

    pins: list[DependencyPin] = []
    unpinned: list[UnpinnedDep] = []
    for path in paths:
        sha = shas.get(path, "")
        pins.append(DependencyPin(
            name=Path(path).name, version=sha, source="submodule",
            resolvedPath=path))
        if path in branches:
            unpinned.append(UnpinnedDep(
                name=Path(path).name, declared=branches[path],
                reason="branch-submodule", source="submodule"))
    return pins, unpinned


# ── compiler pin ────────────────────────────────────────────────────────────

def detect_compiler(repo: Path) -> tuple[str, bool]:
    """Resolve the pinned solc version from foundry.toml or pragmas.

    Returns (version, pinned). ``pinned`` is False when only a caret range
    (``^0.8.0``) is found — the build can float across patch releases.
    """
    ft = repo / "foundry.toml"
    if ft.is_file():
        m = re.search(r'solc(?:_version)?\s*=\s*["\']([^"\']+)["\']',
                      ft.read_text(errors="replace"))
        if m:
            v = m.group(1)
            return v, not v.startswith(("^", "~", ">", "<"))

    # Fall back to scanning pragmas across the source.
    exact: set[str] = set()
    ranged = False
    for d in ("src", "contracts", "solidity", "protocol"):
        src = repo / d
        if not src.is_dir():
            continue
        for f in src.rglob("*.sol"):
            try:
                text = f.read_text(errors="replace")
            except OSError:
                continue
            for m in re.finditer(r"pragma\s+solidity\s+([^;]+);", text):
                spec = m.group(1).strip()
                if spec.startswith("="):
                    exact.add(spec.lstrip("="))
                elif re.match(r"^\d", spec):
                    exact.add(spec)
                else:
                    ranged = True
    if len(exact) == 1 and not ranged:
        return next(iter(exact)), True
    if exact:
        return ", ".join(sorted(exact)), False
    return "", False


# ── orchestrator ────────────────────────────────────────────────────────────

def run_sbom(
    repo: Path,
    scope: dict | None = None,
    provenance: dict | None = None,
    *,
    output_dir: Path | None = None,
) -> Sbom:
    """Build sbom.json — pinned-version manifest + unpinned/advisory flags."""
    _log("starting SBOM / lockfile ingestion")
    sbom = Sbom()

    sbom.lockfiles = find_lockfiles(repo)
    if not sbom.lockfiles:
        sbom.unpinned.append(UnpinnedDep(
            name="(repository)", declared="",
            reason="no-lockfile", source="repo"))
        sbom.notes = ("No lockfile present — dependencies float and the build "
                      "is non-reproducible.")

    sbom.remappings = parse_remappings(repo)

    direct, npm_unpinned = parse_package_json(repo)
    _resolve_lock_versions(repo, direct)
    sbom.directDependencies = direct
    sbom.unpinned.extend(npm_unpinned)

    sub_pins, sub_unpinned = parse_submodules(repo)
    sbom.submodules = sub_pins
    sbom.unpinned.extend(sub_unpinned)

    sbom.compiler, sbom.compilerPinned = detect_compiler(repo)
    if sbom.compiler and not sbom.compilerPinned:
        sbom.unpinned.append(UnpinnedDep(
            name="solc", declared=sbom.compiler,
            reason="unpinned-compiler", source="pragma"))
    # Cross-reference the exact compiler version against the known-bugs list.
    for version, bugs in _SOLC_KNOWN_BUGS.items():
        if sbom.compilerPinned and sbom.compiler == version:
            sbom.compilerKnownBugs.extend(bugs)
            for bug in bugs:
                sbom.advisoriesMatched.append(AdvisoryMatch(
                    dependency="solc", version=version,
                    advisory=bug, severity="medium",
                    note="solc known-bugs list"))

    _log(
        f"lockfiles={len(sbom.lockfiles)}, remappings={len(sbom.remappings)}, "
        f"direct={len(sbom.directDependencies)}, "
        f"submodules={len(sbom.submodules)}, unpinned={len(sbom.unpinned)}, "
        f"compiler={sbom.compiler or 'n/a'}"
    )
    return sbom
