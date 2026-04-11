"""
Phase 0.1 — Scope Recon

Auto-populates scope.json from a repository URL or local repo:
 - GitHub metadata (languages, license, topics, default branch, submodules)
 - Competition / bounty page scraping (prize pool, duration, scope table)
 - In-scope file listing from repo structure
 - Framework detection from config files
 - Dependency listing from package manifests
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    ChainEntry,
    EngagementMeta,
    ScopeArtefact,
    ScopeActor,
    ScopeDependency,
    TargetRepo,
)
from audit_core.runner import log, run, save_raw

PHASE = "0.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── repo metadata via git ──────────────────────────────────────────────────


def detect_framework(repo: Path) -> str:
    """Detect the smart-contract framework from config files."""
    if (repo / "foundry.toml").exists():
        return "foundry"
    if (repo / "hardhat.config.ts").exists() or (repo / "hardhat.config.js").exists():
        return "hardhat"
    if (repo / "truffle-config.js").exists():
        return "truffle"
    if (repo / "brownie-config.yaml").exists():
        return "brownie"
    if (repo / "ape-config.yaml").exists():
        return "ape"
    # Soroban / Stellar smart contracts (Rust + soroban-sdk)
    if _is_soroban_project(repo):
        return "soroban"
    return ""


def _is_soroban_project(repo: Path) -> bool:
    """Return True when the repo (or a sub-crate) uses the soroban-sdk."""
    for cargo in repo.rglob("Cargo.toml"):
        # Skip vendored / dependency directories
        rel = str(cargo.relative_to(repo))
        if any(part in rel for part in ("target/", ".cargo/", "node_modules/")):
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        if "soroban-sdk" in text or "stellar-strkey" in text:
            return True
    return False


def detect_solidity_files(repo: Path) -> list[str]:
    """List .sol files under common source directories, relative to repo."""
    source_dirs = ["src", "contracts", "solidity", "protocol", "lib"]
    files: list[str] = []
    for d in source_dirs:
        src = repo / d
        if not src.is_dir():
            continue
        for sol in sorted(src.rglob("*.sol")):
            try:
                files.append(str(sol.relative_to(repo)))
            except ValueError:
                files.append(sol.name)
    return files


def detect_rust_source_files(repo: Path) -> list[str]:
    """List .rs files under common source directories (excluding tests/target)."""
    source_dirs = ["src", "contracts", "protocol"]
    files: list[str] = []
    seen: set[str] = set()
    for d in source_dirs:
        src = repo / d
        if not src.is_dir():
            continue
        for rs in sorted(src.rglob("*.rs")):
            rel = str(rs.relative_to(repo))
            if any(part in rel for part in ("target/", "/test", "/tests")):
                continue
            if rel not in seen:
                files.append(rel)
                seen.add(rel)
    return files


def detect_dependencies_cargo(repo: Path) -> list[ScopeDependency]:
    """Parse Cargo.toml [dependencies] for crate dependencies."""
    deps: list[ScopeDependency] = []
    seen: set[str] = set()
    for cargo in repo.rglob("Cargo.toml"):
        rel = str(cargo.relative_to(repo))
        if any(part in rel for part in ("target/", ".cargo/")):
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        in_deps = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                in_deps = "dependencies" in stripped.lower() and "dev" not in stripped.lower()
                continue
            if not in_deps:
                continue
            m = re.match(r'^([\w-]+)\s*=', stripped)
            if m:
                name = m.group(1)
                if name not in seen:
                    # Extract version if simple string value
                    vm = re.search(r'"([^"]+)"', stripped)
                    ver = vm.group(1) if vm else ""
                    deps.append(ScopeDependency(name=name, version=ver, type="cargo"))
                    seen.add(name)
    return deps


def detect_dependencies_foundry(repo: Path) -> list[ScopeDependency]:
    """Parse foundry remappings or lib/ for dependencies."""
    deps: list[ScopeDependency] = []
    lib_dir = repo / "lib"
    if lib_dir.is_dir():
        for child in sorted(lib_dir.iterdir()):
            if child.is_dir() and not child.name.startswith("."):
                deps.append(ScopeDependency(
                    name=child.name, version="", type="git-submodule",
                ))
    return deps


def detect_dependencies_npm(repo: Path) -> list[ScopeDependency]:
    """Parse package.json for dependencies."""
    deps: list[ScopeDependency] = []
    pkg_path = repo / "package.json"
    if not pkg_path.exists():
        return deps
    try:
        pkg = json.loads(pkg_path.read_text())
    except (json.JSONDecodeError, OSError):
        return deps
    for section in ("dependencies", "devDependencies"):
        for name, ver in pkg.get(section, {}).items():
            if isinstance(ver, str):
                deps.append(ScopeDependency(name=name, version=ver, type="npm"))
    return deps


def get_git_commit(repo: Path) -> str:
    """Get current HEAD commit hash."""
    result = run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=10)
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


def get_git_branch(repo: Path) -> str:
    """Get current branch name."""
    result = run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=repo, timeout=10,
    )
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


def get_git_remote_url(repo: Path) -> str:
    """Get the origin remote URL."""
    result = run(
        ["git", "remote", "get-url", "origin"], cwd=repo, timeout=10,
    )
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


# ── orchestrator ────────────────────────────────────────────────────────────


def run_scope_recon(
    repo: Path,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ScopeArtefact:
    """Phase 0.1 — Scope Recon → ScopeArtefact.

    Auto-populates scope.json from the local repository:
     - git metadata (commit, branch, remote URL)
     - framework detection
     - in-scope Solidity file listing
     - dependency extraction (foundry lib/ + npm package.json)
    """
    _log("starting scope recon")

    scope = ScopeArtefact()

    # ── git metadata ────────────────────────────────────────────────────
    has_git = (repo / ".git").is_dir()
    if has_git:
        commit = get_git_commit(repo)
        branch = get_git_branch(repo)
        remote_url = get_git_remote_url(repo)

        scope.target = TargetRepo(
            repository=remote_url,
            commit=commit,
            branch=branch,
            framework=detect_framework(repo),
        )
        _log(f"git: commit={commit[:8]}... branch={branch}")
        save_raw(output_dir, "git-metadata", (
            f"commit: {commit}\nbranch: {branch}\nremote: {remote_url}\n"
        ))
    else:
        scope.target = TargetRepo(framework=detect_framework(repo))
        _log("no .git directory — limited metadata")

    # ── in-scope files ──────────────────────────────────────────────────
    framework = scope.target.framework
    if framework == "soroban":
        rs_files = detect_rust_source_files(repo)
        scope.inScope = rs_files
        _log(f"found {len(rs_files)} Rust/Soroban files in scope")
    else:
        sol_files = detect_solidity_files(repo)
        scope.inScope = sol_files
        _log(f"found {len(sol_files)} Solidity files in scope")

    # ── dependencies ────────────────────────────────────────────────────
    if framework == "soroban":
        deps = detect_dependencies_cargo(repo)
    else:
        deps = detect_dependencies_foundry(repo) + detect_dependencies_npm(repo)
    scope.dependencies = deps
    _log(f"found {len(deps)} dependencies")

    # ── upgrade model heuristic ─────────────────────────────────────────
    scope.upgradeModel = _detect_upgrade_model(repo)
    if scope.upgradeModel:
        _log(f"upgrade model: {scope.upgradeModel}")

    _log("done")
    return scope


def _detect_upgrade_model(repo: Path) -> str:
    """Detect upgrade patterns from source files."""
    source_dirs = ["src", "contracts", "solidity", "protocol"]
    patterns = {
        "UUPS": re.compile(r"UUPSUpgradeable|_authorizeUpgrade", re.IGNORECASE),
        "TransparentProxy": re.compile(
            r"TransparentUpgradeableProxy|ProxyAdmin", re.IGNORECASE,
        ),
        "Beacon": re.compile(r"BeaconProxy|UpgradeableBeacon", re.IGNORECASE),
        "Diamond": re.compile(r"DiamondCut|IDiamondCut|LibDiamond", re.IGNORECASE),
    }
    for d in source_dirs:
        src = repo / d
        if not src.is_dir():
            continue
        for sol in src.rglob("*.sol"):
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            for model_name, pat in patterns.items():
                if pat.search(text):
                    return model_name
        break  # only process first found source dir
    return ""
