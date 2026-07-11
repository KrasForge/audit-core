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
    KnownIssueEntry,
    PreviousAuditEntry,
    ScopeArtefact,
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


# Directory components that hold out-of-scope Solidity: vendored dependencies
# (lib/), tests, mocks, and deploy scripts. Per methodology 0.5 §5.1 lib/ is
# out of scope (it's picked up as dependencies, not in-scope source).
_NON_SOURCE_DIRS = {
    "lib", "test", "tests", "mock", "mocks", "script", "scripts",
    "node_modules",
}


def detect_solidity_files(repo: Path) -> list[str]:
    """List in-scope .sol files under common source directories, relative to repo.

    Excludes vendored deps (``lib/``) and test/mock/script directories.
    """
    source_dirs = ["src", "contracts", "solidity", "protocol"]
    files: list[str] = []
    seen: set[str] = set()
    for d in source_dirs:
        src = repo / d
        if not src.is_dir():
            continue
        for sol in sorted(src.rglob("*.sol")):
            try:
                rel = str(sol.relative_to(repo))
            except ValueError:
                rel = sol.name
            if {p.lower() for p in Path(rel).parts} & _NON_SOURCE_DIRS:
                continue
            if rel not in seen:
                files.append(rel)
                seen.add(rel)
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


# ── previous audit & known issue detection ─────────────────────────────────

_AUDIT_DIR_NAMES = (
    "audits", "audit", "audit-reports", "security-audits",
    "security", "reports",
)

_AUDIT_FILE_PATTERNS = re.compile(
    r"audit|security.review|security.assessment|pentest",
    re.IGNORECASE,
)

_AUDIT_EXTENSIONS = frozenset({".pdf", ".md", ".html"})

# Common auditor names in filenames
_AUDITOR_HINTS = {
    "trail-of-bits": "Trail of Bits", "trailofbits": "Trail of Bits",
    "openzeppelin": "OpenZeppelin", "open-zeppelin": "OpenZeppelin",
    "consensys": "Consensys Diligence", "diligence": "Consensys Diligence",
    "spearbit": "Spearbit", "cantina": "Cantina",
    "sherlock": "Sherlock", "code4rena": "Code4rena", "c4": "Code4rena",
    "certora": "Certora", "cyfrin": "Cyfrin",
    "halborn": "Halborn", "quantstamp": "Quantstamp",
    "ackee": "Ackee Blockchain", "zellic": "Zellic",
    "pashov": "Pashov Audit Group", "mixbytes": "MixBytes",
    "sigma-prime": "Sigma Prime", "sigmaprime": "Sigma Prime",
    "chainsecurity": "ChainSecurity", "chain-security": "ChainSecurity",
    "dedaub": "Dedaub", "watchpug": "WatchPug",
    "immunefi": "Immunefi",
}

# Date patterns in filenames: 2024-01, 2024_01, 202401, Jan-2024, etc.
_DATE_IN_FILENAME = re.compile(
    r"(20\d{2})[_-]?(\d{2})"
    r"|(\w{3,9})[_-](20\d{2})",
)


def detect_previous_audits(repo: Path) -> list[PreviousAuditEntry]:
    """Scan the repository for previous audit report files."""
    entries: list[PreviousAuditEntry] = []
    seen_paths: set[str] = set()

    # Look in known audit directories
    candidates: list[Path] = []
    for dirname in _AUDIT_DIR_NAMES:
        audit_dir = repo / dirname
        if audit_dir.is_dir():
            for f in audit_dir.rglob("*"):
                if f.is_file() and f.suffix.lower() in _AUDIT_EXTENSIONS:
                    candidates.append(f)
        # Also check docs/<dirname>
        docs_audit = repo / "docs" / dirname
        if docs_audit.is_dir():
            for f in docs_audit.rglob("*"):
                if f.is_file() and f.suffix.lower() in _AUDIT_EXTENSIONS:
                    candidates.append(f)

    # Also check top-level files matching audit patterns
    for f in repo.iterdir():
        if f.is_file() and f.suffix.lower() in _AUDIT_EXTENSIONS:
            if _AUDIT_FILE_PATTERNS.search(f.stem):
                candidates.append(f)

    for f in candidates:
        try:
            rel = str(f.relative_to(repo))
        except ValueError:
            continue
        if rel in seen_paths:
            continue
        seen_paths.add(rel)

        stem_lower = f.stem.lower().replace(" ", "-")

        # Try to extract auditor from filename
        auditor = ""
        for hint, name in _AUDITOR_HINTS.items():
            if hint in stem_lower:
                auditor = name
                break

        # Try to extract date from filename
        date = ""
        dm = _DATE_IN_FILENAME.search(stem_lower)
        if dm:
            if dm.group(1):
                date = f"{dm.group(1)}-{dm.group(2)}"
            elif dm.group(3):
                date = f"{dm.group(4)}-{dm.group(3)}"

        entries.append(PreviousAuditEntry(
            auditor=auditor,
            date=date,
            reportPath=rel,
        ))

    return entries


_KNOWN_ISSUE_FILES = (
    "known-issues.md", "known_issues.md", "KNOWN_ISSUES.md",
    "KNOWN-ISSUES.md", "known-issues.txt",
    "known-findings.md", "acknowledged-findings.md",
    "bot-report.md", "bot_report.md",
)

_KNOWN_ISSUE_HEADING = re.compile(
    r"^#{1,3}\s+\[?([HMLQI]\w*-\d+)\]?\s*[-:—]?\s*(.+)",
    re.MULTILINE,
)

_KNOWN_ISSUE_BULLET = re.compile(
    r"^\s*[-*]\s+\*?\*?\[?([HMLQI]\w*-\d+)\]?\*?\*?\s*[-:—]?\s*(.+)",
    re.MULTILINE,
)


def detect_known_issues(repo: Path) -> list[KnownIssueEntry]:
    """Scan the repository for known-issues / acknowledged-findings files."""
    entries: list[KnownIssueEntry] = []
    seen_ids: set[str] = set()

    # Find known-issue files in repo root, docs/, audits/
    search_roots = [repo, repo / "docs", repo / "audits", repo / "audit"]
    candidate_files: list[Path] = []

    for root in search_roots:
        if not root.is_dir():
            continue
        for name in _KNOWN_ISSUE_FILES:
            f = root / name
            if f.is_file():
                candidate_files.append(f)

    # Also scan for files with "known" in name under audit dirs
    for dirname in _AUDIT_DIR_NAMES:
        d = repo / dirname
        if d.is_dir():
            for f in d.rglob("*"):
                if f.is_file() and "known" in f.name.lower() and f.suffix.lower() in (".md", ".txt"):
                    if f not in candidate_files:
                        candidate_files.append(f)

    for f in candidate_files:
        try:
            text = f.read_text(errors="replace")
            rel = str(f.relative_to(repo))
        except OSError:
            continue

        # Parse headings: ## [H-01] - Title
        for m in _KNOWN_ISSUE_HEADING.finditer(text):
            issue_id = m.group(1).strip()
            title = m.group(2).strip()
            if issue_id not in seen_ids:
                seen_ids.add(issue_id)
                entries.append(KnownIssueEntry(
                    id=issue_id,
                    title=title,
                    severity=_severity_from_id(issue_id),
                    status="acknowledged",
                    source=rel,
                ))

        # Parse bullet items: - **[M-02]** — Title
        for m in _KNOWN_ISSUE_BULLET.finditer(text):
            issue_id = m.group(1).strip()
            title = m.group(2).strip()
            if issue_id not in seen_ids:
                seen_ids.add(issue_id)
                entries.append(KnownIssueEntry(
                    id=issue_id,
                    title=title,
                    severity=_severity_from_id(issue_id),
                    status="acknowledged",
                    source=rel,
                ))

    return entries


def _severity_from_id(issue_id: str) -> str:
    """Infer severity from standard issue ID prefix (H-01, M-02, etc.)."""
    prefix = issue_id[0].upper() if issue_id else ""
    return {
        "H": "high", "M": "medium", "L": "low",
        "Q": "informational", "I": "informational",
    }.get(prefix, "")


# ── orchestrator ────────────────────────────────────────────────────────────


def _is_git_worktree(repo: Path) -> bool:
    """True when *repo* is a git working tree.

    ``.git`` is a directory in a normal clone but a *file* (a ``gitdir:``
    pointer) in a git worktree or a submodule checkout — accept both, otherwise
    such checkouts are misclassified as non-git and all git verification is
    skipped. (#893)
    """
    dotgit = repo / ".git"
    return dotgit.is_dir() or dotgit.is_file()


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
    has_git = _is_git_worktree(repo)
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

    # ── previous audits ─────────────────────────────────────────────────
    prev_audits = detect_previous_audits(repo)
    scope.previousAudits = prev_audits
    if prev_audits:
        _log(f"previous audits: {len(prev_audits)} report(s) found")

    # ── known issues ────────────────────────────────────────────────────
    known = detect_known_issues(repo)
    scope.knownIssues = known
    if known:
        _log(f"known issues: {len(known)} acknowledged findings")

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
    # Scan every existing source dir — a mixed Hardhat+Foundry repo keeps
    # contracts under both src/ and contracts/, so stopping after the first
    # would miss upgrade patterns living in the other. (#894)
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
    return ""
