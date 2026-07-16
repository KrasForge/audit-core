"""
Phase 0.1 — Scope Recon

Auto-populates scope.json from a local repository checkout:
 - git metadata (commit, branch, remote URL — credentials redacted)
 - framework detection from config files (foundry/hardhat/truffle/… + Soroban)
 - in-scope source-file listing (Solidity, or Rust for Soroban targets)
 - dependency listing from package manifests (foundry lib/, npm, cargo)
 - previous-audit report and known-issue / acknowledged-finding detection
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    EngagementSource,
    KnownIssueEntry,
    PreviousAuditEntry,
    ScopeArtefact,
    ScopeDependency,
    TargetRepo,
)
from audit_core.redact import redact
from audit_core.runner import log, run, save_raw

PHASE = "0.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _has_excluded_dir(rel: str, excluded: set[str]) -> bool:
    """True when any path *component* of ``rel`` is one of ``excluded``.

    Component matching (not substring) so ``target`` does not spuriously match
    ``mytarget/`` and ``test`` does not match a file named ``test.rs`` — mirrors
    the path-parts-set intersection ``detect_solidity_files`` already uses.
    """
    return bool({p.lower() for p in Path(rel).parts} & excluded)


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
        if _has_excluded_dir(rel, {"target", ".cargo", "node_modules"}):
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
            if _has_excluded_dir(rel, {"target", "test", "tests"}):
                continue
            if rel not in seen:
                files.append(rel)
                seen.add(rel)
    return files


def detect_dependencies_cargo(repo: Path) -> list[ScopeDependency]:
    """Parse Cargo.toml [dependencies] for crate dependencies.

    Handles both the inline form (``[dependencies]`` with ``crate = "…"`` /
    ``crate = { … }`` entries) and the detailed per-crate sub-table form
    (``[dependencies.<crate>]`` followed by ``version``/``features``/``git`` …
    fields). For a sub-table the header names the crate; the field lines inside
    it are *not* dependencies, so they must not be captured as phantom crates.
    """
    deps: list[ScopeDependency] = []
    seen: set[str] = set()
    for cargo in repo.rglob("Cargo.toml"):
        rel = str(cargo.relative_to(repo))
        if _has_excluded_dir(rel, {"target", ".cargo"}):
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        in_deps = False              # inside an inline [dependencies]-style table
        subtable_dep: ScopeDependency | None = None  # cur [dependencies.<crate>]
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("["):
                subtable_dep = None
                lower = stripped.lower()
                # A (non-dev) dependency table: [dependencies], [build-dependencies],
                # [target.'cfg(…)'.dependencies], [workspace.dependencies], and the
                # per-crate [*.dependencies.<crate>] sub-tables — but not dev-deps.
                if "dependencies" not in lower or "dev" in lower:
                    in_deps = False
                    continue
                # Per-crate sub-table: the crate name is the segment after
                # "…dependencies." — capture it, and do NOT treat the following
                # field lines as dependencies.
                sub = re.search(r"dependencies\.(.+?)\s*\]", stripped)
                if sub:
                    in_deps = False
                    crate = sub.group(1).strip().strip('"').strip("'")
                    if crate and crate not in seen:
                        subtable_dep = ScopeDependency(
                            name=crate, version="", type="cargo",
                        )
                        deps.append(subtable_dep)
                        seen.add(crate)
                    continue
                in_deps = True
                continue
            # Inside [dependencies.<crate>]: pick up the version field only.
            if subtable_dep is not None:
                vm = re.match(r'version\s*=\s*"([^"]+)"', stripped)
                if vm and not subtable_dep.version:
                    subtable_dep.version = vm.group(1)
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
    """Parse package.json for dependencies.

    Degrades to an empty list — never raises — on a malformed manifest: a
    non-UTF-8 file (``errors="replace"`` avoids ``UnicodeDecodeError``), invalid
    JSON, a top-level value that is not an object, or a ``dependencies`` /
    ``devDependencies`` value that is not a mapping (``null`` / string / list).
    """
    deps: list[ScopeDependency] = []
    pkg_path = repo / "package.json"
    if not pkg_path.exists():
        return deps
    try:
        pkg = json.loads(pkg_path.read_text(errors="replace"))
    except (json.JSONDecodeError, OSError, ValueError):
        return deps
    if not isinstance(pkg, dict):
        return deps
    for section in ("dependencies", "devDependencies"):
        block = pkg.get(section)
        if not isinstance(block, dict):
            continue
        for name, ver in block.items():
            if isinstance(name, str) and isinstance(ver, str):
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


def _hint_in_filename(stem: str, hint: str) -> bool:
    """True if ``hint`` appears in ``stem`` other than embedded in a longer run.

    Plain substring matching gave false positives for short hints — the ``c4``
    → Code4rena hint fired on ``erc4626`` ("er**c4**626"). Only the *embedded*
    case (an alphanumeric on both sides) is rejected; a hint flanked by a
    separator or a string edge on either side still matches, so ``c4-2024`` /
    ``audit-c4`` / ``spearbit-2024`` are unaffected.
    """
    start = 0
    while True:
        idx = stem.find(hint, start)
        if idx == -1:
            return False
        before = stem[idx - 1] if idx > 0 else ""
        after = stem[idx + len(hint)] if idx + len(hint) < len(stem) else ""
        if not (before.isalnum() and after.isalnum()):
            return True
        start = idx + 1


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
            if _hint_in_filename(stem_lower, hint):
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

    ``skip_tools`` suppresses the external ``git`` subprocess calls (used when
    the automated sweep runs in an environment without git or without a remote);
    the static file-based analysis below still runs.
    """
    _log("starting scope recon")

    scope = ScopeArtefact()

    # ── git metadata ────────────────────────────────────────────────────
    has_git = _is_git_worktree(repo)
    if has_git and not skip_tools:
        commit = get_git_commit(repo)
        branch = get_git_branch(repo)
        # The remote URL can carry embedded credentials (https://user:token@…);
        # scrub them before they reach scope.json or the raw git-metadata file.
        remote_url = redact(get_git_remote_url(repo))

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
        if has_git:
            _log("skip_tools set — skipping git metadata")
        else:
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

    # ── preserve the engagement source ──────────────────────────────────
    # scope_recon rebuilds scope.json from repo metadata, so without this a
    # ``source`` block recorded "at the start" by an earlier engagement_source
    # step (the bounty competition + resolved repo link) would be clobbered.
    _merge_prior_source(scope, output_dir)

    _log("done")
    return scope


def _merge_prior_source(scope: ScopeArtefact, output_dir: Path | None) -> None:
    """Carry an ``engagement_source`` block forward from an existing scope.json.

    Reads the scope.json already present in ``output_dir`` (if any) and, when it
    carries a non-empty ``source``, copies it onto the freshly-built scope,
    back-filling ``engagement.platform`` / ``target.repository`` only when those
    were not derived from the repo. A missing / malformed file is a no-op.
    """
    if output_dir is None:
        return
    prior_path = output_dir / "scope.json"
    if not prior_path.is_file():
        return
    try:
        prior = json.loads(prior_path.read_text())
    except (json.JSONDecodeError, OSError):
        return
    src = prior.get("source") if isinstance(prior, dict) else None
    if not isinstance(src, dict):
        return

    def _s(value: object) -> str:
        return value.strip() if isinstance(value, str) else ""

    competition = _s(src.get("competitionUrl"))
    platform = _s(src.get("platform"))
    repo_url = _s(src.get("repositoryUrl"))
    if not (competition or platform or repo_url):
        return

    scope.source = EngagementSource(
        competitionUrl=competition, platform=platform, repositoryUrl=repo_url,
    )
    if platform and not scope.engagement.platform:
        scope.engagement.platform = platform
    if repo_url and not scope.target.repository:
        scope.target.repository = repo_url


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
            # Skip vendored deps (lib/) and test/mock/script dirs, mirroring
            # detect_solidity_files — a proxy pattern in an out-of-scope file
            # must not yield a false upgradeModel.
            try:
                rel = str(sol.relative_to(repo))
            except ValueError:
                rel = sol.name
            if {p.lower() for p in Path(rel).parts} & _NON_SOURCE_DIRS:
                continue
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            for model_name, pat in patterns.items():
                if pat.search(text):
                    return model_name
    return ""
