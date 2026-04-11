"""
Phase 4A — Automated Review Prep

Fully automated pre-computation before manual review:
  4A.1 — Transfer Site Mapping        (rg scan for token/ETH moves)
  4A.2 — Auth Surface Extraction      (Slither vars-and-auth / modifiers)
  4A.3 — Dependency CVE Scan          (npm audit, osv-scanner)
  4A.4 — Upgradeability Safety Check  (slither-check-upgradeability)
  4A.5 — Gas / DoS Pattern Scan       (rg + heuristic patterns)

→ writes ``review-prep.json``
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    AuthEntry,
    CveFinding,
    GasPattern,
    ReviewPrep,
    TransferSite,
    UpgradeCheck,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "4A"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── helpers ─────────────────────────────────────────────────────────────


def _sol_dirs(repo: Path) -> list[Path]:
    """Return existing Solidity source directories."""
    candidates = ["src", "contracts", "solidity", "protocol"]
    return [repo / d for d in candidates if (repo / d).is_dir()]


# ── 4A.1  Transfer Site Mapping ─────────────────────────────────────────

_TRANSFER_PATTERNS: list[tuple[str, str]] = [
    (r"\.transfer\s*\(", "native-transfer"),
    (r"\.send\s*\(", "native-send"),
    (r"\.call\s*\{[^}]*value\s*:", "low-level-call-value"),
    (r"\btransferFrom\s*\(", "ERC20-transferFrom"),
    (r"\bsafeTransferFrom\s*\(", "ERC20-safeTransferFrom"),
    (r"\.safeTransfer\s*\(", "ERC20-safeTransfer"),
    (r"\.transfer\s*\(\s*[^)]+,\s*[^)]+\)", "ERC20-transfer"),
    (r"\b_mint\s*\(", "mint"),
    (r"\b_safeMint\s*\(", "safe-mint"),
    (r"\b_burn\s*\(", "burn"),
]


def scan_transfer_sites(
    repo: Path, *, skip_tools: bool = False,
) -> list[TransferSite]:
    """4A.1 — Scan Solidity sources for token/ETH transfer call-sites."""
    sites: list[TransferSite] = []
    dirs = _sol_dirs(repo)

    if not skip_tools and which("rg"):
        sites = _scan_transfer_rg(repo, dirs)
    else:
        sites = _scan_transfer_py(repo, dirs)

    _log(f"found {len(sites)} transfer sites")
    return sites


def _scan_transfer_rg(repo: Path, dirs: list[Path]) -> list[TransferSite]:
    """Use ripgrep for fast multi-pattern scan."""
    sites: list[TransferSite] = []
    for pattern, ttype in _TRANSFER_PATTERNS:
        dir_args: list[str] = []
        for d in dirs:
            dir_args.append(str(d))
        if not dir_args:
            continue
        result = run(
            ["rg", "--no-heading", "-n", "--glob", "*.sol", "-e", pattern]
            + dir_args,
            cwd=repo,
            timeout=30,
        )
        if result.returncode != 0 or not result.stdout:
            continue
        for line in result.stdout.strip().splitlines():
            parsed = _parse_rg_line(line, ttype, repo)
            if parsed:
                sites.append(parsed)
    return _resolve_functions(_dedup_sites(sites), repo)


def _resolve_functions(sites: list[TransferSite], repo: Path) -> list[TransferSite]:
    """Resolve enclosing function names for transfer sites via file read."""
    func_re = re.compile(r"function\s+(\w+)\s*\(")
    by_file: dict[str, list[TransferSite]] = {}
    for s in sites:
        by_file.setdefault(s.file, []).append(s)

    for fpath, file_sites in by_file.items():
        full = repo / fpath
        if not full.is_file():
            continue
        try:
            lines = full.read_text(errors="replace").splitlines()
        except OSError:
            continue
        current_func = ""
        for i, raw_line in enumerate(lines, 1):
            fm = func_re.search(raw_line)
            if fm:
                current_func = fm.group(1)
            for s in file_sites:
                if s.line == i and not s.function:
                    s.function = current_func
    return sites


def _parse_rg_line(
    line: str, ttype: str, repo: Path,
) -> TransferSite | None:
    """Parse ``file:line:snippet`` from rg output."""
    m = re.match(r"^(.+?):(\d+):(.*)$", line)
    if not m:
        return None
    fpath, lineno, snippet = m.group(1), int(m.group(2)), m.group(3).strip()
    try:
        fpath = str(Path(fpath).relative_to(repo))
    except ValueError:
        pass
    return TransferSite(
        file=fpath, line=lineno, transferType=ttype, snippet=snippet,
    )


def _scan_transfer_py(repo: Path, dirs: list[Path]) -> list[TransferSite]:
    """Pure-Python fallback when rg is unavailable."""
    sites: list[TransferSite] = []
    compiled = [(re.compile(p), t) for p, t in _TRANSFER_PATTERNS]
    func_re = re.compile(r"function\s+(\w+)\s*\(")
    for d in dirs:
        for sol in sorted(d.rglob("*.sol")):
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            current_func = ""
            for i, raw_line in enumerate(text.splitlines(), 1):
                fm = func_re.search(raw_line)
                if fm:
                    current_func = fm.group(1)
                for regex, ttype in compiled:
                    if regex.search(raw_line):
                        try:
                            rel = str(sol.relative_to(repo))
                        except ValueError:
                            rel = sol.name
                        sites.append(TransferSite(
                            file=rel,
                            line=i,
                            function=current_func,
                            transferType=ttype,
                            snippet=raw_line.strip(),
                        ))
    return _dedup_sites(sites)


def _dedup_sites(sites: list[TransferSite]) -> list[TransferSite]:
    seen: set[tuple[str, int, str]] = set()
    out: list[TransferSite] = []
    for s in sites:
        key = (s.file, s.line, s.transferType)
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


# ── 4A.2  Auth Surface Extraction ───────────────────────────────────────

_MODIFIER_RE = re.compile(
    r"function\s+(\w+)\s*\([^)]*\)[^{]*\b(onlyOwner|onlyRole|onlyAdmin"
    r"|requiresAuth|auth|whenNotPaused|initializer|reinitializer)\b",
)

_STATE_WRITE_RE = re.compile(
    r"^\s*(\w+)\s*(?:\[[^\]]*\])?\s*=\s*",
)


def extract_auth_surface(
    repo: Path, *, skip_tools: bool = False,
) -> list[AuthEntry]:
    """4A.2 — Extract functions with access-control modifiers."""
    entries: list[AuthEntry] = []
    dirs = _sol_dirs(repo)

    if not skip_tools and which("slither"):
        entries = _auth_slither(repo, dirs)

    if not entries:
        entries = _auth_py(repo, dirs)

    _log(f"found {len(entries)} auth-gated functions")
    return entries


def _auth_slither(repo: Path, dirs: list[Path]) -> list[AuthEntry]:
    """Use ``slither . --print vars-and-auth`` for precise extraction."""
    result = run(
        ["slither", ".", "--print", "vars-and-auth", "--json", "-"],
        cwd=repo,
        timeout=120,
    )
    if result.returncode != 0 or not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    entries: list[AuthEntry] = []
    for printer in data.get("results", {}).get("printers", []):
        for elem in printer.get("additional_fields", {}).get("elements", []):
            if not isinstance(elem, dict):
                continue
            func = elem.get("name", "")
            mods = [
                m.get("name", "") for m in elem.get("modifiers", [])
                if isinstance(m, dict)
            ]
            svars = [
                v.get("name", "") for v in elem.get("state_variables_written", [])
                if isinstance(v, dict)
            ]
            src = elem.get("source_mapping", {})
            fname = src.get("filename_relative", "") if isinstance(src, dict) else ""
            if func:
                entries.append(AuthEntry(
                    file=fname, function=func,
                    modifiers=mods, stateVarsWritten=svars,
                ))
    return entries


def _auth_py(repo: Path, dirs: list[Path]) -> list[AuthEntry]:
    """Pure-Python fallback: regex scan for modifier-decorated functions."""
    entries: list[AuthEntry] = []
    for d in dirs:
        for sol in sorted(d.rglob("*.sol")):
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            try:
                rel = str(sol.relative_to(repo))
            except ValueError:
                rel = sol.name
            for m in _MODIFIER_RE.finditer(text):
                func_name = m.group(1)
                modifier = m.group(2)
                entries.append(AuthEntry(
                    file=rel,
                    function=func_name,
                    modifiers=[modifier],
                ))
    return entries


# ── 4A.3  Dependency CVE Scan ───────────────────────────────────────────


def scan_dependency_cves(
    repo: Path, *, skip_tools: bool = False,
) -> list[CveFinding]:
    """4A.3 — Check dependencies for known CVEs."""
    if skip_tools:
        return []

    findings: list[CveFinding] = []

    # npm audit
    if (repo / "package.json").exists() and which("npm"):
        findings.extend(_npm_audit(repo))

    # osv-scanner
    if which("osv-scanner"):
        findings.extend(_osv_scan(repo))

    _log(f"found {len(findings)} CVE findings")
    return findings


def _npm_audit(repo: Path) -> list[CveFinding]:
    result = run(
        ["npm", "audit", "--json"], cwd=repo, timeout=60,
    )
    if not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    findings: list[CveFinding] = []
    vulns = data.get("vulnerabilities") or {}
    for pkg_name, info in vulns.items():
        if not isinstance(info, dict):
            continue
        for via in info.get("via", []):
            if isinstance(via, dict):
                findings.append(CveFinding(
                    package=pkg_name,
                    version=info.get("range", ""),
                    cve=via.get("url", ""),
                    severity=via.get("severity", info.get("severity", "")),
                    description=via.get("title", ""),
                    source="npm-audit",
                ))
    return findings


def _osv_scan(repo: Path) -> list[CveFinding]:
    result = run(
        ["osv-scanner", "--json", "--recursive", str(repo)],
        cwd=repo,
        timeout=60,
    )
    if not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    findings: list[CveFinding] = []
    for vuln_result in data.get("results", []):
        for pkg in vuln_result.get("packages", []):
            pkg_info = pkg.get("package", {})
            for v in pkg.get("vulnerabilities", []):
                findings.append(CveFinding(
                    package=pkg_info.get("name", ""),
                    version=pkg_info.get("version", ""),
                    cve=v.get("id", ""),
                    severity=v.get("database_specific", {}).get("severity", ""),
                    description=v.get("summary", ""),
                    source="osv-scanner",
                ))
    return findings


# ── 4A.4  Upgradeability Safety Check ───────────────────────────────────


def check_upgradeability(
    repo: Path, *, skip_tools: bool = False,
) -> list[UpgradeCheck]:
    """4A.4 — Run slither-check-upgradeability if available."""
    if skip_tools:
        return []
    checks: list[UpgradeCheck] = []

    if which("slither"):
        checks.append(_slither_upgrade_check(repo))

    _log(f"completed {len(checks)} upgrade checks")
    return checks


def _slither_upgrade_check(repo: Path) -> UpgradeCheck:
    result = run(
        ["slither", ".", "--detect", "uninitialized-state,"
         "incorrect-modifier,suicidal,unimplemented-functions"],
        cwd=repo,
        timeout=120,
    )
    findings: list[str] = []
    passed = result.returncode == 0
    if result.stdout:
        for line in result.stdout.strip().splitlines():
            line = line.strip()
            if line and not line.startswith("INFO:") and not line.startswith("Compilation"):
                findings.append(line)
    return UpgradeCheck(
        tool="slither-upgrade-patterns",
        passed=passed,
        findings=findings[:50],  # cap
    )


# ── 4A.5  Gas / DoS Pattern Scan ───────────────────────────────────────

_GAS_PATTERNS: list[tuple[str, str]] = [
    # Doc-specified (4A.5)
    (r"\.length\b.*\bfor\b|for\b.*\.length\b", "unbounded-loop-over-length"),
    (r"\.call\s*\{(?!.*gas\s*:)" , "missing-gas-cap"),
    (r"\bgasleft\s*\(\)", "gasleft-usage"),
    (r"for\b.*\.transfer\s*\(|for\b.*\.send\s*\(", "push-over-pull-payout"),
    (r"\.push\s*\(", "uncapped-array-push"),
    # Additional heuristic patterns
    (r"\bdelete\b.*\[\s*\]", "storage-array-delete"),
    (r"abi\.encodePacked\s*\(", "hash-collision-risk-encodePacked"),
    (r"\btx\.origin\b", "tx-origin-usage"),
    (r"block\.timestamp", "timestamp-dependency"),
    (r"\bselfdestruct\s*\(", "selfdestruct"),
    (r"delegatecall\s*\(", "delegatecall"),
    # 8.4 Gas griefing (63/64 rule)
    (r"\.call\s*\{[^}]*gas\s*:\s*gasleft\s*\(\)\s*\*\s*63\s*/\s*64", "gas-griefing-63-64"),
    # 8.7 Storage slot griefing: mapping/array growth with user-controlled keys (heuristic)
    (r"mapping\s*\(.*=>.*\)\s*public", "public-mapping-potential-griefing"),
    (r"\[msg\.sender\]|\[tx\.origin\]|\[user\]|\[account\]", "user-indexed-storage-potential-griefing"),
]


def scan_gas_patterns(
    repo: Path, *, skip_tools: bool = False,
) -> list[GasPattern]:
    """4A.5 — Scan for gas / DoS anti-patterns."""
    patterns: list[GasPattern] = []
    dirs = _sol_dirs(repo)

    if not skip_tools and which("rg"):
        patterns = _gas_rg(repo, dirs)
    else:
        patterns = _gas_py(repo, dirs)

    _log(f"found {len(patterns)} gas/DoS patterns")
    return patterns


def _gas_rg(repo: Path, dirs: list[Path]) -> list[GasPattern]:
    results: list[GasPattern] = []
    for pattern, label in _GAS_PATTERNS:
        dir_args = [str(d) for d in dirs]
        if not dir_args:
            continue
        result = run(
            ["rg", "--no-heading", "-n", "--glob", "*.sol", "-e", pattern]
            + dir_args,
            cwd=repo,
            timeout=30,
        )
        if result.returncode != 0 or not result.stdout:
            continue
        for line in result.stdout.strip().splitlines():
            m = re.match(r"^(.+?):(\d+):(.*)$", line)
            if not m:
                continue
            fpath = m.group(1)
            try:
                fpath = str(Path(fpath).relative_to(repo))
            except ValueError:
                pass
            results.append(GasPattern(
                file=fpath,
                line=int(m.group(2)),
                pattern=label,
                snippet=m.group(3).strip(),
            ))
    return results


def _gas_py(repo: Path, dirs: list[Path]) -> list[GasPattern]:
    results: list[GasPattern] = []
    compiled = [(re.compile(p), lbl) for p, lbl in _GAS_PATTERNS]
    for d in dirs:
        for sol in sorted(d.rglob("*.sol")):
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            try:
                rel = str(sol.relative_to(repo))
            except ValueError:
                rel = sol.name
            for i, raw_line in enumerate(text.splitlines(), 1):
                for regex, label in compiled:
                    if regex.search(raw_line):
                        results.append(GasPattern(
                            file=rel,
                            line=i,
                            pattern=label,
                            snippet=raw_line.strip(),
                        ))
    return results


# ── orchestrator ────────────────────────────────────────────────────────


def run_automated_review_prep(
    repo: Path,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ReviewPrep:
    """Phase 4A — Automated Review Prep → ReviewPrep.

    Runs five automated scans before the manual review phase:
      4A.1 — Transfer Site Mapping
      4A.2 — Auth Surface Extraction
      4A.3 — Dependency CVE Scan
      4A.4 — Upgradeability Safety Check
      4A.5 — Gas / DoS Pattern Scan
    """
    _log("starting automated review prep")

    prep = ReviewPrep()

    # 4A.1
    prep.transferSites = scan_transfer_sites(repo, skip_tools=skip_tools)
    if prep.transferSites and output_dir:
        save_raw(output_dir, "transfer-sites", json.dumps(
            [s.__dict__ for s in prep.transferSites], indent=2,
        ))

    # 4A.2
    prep.authSurface = extract_auth_surface(repo, skip_tools=skip_tools)
    if prep.authSurface and output_dir:
        save_raw(output_dir, "auth-surface", json.dumps(
            [a.__dict__ for a in prep.authSurface], indent=2,
        ))

    # 4A.3
    prep.cveScan = scan_dependency_cves(repo, skip_tools=skip_tools)

    # 4A.4
    prep.upgradeChecks = check_upgradeability(repo, skip_tools=skip_tools)

    # 4A.5
    prep.gasPatterns = scan_gas_patterns(repo, skip_tools=skip_tools)

    _log("done")
    return prep
