"""
Phase 1.2.1 — Pass 1: Surface Scan

Fast classification of the codebase: line counts, contract inventory,
ERC detection, assembly usage, upgrade patterns → fingerprint.json
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import Compiler, Fingerprint, Optimizer, Scope
from audit_core.runner import log, run, save_raw, which

PHASE = "1.2.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── protocol bucket signals ────────────────────────────────────────────────

BUCKET_SIGNALS: dict[str, list[str]] = {
    "vault-erc4626": [
        "deposit", "redeem", "convertToShares", "convertToAssets", "totalAssets",
    ],
    "lending-cdp": [
        "borrow", "repay", "liquidate", "collateralFactor", "healthFactor",
    ],
    "amm-dex": [
        "swap", "addLiquidity", "removeLiquidity", "getReserves",
    ],
    "staking-rewards": [
        "stake", "unstake", "claim", "rewardPerToken", "earned",
    ],
    "bridge-messaging": [
        "lzReceive", "ccipReceive", "trustedRemote", "endpoint",
    ],
    "governance-timelock": [
        "propose", "vote", "execute", "queue", "quorum",
    ],
    "oracle-adapter": [
        "latestRoundData", "getPrice", "twap", "sequencerUptimeFeed",
    ],
    "account-abstraction": [
        "validateUserOp", "entryPoint", "paymaster", "bundler",
    ],
    "hooks-plugins": [
        "beforeSwap", "afterSwap", "hookConfig", "callbackData",
    ],
    "upgradeable-modular": [
        "initialize", "_authorizeUpgrade", "diamondCut", "beacon",
    ],
}

ERC_PATTERNS: dict[str, re.Pattern] = {
    "ERC-20": re.compile(
        r"totalSupply|balanceOf|transfer\b|approve\b|allowance|transferFrom",
        re.IGNORECASE,
    ),
    "ERC-721": re.compile(
        r"ownerOf|safeTransferFrom|tokenURI|ERC721",
        re.IGNORECASE,
    ),
    "ERC-1155": re.compile(
        r"balanceOfBatch|safeBatchTransferFrom|ERC1155",
        re.IGNORECASE,
    ),
    "ERC-4626": re.compile(
        r"convertToShares|convertToAssets|totalAssets|ERC4626",
        re.IGNORECASE,
    ),
    "ERC-2771": re.compile(r"_msgSender|trustedForwarder|ERC2771", re.IGNORECASE),
    "ERC-1967": re.compile(r"ERC1967|_IMPLEMENTATION_SLOT", re.IGNORECASE),
}

UPGRADE_PATTERNS = re.compile(
    r"_authorizeUpgrade|UUPSUpgradeable|TransparentUpgradeableProxy"
    r"|BeaconProxy|diamondCut|Initializable|initializer\b",
    re.IGNORECASE,
)

ASSEMBLY_PATTERN = re.compile(r"\bassembly\s*\{")


# ── source root detection ──────────────────────────────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")


def _find_source_root(repo: Path) -> Path:
    """Locate the main Solidity source directory."""
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    # Fallback: repo root itself
    return repo


def _find_test_root(repo: Path) -> Path | None:
    for d in ("test", "tests"):
        candidate = repo / d
        if candidate.is_dir():
            return candidate
    return None


def _find_dep_dirs(repo: Path) -> list[Path]:
    """Return dependency directories (lib/, node_modules/)."""
    dirs = []
    for d in ("lib", "node_modules"):
        candidate = repo / d
        if candidate.is_dir():
            dirs.append(candidate)
    return dirs


# ── sol file classification ────────────────────────────────────────────────

def _classify_sol_files(
    repo: Path, source_root: Path
) -> tuple[list[Path], list[Path], list[Path]]:
    """
    Walk the repo and classify .sol files into source, test, dependency.
    Returns (source_files, test_files, dep_files).
    """
    all_sol = list(repo.rglob("*.sol"))

    test_root = _find_test_root(repo)
    dep_dirs = _find_dep_dirs(repo)

    source_files: list[Path] = []
    test_files: list[Path] = []
    dep_files: list[Path] = []

    for f in all_sol:
        rel = f.relative_to(repo)
        parts = rel.parts

        # Test files
        if test_root and f.is_relative_to(test_root):
            test_files.append(f)
        elif any(p in ("test", "tests", "mock", "mocks") for p in parts):
            test_files.append(f)
        elif f.name.endswith(".t.sol") or f.name.startswith("Test"):
            test_files.append(f)
        # Script files (forge scripts)
        elif "script" in parts or "scripts" in parts:
            dep_files.append(f)
        # Dependency files
        elif any(f.is_relative_to(d) for d in dep_dirs):
            dep_files.append(f)
        else:
            source_files.append(f)

    return source_files, test_files, dep_files


# ── line counting ───────────────────────────────────────────────────────────

def _count_nsloc_native(files: list[Path]) -> int:
    """Count non-blank, non-comment Solidity lines (pure Python fallback)."""
    total = 0
    in_block_comment = False
    for f in files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if in_block_comment:
                if "*/" in stripped:
                    in_block_comment = False
                continue
            if stripped.startswith("/*"):
                if "*/" not in stripped[2:]:
                    in_block_comment = True
                continue
            if stripped.startswith("//") or stripped == "":
                continue
            total += 1
    return total


def _run_tokei(source_root: Path) -> dict | None:
    """Run tokei and return parsed JSON, or None if unavailable."""
    if not which("tokei"):
        return None
    _log("tokei")
    r = run(["tokei", str(source_root), "-o", "json", "--sort", "lines"], cwd=source_root)
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return None


def _run_cloc(source_root: Path) -> dict | None:
    """Run cloc and return parsed JSON, or None if unavailable."""
    if not which("cloc"):
        return None
    _log("cloc")
    r = run(
        ["cloc", str(source_root), "--include-lang=Solidity", "--json"],
        cwd=source_root,
    )
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return None


# ── slither human-summary ───────────────────────────────────────────────────

def _run_slither_summary(repo: Path) -> str | None:
    """Run slither --print human-summary, return stdout."""
    if not which("slither"):
        _log("slither not found — skipping")
        return None
    _log("slither --print human-summary")
    r = run(
        ["slither", ".", "--print", "human-summary", "--no-fail"],
        cwd=repo,
        timeout=300,
    )
    return (r.stdout or "") + "\n" + (r.stderr or "")


# ── sol2uml ─────────────────────────────────────────────────────────────────

def _run_sol2uml(source_root: Path, output_dir: Path) -> str | None:
    """Generate UML class diagram. Returns output path or None."""
    if not which("sol2uml"):
        _log("sol2uml not found — skipping")
        return None
    out_file = output_dir / "fingerprint-class.svg"
    _log(f"sol2uml class → {out_file}")
    r = run(
        ["sol2uml", "class", str(source_root), "-o", str(out_file)],
        cwd=source_root,
        timeout=120,
    )
    if r.returncode == 0 and out_file.exists():
        return str(out_file)
    return None


# ── forge doc ───────────────────────────────────────────────────────────────

def _run_forge_doc(repo: Path, output_dir: Path) -> str | None:
    """Build forge doc. Returns output path or None."""
    if not which("forge"):
        return None
    _log("forge doc --build")
    doc_out = output_dir / "forge-doc"
    r = run(
        ["forge", "doc", "--build", "--out", str(doc_out)],
        cwd=repo,
        timeout=120,
    )
    if r.returncode == 0 and doc_out.exists():
        return str(doc_out)
    return None


# ── solidity-metrics ──────────────────────────────────────────────────────


def _run_solidity_metrics(source_root: Path, output_dir: Path) -> dict | None:
    """Run ``solidity-metrics`` and return parsed JSON, or None."""
    if not which("solidity-metrics"):
        _log("solidity-metrics not found — skipping")
        return None
    _log("solidity-metrics")
    sol_files = list(source_root.rglob("*.sol"))
    if not sol_files:
        return None
    r = run(
        ["solidity-metrics"] + [str(f) for f in sol_files] + ["--json"],
        cwd=source_root,
        timeout=120,
    )
    if r.returncode != 0 or not r.stdout:
        return None
    try:
        data = json.loads(r.stdout)
        save_raw(output_dir, "solidity-metrics", json.dumps(data, indent=2))
        return data
    except json.JSONDecodeError:
        save_raw(output_dir, "solidity-metrics", r.stdout)
        return None


# ── content scanning ────────────────────────────────────────────────────────

def _scan_source_content(source_files: list[Path]) -> tuple[
    list[str],   # categories
    list[str],   # ercs
    bool,        # assembly
    list[str],   # upgrade patterns
]:
    """Scan source file contents for bucket signals, ERCs, assembly, upgrades."""
    bucket_hits: dict[str, int] = dict.fromkeys(BUCKET_SIGNALS, 0)
    erc_hits: set[str] = set()
    assembly_found = False
    upgrade_matches: list[str] = []

    for f in source_files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue

        # Bucket signals
        for bucket, signals in BUCKET_SIGNALS.items():
            for sig in signals:
                if sig in text:
                    bucket_hits[bucket] += 1

        # ERC detection
        for erc, pattern in ERC_PATTERNS.items():
            if pattern.search(text):
                erc_hits.add(erc)

        # Assembly
        if ASSEMBLY_PATTERN.search(text):
            assembly_found = True

        # Upgrade patterns
        for m in UPGRADE_PATTERNS.finditer(text):
            token = m.group(0)
            if token not in upgrade_matches:
                upgrade_matches.append(token)

    # Determine categories from bucket hits — require ≥2 signal matches
    categories = [b for b, count in bucket_hits.items() if count >= 2]

    return categories, sorted(erc_hits), assembly_found, upgrade_matches


# ── orchestration ───────────────────────────────────────────────────────────

def run_surface_scan(
    repo: Path,
    scope: dict,
    environment: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Fingerprint:
    """
    Execute Pass 1 Surface Scan and return a populated Fingerprint.
    """
    fp = Fingerprint()

    # ── locate source ───────────────────────────────────────────────────
    source_root = _find_source_root(repo)
    _log(f"source root: {source_root.relative_to(repo)}")

    # ── classify files ──────────────────────────────────────────────────
    source_files, test_files, dep_files = _classify_sol_files(repo, source_root)

    fp.scope = Scope(
        contracts=[
            str(f.relative_to(repo)) for f in sorted(source_files)
        ],
        sourceContracts=len(source_files),
        dependencyContracts=len(dep_files),
        testContracts=len(test_files),
    )

    _log(
        f"files: {fp.scope.sourceContracts} source, "
        f"{fp.scope.testContracts} test, "
        f"{fp.scope.dependencyContracts} dep"
    )

    # ── filter to in-scope if specified ─────────────────────────────────
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])
    if in_scope:
        source_files = [
            f for f in source_files
            if any(s in str(f.relative_to(repo)) for s in in_scope)
        ]
    if out_scope:
        source_files = [
            f for f in source_files
            if not any(s in str(f.relative_to(repo)) for s in out_scope)
        ]

    # ── line count ──────────────────────────────────────────────────────
    nsloc = 0

    if not skip_tools:
        tokei_data = _run_tokei(source_root)
        if tokei_data:
            save_raw(output_dir, "tokei", json.dumps(tokei_data, indent=2))
            sol = tokei_data.get("Solidity", tokei_data.get("inner", {}))
            if isinstance(sol, dict):
                nsloc = sol.get("code", 0)

        if nsloc == 0:
            cloc_data = _run_cloc(source_root)
            if cloc_data:
                save_raw(output_dir, "cloc", json.dumps(cloc_data, indent=2))
                if "Solidity" in cloc_data:
                    nsloc = cloc_data["Solidity"].get("code", 0)

    if nsloc == 0:
        _log("counting nSLOC natively")
        nsloc = _count_nsloc_native(source_files)

    fp.scope.nsloc = nsloc
    _log(f"nSLOC: {nsloc}")

    # ── content scan ────────────────────────────────────────────────────
    categories, ercs, assembly, upgrades = _scan_source_content(source_files)

    fp.category = ", ".join(categories) if categories else ""
    fp.ercsDetected = ercs
    fp.assemblyUsed = assembly

    if upgrades:
        fp.upgradeModel = ", ".join(upgrades)

    _log(f"category: {fp.category or '(unclassified)'}")
    _log(f"ERCs: {ercs}")
    _log(f"assembly: {assembly}")
    if upgrades:
        _log(f"upgrade patterns: {upgrades}")

    # ── compiler info from environment.json ─────────────────────────────
    if environment:
        fp.compiler = Compiler(
            versions=environment.get("compilerVersions", []),
            optimizer=Optimizer(
                enabled=environment.get("optimizer", {}).get("enabled", False),
                runs=environment.get("optimizer", {}).get("runs", 0),
            ),
            viaIR=environment.get("viaIR", False),
        )

    # ── carry forward scope.json fields ─────────────────────────────────
    fp.chains = [
        c.get("name", "") for c in scope.get("chains", []) if c.get("name")
    ]

    # ── optional tool runs ──────────────────────────────────────────────
    if not skip_tools and output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)

        slither_out = _run_slither_summary(repo)
        save_raw(output_dir, "slither-human-summary", slither_out)
        if slither_out:
            # Parse ERCs from slither human-summary output
            for erc, pattern in ERC_PATTERNS.items():
                if pattern.search(slither_out) and erc not in fp.ercsDetected:
                    fp.ercsDetected.append(erc)
            fp.ercsDetected.sort()

        _run_sol2uml(source_root, output_dir)
        _run_forge_doc(repo, output_dir)
        _run_solidity_metrics(source_root, output_dir)

    return fp
