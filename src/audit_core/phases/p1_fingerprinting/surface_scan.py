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
        "bridgeTokens", "receiveTokens", "relayer", "dailyLimit",
        "originChain", "targetChain", "crossChain", "bridgeFrom",
        "bridgeTo", "externalId", "mapId",
    ],
    "governance-timelock": [
        "propose", "vote", "execute", "queue", "quorum",
    ],
    "oracle-adapter": [
        "latestRoundData", "getPrice", "twap", "sequencerUptimeFeed",
    ],
    "account-abstraction": [
        "validateUserOp", "validatePaymasterUserOp", "entryPoint", "EntryPoint",
        "IAccount", "IPaymaster", "paymaster", "bundler", "userOpHash",
    ],
    "hooks-plugins": [
        "beforeSwap", "afterSwap", "hookConfig", "callbackData",
    ],
    "upgradeable-modular": [
        "initialize", "_authorizeUpgrade", "diamondCut", "beacon",
    ],
}

# Discriminating signals per bucket (#1963). A bucket keyed only on GENERIC verbs
# — ``deposit``, ``stake``/``claim``, ``propose``/``vote``/``execute``/``queue``,
# ``initialize`` — mis-fires on protocols that share the vocabulary but not the
# protocol type. An ERC-4337 smart wallet / paymaster has ``deposit`` (EntryPoint
# stake), ``execute`` (batched calls) and ``initialize``, and was mislabelled
# ``vault-erc4626, staking-rewards, governance-timelock``. A bucket that defines
# discriminators is asserted only when at least one of them — the tokens that
# genuinely identify the type (the ERC-4626 conversion interface, a real reward
# accumulator, a governance quorum) — is present, not on generic verbs alone.
BUCKET_DISCRIMINATORS: dict[str, list[str]] = {
    "vault-erc4626": ["convertToShares", "convertToAssets", "totalAssets"],
    "staking-rewards": ["rewardPerToken", "earned"],
    "governance-timelock": ["quorum"],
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
    """Locate the main source directory (Solidity or Rust)."""
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and (
            any(candidate.rglob("*.sol")) or any(candidate.rglob("*.rs"))
        ):
            return candidate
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

        # Dependency files (lib/, node_modules) — checked first so upstream
        # library test/mock files aren't miscounted as project test contracts.
        if any(f.is_relative_to(d) for d in dep_dirs):
            dep_files.append(f)
        # Test files
        elif test_root and f.is_relative_to(test_root):
            test_files.append(f)
        elif any(p in ("test", "tests", "mock", "mocks") for p in parts):
            test_files.append(f)
        elif (f.name.endswith(".t.sol") or f.name.endswith("Test.sol")
              or f.name.endswith("Tests.sol")):
            # Suffix-based, not a bare "Test" prefix: startswith("Test") swept up
            # production contracts like TestnetBridge.sol / TestableVault.sol /
            # TestToken.sol, dropping them from the fingerprint scope and
            # under-reporting the attack surface. Misclassifying a test as source
            # is the safe direction; dropping a real contract is not. (#916)
            test_files.append(f)
        # Script files (forge scripts)
        elif "script" in parts or "scripts" in parts:
            dep_files.append(f)
        # Build artifacts (Hardhat / Typechain / cache)
        elif any(p in ("artifacts", "typechain-types", "typechain", "cache") for p in parts):
            dep_files.append(f)
        else:
            source_files.append(f)

    return source_files, test_files, dep_files


def _classify_rs_files(
    repo: Path, source_root: Path
) -> tuple[list[Path], list[Path], list[Path]]:
    """
    Walk the repo and classify .rs files into source, test, dependency.
    Returns (source_files, test_files, dep_files).
    """
    all_rs = list(repo.rglob("*.rs"))

    source_files: list[Path] = []
    test_files: list[Path] = []
    dep_files: list[Path] = []

    for f in all_rs:
        rel = str(f.relative_to(repo))

        # Skip build artefacts and vendored deps
        if any(part in rel for part in ("target/", ".cargo/", "node_modules/")):
            dep_files.append(f)
            continue

        # Test files
        if "/tests/" in rel or "/test/" in rel or f.name.startswith("test_"):
            test_files.append(f)
        else:
            source_files.append(f)

    return source_files, test_files, dep_files


# ── line counting ───────────────────────────────────────────────────────────

def _count_nsloc_native(files: list[Path]) -> int:
    """Count non-blank, non-comment lines (Solidity or Rust)."""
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
    # Track the SET of DISTINCT signal tokens matched per bucket (across all
    # files), not a raw count: the old per-file count let two files each merely
    # mentioning one generic word (``deposit``) reach the "≥2" bar and assert a
    # whole protocol category. A category needs ≥2 *distinct* signals. (#1963)
    bucket_signals_seen: dict[str, set[str]] = {b: set() for b in BUCKET_SIGNALS}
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
                    bucket_signals_seen[bucket].add(sig)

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

    categories = _resolve_categories(bucket_signals_seen)

    return categories, sorted(erc_hits), assembly_found, upgrade_matches


# ── positive system-class detection (#1966) ─────────────────────────────────
#
# The coarse BUCKET_SIGNALS categories describe a target by DeFi-flavoured
# keyword buckets. For a non-DeFi target (an ERC-4337 smart-account wallet) that
# is the wrong vocabulary: the report's System Overview should say what the system
# IS, derived from the interfaces / base contracts / mixins it actually
# implements. Each entry is ``label → tokens`` whose presence evidences it
# (interface names, base contracts, distinctive functions). Detection is
# interface/inheritance driven, not value-flow.
_SYSTEM_CLASS_PRIMARY: list[tuple[str, tuple[str, ...]]] = [
    # order = specificity; the first match names the primary system class
    ("ERC-4337 paymaster", ("validatePaymasterUserOp", "IPaymaster")),
    ("ERC-4337 smart-account wallet", ("validateUserOp", "IAccount")),
    ("Diamond (EIP-2535) proxy", ("diamondCut", "IDiamondCut")),
    ("ERC-4626 vault", ("convertToShares", "convertToAssets")),
]
_SYSTEM_CLASS_MIXINS: list[tuple[str, tuple[str, ...]]] = [
    ("MultiOwnable", ("MultiOwnable",)),
    ("ERC-1271 signatures", ("isValidSignature", "ERC1271", "IERC1271")),
    ("WebAuthn/passkey", ("WebAuthn", "passkey", "secp256r1", "P256")),
    ("UUPS-upgradeable", ("UUPSUpgradeable", "_authorizeUpgrade")),
    ("EIP-712 typed-data", ("EIP712", "DOMAIN_SEPARATOR")),
]


def _derive_system_class(source_files: list[Path]) -> str:
    """Compose a positive, code-derived system-class label. (#1966)

    Returns e.g. ``"ERC-4337 smart-account wallet (MultiOwnable, ERC-1271
    signatures, UUPS-upgradeable, WebAuthn/passkey)"`` — a description the report's
    System Overview can state instead of the DeFi keyword buckets. Empty when no
    distinctive interface set is present, so it only adds signal.
    """
    blobs: list[str] = []
    for f in source_files:
        try:
            blobs.append(f.read_text(errors="replace"))
        except OSError:
            continue
    text = "\n".join(blobs)

    def _present(tokens: tuple[str, ...]) -> bool:
        return any(tok in text for tok in tokens)

    primary = next(
        (label for label, toks in _SYSTEM_CLASS_PRIMARY if _present(toks)), "",
    )
    mixins = [label for label, toks in _SYSTEM_CLASS_MIXINS if _present(toks)]
    if primary and mixins:
        return f"{primary} ({', '.join(mixins)})"
    return primary or ", ".join(mixins)


def _resolve_categories(bucket_signals_seen: dict[str, set[str]]) -> list[str]:
    """Assert a protocol category from the distinct signals it matched. (#1963)

    A bucket needs ≥2 *distinct* signal tokens; a bucket that defines
    discriminators (``BUCKET_DISCRIMINATORS``) additionally needs at least one of
    them present, so a match resting only on generic verbs shared across protocol
    types (an ERC-4337 wallet's ``deposit``/``execute``/``initialize``) does not
    mislabel it a vault / staking / governance protocol.
    """
    categories: list[str] = []
    for bucket, seen in bucket_signals_seen.items():
        if len(seen) < 2:
            continue
        discriminators = BUCKET_DISCRIMINATORS.get(bucket)
        if discriminators and not seen.intersection(discriminators):
            continue
        categories.append(bucket)
    return categories


# ── Soroban / Rust content scanning ────────────────────────────────────────

SOROBAN_BUCKET_SIGNALS: dict[str, list[str]] = {
    "token": [
        "token::Client", "StellarAssetClient", "mint", "burn", "balance",
        "transfer", "approve", "allowance",
    ],
    "bridge-messaging": [
        "lz_receive", "endpoint", "send_compose", "oapp",
        "messaging_channel", "trusted_remote",
    ],
    "vault": [
        "deposit", "withdraw", "total_supply", "shares",
    ],
    "governance": [
        "propose", "vote", "execute", "quorum",
    ],
    "oracle-adapter": [
        "get_price", "last_price", "twap", "price_feed",
    ],
    "upgradeable": [
        "update_wasm", "set_admin", "upgrade",
    ],
}

SOROBAN_UNSAFE_PATTERNS = re.compile(
    r"\bunsafe\b|unwrap\(\)|expect\(|panic!\(|todo!\(",
)


def _build_soroban_sources(source_files: list[Path], repo: Path) -> list:
    """Read *source_files* into ``soroban.detectors.SourceFile`` records so the
    shared Soroban Rust scanner can operate over the scope-filtered file set."""
    from audit_core.soroban.detectors import SourceFile
    out = []
    for f in source_files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(f.relative_to(repo))
        except ValueError:
            rel = str(f)
        out.append(SourceFile(rel, text))
    return out


def _scan_soroban_content(source_files: list[Path]) -> tuple[
    list[str],   # categories
    bool,        # has unsafe / unwrap
    list[str],   # upgrade patterns
]:
    """Scan Rust/Soroban source files for protocol category signals."""
    bucket_hits: dict[str, int] = dict.fromkeys(SOROBAN_BUCKET_SIGNALS, 0)
    unsafe_found = False
    upgrade_matches: list[str] = []

    for f in source_files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue

        for bucket, signals in SOROBAN_BUCKET_SIGNALS.items():
            for sig in signals:
                if sig in text:
                    bucket_hits[bucket] += 1

        if SOROBAN_UNSAFE_PATTERNS.search(text):
            unsafe_found = True

        for m in re.finditer(r"update_wasm|set_admin|upgrade", text):
            token = m.group(0)
            if token not in upgrade_matches:
                upgrade_matches.append(token)

    categories = [b for b, count in bucket_hits.items() if count >= 2]
    return categories, unsafe_found, upgrade_matches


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
    framework = environment.get(
        "framework", (scope.get("target") or {}).get("framework", "")
    )
    # Record it on the artefact: 14 downstream sites read
    # `fingerprint.get("framework")` and five have no fallback, so their Soroban
    # branches could never fire while the key was absent. (#2742)
    fp.framework = str(framework or "")
    is_soroban = framework == "soroban"

    if is_soroban:
        source_files, test_files, dep_files = _classify_rs_files(repo, source_root)
    else:
        source_files, test_files, dep_files = _classify_sol_files(repo, source_root)

    # ── filter to in-scope if specified ─────────────────────────────────
    # Apply the scope filter *before* building fp.scope so contracts /
    # sourceContracts share the same (filtered) denominator as the nSLOC,
    # category, and ERC metrics computed from source_files below.
    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])
    scope_filtered = bool(in_scope or out_scope)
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

    # ── line count ──────────────────────────────────────────────────────
    # tokei/cloc measure the whole source_root; when a scope filter narrows
    # the contract set, count natively over the filtered files so nSLOC shares
    # the same denominator as scope.contracts / ERC detection.
    nsloc = 0

    if not skip_tools and not scope_filtered:
        tokei_data = _run_tokei(source_root)
        if tokei_data:
            save_raw(output_dir, "tokei", json.dumps(tokei_data, indent=2))
            lang_key = "Rust" if is_soroban else "Solidity"
            lang_data = tokei_data.get(lang_key, tokei_data.get("inner", {}))
            if isinstance(lang_data, dict):
                nsloc = lang_data.get("code", 0)

        if nsloc == 0:
            cloc_data = _run_cloc(source_root)
            if cloc_data:
                save_raw(output_dir, "cloc", json.dumps(cloc_data, indent=2))
                lang_key = "Rust" if is_soroban else "Solidity"
                if lang_key in cloc_data:
                    nsloc = cloc_data[lang_key].get("code", 0)

    if nsloc == 0:
        _log("counting nSLOC natively")
        nsloc = _count_nsloc_native(source_files)

    fp.scope.nsloc = nsloc
    _log(f"nSLOC: {nsloc}")

    # ── content scan ────────────────────────────────────────────────────
    if is_soroban:
        categories, unsafe, upgrades = _scan_soroban_content(source_files)
        fp.category = ", ".join(categories) if categories else ""
        fp.assemblyUsed = unsafe  # repurpose: signals unsafe/unwrap usage
        fp.ercsDetected = []  # no ERCs on Stellar
        if upgrades:
            fp.upgradeModel = ", ".join(upgrades)
        # Soroban p1 signals for the Phase 2 storage-TTL / panic-unwrap-DoS
        # trust boundaries and environment-audit assumptions (#1268). Reuse the
        # shared Soroban Rust scanner over the already scope-filtered files.
        from audit_core.soroban import source as _sb
        sb_sources = _build_soroban_sources(source_files, repo)
        fp.storagePatterns = _sb.storage_tier_counts(sb_sources)
        fp.panicCount, fp.unwrapCount = _sb.panic_unwrap_counts(sb_sources)
        _log(
            f"soroban signals: storagePatterns={fp.storagePatterns} "
            f"panicCount={fp.panicCount} unwrapCount={fp.unwrapCount}"
        )
    else:
        categories, ercs, assembly, upgrades = _scan_source_content(source_files)
        fp.category = ", ".join(categories) if categories else ""
        fp.ercsDetected = ercs
        fp.assemblyUsed = assembly
        if upgrades:
            fp.upgradeModel = ", ".join(upgrades)
        # Positive, code-derived system class from the interfaces/mixins present,
        # so the report describes what the target IS (e.g. an ERC-4337 wallet) and
        # not just the DeFi keyword buckets. (#1966)
        fp.compositionModel = _derive_system_class(source_files)

    _log(f"category: {fp.category or '(unclassified)'}")
    if not is_soroban:
        _log(f"ERCs: {fp.ercsDetected}")
        _log(f"assembly: {fp.assemblyUsed}")
    else:
        _log(f"unsafe/unwrap: {fp.assemblyUsed}")
    if upgrades:
        _log(f"upgrade patterns: {upgrades}")

    # ── compiler info from environment.json ─────────────────────────────
    if environment:
        fp.compiler = Compiler(
            versions=environment.get("compilerVersions", []),
            optimizer=Optimizer(
                enabled=(environment.get("optimizer") or {}).get("enabled", False),
                runs=(environment.get("optimizer") or {}).get("runs", 0),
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

        if not is_soroban:
            # Solidity-specific tools
            slither_out = _run_slither_summary(repo)
            save_raw(output_dir, "slither-human-summary", slither_out)
            if slither_out:
                for erc, pattern in ERC_PATTERNS.items():
                    if pattern.search(slither_out) and erc not in fp.ercsDetected:
                        fp.ercsDetected.append(erc)
                fp.ercsDetected.sort()

            _run_sol2uml(source_root, output_dir)
            _run_forge_doc(repo, output_dir)
            # Carry the parsed cyclomatic/complexity metrics onto the
            # Fingerprint (doc 1.2.1.6) instead of only saving raw output, so
            # complexity-driven prioritization (Q20) can consume them from
            # fingerprint.json. Stays empty on a degraded run (tool absent /
            # unparseable output → None).
            metrics = _run_solidity_metrics(source_root, output_dir)
            if metrics:
                fp.complexityMetrics = metrics

    return fp
