"""
Phase 1.2.4 — Pass 4: Dependency Scan

Identifies external dependencies (oracles, DEXes, bridges, lending,
proxy patterns, permit/EIP-712, OpenZeppelin modules) and maps each
to its known bug families → populates fingerprint.dependencies[]
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.models import Dependency
from audit_core.redact import redact
from audit_core.runner import log, run, save_raw, which

PHASE = "1.2.4"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── dependency definitions ──────────────────────────────────────────────────
# Each entry: (dependency name, type, regex pattern, bug families)

@dataclass
class _DepDef:
    name: str
    type: str
    pattern: re.Pattern
    bugFamilies: list[str]


# Every pattern must name the dependency it claims. Bare, extremely common
# Solidity identifiers (``verify``, ``getPrice``, ``exchange``, ``IVault``,
# ``IPool``, ``DataTypes``, ``nonces``) matched any self-contained contract, so a
# dependency-free staking contract was reported as depending on Pyth, Curve,
# MerkleProof, Aave and Balancer — handing Phase 2/4 whole bug-family sets
# ("Read-only reentrancy (Vyper)", "Virtual price manipulation") for code that
# touches none of them. A generated false alarm costs an auditor as much as a
# missed bug, so those alternatives are dropped; each dependency keeps only the
# tokens that actually identify it. (#2821)
_DEP_DEFS: list[_DepDef] = [
    # ── Oracles ──────────────────────────────────────────────────────────
    _DepDef(
        name="Chainlink",
        type="oracle",
        pattern=re.compile(
            r"\b(Chainlink|AggregatorV[23]Interface|AggregatorV3|latestRoundData"
            r"|getRoundData|AggregatorInterface)\b"
        ),
        bugFamilies=[
            "Staleness check missing",
            "Round completeness (answeredInRound < roundId)",
            "L2 sequencer uptime feed",
            "Decimal mismatch between feeds",
            "Price = 0 / negative price not handled",
        ],
    ),
    _DepDef(
        name="Pyth",
        type="oracle",
        pattern=re.compile(
            r"\b(IPyth|PythStructs|getPriceUnsafe|getEmaPrice"
            r"|PythOracle|getPriceNoOlderThan)\b"
        ),
        bugFamilies=[
            "Stale price (confidence interval)",
            "Price feed ID mismatch",
            "Update fee not paid",
            "Expo (exponent) handling",
        ],
    ),
    _DepDef(
        name="Redstone",
        type="oracle",
        pattern=re.compile(r"\b(RedstoneConsumerBase|getOracleNumericValueFromTxMsg)\b"),
        bugFamilies=[
            "Calldata manipulation",
            "Timestamp validation",
            "Signer set management",
        ],
    ),
    # ── DEX / AMM ────────────────────────────────────────────────────────
    _DepDef(
        name="Uniswap V2",
        type="dex",
        pattern=re.compile(
            r"\b(IUniswapV2Router|IUniswapV2Pair|IUniswapV2Factory"
            r"|UniswapV2Library|getAmountsOut|getAmountOut"
            r"|swapExactTokensForTokens)\b"
        ),
        bugFamilies=[
            "Spot-price manipulation via reserves",
            "Sandwich attacks",
            "Fee-on-transfer token handling",
            "Deadline not enforced",
        ],
    ),
    _DepDef(
        name="Uniswap V3",
        type="dex",
        pattern=re.compile(
            r"\b(IUniswapV3Pool|ISwapRouter|INonfungiblePositionManager"
            r"|IQuoterV2|exactInput|exactOutput|UniswapV3"
            r"|TickMath|SqrtPriceMath)\b"
        ),
        bugFamilies=[
            "Sandwich attacks",
            "TWAP manipulation (low liquidity)",
            "Tick range miscalculation",
            "Fee tier mismatch",
            "Slippage protection missing",
        ],
    ),
    _DepDef(
        name="Balancer",
        type="dex",
        pattern=re.compile(
            r"\b(IBalancerVault|IBalancerPool|BalancerFlashLoan"
            r"|joinPool|exitPool)\b"
        ),
        bugFamilies=[
            "Read-only reentrancy (rate manipulation)",
            "Flash loan price manipulation",
            "Pool join/exit rounding",
        ],
    ),
    _DepDef(
        name="Curve",
        type="dex",
        pattern=re.compile(
            r"\b(ICurve|ICurvePool|CurvePool|get_dy"
            r"|remove_liquidity_one_coin|StableSwap)\b"
        ),
        bugFamilies=[
            "Read-only reentrancy (Vyper)",
            "Virtual price manipulation",
            "Imbalanced pool attacks",
        ],
    ),
    # ── Lending ──────────────────────────────────────────────────────────
    _DepDef(
        name="Aave",
        type="lending",
        pattern=re.compile(
            r"\b(IAave|ILendingPool|IPoolAddressesProvider"
            r"|aToken|FlashLoanSimpleReceiverBase)\b"
        ),
        bugFamilies=[
            "Interest rate model assumptions",
            "Liquidation threshold changes",
            "Flash loan availability",
            "eMode configuration",
        ],
    ),
    _DepDef(
        name="Compound",
        type="lending",
        pattern=re.compile(
            r"\b(CToken|CErc20|CEther|Comptroller|ICompound"
            r"|borrowRatePerBlock|supplyRatePerBlock|CometMainInterface)\b"
        ),
        bugFamilies=[
            "Exchange rate manipulation",
            "Interest accrual timing",
            "Comptroller state mismatch",
            "cToken rounding",
        ],
    ),
    _DepDef(
        name="Morpho",
        type="lending",
        pattern=re.compile(r"\b(IMorpho|MorphoBlue|IMorphoCallbacks|Id\b.*market)\b"),
        bugFamilies=[
            "Market parameter manipulation",
            "Interest rate model assumptions",
            "Oracle selection",
        ],
    ),
    # ── Bridge / Messaging ───────────────────────────────────────────────
    _DepDef(
        name="LayerZero",
        type="bridge",
        pattern=re.compile(
            r"\b(LayerZero|ILayerZeroEndpoint|lzReceive|lzSend"
            r"|ILayerZeroReceiver|trustedRemote|LzApp|OApp)\b"
        ),
        bugFamilies=[
            "Message replay",
            "trustedRemote misconfiguration",
            "Gas limit manipulation",
            "Cross-chain state sync failure",
            "Blocked message queue",
        ],
    ),
    _DepDef(
        name="Chainlink CCIP",
        type="bridge",
        pattern=re.compile(
            r"\b(CCIP|ccipReceive|ccipSend|IRouterClient"
            r"|CCIPReceiver|Client\.EVM2AnyMessage)\b"
        ),
        bugFamilies=[
            "Message replay",
            "Router address spoofing",
            "Token pool mismatch",
            "Gas limit insufficient",
        ],
    ),
    _DepDef(
        name="Hyperlane",
        type="bridge",
        pattern=re.compile(r"\b(IMailbox|IInterchainSecurityModule|Hyperlane|handle\b.*origin)\b"),
        bugFamilies=[
            "ISM misconfiguration",
            "Origin chain spoofing",
            "Message replay",
        ],
    ),
    _DepDef(
        name="Wormhole",
        type="bridge",
        pattern=re.compile(r"\b(IWormhole|parseAndVerifyVM|wormholeRelayer|Wormhole)\b"),
        bugFamilies=[
            "VAA replay",
            "Guardian set validation",
            "Chain ID mismatch",
        ],
    ),
    # ── ERC-4626 Vault ───────────────────────────────────────────────────
    _DepDef(
        name="ERC-4626",
        type="vault-standard",
        pattern=re.compile(
            r"\b(ERC4626|IERC4626|convertToShares|convertToAssets"
            r"|previewDeposit|previewMint|previewWithdraw|previewRedeem"
            r"|maxDeposit|maxMint|maxWithdraw|maxRedeem)\b"
        ),
        bugFamilies=[
            "Share inflation (first depositor attack)",
            "Rounding direction (deposit up, withdraw down)",
            "Preview vs execution divergence",
            "Empty vault edge case",
        ],
    ),
    # ── Proxy / Upgradeable ──────────────────────────────────────────────
    _DepDef(
        name="Proxy (UUPS)",
        type="proxy",
        pattern=re.compile(
            r"\b(UUPSUpgradeable|_authorizeUpgrade|proxiableUUID)\b"
        ),
        bugFamilies=[
            "Storage collision (ERC-1967 slots)",
            "Initializer re-entrancy / double init",
            "Implementation not locked (self-destruct)",
            "upgradeToAndCall authorization bypass",
        ],
    ),
    _DepDef(
        name="Proxy (Transparent)",
        type="proxy",
        pattern=re.compile(
            r"\b(TransparentUpgradeableProxy|ProxyAdmin|ERC1967Proxy)\b"
        ),
        bugFamilies=[
            "Storage collision",
            "Admin vs user function selector clash",
            "Initializer safety",
        ],
    ),
    _DepDef(
        name="Proxy (Beacon)",
        type="proxy",
        pattern=re.compile(r"\b(BeaconProxy|UpgradeableBeacon|IBeacon)\b"),
        bugFamilies=[
            "Beacon owner hijack",
            "Storage collision across implementations",
            "Initializer safety",
        ],
    ),
    _DepDef(
        name="Proxy (Diamond/EIP-2535)",
        type="proxy",
        pattern=re.compile(
            r"\b(DiamondCut|IDiamondCut|DiamondLoupe|LibDiamond"
            r"|FacetCut|diamondCut)\b"
        ),
        bugFamilies=[
            "Storage collision between facets",
            "Function selector clashing",
            "Facet initialization ordering",
            "diamondCut authorization",
        ],
    ),
    # ── Signature / Permit ───────────────────────────────────────────────
    _DepDef(
        name="EIP-712 / Permit",
        type="signature",
        pattern=re.compile(
            r"\b(EIP712|permit|ECDSA\.recover|ecrecover|SignatureChecker"
            r"|DOMAIN_SEPARATOR|_useNonce|ERC20Permit)\b"
        ),
        bugFamilies=[
            "Signature replay (cross-chain / cross-contract)",
            "Domain separator not chain-aware",
            "Nonce management (front-run permit + transferFrom)",
            "Signature malleability (s-value)",
            "ecrecover returns address(0)",
        ],
    ),
    _DepDef(
        name="MerkleProof",
        type="signature",
        pattern=re.compile(r"\b(MerkleProof|merkleRoot|multiProofVerify)\b"),
        bugFamilies=[
            "Leaf vs internal node collision (second preimage)",
            "Multi-claim (no leaf uniqueness enforced)",
            "Root update without invalidating old proofs",
        ],
    ),
    # ── OpenZeppelin modules ─────────────────────────────────────────────
    # Matched as a *statement*, not a line: the previous ``import\s+.*openzeppelin``
    # form used ``.``, which never crosses a newline, so the wrapped named-import
    # shape emitted by ``forge fmt`` —
    #   ``import {\n    AccessControl\n} from "@openzeppelin/…/AccessControl.sol";``
    # — produced no detection at all and the target read as access-control-free /
    # guard-free to every later phase. ``[^;]*?`` spans line breaks but stops at
    # the statement terminator, so one ``import`` can never reach into the next.
    # (#2826)
    _DepDef(
        name="OpenZeppelin AccessControl",
        type="access-control",
        pattern=re.compile(r"\bimport\b[^;]*?openzeppelin[^;]*?AccessControl"),
        bugFamilies=[
            "DEFAULT_ADMIN_ROLE not properly managed",
            "Role admin misconfiguration",
            "Missing role checks on critical functions",
        ],
    ),
    _DepDef(
        name="OpenZeppelin ReentrancyGuard",
        type="security",
        pattern=re.compile(r"\bimport\b[^;]*?openzeppelin[^;]*?ReentrancyGuard"),
        bugFamilies=[
            "Cross-contract reentrancy (guard only protects same contract)",
            "Read-only reentrancy not covered",
        ],
    ),
    _DepDef(
        name="OpenZeppelin Pausable",
        type="security",
        pattern=re.compile(r"\bimport\b[^;]*?openzeppelin[^;]*?Pausable"),
        bugFamilies=[
            "Pause/unpause authorization",
            "Functions missing whenNotPaused modifier",
        ],
    ),
]


# ── OpenZeppelin import scanner ─────────────────────────────────────────────
# Statement-scoped for the same reason as the OZ dependency patterns above: the
# ``import`` keyword and its path sit on different physical lines in the wrapped
# named-import form, so the old line-bound ``.*`` matched nothing and the
# ``openzeppelin-imports`` raw artifact was silently never written. (#2826)

_OZ_IMPORT_PATTERN = re.compile(
    r"""\bimport\b[^;]*?["'](@openzeppelin/[^"']+|openzeppelin-[^"']+)["']""",
)

# ── Hardcoded addresses (chain-specific assumptions) ────────────────────────

_HARDCODED_ADDR_PATTERN = re.compile(
    r"\b(0x[0-9a-fA-F]{40})\b"
)


# ── per-file scan ───────────────────────────────────────────────────────────

@dataclass
class _FileScanResult:
    path: str = ""
    deps_found: list[str] = field(default_factory=list)  # dep names
    oz_imports: list[str] = field(default_factory=list)
    hardcoded_addresses: list[str] = field(default_factory=list)


def _blank_comments(text: str) -> str:
    """Blank ``//`` and ``/* */`` comments to spaces, preserving length. (#3010)

    Offsets and line numbers are unchanged, so a caller can still map a match
    back to the real source.

    String literals are deliberately KEPT: an import path is a string literal
    (``import "@openzeppelin/contracts/access/AccessControl.sol"``) and is the
    primary evidence for most dependency patterns, so blanking literals would
    trade a prose false positive for losing every import-based detection. A
    quote-aware scan still prevents a ``//`` inside a literal from starting a
    comment.
    """
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            quote = c
            i += 1
            while i < n and text[i] != quote:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
            i += 1                      # step past the closing quote
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            for j in range(i, end):
                if text[j] != "\n":
                    out[j] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def _scan_file(path: Path, rel: str) -> _FileScanResult:
    """Scan a single Solidity file for dependency patterns."""
    result = _FileScanResult(path=rel)
    try:
        raw_text = path.read_text(errors="replace")
    except OSError:
        return result

    # Dependency patterns were matched against the RAW file, comments included —
    # unlike the sibling p1 detectors, which strip first — so ordinary NatSpec
    # prose ("see the Chainlink oracle docs", "TODO: migrate off Uniswap")
    # registered a dependency the contract does not use. Blanking is
    # length-preserving, so every offset/line the rest of this function derives
    # still points at the real source. (#3010)
    text = _blank_comments(raw_text)

    for dep_def in _DEP_DEFS:
        if dep_def.pattern.search(text):
            if dep_def.name not in result.deps_found:
                result.deps_found.append(dep_def.name)

    for m in _OZ_IMPORT_PATTERN.finditer(text):
        imp = m.group(1)
        if imp not in result.oz_imports:
            result.oz_imports.append(imp)

    # Hardcoded addresses: the blanked text has already dropped every comment —
    # trailing ``// …`` tails and the opening ``/*`` line included — so a
    # documented or decommissioned address no longer counts as a hardcoded
    # dependency. The line-prefix filter that used to stand in for that
    # (``stripped.startswith("//") or stripped.startswith("*")``) is both
    # redundant and unsound: it never saw a comment tail, and it dropped whole
    # lines of real code — a wrapped expression continued with ``* uint256(
    # uint160(0x…))`` starts with ``*``, so its address literal vanished from
    # the artifact and a chain-specific assumption read as absent. Run the
    # pattern over the blanked text directly. (#3227)
    for m in _HARDCODED_ADDR_PATTERN.finditer(text):
        addr = m.group(1)
        if addr not in result.hardcoded_addresses:
            result.hardcoded_addresses.append(addr)

    return result


# ── source file collection ──────────────────────────────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")

# ── pruned, symlink-safe file walk ──────────────────────────────────────────
# ``Path.rglob`` follows directory symlinks (a cycle can hang the scan) and
# descends every tree — including large vendored/build dirs (``node_modules``,
# Foundry ``lib``, Rust ``target``) that hold no in-scope source and are only
# discarded afterwards. Walk with ``os.walk`` instead: ``followlinks=False``
# stops a symlink loop, and pruning the excluded directory names in place means
# those trees are never descended.

# Pruned at any depth: vendored JS deps, Rust build output, and VCS metadata —
# none can hold in-scope source.
_ALWAYS_PRUNE_DIRS = frozenset({"node_modules", "target", ".git", ".hg", ".svn"})

# Vendored / third-party trees, recognised at ANY depth. Only a root-level
# ``lib``/``node_modules`` counted before, and Soldeer's ``dependencies/``
# install root (Foundry's current package manager) was neither pruned nor
# filtered — so a monorepo's ``packages/core/lib/…`` and *every* Soldeer
# project's vendored contracts were inventoried as project source: a plain vault
# came back as UUPS-upgradeable on the evidence of a vendored OpenZeppelin file
# alone, and on a real repo every vendored file landed in ``Dependency.files``.
# Mirrors the sibling surface_scan's any-depth rule. (#3013)
_DEP_PATH_PARTS = frozenset({
    "lib", "libs", "node_modules", "vendor", "third_party", "dependencies",
})

# For the .sol sweep, also prune (at any depth) the vendored trees above and the
# test/mock/script dirs that ``_collect_source_files`` already discards — pruning
# them is result-identical but avoids descending the tree.
# ``target`` is a Rust/Cargo build-dir concept that never holds ``.sol``; a repo
# with a developer-named ``target/`` source dir may legitimately hold in-scope
# Solidity, so it is excluded from the .sol prune set (the Rust/.rs sweeps keep
# their own ``target`` guard).
_SOL_PRUNE_DIRS = (_ALWAYS_PRUNE_DIRS - {"target"}) | _DEP_PATH_PARTS | {
    "test", "tests", "mock", "mocks", "script", "scripts",
}


def _walk_files(
    root: Path,
    *,
    suffix: str = "",
    name: str = "",
    prune: frozenset[str] = _ALWAYS_PRUNE_DIRS,
) -> Iterator[Path]:
    """Yield files under *root*, pruning excluded dirs; never follows symlinks.

    Directory names in *prune* are pruned from the walk at any depth (the
    root-only ``prune_top`` variant is gone: vendored trees are now recognised
    at any depth, #3013). ``followlinks=False`` keeps a directory-symlink cycle
    from hanging the scan. Matches by exact file *name* (e.g. ``Cargo.toml``) or
    by *suffix* (e.g. ``.sol``); yields every file when neither is given.
    """
    root_str = os.fspath(root)
    for dirpath, dirnames, filenames in os.walk(root_str, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in prune]
        for fn in filenames:
            if name and fn != name:
                continue
            if suffix and not fn.endswith(suffix):
                continue
            yield Path(dirpath) / fn


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _collect_source_files(repo: Path, source_root: Path | None = None) -> list[Path]:
    """Collect source .sol files under *source_root*, excluding tests and deps.

    The walk always started at ``repo``, so the ``src``/``contracts``/… root
    ``_find_source_root`` resolved was computed, logged and then ignored: a
    Hardhat repo logged ``source root: contracts`` while a sibling
    ``examples/Legacy.sol`` was scanned anyway and its dependencies merged into
    ``fingerprint.dependencies`` — the operator reading the log believed the
    scan was confined. Honour the root the caller resolved, the way the sibling
    control_plane_scan already does (#3002). ``source_root`` defaults to *repo*
    so a caller that has not resolved one keeps the repo-wide sweep. (#3229)
    """
    root = Path(source_root) if source_root and Path(source_root).is_dir() else repo
    all_sol = list(_walk_files(root, suffix=".sol", prune=_SOL_PRUNE_DIRS))

    source_files = []
    for f in all_sol:
        parts = f.relative_to(repo).parts
        # Vendored trees (Foundry ``lib/``, npm ``node_modules/``, Soldeer
        # ``dependencies/``) at any depth — the walk prunes them, this filter
        # catches anything reached by another route. (#3013)
        if any(p in _DEP_PATH_PARTS for p in parts[:-1]):
            continue
        if any(p in ("test", "tests", "mock", "mocks") for p in parts):
            continue
        # Suffix-based, not a bare "Test" prefix: ``startswith("Test")`` swept up
        # production contracts like TestnetBridge.sol / TestableVault.sol /
        # TestToken.sol, dropping them from the whole dependency scan — a
        # TestnetBridge's LayerZero dependency and its five bug families never
        # reached the fingerprint, so the bridge lane was never opened. Same rule
        # (and same defect) as surface_scan #916. (#2828)
        if (f.name.endswith(".t.sol") or f.name.endswith("Test.sol")
                or f.name.endswith("Tests.sol")):
            continue
        if "script" in parts or "scripts" in parts:
            continue
        source_files.append(f)
    return source_files


# ── build dependencies list ─────────────────────────────────────────────────

#: npm package name → the `_DEP_DEFS` display names it provides.
#:
#: The two halves of a dependency reached the artefact as disconnected entries.
#: `_DEP_DEFS` names are DISPLAY names ("OpenZeppelin AccessControl", "Uniswap
#: V2"); an npm package is named `@openzeppelin/contracts`. The lookup is exact
#: name equality, so no npm package name can ever equal a `_DEP_DEFS.name` —
#: `bugFamilies` was structurally always `[]` for an npm-seeded entry, and
#: `files` always `[]` for the same reason, while the SAME library detected from
#: source landed under a second key with files and no npm identity. Version was
#: never the cause. (#3564)
_NPM_TO_DEP_DEFS: dict[str, tuple[str, ...]] = {
    "@openzeppelin/contracts": (
        "OpenZeppelin AccessControl", "OpenZeppelin ReentrancyGuard",
        "OpenZeppelin Pausable", "MerkleProof", "EIP-712 / Permit",
        "Proxy (UUPS)", "Proxy (Transparent)", "Proxy (Beacon)", "ERC-4626",
    ),
    "@openzeppelin/contracts-upgradeable": (
        "OpenZeppelin AccessControl", "OpenZeppelin ReentrancyGuard",
        "OpenZeppelin Pausable", "Proxy (UUPS)", "Proxy (Transparent)",
        "Proxy (Beacon)",
    ),
    "@chainlink/contracts": ("Chainlink",),
    "@chainlink/contracts-ccip": ("Chainlink CCIP",),
    "@pythnetwork/pyth-sdk-solidity": ("Pyth",),
    "@redstone-finance/evm-connector": ("Redstone",),
    "@uniswap/v2-core": ("Uniswap V2",),
    "@uniswap/v2-periphery": ("Uniswap V2",),
    "@uniswap/v3-core": ("Uniswap V3",),
    "@uniswap/v3-periphery": ("Uniswap V3",),
    "@balancer-labs/v2-interfaces": ("Balancer",),
    "@aave/core-v3": ("Aave",),
    "@aave/protocol-v2": ("Aave",),
    "@layerzerolabs/solidity-examples": ("LayerZero",),
    "@hyperlane-xyz/core": ("Hyperlane",),
    "@wormhole-foundation/wormhole-solidity-sdk": ("Wormhole",),
    "@morpho-org/morpho-blue": ("Morpho",),
    "solmate": ("ERC-4626",),
    "@solidstate/contracts": ("Proxy (Diamond/EIP-2535)",),
}


def bug_families_for_npm(name: str) -> list[str]:
    """The bug families an npm package brings in. Pure. (#3564)"""
    families: list[str] = []
    for display in _NPM_TO_DEP_DEFS.get(name, ()):
        d = next((x for x in _DEP_DEFS if x.name == display), None)
        for bf in (d.bugFamilies if d else ()):
            if bf not in families:
                families.append(bf)
    return families


def _resolved_versions(repo: Path) -> dict[str, str]:
    """Package name → the version actually installed, across every project root.

    `_read_lib_package` already reads this; it only ever fed a `< fixed_in`
    advisory comparison whose output went to a raw text file. (#3564)
    """
    out: dict[str, str] = {}
    roots = [repo]
    try:
        from audit_core.phases.p0_scoping.scope_recon import project_roots
        roots = project_roots(repo) or [repo]
    except Exception:  # pragma: no cover - defensive, never blocks the scan
        pass
    for root in roots:
        for sub in _vendored_package_dirs(root):
            name, version = _read_lib_package(sub)
            if name and version and name not in out:
                out[name] = version
    return out


def _build_dependencies(
    scan_results: list[_FileScanResult],
    scope_deps: list[dict],
    resolved: dict[str, str] | None = None,
) -> list[Dependency]:
    """Assemble dependency list from scan results, merging files per dep."""
    dep_map: dict[str, Dependency] = {}

    # Seed from scope.json dependencies. ``ScopeDependency`` has no
    # ``bugFamilies`` field, so resolve known bug families from the registry
    # (_DEP_DEFS) at seed time — otherwise the merge guard below
    # (``if dep_name not in dep_map``) blocks enrichment for any dep named in
    # scope, permanently leaving its bug families empty.
    for sd in scope_deps:
        name = sd.get("name", "")
        if name:
            dep_def = next((d for d in _DEP_DEFS if d.name == name), None)
            bug_families = list(sd.get("bugFamilies") or [])
            if not bug_families and dep_def:
                bug_families = list(dep_def.bugFamilies)
            # The npm↔display alias, so an `@openzeppelin/contracts` entry can
            # reach the registry it could never match by name. (#3564)
            if not bug_families:
                bug_families = bug_families_for_npm(name)
            dep_map[name] = Dependency(
                name=name,
                type=sd.get("type", "") or (dep_def.type if dep_def else ""),
                bugFamilies=bug_families,
                declaredRange=str(sd.get("version") or ""),
                resolved=resolved.get(name, "") if resolved else "",
            )

    # Build from scan results
    for res in scan_results:
        for dep_name in res.deps_found:
            if dep_name not in dep_map:
                # Find the definition
                dep_def = next((d for d in _DEP_DEFS if d.name == dep_name), None)
                if dep_def:
                    dep_map[dep_name] = Dependency(
                        name=dep_name,
                        type=dep_def.type,
                        bugFamilies=list(dep_def.bugFamilies),
                    )
            if dep_name in dep_map:
                if res.path not in dep_map[dep_name].files:
                    dep_map[dep_name].files.append(res.path)

    # The npm-declared half carries the identity and version; the source-detected
    # half carries the files. Cross the alias so the npm entry names the files
    # its own library was imported in, instead of the artefact shipping two
    # disconnected entries for one dependency. (#3564)
    for npm_name, displays in _NPM_TO_DEP_DEFS.items():
        entry = dep_map.get(npm_name)
        if entry is None:
            continue
        for display in displays:
            other = dep_map.get(display)
            for f in (other.files if other else ()):
                if f not in entry.files:
                    entry.files.append(f)

    return sorted(dep_map.values(), key=lambda d: d.name)


def _collect_oz_imports(scan_results: list[_FileScanResult]) -> list[str]:
    """Collect all unique OpenZeppelin imports across files."""
    imports: list[str] = []
    for res in scan_results:
        for imp in res.oz_imports:
            if imp not in imports:
                imports.append(imp)
    return sorted(imports)


# ── vendored dependency advisory cross-reference ────────────────────────────
# Foundry projects vendor dependencies as git submodules under ``lib/`` (or, with
# Soldeer, under ``dependencies/``) and frequently ship no ``package.json`` — so
# ``npm audit`` / ``yarn audit`` give them zero dependency-CVE coverage. Doc
# 1.2.4 requires checking those pinned versions against known advisories. This is
# a small, built-in, offline advisory set (no network dependency): each entry
# matches a vendored package by its ``package.json`` name or its vendored
# directory name and flags it when the detected version is below the patched
# release. ``fixed_in=None`` marks a version-independent design caveat (flagged
# on presence alone).

@dataclass
class _LibAdvisory:
    package: str  # canonical package name (for display)
    aliases: tuple[str, ...]  # package.json "name" / lib dir names that match
    fixed_in: tuple[int, ...] | None  # first patched version; None => always
    advisory: str
    bugFamilies: list[str] = field(default_factory=list)


@dataclass
class _LibAdvisoryHit:
    package: str  # matched name (package.json name or dir name)
    path: str  # repo-relative path to the vendored lib dir
    version: str  # detected version string ("" if undetermined)
    advisory: str
    bugFamilies: list[str] = field(default_factory=list)


_LIB_ADVISORIES: list[_LibAdvisory] = [
    _LibAdvisory(
        package="@openzeppelin/contracts",
        aliases=(
            "@openzeppelin/contracts",
            "openzeppelin-contracts",
            "openzeppelin",
        ),
        fixed_in=(4, 9, 3),
        advisory=(
            "OpenZeppelin Contracts < 4.9.3 has known security advisories "
            "(e.g. Base64 dirty-memory read GHSA-9vx6-7xxf-x967; earlier "
            "MerkleProof multiproof / ECDSA / proxy issues). Upgrade to >= 4.9.3."
        ),
        bugFamilies=[
            "Vendored OpenZeppelin below patched release (< 4.9.3)",
            "Known upstream advisory in pinned submodule",
        ],
    ),
    _LibAdvisory(
        package="@openzeppelin/contracts-upgradeable",
        aliases=(
            "@openzeppelin/contracts-upgradeable",
            "openzeppelin-contracts-upgradeable",
        ),
        fixed_in=(4, 9, 3),
        advisory=(
            "OpenZeppelin Contracts (Upgradeable) < 4.9.3 has known security "
            "advisories. Upgrade to >= 4.9.3."
        ),
        bugFamilies=[
            "Vendored OpenZeppelin (upgradeable) below patched release (< 4.9.3)",
            "Known upstream advisory in pinned submodule",
        ],
    ),
    _LibAdvisory(
        package="solmate",
        aliases=("solmate",),
        fixed_in=None,  # version-independent design caveat
        advisory=(
            "Solmate SafeTransferLib does not verify that the token address "
            "contains contract code, so transfers/approvals to a non-contract "
            "address silently succeed. Guard with an explicit code-existence "
            "check (or use a verified-safe wrapper such as OZ SafeERC20)."
        ),
        bugFamilies=[
            "SafeTransferLib missing contract-existence check",
            "Silent success on transfer to non-contract address",
        ],
    ),
]

_SEMVER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


def _parse_semver(v: str | None) -> tuple[int, ...] | None:
    """Extract a comparable version tuple from a version string, or None."""
    if not v:
        return None
    m = _SEMVER_RE.search(v)
    if not m:
        return None
    return tuple(int(g) for g in m.groups() if g is not None)


def _advisory_matches(adv: _LibAdvisory, pkg_name: str | None, dir_name: str) -> bool:
    """Match a vendored dep against an advisory by package.json name or dir."""
    candidates = {a.lower() for a in adv.aliases}
    candidates.add(adv.package.lower())
    if pkg_name and pkg_name.lower() in candidates:
        return True
    return dir_name.lower() in candidates


def _read_lib_package(sub: Path) -> tuple[str | None, str]:
    """Return (name, version) from ``<sub>/package.json``; ("", "") tolerant."""
    pkg = sub / "package.json"
    if not pkg.is_file():
        return None, ""
    try:
        data = json.loads(pkg.read_text(errors="replace"))
    except (OSError, ValueError):
        return None, ""
    if not isinstance(data, dict):
        return None, ""
    name = data.get("name")
    version = data.get("version")
    return (
        name if isinstance(name, str) else None,
        version if isinstance(version, str) else "",
    )


def _vendored_package_dirs(repo: Path) -> list[Path]:
    """Return every vendored package directory, across install layouts.

    Anchoring the advisory cross-reference to ``lib/`` alone gave Soldeer
    projects — Foundry's current package manager, which installs to
    ``dependencies/`` — *zero* dependency-CVE coverage: they ship no root
    ``package.json`` either, so npm/yarn audit never runs for them and a
    known-vulnerable pinned OpenZeppelin read as clean. Cover the three layouts:
    Foundry submodules under ``lib/``, Soldeer under ``dependencies/``, and npm
    under ``node_modules/`` — where a scoped package (``@openzeppelin/contracts``)
    lives one level deeper. (#3014)
    """
    dirs: list[Path] = []
    for root_name in ("lib", "dependencies", "node_modules"):
        root = repo / root_name
        if not root.is_dir():
            continue
        try:
            subs = sorted(root.iterdir())
        except OSError:
            continue
        for sub in subs:
            if not sub.is_dir():
                continue
            if root_name == "node_modules" and sub.name.startswith("@"):
                try:
                    dirs.extend(s for s in sorted(sub.iterdir()) if s.is_dir())
                except OSError:
                    pass
                continue
            dirs.append(sub)
    return dirs


def _scan_lib_advisories(repo: Path) -> list[_LibAdvisoryHit]:
    """Cross-reference vendored dependency trees against the advisory set.

    Degrades gracefully: returns ``[]`` when no vendored root exists, and skips
    version-gated advisories when no version can be determined (avoids
    false positives on submodule pins that expose only a commit SHA).
    """
    hits: list[_LibAdvisoryHit] = []
    for sub in _vendored_package_dirs(repo):
        pkg_name, version = _read_lib_package(sub)
        parsed = _parse_semver(version)
        rel = str(sub.relative_to(repo))
        for adv in _LIB_ADVISORIES:
            if not _advisory_matches(adv, pkg_name, sub.name):
                continue
            if adv.fixed_in is None:
                vulnerable = True
            elif parsed is not None:
                vulnerable = parsed < adv.fixed_in
            else:
                vulnerable = False  # unknown version → degrade gracefully
            if vulnerable:
                hits.append(
                    _LibAdvisoryHit(
                        package=pkg_name or sub.name,
                        path=rel,
                        version=version,
                        advisory=adv.advisory,
                        bugFamilies=list(adv.bugFamilies),
                    )
                )
    return hits


# ── dependency CVE audit ────────────────────────────────────────────────────

def _run_dep_audit(repo: Path, output_dir: Path | None) -> None:
    """Run npm/yarn audit for JS CVEs, then cross-reference vendored ``lib/``
    submodule versions against a built-in advisory set.

    The lib/ check runs unconditionally (offline, no network): Foundry repos
    frequently have no ``package.json``, so npm/yarn audit alone leaves their
    vendored dependencies with zero dependency-CVE coverage.
    """
    pkg = repo / "package.json"
    if pkg.exists():
        if which("npm"):
            _log("npm audit")
            r = run(["npm", "audit", "--json"], cwd=repo, timeout=120)
            raw = (r.stdout or "") + (r.stderr or "")
            if raw.strip():
                # On registry-auth failure these tools can echo a configured
                # credential-bearing private-registry URL into stderr — redact
                # before persisting (this artifact feeds outward-facing output).
                save_raw(output_dir, "npm-audit", redact(raw))
        elif which("yarn"):
            _log("yarn audit")
            r = run(["yarn", "audit", "--json"], cwd=repo, timeout=120)
            raw = (r.stdout or "") + (r.stderr or "")
            if raw.strip():
                save_raw(output_dir, "yarn-audit", redact(raw))

    # Vendored lib/ submodule advisories (Foundry) — offline cross-reference
    lib_hits = _scan_lib_advisories(repo)
    if lib_hits:
        _log(f"lib/ dependency advisories: {len(lib_hits)}")
        save_raw(
            output_dir,
            "lib-advisories",
            "\n".join(
                f"{h.package} {h.version or '(version unknown)'} "
                f"[{h.path}]: {h.advisory}"
                for h in lib_hits
            ),
        )


# ── orchestration ───────────────────────────────────────────────────────────

def run_dependency_scan(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    provenance: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> list[Dependency]:
    """
    Execute Pass 4 Dependency Scan and return list of Dependencies.
    """
    # Detect Soroban from scope or fingerprint. ``target`` may be present-but-
    # null (``{"target": null}``), so guard with ``or {}`` — a bare
    # ``.get("target", {})`` default applies only when the key is absent.
    fw = ((scope.get("target") or {}).get("framework") or "").lower()
    if not fw:
        fw = (fingerprint.get("framework") or "").lower()
    is_soroban = "soroban" in fw

    if is_soroban:
        return _run_soroban_dependency_scan(
            repo, scope, provenance,
            output_dir=output_dir, skip_tools=skip_tools,
        )

    source_root = _find_source_root(repo)
    _log(f"source root: {source_root.relative_to(repo)}")

    # Collect and filter source files. ``source_root`` is passed, not merely
    # logged, so the sweep is the one the log line above claims. (#3229)
    source_files = _collect_source_files(repo, source_root)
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

    _log(f"scanning {len(source_files)} source files")

    # Scan all files
    scan_results = [_scan_file(f, str(f.relative_to(repo))) for f in source_files]

    # Build dependencies. A hand-edited scope.json can carry an explicit
    # ``"dependencies": null``; ``.get(k, default)`` only covers an ABSENT key,
    # so the bare default let None through and _build_dependencies raised
    # TypeError, aborting Phase 1.2.4 instead of degrading — the same
    # present-but-null class already guarded for ``target`` above. (#3017)
    scope_deps = scope.get("dependencies") or []
    deps = _build_dependencies(scan_results, scope_deps, _resolved_versions(repo))

    # Row 1.11: per call site, is this really the integration, and is each
    # hazard's guard present? Off without TYPESAFE_API_KEY, so a keyless
    # dependency list is unchanged. (#3857)
    from audit_core.phases.p1_fingerprinting import jev_p1

    js = jev_p1.session(output_dir)
    if js.enabled and scan_results:
        from audit_core.phases.p1_fingerprinting.dependency_jev import apply_dependencies

        texts: dict[str, str] = {}
        for f in source_files:
            try:
                texts[str(f.relative_to(repo))] = _blank_comments(
                    f.read_text(errors="replace"))
            except OSError:
                continue
        deps = apply_dependencies(
            js, repo, texts, deps,
            {str(sd.get("name")) for sd in scope_deps if isinstance(sd, dict)})
        js.flush()

    # Collect OZ imports for raw output
    oz_imports = _collect_oz_imports(scan_results)

    _log(f"dependencies found: {[d.name for d in deps]}")
    _log(f"total bug families activated: {sum(len(d.bugFamilies) for d in deps)}")
    if oz_imports:
        _log(f"OpenZeppelin imports: {len(oz_imports)}")

    # Save OZ import listing as raw output
    if oz_imports:
        save_raw(output_dir, "openzeppelin-imports", "\n".join(oz_imports))

    # Collect and save hardcoded addresses
    all_addrs: list[str] = []
    for res in scan_results:
        for addr in res.hardcoded_addresses:
            entry = f"{res.path}: {addr}"
            if entry not in all_addrs:
                all_addrs.append(entry)
    if all_addrs:
        save_raw(output_dir, "hardcoded-addresses", "\n".join(all_addrs))
        _log(f"hardcoded addresses: {len(all_addrs)} across {sum(1 for r in scan_results if r.hardcoded_addresses)} files")

    # Dependency CVE scan (npm audit / yarn audit)
    if not skip_tools:
        _run_dep_audit(repo, output_dir)

    # Check vendored deps from provenance.json
    vendored = provenance.get("vendoredDeps", [])
    if vendored:
        _log(f"vendored deps (audit scope): {[v.get('name', '') for v in vendored]}")
        save_raw(
            output_dir,
            "vendored-deps",
            "\n".join(
                f"{v.get('name', '?')}: {v.get('path', '?')}, {v.get('reason', '')}"
                for v in vendored
            ),
        )

    return deps


# ── Soroban / Rust dependency definitions ──────────────────────────────────

_SOROBAN_DEP_DEFS: list[_DepDef] = [
    # ── Soroban core ─────────────────────────────────────────────────────
    _DepDef(
        name="soroban-sdk",
        type="framework",
        pattern=re.compile(r'\bsoroban[_-]sdk\b'),
        bugFamilies=[
            "Authorization bypass (require_auth missing)",
            "Storage type misuse (persistent vs temporary vs instance)",
            "Panic/unwrap in contract code (DoS)",
            "Integer overflow in unchecked arithmetic",
        ],
    ),
    _DepDef(
        name="soroban-token-sdk",
        type="token",
        pattern=re.compile(r'\bsoroban[_-]token[_-]sdk\b'),
        bugFamilies=[
            "Token interface non-compliance (SEP-41)",
            "Missing authorization on mint/burn",
            "Allowance race condition",
        ],
    ),
    # ── Stellar primitives ───────────────────────────────────────────────
    _DepDef(
        name="stellar-strkey",
        type="crypto",
        pattern=re.compile(r'\bstellar[_-]strkey\b'),
        bugFamilies=[
            "Address encoding/decoding errors",
            "Key type confusion (ed25519 vs contract)",
        ],
    ),
    _DepDef(
        name="stellar-xdr",
        type="serialization",
        pattern=re.compile(r'\bstellar[_-]xdr\b'),
        bugFamilies=[
            "XDR deserialization panics",
            "Malformed transaction handling",
        ],
    ),
    # ── Bridge / Messaging ───────────────────────────────────────────────
    _DepDef(
        name="LayerZero (Soroban)",
        type="bridge",
        pattern=re.compile(r'\b(layerzero|lz[_-]|endpoint[_-]v2|oapp|message[_-]lib)\b', re.IGNORECASE),
        bugFamilies=[
            "Message replay",
            "Endpoint misconfiguration",
            "Gas limit manipulation",
            "Cross-chain state sync failure",
            "Blocked message queue",
        ],
    ),
    # ── Crypto / Auth ────────────────────────────────────────────────────
    _DepDef(
        name="ed25519-dalek",
        type="crypto",
        pattern=re.compile(r'\bed25519[_-]dalek\b'),
        bugFamilies=[
            "Signature malleability",
            "Batch verification assumptions",
        ],
    ),
    _DepDef(
        name="sha2 / sha3",
        type="crypto",
        pattern=re.compile(r'\b(sha2|sha3|digest)\b'),
        bugFamilies=[
            "Hash collision assumptions",
            "Incorrect digest length",
        ],
    ),
    # ── Serialization ────────────────────────────────────────────────────
    _DepDef(
        name="serde",
        type="serialization",
        pattern=re.compile(r'\bserde\b'),
        bugFamilies=[
            "Deserialization of untrusted data",
            "Field omission in derived impls",
        ],
    ),
    # ── Rust numeric / math ──────────────────────────────────────────────
    _DepDef(
        name="num / num-integer",
        type="math",
        pattern=re.compile(r'\b(num[_-]integer|num[_-]traits|num[_-]bigint)\b'),
        bugFamilies=[
            "BigInt allocation exhaustion",
            "Division-by-zero not checked",
        ],
    ),
    _DepDef(
        name="ethnum / uint",
        type="math",
        pattern=re.compile(r'\b(ethnum|uint|primitive[_-]types)\b'),
        bugFamilies=[
            "Truncation on type conversion",
            "Unchecked arithmetic",
        ],
    ),
]

# ── Cargo.toml dependency extraction ────────────────────────────────────────

# A TOML table header — captures the (possibly dotted) table path, e.g.
# ``dependencies``, ``dependencies.soroban-sdk``, ``dev-dependencies``,
# ``target.'cfg(unix)'.dependencies``. The captured path is split on ``.`` to
# locate the ``dependencies`` segment and any following ``<name>`` sub-table.
_CARGO_SECTION_RE = re.compile(r"^\[\s*([^\]]+?)\s*\]")

# A dependency line inside a bare ``[dependencies]`` table. The name may be
# quoted (``"soroban-sdk" = "20.0"``) and may carry a dotted sub-key — the very
# common workspace forms ``dep.workspace = true`` / ``dep.version = "…"``.
# Requiring the bare name to be followed *directly* by ``=`` silently dropped all
# three shapes, so those dependencies (and their bug families) vanished from the
# inventory and from the ``cargo-dependencies`` artifact. (#3020)
_CARGO_DEP_LINE = re.compile(
    r'^("[^"]+"|\'[^\']+\'|\w[\w-]*)'
    r'(?:\s*\.\s*(?:"[^"]+"|\'[^\']+\'|\w[\w-]*))*'
    r'\s*='
)


def _strip_toml_key(seg: str) -> str:
    """Strip surrounding TOML quoting from one dotted-key segment."""
    seg = seg.strip()
    if len(seg) >= 2 and seg[0] in "\"'" and seg[-1] == seg[0]:
        return seg[1:-1]
    return seg


def _toml_dep_names(table: object) -> list[str]:
    """Collect dependency names from a parsed Cargo manifest.

    Harvests the keys of every ``dependencies`` table wherever it sits — top
    level, ``target.'cfg(…)'.dependencies``, ``workspace.dependencies`` — and
    never ``dev-dependencies`` / ``build-dependencies``, matching the exclusion
    the line parser below applies.
    """
    names: list[str] = []
    if not isinstance(table, dict):
        return names
    for key, value in table.items():
        if not isinstance(value, dict):
            continue
        if key == "dependencies":
            names.extend(str(k) for k in value)
        elif not key.endswith("dependencies"):
            names.extend(_toml_dep_names(value))
    return names


def _parse_cargo_deps(cargo_text: str) -> list[str]:
    """Extract dependency names from Cargo.toml text (non-dev/build only).

    Parsed with ``tomllib`` first: the line scanner below cannot see a dotted or
    quoted key (``soroban-sdk.workspace = true``, ``"serde" = "1.0"``) or a
    multi-line inline table, and lost those dependencies outright. A manifest
    that does not parse (a template with placeholders, a truncated file) falls
    back to the line scanner rather than degrading to "no dependencies". (#3020)

    Both Cargo dependency-declaration forms are handled either way:

    * the table form — a bare ``[dependencies]`` header followed by
      ``name = ...`` lines, where each key is a dependency name; and
    * the sub-table form — ``[dependencies.<name>]``, where the *header* names
      the dependency and the body keys (``version``/``features``/``git``/…) must
      NOT be harvested as dependency names.

    ``dev-dependencies`` / ``build-dependencies`` (including their sub-table and
    ``target.*``-scoped variants) are excluded either way.
    """
    try:
        return _toml_dep_names(tomllib.loads(cargo_text))
    except (tomllib.TOMLDecodeError, ValueError, TypeError):
        return _parse_cargo_deps_lines(cargo_text)


def _parse_cargo_deps_lines(cargo_text: str) -> list[str]:
    """Line-scanner fallback for a Cargo.toml ``tomllib`` cannot parse."""
    deps: list[str] = []
    in_deps_table = False  # currently inside a bare ``[dependencies]`` table
    for line in cargo_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_deps_table = False
            m = _CARGO_SECTION_RE.match(stripped)
            if not m:
                continue
            segments = [_strip_toml_key(s) for s in m.group(1).split(".")]
            # Exact-segment match excludes ``dev-dependencies`` /
            # ``build-dependencies`` (and their ``target.*`` variants).
            if "dependencies" not in segments:
                continue
            sub = segments[segments.index("dependencies") + 1:]
            if sub:
                # ``[dependencies.<name>]`` sub-table: the header names the dep;
                # its body keys are left un-harvested (``in_deps_table`` False).
                name = sub[0]
                if name:
                    deps.append(name)
            else:
                # Bare ``[dependencies]`` table: harvest its keys below.
                in_deps_table = True
            continue
        if in_deps_table:
            m = _CARGO_DEP_LINE.match(stripped)
            if m:
                name = _strip_toml_key(m.group(1))
                if name:
                    deps.append(name)
    return deps


def _scan_cargo_deps(repo: Path) -> list[str]:
    """Collect all dependency names from Cargo.toml files in the repo."""
    all_deps: list[str] = []
    for cargo in _walk_files(repo, name="Cargo.toml"):
        if "target" in cargo.relative_to(repo).parts:
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        all_deps.extend(_parse_cargo_deps(text))
    return sorted(set(all_deps))


# ── Rust crate-reference extraction ─────────────────────────────────────────
# The Soroban dep patterns are bare crate tokens (``serde``, ``digest``,
# ``uint``, …). Searching a whole ``.rs`` file for ``\bword\b`` flags any
# incidental identifier — ``let digest = hash(x);`` would pull in sha2/sha3, and
# a variable named ``serde``/``uint`` would invent a phantom dependency. Restrict
# the match to genuine crate references: ``use`` / ``extern crate`` declarations
# and path-qualified usages (``crate::Item``), which is where a dependency
# actually shows up.
_RS_USE_RE = re.compile(r"^[ \t]*(?:pub\s+)?use\s+([^;]+)", re.MULTILINE)
_RS_EXTERN_CRATE_RE = re.compile(r"^[ \t]*extern\s+crate\s+([\w:]+)", re.MULTILINE)
_RS_PATH_QUALIFIED_RE = re.compile(r"\b([A-Za-z_]\w*)\s*::")

# ── dev-only Rust code ──────────────────────────────────────────────────────
# A crate referenced *only* from a test/bench/example/fuzz target is a
# dev-dependency: ``_parse_cargo_deps`` deliberately excludes those on the Cargo
# side, but the ``.rs`` sweep walked the whole repo and put them straight back —
# an ``ed25519-dalek`` used by ``tests/sig.rs`` alone was inventoried as a
# production dependency, handing the fingerprint "Signature malleability" /
# "Batch verification assumptions" that no shipped contract code can exhibit.
# The dirs are pruned from the walk and ``#[cfg(test)]`` items are stripped from
# the text, so an in-crate unit-test module cannot smuggle one back in. (#3023)
_RS_PRUNE_DIRS = _ALWAYS_PRUNE_DIRS | {"tests", "benches", "examples", "fuzz"}

_RS_CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")


def _strip_cfg_test_items(text: str) -> str:
    """Blank ``#[cfg(test)]`` items (bodies included) from Rust source. (#3023)

    The attribute may sit on a block item (``#[cfg(test)] mod tests { … }``) or
    on a single statement (``#[cfg(test)] use foo::Bar;``); the first ``;`` or
    ``{`` after the attribute decides which, so a statement-scoped attribute
    never swallows the function body that happens to follow it.
    """
    out: list[str] = []
    pos = 0
    for m in _RS_CFG_TEST_RE.finditer(text):
        if m.start() < pos:
            continue                      # already inside a stripped item
        semi = text.find(";", m.end())
        brace = text.find("{", m.end())
        if brace != -1 and (semi == -1 or brace < semi):
            depth, end = 0, len(text)
            for i in range(brace, len(text)):
                if text[i] == "{":
                    depth += 1
                elif text[i] == "}":
                    depth -= 1
                    if depth == 0:
                        end = i + 1
                        break
        elif semi != -1:
            end = semi + 1
        else:
            continue
        out.append(text[pos:m.start()])
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _rs_crate_references(text: str) -> str:
    """Return only crate-reference evidence from a ``.rs`` file.

    Concatenates the bodies of ``use`` / ``extern crate`` declarations and every
    path-qualified prefix (``foo::``) so a dependency pattern matches a real
    crate reference rather than an incidental identifier in a comment or a local
    variable.
    """
    body = _strip_cfg_test_items(text)
    parts: list[str] = []
    for pat in (_RS_USE_RE, _RS_EXTERN_CRATE_RE, _RS_PATH_QUALIFIED_RE):
        parts.extend(m.group(1) for m in pat.finditer(body))
    return "\n".join(parts)


def _scan_rs_source_deps(repo: Path) -> list[str]:
    """Scan .rs files for Soroban dependency usage patterns (non-dev only)."""
    found: list[str] = []
    for rs_file in _walk_files(repo, suffix=".rs", prune=_RS_PRUNE_DIRS):
        parts = rs_file.relative_to(repo).parts
        if "target" in parts:
            continue
        try:
            text = rs_file.read_text(errors="replace")
        except OSError:
            continue
        rel = str(rs_file.relative_to(repo))
        # Match against crate-reference evidence only (use / extern crate /
        # ``foo::``), not the raw file, to avoid phantom deps from incidental
        # identifiers.
        refs = _rs_crate_references(text)
        for dep_def in _SOROBAN_DEP_DEFS:
            if dep_def.pattern.search(refs):
                entry = f"{dep_def.name}|{rel}"
                if entry not in found:
                    found.append(entry)
    return found


def _run_cargo_audit(repo: Path, output_dir: Path | None) -> None:
    """Run ``cargo audit`` for known CVEs in Rust dependencies."""
    # Gate on the cargo-audit binary alone (``cargo install cargo-audit`` puts a
    # ``cargo-audit`` executable on PATH). The old ``not cargo-audit and not
    # cargo`` guard skipped only when BOTH were missing, so a normal rustup
    # toolchain without cargo-audit ran the subcommand anyway and persisted
    # cargo's "error: no such command: `audit`" as ``raw/cargo-audit.txt`` — an
    # artifact that reads as a completed CVE audit. Empty ≠ clean: record the
    # skip instead. (#3025)
    if not which("cargo-audit"):
        _log("cargo-audit not found, skipping")
        return
    _log("cargo audit")
    r = run(["cargo", "audit", "--json"], cwd=repo, timeout=120)
    raw = (r.stdout or "") + (r.stderr or "")
    # Defence in depth: a stale ``~/.cargo/bin`` entry can leave the binary on
    # PATH while cargo still fails to resolve the subcommand. That error text is
    # not an audit result — drop it rather than persist it. (#3025)
    if "no such command" in raw:
        _log("cargo audit subcommand unavailable, skipping")
        return
    if raw.strip():
        # Redact any credential-bearing private-registry URL the tool may echo
        # (e.g. on a registry-auth failure) before persisting the artifact.
        save_raw(output_dir, "cargo-audit", redact(raw))


def _run_soroban_dependency_scan(
    repo: Path,
    scope: dict,
    provenance: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> list[Dependency]:
    """Execute dependency scan for Soroban/Rust projects."""
    _log("soroban dependency scan")

    # Parse Cargo.toml dependencies
    cargo_dep_names = _scan_cargo_deps(repo)
    _log(f"cargo dependencies: {len(cargo_dep_names)}")

    # Match against known Soroban dep definitions
    dep_map: dict[str, Dependency] = {}

    # Seed from scope.json. Mirrors the EVM path: ``ScopeDependency`` has no
    # ``bugFamilies`` field, so resolve known bug families from the registry
    # (_SOROBAN_DEP_DEFS) at seed time — otherwise the ``if dep_def.name not in
    # dep_map`` guard below blocks enrichment and a dependency ships with an
    # EMPTY bugFamilies list precisely because the auditor bothered to list it in
    # scope. ``or []`` because an explicit ``"bugFamilies": null`` raised
    # TypeError under the bare ``.get(k, [])`` default. (#2831, #3017)
    for sd in scope.get("dependencies") or []:
        name = sd.get("name", "")
        if name:
            dep_def = next((d for d in _SOROBAN_DEP_DEFS if d.name == name), None)
            bug_families = list(sd.get("bugFamilies") or [])
            if not bug_families and dep_def:
                bug_families = list(dep_def.bugFamilies)
            dep_map[name] = Dependency(
                name=name,
                type=sd.get("type", "") or (dep_def.type if dep_def else ""),
                bugFamilies=bug_families,
            )

    # Match Cargo.toml names against known defs
    for dep_name in cargo_dep_names:
        for dep_def in _SOROBAN_DEP_DEFS:
            if dep_def.pattern.search(dep_name):
                if dep_def.name not in dep_map:
                    dep_map[dep_def.name] = Dependency(
                        name=dep_def.name,
                        type=dep_def.type,
                        bugFamilies=list(dep_def.bugFamilies),
                    )
                break

    # Scan .rs source files for usage patterns
    rs_deps = _scan_rs_source_deps(repo)
    for entry in rs_deps:
        dep_name, file_path = entry.split("|", 1)
        if dep_name not in dep_map:
            rs_def = next((d for d in _SOROBAN_DEP_DEFS if d.name == dep_name), None)
            if rs_def:
                dep_map[dep_name] = Dependency(
                    name=dep_name,
                    type=rs_def.type,
                    bugFamilies=list(rs_def.bugFamilies),
                )
        if dep_name in dep_map:
            if file_path not in dep_map[dep_name].files:
                dep_map[dep_name].files.append(file_path)

    deps = sorted(dep_map.values(), key=lambda d: d.name)

    _log(f"soroban dependencies found: {[d.name for d in deps]}")
    _log(f"total bug families activated: {sum(len(d.bugFamilies) for d in deps)}")

    # Save cargo dep listing
    save_raw(output_dir, "cargo-dependencies", "\n".join(cargo_dep_names))

    # Cargo audit
    if not skip_tools:
        _run_cargo_audit(repo, output_dir)

    return deps
