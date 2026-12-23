"""
Phase 1.2.1 — Pass 1: Surface Scan

Fast classification of the codebase: line counts, contract inventory,
ERC detection, assembly usage, upgrade patterns → fingerprint.json
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core import jev
from audit_core.models import Compiler, Fingerprint, Optimizer, Scope
from audit_core.phases.p1_fingerprinting.environment_setup import (
    pragma_versions_in,
)
from audit_core.phases.p3_automated_triage._solparse import strip_noncode
from audit_core.runner import (
    log,
    run,
    save_raw,
    slither_detector_exclusions,
    which,
)
from audit_core.slither_multiroot import sweep_slither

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
        # MasterChef-style vocabulary — without these a MasterChef pool matched
        # only the generic {stake, unstake, claim} and, failing the Synthetix-only
        # discriminators, came back unclassified. (#2919)
        "pendingRewards", "pendingReward", "accRewardPerShare", "rewardRate",
        "rewardPerShare",
    ],
    "bridge-messaging": [
        "lzReceive", "ccipReceive", "trustedRemote", "endpoint",
        "bridgeTokens", "receiveTokens", "relayer", "dailyLimit",
        "originChain", "targetChain", "crossChain", "bridgeFrom",
        "bridgeTo", "externalId", "mapId",
        # The list above is vendor vocabulary — LayerZero, CCIP, Axelar. A bridge
        # that ships its own message format matches none of it: Gravity, which
        # custodies every bridged asset on Ethereum, scored exactly one signal
        # (``relayer``, and only out of a comment) while three comment hits put
        # it in ``governance-timelock``. These are the vendor-neutral shapes a
        # validator-attested bridge actually has — a mirrored signer set, a
        # commitment to it, and a replay nonce per message class. (#3311)
        "valset", "Valset", "checkpoint", "Checkpoint", "validatorSet",
        "batchNonce", "BatchNonce", "eventNonce", "EventNonce",
        "invalidationNonce", "submitBatch", "attestation", "merkleRoot",
    ],
    "governance-timelock": [
        "propose", "vote", "execute", "queue", "quorum",
        # A standalone Compound `Timelock.sol` has no `quorum` at all, so the
        # quorum-only discriminator made it unclassifiable. (#2919)
        "queueTransaction", "executeTransaction", "getMinDelay",
        "TimelockController", "castVote", "scheduleBatch", "GovernorBravo",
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
#
# Each set must cover the real vocabulary of the class, not one framework's:
# keying governance-timelock on `quorum` alone made a standalone Compound
# `Timelock.sol` unclassifiable, and keying staking-rewards on Synthetix's
# `rewardPerToken`/`earned` did the same to every MasterChef-style pool. An
# unclassifiable target loses all category-driven downstream routing. (#2919)
BUCKET_DISCRIMINATORS: dict[str, list[str]] = {
    "vault-erc4626": ["convertToShares", "convertToAssets", "totalAssets"],
    "staking-rewards": [
        "rewardPerToken", "earned", "pendingRewards", "pendingReward",
        "accRewardPerShare", "rewardRate", "rewardPerShare",
    ],
    "governance-timelock": [
        "quorum", "queueTransaction", "getMinDelay", "TimelockController",
        "castVote", "scheduleBatch", "executeTransaction", "GovernorBravo",
    ],
}

ERC_PATTERNS: dict[str, re.Pattern] = {
    "ERC-20": re.compile(
        r"totalSupply|balanceOf|transfer\b|approve\b|allowance|transferFrom",
        re.IGNORECASE,
    ),
    # The bare `safeTransferFrom` token is ALSO OpenZeppelin SafeERC20's ERC-20
    # helper, so every protocol pulling ERC-20s with SafeERC20 was fingerprinted
    # as implementing ERC-721 — and every ercsDetected consumer (p2 trust
    # boundaries, p3 rule selection, p5 mock selection, p6 economics) then routed
    # an NFT lane that does not exist. Keep it only in the ERC-721 arity. (#2920)
    "ERC-721": re.compile(
        r"ownerOf|tokenURI|ERC721"
        r"|safeTransferFrom\s*\(\s*address[^)]*\buint256\s+(?:tokenId|_?id\b)",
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
    # `_msgSender` is OpenZeppelin `Context`'s, used by every contract that
    # inherits Ownable/ERC20/AccessControl, so a target with no forwarder and no
    # meta-tx surface was fingerprinted ERC-2771 and p2/p3 reasoned about a
    # `_msgSender()`-spoofing trust boundary that does not exist. Count
    # `_msgSender` only where the contract *overrides* it. (#2922)
    "ERC-2771": re.compile(
        r"trustedForwarder|isTrustedForwarder|ERC2771"
        r"|function\s+_msgSender\s*\([^)]*\)[^{;]*\boverride\b",
        re.IGNORECASE,
    ),
    "ERC-1967": re.compile(r"ERC1967|_IMPLEMENTATION_SLOT", re.IGNORECASE),
    # Permit / account-abstraction / contract-signature standards. All three are
    # already recognised by `_SYSTEM_CLASS_*` and `BUCKET_SIGNALS` in this very
    # module, but they never reached `fp.ercsDetected` — the field every
    # downstream consumer routes on (p3 signature rules, p5 mock selection, p2's
    # corpus ERC axis) — so a permit-enabled token and an ERC-4337 account each
    # fingerprinted as implementing no ERC at all. Keyed on the DECLARATION or an
    # explicit standard name, never on a bare call site: `token.permit(...)`
    # makes the caller a consumer, not an implementer, and `DOMAIN_SEPARATOR`
    # alone is plain EIP-712 — present in Permit2, ERC-3009 and every
    # typed-data signer — so it cannot evidence ERC-2612 on its own. (#3257)
    "ERC-2612": re.compile(
        r"ERC2612|EIP2612|IERC20Permit"
        r"|function\s+permit\s*\(\s*address[^)]*\baddress\b[^)]*\buint",
        re.IGNORECASE,
    ),
    "ERC-4337": re.compile(
        r"validateUserOp|validatePaymasterUserOp|PackedUserOperation"
        r"|\bUserOperation\b|\bIEntryPoint\b",
        re.IGNORECASE,
    ),
    "ERC-1271": re.compile(r"isValidSignature|ERC1271", re.IGNORECASE),
}

# Kept in step with p0 `scope_recon._UPGRADE_PATTERNS`: the two used to disagree
# about what an upgrade surface is, and a clone factory matched neither — so both
# `scope.upgradeModel` and `fingerprint.upgradeModel` came back "" for a target
# whose implementation contracts are permissionlessly initializable. (#3412)
UPGRADE_PATTERNS = re.compile(
    r"_authorizeUpgrade|UUPSUpgradeable|proxiableUUID|ERC1822"
    r"|TransparentUpgradeableProxy|ProxyAdmin"
    r"|BeaconProxy|UpgradeableBeacon|IBeacon"
    r"|diamondCut|IDiamondLoupe|LibDiamond"
    r"|\bClones\s*\.\s*clone|cloneDeterministic|ERC1167|\bLibClone\b"
    r"|MetaProxy|ERC3448"
    r"|ERC1967|_IMPLEMENTATION_SLOT"
    r"|ERC7201|@custom:storage-location"
    r"|function\s+setImplementation|function\s+upgradeTo\b"
    r"|Initializable|initializer\b|reinitializer|_disableInitializers",
    re.IGNORECASE,
)

# `assembly ("memory-safe") { … }` — the dominant modern (solc >= 0.8.13)
# spelling — never matched `\bassembly\s*\{`, so an assembly-heavy Solady/OZ
# style library reported assemblyUsed=False and Phase 2 silently dropped the
# "inline assembly operates within expected memory/stack bounds" environment
# assumption from the threat model. (#2925)
ASSEMBLY_PATTERN = re.compile(r"\bassembly\s*(?:\(\s*\"[^\"]*\"\s*\)\s*)?\{")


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


#: Path components that mark vendored / third-party code at ANY depth. Anchoring
#: only to the repo root meant that in a monorepo (`packages/core/node_modules/…`,
#: `packages/core/lib/forge-std/…`) every vendored .sol counted as project source:
#: nSLOC — which sizes the engagement's review-days — and scope.contracts,
#: category and ERC routing were all computed over the dependency tree, so a
#: plain vault came back as implementing ERC-721 purely from OpenZeppelin's
#: ERC721.sol. The sibling Rust path already substring-matched at any depth. (#2674)
_DEP_PATH_PARTS = frozenset({"lib", "libs", "node_modules", "vendor", "third_party"})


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

        # Dependency files (lib/, node_modules, at any depth) — checked first so
        # upstream library test/mock files aren't miscounted as project test
        # contracts. (#2674)
        if (any(f.is_relative_to(d) for d in dep_dirs)
                or any(p in _DEP_PATH_PARTS for p in parts[:-1])):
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


def _promote_in_scope(
    repo: Path,
    in_scope: list[str],
    out_scope: list[str],
    source_files: list[Path],
    test_files: list[Path],
    dep_files: list[Path],
) -> tuple[list[Path], list[Path], list[Path]]:
    """Move every ``scope.inScope`` file back into ``source_files``. (#3499)

    The classifiers above bucket by path segment, and a `test`/`mock`/`script`
    segment anywhere in the path wins unconditionally. That is a guess, and on a
    project whose canonical contracts live under `test/` — the Swivel contest
    keeps all 835 audited nSLOC under `gost/test/`, which the sponsor README
    links by path — the guess put 25 of 25 contracts in `test_files` and left
    `source_files` empty. Every downstream producer then iterated an empty list
    and the whole fingerprint came back 0 / `[]` / "none detected", with no
    `skippedReason` and no error: indistinguishable from a clean scan.

    The scope filter below could not rescue it, because both of its branches
    only ever *narrow* `source_files`. So hand-correcting scope.json to name all
    15 real paths — the explicit, human-supplied statement of ground truth —
    still produced `sourceContracts: 0`.

    An explicit scope statement outranks a directory-name heuristic, always.
    This is the same precedence `sol_scope.select_sol_sources` already applies
    for the rest of the pipeline (#3301); p1's own classifier was the module
    that never got it. ``outOfScope`` still wins over ``inScope``, so a path
    named by both stays out.
    """
    if not in_scope:
        return source_files, test_files, dep_files

    def _named(f: Path) -> bool:
        rel = str(f.relative_to(repo))
        if any(o and o in rel for o in out_scope):
            return False
        return any(s and s in rel for s in in_scope)

    promoted = [f for f in test_files + dep_files if _named(f)]
    if not promoted:
        return source_files, test_files, dep_files
    keep = set(promoted)
    _log(f"{len(promoted)} file(s) promoted to source by scope.json")
    return (
        source_files + promoted,
        [f for f in test_files if f not in keep],
        [f for f in dep_files if f not in keep],
    )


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
        # Classify on path COMPONENTS: the substring form missed the canonical
        # single-crate Cargo layout, whose integration tests sit at the repo root
        # (`tests/integration.rs` — a relative path with no leading slash), so
        # they counted as project source. Their `.unwrap()`s then inflated the
        # panic/unwrap counts Phase 2 builds the panic-DoS boundary from. (#2928)
        parts = f.relative_to(repo).parts

        # Skip build artefacts and vendored deps
        if any(p in ("target", ".cargo", "node_modules") for p in parts[:-1]):
            dep_files.append(f)
            continue

        # Test files
        if (any(p in ("test", "tests") for p in parts[:-1])
                or f.name.startswith("test_")):
            test_files.append(f)
        else:
            source_files.append(f)

    return source_files, test_files, dep_files


# ── line counting ───────────────────────────────────────────────────────────

#: Cap on a single source read, mirroring ``effort_estimation._MAX_READ_BYTES``
#: and ``target_profile._MAX_READ_BYTES``. (#2825)
_MAX_READ_BYTES = 5_000_000


def _count_nsloc_native(files: list[Path]) -> int:
    """Count non-blank, non-comment lines (Solidity or Rust).

    Block-comment state is per FILE: initialised once before the loop, a single
    source ending inside an unterminated ``/*`` made every subsequent file count
    zero — and since ``rglob`` order is arbitrary, *which* files vanished was not
    even stable. This is the default path whenever tokei/cloc are absent and the
    only path when a scope filter is active, and p0 ``effort_estimation`` sizes
    the review-day budget from it. A ``/*`` opened after code on the same line is
    now tracked too (it used to be missed, over-counting the comment body). (#2931)
    """
    total = 0
    for f in files:
        # Capped read, mirroring `effort_estimation._MAX_READ_BYTES` — p0 sizes
        # the review-day budget from this counter, so an oversized in-scope blob
        # (a generated constants file, a checked-in bundle) must not be slurped
        # whole. (#2825)
        try:
            with f.open(encoding="utf-8", errors="replace") as fh:
                text = fh.read(_MAX_READ_BYTES)
        except OSError:
            continue
        in_block_comment = False
        for line in text.splitlines():
            code, in_block_comment = _strip_comments(line, in_block_comment)
            if code.strip():
                total += 1
    return total


def _strip_comments(line: str, in_block: bool) -> tuple[str, bool]:
    """Return ``(code outside comments, block-comment state after this line)``."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if in_block:
            end = line.find("*/", i)
            if end == -1:
                return "".join(out), True
            i = end + 2
            in_block = False
            continue
        start = line.find("/*", i)
        line_comment = line.find("//", i)
        if line_comment != -1 and (start == -1 or line_comment < start):
            out.append(line[i:line_comment])
            return "".join(out), False
        if start == -1:
            out.append(line[i:])
            return "".join(out), False
        out.append(line[i:start])
        i = start + 2
        in_block = True
    return "".join(out), in_block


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


def _run_cloc(source_root: Path, lang: str = "Solidity") -> dict | None:
    """Run cloc restricted to *lang* and return parsed JSON, or None.

    The language is a parameter because the caller reads the result back under
    `Rust` for Soroban targets; hardcoding `--include-lang=Solidity` made the
    cloc fallback a guaranteed miss on every Rust target — a wasted subprocess
    whose `raw/cloc.txt` held nothing usable for the engagement. (#3200)
    """
    if not which("cloc"):
        return None
    _log(f"cloc ({lang})")
    r = run(
        ["cloc", str(source_root), f"--include-lang={lang}", "--json"],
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
    """Run ``slither --print human-summary`` over EVERY project root.

    One ``slither .`` with ``cwd=repo`` assumes the repo root is a project root
    and that there is only one of them. A staged multi-project engagement
    breaks both: on the 26-root explorer-export target that reported this, the
    saved sidecar read ``. analyzed (0 contracts)`` end to end, so the summary
    a reader consults for contract/function/complexity counts described nothing
    at all. Per root, with the per-file fallback inside a root that compiles
    nothing. (#3774)
    """
    if not which("slither"):
        _log("slither not found, skipping")
        return None
    # `human-summary` is the one printer here that RUNS THE DETECTORS (its
    # table reports the issue counts), so it inherits #3311: slitherin's
    # detectors load through entry points, an exception in one of them
    # propagates out of slither's detector loop, and the whole invocation dies.
    # Measured on the reported target the moment #3774 made these runs compile
    # anything at all: slitherin's `public_vs_external` raised `AttributeError:
    # 'SolidityCall' object has no attribute 'name'` and took 53 of 60 per-file
    # units with it — 6 project roots summarised where the sibling printers
    # reached 21. The plugin detectors are not lost; `run_slitherin` runs them
    # under a record of their own. (#3776)
    _log("slither --print human-summary (per project root)")
    sweep = sweep_slither(
        repo,
        ["--print", "human-summary", "--no-fail",
         *slither_detector_exclusions()],
    )
    if sweep.coverageLimitation:
        _log(f"human-summary: {sweep.coverageLimitation}")
        return f"=== coverage: {sweep.coverageLimitation} ===\n{sweep.text()}"
    return sweep.text()


# ── sol2uml ─────────────────────────────────────────────────────────────────

def _run_sol2uml(source_root: Path, output_dir: Path) -> str | None:
    """Generate UML class diagram. Returns output path or None."""
    if not which("sol2uml"):
        _log("sol2uml not found, skipping")
        return None
    out_file = output_dir / "fingerprint-class.svg"
    _log(f"sol2uml class writes {out_file}")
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


# ── solidity-code-metrics ─────────────────────────────────────────────────


#: The `Totals` row of solidity-code-metrics' scope table, in column order. The
#: tool emits **Markdown**, not JSON — its whole option set is `--help`,
#: `--verbose`, `--html`, `--scope-file`.
_METRICS_COLUMNS = (
    "logicContracts", "interfaces", "lines", "nLines", "nSLOC",
    "commentLines", "complexityScore",
)
_METRICS_TOTALS_RE = re.compile(r"^\|[^|]*\|\s*\*\*Totals\*\*\s*\|(.+)\|\s*$",
                                re.MULTILINE)


def parse_solidity_metrics(text: str) -> dict:
    """The `Totals` row of a solidity-code-metrics report, as numbers. Pure.

    The tool has no JSON output, so the report is parsed. A cell the tool leaves
    blank is rendered `****` and is *omitted* rather than read as zero: "the
    tool reported no interfaces" and "this contract has zero interfaces" are
    different facts, and only the second one is a measurement.
    """
    match = _METRICS_TOTALS_RE.search(text or "")
    if match is None:
        return {}
    cells = [c.strip().strip("*").strip() for c in match.group(1).split("|")]
    out: dict[str, int] = {}
    for name, cell in zip(_METRICS_COLUMNS, cells, strict=False):
        try:
            out[name] = int(cell)
        except ValueError:
            continue  # `****` — not measured, so not recorded
    return out


def _run_solidity_metrics(
    source_root: Path,
    output_dir: Path,
    files: list[Path] | None = None,
) -> dict | None:
    """Run ``solidity-code-metrics`` and return its totals, or None.

    Two bugs sat on top of each other here, and graceful degradation hid both as
    an ordinary "tool not installed" skip, so p1's complexity / nSLOC path was
    permanently empty and nothing said why. (#3382)

    First the binary name: this probed `solidity-metrics`, which nothing
    installs. The npm package's `bin` map is
    `{"solidity-code-metrics": "src/cli.js"}` — that name and no other, so
    `which` could never succeed.

    Then the interface: the invocation passed `--json`, which the tool does not
    have (it warns `Unknown option '--json'` and carries on). It emits Markdown.
    So even with the name fixed, `json.loads` failed on every run and the result
    was still None. Fixing only the name would have moved the silence one layer
    down, which is why the acceptance for #3382 is *non-empty metrics*, not a
    passing probe.

    *files* is the classified, scope-filtered source set. It used to rglob the
    whole source root, so `complexityMetrics` was the one p1 field measured over
    a different denominator than everything beside it: on a target carrying a
    `build/` copy of its own contracts it reported 4487 lines / 40 contracts
    against 1852 / 16 actually in scope, counting each duplicated contract twice
    and every test alongside. Only fall back to the rglob when the caller has no
    classified set to offer. (#3499)
    """
    if not which("solidity-code-metrics"):
        _log("solidity-code-metrics not found, skipping")
        return None
    _log("solidity-code-metrics")
    sol_files = list(files) if files is not None else list(source_root.rglob("*.sol"))
    if not sol_files:
        return None
    r = run(
        ["solidity-code-metrics"] + [str(f) for f in sol_files],
        cwd=source_root,
        timeout=120,
    )
    if r.returncode != 0 or not r.stdout:
        return None
    save_raw(output_dir, "solidity-metrics", r.stdout)
    return parse_solidity_metrics(r.stdout) or None


# ── content scanning ────────────────────────────────────────────────────────

def _scan_source_content(source_files: list[Path]) -> tuple[
    list[str],   # categories
    list[str],   # ercs
    bool,        # assembly
    list[str],   # upgrade patterns
    set[str],    # system-class tokens present
    str,         # the largest contract (#3574)
    list[str],   # solc versions the sources' own pragmas declare (#3697)
]:
    """Scan source file contents for bucket signals, ERCs, assembly, upgrades.

    Also harvests the ``_SYSTEM_CLASS_TOKENS`` present, so ``_derive_system_class``
    no longer has to re-read the same files a second time. (#3195)
    """
    # Track the SET of DISTINCT signal tokens matched per bucket (across all
    # files), not a raw count: the old per-file count let two files each merely
    # mentioning one generic word (``deposit``) reach the "≥2" bar and assert a
    # whole protocol category. A category needs ≥2 *distinct* signals. (#1963)
    bucket_signals_seen: dict[str, set[str]] = {b: set() for b in BUCKET_SIGNALS}
    erc_hits: set[str] = set()
    assembly_found = False
    upgrade_matches: list[str] = []
    system_tokens: set[str] = set()
    # Tracked here rather than in a second pass, so the "exactly one read of
    # each source" contract this function exists to keep is not broken. (#3574,
    # #3195)
    primary: tuple[int, str] = (0, "")
    # Harvested in this same pass for the same reason: a config-less target has
    # no build settings for `environment_setup` to read, and the sources' own
    # pragmas are then the only declaration of a compiler version there is —
    # but re-walking the tree to collect them would double this phase's file
    # I/O. (#3697)
    pragma_versions: list[str] = []

    for f in source_files:
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue

        # Protocol-class inference reads CODE, never prose. Comments describe
        # what a contract talks about, not what it implements: all four signals
        # that miscategorised a Cosmos bridge came out of comment text
        # ("...once a quorum of signatures", "contracts that execute arbitrary
        # logic", "how much voting power", "for the use of relayers"). Strings
        # go too, for the same reason — a revert message is prose. (#3311)
        code = strip_noncode(text)
        primary = max(primary, largest_contract(code))

        # Bucket signals
        for bucket, signals in BUCKET_SIGNALS.items():
            for sig in signals:
                if signal_present(sig, code):
                    bucket_signals_seen[bucket].add(sig)

        # ERC detection
        for erc, pattern in ERC_PATTERNS.items():
            if pattern.search(text):
                erc_hits.add(erc)

        # Assembly
        if ASSEMBLY_PATTERN.search(text):
            assembly_found = True

        # Declared compiler versions. Read from `text`, not `code`: the pragma
        # is a real directive, and `strip_noncode` leaves it alone anyway.
        for pv in pragma_versions_in(text):
            if pv not in pragma_versions:
                pragma_versions.append(pv)

        # Upgrade patterns
        for m in UPGRADE_PATTERNS.finditer(text):
            token = m.group(0)
            if token not in upgrade_matches:
                upgrade_matches.append(token)

        # System-class tokens, harvested in this SAME pass (#3195). Same
        # code-only rule: this answers "what does the system implement", which a
        # comment cannot evidence. (#3311)
        for tok in _SYSTEM_CLASS_TOKENS:
            if tok in code:
                system_tokens.add(tok)

    categories = _resolve_categories(bucket_signals_seen)

    return (
        categories, sorted(erc_hits), assembly_found, upgrade_matches,
        system_tokens, primary[1], pragma_versions,
    )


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
    # The bare token `P256` is a substring of the very common uppercase constant
    # name `SECP256K1_*`, so a plain secp256k1 ECDSA library was described as a
    # WebAuthn/passkey system — and this label becomes `fp.compositionModel`,
    # which is what the report's System Overview states the target IS. Key on
    # tokens that cannot occur inside a secp256k1 identifier instead. (#3193)
    (
        "WebAuthn/passkey",
        ("WebAuthn", "webauthn", "passkey", "secp256r1",
         "P256Verifier", "P256.verify", "RIP7212"),
    ),
    ("UUPS-upgradeable", ("UUPSUpgradeable", "_authorizeUpgrade")),
    ("EIP-712 typed-data", ("EIP712", "DOMAIN_SEPARATOR")),
]

#: Every token any system-class rule keys on, flattened once so the single
#: `_scan_source_content` pass can harvest them per file and `_derive_system_class`
#: can stay a pure function over the resulting set. (#3195)
_SYSTEM_CLASS_TOKENS: tuple[str, ...] = tuple(
    dict.fromkeys(
        tok
        for _label, toks in (*_SYSTEM_CLASS_PRIMARY, *_SYSTEM_CLASS_MIXINS)
        for tok in toks
    )
)


#: `contract Foo is Bar {` — the declaration, not an interface or a library: a
#: harness binds to a deployable contract.
_PRIMARY_CONTRACT_RE = re.compile(
    r"\b(?:abstract\s+)?contract\s+(\w+)[^{;]*\{")


def largest_contract(code: str) -> tuple[int, str]:
    """``(body size, name)`` of the largest contract in one source. Pure.

    Ties break on name, so the answer is stable across runs. `(0, "")` when the
    source declares no deployable contract, which is honest: an interface-only
    file has no primary contract, and a caller falling back is better than one
    binding to a name that does not exist. (#3574)
    """
    best: tuple[int, str] = (0, "")
    for m in _PRIMARY_CONTRACT_RE.finditer(code or ""):
        body = code[m.end():]
        depth, size = 1, 0
        for ch in body:
            size += 1
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
        cand = (size, m.group(1))
        if cand > best:
            best = cand
    return best


def _derive_system_class(seen_tokens: set[str]) -> str:
    """Compose a positive, code-derived system-class label. (#1966)

    Returns e.g. ``"ERC-4337 smart-account wallet (MultiOwnable, ERC-1271
    signatures, UUPS-upgradeable, WebAuthn/passkey)"`` — a description the report's
    System Overview can state instead of the DeFi keyword buckets. Empty when no
    distinctive interface set is present, so it only adds signal.

    Takes the token set harvested by ``_scan_source_content``. It used to re-read
    every source file itself and ``"\\n".join`` the whole in-scope tree into one
    string just to answer nine substring questions — doubling the phase's file I/O
    and holding two full copies of the repo in memory at once (~80 MB peak on a
    40 MB tree) — after the caller's own single pass had already read every one of
    those files. (#3195)
    """
    return _compose_system_class(*_system_class_parts(seen_tokens))


def _system_class_parts(seen_tokens: set[str]) -> tuple[str, list[str]]:
    """``(primary, mixins)`` the token rules select. Pure."""
    def _present(tokens: tuple[str, ...]) -> bool:
        return any(tok in seen_tokens for tok in tokens)

    primary = next(
        (label for label, toks in _SYSTEM_CLASS_PRIMARY if _present(toks)), "",
    )
    mixins = [label for label, toks in _SYSTEM_CLASS_MIXINS if _present(toks)]
    return primary, mixins


def _compose_system_class(primary: str, mixins: list[str]) -> str:
    """The ``compositionModel`` string for a primary class and its mix-ins. Pure."""
    if primary and mixins:
        return f"{primary} ({', '.join(mixins)})"
    return primary or ", ".join(mixins)


def signal_present(token: str, text: str) -> bool:
    """Whether *token* occurs in *text* as an identifier, not inside a word.

    Plain ``token in text`` reads a substring of an unrelated word as a protocol
    signal. On a Cosmos bridge, ``vote`` matched **voting** power and, together
    with ``quorum`` and ``execute`` — every one of them out of a *comment* — put
    a contract that custodies every bridged asset into ``governance-timelock``.
    That category then suppressed the bridge-replay invariant branch downstream
    and had the attack-tree builder reasoning about proposals and a timelock the
    protocol does not have.

    The boundary is camelCase-aware rather than ``\\b``-strict, because these
    tokens are meant to match identifier *components*: ``execute`` should still
    match ``executeTransaction`` and ``deposit`` should still match
    ``depositFor``, while neither may match a longer lowercase word. So a match
    is rejected when a lowercase letter follows it, or a lowercase letter or
    digit precedes it. (#3311)
    """
    start = 0
    while (i := text.find(token, start)) != -1:
        start = i + 1
        before = text[i - 1] if i else ""
        after = text[i + len(token):i + len(token) + 1]
        if after.islower():
            continue
        if before.islower() or before.isdigit():
            continue
        return True
    return False


#: Phase-0 ``protocolType`` values mapped to the p1 bucket that means the same
#: thing, so the cross-check compares like with like.
_PROFILE_TO_BUCKET: dict[str, str] = {
    "bridge": "bridge-messaging",
    "vault": "vault-erc4626",
    "lending": "lending-cdp",
    "amm": "amm-dex",
    "dex": "amm-dex",
    "staking": "staking-rewards",
    "governance": "governance-timelock",
    "oracle": "oracle-adapter",
    # The p0 taxonomy grew past the eleven keys this table was written against
    # (#3407). Three of the four entries above already named p0 types that did
    # not exist — `staking`, `dex` and `oracle` — so the cross-check was silently
    # inert for them; they are real p0 types now. These are the further p0 types
    # with a p1 bucket that means the same thing. A p0 type with no p1 equivalent
    # is still skipped, which is the correct behaviour: the check compares like
    # with like or says nothing.
    "yield-aggregator": "vault-erc4626",
    "stablecoin": "lending-cdp",
    "orderbook-dex": "amm-dex",
    "aggregator-router": "amm-dex",
    "liquid-staking": "staking-rewards",
    "restaking": "staking-rewards",
    "dao-treasury": "governance-timelock",
    "account-abstraction": "account-abstraction",
    "hooks-plugins": "hooks-plugins",
    "upgradeable": "upgradeable-modular",
}


def _target_profile(repo: Path, output_dir: Path | None) -> dict:
    """Phase 0's ``target-profile.json``, or ``{}`` when absent or unreadable."""
    base = output_dir.parent if output_dir else repo / "audit-output"
    profile_path = base / "p0_scoping" / "target-profile.json"
    if not profile_path.is_file():
        return {}
    try:
        profile = json.loads(profile_path.read_text(errors="replace"))
    except (OSError, ValueError):
        return {}
    return profile if isinstance(profile, dict) else {}


def _category_disagreement(
    category: str, repo: Path, output_dir: Path | None,
) -> str:
    """Note when the keyword category contradicts Phase 0's ``protocolType``.

    Phase 0 records the protocol type from scoping — the docs, the engagement,
    what the target says it is. Phase 1 infers it from keyword buckets. When they
    disagree the keyword inference is the weaker evidence, and it is the one that
    drives routing, so the disagreement has to be visible rather than silently
    resolved: a Cosmos bridge whose p0 profile already read ``bridge`` was routed
    for three phases as ``governance-timelock``. Returns "" when they agree, when
    either side is absent, or when the profile type has no p1 equivalent. (#3311)
    """
    declared = str(_target_profile(repo, output_dir).get("protocolType") or "").strip().lower()
    expected = _PROFILE_TO_BUCKET.get(declared)
    if not expected:
        return ""
    buckets = {c.strip() for c in category.split(",") if c.strip()}
    if expected in buckets:
        return ""
    got = ", ".join(sorted(buckets)) or "(unclassified)"
    return (
        f"Phase 0 recorded protocolType '{declared}' but the keyword scan "
        f"derived '{got}'. The keyword inference is the weaker evidence and it "
        f"drives downstream routing, so treat '{declared}' as authoritative "
        f"until the disagreement is resolved."
    )


def _resolve_categories(
    bucket_signals_seen: dict[str, set[str]],
    discriminators: dict[str, list[str]] | None = None,
) -> list[str]:
    """Assert a protocol category from the distinct signals it matched. (#1963)

    A bucket needs ≥2 *distinct* signal tokens; a bucket that defines
    discriminators (``BUCKET_DISCRIMINATORS``) additionally needs at least one of
    them present, so a match resting only on generic verbs shared across protocol
    types (an ERC-4337 wallet's ``deposit``/``execute``/``initialize``) does not
    mislabel it a vault / staking / governance protocol. The Soroban path passes
    its own discriminator table. (#2933)
    """
    table = BUCKET_DISCRIMINATORS if discriminators is None else discriminators
    categories: list[str] = []
    for bucket, seen in bucket_signals_seen.items():
        if len(seen) < 2:
            continue
        bucket_discriminators = table.get(bucket)
        if bucket_discriminators and not seen.intersection(bucket_discriminators):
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

#: Discriminators for the Soroban buckets, mirroring ``BUCKET_DISCRIMINATORS``.
SOROBAN_BUCKET_DISCRIMINATORS: dict[str, list[str]] = {
    "token": ["token::Client", "StellarAssetClient", "allowance"],
    "vault": ["shares", "total_supply"],
    "governance": ["quorum", "propose"],
    "oracle-adapter": ["get_price", "last_price", "twap", "price_feed"],
    "upgradeable": ["update_wasm"],
}

SOROBAN_UNSAFE_PATTERNS = re.compile(
    r"\bunsafe\b|unwrap\(\)|expect\(|panic!\(|todo!\(",
)

#: Word-anchored upgrade tokens. The old bare alternation also matched inside a
#: doc comment, so `/// can be upgraded via upgrade() and set_admin()` alone set
#: both `category = "upgradeable"` and `upgradeModel = "upgrade, set_admin"`,
#: which p2 `threat_tooling` turns into the target type. (#2933)
_SOROBAN_UPGRADE_RE = re.compile(r"\b(update_wasm|set_admin|upgrade)\b")
_RUST_LINE_COMMENT_RE = re.compile(r"^\s*(?://|/\*|\*)")


def _strip_rust_comments(text: str) -> str:
    """Drop whole-line Rust comments so a doc comment can't evidence a category."""
    return "\n".join(
        ln for ln in text.splitlines() if not _RUST_LINE_COMMENT_RE.match(ln)
    )


def _build_soroban_sources(source_files: list[Path], repo: Path) -> list:
    """Read *source_files* into ``soroban.detectors.SourceFile`` records so the
    shared Soroban Rust scanner can operate over the scope-filtered file set."""
    from audit_core.pack_api import pack_module
    source_file = pack_module("soroban", "detectors").SourceFile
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
        out.append(source_file(rel, text))
    return out


def _scan_soroban_content(source_files: list[Path]) -> tuple[
    list[str],   # categories
    bool,        # has unsafe / unwrap
    list[str],   # upgrade patterns
]:
    """Scan Rust/Soroban source files for protocol category signals.

    Distinct-signal resolution, as the Solidity path has had since #1963: a raw
    per-(file, signal) counter meant two unrelated files each matching ONE
    generic token — `transfer_admin_role` in one, `balance_check` in the other —
    asserted `category = "token"`, and one file matching two generic tokens did
    the same. Both are wrong verdicts that route the whole downstream Soroban
    threat model. (#2933)
    """
    bucket_signals_seen: dict[str, set[str]] = {
        b: set() for b in SOROBAN_BUCKET_SIGNALS
    }
    unsafe_found = False
    upgrade_matches: list[str] = []

    for f in source_files:
        try:
            raw = f.read_text(errors="replace")
        except OSError:
            continue
        text = _strip_rust_comments(raw)

        for bucket, signals in SOROBAN_BUCKET_SIGNALS.items():
            for sig in signals:
                if sig in text:
                    bucket_signals_seen[bucket].add(sig)

        if SOROBAN_UNSAFE_PATTERNS.search(text):
            unsafe_found = True

        for m in _SOROBAN_UPGRADE_RE.finditer(text):
            token = m.group(1)
            if token not in upgrade_matches:
                upgrade_matches.append(token)

    categories = _resolve_categories(
        bucket_signals_seen, SOROBAN_BUCKET_DISCRIMINATORS
    )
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
    # `.get(key, default)` falls back only on an ABSENT key, but the shipped
    # `json/p1_fingerprinting/environment.json` template always carries
    # `"framework": ""` — so on any run where environment_setup hasn't completed
    # (a pack-driven or hand-seeded one) the present-but-empty value shadowed
    # scope.json's framework: a Soroban target took the Solidity path, found no
    # .sol files, and emitted sourceContracts=0 / nsloc=0 / category='' for a real
    # Rust codebase with no error at all. Fall back on any falsy value. (#3197)
    framework = (
        environment.get("framework")
        or (scope.get("target") or {}).get("framework")
        or ""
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
    # `or []` — an explicit `null` in a hand-written scope.json is not covered
    # by `get()`'s default, and `None` is not iterable.
    in_scope: list[str] = [str(s) for s in (scope.get("inScope") or []) if s]
    out_scope: list[str] = [str(s) for s in (scope.get("outOfScope") or []) if s]
    scope_filtered = bool(in_scope or out_scope)

    # The typed model asks the question the path segment only guesses at: is
    # this file the audited code? Shared with p0 (row 0.2), so the two phases
    # cannot disagree about one file. Off without the key. (#3801)
    jev_limitation = ""
    if not is_soroban and jev.enabled():
        from audit_core.phases.p1_fingerprinting import jev_p1

        source_files, test_files, dep_files, records, jev_limitation = (
            jev_p1.reclassify_sol_files(
                repo, source_files, test_files, dep_files,
                in_scope=in_scope, out_scope=out_scope, output_dir=output_dir))
        if records:
            fp.jev["scope"] = records

    # scope.json outranks the path-name guess, so promote before narrowing.
    # Both branches below only ever narrow, which is why a correct scope.json
    # could not repair a misclassification. (#3499)
    source_files, test_files, dep_files = _promote_in_scope(
        repo, in_scope, out_scope, source_files, test_files, dep_files
    )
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

    # An empty source set with source files on disk is never a valid result: it
    # means the classifier sorted every one of them into test/dependency, and
    # every metric below is about to be computed over nothing. Say so on the
    # artefact — a fingerprint of all-zeroes with no limitation recorded reads
    # as a clean scan of a trivial codebase. (#3499)
    if not source_files and (test_files or dep_files):
        kind = ".rs" if is_soroban else ".sol"
        fp.coverageLimitation = (
            f"no source files: the path-segment classifier sorted all "
            f"{len(test_files) + len(dep_files)} {kind} file(s) into "
            f"test/dependency. Every field below is measured over an empty set. "
            f"List the real source paths in scope.json inScope to override it."
        )
        _log(fp.coverageLimitation)

    if jev_limitation:
        fp.coverageLimitation = "; ".join(
            x for x in (fp.coverageLimitation, jev_limitation) if x)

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

    # tokei/cloc measure a DIRECTORY while every other metric measures the
    # classified `source_files`. When the repo has no top-level
    # src/contracts/solidity/protocol dir, `_find_source_root` falls back to the
    # repo root, so nSLOC counted lib/, node_modules/, test/ and script/ too —
    # a denominator inconsistent with scope.contracts, and p0
    # `effort_estimation` sizes the engagement's review-days from it, so a
    # Hardhat monorepo was over-scoped by an order of magnitude with no warning.
    # Only trust the directory measurement when every classified source file
    # actually lives under it. (#2936)
    source_root_covers_scope = source_root != repo and all(
        f.is_relative_to(source_root) for f in source_files
    )

    if not skip_tools and not scope_filtered and source_root_covers_scope:
        lang_key = "Rust" if is_soroban else "Solidity"

        # ONE generic line counter per run (#3392). tokei and cloc answer the
        # same question — lines of code per language — and this ran cloc whenever
        # tokei's count came back 0. That count is 0 with tokei *present* and
        # working whenever the repo's sources land under another language key, so
        # two subprocesses ran for one fact. The fallback is now keyed on whether
        # tokei ANSWERED, not on what it answered: a zero from a tool that ran is
        # a measurement, and asking a second counter to disagree with it buys
        # nothing. tokei is the primary because one invocation covers every
        # language, where `_run_cloc` is invoked per-language.
        tokei_data = _run_tokei(source_root)
        if tokei_data:
            save_raw(output_dir, "tokei", json.dumps(tokei_data, indent=2))
            # `inner` is a MAP of language entries, so the old
            # `.get(lang_key, tokei_data.get("inner", {}))` handed that container
            # itself to `.get("code", 0)` and could only ever yield 0 — the
            # compatibility path it was written for never fired. Index INTO
            # `inner` for the language instead. (#3198)
            lang_data = (
                tokei_data.get(lang_key)
                or (tokei_data.get("inner") or {}).get(lang_key)
                or {}
            )
            if isinstance(lang_data, dict):
                nsloc = lang_data.get("code") or 0
        else:
            # Ask cloc for the language we are about to read back. (#3200)
            cloc_data = _run_cloc(source_root, lang_key)
            if cloc_data:
                save_raw(output_dir, "cloc", json.dumps(cloc_data, indent=2))
                lang_data = cloc_data.get(lang_key) or {}
                if isinstance(lang_data, dict):
                    nsloc = lang_data.get("code") or 0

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
        from audit_core.pack_api import PackUnavailable, pack_module
        try:
            _sb = pack_module("soroban", "source")
        except PackUnavailable as exc:
            _log(f"soroban storage and panic signals NOT MEASURED: {exc}")
        else:
            sb_sources = _build_soroban_sources(source_files, repo)
            fp.storagePatterns = _sb.storage_tier_counts(sb_sources)
            fp.panicCount, fp.unwrapCount = _sb.panic_unwrap_counts(sb_sources)
        _log(
            f"soroban signals: storagePatterns={fp.storagePatterns} "
            f"panicCount={fp.panicCount} unwrapCount={fp.unwrapCount}"
        )
    else:
        (categories, ercs, assembly, upgrades,
         sys_tokens, primary_name,
         pragma_versions) = _scan_source_content(source_files)
        fp.category = ", ".join(categories) if categories else ""
        fp.ercsDetected = ercs
        # Per contract, "does it implement (not merely call) X?" arbitrates the
        # regex, which reads SafeERC20 as ERC-721 and `_msgSender` as ERC-2771
        # and missed a permit. The regex union stays as heuristicValue. (#3818)
        if jev.enabled():
            from audit_core.phases.p1_fingerprinting import jev_p1

            decided = jev_p1.decide_ercs(
                repo, source_files, ERC_PATTERNS, ercs, output_dir=output_dir)
            if decided is not None:
                fp.ercsDetected, fp.jev["ercsDetected"], erc_note = decided
                if erc_note:
                    fp.coverageLimitation = "; ".join(
                        x for x in (fp.coverageLimitation, erc_note) if x)
        fp.assemblyUsed = assembly
        if upgrades:
            fp.upgradeModel = ", ".join(upgrades)
        # Positive, code-derived system class from the interfaces/mixins present,
        # so the report describes what the target IS (e.g. an ERC-4337 wallet) and
        # not just the DeFi keyword buckets. Derived from the tokens the scan above
        # already harvested — no second read of the tree. (#1966, #3195)
        fp.compositionModel = _derive_system_class(sys_tokens)
        # The default binding target for every downstream scaffold. Largest
        # in-scope contract by body size: the one a member lookup, a spec module
        # or a two-instance harness most usefully binds to. (#3574)
        fp.primaryContract = primary_name

    # The three-state claim p0 already carries, so an empty p1 upgradeModel can
    # no longer read as "not upgradeable". Without the key it is the regex's
    # value; with it, row 0.1's per-family answers shared with p0. (#3823)
    fp.upgradeSurface = (
        "detected" if fp.upgradeModel
        else "none-found" if source_files else "unknown")
    if not is_soroban and jev.enabled():
        from audit_core.phases.p1_fingerprinting import jev_p1

        decided_upgrade = jev_p1.decide_upgrade_model(
            repo, source_files, fp.upgradeModel, output_dir=output_dir)
        if decided_upgrade is not None:
            fp.upgradeModel, fp.upgradeSurface, fp.jev["upgradeModel"] = decided_upgrade

    # One Noul per bucket over the comment-stripped skeleton, with p0's
    # protocol type as an upstream fact. A bucket the model answers with
    # confidence replaces the keyword verdict; an unsure one keeps it. (#3806)
    category_answers = None
    heuristic_category = fp.category
    if not is_soroban and jev.enabled():
        from audit_core.phases.p1_fingerprinting import jev_p1

        profile = _target_profile(repo, output_dir)
        category_answers = jev_p1.ask_categories(
            repo, source_files, list(BUCKET_SIGNALS), profile, output_dir=output_dir)
        if category_answers:
            cats, rec = jev_p1.apply_categories(
                list(BUCKET_SIGNALS), categories, fp.category, category_answers)
            fp.category = ", ".join(cats)
            fp.jev["category"] = rec

    _disagreement = _category_disagreement(fp.category, repo, output_dir)
    if category_answers:
        from audit_core.phases.p1_fingerprinting import jev_p1

        declared = str(_target_profile(repo, output_dir).get("protocolType") or "").strip().lower()
        _disagreement, rec = jev_p1.resolve_disagreement(
            _disagreement,
            _category_disagreement(heuristic_category, repo, output_dir),
            declared, _PROFILE_TO_BUCKET.get(declared, ""),
            fp.category, category_answers)
        if rec:
            fp.jev["categoryDisagreement"] = rec
    if _disagreement:
        fp.categoryDisagreement = _disagreement
        _log(f"WARNING: {_disagreement}")

    # Primary class as a Choice and a Noul per mix-in, with the bucket answers
    # and the ERC set as upstream facts; the keyword label stays beside it.
    # A SECP256K1 constant read as a passkey mix-in (#3193). (#3827)
    if not is_soroban and jev.enabled():
        from audit_core.phases.p1_fingerprinting import jev_p1

        h_primary, h_mixins = _system_class_parts(sys_tokens)
        decided_class = jev_p1.decide_composition(
            repo, source_files,
            [label for label, _ in _SYSTEM_CLASS_PRIMARY],
            [label for label, _ in _SYSTEM_CLASS_MIXINS],
            h_primary, h_mixins,
            {"category": fp.category, "ercsDetected": list(fp.ercsDetected),
             **({"buckets": {b: r.get("probability") for b, r in
                             fp.jev["category"]["buckets"].items()}}
                if "category" in fp.jev else {})},
            output_dir=output_dir)
        if decided_class is not None:
            primary, mixins, fp.jev["compositionModel"] = decided_class
            fp.compositionModel = _compose_system_class(primary, mixins)
            fp.jev["compositionModel"]["heuristicValue"] = _compose_system_class(
                h_primary, h_mixins)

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
        _raw_optimizer = environment.get("optimizer")
        _env_optimizer = _raw_optimizer if isinstance(_raw_optimizer, dict) else None
        fp.compiler = Compiler(
            versionsSource=(
                "build-environment"
                if (environment.get("compilerVersions") or []) else ""
            ),
            # `"compilerVersions": null` made `.get(k, [])` return None (the
            # default covers an ABSENT key only), so fingerprint.json serialised
            # `compiler.versions: null` where every consumer expects a list and
            # `for v in compiler["versions"]` raised TypeError. Same explicit-null
            # class already guarded for `target`/`optimizer` here. (#3167)
            versions=environment.get("compilerVersions") or [],
            # `(environment.get("optimizer") or {}).get("enabled", False)` turned
            # environment.json's own unmeasured optimizer into a measurement:
            # a `null` (or absent) optimizer became `{"enabled": false,
            # "runs": 0}` in fingerprint.json, which on a target with no build
            # system is the OPPOSITE of the truth as often as not, and there is
            # no source-level fallback the way there is for `versions` — a
            # pragma says nothing about optimizer settings. Carry the reading
            # when there is one, carry the unmeasured state when there is not,
            # and name the route either way. (#3699)
            optimizer=(
                Optimizer(
                    enabled=_env_optimizer.get("enabled", False),
                    runs=_env_optimizer.get("runs", 0),
                ) if _env_optimizer is not None else None
            ),
            optimizerSource=(
                str(environment.get("optimizerSource") or "")
                # An environment.json written before the field existed states no
                # route; a dict there is still a build reading.
                or ("build-environment" if _env_optimizer is not None else "")
            ),
            # `.get("viaIR", False)` turned an absent field into a
            # measurement the same way the optimizer default did; carry
            # the unmeasured state through instead. (#3708)
            viaIR=environment.get("viaIR"),
        )

    # A target with NO build system — a staged snapshot of explorer-verified
    # sources, with no foundry.toml / hardhat.config / package.json — has no
    # build environment for `environment_setup` to read, so environment.json
    # carries `compilerVersions: []` and this reported an empty compiler on a
    # tree where all 112 in-scope files state a `pragma solidity`. The scan
    # already reads every one of those files; ask them. Labelled
    # `versionsSource` because a pragma floor (`^0.8.0` → `0.8.0`) is a
    # declaration, not the setting a build used, and must not be read as one.
    # (#3697)
    if not fp.compiler.versions and not is_soroban and pragma_versions:
        # Sorted by version, not by whichever file the walk reached first, so
        # two runs over the same tree write the same list.
        fp.compiler.versions = sorted(
            pragma_versions,
            key=lambda v: tuple(int(p) for p in v.split(".")),
        )
        fp.compiler.versionsSource = "source-pragma"
        _log(f"compiler versions from source pragmas: {fp.compiler.versions}")

    # ── carry forward scope.json fields ─────────────────────────────────
    # `"chains": null` raised TypeError and the natural hand-written
    # `"chains": ["ethereum"]` raised AttributeError, aborting the phase — and
    # CLAUDE.md tells the agent to author scope.json itself. The module already
    # guards `target` and `optimizer` this way. (#2942)
    fp.chains = [
        name for name in (
            c.get("name", "") if isinstance(c, dict) else str(c)
            for c in (scope.get("chains") or [])
        ) if name
    ]

    # ── optional tool runs ──────────────────────────────────────────────
    if not skip_tools and output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)

        if not is_soroban:
            # Solidity-specific tools
            # The raw summary is still captured, but ERCs are NOT re-mined from
            # it: slither compiles the whole tree, so its output named
            # `lib/openzeppelin-contracts/…/ERC721.sol` and carried a `Contract
            # ERC721` row that cannot be attributed to a file — re-adding ERC-721
            # to a scope-filtered ERC-20-only vault *after* the filtered source
            # scan had correctly excluded it, breaking the scope-consistent
            # denominator the filter exists to guarantee. `_scan_source_content`
            # already applies the same ERC_PATTERNS to the properly classified,
            # scope-filtered file set. (#2943)
            slither_out = _run_slither_summary(repo)
            save_raw(output_dir, "slither-human-summary", slither_out)

            _run_sol2uml(source_root, output_dir)
            _run_forge_doc(repo, output_dir)
            # Carry the parsed cyclomatic/complexity metrics onto the
            # Fingerprint (doc 1.2.1.6) instead of only saving raw output, so
            # complexity-driven prioritization (Q20) can consume them from
            # fingerprint.json. Stays empty on a degraded run (tool absent /
            # unparseable output → None).
            # Measure the scope-filtered set, not the whole tree, so
            # complexityMetrics shares the denominator every other p1 field
            # uses. (#3499)
            metrics = _run_solidity_metrics(source_root, output_dir, source_files)
            if metrics:
                fp.complexityMetrics = metrics

    return fp
