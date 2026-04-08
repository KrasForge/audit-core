"""
Phase 1.2.3 — Pass 3: Value-Flow Scan

Maps money movement: token custody, entry/exit points, fee extraction,
accounting variables, MEV exposure, rounding, economic params → value-flow.json
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.models import (
    EconomicParams,
    MevExposure,
    RoundingStrategy,
    TokenSurface,
    ValueCustody,
    ValueFlow,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "1.2.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── pattern definitions ────────────────────────────────────────────────────

# Value-moving function names
VALUE_MOVE_PATTERN = re.compile(
    r"\bfunction\s+(deposit|withdraw|mint|redeem|swap|borrow|repay|liquidate"
    r"|claim|harvest|report|settle|stake|unstake|wrap|unwrap|flash\w*)\s*\(",
    re.MULTILINE,
)

# Token transfer sites
TOKEN_TRANSFER_PATTERN = re.compile(
    r"\.(transfer|transferFrom|safeTransfer|safeTransferFrom)\s*\(", re.MULTILINE
)

# ETH transfer sites
ETH_TRANSFER_PATTERN = re.compile(
    r"\.call\{value:|\.send\(|\.transfer\(", re.MULTILINE
)

# Low-level calls
LOW_LEVEL_CALL_PATTERN = re.compile(
    r"\.(call|delegatecall|staticcall)\s*\(", re.MULTILINE
)

# Direct custody: balanceOf(address(this))
SELF_BALANCE_PATTERN = re.compile(
    r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)", re.MULTILINE
)

# External protocol integrations (deposit into external systems)
EXTERNAL_PROTOCOL_PATTERN = re.compile(
    r"\b(IPool|ILendingPool|ICToken|ICompound|IAave|IStrategy|IVault"
    r"|IUniswapV[23]|ISwapRouter|ICurve|IBalancerVault"
    r"|IYearn|IMorpho|IEuler|IGearbox|IConvex|ISilo|IStargate)\b",
    re.MULTILINE,
)

# Accounting state variables
ACCOUNTING_VAR_PATTERN = re.compile(
    r"\b(totalAssets|totalSupply|totalDebt|totalBorrowed|totalDeposits"
    r"|totalShares|totalStaked|totalRewards|totalFees|rewardIndex"
    r"|rewardPerToken|accRewardPerShare|exchangeRate|sharePrice"
    r"|pricePerShare|convertToAssets|convertToShares)\b",
    re.MULTILINE,
)

# Fee extraction: fee calculation or fee collection
FEE_PATTERN = re.compile(
    r"\b(fee|fees|feeRate|feePercent|feeBps|protocolFee|managementFee"
    r"|performanceFee|withdrawFee|depositFee|swapFee|flashFee"
    r"|treasuryFee|platformFee|exitFee|entryFee)\b",
    re.MULTILINE,
)

# Fee-on-transfer detection
FEE_ON_TRANSFER_PATTERN = re.compile(
    r"feeOnTransfer|deflation|tax[Tt]oken|_?takeFee|_?reflectFee"
    r"|balanceBefore.*balanceAfter|balanceAfter.*balanceBefore",
    re.MULTILINE,
)

# Rebasing token detection
REBASING_PATTERN = re.compile(
    r"\brebase\b|rebasingCreditsPerToken|scaledBalance|_rebasingCredits"
    r"|stETH|aToken|SharesOf",
    re.IGNORECASE,
)

# ERC-4626 vault
ERC4626_PATTERN = re.compile(
    r"\b(ERC4626|IERC4626|convertToShares|convertToAssets|previewDeposit"
    r"|previewMint|previewWithdraw|previewRedeem|maxDeposit|maxMint"
    r"|maxWithdraw|maxRedeem)\b",
    re.MULTILINE,
)

# Approval patterns
APPROVAL_PATTERN = re.compile(
    r"\b(approve|safeApprove|forceApprove|increaseAllowance|decreaseAllowance"
    r"|permit|DOMAIN_SEPARATOR|nonces)\b",
    re.MULTILINE,
)

# MEV: sandwich targets (AMM swaps, price-sensitive operations)
MEV_SANDWICH_PATTERN = re.compile(
    r"\b(swap|exactInput|exactOutput|swapExactTokens|addLiquidity"
    r"|removeLiquidity|getAmountOut|getAmountsOut)\b",
    re.MULTILINE,
)

# MEV: frontrun targets (first-come first-served)
MEV_FRONTRUN_PATTERN = re.compile(
    r"\b(liquidate|liquidatePosition|claim|claimReward|claimYield"
    r"|arbitrage|flashLoan|flashBorrow)\b",
    re.MULTILINE,
)

# MEV: slippage protection
SLIPPAGE_PATTERN = re.compile(
    r"\b(minAmountOut|amountOutMin|minReturn|slippage|deadline|maxSlippage"
    r"|slippageTolerance|minimumReceived)\b",
    re.MULTILINE,
)

# Rounding: division operations (potential rounding)
ROUNDING_DIV_PATTERN = re.compile(
    r"(\w+)\s*/\s*(\w+)|mulDiv\w*|FullMath|Math\.ceil|Math\.floor"
    r"|roundUp|roundDown|divUp|divDown|ceilDiv|mulDivRoundingUp",
    re.MULTILINE,
)

# Economic hardcoded constants / magic numbers
MAGIC_NUMBER_PATTERN = re.compile(
    r"\b(\d{4,})\b(?!\s*\*\s*\d)",  # 4+ digit literal (avoid timestamps in comments)
    re.MULTILINE,
)

BPS_CONSTANT_PATTERN = re.compile(
    r"\b(1e18|1e27|1e36|10000|100_?00|WAD|RAY|BPS|PRECISION|SCALE"
    r"|DENOMINATOR|FEE_DENOMINATOR|MAX_BPS|BASIS_POINTS)\b",
    re.MULTILINE,
)

# Sequencer risk
SEQUENCER_PATTERN = re.compile(
    r"sequencer|L2_SEQUENCER|sequencerUptimeFeed|isSequencerUp",
    re.IGNORECASE,
)

# Force-sent ETH: address(this).balance used in accounting
SELF_BALANCE_ETH_PATTERN = re.compile(
    r"address\s*\(\s*this\s*\)\s*\.balance", re.MULTILINE
)

# receive() / fallback() presence
RECEIVE_FALLBACK_PATTERN = re.compile(
    r"\b(receive|fallback)\s*\(\s*\)\s*(external|public)", re.MULTILINE
)


# ── per-file scan result ───────────────────────────────────────────────────

@dataclass
class _FileScanResult:
    path: str = ""
    value_functions: list[str] = field(default_factory=list)
    token_transfers: list[str] = field(default_factory=list)
    eth_transfers: int = 0
    low_level_calls: int = 0
    has_self_balance: bool = False
    external_protocols: list[str] = field(default_factory=list)
    accounting_vars: list[str] = field(default_factory=list)
    fee_vars: list[str] = field(default_factory=list)
    fee_on_transfer: bool = False
    rebasing: bool = False
    erc4626: bool = False
    approval_patterns: list[str] = field(default_factory=list)
    sandwich_targets: list[str] = field(default_factory=list)
    frontrun_targets: list[str] = field(default_factory=list)
    slippage_params: list[str] = field(default_factory=list)
    rounding_sites: list[str] = field(default_factory=list)
    bps_constants: list[str] = field(default_factory=list)
    magic_numbers: list[str] = field(default_factory=list)
    sequencer_risk: bool = False
    native_eth: bool = False
    force_sent_eth_risk: bool = False
    has_receive: bool = False
    has_fallback: bool = False


# ── file scanning ──────────────────────────────────────────────────────────

def _scan_file(path: Path, rel: str) -> _FileScanResult:
    """Scan a single Solidity file for value-flow patterns."""
    result = _FileScanResult(path=rel)
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return result

    # Value-moving functions
    for m in VALUE_MOVE_PATTERN.finditer(text):
        fn = m.group(1)
        if fn not in result.value_functions:
            result.value_functions.append(fn)

    # Token transfers
    for m in TOKEN_TRANSFER_PATTERN.finditer(text):
        t = m.group(1)
        if t not in result.token_transfers:
            result.token_transfers.append(t)

    # ETH transfers
    result.eth_transfers = len(ETH_TRANSFER_PATTERN.findall(text))
    result.native_eth = result.eth_transfers > 0 or "msg.value" in text or "receive()" in text

    # Low-level calls
    result.low_level_calls = len(LOW_LEVEL_CALL_PATTERN.findall(text))

    # Self balance (direct custody indicator)
    result.has_self_balance = bool(SELF_BALANCE_PATTERN.search(text))

    # External protocols
    for m in EXTERNAL_PROTOCOL_PATTERN.finditer(text):
        p = m.group(1)
        if p not in result.external_protocols:
            result.external_protocols.append(p)

    # Accounting variables
    for m in ACCOUNTING_VAR_PATTERN.finditer(text):
        v = m.group(1)
        if v not in result.accounting_vars:
            result.accounting_vars.append(v)

    # Fee variables
    for m in FEE_PATTERN.finditer(text):
        v = m.group(1)
        if v not in result.fee_vars:
            result.fee_vars.append(v)

    # Fee-on-transfer
    result.fee_on_transfer = bool(FEE_ON_TRANSFER_PATTERN.search(text))

    # Rebasing
    result.rebasing = bool(REBASING_PATTERN.search(text))

    # ERC-4626
    result.erc4626 = bool(ERC4626_PATTERN.search(text))

    # Approval patterns
    for m in APPROVAL_PATTERN.finditer(text):
        a = m.group(1)
        if a not in result.approval_patterns:
            result.approval_patterns.append(a)

    # MEV: sandwich targets
    for m in MEV_SANDWICH_PATTERN.finditer(text):
        s = m.group(1)
        if s not in result.sandwich_targets:
            result.sandwich_targets.append(s)

    # MEV: frontrun targets
    for m in MEV_FRONTRUN_PATTERN.finditer(text):
        f = m.group(1)
        if f not in result.frontrun_targets:
            result.frontrun_targets.append(f)

    # Slippage protection
    for m in SLIPPAGE_PATTERN.finditer(text):
        s = m.group(1)
        if s not in result.slippage_params:
            result.slippage_params.append(s)

    # Rounding sites
    for m in ROUNDING_DIV_PATTERN.finditer(text):
        site = m.group(0).strip()
        if site and site not in result.rounding_sites and len(site) < 80:
            result.rounding_sites.append(site)

    # BPS/precision constants
    for m in BPS_CONSTANT_PATTERN.finditer(text):
        c = m.group(1)
        if c not in result.bps_constants:
            result.bps_constants.append(c)

    # Magic numbers (only in actual code lines, not comments)
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("*"):
            continue
        for m in MAGIC_NUMBER_PATTERN.finditer(stripped):
            num = m.group(1)
            # Skip common non-magic: years, solidity versions, timestamps in pragmas
            if int(num) in (2025, 2026, 2027) or "pragma" in stripped:
                continue
            if num not in result.magic_numbers:
                result.magic_numbers.append(num)

    # Sequencer risk
    result.sequencer_risk = bool(SEQUENCER_PATTERN.search(text))

    # Force-sent ETH risk: address(this).balance in accounting logic
    result.force_sent_eth_risk = bool(SELF_BALANCE_ETH_PATTERN.search(text))

    # receive() / fallback() presence
    for m in RECEIVE_FALLBACK_PATTERN.finditer(text):
        fn = m.group(1)
        if fn == "receive":
            result.has_receive = True
        elif fn == "fallback":
            result.has_fallback = True

    return result


# ── source root / file collection (shared logic) ──────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _collect_source_files(repo: Path) -> list[Path]:
    """Collect source .sol files, excluding tests and deps."""
    all_sol = list(repo.rglob("*.sol"))
    dep_dirs = [repo / d for d in ("lib", "node_modules") if (repo / d).is_dir()]
    test_dirs = [repo / d for d in ("test", "tests") if (repo / d).is_dir()]

    source_files = []
    for f in all_sol:
        parts = f.relative_to(repo).parts
        if any(f.is_relative_to(d) for d in dep_dirs):
            continue
        if any(f.is_relative_to(d) for d in test_dirs):
            continue
        if any(p in ("test", "tests", "mock", "mocks") for p in parts):
            continue
        if f.name.endswith(".t.sol") or f.name.startswith("Test"):
            continue
        if "script" in parts or "scripts" in parts:
            continue
        source_files.append(f)
    return source_files


# ── assembly helpers ────────────────────────────────────────────────────────

def _unique(items: list[str]) -> list[str]:
    """Deduplicate preserving order."""
    seen: set[str] = set()
    out: list[str] = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


# ── build value-flow from scan results ──────────────────────────────────────

def _build_value_custody(
    results: list[_FileScanResult],
) -> ValueCustody:
    direct: list[str] = []
    external: list[str] = []
    accounting_only: list[str] = []

    for r in results:
        # Direct custody: contract holds tokens (balanceOf(address(this)))
        if r.has_self_balance:
            direct.append(r.path)

        # External custody: interacts with external protocols
        if r.external_protocols:
            protos = ", ".join(r.external_protocols)
            external.append(f"{r.path} → {protos}")

        # Accounting-only: has accounting vars but no self-balance and no transfers
        if r.accounting_vars and not r.has_self_balance and not r.token_transfers:
            vars_str = ", ".join(r.accounting_vars)
            accounting_only.append(f"{r.path}: {vars_str}")

    return ValueCustody(
        direct=_unique(direct),
        external=_unique(external),
        accountingOnly=_unique(accounting_only),
    )


def _build_fee_extraction(results: list[_FileScanResult]) -> list[str]:
    fees: list[str] = []
    for r in results:
        if r.fee_vars:
            vars_str = ", ".join(r.fee_vars)
            fees.append(f"{r.path}: {vars_str}")
    return _unique(fees)


def _detect_accounting_model(results: list[_FileScanResult]) -> str:
    has_shares = any(
        any(v in ("totalShares", "convertToShares", "convertToAssets", "sharePrice", "pricePerShare")
            for v in r.accounting_vars)
        for r in results
    )
    has_debt = any("totalDebt" in r.accounting_vars or "totalBorrowed" in r.accounting_vars for r in results)
    has_index = any(
        any(v in ("rewardIndex", "rewardPerToken", "accRewardPerShare") for v in r.accounting_vars)
        for r in results
    )
    has_4626 = any(r.erc4626 for r in results)

    parts: list[str] = []
    if has_4626:
        parts.append("ERC-4626 vault")
    elif has_shares:
        parts.append("share-based")
    if has_debt:
        parts.append("debt-tracking")
    if has_index:
        parts.append("reward-index")
    if not parts:
        has_any_accounting = any(r.accounting_vars for r in results)
        if has_any_accounting:
            parts.append("balance-tracking")
        else:
            parts.append("none detected")

    return " + ".join(parts)


def _build_token_surface(
    results: list[_FileScanResult], fingerprint: dict
) -> TokenSurface:
    ercs = fingerprint.get("ercsDetected", [])

    erc20_tokens: list[str] = []
    for r in results:
        if r.token_transfers:
            erc20_tokens.append(r.path)

    return TokenSurface(
        erc20s=_unique(erc20_tokens),
        feeOnTransfer=any(r.fee_on_transfer for r in results),
        rebasing=any(r.rebasing for r in results),
        erc721="ERC-721" in ercs or any("ERC721" in str(r.external_protocols) for r in results),
        erc1155="ERC-1155" in ercs,
        erc4626=any(r.erc4626 for r in results),
        nativeEth=any(r.native_eth for r in results),
        approvalPattern=_detect_approval_pattern(results),
    )


def _detect_approval_pattern(results: list[_FileScanResult]) -> str:
    all_patterns: set[str] = set()
    for r in results:
        all_patterns.update(r.approval_patterns)

    if "permit" in all_patterns or "DOMAIN_SEPARATOR" in all_patterns:
        return "permit (EIP-2612)"
    if "forceApprove" in all_patterns or "safeApprove" in all_patterns:
        return "safeApprove"
    if "increaseAllowance" in all_patterns:
        return "increaseAllowance/decreaseAllowance"
    if "approve" in all_patterns:
        return "approve"
    return ""


def _build_mev_exposure(results: list[_FileScanResult]) -> MevExposure:
    sandwich: list[str] = []
    frontrun: list[str] = []
    backrun: list[str] = []

    for r in results:
        for s in r.sandwich_targets:
            entry = f"{s} ({r.path})"
            if entry not in sandwich:
                sandwich.append(entry)
        for f in r.frontrun_targets:
            entry = f"{f} ({r.path})"
            if entry not in frontrun:
                frontrun.append(entry)

    # Backrun targets: liquidations and oracle updates are backrun-profitable
    for r in results:
        for f in r.frontrun_targets:
            if "liquidat" in f.lower():
                entry = f"{f} ({r.path})"
                if entry not in backrun:
                    backrun.append(entry)

    slippage_all: list[str] = []
    for r in results:
        slippage_all.extend(r.slippage_params)
    slippage_all = _unique(slippage_all)

    slippage_str = ""
    if slippage_all:
        slippage_str = "present: " + ", ".join(slippage_all)
    elif sandwich:
        slippage_str = "NOT DETECTED — review needed"

    return MevExposure(
        sandwichTargets=sandwich,
        frontrunTargets=frontrun,
        backrunTargets=backrun,
        sequencerRisk=any(r.sequencer_risk for r in results),
        slippageProtection=slippage_str,
    )


def _build_rounding_strategy(results: list[_FileScanResult]) -> RoundingStrategy:
    all_sites: list[str] = []
    for r in results:
        for site in r.rounding_sites:
            entry = f"{r.path}: {site}"
            all_sites.append(entry)

    # Detect direction from helper names
    has_round_up = any(
        any(k in s for k in ("roundUp", "divUp", "ceilDiv", "mulDivRoundingUp", "Math.ceil"))
        for r in results for s in r.rounding_sites
    )
    has_round_down = any(
        any(k in s for k in ("roundDown", "divDown", "Math.floor"))
        for r in results for s in r.rounding_sites
    )

    if has_round_up and has_round_down:
        direction = "mixed (up and down)"
    elif has_round_up:
        direction = "up (ceil)"
    elif has_round_down:
        direction = "down (floor)"
    elif all_sites:
        direction = "default (Solidity truncation)"
    else:
        direction = ""

    return RoundingStrategy(
        direction=direction,
        sensitivePaths=all_sites[:20],  # cap to avoid noise
        consistent=not (has_round_up and has_round_down),
    )


def _build_economic_params(results: list[_FileScanResult]) -> EconomicParams:
    fee_rates: list[str] = []
    thresholds: list[str] = []
    caps: list[str] = []
    hardcoded: list[str] = []
    magic: list[str] = []

    for r in results:
        for f in r.fee_vars:
            if f not in fee_rates:
                fee_rates.append(f)
        for c in r.bps_constants:
            if c not in hardcoded:
                hardcoded.append(c)
        for m in r.magic_numbers:
            if m not in magic:
                magic.append(m)

    return EconomicParams(
        feeRates=fee_rates,
        thresholds=thresholds,
        caps=caps,
        hardcodedConstants=hardcoded,
        magicNumbers=magic[:30],  # cap to avoid noise
    )


# ── optional tool runners ──────────────────────────────────────────────────

def _run_slither_call_graph(repo: Path) -> str | None:
    """Run slither --print call-graph."""
    if not which("slither"):
        _log("slither not found — skipping call-graph")
        return None
    _log("slither --print call-graph")
    r = run(
        ["slither", ".", "--print", "call-graph", "--no-fail"],
        cwd=repo,
        timeout=300,
    )
    return (r.stdout or "") + "\n" + (r.stderr or "")


# ── orchestration ───────────────────────────────────────────────────────────

def run_value_flow_scan(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    environment: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ValueFlow:
    """
    Execute Pass 3 Value-Flow Scan and return populated ValueFlow.
    """
    source_root = _find_source_root(repo)
    _log(f"source root: {source_root.relative_to(repo)}")

    # Collect and filter source files
    source_files = _collect_source_files(repo)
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

    # Build output components
    value_custody = _build_value_custody(scan_results)
    fee_extraction = _build_fee_extraction(scan_results)
    accounting_model = _detect_accounting_model(scan_results)
    token_surface = _build_token_surface(scan_results, fingerprint)
    mev_exposure = _build_mev_exposure(scan_results)
    rounding = _build_rounding_strategy(scan_results)
    econ_params = _build_economic_params(scan_results)

    _log(f"direct custody: {len(value_custody.direct)} contracts")
    _log(f"external custody: {len(value_custody.external)} integrations")
    _log(f"fee extraction points: {len(fee_extraction)}")
    _log(f"accounting model: {accounting_model}")
    _log(f"token surface: erc20={len(token_surface.erc20s)}, erc4626={token_surface.erc4626}, nativeEth={token_surface.nativeEth}")
    _log(f"MEV sandwich targets: {len(mev_exposure.sandwichTargets)}")

    # Optional tool runs
    if not skip_tools:
        save_raw(output_dir, "slither-call-graph", _run_slither_call_graph(repo))

    return ValueFlow(
        valueCustody=value_custody,
        feeExtractionPoints=fee_extraction,
        accountingModel=accounting_model,
        tokenSurface=token_surface,
        mevExposure=mev_exposure,
        roundingStrategy=rounding,
        economicParams=econ_params,
    )
