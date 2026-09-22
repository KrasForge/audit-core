"""
Phase 1.2.3 — Pass 3: Value-Flow Scan

Maps money movement: token custody, entry/exit points, fee extraction,
accounting variables, MEV exposure, rounding, economic params → value-flow.json
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.models import (
    ApprovalExposureEntry,
    EconomicParams,
    MevExposure,
    OracleRisks,
    Permit2Entry,
    ReturnValueAssumption,
    RoundingStrategy,
    SignatureSemanticEntry,
    SignatureSemantics,
    TokenCompatibilityCheck,
    TokenCompatibilityEntry,
    TokenSurface,
    ValueCustody,
    ValueFlow,
)
from audit_core.phases.p1_fingerprinting.control_plane_scan import (
    # The sibling p1 producer already solved "scope a guard search to the
    # function that contains the call" (#2789). Reuse it rather than re-derive
    # it — a second implementation is how two producers come to disagree.
    # (#3501)
    _enclosing_function_body,
)
from audit_core.phases.p1_fingerprinting.permit_semantics import enforces_deadline
from audit_core.phases.p3_automated_triage._solparse import (
    blank_member_bodies,
    strip_noncode,
)
from audit_core.runner import log, save_raw, which
from audit_core.slither_multiroot import DotCollector, sweep_slither

PHASE = "1.2.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── pattern definitions ────────────────────────────────────────────────────

# Value-moving function names
VALUE_MOVE_PATTERN = re.compile(
    r"\bfunction\s+(deposit|withdraw|mint|redeem|swap|borrow|repay|liquidate"
    r"|claim|harvest|report|settle|stake|unstake|wrap|unwrap|flash\w*"
    r"|bridge\w*|lock\w*|unlock\w*|receiveTokens|sendTokens"
    r"|bridgeFrom|bridgeTo|relayTokens)\s*\(",
    re.MULTILINE,
)

# Token transfer sites. The bare `.transfer(` arm requires a *second* argument
# (lookahead to a top-level comma) so it matches ERC-20 `token.transfer(to, amt)`
# but NOT native `payable(x).transfer(amt)` — the same arity distinction
# ETH_TRANSFER_PATTERN already makes. Without it an ETH-only payout contract was
# listed in `tokenSurface.erc20s` and its `noReturnTransfer` compatibility cell
# was marked unsafe with `pattern="raw: .transfer("`. (#2924)
# Group 1 = the multi-arg methods, group 2 = the two-arg bare `transfer`.
TOKEN_TRANSFER_PATTERN = re.compile(
    r"\.(transferFrom|safeTransfer|safeTransferFrom)\s*\("
    r"|\.(transfer)\s*\(\s*(?=(?:[^(),]|\([^()]*\))*,)",
    re.MULTILINE,
)

# The *unwrapped* subset of TOKEN_TRANSFER_PATTERN: a raw ERC-20 `transfer(to,
# amt)` / `transferFrom(from, to, amt)` member call, whose bool return a caller
# must check itself. The SafeERC20 spellings are dropped from the alternation
# (`.safeTransfer` cannot match `\.transfer` — the preceding character is `e`,
# and the `T` is capitalised), so a hit here means a raw call is present
# regardless of what else the body contains.
#
# It exists because the `noReturnTransfer` verdict used to be decided by
# "does _SAFE_WRAPPER_PATTERN match anywhere in this body", first-match-wins,
# and TOKEN_TRANSFER_PATTERN could not tell the two forms apart. A body holding
# *both* — the `if (useTransfer) token.transfer(…) else token.safeTransfer(…)`
# two-way branch — scored `safe` on the wrapper in the else arm while the raw
# arm silently discarded the return value. That is the shape the dimension
# exists to catch, and it was the one shape that read as clean. (#3707)
_RAW_TOKEN_TRANSFER_PATTERN = re.compile(
    r"\.(transferFrom)\s*\("
    r"|\.(transfer)\s*\(\s*(?=(?:[^(),]|\([^()]*\))*,)",
    re.MULTILINE,
)

# ERC-721/1155 callback trigger sites (grant execution to receiver)
CALLBACK_TRIGGER_PATTERN = re.compile(
    r"\b(_safeMint|_safeTransfer|safeBatchTransferFrom|safeTransferFrom)\s*\(",
    re.MULTILINE,
)

# ETH transfer sites. The bare `.transfer(` arm is restricted to a *single*
# argument so it matches native `payable(x).transfer(amount)` but NOT ERC-20
# `token.transfer(to, amount)` (two args) — otherwise every pure-ERC20 protocol
# reports tokenSurface.nativeEth = true. (#921)
# The call-options arm tolerates whitespace inside the braces: the literal
# `\.call\{value:` missed the equally common `to.call{ value: amt }("")` /
# `to.call{value : amt}("")` spellings, so a payout contract whose only ETH
# egress is written that way scanned with eth_transfers = 0 and
# tokenSurface.nativeEth = false — the whole native-ETH lane (force-sent ETH,
# receive/fallback reasoning, ETH reentrancy) was skipped. (#3201)
ETH_TRANSFER_PATTERN = re.compile(
    r"\.call\s*\{\s*value\s*:"
    r"|\.send\("
    r"|\.transfer\(\s*(?:[^(),]|\([^()]*\))*\)",  # 1-arg .transfer = native ETH
    re.MULTILINE,
)

# Low-level calls. The optional `{…}` group matches the call-options form
# `to.call{value: amt}("")` / `to.delegatecall{gas: g}(data)`: requiring `(`
# immediately after the method name meant the value-carrying spelling — the one
# that matters most for reentrancy — never counted as a low-level call. (#3201)
LOW_LEVEL_CALL_PATTERN = re.compile(
    r"\.(call|delegatecall|staticcall)\s*(?:\{[^}]*\}\s*)?\(", re.MULTILINE
)

# Direct custody: balanceOf(address(this))
SELF_BALANCE_PATTERN = re.compile(
    r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)", re.MULTILINE
)

# Direct custody, the other half: tokens moved into (or out of) the contract's
# OWN balance. A vault that pulls with `transferFrom(msg.sender, address(this),
# amt)` and pushes back with `transfer(msg.sender, amt)` custodies as directly
# as custody gets, and may never read `balanceOf(address(this))` at all — which
# is the only signal `has_self_balance` had. On a basket protocol whose entire
# job is holding other people's ERC20s, `valueCustody.direct` therefore came
# back empty while `custodiedAssets` named the very tokens it holds, and p6's
# only applicable estimator read the empty list and reported "no estimator was
# applicable" with degraded:false. (#3437)
SELF_TOKEN_FLOW_PATTERN = re.compile(
    r"\b(?:safeTransferFrom|transferFrom)\s*\((?:[^()]|\([^()]*\))*?"
    r"address\s*\(\s*this\s*\)\s*[,)]",
    re.MULTILINE,
)

# External protocol integrations (deposit into external systems)
EXTERNAL_PROTOCOL_PATTERN = re.compile(
    r"\b(IPool|ILendingPool|ICToken|ICompound|IAave|IStrategy|IVault"
    r"|IUniswapV[23]|ISwapRouter|ICurve|IBalancerVault"
    r"|IYearn|IMorpho|IEuler|IGearbox|IConvex|ISilo|IStargate)\b",
    re.MULTILINE,
)

# Bridge-specific custody: lock/unlock, mint/burn relay, rate limiting.
# `nonce++` lives in its *own* arm (group 2) rather than inside the `\b(…)\b`
# group: the trailing `\b` demanded a word character right after `++`, but real
# Solidity writes `nonce++;` / `nonce++)` / `nonce++ `, all non-word, so the arm
# never fired and a bridge whose only replay marker is `nonce++` produced no
# custody signal at all. Same trailing-`\b` defect already fixed for
# SOROBAN_PANIC_VALUE_PATTERN (#1763). (#3202)
BRIDGE_CUSTODY_PATTERN = re.compile(
    r"\b(dailyLimit|dailyVolume|maxDailyAmount|rateLimitAmount"
    r"|lockTokens|unlockTokens|lockedBalance|bridgeBalance"
    r"|relayer|validateSignatures|signaturesRequired"
    r"|mapId|externalId|processedNonces)\b"
    r"|(\bnonce\s*\+\+)",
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

# Fee extraction: fee calculation or fee collection.
#
# Sixteen literal alternatives used to be the whole pattern, and none of them was
# `commission` — the standard word for a validator's or manager's cut across
# staking, restaking and liquid-staking. On a staking contract whose ONLY fee is
# a commission (`commissionRate`, `commissionPaid`,
# `commissionAvailableToRedeem`, two events and a division site),
# `feeExtractionPoints` and `economicParams.feeRates` both came out `[]` — which
# removes the fee-accounting bug class from the audit's attention and reads as
# "no fees" rather than "this vocabulary was not in the list".
#
# The fix is not another alternative per protocol: it is to match the SHAPE.
# `\w*[Ff]ee` and `\w*[Cc]ommission` with a suffix tail catch `validatorFee`,
# `commissionRate` and the next protocol's spelling without an edit. The
# explicit roots stay for the bare `fee` / `fees` forms the suffix arms cannot
# reach. (#3632)
FEE_PATTERN = re.compile(
    r"\b(fees?|[a-z]\w*[Ff]ees?\w*|[Ff]ees?[A-Z]\w*"
    r"|commissions?\w*|[a-z]\w*[Cc]ommissions?\w*)\b",
    re.MULTILINE,
)

# Bound extraction: the CAP and THRESHOLD families.
#
# `economicParams.caps` and `.thresholds` were declared, never appended to, and
# returned `[]` on every run — while `render.py` published both as report
# sections. A reader saw a "Caps" heading with nothing under it and concluded
# the protocol declares none, on a contract whose `maxCapMultiplier` bound is
# load-bearing enough to be an `onlyOwner` action with its own event. (#3627)
#
# Morphological, not a closed identifier list. A list of known names is what
# makes a scanner blind to the next protocol's vocabulary (#3632 is that same
# defect one field over), so these match the SHAPE of a bound name: a `min`/
# `max` prefix (camelCase, snake_case or SCREAMING_SNAKE) or a bound noun
# anywhere in the name. Anchored to a numeric DECLARATION so a local, a
# parameter or a passing mention in prose cannot contribute.
_BOUND_DECL_RE = re.compile(
    r"(?:^|(?<=[;{}]))\s*\b(?:u?int\d*)\s+"
    r"(?:(?:public|private|internal|constant|immutable|override|transient)\s+)*"
    r"(\w+)\s*(?:=[^;]*)?;",
    re.MULTILINE,
)

#: An upper bound. `maxX` / `MAX_X` / `xCap` / `xCeiling` / `xLimit` / `xQuota`.
CAP_NAME_PATTERN = re.compile(
    r"^(?:max|MAX_|upper|UPPER_)"
    r"|(?:^|[a-z0-9_])(?:[Cc]ap|CAP|[Cc]eiling|CEILING|[Ll]imit|LIMIT"
    r"|[Qq]uota|QUOTA|[Mm]aximum|MAXIMUM)(?:$|[A-Z_0-9])",
)

#: A lower bound. `minX` / `MIN_X` / `xFloor` / `xThreshold` / `xRequired`.
THRESHOLD_NAME_PATTERN = re.compile(
    r"^(?:min|MIN_|lower|LOWER_)"
    r"|(?:^|[a-z0-9_])(?:[Ff]loor|FLOOR|[Tt]hreshold|THRESHOLD|[Mm]inimum|MINIMUM"
    r"|[Rr]equired|REQUIRED|[Rr]equirement|REQUIREMENT)(?:$|[A-Z_0-9])",
)


def bound_params(text: str) -> tuple[list[str], list[str]]:
    """``(caps, thresholds)`` declared as numeric state variables in *text*. Pure.

    A name matching both families (there is no such spelling in practice, but
    ``maxMinStake`` would) is counted as a cap only, so the two lists stay
    disjoint and a reader can add them without double-counting.
    """
    caps: list[str] = []
    thresholds: list[str] = []
    for m in _BOUND_DECL_RE.finditer(blank_member_bodies(strip_noncode(text))):
        name = m.group(1)
        if CAP_NAME_PATTERN.search(name):
            if name not in caps:
                caps.append(name)
        elif THRESHOLD_NAME_PATTERN.search(name) and name not in thresholds:
            thresholds.append(name)
    return caps, thresholds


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

# 6.7 Pausable tokens: protocol interacts with pausable token interface
PAUSABLE_TOKEN_PATTERN = re.compile(
    r"\b(paused|whenNotPaused|Pausable|_pause|_unpause|isPaused)\b",
    re.MULTILINE,
)
TRANSFER_TRY_CATCH_PATTERN = re.compile(
    r"try\s+.*\.(transfer|safeTransfer|transferFrom)"
    r"|try\s+IERC20",
    re.IGNORECASE,
)

# 6.8 Blocklist tokens: USDC/USDT blocklist interaction
BLOCKLIST_PATTERN = re.compile(
    r"\b(blocklist|blacklist|isBlocked|isBlacklisted|notBlacklisted"
    r"|denylist|isDenylisted|isFrozen)\b",
    re.IGNORECASE,
)

# 6.9 Upgradeable tokens: token behind proxy
UPGRADEABLE_TOKEN_PATTERN = re.compile(
    r"\b(TransparentUpgradeableProxy|UUPSUpgradeable|ERC1967Proxy"
    r"|implementation\(\)|upgradeTo|upgradeToAndCall)\b",
    re.MULTILINE,
)
IMMUTABLE_TOKEN_ADDR_PATTERN = re.compile(
    r"\bimmutable\b.*\b(token|asset|underlying|USDC|USDT|DAI)\b"
    r"|\b(token|asset|underlying|USDC|USDT|DAI)\b.*\bimmutable\b",
    re.IGNORECASE,
)

# 6.10 Multiple entry-point tokens: dual address or legacy proxy tokens.
# The bare `target` alternative is gone: it is one of the commonest identifiers
# in Solidity (`function execute(address target, bytes calldata data)`), so any
# timelock/executor that also moved tokens — or any comment containing the word
# — got a fabricated Sai/Synthetix-style dual-address warning in
# tokenSurface.multiEntryPointRisks. The camelCase arm is scoped `(?-i:…)`
# because the enclosing re.IGNORECASE neutralised the `[A-Z]` it was written
# for, letting plain lowercase prose match too. (#3204)
MULTI_ENTRY_POINT_PATTERN = re.compile(
    r"\b(legacyToken|proxyToken|secondaryAddress)\b"
    r"|\baddress\s+.*(?-i:token[A-Z]).*address\s+.*(?-i:token[A-Z])",
    re.IGNORECASE,
)

# 6.11 Flash-mintable tokens: ERC-3156 or flashMint
FLASH_MINT_PATTERN = re.compile(
    r"\b(flashMint|ERC3156FlashLender|flashLoanProvider|maxFlashLoan"
    r"|flashFee|IERC3156)\b",
    re.MULTILINE,
)
TOTAL_SUPPLY_INVARIANT_PATTERN = re.compile(
    r"require\s*\([^)]*totalSupply"
    r"|assert\s*\([^)]*totalSupply"
    r"|totalSupply\s*[<>=!]+",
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

# 5.4 Useless deadline: deadline *set to* block.timestamp or type(uint256).max
# (zero slack), or block.timestamp passed as the deadline arg of a swap call.
# NOTE: no bare `deadline.*block.timestamp` arm — that matched valid expiry
# enforcement like `require(deadline >= block.timestamp)`. (#949)
# The third arm is anchored to a swap/router call name and cannot cross a
# statement or block boundary (`[^;{}]*`): unanchored, it matched the last
# argument of *any* call or event, so the ubiquitous
# `emit Deposited(msg.sender, amount, block.timestamp);` became an MEV/timing
# finding and filled the 20-entry uselessDeadlines cap. (#2968)
USELESS_DEADLINE_PATTERN = re.compile(
    r"deadline\s*[:=]\s*block\.timestamp(?!\s*[+\-*/])"
    r"|deadline\s*[:=]\s*type\s*\(\s*uint256\s*\)\s*\.max"
    r"|(?:swap\w*|addLiquidity\w*|removeLiquidity\w*|exactInput\w*|exactOutput\w*)"
    r"\s*\([^;{}]*,\s*block\.timestamp\s*[,)]",
    re.IGNORECASE,
)

# 5.6 Block stuffing: time-sensitive operations with hard block/timestamp deadlines.
# The `require(...)` arm used to end in `\b` right after a *single* operator
# character, so it demanded a word char immediately after `<`/`>`/`=`: the normal
# spellings `require(block.timestamp <= x)` and `require(block.number < y)` both
# missed it (only the unusual `require(block.timestamp <x)` matched), leaving the
# hard-deadline check invisible to the block-stuffing lane. Spell the comparison
# operators out instead. (#3206)
BLOCK_SENSITIVE_TIMING_PATTERN = re.compile(
    r"\b(auctionEnd|auctionDeadline|endBlock|expiryBlock|windowEnd"
    r"|biddingEnd|revealEnd|vestingEnd|lockEnd|maturity"
    r"|block\.number\s*[<>=]+.*deadline"
    r"|block\.timestamp\s*[<>=]+.*(?:end|expir|deadline))"
    r"|\brequire\s*\([^)]*block\.(?:number|timestamp)\s*(?:<=|>=|==|<|>)",
    re.IGNORECASE,
)
GRACE_PERIOD_PATTERN = re.compile(
    r"gracePeriod|GRACE_PERIOD|extensionPeriod|EXTENSION"
    r"|extendAuction|extendDeadline|bufferTime|BUFFER",
    re.IGNORECASE,
)

# Rounding: division operations (potential rounding)
ROUNDING_DIV_PATTERN = re.compile(
    r"(\w+)\s*/\s*(\w+)|mulDiv\w*|FullMath|Math\.ceil|Math\.floor"
    r"|roundUp|roundDown|divUp|divDown|ceilDiv|mulDivRoundingUp",
    re.MULTILINE,
)

# A rounding site that names an explicit rounding helper carries far more signal
# than a bare `a / b`; used to order `sensitivePaths` so the 20-entry cap can no
# longer evict the named helpers behind incidental divisions. (#2971)
ROUNDING_HELPER_PATTERN = re.compile(
    r"mulDiv\w*|FullMath|Math\.ceil|Math\.floor"
    r"|roundUp|roundDown|divUp|divDown|ceilDiv",
)

# Unsafe casting: raw narrowing casts without SafeCast
UNSAFE_CAST_PATTERN = re.compile(
    r"\b(uint(?:8|16|32|64|96|128|160|224)|int(?:8|16|32|64|96|128))\s*\(",
    re.MULTILINE,
)

SAFE_CAST_PATTERN = re.compile(
    r"\bSafeCast\b|\btoUint\d+\b|\btoInt\d+\b",
    re.MULTILINE,
)

# Phantom overflow: a * b / c without mulDiv in unchecked or plain context
PHANTOM_OVERFLOW_PATTERN = re.compile(
    r"\b(\w+)\s*\*\s*(\w+)\s*/\s*(\w+)",
    re.MULTILINE,
)

# Division-by-zero risk: division by a state variable that can be zero.
#
# The old pattern demanded a BARE identifier from an eleven-name list, with only
# whitespace between the `/` and the name. A share-accounting staking contract
# defeated it three separate ways and reported `divisionZeroRisks: []`:
#
#   `/ v.totalShares`              member access — `v` follows the slash
#   `/uint256(totalGlobalShares)`  cast-wrapped — `uint256` follows the slash
#   `/totalGlobalShares`           the `total\w+` family, spelled differently
#
# So: an optional numeric cast, an optional `receiver.` qualifier, and the
# `total\w+` family instead of eleven fixed spellings of it. The name filter is
# still a precision filter — a denominator that is any state variable is the
# general case, and matching that would be noise — but it now filters on the
# shape of the name rather than on a closed list. (#3632)
DIVISION_ZERO_RISK_PATTERN = re.compile(
    r"/\s*(?:u?int\d*\s*\(\s*)?(?:\w+\s*\.\s*)?"
    r"(total\w+|supply|length|count|num\w+|\w*[Ss]hares|\w*[Ss]upply"
    r"|\w*[Ww]eight|\w*[Ll]iquidity|divisor|denominator)\b",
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

# 4.4 Multi-oracle: contracts importing 2+ aggregator feed variables
AGGREGATOR_DECL_PATTERN = re.compile(
    r"\bAggregatorV[23](?:V3)?Interface\b",
)
DEVIATION_CHECK_PATTERN = re.compile(
    r"deviation|MAX_DEVIATION|PRICE_DIFF|priceDiff|priceDeviation"
    r"|maxPriceSpread|oracleSpread|comparePrices",
    re.IGNORECASE,
)

# 4.5 Oracle decimal mismatch: latestRoundData() + hardcoded 1e8/1e18 without decimals()
LATEST_ROUND_DATA_PATTERN = re.compile(r"latestRoundData\s*\(")
HARDCODED_DECIMAL_PATTERN = re.compile(
    r"\b1e8\b|\b1e18\b|\b10\s*\*\*\s*8\b|\b10\s*\*\*\s*18\b",
)
DECIMALS_CALL_PATTERN = re.compile(r"\.decimals\s*\(")

# 4.6 TWAP: Uniswap V3 observe/consult with short window
TWAP_CALL_PATTERN = re.compile(
    r"\.(observe|consult)\s*\(",
)
TWAP_SHORT_WINDOW_PATTERN = re.compile(
    r"(observe|consult)\s*\([^)]*\b(\d+)\b",
)

# 4.7 Round completeness: latestRoundData without answeredInRound >= roundId
ANSWERED_IN_ROUND_CHECK_PATTERN = re.compile(
    r"answeredInRound\s*(>=|>|==)\s*roundId"
    r"|roundId\s*(<=|<|==)\s*answeredInRound",
)

# 4.8 Oracle Staleness
ORACLE_STALENESS_PATTERN = re.compile(
    r"block\.timestamp\s*-\s*(updatedAt|time|updated_at)\s*(<=|<|>|>=)\s*[A-Za-z0-9_]+"
    r"|[A-Za-z0-9_]+\s*(<=|<|>|>=)\s*block\.timestamp\s*-\s*(updatedAt|time|updated_at)",
    re.IGNORECASE,
)

# 4.9 Oracle Zero Price
ORACLE_ZERO_PRICE_PATTERN = re.compile(
    r"(answer|price|currentPrice|latestAnswer)\s*(>|>=)\s*0"
    r"|0\s*(<|<=)\s*(answer|price|currentPrice|latestAnswer)",
    re.IGNORECASE,
)

# 4.10 L2 Sequencer Grace Period
L2_SEQUENCER_GRACE_PATTERN = re.compile(
    r"block\.timestamp\s*-\s*(startedAt|time|started_at)\s*(<=|<|>|>=)\s*(gracePeriod|[A-Za-z0-9_]*GRACE[A-Za-z0-9_]*)",
    re.IGNORECASE,
)

# 4.11 Oracle Try/Catch Fallback
ORACLE_TRY_CATCH_PATTERN = re.compile(
    r"try\s+[a-zA-Z0-9_.]+\.latestRoundData\s*\(",
)

# Chainlink latestRoundData() returns
# (roundId, answer, startedAt, updatedAt, answeredInRound). Capture the tuple so
# staleness/zero-price checks can be bound to the *actual* destructured names
# (which are often renamed, e.g. `assetPrice` / `lastUpdate`) rather than
# requiring the literals answer/updatedAt/price. (#948)
# The optional non-capturing ``(...)`` mirrors the _EXT_CALL_PATTERN fix: a
# receiver ending in ``)`` — i.e. the dominant Chainlink idiom
# ``AggregatorV3Interface(oracle).latestRoundData()`` — never matched, so the
# renamed-variable binding never engaged for it and a feed with a correct
# ``require(block.timestamp - lastUpdate <= MAX_AGE)`` was still reported under
# oracleRisks.timeStalenessGaps / unvalidatedZeroPrice. (#3203)
_LATEST_ROUND_DESTRUCTURE_RE = re.compile(
    r"\(\s*([^()]*?)\)\s*=\s*[\w.]+(?:\s*\((?:[^()]|\([^()]*\))*\))?"
    r"\.latestRoundData\s*\(\s*\)",
)


def _latest_round_data_vars(text: str) -> tuple[set[str], set[str]]:
    """Return (price_vars, updated_at_vars) destructured from latestRoundData().

    Slot 1 of the Chainlink tuple is the answer/price and slot 3 is updatedAt;
    empty slots (bare commas) are skipped, and any leading type is dropped so
    ``int256 assetPrice`` yields ``assetPrice``.
    """
    price_vars: set[str] = set()
    updated_vars: set[str] = set()
    for m in _LATEST_ROUND_DESTRUCTURE_RE.finditer(text):
        names = [
            (p.split()[-1] if p.split() else "")
            for p in m.group(1).split(",")
        ]
        if len(names) >= 4:
            if names[1]:
                price_vars.add(names[1])
            if names[3]:
                updated_vars.add(names[3])
    return price_vars, updated_vars


def _staleness_checked_for_vars(text: str, updated_vars: set[str]) -> bool:
    """A destructured updatedAt var used in a block.timestamp freshness compare."""
    for v in updated_vars:
        ev = re.escape(v)
        if re.search(
            rf"block\.timestamp\s*-\s*{ev}\b"
            rf"|\b{ev}\s*(?:<=|<|>|>=)\s*block\.timestamp"
            rf"|block\.timestamp\s*-\s*[\w.]+\s*(?:<=|<|>|>=)\s*\b{ev}\b",
            text,
        ):
            return True
    return False


def _zero_price_checked_for_vars(text: str, price_vars: set[str]) -> bool:
    """A destructured price/answer var compared against zero."""
    for v in price_vars:
        ev = re.escape(v)
        if re.search(
            rf"\b{ev}\s*(?:>|>=|!=)\s*0\b"
            rf"|\b0\s*(?:<|<=|!=)\s*{ev}\b",
            text,
        ):
            return True
    return False

# Force-sent ETH: address(this).balance used in accounting
SELF_BALANCE_ETH_PATTERN = re.compile(
    r"address\s*\(\s*this\s*\)\s*\.balance", re.MULTILINE
)

# receive() / fallback() presence
RECEIVE_FALLBACK_PATTERN = re.compile(
    r"\b(receive|fallback)\s*\(\s*\)\s*(external|public)", re.MULTILINE
)


# ── F5: Signature / Permit / Intent semantic patterns ──────────────────────

# 7.1 ecrecover / ECDSA.recover — raw signature verification
ECRECOVER_PATTERN = re.compile(
    r"\becrecover\s*\("
    r"|\bECDSA\.recover\s*\("
    r"|\bECDSA\.tryRecover\s*\("
    r"|\bSignatureChecker\.isValidSignatureNow\s*\(",
    re.MULTILINE,
)

# Raw builtin ecrecover only — this is the one that needs a caller-supplied
# malleability / s-range guard.
RAW_ECRECOVER_PATTERN = re.compile(r"\becrecover\s*\(", re.MULTILINE)

# OpenZeppelin's ECDSA library / SignatureChecker enforce the s-range and v
# malleability guard internally, so these are the *recommended-safe* API — they
# must not be reported as the malleability vulnerability. (#905)
OZ_ECDSA_PATTERN = re.compile(
    r"\bECDSA\.(?:recover|tryRecover)\s*\("
    r"|\bSignatureChecker\.isValidSignatureNow\s*\(",
    re.MULTILINE,
)

# 7.2 ERC-1271: isValidSignature — contract wallet signature support
ERC1271_PATTERN = re.compile(
    r"\bisValidSignature\s*\("
    r"|\bIERC1271\b"
    r"|\bERC1271\b"
    r"|\b0x1626ba7e\b",   # ERC-1271 magic value
    re.MULTILINE,
)

# 7.3 Permit: EIP-2612 permit + Dai-style permit
PERMIT_PATTERN = re.compile(
    r"\bpermit\s*\(\s*address"
    r"|\bIERC20Permit\b"
    r"|\bERC20Permit\b"
    r"|\bDAI.*permit\b"
    r"|\bnonces\s*\(\s*"
    r"|\b_useNonce\s*\(",
    re.MULTILINE,
)

# 7.3a Permit *implementation* — the contract itself owns the nonce/deadline.
# For EIP-2612 the nonce lives in the token, so a router that merely forwards
# `IERC20Permit(token).permit(...)` can never satisfy a local nonce-increment
# check; scoring every permit hit against it produced two HIGH false positives
# ("permit without nonce increment" + "signature use without nonce or replay
# context") on the commonest permit integration there is. (#2684)
PERMIT_IMPL_PATTERN = re.compile(
    r"\bfunction\s+permit\s*\(",
    re.MULTILINE,
)

# 7.4 Signature malleability guards — s-value checks
SIG_MALLEABILITY_PATTERN = re.compile(
    r"0x7FFFFFFF"    # upper-half s-value boundary
    r"|\bs\s*>\s*0x"
    r"|\bs\s*<=?\s*0x7"
    r"|\bv\s*==\s*27\b"
    r"|\bv\s*==\s*28\b"
    r"|\b_throwError\s*\("   # OZ ECDSA internal error handling
    r"|\brecoverError\b",
    re.IGNORECASE,
)

# 7.5 EIP-712 domain separator
DOMAIN_SEPARATOR_PATTERN = re.compile(
    r"\bDOMAIN_SEPARATOR\b"
    r"|\b_domainSeparatorV4\s*\("
    r"|\bEIP712\b"
    r"|\b_buildDomainSeparator\s*\("
    r"|\bkeccak256\s*\([^)]*EIP712Domain",
    re.MULTILINE,
)

# 7.5a Domain separator cached in constructor (immutable → not fork-safe).
# The `immutable` arm is bound to a *single declaration* of a DOMAIN_SEPARATOR
# variable. It used to be `immutable\s+.*DOMAIN_SEPARATOR` under re.DOTALL, so
# `.*` spanned newlines and linked any unrelated `immutable` field to a
# `DOMAIN_SEPARATOR` token dozens of lines later — e.g. a router with
# `address public immutable asset;` that merely reads
# `IERC20Permit(token).DOMAIN_SEPARATOR()` was reported as caching one. (#2974)
DOMAIN_SEP_CACHED_PATTERN = re.compile(
    r"(?:constructor|initialize)\s*\([^)]*\)\s*[^}]*DOMAIN_SEPARATOR\s*="
    r"|immutable\s+(?:public\s+|private\s+|internal\s+)*\w*DOMAIN_SEPARATOR\w*"
    r"\s*[;=]",
)

# 7.5b Dynamic domain separator (fork-safe)
DOMAIN_SEP_DYNAMIC_PATTERN = re.compile(
    r"function\s+DOMAIN_SEPARATOR\s*\("
    r"|block\.chainid\s*!=\s*_CACHED_CHAIN_ID"
    r"|_domainSeparatorV4\s*\(",
    re.MULTILINE,
)

# 7.6 Nonce management — nonce incremented after signature use
NONCE_INCREMENT_PATTERN = re.compile(
    r"nonces?\s*\[[^\]]+\]\s*\+\+|"
    r"nonces?\s*\[[^\]]+\]\s*\+=\s*1|"
    r"_useNonce\s*\(|"
    r"_nonces\s*\[[^\]]+\]\s*\+\+",
    re.MULTILINE,
)

# 7.7 Signature deadline / expiry enforcement
SIG_DEADLINE_PATTERN = re.compile(
    r"\brequire\s*\([^)]*deadline\s*[><=!]+"
    r"|\brequire\s*\([^)]*expir\w*\s*[><=!]+"
    r"|\bif\s*\([^)]*deadline\s*<\s*block\.timestamp"
    r"|\bif\s*\([^)]*block\.timestamp\s*>\s*deadline"
    r"|\bSignatureExpired\b"
    r"|\bExpiredSignature\b",
    re.IGNORECASE,
)

# 7.8 Replay protection: msg.sender or address(this) in signed hash
REPLAY_PROTECTION_PATTERN = re.compile(
    r"abi\.encode(?:Packed)?\s*\([^)]*(?:msg\.sender|address\s*\(\s*this\s*\)|block\.chainid|nonce)",
    re.MULTILINE,
)


# ── F1: Return-value assumption patterns ────────────────────────────────────

# External call sites whose return value matters for composability.
# We scan line-by-line looking for these call patterns & classify how the
# return value is consumed in the surrounding context.

# Pattern: object.method(args) — captures the receiver + method name.
# The optional non-capturing ``(...)`` after the leading identifier matches the
# dominant Solidity idiom ``Interface(addr).method(...)`` (and ``foo().bar()``);
# without it a cast/call receiver ending in ``)`` never matched, so the most
# common token-egress form ``IERC20(token).transfer(...)`` was silently skipped.
# That cast argument admits one level of nesting, because it is very often
# itself a call: a flat ``[^()]*`` cannot cross the parens of ``asset()``, so
# the ERC-4626 idiom ``IERC20(asset()).transfer(...)`` was still skipped, and
# ``IPool(factory.getPool(a,b)).swap(...)`` matched the *inner* ``factory.
# getPool(`` — attributing the flow to the wrong callee. The two capture
# patterns below move with it: they decide whether a call found here is
# already checked, and widening the finder alone would report a correctly
# written nested-cast call as an unchecked return. (#3701)
# Group indices are unchanged (1 = leading identifier, 2 = method).
_EXT_CALL_PATTERN = re.compile(
    r"(\b\w+)(?:\s*\((?:[^()]|\([^()]*\))*\))?\.(\w+)\s*\(", re.MULTILINE
)

# Methods whose return values are commonly discarded unsafely.
_RETURN_SENSITIVE_METHODS: frozenset[str] = frozenset({
    "transfer", "transferFrom", "approve",
    "send",
})

# Methods whose return value is consumed in arithmetic (manipulation-sensitive).
_MANIPULATION_SENSITIVE_METHODS: frozenset[str] = frozenset({
    "convertToAssets", "convertToShares", "previewDeposit", "previewMint",
    "previewWithdraw", "previewRedeem", "totalAssets",
    "getAmountOut", "getAmountsOut", "quote",
    "getReserves", "slot0", "observe",
    "latestAnswer", "latestRoundData",
    "pricePerShare", "exchangeRate", "exchangeRateCurrent",
    "balanceOf",
})

# SafeERC20 wrappers — these already handle return-value checking.
_SAFE_WRAPPER_PATTERN = re.compile(
    r"\bsafeTransfer\b|\bsafeTransferFrom\b|\bsafeApprove\b|\bforceApprove\b"
    r"|\bSafeERC20\b",
)

# Assignment: return value captured into a variable for arithmetic use.
_ARITHMETIC_USE_PATTERN = re.compile(
    r"(?:uint\d*|int\d*)\s+\w+\s*=|"
    r"\w+\s*=\s*\w+\.\w+\s*\(",
)

# Control-flow use: return value directly in an if/require/ternary.
_CONTROL_FLOW_PATTERN = re.compile(
    r"\bif\s*\(.*\.\w+\s*\(|"
    r"\brequire\s*\(.*\.\w+\s*\(|"
    r"\.\w+\s*\([^)]*\)\s*[?><!=]=?",
)

# A sensitive-method return counts as "checked" only when *bound* to the call:
# the call wrapped inline in require/if/assert on its own line, or its captured
# boolean checked shortly after — not merely because some unrelated require sits
# within a couple of lines. (#903)
_INLINE_RETURN_WRAP_PATTERN = re.compile(
    r"\b(?:require|assert)\s*\([^;]*\.\w+\s*\("
    r"|\bif\s*\(\s*!?[^;{]*\.\w+\s*\(",
)
# The optional non-capturing ``(...)`` mirrors the _EXT_CALL_PATTERN fix: without
# it the cast idiom ``bool ok = IERC20(token).transfer(...)`` never matched, so a
# correctly-checked transfer written the dominant way was reported as a discarded
# return while the bare-receiver spelling was suppressed. (#2921)
_RETURN_CAPTURE_PATTERN = re.compile(
    r"\b(?:bool\s+)?(\w+)\s*=\s*[\w.]+(?:\s*\((?:[^()]|\([^()]*\))*\))?\.\w+\s*\(",
)

# Native ETH send: `.transfer(` whose argument list holds no top-level comma.
# `address payable.transfer(amt)` returns nothing and reverts on failure, so it
# is not an ERC-20 bool return that could be silently dropped. (#2924)
_SINGLE_ARG_TRANSFER_PATTERN = re.compile(
    r"\.transfer\s*\(\s*(?:[^(),]|\([^()]*\))*\)",
)


def _return_is_checked(stripped: str, lines: list[str], i: int) -> bool:
    """True when a sensitive call's boolean return is actually bound to a check.

    Either the call is wrapped inline (``require(token.transfer(...))`` /
    ``if (!token.transfer(...))``), or its return is captured into a variable on
    the same line that is then asserted/branched-on within the next few lines.
    An unrelated ``require`` nearby does *not* count. (#903)
    """
    if _INLINE_RETURN_WRAP_PATTERN.search(stripped):
        return True
    cap = _RETURN_CAPTURE_PATTERN.search(stripped)
    if cap:
        var = re.escape(cap.group(1))
        lookahead = "\n".join(lines[i + 1:min(i + 4, len(lines))])
        if re.search(
            rf"\b(?:require|assert)\s*\([^;]*\b{var}\b"
            rf"|\bif\s*\(\s*!?\s*{var}\b"
            rf"|\brevert\b[^;]*\b{var}\b"
            rf"|\breturn\s+{var}\b",
            lookahead,
        ):
            return True
    return False


def _scan_return_value_assumptions(
    text: str, rel_path: str,
    inventory: dict[str, int] | None = None,
) -> list[ReturnValueAssumption]:
    """Scan source text for external call sites and classify return handling.

    *inventory* is an optional out-parameter counting what this scan WALKED. It
    classifies a return value only for a method in one of two closed lists:
    ``_RETURN_SENSITIVE_METHODS`` (the ERC-20 bool returns) and
    ``_MANIPULATION_SENSITIVE_METHODS`` (the oracle / AMM / ERC-4626 quotes). A
    codebase whose cross-contract calls are all named something else produces an
    empty result and an empty ``byHandling`` map, which reads as "this codebase
    makes no return-value assumptions" when it means "this codebase makes none
    of the two kinds I model". Counting the sites that fell outside the
    vocabulary is what lets the summary tell those apart. (#3727)
    """
    results: list[ReturnValueAssumption] = []
    lines = text.splitlines()

    for i, line in enumerate(lines):
        stripped = line.strip()
        # Skip comments, pragmas, imports
        if stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*"):
            continue
        if stripped.startswith("pragma ") or stripped.startswith("import "):
            continue

        for m in _EXT_CALL_PATTERN.finditer(stripped):
            receiver = m.group(1)
            method = m.group(2)

            # Skip self-calls (this, super) and type casts / constructors.
            # ``payable`` and ``address`` casts denote native-ETH sends
            # (``payable(x).transfer(amt)`` reverts on failure) — not an ERC-20
            # transfer whose bool return could be silently dropped — so exclude
            # them to avoid a false "return not checked" on the cast idiom.
            if receiver in ("this", "super", "abi", "type", "address",
                            "payable", "uint256", "uint128", "uint64", "bytes32",
                            "keccak256", "msg", "block", "tx"):
                continue
            # Skip common non-external patterns
            if method in ("push", "pop", "length", "encode", "decode",
                          "encodePacked", "encodeWithSelector",
                          "encodeWithSignature", "encodeCall",
                          "log", "emit"):
                continue

            if inventory is not None:
                inventory["callSitesConsidered"] = (
                    inventory.get("callSitesConsidered", 0) + 1
                )
                if (
                    method in _RETURN_SENSITIVE_METHODS
                    or method in _MANIPULATION_SENSITIVE_METHODS
                ):
                    inventory["callSitesInVocabulary"] = (
                        inventory.get("callSitesInVocabulary", 0) + 1
                    )
                else:
                    inventory["callSitesOutsideVocabulary"] = (
                        inventory.get("callSitesOutsideVocabulary", 0) + 1
                    )

            # ── Classify return handling ───────────────────────────────

            # 1. SafeERC20 wrapper in use — skip (already safe)
            if method in ("safeTransfer", "safeTransferFrom",
                          "safeApprove", "forceApprove"):
                continue

            # 1b. A one-argument `.transfer(` is a native-ETH send, whatever the
            # receiver is named — `recipient.transfer(amt)` on an
            # `address payable` reverts on failure and returns nothing, so
            # reporting "ERC-20 transfer return value not checked" on it is a
            # false positive. Only the cast spellings were excluded above. (#2924)
            if method == "transfer" and _SINGLE_ARG_TRANSFER_PATTERN.match(
                stripped, m.start(2) - 1,
            ):
                continue

            # 2. Check if return is discarded for sensitive methods
            if method in _RETURN_SENSITIVE_METHODS:
                # The return counts as checked only when bound to *this* call —
                # not because SafeERC20 appears elsewhere in the file (#902) or
                # an unrelated require sits within 2 lines (#903). A raw
                # transfer/transferFrom/approve that bypasses the SafeERC20
                # wrapper is exactly the bug this scan exists to catch.
                if _return_is_checked(stripped, lines, i):
                    continue  # bound check — fine
                # Capture the full call fragment (truncated)
                call_frag = stripped[:120]
                results.append(ReturnValueAssumption(
                    file=rel_path,
                    line=i + 1,
                    externalCall=call_frag,
                    returnHandling="discarded",
                    risk="high",
                    note=f"ERC-20 {method} return value not checked: "
                         f"silent failure with non-compliant tokens",
                ))
                continue

            # 3. Manipulation-sensitive methods (return used in arithmetic)
            if method in _MANIPULATION_SENSITIVE_METHODS:
                if _ARITHMETIC_USE_PATTERN.search(stripped):
                    call_frag = stripped[:120]
                    risk = "high" if method in (
                        "latestAnswer", "latestRoundData", "getReserves",
                        "slot0",
                    ) else "medium"
                    results.append(ReturnValueAssumption(
                        file=rel_path,
                        line=i + 1,
                        externalCall=call_frag,
                        returnHandling="arithmetic",
                        risk=risk,
                        note=f"Return value of {receiver}.{method}() used "
                             f"in arithmetic: manipulation-sensitive within "
                             f"same transaction",
                    ))
                elif _CONTROL_FLOW_PATTERN.search(stripped):
                    call_frag = stripped[:120]
                    results.append(ReturnValueAssumption(
                        file=rel_path,
                        line=i + 1,
                        externalCall=call_frag,
                        returnHandling="control-flow",
                        risk="medium",
                        note=f"Return value of {receiver}.{method}() used "
                             f"in control flow: externally influenceable",
                    ))

    return results


# ── F3: Token Integration Compatibility Matrix ─────────────────────────────

# Function declaration pattern — matches function name + qualifiers + opening brace
_FUNC_DECL_PATTERN = re.compile(
    r"\bfunction\s+(\w+)\s*\([^)]*\)\s+"
    r"[^{;]*\{",
)

# Value-moving function name set (aligned with VALUE_MOVE_PATTERN).
# Kept only as a *secondary* signal — see `_scan_token_compatibility`. As the
# sole selector it made the whole matrix vacuous on any protocol that does not
# name its functions after this list. (#3302)
_VALUE_MOVE_NAMES = {
    "deposit", "withdraw", "mint", "redeem", "swap", "borrow", "repay",
    "liquidate", "claim", "harvest", "report", "settle", "stake", "unstake",
    "wrap", "unwrap",
}

# Direct ERC20 movement on a token handle: `tok.transferFrom(...)`,
# `tok.safeTransfer(...)`, `IERC20(t).approve(...)`.
_ERC20_MOVE_PATTERN = re.compile(
    r"\.(transfer|transferFrom|safeTransfer|safeTransferFrom"
    r"|approve|safeApprove|forceApprove|increaseAllowance)\s*\(",
)
# Inbound pull specifically — the precondition for fee-on-transfer/rebasing to
# unback a ledger. `transferFrom(x, address(this), amt)` and helpers named for it.
_ERC20_PULL_PATTERN = re.compile(
    r"\.(transferFrom|safeTransferFrom)\s*\("
    r"|\b\w*[Tt]ransfer(?:From|In)\w*\s*\(",
)
# Native ETH movement.
_NATIVE_MOVE_PATTERN = re.compile(
    r"\.call\s*\{\s*value\s*:"
    r"|\.(send|transfer)\s*\(\s*\w[^;)]*\)\s*;"
    r"|payable\s*\([^)]*\)\s*\.\s*(send|transfer)\s*\(",
)
# A helper / library call whose *name* says it moves value:
# `LibAsset.transferAsset(...)`, `LibERC20.wrapCall(...)`, `_safeTransferOut(...)`,
# `TokenHandler.safeTransferIn(...)`. This is the indirection that makes a
# dimension `unknown` rather than clean.
_INDIRECT_MOVE_PATTERN = re.compile(
    r"\b((?:\w+\s*\.\s*)?_?\w*(?:[Tt]ransfer|[Aa]pprove|[Ss]weep|[Pp]ayout"
    r"|[Dd]isburse|[Rr]efund|[Ss]ettle)\w*)\s*\(",
)
# Names that contain "transfer"/"approve" but move no value. Without this,
# every `transferOwnership` call would enrol its function in the matrix.
_NOT_A_VALUE_MOVE = frozenset({
    "transferOwnership", "acceptOwnership", "_transferOwnership",
    "renounceOwnership", "_checkOwner",
})
# A name reached via `emit` is an event, not a call — matched against the few
# characters immediately preceding the candidate, not the whole prefix, so the
# scan stays linear in the body length.
_EMIT_PREFIX_PATTERN = re.compile(r"\bemit\s+$")


@dataclass(frozen=True, slots=True)
class _ValueMovement:
    """What kind of value movement a function body performs. (#3302)

    ``direct_erc20`` / ``native`` are movements this pass can read; ``indirect``
    names helper calls that move the value somewhere it cannot. That split is
    what separates an *unsafe* verdict (the hazard is here and unhandled) from an
    *unknown* one (the hazard is behind a library call).
    """

    direct_erc20: bool = False
    native: bool = False
    pulls_in: bool = False
    sends_out: bool = False
    indirect: tuple[str, ...] = ()

    @property
    def any(self) -> bool:
        return self.direct_erc20 or self.native or bool(self.indirect)


def _value_movement(body: str) -> _ValueMovement:
    """Classify the value movement in one function body. Pure. (#3302)"""
    direct = bool(_ERC20_MOVE_PATTERN.search(body))
    native = bool(_NATIVE_MOVE_PATTERN.search(body))
    pulls = bool(_ERC20_PULL_PATTERN.search(body))

    indirect: list[str] = []
    for m in _INDIRECT_MOVE_PATTERN.finditer(body):
        name = re.sub(r"\s+", "", m.group(1))
        bare = name.rsplit(".", 1)[-1]
        if bare in _NOT_A_VALUE_MOVE:
            continue
        # `emit OwnershipTransferred(...)` / `emit Transfer(...)` is a log, not a
        # movement — and every value-moving function emits one, so counting it
        # would make the "moves value" predicate true for anything that logs.
        if _EMIT_PREFIX_PATTERN.search(body[max(0, m.start() - 12):m.start()]):
            continue
        # A bare `.transfer(`/`.approve(` hit is already counted as direct; only
        # record calls that are genuinely a helper, i.e. carry extra name.
        if bare in {
            "transfer", "transferFrom", "safeTransfer", "safeTransferFrom",
            "approve", "safeApprove", "forceApprove",
        }:
            continue
        if name not in indirect:
            indirect.append(name)

    # `sends_out` = value leaves the contract. A raw `.transfer(`/`.safeTransfer(`
    # (2-arg, recipient-first) or a native send; a pull alone does not.
    sends_out = native or bool(
        re.search(r"\.(transfer|safeTransfer)\s*\(", body)
    )
    return _ValueMovement(
        direct_erc20=direct,
        native=native,
        pulls_in=pulls,
        sends_out=sends_out,
        indirect=tuple(indirect[:8]),
    )


def _check(status: str, pattern: str) -> TokenCompatibilityCheck:
    """Build a check verdict. ``safe`` means *affirmatively safe* only. (#3302)"""
    return TokenCompatibilityCheck(
        safe=status == "safe", pattern=pattern, status=status,
    )


def _indirect_note(indirect: tuple[str, ...]) -> str:
    """Why a dimension came back ``unknown``: name the calls that hid it."""
    if not indirect:
        return "value moves through an indirection this pass cannot follow"
    return "decided inside: " + ", ".join(indirect[:3])

# ERC-777 / reentrancy guard patterns
_NONREENTRANT_PATTERN = re.compile(
    r"\bnonReentrant\b|\bReentrancyGuard\b|\b_status\s*!=\s*_ENTERED\b"
    r"|\block_\b",
    re.IGNORECASE,
)

# Wrapping to non-rebasing token pattern
_WRAP_NON_REBASING_PATTERN = re.compile(
    r"\bwstETH\b|\bwrap\s*\(|\bunwrap\s*\("
    r"|\bstaticToDynamic\b|\bgetSharesByPooledEth\b",
    re.IGNORECASE,
)


def _blank_comments(text: str) -> str:
    """Blank out comments, preserving every newline and character offset.

    Deleting a ``/* … */`` block collapses the newlines inside it, so every
    subsequent ``line = i + 1`` in the approval-exposure / Permit2 /
    signature-semantics scans pointed at the wrong source line — a finding on
    real line 11 was reported at line 7 after a 5-line NatSpec header, and every
    real Solidity file has NatSpec. Replacing the comment body with spaces keeps
    the line indices (and the brace offsets used by ``_extract_brace_block``)
    aligned with the original file. (#2927)
    """
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    blanked = re.sub(r"/\*.*?\*/", _blank, text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", _blank, blanked)


def _line_offsets(text: str) -> list[int]:
    """Character offset of the first character of each line of *text*.

    ``_blank_comments`` preserves offsets exactly for this reason, so a
    line-indexed scan can hand a real character position to an offset-indexed
    helper without re-splitting. (#3501)
    """
    offsets = [0]
    for line in text.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    return offsets


def _extract_brace_block(text: str, start: int) -> str:
    """Extract substring between braces starting at *start* (the ``{``)."""
    depth = 0
    i = start
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : i]
        i += 1
    return text[start + 1 :]


def _scan_token_compatibility(
    text: str, rel_path: str,
) -> list[TokenCompatibilityEntry]:
    """Scan source for value-moving functions and check 7 token behaviours.

    Function selection is **behavioural**, not a name allowlist. It used to be
    ``func_name in _VALUE_MOVE_NAMES`` — sixteen hard-coded names — which is why
    Connext NXTP, a contract whose entire purpose is custodying arbitrary ERC20s,
    reported ``functionsAnalysed: 0``: its value-moving functions are called
    ``addLiquidity`` / ``prepare`` / ``fulfill`` / ``cancel``, and every unsafe
    count was therefore zero *by construction* while two real token-compatibility
    bugs sat in those functions. Zero functions analysed reads downstream as "no
    token-compatibility risk"; it means "nothing was examined". (#3302)

    A function now enters the matrix when its body actually moves value — an
    ERC20 call, a helper/library call whose name says transfer/approve/send, or a
    native-ETH send — with the old name set kept as a secondary signal so a
    ``deposit`` that delegates everything is still surfaced (as ``unknown``,
    not as clean).

    Each dimension returns a four-state verdict rather than a bool: ``safe``,
    ``unsafe``, ``notApplicable`` (the hazard's precondition is absent here) and
    ``unknown`` (the value leaves through an indirection this source-level pass
    cannot follow). The old code had no way to say either of the last two, so a
    function with no inbound pull scored "fee-on-transfer safe" and one that
    moved everything through ``LibAsset.transferAsset`` scored safe on every
    dimension.
    """
    entries: list[TokenCompatibilityEntry] = []
    # Blank (not delete) comments to avoid false positives — see #2927.
    cleaned = _blank_comments(text)

    for m in _FUNC_DECL_PATTERN.finditer(cleaned):
        func_name = m.group(1)

        # Extract function body
        brace_pos = m.end() - 1
        body = _extract_brace_block(cleaned, brace_pos)
        if not body:
            continue

        moves = _value_movement(body)
        by_name = (
            func_name in _VALUE_MOVE_NAMES or func_name.startswith("flash")
        )
        if not moves.any and not by_name:
            continue

        # Include qualifiers line for modifier detection
        qualifiers_text = m.group(0)
        # Value that leaves through a helper is value this pass cannot follow:
        # the checks below read *this* body, so they can only report `unknown`
        # for the dimensions the indirection hides.
        opaque = bool(moves.indirect) and not moves.direct_erc20

        # ── 1. feeOnTransfer ──────────────────────────────────────────
        # Precondition: the function pulls tokens IN (transferFrom / a helper
        # that does). Without an inbound pull there is no ledger to unback, so
        # the dimension is not applicable rather than "safe" — the distinction
        # the old boolean could not draw.
        fee_measured = bool(FEE_ON_TRANSFER_PATTERN.search(body)) or bool(
            re.search(r"\bbalanceBefore\b", body)
            and re.search(r"\bbalanceAfter\b", body)
        )
        fee_pattern = ""
        if fee_measured:
            fm = FEE_ON_TRANSFER_PATTERN.search(body)
            fee_pattern = fm.group(0)[:80] if fm else "balanceBefore/balanceAfter"
        if fee_measured:
            fee_status = "safe"
        elif moves.pulls_in:
            # Credits the nominal amount with no balance delta — exactly the
            # Connext M-01 shape (`addLiquidity` / sending-side `prepare`).
            fee_status = "unsafe"
        elif opaque:
            fee_status = "unknown"
            fee_pattern = _indirect_note(moves.indirect)
        else:
            fee_status = "notApplicable"

        # ── 2. rebasing ───────────────────────────────────────────────
        rebasing_handled = bool(
            _WRAP_NON_REBASING_PATTERN.search(body)
            or (REBASING_PATTERN.search(body)
                and re.search(r"\bscaledBalance\b|\bshares\b", body, re.IGNORECASE))
        )
        rebasing_pattern = ""
        if rebasing_handled:
            rm = _WRAP_NON_REBASING_PATTERN.search(body) or REBASING_PATTERN.search(body)
            rebasing_pattern = rm.group(0)[:80] if rm else ""
            rebasing_status = "safe"
        elif moves.pulls_in or moves.sends_out:
            rebasing_status = "unsafe"
        elif opaque:
            rebasing_status = "unknown"
            rebasing_pattern = _indirect_note(moves.indirect)
        else:
            rebasing_status = "notApplicable"

        # ── 3. erc777Callback (reentrancy guard) ─────────────────────
        # A guard is decidable from this body + its modifiers either way, so
        # this dimension is never `unknown`: the hazard is that the token hands
        # control to a receiver during any movement.
        em = _NONREENTRANT_PATTERN.search(qualifiers_text + " " + body)
        erc777_pattern = em.group(0)[:80] if em else ""
        if em:
            erc777_status = "safe"
        elif moves.any:
            erc777_status = "unsafe"
        else:
            erc777_status = "notApplicable"

        # ── 4. zeroDecimals (no hardcoded decimals) ──────────────────
        has_hardcoded = bool(HARDCODED_DECIMAL_PATTERN.search(body))
        has_decimals_call = bool(DECIMALS_CALL_PATTERN.search(body))
        zero_pattern = ""
        if has_decimals_call:
            zero_pattern = ".decimals()"
            zero_status = "safe"
        elif has_hardcoded:
            hm = HARDCODED_DECIMAL_PATTERN.search(body)
            zero_pattern = f"hardcoded: {hm.group(0)}" if hm else ""
            zero_status = "unsafe"
        else:
            # No decimal scaling in this function at all — the dimension does
            # not apply, which is not the same claim as "handles 0-decimals".
            zero_status = "notApplicable"

        # ── 5. noReturnTransfer (SafeERC20 usage) ────────────────────
        # A raw call decides the dimension even when a SafeERC20 wrapper is also
        # present: the wrapper protects the branch it is in, not the sibling
        # branch that drops the bool. Checking the wrapper first let the safe arm
        # of a two-way `useTransfer` branch mask the unsafe one. (#3707)
        raw_m = _RAW_TOKEN_TRANSFER_PATTERN.search(body)
        has_safe_wrapper = bool(_SAFE_WRAPPER_PATTERN.search(body))
        no_return_pattern = ""
        if raw_m:
            no_return_status = "unsafe"
            no_return_pattern = (
                f"raw: {raw_m.group(0)}"[:80] if not has_safe_wrapper
                else f"mixed: raw {raw_m.group(0).strip()} and a safe wrapper"[:80]
            )
        elif has_safe_wrapper:
            sm = _SAFE_WRAPPER_PATTERN.search(body)
            no_return_pattern = sm.group(0)[:80] if sm else ""
            no_return_status = "safe"
        elif opaque:
            # The Connext M-03 shape: the transfer happens inside a hand-rolled
            # wrapper (`LibERC20.wrapCall`), so whether the return value is
            # honoured is decided there, not here.
            no_return_status = "unknown"
            no_return_pattern = _indirect_note(moves.indirect)
        else:
            no_return_status = "notApplicable"

        # ── 6. pausable-token safety ─────────────────────────────────
        # A protocol's *own* whenNotPaused modifier gates its own pause; it does
        # nothing to survive a *pausable token's* failed transfer (USDC/USDT
        # blocklist/pause). Only explicit failure handling (try/catch around the
        # transfer) makes the code safe against token-side pause griefing. (#906)
        has_try_catch = bool(TRANSFER_TRY_CATCH_PATTERN.search(body))
        pausable_pattern = "try-catch" if has_try_catch else ""
        if has_try_catch:
            pausable_status = "safe"
        elif moves.sends_out:
            pausable_status = "unsafe"
        elif opaque:
            pausable_status = "unknown"
            pausable_pattern = _indirect_note(moves.indirect)
        else:
            pausable_status = "notApplicable"

        # ── 7. blocklist (try-catch or alternative recipient) ────────
        has_blocklist_check = bool(BLOCKLIST_PATTERN.search(body))
        blocklist_pattern = ""
        if has_blocklist_check:
            bm = BLOCKLIST_PATTERN.search(body)
            blocklist_pattern = bm.group(0)[:80] if bm else ""
            blocklist_status = "safe"
        elif has_try_catch:
            blocklist_pattern = "try-catch"
            blocklist_status = "safe"
        elif moves.sends_out:
            blocklist_status = "unsafe"
        elif opaque:
            blocklist_status = "unknown"
            blocklist_pattern = _indirect_note(moves.indirect)
        else:
            blocklist_status = "notApplicable"

        entries.append(TokenCompatibilityEntry(
            function=func_name,
            file=rel_path,
            feeOnTransfer=_check(fee_status, fee_pattern),
            rebasing=_check(rebasing_status, rebasing_pattern),
            erc777Callback=_check(erc777_status, erc777_pattern),
            zeroDecimals=_check(zero_status, zero_pattern),
            noReturnTransfer=_check(no_return_status, no_return_pattern),
            pausable=_check(pausable_status, pausable_pattern),
            blocklist=_check(blocklist_status, blocklist_pattern),
            selectedBy="movesValue" if moves.any else "name",
            indirectCalls=list(moves.indirect),
        ))

    return entries


def _token_compatibility_key(
    entry: TokenCompatibilityEntry,
) -> tuple[str, ...]:
    """Dedup identity of one compatibility row: file, function *and* verdicts.

    Keying on ``(file, function)`` alone collapsed Solidity **overloads** —
    `_scan_token_compatibility` emits one entry per declaration, so an ERC-4626
    vault declaring both ``deposit(uint256,address)`` and ``deposit(uint256)``
    kept only the first. If the surviving overload used ``safeTransfer`` and the
    dropped one a raw ``transfer``, the artifact reported
    ``noReturnTransfer.safe = true`` for a file that contains an unsafe raw
    transfer — a missed finding rendered as a clean cell. Folding the seven
    verdicts into the key keeps genuinely different overloads while an identical
    row seen twice is still deduped. (#3205)
    """
    checks = (
        entry.feeOnTransfer, entry.rebasing, entry.erc777Callback,
        entry.zeroDecimals, entry.noReturnTransfer, entry.pausable,
        entry.blocklist,
    )
    # ``status``, not ``safe``: two overloads that differ only in *why* they are
    # not safe — one `unsafe`, one `unknown` — are different rows, and folding
    # them on the bool would drop the one that says "nobody examined this". (#3302)
    return (entry.file, entry.function) + tuple(
        f"{c.status}:{c.pattern}" for c in checks
    )


def _build_token_compatibility_matrix(
    results: list[_FileScanResult],
) -> list[TokenCompatibilityEntry]:
    """F3: Aggregate token-compatibility entries across all scanned files."""
    out: list[TokenCompatibilityEntry] = []
    seen: set[tuple[str, ...]] = set()
    for r in results:
        for entry in r.token_compatibility:
            key = _token_compatibility_key(entry)
            if key not in seen:
                seen.add(key)
                out.append(entry)
    return out[:200]  # cap to avoid noise


# ── F4: Approval Exposure Graph ────────────────────────────────────────────

# Matches: token.approve(spender, amount)  /  token.safeApprove(...)  etc.
# Uses a non-greedy approach + allows nested parens in the amount arg.
_APPROVAL_CALL_PATTERN = re.compile(
    # Optional non-capturing ``(...)`` matches the cast idiom
    # ``IERC20(token).forceApprove(spender, max)`` — the bare-identifier form
    # missed every infinite approval written that way. Group indices unchanged.
    r"(\w+)(?:\s*\([^()]*\))?\.(approve|safeApprove|forceApprove|increaseAllowance)"
    r"\s*\(\s*"
    # spender (first arg). Same unrolled nested-paren form as the amount: the old
    # `[^,)]+` excluded `)` but not `(`, so `approve(address(router), max)` — the
    # commonest way to grant a contract-typed spender an allowance — swallowed
    # `address(router`, left the amount group unmatched, and reported the
    # infinite approval as `amount="unknown", risk="low"`. (#2679)
    r"([^,()]+(?:\([^)]*\)[^,()]*)*)"
    r"(?:\s*,\s*"
    # amount (second arg — allows nested parens). Unrolled form (no `(a+)+`
    # nesting) so an unbalanced/unclosed paren in the amount can't trigger
    # catastrophic-backtracking ReDoS — this pure-Python regex runs over the
    # whole file and is not covered by the subprocess timeout guard. (#1763)
    r"([^()]*(?:\([^)]*\)[^()]*)*))?"
    r"\s*\)",
)

# Infinite approval amounts
_INFINITE_AMOUNT_PATTERN = re.compile(
    r"type\s*\(\s*uint256\s*\)\s*\.max"
    r"|\buint256\s*\(\s*-1\s*\)"
    r"|\b0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\b"
    r"|\bMAX_UINT\b|\bUINT256_MAX\b|\bUINT_MAX\b",
    re.IGNORECASE,
)

# Upgradeable spender hints — proxy patterns on the spender variable
_UPGRADEABLE_SPENDER_PATTERN = re.compile(
    r"proxy|[Uu]pgradeable|implementation"
    r"|beacon|ERC1967|UUPS",
    re.IGNORECASE,
)


def _scan_approval_exposure(
    text: str, rel_path: str,
) -> list[ApprovalExposureEntry]:
    """Scan source for approval calls and assess exposure risk."""
    entries: list[ApprovalExposureEntry] = []
    # Blank (not delete) comments so the reported line stays the real one (#2927)
    cleaned = _blank_comments(text)

    # The *scanned contract's own* upgradeability (`UUPSUpgradeable`,
    # `upgradeTo`, `ERC1967Proxy`, …). It says nothing about who the approval is
    # granted to, so it must never feed `spenderUpgradeable` — doing so made
    # every approval in an upgradeable vault (the norm) read as "infinite
    # approval to upgradeable <spender> — implementation change can drain",
    # i.e. a fabricated critical against an immutable strategy. It is recorded
    # as a note on the entry instead. (#3207)
    file_has_upgradeable = bool(UPGRADEABLE_TOKEN_PATTERN.search(cleaned))

    # Collect the spenders that are actually revoked — a spender is revocable
    # only when *its own* approve call resets to 0, bound by spender identity.
    # Matching every approve within 200 chars before a `approve(x, 0)` wrongly
    # marked an unrelated infinite approval as revocable. (#904)
    revocable_spenders: set[str] = set()
    for am in _APPROVAL_CALL_PATTERN.finditer(cleaned):
        if (am.group(4) or "").strip() == "0":
            revocable_spenders.add(am.group(3).strip())

    lines = cleaned.splitlines()
    for i, line in enumerate(lines):
        stripped = line.strip()
        for m in _APPROVAL_CALL_PATTERN.finditer(stripped):
            token = m.group(1).strip()
            spender = m.group(3).strip()
            amount_raw = (m.group(4) or "").strip()

            # Classify amount
            is_infinite = bool(_INFINITE_AMOUNT_PATTERN.search(amount_raw))
            amount = "type(uint256).max" if is_infinite else (amount_raw or "unknown")

            # Skip revocations themselves (approve(x, 0))
            if amount_raw == "0":
                continue

            # Check if spender is upgradeable — only the spender identifier
            # itself carries that signal (#3207).
            spender_upgradeable = bool(
                _UPGRADEABLE_SPENDER_PATTERN.search(spender)
            )

            # Check revocation exists for this spender
            revocation_exists = spender in revocable_spenders

            # Risk assessment
            if is_infinite and spender_upgradeable:
                risk = "critical"
                note = (
                    f"infinite approval to upgradeable {spender}: "
                    f"implementation change can drain"
                )
            elif is_infinite and not revocation_exists:
                risk = "high"
                note = (
                    f"infinite approval to {spender} with no revocation path"
                )
            elif is_infinite:
                risk = "medium"
                note = (
                    f"infinite approval to {spender}: revocation exists"
                )
            elif spender_upgradeable:
                risk = "medium"
                note = (
                    f"bounded approval to upgradeable {spender}"
                )
            else:
                risk = "low"
                note = f"bounded approval to {spender}"

            # The granting contract's own upgradeability is real context for the
            # reviewer (a new implementation can re-point the spender) but it is
            # not the spender's risk, so it rides along as a note. (#3207)
            if file_has_upgradeable and not spender_upgradeable:
                note += " (granting contract is itself upgradeable)"

            entries.append(ApprovalExposureEntry(
                file=rel_path,
                line=i + 1,
                token=token,
                spender=spender,
                amount=amount,
                spenderUpgradeable=spender_upgradeable,
                revocationExists=revocation_exists,
                risk=risk,
                note=note,
            ))

    return entries


def _build_approval_exposure(
    results: list[_FileScanResult],
) -> list[ApprovalExposureEntry]:
    """F4: Aggregate approval-exposure entries across all scanned files."""
    out: list[ApprovalExposureEntry] = []
    seen: set[tuple[str, int]] = set()
    for r in results:
        for entry in r.approval_exposure:
            key = (entry.file, entry.line)
            if key not in seen:
                seen.add(key)
                out.append(entry)
    return out[:200]  # cap to avoid noise


# ── F4b: Permit2 approval & signature-transfer exposure ────────────────────

# Canonical Permit2 deployment address (same on every chain).
_PERMIT2_ADDRESS = "0x000000000022d473030f116ddee9f6b43ac78ba3"

# Marks a file as using Permit2 at all.
_PERMIT2_CONTEXT_PATTERN = re.compile(
    r"\bPermit2\b|\bIAllowanceTransfer\b|\bISignatureTransfer\b"
    r"|\bpermitTransferFrom\b|\bpermitWitnessTransferFrom\b"
    r"|" + re.escape(_PERMIT2_ADDRESS),
    re.IGNORECASE,
)

# token.approve(PERMIT2, amount)  — granting the Permit2 intermediary allowance.
# The optional non-capturing ``(...)`` mirrors the _APPROVAL_CALL_PATTERN fix
# (#2679): without it the canonical way to fund Permit2,
# ``IERC20(token).approve(address(PERMIT2), type(uint256).max)``, produced no
# `approve-permit2` entry at all, so permit2Usage listed signature transfers with
# no record of where the underlying allowance came from. The amount group uses
# the same unrolled nested-paren form, because `([^)]+)` stopped at the `)` inside
# `type(uint256).max` and recorded `amount="type(uint256"` — a string
# _INFINITE_AMOUNT_PATTERN can no longer recognise as infinite. (#3209)
_APPROVE_PERMIT2_PATTERN = re.compile(
    r"(\w+)(?:\s*\([^()]*\))?\.(?:approve|safeApprove|forceApprove)\s*\(\s*"
    r"(PERMIT2|permit2|" + re.escape(_PERMIT2_ADDRESS) + r"|address\s*\(\s*PERMIT2\s*\))"
    r"\s*,\s*([^()]*(?:\([^)]*\)[^()]*)*)\)",
    re.IGNORECASE,
)

# IAllowanceTransfer.approve(token, spender, amount, expiration)  (4 args)
_PERMIT2_ALLOWANCE_APPROVE_PATTERN = re.compile(
    r"\.approve\s*\(\s*([^,]+),\s*([^,]+),\s*([^,]+),\s*([^)]+)\)",
)

# SignatureTransfer entry points.
_PERMIT2_SIGTRANSFER_PATTERN = re.compile(
    r"\.(permitTransferFrom|permitWitnessTransferFrom)\s*\(",
)

# uint160 / uint48 max (Permit2 amount / expiration sentinels).
_UINT160_MAX_PATTERN = re.compile(
    r"type\s*\(\s*uint160\s*\)\s*\.max|MAX_UINT160", re.IGNORECASE,
)
_UINT48_MAX_PATTERN = re.compile(
    r"type\s*\(\s*uint48\s*\)\s*\.max|MAX_UINT48", re.IGNORECASE,
)


def _scan_permit2_usage(text: str, rel_path: str) -> list[Permit2Entry]:
    """Scan source for Permit2 allowance-transfer / signature-transfer usage.

    Permit2 is a canonical intermediary that holds token allowances and
    performs signature-gated transfers. Composability hazards:
      * unbounded / non-expiring Permit2 allowances (esp. to upgradeable spenders)
      * SignatureTransfer consumed without a visible deadline / nonce check (replay)
    """
    # Blank (not delete) comments so the reported line stays the real one (#2927)
    cleaned = _blank_comments(text)

    if not _PERMIT2_CONTEXT_PATTERN.search(cleaned):
        return []

    entries: list[Permit2Entry] = []
    file_has_upgradeable = bool(UPGRADEABLE_TOKEN_PATTERN.search(cleaned))
    lines = cleaned.splitlines()

    for i, line in enumerate(lines):
        stripped = line.strip()

        # 1. token.approve(PERMIT2, amount) — granting Permit2 the allowance
        m = _APPROVE_PERMIT2_PATTERN.search(stripped)
        if m:
            token = m.group(1).strip()
            amount = m.group(3).strip()
            is_inf = bool(_INFINITE_AMOUNT_PATTERN.search(amount))
            entries.append(Permit2Entry(
                file=rel_path, line=i + 1, kind="approve-permit2",
                token=token, spender="Permit2",
                amount="type(uint256).max" if is_inf else amount,
                expiration="",
                risk="low",
                note=(
                    "token approved to the canonical Permit2 intermediary: "
                    "review the downstream Permit2 allowances granted to spenders"
                ),
            ))
            continue

        # 2. IAllowanceTransfer.approve(token, spender, amount, expiration)
        am = _PERMIT2_ALLOWANCE_APPROVE_PATTERN.search(stripped)
        if am and _PERMIT2_CONTEXT_PATTERN.search(cleaned):
            token = am.group(1).strip()
            spender = am.group(2).strip()
            amount = am.group(3).strip()
            expiration = am.group(4).strip()
            unbounded = bool(_UINT160_MAX_PATTERN.search(amount))
            non_expiring = (
                bool(_UINT48_MAX_PATTERN.search(expiration))
                or expiration.strip() == "0"
            )
            # Only the spender identifier decides spender upgradeability; the
            # scanned contract's own proxy plumbing said nothing about the
            # grantee and escalated every allowance an upgradeable router
            # granted. (#3207)
            spender_upgradeable = bool(
                _UPGRADEABLE_SPENDER_PATTERN.search(spender)
            )
            if unbounded and spender_upgradeable:
                risk, note = "high", (
                    f"unbounded Permit2 allowance to upgradeable {spender}"
                )
            elif unbounded:
                risk, note = "medium", (
                    f"unbounded Permit2 allowance to {spender}"
                )
            elif non_expiring:
                risk, note = "medium", (
                    f"non-expiring Permit2 allowance to {spender}"
                )
            else:
                risk, note = "low", f"bounded Permit2 allowance to {spender}"
            if file_has_upgradeable and not spender_upgradeable:
                note += " (granting contract is itself upgradeable)"
            entries.append(Permit2Entry(
                file=rel_path, line=i + 1, kind="allowance-transfer",
                token=token, spender=spender, amount=amount,
                expiration=expiration, risk=risk, note=note,
            ))
            continue

        # 3. SignatureTransfer permitTransferFrom / permitWitnessTransferFrom
        sm = _PERMIT2_SIGTRANSFER_PATTERN.search(stripped)
        if sm:
            kind_fn = sm.group(1)
            # Look at a window around the call for deadline / nonce handling.
            window = "\n".join(lines[max(0, i - 8): i + 9])
            has_deadline = bool(re.search(r"\bdeadline\b", window))
            has_nonce = bool(re.search(r"\bnonce\b", window))
            witness = kind_fn == "permitWitnessTransferFrom"
            if not has_deadline or not has_nonce:
                risk = "high"
                note = (
                    f"{kind_fn} without a visible deadline/nonce check: "
                    "signature replay risk"
                )
            elif witness:
                risk = "medium"
                note = (
                    "permitWitnessTransferFrom: verify witnessTypeString binds "
                    "the intended scope (scope-confusion risk)"
                )
            else:
                risk = "low"
                note = f"{kind_fn} with deadline + nonce handling"
            entries.append(Permit2Entry(
                file=rel_path, line=i + 1, kind="signature-transfer",
                token="", spender="", amount="", expiration="",
                risk=risk, note=note,
            ))

    return entries


def _build_permit2_usage(
    results: list[_FileScanResult],
) -> list[Permit2Entry]:
    """Aggregate Permit2 usage entries across all scanned files."""
    out: list[Permit2Entry] = []
    seen: set[tuple[str, int, str]] = set()
    for r in results:
        for entry in r.permit2_usage:
            key = (entry.file, entry.line, entry.kind)
            if key not in seen:
                seen.add(key)
                out.append(entry)
    return out[:200]


def _scan_signature_semantics(
    text: str, rel_path: str,
) -> list[SignatureSemanticEntry]:
    """F5: Scan source for signature/permit/intent patterns and assess risks."""
    entries: list[SignatureSemanticEntry] = []
    # Blank (not delete) comments so the reported line stays the real one (#2927)
    cleaned = _blank_comments(text)

    lines = cleaned.splitlines()

    has_ecrecover = bool(ECRECOVER_PATTERN.search(cleaned))
    has_erc1271 = bool(ERC1271_PATTERN.search(cleaned))
    has_domain_sep = bool(DOMAIN_SEPARATOR_PATTERN.search(cleaned))
    domain_cached = bool(DOMAIN_SEP_CACHED_PATTERN.search(cleaned))
    domain_dynamic = bool(DOMAIN_SEP_DYNAMIC_PATTERN.search(cleaned))
    has_nonce = bool(NONCE_INCREMENT_PATTERN.search(cleaned))
    # ONE implementation of "does this permit enforce its deadline", shared with
    # erc_compliance. Both used to carry their own, both required the literal
    # word `deadline` and the comparison written `block.timestamp > deadline`,
    # and both therefore asserted the same false claim — at two different
    # severities — about `require(d >= block.timestamp, 'erc2612 expired
    # deadline')`. Two producers can only disagree about one fact when there are
    # two implementations of it. `SIG_DEADLINE_PATTERN` stays as the fallback for
    # a file with no permit body of its own. (#3502)
    has_deadline = (
        enforces_deadline(cleaned)
        or bool(SIG_DEADLINE_PATTERN.search(cleaned))
    )
    has_replay = bool(REPLAY_PROTECTION_PATTERN.search(cleaned))
    # A file only owns the nonce/deadline when it *implements* permit (declares
    # `function permit(`) or manages nonces itself; otherwise its permit hits are
    # call sites forwarding to the token, which owns both. (#2684)
    has_permit_impl = bool(PERMIT_IMPL_PATTERN.search(cleaned)) or has_nonce

    # Find line-level signature-recovery sites. Only raw builtin `ecrecover`
    # needs a caller-supplied malleability guard; OZ's ECDSA/SignatureChecker
    # enforce it internally, so they are recorded as info, not high. (#905)
    # Character offset of the start of each line, so a site's index into
    # `cleaned` is available for the enclosing-function lookup below.
    offsets = _line_offsets(cleaned)
    for i, line in enumerate(lines):
        if RAW_ECRECOVER_PATTERN.search(line):
            # Scope the guard to the ENCLOSING FUNCTION, not the file. The
            # file-wide flag reported `Sig.splitAndRecover` — which has no `s`
            # bound and no `v ∈ {27,28}` check, and whose own NatSpec warns about
            # exactly that — as guarded, because `Sig.recover` eleven lines above
            # it does have them. That is a false negative in the unsafe
            # direction: "guard present" is the tool affirmatively vouching for a
            # function, and an auditor triaging signatureSemantics for unguarded
            # sites sees zero and moves on. (#3501)
            body = _enclosing_function_body(cleaned, offsets[i])
            guarded = bool(SIG_MALLEABILITY_PATTERN.search(body))
            risk = "high" if not guarded else "medium"
            note = (
                "ecrecover with malleability guard present" if guarded
                else "raw ecrecover without malleability guard"
            )
            entries.append(SignatureSemanticEntry(
                file=rel_path, line=i + 1, category="ecrecover",
                pattern=line.strip()[:120], risk=risk, note=note,
            ))
        elif OZ_ECDSA_PATTERN.search(line):
            entries.append(SignatureSemanticEntry(
                file=rel_path, line=i + 1, category="ecdsa-library",
                pattern=line.strip()[:120], risk="info",
                note="OpenZeppelin ECDSA/SignatureChecker "
                     "(enforces s-range/v malleability guard internally)",
            ))

    # ERC-1271 sites
    for i, line in enumerate(lines):
        if ERC1271_PATTERN.search(line):
            entries.append(SignatureSemanticEntry(
                file=rel_path, line=i + 1, category="erc1271",
                pattern=line.strip()[:120], risk="info",
                note="ERC-1271 contract signature support",
            ))

    # Permit sites — check nonce + deadline enforcement
    for i, line in enumerate(lines):
        if PERMIT_PATTERN.search(line):
            risk = "info"
            note = "permit call"
            if not has_permit_impl:
                note = ("forwards permit to the token, which owns "
                        "the nonce/deadline")
            elif not has_nonce:
                risk = "high"
                note = "permit without nonce increment: replay risk"
            elif not has_deadline:
                risk = "medium"
                note = _NO_DEADLINE_NOTE
            entries.append(SignatureSemanticEntry(
                file=rel_path, line=i + 1, category="permit",
                pattern=line.strip()[:120], risk=risk, note=note,
            ))

    # ecrecover without ERC-1271 fallback (no smart-wallet support)
    if has_ecrecover and not has_erc1271:
        entries.append(SignatureSemanticEntry(
            file=rel_path, line=0, category="erc1271",
            pattern="missing", risk="medium",
            note="ecrecover without ERC-1271 fallback: no smart-wallet support",
        ))

    # Domain separator issues
    if has_domain_sep:
        if domain_cached and not domain_dynamic:
            entries.append(SignatureSemanticEntry(
                file=rel_path, line=0, category="eip712",
                pattern="DOMAIN_SEPARATOR cached", risk="medium",
                note="DOMAIN_SEPARATOR cached in constructor: not fork-safe",
            ))
        elif domain_dynamic:
            entries.append(SignatureSemanticEntry(
                file=rel_path, line=0, category="eip712",
                pattern="DOMAIN_SEPARATOR dynamic", risk="info",
                note="DOMAIN_SEPARATOR computed dynamically: fork-safe",
            ))

    # Replay risks: ecrecover / a *local* permit implementation without replay
    # protection. Gating on has_permit alone fired on plain permit forwarding,
    # where the token — not this contract — enforces nonce and deadline. (#2684)
    if (has_ecrecover or has_permit_impl) and not has_replay and not has_nonce:
        entries.append(SignatureSemanticEntry(
            file=rel_path, line=0, category="replay",
            pattern="missing nonce+context", risk="high",
            note="signature use without nonce or replay context (msg.sender/chainid)",
        ))

    return entries


def _build_signature_semantics(
    results: list[_FileScanResult],
) -> SignatureSemantics:
    """F5: Aggregate signature semantic findings into structured output."""
    ecrecover: list[SignatureSemanticEntry] = []
    erc1271: list[SignatureSemanticEntry] = []
    permit: list[SignatureSemanticEntry] = []
    malleability: list[SignatureSemanticEntry] = []
    domain_sep: list[SignatureSemanticEntry] = []
    replay: list[SignatureSemanticEntry] = []

    seen: set[tuple[str, int, str]] = set()

    for r in results:
        for e in r.signature_entries:
            key = (e.file, e.line, e.category)
            if key in seen:
                continue
            seen.add(key)

            if e.category == "ecrecover":
                ecrecover.append(e)
            elif e.category == "erc1271":
                erc1271.append(e)
            elif e.category == "permit":
                permit.append(e)
            elif e.category == "malleability":
                malleability.append(e)
            elif e.category == "eip712":
                domain_sep.append(e)
            elif e.category == "replay":
                replay.append(e)

    # Malleability risks: one per unguarded raw-ecrecover SITE.
    # Gate on RAW builtin ecrecover, not on `ecrecover` generally — the latter is
    # also true for OZ's safe ECDSA.recover / SignatureChecker, so gating on it
    # re-introduced the #905 false positive (a contract using only ECDSA.recover,
    # with OZ in the excluded lib/, got a spurious HIGH even though the
    # line-level scan tags OZ usage as info). (#1763)
    #
    # This used to gate on `r.has_malleability_guard`, a FILE-wide flag, which is
    # the same attribution error the per-site scan just fixed and in the same
    # unsafe direction: one guarded function suppressed the risk for every
    # unguarded one beside it. The per-site entries already carry the
    # per-function verdict, so read them rather than re-deriving a weaker
    # answer. (#3501)
    for r in results:
        if not r.has_raw_ecrecover:
            continue
        for e in r.signature_entries:
            if e.category != "ecrecover" or e.risk != "high":
                continue
            key = (r.path, e.line, "malleability")
            if key in seen:
                continue
            seen.add(key)
            malleability.append(SignatureSemanticEntry(
                file=r.path, line=e.line, category="malleability",
                pattern="ecrecover without s-value check",
                risk="high",
                note="raw ecrecover used without signature malleability guard "
                     "in the enclosing function",
            ))

    return SignatureSemantics(
        ecrecoverSites=ecrecover[:50],
        erc1271Sites=erc1271[:50],
        permitSites=permit[:50],
        malleabilityRisks=malleability[:50],
        domainSeparatorIssues=domain_sep[:50],
        replayRisks=replay[:50],
    )


# ── per-file scan result ───────────────────────────────────────────────────

@dataclass  # mutable builder: per-file accumulator filled in _scan_file (#3258)
class _FileScanResult:
    path: str = ""
    value_functions: list[str] = field(default_factory=list)
    token_transfers: list[str] = field(default_factory=list)
    eth_transfers: int = 0
    low_level_calls: int = 0
    has_self_balance: bool = False
    #: Tokens move into/out of the contract's own address. Direct custody that
    #: `has_self_balance` cannot see, because the contract never reads its own
    #: balance. (#3437)
    has_self_token_flow: bool = False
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
    #: The declared upper / lower bounds — `economicParams.caps` and
    #: `.thresholds` had no source at all before this. (#3627)
    cap_vars: list[str] = field(default_factory=list)
    threshold_vars: list[str] = field(default_factory=list)
    sequencer_risk: bool = False
    native_eth: bool = False
    force_sent_eth_risk: bool = False
    has_receive: bool = False
    has_fallback: bool = False
    callback_triggers: list[str] = field(default_factory=list)
    bridge_custody_signals: list[str] = field(default_factory=list)
    unsafe_casts: list[str] = field(default_factory=list)
    has_safe_cast: bool = False
    phantom_overflow_sites: list[str] = field(default_factory=list)
    division_zero_risks: list[str] = field(default_factory=list)
    # Oracle risks (4.4-4.7)
    aggregator_count: int = 0
    has_deviation_check: bool = False
    oracle_decimal_mismatch: bool = False
    twap_short_windows: list[str] = field(default_factory=list)
    has_latest_round_data: bool = False
    has_round_completeness_check: bool = False
    has_oracle_staleness_check: bool = False
    has_oracle_zero_price_check: bool = False
    has_l2_grace_period: bool = False
    has_oracle_try_catch: bool = False
    # MEV risks (5.4, 5.6)
    useless_deadlines: list[str] = field(default_factory=list)
    block_sensitive_timings: list[str] = field(default_factory=list)
    has_grace_period: bool = False
    # Token quirks (6.7-6.11)
    pausable_token: bool = False
    has_transfer_try_catch: bool = False
    blocklist_token: bool = False
    upgradeable_token_refs: bool = False
    immutable_token_addr: bool = False
    multi_entry_point_risk: bool = False
    flash_mintable: bool = False
    total_supply_invariant: bool = False
    # F1: Return value assumptions
    return_value_assumptions: list[ReturnValueAssumption] = field(
        default_factory=list,
    )
    # F3: Token compatibility
    token_compatibility: list[TokenCompatibilityEntry] = field(
        default_factory=list,
    )
    # F4: Approval exposure
    approval_exposure: list[ApprovalExposureEntry] = field(
        default_factory=list,
    )
    # F4b: Permit2 usage
    permit2_usage: list[Permit2Entry] = field(
        default_factory=list,
    )
    # F5: Signature semantics
    signature_entries: list[SignatureSemanticEntry] = field(
        default_factory=list,
    )
    has_ecrecover: bool = False
    has_raw_ecrecover: bool = False
    has_erc1271: bool = False
    has_permit: bool = False
    has_malleability_guard: bool = False
    has_domain_separator: bool = False
    domain_sep_cached: bool = False
    domain_sep_dynamic: bool = False
    has_nonce_management: bool = False
    has_sig_deadline: bool = False
    has_replay_protection: bool = False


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

    # Token transfers (group 2 is the two-arg bare `transfer` arm — #2924)
    for m in TOKEN_TRANSFER_PATTERN.finditer(text):
        t = m.group(1) or m.group(2)
        if t not in result.token_transfers:
            result.token_transfers.append(t)

    # ERC-721/1155 callback triggers
    for m in CALLBACK_TRIGGER_PATTERN.finditer(text):
        t = m.group(1)
        if t not in result.callback_triggers:
            result.callback_triggers.append(t)

    # ETH transfers
    result.eth_transfers = len(ETH_TRANSFER_PATTERN.findall(text))
    result.native_eth = result.eth_transfers > 0 or "msg.value" in text or "receive()" in text

    # Low-level calls
    result.low_level_calls = len(LOW_LEVEL_CALL_PATTERN.findall(text))

    # Self balance (direct custody indicator)
    result.has_self_balance = bool(SELF_BALANCE_PATTERN.search(text))
    result.has_self_token_flow = bool(SELF_TOKEN_FLOW_PATTERN.search(text))

    # External protocols
    for m in EXTERNAL_PROTOCOL_PATTERN.finditer(text):
        p = m.group(1)
        if p not in result.external_protocols:
            result.external_protocols.append(p)

    # Bridge custody signals. Group 2 is the `nonce++` arm that had to move out
    # of the word-boundary group; collapse its inner whitespace so `nonce ++`
    # and `nonce++` record one signal rather than two. (#3202)
    for m in BRIDGE_CUSTODY_PATTERN.finditer(text):
        v = m.group(1) or re.sub(r"\s+", "", m.group(2) or "")
        if v and v not in result.bridge_custody_signals:
            result.bridge_custody_signals.append(v)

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

    # Declared bounds — the caps and thresholds p6's economic model and p2's
    # boundary analysis both want. (#3627)
    result.cap_vars, result.threshold_vars = bound_params(text)

    # Fee-on-transfer
    result.fee_on_transfer = bool(FEE_ON_TRANSFER_PATTERN.search(text))

    # Rebasing
    result.rebasing = bool(REBASING_PATTERN.search(text))

    # ERC-4626
    result.erc4626 = bool(ERC4626_PATTERN.search(text))

    # 6.7 Pausable tokens
    result.pausable_token = bool(PAUSABLE_TOKEN_PATTERN.search(text))
    result.has_transfer_try_catch = bool(TRANSFER_TRY_CATCH_PATTERN.search(text))

    # 6.8 Blocklist tokens
    result.blocklist_token = bool(BLOCKLIST_PATTERN.search(text))

    # 6.9 Upgradeable tokens
    result.upgradeable_token_refs = bool(UPGRADEABLE_TOKEN_PATTERN.search(text))
    result.immutable_token_addr = bool(IMMUTABLE_TOKEN_ADDR_PATTERN.search(text))

    # 6.10 Multiple entry-point tokens
    result.multi_entry_point_risk = bool(MULTI_ENTRY_POINT_PATTERN.search(text))

    # 6.11 Flash-mintable tokens
    result.flash_mintable = bool(FLASH_MINT_PATTERN.search(text))
    result.total_supply_invariant = bool(TOTAL_SUPPLY_INVARIANT_PATTERN.search(text))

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

    # 5.4 Useless deadline. Record the whole matched call fragment (whitespace
    # collapsed, truncated) — the bare `, block.timestamp)` evidence string gave
    # the reviewer no way to tell a router deadline from anything else. (#2968)
    for m in USELESS_DEADLINE_PATTERN.finditer(text):
        site = " ".join(m.group(0).split())[:120]
        if site and site not in result.useless_deadlines:
            result.useless_deadlines.append(site)

    # 5.6 Block stuffing / censorship griefing
    for m in BLOCK_SENSITIVE_TIMING_PATTERN.finditer(text):
        site = m.group(0).strip()
        if site and site not in result.block_sensitive_timings and len(site) < 80:
            result.block_sensitive_timings.append(site)
    result.has_grace_period = bool(GRACE_PERIOD_PATTERN.search(text))

    # Rounding sites. Run over comment-blanked code lines and skip
    # import/pragma: `import "@openzeppelin/contracts/token/ERC20/..."` otherwise
    # yields "rounding sites" like `openzeppelin/contracts` and `token/ERC20`,
    # which fill the 20-entry sensitivePaths cap ahead of the real
    # `shares * totalAssets / totalSupply` — and make a division-free contract
    # report `direction = "default (Solidity truncation)"`. (#2971)
    for rline in _blank_comments(text).splitlines():
        rstripped = rline.strip()
        if rstripped.startswith("import ") or rstripped.startswith("pragma "):
            continue
        for m in ROUNDING_DIV_PATTERN.finditer(rstripped):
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
            # Skip common non-magic: solidity versions / timestamps in pragmas.
            if "pragma" in stripped:
                continue
            # Skip years, but guard int() — a pathologically long decimal literal
            # (>= 4300 digits) would otherwise raise ValueError under the int-str
            # conversion limit and abort the whole scan; skip such a literal
            # rather than let it propagate. (#1763)
            try:
                if int(num) in (2025, 2026, 2027):
                    continue
            except ValueError:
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

    # Unsafe casting (3.4)
    for m in UNSAFE_CAST_PATTERN.finditer(text):
        cast_type = m.group(1)
        if cast_type not in result.unsafe_casts:
            result.unsafe_casts.append(cast_type)
    if SAFE_CAST_PATTERN.search(text):
        result.has_safe_cast = True

    # Phantom overflow (3.5): a * b / c without mulDiv
    has_muldiv = bool(re.search(r"\bmulDiv\w*\b|\bFullMath\b", text))
    if not has_muldiv:
        for m in PHANTOM_OVERFLOW_PATTERN.finditer(text):
            site = m.group(0).strip()
            if site and site not in result.phantom_overflow_sites and len(site) < 80:
                result.phantom_overflow_sites.append(site)

    # Division-by-zero risk (3.6)
    for m in DIVISION_ZERO_RISK_PATTERN.finditer(text):
        denominator = m.group(1)
        if denominator not in result.division_zero_risks:
            result.division_zero_risks.append(denominator)

    # 4.4 Multi-oracle inconsistency
    agg_matches = AGGREGATOR_DECL_PATTERN.findall(text)
    # Count unique aggregator *variable declarations* (not just type mentions).
    # Allow visibility plus `immutable`/`constant` qualifiers in any order/count
    # so `AggregatorV3Interface immutable priceFeed` captures the var name, not
    # the `immutable` keyword — otherwise multiple immutable feeds all capture
    # "immutable", collapse to one, and the multi-oracle (>= 2) check never
    # fires (false negative). (#1763)
    # The trailing `[;=]` keeps this to statement-level declarations: without it
    # a setter/constructor parameter (`function setFeed(AggregatorV3Interface
    # newFeed)`) counted as a second feed, so the near-universal single-feed +
    # admin-setter contract got a fabricated "2 feeds, no deviation check". (#2929)
    agg_vars = re.findall(
        r"AggregatorV[23](?:V3)?Interface\s+"
        r"(?:public\s+|private\s+|internal\s+|immutable\s+|constant\s+)*"
        r"(\w+)\s*[;=]",
        text,
    )
    result.aggregator_count = len(set(agg_vars)) if agg_vars else (
        1 if agg_matches else 0
    )
    result.has_deviation_check = bool(DEVIATION_CHECK_PATTERN.search(text))

    # 4.5 Oracle decimal mismatch
    has_lrd = bool(LATEST_ROUND_DATA_PATTERN.search(text))
    result.has_latest_round_data = has_lrd
    if has_lrd and HARDCODED_DECIMAL_PATTERN.search(text) and not DECIMALS_CALL_PATTERN.search(text):
        result.oracle_decimal_mismatch = True

    # 4.6 TWAP short window
    for m in TWAP_SHORT_WINDOW_PATTERN.finditer(text):
        # Guard int() — a pathologically long literal (>= 4300 digits) would
        # raise ValueError under the int-str conversion limit and abort the
        # scan; skip it (it can't be a short window anyway). (#1763)
        try:
            window = int(m.group(2))
        except ValueError:
            continue
        if window < 1800:
            result.twap_short_windows.append(f"{m.group(1)}({window}s)")

    # 4.7 Round completeness
    if has_lrd:
        result.has_round_completeness_check = bool(
            ANSWERED_IN_ROUND_CHECK_PATTERN.search(text)
        )
        # Bind the checks to the tuple actually destructured from
        # latestRoundData() so renamed vars (e.g. assetPrice / lastUpdate) don't
        # produce a false "missing check" on a correctly-guarded feed. (#948)
        price_vars, updated_vars = _latest_round_data_vars(text)
        result.has_oracle_staleness_check = bool(
            ORACLE_STALENESS_PATTERN.search(text)
        ) or _staleness_checked_for_vars(text, updated_vars)
        result.has_oracle_zero_price_check = bool(
            ORACLE_ZERO_PRICE_PATTERN.search(text)
        ) or _zero_price_checked_for_vars(text, price_vars)
        result.has_l2_grace_period = bool(
            L2_SEQUENCER_GRACE_PATTERN.search(text)
        )
        result.has_oracle_try_catch = bool(
            ORACLE_TRY_CATCH_PATTERN.search(text)
        )

    # F1: Return value assumptions
    result.return_value_assumptions = _scan_return_value_assumptions(text, rel)

    # F3: Token compatibility matrix
    result.token_compatibility = _scan_token_compatibility(text, rel)

    # F4: Approval exposure
    result.approval_exposure = _scan_approval_exposure(text, rel)

    # F4b: Permit2 usage
    result.permit2_usage = _scan_permit2_usage(text, rel)

    # F5: Signature / Permit / Intent semantics
    result.signature_entries = _scan_signature_semantics(text, rel)
    result.has_ecrecover = bool(ECRECOVER_PATTERN.search(text))
    result.has_raw_ecrecover = bool(RAW_ECRECOVER_PATTERN.search(text))
    result.has_erc1271 = bool(ERC1271_PATTERN.search(text))
    result.has_permit = bool(PERMIT_PATTERN.search(text))
    result.has_malleability_guard = bool(SIG_MALLEABILITY_PATTERN.search(text))
    result.has_domain_separator = bool(DOMAIN_SEPARATOR_PATTERN.search(text))
    result.domain_sep_cached = bool(DOMAIN_SEP_CACHED_PATTERN.search(text))
    result.domain_sep_dynamic = bool(DOMAIN_SEP_DYNAMIC_PATTERN.search(text))
    result.has_nonce_management = bool(NONCE_INCREMENT_PATTERN.search(text))
    result.has_sig_deadline = bool(SIG_DEADLINE_PATTERN.search(text))
    result.has_replay_protection = bool(REPLAY_PROTECTION_PATTERN.search(text))

    return result


# ── source root / file collection (shared logic) ──────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")

# Dependency / build directories, matched as a *path component* anywhere in the
# tree. Only checking `repo/lib` and `repo/node_modules` left a monorepo's
# `packages/core/node_modules/@openzeppelin/...` and `packages/core/lib/forge-std/...`
# in scope, so vendored OpenZeppelin/forge-std code filled the 200/100/50/20-entry
# artifact caps and pushed the in-scope findings out. (#2932)
_DEP_DIR_PARTS = ("lib", "node_modules", ".git", "out", "artifacts", "cache")


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _collect_source_files(repo: Path) -> list[Path]:
    """Collect source .sol files, excluding tests and deps."""
    all_sol = list(repo.rglob("*.sol"))
    test_dirs = [repo / d for d in ("test", "tests") if (repo / d).is_dir()]

    source_files = []
    for f in all_sol:
        parts = f.relative_to(repo).parts
        if any(p in _DEP_DIR_PARTS for p in parts):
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
    # Sorted: `rglob` yields `os.scandir` order, which ext4/overlayfs do not
    # guarantee, and every aggregator below truncates ([:200]/[:100]/[:50]/
    # [:30]/[:20]). Scanning the same commit after a re-clone or on another
    # machine therefore kept a *different* 200-entry `approvalExposure` and a
    # different 20-entry `roundingStrategy.sensitivePaths`, and the Phase-9
    # re-audit diff reported those churned tails as findings that had appeared
    # or disappeared. Sibling p1 modules already sort for this reason. (#3213)
    return sorted(source_files)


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
    sources: list[tuple[str, str]] | None = None,
    type_texts: Iterable[str] = (),
) -> ValueCustody:
    """Custody as prose *and* as structure.

    ``sources`` are the ``(rel, text)`` pairs the scan already read; with them the
    ledgers are extracted with their key paths and credit/debit sites (#3323).
    Without them only the display strings are emitted, so an older caller keeps
    working — but the structure is then absent rather than empty, which the
    ``custodyNote`` says out loud.

    ``type_texts`` are the sources scope removed, read for **type definitions
    only**: no fact is ever taken from one. (#3767)
    """
    direct: list[str] = []
    external: list[str] = []
    accounting_only: list[str] = []

    for r in results:
        # Direct custody: contract holds tokens (balanceOf(address(this))), or
        # moves them into/out of its own address without ever reading that
        # balance. The second form is noted so the evidence stays readable,
        # mirroring the bridge-custody entry below. (#3437)
        if r.has_self_balance:
            direct.append(r.path)
        elif r.has_self_token_flow:
            direct.append(f"{r.path} (token flow to/from address(this))")

        # External custody: interacts with external protocols
        if r.external_protocols:
            protos = ", ".join(r.external_protocols)
            external.append(f"{r.path} → {protos}")

        # Bridge custody: lock/unlock, relayer, rate limiting patterns
        if r.bridge_custody_signals:
            signals = ", ".join(r.bridge_custody_signals)
            direct.append(f"{r.path} (bridge custody: {signals})")

        # Accounting-only: has accounting vars but no self-balance and no transfers
        if r.accounting_vars and not r.has_self_balance and not r.token_transfers:
            vars_str = ", ".join(r.accounting_vars)
            accounting_only.append(f"{r.path}: {vars_str}")

    structure: dict = {}
    if sources is not None:
        from audit_core.phases.p1_fingerprinting.custody_structure import (
            extract_custody,
        )

        structure = extract_custody(sources, type_texts=type_texts)
    # A state-held token IS direct custody. When the syntactic signals above
    # found none but the structured pass named the assets the contract holds,
    # emitting `direct: []` beside a populated `custodiedAssets` is a
    # contradiction, and downstream it reads as "this protocol custodies
    # nothing". Derive the entries from what was already found rather than
    # leaving two fields of the same artefact disagreeing. (#3437)
    if not direct:
        for asset in structure.get("custodiedAssets") or []:
            if not isinstance(asset, dict):
                continue
            selector = str(asset.get("selector") or "").strip()
            evidence = str(asset.get("evidence") or "").strip()
            if selector or evidence:
                direct.append(
                    f"{selector or asset.get('kind', 'asset')} "
                    f"(state-held: {evidence or 'custodiedAssets'})")
    return ValueCustody(
        direct=_unique(direct),
        external=_unique(external),
        accountingOnly=_unique(accounting_only),
        ledgers=structure.get("ledgers", []),
        custodiedAssets=structure.get("custodiedAssets", []),
        custodyNote=(
            (structure.get("summary") or {}).get("note", "")
            if structure else
            "structured custody not extracted (no sources supplied): absent, "
            "not empty"
        ),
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
        callbackTriggers=_unique([t for r in results for t in r.callback_triggers]),
        pausableRisks=_build_pausable_risks(results),
        blocklistRisks=_build_blocklist_risks(results),
        upgradeableTokenRisks=_build_upgradeable_token_risks(results),
        multiEntryPointRisks=_build_multi_entry_point_risks(results),
        flashMintRisks=_build_flash_mint_risks(results),
        forceSentEthRisks=_build_force_sent_eth_risks(results),
        hasReceive=any(r.has_receive for r in results),
        hasFallback=any(r.has_fallback for r in results),
    )


def _build_force_sent_eth_risks(results: list[_FileScanResult]) -> list[str]:
    """Additional value-flow scan (docs 1.2.3): address(this).balance used in
    accounting can be force-fed via selfdestruct / coinbase / pre-funded CREATE2,
    so the balance is externally manipulable. (#914)"""
    out: list[str] = []
    for r in results:
        if r.force_sent_eth_risk:
            out.append(f"{r.path}: address(this).balance in accounting, "
                       f"force-feedable via selfdestruct/coinbase")
    return _unique(out)


def _build_pausable_risks(results: list[_FileScanResult]) -> list[str]:
    """6.7: Flag files with pausable token interaction but no try/catch."""
    out: list[str] = []
    for r in results:
        if r.pausable_token and r.token_transfers and not r.has_transfer_try_catch:
            out.append(f"{r.path}: pausable token without transfer try/catch")
    return _unique(out)


def _build_blocklist_risks(results: list[_FileScanResult]) -> list[str]:
    """6.8: Flag files aware of blocklist tokens but lacking rescue paths."""
    out: list[str] = []
    for r in results:
        if r.blocklist_token and r.token_transfers:
            out.append(f"{r.path}: blocklist-aware token interaction")
    return _unique(out)


def _build_upgradeable_token_risks(results: list[_FileScanResult]) -> list[str]:
    """6.9: Flag immutable token addresses that reference upgradeable patterns."""
    out: list[str] = []
    for r in results:
        if r.immutable_token_addr and r.upgradeable_token_refs:
            out.append(f"{r.path}: immutable address for upgradeable token")
        elif r.upgradeable_token_refs and r.token_transfers:
            out.append(f"{r.path}: interacts with upgradeable token")
    return _unique(out)


def _build_multi_entry_point_risks(results: list[_FileScanResult]) -> list[str]:
    """6.10: Flag potential dual-address / multi-entry-point token patterns."""
    out: list[str] = []
    for r in results:
        if r.multi_entry_point_risk and r.token_transfers:
            out.append(f"{r.path}: potential multi-entry-point token pattern")
    return _unique(out)


def _build_flash_mint_risks(results: list[_FileScanResult]) -> list[str]:
    """6.11: Flag contracts using totalSupply invariants with flash-mintable tokens."""
    out: list[str] = []
    for r in results:
        if r.flash_mintable and r.total_supply_invariant:
            out.append(f"{r.path}: totalSupply invariant with flash-mintable token")
        elif r.flash_mintable:
            out.append(f"{r.path}: flash-mintable token detected")
    return _unique(out)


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
        slippage_str = "NOT DETECTED: review needed"

    return MevExposure(
        sandwichTargets=sandwich,
        frontrunTargets=frontrun,
        backrunTargets=backrun,
        sequencerRisk=any(r.sequencer_risk for r in results),
        slippageProtection=slippage_str,
        uselessDeadlines=_build_useless_deadlines(results),
        blockStuffingRisks=_build_block_stuffing_risks(results),
    )


def _build_useless_deadlines(results: list[_FileScanResult]) -> list[str]:
    """Build list of useless deadline sites (5.4)."""
    out: list[str] = []
    for r in results:
        for site in r.useless_deadlines:
            entry = f"{r.path}: {site}"
            if entry not in out:
                out.append(entry)
    return out[:20]


def _build_block_stuffing_risks(results: list[_FileScanResult]) -> list[str]:
    """Build list of block-sensitive timing without grace period (5.6)."""
    out: list[str] = []
    for r in results:
        if r.block_sensitive_timings and not r.has_grace_period:
            for site in r.block_sensitive_timings:
                entry = f"{r.path}: {site}"
                if entry not in out:
                    out.append(entry)
    return out[:20]


def _build_unsafe_casts(results: list[_FileScanResult]) -> list[str]:
    """Build list of files with raw narrowing casts (no SafeCast)."""
    out: list[str] = []
    for r in results:
        if r.unsafe_casts and not r.has_safe_cast:
            casts_str = ", ".join(r.unsafe_casts)
            out.append(f"{r.path}: {casts_str}")
    return _unique(out)


def _build_phantom_overflows(results: list[_FileScanResult]) -> list[str]:
    """Build list of a*b/c sites without mulDiv protection."""
    out: list[str] = []
    for r in results:
        for site in r.phantom_overflow_sites:
            out.append(f"{r.path}: {site}")
    return out[:20]


def _build_division_zero_risks(results: list[_FileScanResult]) -> list[str]:
    """Build list of division-by-zero risk denominators."""
    out: list[str] = []
    for r in results:
        for denom in r.division_zero_risks:
            entry = f"{r.path}: / {denom}"
            if entry not in out:
                out.append(entry)
    return out[:20]


def _build_oracle_risks(results: list[_FileScanResult]) -> OracleRisks:
    """Build oracle risk signals (gaps 4.4-4.11)."""
    multi_oracle: list[str] = []
    decimal_mm: list[str] = []
    twap_short: list[str] = []
    round_gaps: list[str] = []
    time_gaps: list[str] = []
    zero_price: list[str] = []
    l2_grace: list[str] = []
    fallback: list[str] = []

    for r in results:
        # 4.4 Multi-oracle without deviation check
        if r.aggregator_count >= 2 and not r.has_deviation_check:
            multi_oracle.append(f"{r.path}: {r.aggregator_count} feeds, no deviation check")
        # 4.5 Decimal mismatch
        if r.oracle_decimal_mismatch:
            decimal_mm.append(f"{r.path}: hardcoded decimals without .decimals() call")
        # 4.6 TWAP short windows
        for w in r.twap_short_windows:
            twap_short.append(f"{r.path}: {w}")
        # 4.7-4.11 Extended Oracle Semantics
        if r.has_latest_round_data:
            if not r.has_round_completeness_check:
                round_gaps.append(f"{r.path}: latestRoundData without answeredInRound check")
            if not r.has_oracle_staleness_check:
                time_gaps.append(f"{r.path}: latestRoundData without staleness check (block.timestamp - updatedAt)")
            if not r.has_oracle_zero_price_check:
                zero_price.append(f"{r.path}: latestRoundData without zero price check (> 0)")
            if not r.has_l2_grace_period:
                l2_grace.append(f"{r.path}: missing L2 sequencer grace period check")
            if not r.has_oracle_try_catch:
                fallback.append(f"{r.path}: missing try/catch fallback for oracles")

    return OracleRisks(
        multiOracleNoDeviation=_unique(multi_oracle),
        decimalMismatches=_unique(decimal_mm),
        twapShortWindows=_unique(twap_short),
        roundCompletenessGaps=_unique(round_gaps),
        timeStalenessGaps=_unique(time_gaps),
        unvalidatedZeroPrice=_unique(zero_price),
        l2GracePeriodMissing=_unique(l2_grace),
        hasOracleFallback=_unique(fallback),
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

    # Named rounding helpers (mulDiv / divUp / ceilDiv / …) first: they carry the
    # rounding-direction signal, and the 20-entry cap must not evict them behind
    # incidental `a / b` sites. (#2971)
    ordered = (
        [s for s in all_sites if ROUNDING_HELPER_PATTERN.search(s)]
        + [s for s in all_sites if not ROUNDING_HELPER_PATTERN.search(s)]
    )

    return RoundingStrategy(
        direction=direction,
        sensitivePaths=ordered[:20],  # cap to avoid noise
        consistent=not (has_round_up and has_round_down),
        unsafeCasts=_build_unsafe_casts(results),
        phantomOverflowSites=_build_phantom_overflows(results),
        divisionZeroRisks=_build_division_zero_risks(results),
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
        for c in r.cap_vars:
            if c not in caps:
                caps.append(c)
        for t in r.threshold_vars:
            if t not in thresholds:
                thresholds.append(t)

    return EconomicParams(
        feeRates=fee_rates,
        thresholds=thresholds,
        caps=caps,
        hardcodedConstants=hardcoded,
        magicNumbers=magic[:30],  # cap to avoid noise
    )


def _build_return_value_assumptions(
    results: list[_FileScanResult],
) -> list[ReturnValueAssumption]:
    """F1: Aggregate return-value assumption findings across all files."""
    out: list[ReturnValueAssumption] = []
    seen: set[tuple[str, int]] = set()
    for r in results:
        for a in r.return_value_assumptions:
            key = (a.file, a.line)
            if key not in seen:
                seen.add(key)
                out.append(a)
    return out[:100]  # cap to avoid noise


def _build_value_entry_points(results: list[_FileScanResult]) -> list[str]:
    """Aggregate the value-moving entry points as ``fn (file)``.

    `_scan_file` has always filled `value_functions` (VALUE_MOVE_PATTERN) and
    counted `low_level_calls` (LOW_LEVEL_CALL_PATTERN), but no builder on the
    EVM path read either field, so the module docstring's promised "entry/exit
    points" were computed and then dropped — a vault exposing
    deposit/withdraw/redeem/harvest scanned clean of any "where does value
    enter and leave" signal for the Phase-2/Phase-4 lanes that consume it. The
    Soroban branch surfaced its own `value_functions` all along, which is what
    made the EVM omission clearly unintentional. (#3211)
    """
    out: list[str] = []
    for r in results:
        for fn in r.value_functions:
            entry = f"{fn} ({r.path})"
            if entry not in out:
                out.append(entry)
    return out


# ── optional tool runners ──────────────────────────────────────────────────

def _run_slither_call_graph(repo: Path, output_dir: Path | None = None) -> str | None:
    """Run ``slither --print call-graph`` over EVERY Solidity project root.

    A single ``slither .`` from ``cwd=repo`` is one compilation unit, and a
    staged multi-project engagement has no such unit: on the 26-root target
    that reported this, crytic-compile found no build system at the repo root
    and the saved call graph read ``. analyzed (0 contracts)``. The sidecar is
    what a reviewer opens to see which function reaches which value-moving
    path, so an empty one is a coverage hole that looks like a small protocol.
    Per root, with the per-file fallback for a root that compiles nothing.
    (#3774)

    The ``call-graph`` printer's real output is not the stdout this saves as a
    sidecar: it is the ``.dot`` files slither writes into the directory it ran
    from, which the sweep has made a project root INSIDE THE AUDITED REPO. This
    call site never collected them, so every run dropped one
    ``all_contracts.call-graph.dot`` plus one per contract into the target's
    working tree and left them there — 194 untracked files across a
    three-repo target, which makes ``git status`` unusable and pollutes the
    diff that p9 ``remediation_check`` / ``remediation_review`` and
    ``review_diff`` scope themselves by. #3789 fixed exactly this for
    ``source_level_arch_viz``'s copy of the printer; the fix could not reach
    here because this module runs its own sweep. :class:`DotCollector` is that
    remedy factored out, so the two do not drift again. The dots land under
    ``visualizations/call-graph/<repo>/<root>/`` — the deliverable rather than
    the evidence, and named so that a target audited one build root at a time
    (this one has no unified ``foundry.toml``) does not overwrite its own
    graphs, every root having written a file called
    ``all_contracts.call-graph.dot``. (#3812)
    """
    if not which("slither"):
        _log("slither not found, skipping call-graph")
        return None
    _log("slither --print call-graph (per project root)")
    dots = DotCollector(repo)
    sweep = sweep_slither(
        repo, ["--print", "call-graph", "--no-fail"],
        before_unit=dots.before_unit, on_unit=dots.on_unit,
    )
    kept = dots.move_into(
        output_dir / "visualizations" / "call-graph" if output_dir else None)
    if kept:
        _log(f"call-graph: {kept} dot files moved into visualizations/call-graph/")
    if sweep.coverageLimitation:
        _log(f"call-graph: {sweep.coverageLimitation}")
        return f"=== coverage: {sweep.coverageLimitation} ===\n{sweep.text()}"
    return sweep.text()


# ── Soroban / Rust value-flow patterns ─────────────────────────────────────

# Soroban token operations
SOROBAN_TOKEN_TRANSFER_PATTERN = re.compile(
    r"\b(transfer|transfer_from|approve|burn|burn_from|mint|mint_to)\s*\(",
    re.MULTILINE,
)

SOROBAN_TOKEN_CLIENT_PATTERN = re.compile(
    r"\b(StellarAssetClient|TokenClient|token::Client)\b",
)

# Soroban cross-contract calls (value-relevant)
SOROBAN_INVOKE_PATTERN = re.compile(
    r"\.invoke\s*\(|env\.invoke_contract\b",
)

# Soroban value-moving fn names
SOROBAN_VALUE_FN_PATTERN = re.compile(
    r"fn\s+(deposit|withdraw|swap|stake|unstake|claim|harvest|liquidate|redeem|mint|burn)\s*\(",
    re.MULTILINE,
)

# Soroban fee patterns
SOROBAN_FEE_PATTERN = re.compile(
    r"\b(fee|fees|fee_rate|fee_bps|protocol_fee|swap_fee)\b",
    re.IGNORECASE,
)

# Soroban accounting patterns
SOROBAN_ACCOUNTING_PATTERN = re.compile(
    r"\b(total_supply|total_assets|total_shares|total_staked|balance_of"
    r"|total_debt|exchange_rate|share_price|price_per_share)\b",
    re.MULTILINE,
)

# Soroban rounding / division
SOROBAN_DIVISION_PATTERN = re.compile(
    r"(\w+)\s*/\s*(\w+)|checked_div|checked_mul",
    re.MULTILINE,
)

# Soroban overflow patterns (Rust's checked/wrapping/saturating math)
SOROBAN_OVERFLOW_PATTERN = re.compile(
    r"\b(checked_add|checked_sub|checked_mul|checked_div"
    r"|wrapping_add|wrapping_sub|wrapping_mul"
    r"|saturating_add|saturating_sub|saturating_mul"
    r"|overflowing_add|overflowing_sub)\b",
)

# Unsafe arithmetic (no checked/wrapping calls in arithmetic-heavy code)
SOROBAN_UNCHECKED_ARITH_PATTERN = re.compile(
    r"(\w+)\s*[+\-*/]\s*(\w+)\s*(?:as\s+(?:u64|u128|i64|i128))?",
)

# Soroban panic/unwrap in value paths (DoS risk). No trailing \b: it would sit
# right after `!`/`)`/`(`, which are non-word chars typically followed by more
# non-word chars in real code, so the boundary always failed and panic_count was
# effectively always 0. (#1763)
SOROBAN_PANIC_VALUE_PATTERN = re.compile(
    r"\b(panic!|unwrap\(\)|expect\()",
)

# Soroban storage access (value custody indicator)
SOROBAN_STORAGE_GET_PATTERN = re.compile(
    r"\.get\s*\(|\.set\s*\(|\.has\s*\(|\.remove\s*\(",
)


@dataclass  # mutable builder: per-file accumulator filled in _scan_rs_value_flow (#3258)
class _RsValueFlowResult:
    path: str = ""
    value_functions: list[str] = field(default_factory=list)
    token_transfers: list[str] = field(default_factory=list)
    token_client_used: bool = False
    cross_contract_calls: int = 0
    fee_vars: list[str] = field(default_factory=list)
    accounting_vars: list[str] = field(default_factory=list)
    rounding_sites: list[str] = field(default_factory=list)
    has_checked_math: bool = False
    panic_count: int = 0
    storage_accesses: int = 0


# `#[cfg(test)] mod … {` — the opening of a Rust test module.
_RS_TEST_MOD_PATTERN = re.compile(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{")


def _strip_rs_test_modules(text: str) -> str:
    """Remove ``#[cfg(test)] mod … { … }`` blocks, balancing braces.

    A greedy ``#\\[cfg\\(test\\)\\]…\\{.*`` DOTALL strip deletes from the first
    test module to EOF, silently dropping any production code (or a second test
    module) that follows it — under-reporting value functions / transfers /
    custody for that file. Balance the braces so only each test module's own
    body is removed. (#1763)
    """
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in _RS_TEST_MOD_PATTERN.finditer(text):
        if m.start() < pos:
            continue  # match sits inside an already-removed block
        out.append(text[pos:m.start()])
        depth = 0
        i = m.end() - 1  # index of the opening `{`
        while i < n:
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        pos = i + 1  # resume just past the closing `}` (or EOF if unbalanced)
    out.append(text[pos:])
    return "".join(out)


def _scan_rs_value_flow(path: Path, rel: str) -> _RsValueFlowResult:
    """Scan a single Rust/Soroban file for value-flow patterns."""
    result = _RsValueFlowResult(path=rel)
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return result

    # Strip test modules (brace-balanced — keeps trailing production code)
    text = _strip_rs_test_modules(text)

    for m in SOROBAN_VALUE_FN_PATTERN.finditer(text):
        fn = m.group(1)
        if fn not in result.value_functions:
            result.value_functions.append(fn)

    for m in SOROBAN_TOKEN_TRANSFER_PATTERN.finditer(text):
        t = m.group(1)
        if t not in result.token_transfers:
            result.token_transfers.append(t)

    result.token_client_used = bool(SOROBAN_TOKEN_CLIENT_PATTERN.search(text))
    result.cross_contract_calls = len(SOROBAN_INVOKE_PATTERN.findall(text))

    for m in SOROBAN_FEE_PATTERN.finditer(text):
        v = m.group(1)
        if v not in result.fee_vars:
            result.fee_vars.append(v)

    for m in SOROBAN_ACCOUNTING_PATTERN.finditer(text):
        v = m.group(1)
        if v not in result.accounting_vars:
            result.accounting_vars.append(v)

    for m in SOROBAN_DIVISION_PATTERN.finditer(text):
        site = m.group(0).strip()
        if site and site not in result.rounding_sites and len(site) < 80:
            result.rounding_sites.append(site)

    result.has_checked_math = bool(SOROBAN_OVERFLOW_PATTERN.search(text))
    result.panic_count = len(SOROBAN_PANIC_VALUE_PATTERN.findall(text))
    result.storage_accesses = len(SOROBAN_STORAGE_GET_PATTERN.findall(text))

    return result


def _collect_rs_source_files_vf(repo: Path) -> list[Path]:
    """Collect source .rs files for value-flow scanning."""
    all_rs = list(repo.rglob("*.rs"))
    source_files: list[Path] = []
    for f in all_rs:
        parts = f.relative_to(repo).parts
        if "target" in parts:
            continue
        if any(p in ("test", "tests", "mock", "mocks", "examples") for p in parts):
            continue
        if f.name.startswith("test_") or f.name == "tests.rs":
            continue
        source_files.append(f)
    # Same filesystem-order determinism fix as `_collect_source_files`: the
    # Soroban aggregators cap too (`sensitivePaths[:20]`). (#3213)
    return sorted(source_files)


def _run_soroban_value_flow_scan(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
) -> ValueFlow:
    """Execute value-flow scan for Soroban/Rust projects."""
    source_files = _collect_rs_source_files_vf(repo)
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

    _log(f"scanning {len(source_files)} Rust files for value-flow")
    rs_results = [_scan_rs_value_flow(f, str(f.relative_to(repo))) for f in source_files]

    # Build value custody
    direct_custody: list[str] = []
    external_custody: list[str] = []
    for r in rs_results:
        if r.storage_accesses > 0 and r.token_transfers:
            direct_custody.append(r.path)
        if r.cross_contract_calls > 0:
            external_custody.append(r.path)

    value_custody = ValueCustody(
        direct=_unique(direct_custody),
        external=_unique(external_custody),
    )

    # Fee extraction
    fee_set: list[str] = []
    for r in rs_results:
        for fv in r.fee_vars:
            entry = f"{fv} ({r.path})"
            if entry not in fee_set:
                fee_set.append(entry)

    # Accounting model
    all_acct: list[str] = []
    for r in rs_results:
        all_acct.extend(r.accounting_vars)
    acct_model = "shares-based" if any("share" in v for v in all_acct) else (
        "balance-tracking" if all_acct else "none detected"
    )

    # Token surface
    token_surface = TokenSurface()
    for r in rs_results:
        if r.token_client_used:
            token_surface.erc20s.append(r.path)  # reuse field for Stellar tokens

    # Rounding
    all_round: list[str] = []
    has_checked = False
    for r in rs_results:
        all_round.extend(r.rounding_sites)
        if r.has_checked_math:
            has_checked = True

    rounding = RoundingStrategy(
        sensitivePaths=all_round[:20],
        direction="unknown",
        consistent=not (all_round and not has_checked),
    )

    # Economic params
    econ = EconomicParams(
        hardcodedConstants=[],
        magicNumbers=[],
    )

    # Panic risk as part of notes
    total_panics = sum(r.panic_count for r in rs_results)

    lines = [
        "=== Soroban Value-Flow Scan ===",
        f"Files scanned: {len(source_files)}",
        f"Value functions: {sum(len(r.value_functions) for r in rs_results)}",
        f"Token transfers: {sum(len(r.token_transfers) for r in rs_results)}",
        f"Cross-contract calls: {sum(r.cross_contract_calls for r in rs_results)}",
        f"Fee variables: {len(fee_set)}",
        f"Accounting model: {acct_model}",
        f"Rounding sites: {len(all_round)}",
        f"Checked math used: {has_checked}",
        f"Panic/unwrap count: {total_panics}",
    ]
    save_raw(output_dir, "soroban-value-flow", "\n".join(lines))

    return ValueFlow(
        valueCustody=value_custody,
        feeExtractionPoints=fee_set,
        accountingModel=acct_model,
        tokenSurface=token_surface,
        mevExposure=MevExposure(),
        roundingStrategy=rounding,
        economicParams=econ,
        oracleRisks=OracleRisks(),
    )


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
    framework = (environment.get("framework") or "").lower()
    is_soroban = framework == "soroban"

    if is_soroban:
        return _run_soroban_value_flow_scan(
            repo, scope, fingerprint, output_dir=output_dir,
        )

    source_root = _find_source_root(repo)
    _log(f"source root: {source_root.relative_to(repo)}")

    # Collect and filter source files
    source_files = _collect_source_files(repo)
    # Kept before the scope filter, and read for TYPE DEFINITIONS ONLY below.
    # (#3767)
    all_source_files = list(source_files)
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

    # The same texts, kept so custody can be emitted as *structure* and not only
    # as a display string — the ledger names, key paths and credit/debit sites a
    # consumer actually needs. (#3323)
    sources: list[tuple[str, str]] = []
    for f in source_files:
        try:
            sources.append((str(f.relative_to(repo)), f.read_text(errors="replace")))
        except OSError:
            continue

    # The files scope removed, read so a struct-valued mapping still resolves to
    # a ledger. `struct DepositInfo` lives in `contracts/interfaces/` while
    # `mapping(address => DepositInfo) deposits` lives in `contracts/core/`, and
    # an engagement routinely scopes the second and not the first — so gathering
    # type names from the in-scope set alone supplied nothing and #3766's
    # widening had no effect on precisely the runs it was written for. Only
    # struct NAMES are read out of these; every emitted fact still comes from
    # the in-scope `sources`. (#3767)
    scoped_out = [f for f in all_source_files if f not in set(source_files)]

    def _type_texts() -> Iterator[str]:
        for f in scoped_out:
            try:
                yield f.read_text(errors="replace")
            except OSError:
                continue

    # Build output components
    value_custody = _build_value_custody(scan_results, sources, _type_texts())
    fee_extraction = _build_fee_extraction(scan_results)
    accounting_model = _detect_accounting_model(scan_results)
    token_surface = _build_token_surface(scan_results, fingerprint)
    mev_exposure = _build_mev_exposure(scan_results)
    rounding = _build_rounding_strategy(scan_results)
    econ_params = _build_economic_params(scan_results)
    oracle_risks = _build_oracle_risks(scan_results)
    return_value_assumptions = _build_return_value_assumptions(scan_results)
    token_compat_matrix = _build_token_compatibility_matrix(scan_results)
    approval_exposure = _build_approval_exposure(scan_results)
    permit2_usage = _build_permit2_usage(scan_results)
    sig_semantics = _build_signature_semantics(scan_results)
    value_entry_points = _build_value_entry_points(scan_results)
    low_level_call_sites = sum(r.low_level_calls for r in scan_results)

    _log(f"direct custody: {len(value_custody.direct)} contracts")
    _log(f"external custody: {len(value_custody.external)} integrations")
    _log(f"fee extraction points: {len(fee_extraction)}")
    _log(f"accounting model: {accounting_model}")
    _log(f"token surface: erc20={len(token_surface.erc20s)}, erc4626={token_surface.erc4626}, nativeEth={token_surface.nativeEth}")
    _log(f"MEV sandwich targets: {len(mev_exposure.sandwichTargets)}")
    _log(f"oracle risks: multi={len(oracle_risks.multiOracleNoDeviation)}, decimals={len(oracle_risks.decimalMismatches)}, twap={len(oracle_risks.twapShortWindows)}, round={len(oracle_risks.roundCompletenessGaps)}")
    _log(f"return-value assumptions: {len(return_value_assumptions)} findings")
    _log(f"token compatibility matrix: {len(token_compat_matrix)} entries")
    _log(f"approval exposure: {len(approval_exposure)} entries")
    _log(f"signature semantics: ecrecover={len(sig_semantics.ecrecoverSites)}, permit={len(sig_semantics.permitSites)}, malleability={len(sig_semantics.malleabilityRisks)}, replay={len(sig_semantics.replayRisks)}")
    _log(f"value entry points: {len(value_entry_points)}, low-level calls: {low_level_call_sites}")

    # Entry/exit points as a raw sidecar, mirroring the Soroban branch's
    # `soroban-value-flow` summary. `ValueFlow` has no field to carry them, so
    # until it grows one this is where the scanned entry/exit surface actually
    # lands instead of being discarded. Not gated on `skip_tools`: it is
    # derived from the regex scan, not from an external binary. (#3211)
    entry_lines = [
        "=== EVM Value-Flow Entry/Exit Points ===",
        f"Files scanned: {len(source_files)}",
        f"Value-moving entry points: {len(value_entry_points)}",
        f"Low-level call sites: {low_level_call_sites}",
        "",
        *value_entry_points[:200],  # cap to avoid noise
    ]
    save_raw(output_dir, "evm-value-entry-points", "\n".join(entry_lines))

    # Optional tool runs
    if not skip_tools:
        save_raw(output_dir, "slither-call-graph",
                 _run_slither_call_graph(repo, output_dir))

    _reconcile_deadline_claims(mev_exposure, sig_semantics)

    return ValueFlow(
        valueCustody=value_custody,
        feeExtractionPoints=fee_extraction,
        accountingModel=accounting_model,
        tokenSurface=token_surface,
        mevExposure=mev_exposure,
        roundingStrategy=rounding,
        economicParams=econ_params,
        oracleRisks=oracle_risks,
        returnValueAssumptions=return_value_assumptions,
        tokenCompatibilityMatrix=token_compat_matrix,
        approvalExposure=approval_exposure,
        permit2Usage=permit2_usage,
        signatureSemantics=sig_semantics,
    )


#: The permit note that asserts a NEGATIVE about deadline enforcement. Kept as a
#: constant so the reconciliation below and the emitting site cannot drift.
_NO_DEADLINE_NOTE = "permit without deadline enforcement"


def _reconcile_deadline_claims(
    mev: MevExposure, sig: SignatureSemantics,
) -> None:
    """Never write both halves of a contradiction into one artifact. (#3502)

    ``value-flow.json`` shipped, in the same file::

        mevExposure.slippageProtection : "present: deadline"
        signatureSemantics.permitSites : "permit without deadline enforcement"

    Two opposite conclusions about the same check, with nothing marking either
    as low-confidence. A reader has no way to tell which one to act on.

    The two are derived from different evidence, so neither is entitled to
    silently win. When they disagree, the *confident negative* is the half that
    must give: it is the one that sends an auditor to file a finding. The claim
    is demoted to informational and says plainly what it disagrees with, which
    still sends the reader to look — the outcome a genuine unguarded permit
    needs anyway.
    """
    protection = (mev.slippageProtection or "").lower()
    if not protection.startswith("present") or "deadline" not in protection:
        return
    for entry in sig.permitSites:
        if entry.note != _NO_DEADLINE_NOTE:
            continue
        entry.risk = "info"
        entry.note = (
            "permit deadline enforcement is UNCERTAIN: no deadline comparison "
            "was matched in the permit body, but mevExposure.slippageProtection "
            f"reports {mev.slippageProtection!r} for this target. Read the "
            "function before treating either as settled"
        )
