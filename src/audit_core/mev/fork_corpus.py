"""Canonical DeFi Reference Corpus Index & Unattended ``fork-delta`` Novelty Scorer (``MEV-104``).

Covers all 8 canonical DeFi reference protocol families required by Domain I v3.0 §2:
- Uniswap V2 / V3 / V4
- Curve Stableswap / Cryptoswap
- Balancer V2 / V3
- Aave V3
- Morpho Blue
- Compound V3
- Pendle
- OpenZeppelin & Solmate ERC-4626

Computes the ``fork-delta`` CFG novelty ratio over value-bearing functions:
- ``0%`` delta -> ``exact_clone`` (routing only, bypasses LLM/Z3 discovery).
- ``1%–35%`` localized delta in value-bearing functions -> highest Mechanism
  Asymmetry score ``A_mech``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.agent_tools.fork_delta import run_multi_language_fork_delta
from audit_core.facts.schema import FactBundle

_FORKBASES_DIR = Path(__file__).resolve().parent.parent / "json" / "forkbases"

_VALUE_BEARING_HINTS = (
    "swap",
    "mint",
    "burn",
    "skim",
    "sync",
    "deposit",
    "withdraw",
    "redeem",
    "borrow",
    "repay",
    "liquidat",
    "seize",
    "supply",
    "accrue",
    "harvest",
    "distribute",
    "settle",
    "auction",
    "claim",
    "exchange",
    "convert",
    "preview",
    "fee",
    "reserve",
    "balance",
    "share",
    "price",
    "rate",
    "decay",
    "hook",
    "beforeswap",
    "afterswap",
    "flash",
)

_SOL_FUNC_HDR_RE = re.compile(
    r"\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)([^{;]*)\{",
    re.DOTALL,
)
_CFG_TOKEN_RE = re.compile(
    r"\b(?:if|else|for|while|require|revert|assert|return|unchecked|assembly|"
    r"transfer|transferFrom|safeTransfer|safeTransferFrom|mint|burn|call|delegatecall|"
    r"block\.timestamp|block\.number|balanceOf|totalSupply|totalAssets|"
    r"mulDiv|mulDivDown|mulDivUp|mulWad|divWad|sqrt|fee|reserve\d*|kLast|getReserves|"
    r"convertToShares|convertToAssets|accrueInterest|exchangeRate)\b"
    r"|(?:\+=|-=|\*=|/=|<<|>>|==|!=|<=|>=|[+\-*/%])"
)


@dataclass(frozen=True, slots=True)
class ReferenceProtocolEntry:
    """Canonical DeFi reference protocol template in the Basanos Gate G2 corpus."""

    corpus_id: str
    family: str
    version: str
    contract_names: tuple[str, ...]
    canonical_functions: tuple[str, ...]
    value_bearing_functions: tuple[str, ...]
    # Normalized CFG structural tokens per value-bearing function for delta scoring.
    value_cfg_fingerprints: Mapping[str, tuple[str, ...]]


CANONICAL_DEFI_CORPUS: tuple[ReferenceProtocolEntry, ...] = (
    ReferenceProtocolEntry(
        corpus_id="uniswap-v2-pair-v1.0",
        family="uniswap_v2",
        version="1.0.0",
        contract_names=("UniswapV2Pair", "UniswapV2Factory"),
        canonical_functions=(
            "getReserves", "mint", "burn", "swap", "skim", "sync",
            "initialize", "token0", "token1", "kLast",
        ),
        value_bearing_functions=("mint", "burn", "swap", "skim", "sync"),
        value_cfg_fingerprints={
            "swap": ("require", "getReserves", "transfer", "balanceOf", "*", "-", ">=", "reserve0", "reserve1"),
            "mint": ("getReserves", "balanceOf", "-", "totalSupply", "sqrt", "mint"),
            "burn": ("balanceOf", "*", "/", "burn", "transfer"),
            "skim": ("balanceOf", "-", "transfer", "reserve0", "reserve1"),
            "sync": ("balanceOf", "reserve0", "reserve1"),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="uniswap-v3-pool-v1.0",
        family="uniswap_v3",
        version="1.0.0",
        contract_names=("UniswapV3Pool",),
        canonical_functions=(
            "swap", "mint", "burn", "collect", "flash", "observe", "slot0", "ticks",
        ),
        value_bearing_functions=("swap", "mint", "burn", "collect", "flash"),
        value_cfg_fingerprints={
            "swap": ("require", "while", "if", "mulDiv", "+=", "-=", "transfer", "fee"),
            "mint": ("require", "+=", "mulDiv", "balanceOf"),
            "burn": ("require", "-=", "mulDiv"),
            "flash": ("require", "mulDiv", "transfer", "balanceOf", ">="),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="uniswap-v4-hook-v1.0",
        family="uniswap_v4",
        version="1.0.0",
        contract_names=("PoolManager", "BaseHook"),
        canonical_functions=(
            "swap", "modifyLiquidity", "beforeSwap", "afterSwap",
            "beforeAddLiquidity", "afterAddLiquidity", "settle", "take", "unlock",
        ),
        value_bearing_functions=("swap", "beforeSwap", "afterSwap", "modifyLiquidity", "settle", "take"),
        value_cfg_fingerprints={
            "beforeSwap": ("if", "fee", "return"),
            "afterSwap": ("if", "fee", "return"),
            "swap": ("require", "beforeSwap", "afterSwap", "mulDiv", "+=", "-="),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="curve-stableswap-ng-v1.0",
        family="curve_stableswap",
        version="1.0.0",
        contract_names=("StableSwapNG", "CurveStableSwap"),
        canonical_functions=(
            "get_D", "get_y", "exchange", "add_liquidity", "remove_liquidity",
            "remove_liquidity_one_coin", "get_virtual_price", "A", "fee",
        ),
        value_bearing_functions=("exchange", "add_liquidity", "remove_liquidity", "get_y", "get_D"),
        value_cfg_fingerprints={
            "exchange": ("require", "get_y", "*", "/", "-", "fee", "transfer"),
            "get_y": ("for", "if", "*", "/", "+", "-"),
            "add_liquidity": ("get_D", "for", "*", "/", "mint"),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="curve-cryptoswap-ng-v1.0",
        family="curve_cryptoswap",
        version="1.0.0",
        contract_names=("TwocryptoNG", "TricryptoNG", "CurveCryptoSwap"),
        canonical_functions=(
            "exchange", "add_liquidity", "remove_liquidity", "price_scale",
            "price_oracle", "last_prices", "tweak_price", "fee",
        ),
        value_bearing_functions=("exchange", "add_liquidity", "remove_liquidity", "tweak_price"),
        value_cfg_fingerprints={
            "exchange": ("require", "fee", "*", "/", "-", "tweak_price", "transfer"),
            "tweak_price": ("if", "block.timestamp", "*", "/", "+"),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="balancer-v2-vault-v2.0",
        family="balancer_v2",
        version="2.0.0",
        contract_names=("Vault", "WeightedPool", "ComposableStablePool"),
        canonical_functions=(
            "swap", "batchSwap", "joinPool", "exitPool", "flashLoan",
            "getPoolTokens", "onSwap",
        ),
        value_bearing_functions=("swap", "batchSwap", "joinPool", "exitPool", "flashLoan", "onSwap"),
        value_cfg_fingerprints={
            "swap": ("require", "onSwap", "transfer", "*", "/", "-"),
            "flashLoan": ("for", "transfer", "balanceOf", ">=", "fee"),
            "onSwap": ("*", "/", "-", "fee"),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="balancer-v3-vault-v3.0",
        family="balancer_v3",
        version="3.0.0",
        contract_names=("BalancerVault", "BasePool", "VaultExtension"),
        canonical_functions=(
            "swap", "addLiquidity", "removeLiquidity", "unlock", "settle",
            "sendTo", "onBeforeSwap", "onAfterSwap", "computeDynamicSwapFeePercentage",
        ),
        value_bearing_functions=("swap", "addLiquidity", "removeLiquidity", "onBeforeSwap", "onAfterSwap"),
        value_cfg_fingerprints={
            "swap": ("require", "onBeforeSwap", "onAfterSwap", "mulDivDown", "fee"),
            "onAfterSwap": ("if", "fee", "return"),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="aave-v3-pool-v3.1",
        family="aave_v3",
        version="3.1.0",
        contract_names=("Pool", "LiquidationLogic", "SupplyLogic", "BorrowLogic"),
        canonical_functions=(
            "supply", "withdraw", "borrow", "repay", "liquidationCall",
            "flashLoan", "flashLoanSimple", "getReserveData", "getUserAccountData",
        ),
        value_bearing_functions=("supply", "withdraw", "borrow", "repay", "liquidationCall", "flashLoan"),
        value_cfg_fingerprints={
            "liquidationCall": ("require", "if", "*", "/", "transfer", "burn"),
            "supply": ("require", "transferFrom", "mint"),
            "withdraw": ("require", "burn", "transfer"),
            "flashLoan": ("require", "transfer", "balanceOf", ">=", "fee"),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="morpho-blue-v1.1",
        family="morpho_blue",
        version="1.1.0",
        contract_names=("Morpho", "MorphoBlue", "MorphoBlueLiquidation"),
        canonical_functions=(
            "supply", "withdraw", "borrow", "repay", "supplyCollateral",
            "withdrawCollateral", "liquidate", "flashLoan", "accrueInterest",
            "settleEpochAuction",
        ),
        value_bearing_functions=("supply", "withdraw", "borrow", "repay", "liquidate", "flashLoan", "accrueInterest"),
        value_cfg_fingerprints={
            "liquidate": ("require", "accrueInterest", "mulDivUp", "mulDivDown", "safeTransfer", "safeTransferFrom"),
            "accrueInterest": ("block.timestamp", "-", "if", "*", "/"),
            "flashLoan": ("require", "safeTransfer", "safeTransferFrom"),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="compound-v3-comet-v3.0",
        family="compound_v3",
        version="3.0.0",
        contract_names=("Comet", "CometCore"),
        canonical_functions=(
            "supply", "withdraw", "absorb", "buyCollateral", "isLiquidatable",
            "getPrice", "accrueAccount", "quoteCollateral",
        ),
        value_bearing_functions=("supply", "withdraw", "absorb", "buyCollateral", "quoteCollateral"),
        value_cfg_fingerprints={
            "absorb": ("require", "isLiquidatable", "for", "+=", "-="),
            "buyCollateral": ("require", "quoteCollateral", "transferFrom", "transfer"),
            "quoteCollateral": ("*", "/", "getPrice"),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="pendle-market-v3.0",
        family="pendle",
        version="3.0.0",
        contract_names=("PendleMarketV3", "SYBase", "PendleYieldToken"),
        canonical_functions=(
            "swapExactPtForSy", "swapSyForExactPt", "mint", "burn",
            "redeemRewards", "skim", "readState", "exchangeRate",
        ),
        value_bearing_functions=("swapExactPtForSy", "swapSyForExactPt", "mint", "burn", "redeemRewards"),
        value_cfg_fingerprints={
            "swapExactPtForSy": ("require", "block.timestamp", "*", "/", "fee", "transfer"),
            "swapSyForExactPt": ("require", "block.timestamp", "*", "/", "fee", "transfer"),
            "redeemRewards": ("for", "if", "transfer"),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="openzeppelin-erc4626-v5.0",
        family="openzeppelin_erc4626",
        version="5.0.0",
        contract_names=("ERC4626",),
        canonical_functions=(
            "asset", "totalAssets", "convertToShares", "convertToAssets",
            "maxDeposit", "previewDeposit", "deposit", "maxMint", "previewMint",
            "mint", "maxWithdraw", "previewWithdraw", "withdraw", "maxRedeem",
            "previewRedeem", "redeem",
        ),
        value_bearing_functions=("deposit", "mint", "withdraw", "redeem", "convertToShares", "convertToAssets", "totalAssets"),
        value_cfg_fingerprints={
            "deposit": ("previewDeposit", "transferFrom", "mint"),
            "withdraw": ("previewWithdraw", "burn", "transfer"),
            "redeem": ("previewRedeem", "burn", "transfer"),
            "convertToShares": ("mulDiv", "totalSupply", "totalAssets"),
            "convertToAssets": ("mulDiv", "totalSupply", "totalAssets"),
        },
    ),
    ReferenceProtocolEntry(
        corpus_id="solmate-erc4626-v6.0",
        family="solmate_erc4626",
        version="6.0.0",
        contract_names=("ERC4626", "SolmateERC4626"),
        canonical_functions=(
            "totalAssets", "convertToShares", "convertToAssets",
            "previewDeposit", "deposit", "previewMint", "mint",
            "previewWithdraw", "withdraw", "previewRedeem", "redeem",
            "beforeWithdraw", "afterDeposit",
        ),
        value_bearing_functions=("deposit", "mint", "withdraw", "redeem", "convertToShares", "convertToAssets"),
        value_cfg_fingerprints={
            "deposit": ("require", "previewDeposit", "safeTransferFrom", "mint", "afterDeposit"),
            "withdraw": ("previewWithdraw", "beforeWithdraw", "burn", "safeTransfer"),
            "redeem": ("require", "previewRedeem", "beforeWithdraw", "burn", "safeTransfer"),
            "convertToShares": ("totalSupply", "mulDivDown", "totalAssets"),
            "convertToAssets": ("totalSupply", "mulDivDown", "totalAssets"),
        },
    ),
)


def list_canonical_corpus_families() -> list[str]:
    """Return all canonical DeFi reference protocol families indexed for Gate G2."""
    return [entry.family for entry in CANONICAL_DEFI_CORPUS]


def load_forkbase_manifests() -> dict[str, list[str]]:
    """Load supplementary function-signature manifests from ``json/forkbases/`` when present."""
    out: dict[str, list[str]] = {}
    if not _FORKBASES_DIR.is_dir():
        return out
    for path in sorted(_FORKBASES_DIR.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        sigs: list[str] = []
        for contract in data.get("contracts") or []:
            for sig in contract.get("signatures") or []:
                name = str(sig).split("(", 1)[0].strip()
                if name:
                    sigs.append(name)
        if sigs:
            out[path.stem] = sorted(set(sigs))
    return out


def _find_matching_brace(text: str, open_pos: int) -> int:
    depth = 0
    in_str: str | None = None
    i = open_pos
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _strip_comments(source: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", no_block)


def extract_solidity_functions(source: str) -> dict[str, str]:
    """Extract mapping of ``function_name -> normalized_body`` from Solidity source."""
    cleaned = _strip_comments(source)
    funcs: dict[str, str] = {}
    for m in _SOL_FUNC_HDR_RE.finditer(cleaned):
        name = m.group(1)
        open_pos = m.end() - 1
        close_pos = _find_matching_brace(cleaned, open_pos)
        body = cleaned[open_pos + 1 : close_pos]
        funcs[name] = body
    return funcs


def _cfg_tokens(body: str) -> list[str]:
    return _CFG_TOKEN_RE.findall(body)


def _is_value_bearing(name: str, body: str, ref: ReferenceProtocolEntry | None) -> bool:
    if ref is not None and name in ref.value_bearing_functions:
        return True
    low = name.lower()
    if any(h in low for h in _VALUE_BEARING_HINTS):
        return True
    return bool(
        re.search(
            r"\b(?:transfer|transferFrom|safeTransfer|mint|burn|balanceOf|reserve|fee|shares|assets|collateral)\b",
            body,
        )
    )


def _match_canonical_reference(
    func_names: set[str],
    contract_hint: str = "",
    preferred_corpus_id: str = "",
) -> tuple[ReferenceProtocolEntry, float]:
    if preferred_corpus_id:
        for entry in CANONICAL_DEFI_CORPUS:
            if entry.corpus_id == preferred_corpus_id or entry.family == preferred_corpus_id:
                return entry, 1.0

    best_entry = CANONICAL_DEFI_CORPUS[0]
    best_score = -1.0
    low_hint = contract_hint.lower()

    for entry in CANONICAL_DEFI_CORPUS:
        ref_set = set(entry.canonical_functions)
        inter = len(func_names & ref_set)
        union = len(func_names | ref_set) or 1
        jacc = inter / union
        # Bonus if contract name matches reference contract name
        name_bonus = 0.25 if any(cn.lower() in low_hint for cn in entry.contract_names) else 0.0
        score = jacc + name_bonus
        if score > best_score:
            best_score = score
            best_entry = entry
    return best_entry, min(1.0, max(0.0, best_score))


def _token_multiset_delta(a: Sequence[str], b: Sequence[str]) -> float:
    """Symmetric multiset CFG token delta ratio in ``[0.0, 1.0]``."""
    if not a and not b:
        return 0.0
    counts_a: dict[str, int] = {}
    for tok in a:
        counts_a[tok] = counts_a.get(tok, 0) + 1
    counts_b: dict[str, int] = {}
    for tok in b:
        counts_b[tok] = counts_b.get(tok, 0) + 1
    all_keys = set(counts_a) | set(counts_b)
    diff = sum(abs(counts_a.get(k, 0) - counts_b.get(k, 0)) for k in all_keys)
    total = sum(max(counts_a.get(k, 0), counts_b.get(k, 0)) for k in all_keys)
    return 0.0 if total == 0 else diff / total


@dataclass(frozen=True, slots=True)
class ForkDeltaScore:
    """Gate G2 ``fork-delta`` classification and Mechanism Asymmetry score ``A_mech``."""

    fork_base: str
    fork_family: str
    corpus_similarity: float
    fork_delta_ratio: float
    classification: str  # "exact_clone" | "localized_value_delta" | "minimal_delta" | "novel_custom"
    routing_only: bool
    bypass_llm_z3: bool
    asymmetry_score: float
    value_bearing_functions: tuple[str, ...]
    modified_functions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fork_base": self.fork_base,
            "fork_family": self.fork_family,
            "corpus_similarity": round(self.corpus_similarity, 4),
            "fork_delta_ratio": round(self.fork_delta_ratio, 4),
            "classification": self.classification,
            "routing_only": self.routing_only,
            "bypass_llm_z3": self.bypass_llm_z3,
            "asymmetry_score": round(self.asymmetry_score, 4),
            "value_bearing_functions": list(self.value_bearing_functions),
            "modified_functions": list(self.modified_functions),
        }


def compute_asymmetry_score(fork_delta_ratio: float, *, modified_value_fn_count: int) -> tuple[str, bool, float]:
    """Map value-bearing ``fork_delta_ratio`` into ``(classification, bypass_llm_z3, A_mech)``.

    Per Domain I v3.0 §2 Gate G2:
    - ``0%`` structural delta -> ``exact_clone`` (routing only, bypasses LLM/Z3).
    - ``1%–35%`` localized delta in value-bearing functions -> highest Mechanism
      Asymmetry bonus (``0.85..1.00``).
    - ``> 35%`` -> ``novel_custom`` (``0.55..0.75``).
    """
    r = max(0.0, min(1.0, float(fork_delta_ratio)))
    if r == 0.0 or modified_value_fn_count == 0:
        return ("exact_clone", True, 0.05)
    if 0.01 <= r <= 0.35:
        # Peak bonus around 12%–22% localized delta inside value-bearing functions
        center_dist = abs(r - 0.16) / 0.19
        a_mech = 1.0 - 0.15 * min(1.0, center_dist)
        return ("localized_value_delta", False, round(a_mech, 4))
    if r < 0.01:
        return ("minimal_delta", False, 0.45)
    # > 35%: fully bespoke/novel implementation — still interesting, slightly lower fork-asymmetry bonus
    a_mech = max(0.55, 0.78 - 0.30 * (r - 0.35))
    return ("novel_custom", False, round(a_mech, 4))


def score_fork_delta(
    target_source: str,
    *,
    reference_source: str | None = None,
    preferred_corpus_id: str = "",
    contract_hint: str = "",
    repo: Path | None = None,
    base_dir: Path | None = None,
    fact_bundle: FactBundle | None = None,
) -> ForkDeltaScore:
    """Compute unattended Gate G2 ``fork-delta`` novelty score over value-bearing CFG functions.

    When ``reference_source`` is supplied (exact upstream comparison), computes exact
    CFG-token delta per value-bearing function between ``target_source`` and
    ``reference_source``. Otherwise compares against the closest matching protocol in
    :data:`CANONICAL_DEFI_CORPUS`.
    """
    target_funcs = extract_solidity_functions(target_source)
    ref_entry, sim = _match_canonical_reference(
        set(target_funcs.keys()),
        contract_hint=contract_hint or target_source[:400],
        preferred_corpus_id=preferred_corpus_id,
    )

    # Optional multi-language repo fork-delta cross-check when repo + base_dir provided
    if repo is not None and base_dir is not None:
        _ = run_multi_language_fork_delta(
            repo,
            base_dir=base_dir,
            fact_bundle=fact_bundle,
        )

    value_funcs = sorted(
        fn for fn, body in target_funcs.items() if _is_value_bearing(fn, body, ref_entry)
    )
    if not value_funcs:
        return ForkDeltaScore(
            fork_base=ref_entry.corpus_id,
            fork_family=ref_entry.family,
            corpus_similarity=sim,
            fork_delta_ratio=0.0,
            classification="exact_clone",
            routing_only=True,
            bypass_llm_z3=True,
            asymmetry_score=0.05,
            value_bearing_functions=(),
            modified_functions=(),
        )

    modified_funcs: list[str] = []
    fn_deltas: list[float] = []

    if reference_source is not None:
        ref_funcs = extract_solidity_functions(reference_source)
        for fn in value_funcs:
            t_body = " ".join(target_funcs[fn].split())
            r_body = " ".join(ref_funcs.get(fn, "").split())
            if fn not in ref_funcs:
                # Newly added value-bearing hook/helper function
                fn_deltas.append(1.0)
                modified_funcs.append(fn)
            elif t_body == r_body:
                fn_deltas.append(0.0)
            else:
                t_toks = _cfg_tokens(target_funcs[fn])
                r_toks = _cfg_tokens(ref_funcs[fn])
                delta = _token_multiset_delta(t_toks, r_toks)
                if delta == 0.0:
                    # Constant or expression tweaked without changing CFG operator histogram
                    delta = 0.08
                fn_deltas.append(delta)
                modified_funcs.append(fn)
    else:
        # Compare against canonical corpus CFG fingerprints
        for fn in value_funcs:
            t_toks = _cfg_tokens(target_funcs[fn])
            ref_fp = ref_entry.value_cfg_fingerprints.get(fn)
            if ref_fp is None:
                # Custom value-bearing function absent from canonical template
                fn_deltas.append(0.25)
                modified_funcs.append(fn)
            else:
                # Check subset difference vs canonical fingerprint
                t_set = set(t_toks)
                r_set = set(ref_fp)
                extra = t_set - r_set
                missing = r_set - t_set
                union = len(t_set | r_set) or 1
                delta = len(extra | missing) / union
                fn_deltas.append(delta)
                if delta > 0.0:
                    modified_funcs.append(fn)

    overall_delta = sum(fn_deltas) / len(fn_deltas) if fn_deltas else 0.0
    classification, bypass_llm_z3, a_mech = compute_asymmetry_score(
        overall_delta,
        modified_value_fn_count=len(modified_funcs),
    )

    return ForkDeltaScore(
        fork_base=ref_entry.corpus_id,
        fork_family=ref_entry.family,
        corpus_similarity=sim,
        fork_delta_ratio=overall_delta,
        classification=classification,
        routing_only=bypass_llm_z3,
        bypass_llm_z3=bypass_llm_z3,
        asymmetry_score=a_mech,
        value_bearing_functions=tuple(value_funcs),
        modified_functions=tuple(sorted(set(modified_funcs))),
    )
