"""
Integration Version Packs — Composability Feature 12 (part B).

Detects which external protocols (and versions) the target composes with,
then emits version-specific known-dangerous integration hazards. A generic
"external call" classification misses that, e.g., a Uniswap v3 ``slot0`` read
is single-block manipulable while a v2 ``getReserves`` read is sandwichable,
or that a ``uniswapV3SwapCallback`` must verify the caller is the canonical
pool.

Output: ``integration-hazards.json`` → ``{"integrationHazards": [...], "summary": {...}}``
Also invocable via the ``integration-packs-scan`` CLI command and MCP tool.
"""

from __future__ import annotations

import re
from dataclasses import asdict
from pathlib import Path

from audit_core.models import IntegrationHazard
from audit_core.runner import log

PHASE = "1.2.6"


def _log(msg: str) -> None:
    log(PHASE, msg)


# Each pack: protocol + version, detection hints (any match ⇒ pack applies),
# and a list of hazards. Each hazard has a per-line ``trigger`` pattern, a
# file-level ``guard`` pattern that (if present) means the hazard is mitigated,
# a human ``requiredGuard`` description, a base ``risk``, and a ``note``.
_PACKS: list[dict] = [
    {
        "protocol": "uniswap", "version": "v2",
        "detect": [r"IUniswapV2Pair", r"IUniswapV2Router", r"UniswapV2"],
        "hazards": [
            {
                "trigger": r"\.getReserves\s*\(",
                "guard": r"\btwap\b|\bobserve\b|\bconsult\b",
                "hazard": "getReserves() used as a price source",
                "requiredGuard": "time-weighted price / independent oracle",
                "risk": "high",
                "note": "Uniswap v2 spot reserves are sandwichable; do not price off getReserves()",
            },
        ],
    },
    {
        "protocol": "uniswap", "version": "v3",
        "detect": [r"IUniswapV3Pool", r"uniswapV3SwapCallback", r"IUniswapV3"],
        "hazards": [
            {
                "trigger": r"\.slot0\s*\(",
                "guard": r"\.observe\s*\(|\bconsult\b|\btwap\b",
                "hazard": "slot0() spot price used",
                "requiredGuard": "TWAP via observe()",
                "risk": "high",
                "note": "Uniswap v3 slot0 is single-block manipulable; use observe()/TWAP",
            },
            {
                "trigger": r"function\s+uniswapV3SwapCallback",
                "guard": r"require\s*\(\s*msg\.sender|CallbackValidation|verifyCallback",
                "hazard": "uniswapV3SwapCallback without caller verification",
                "requiredGuard": "verify msg.sender is the canonical pool",
                "risk": "critical",
                "note": "swap/mint callbacks must verify the caller is the expected pool or funds can be stolen",
            },
        ],
    },
    {
        "protocol": "uniswap", "version": "v4",
        "detect": [r"IPoolManager", r"unlockCallback", r"IHooks", r"BaseHook"],
        "hazards": [
            {
                "trigger": r"function\s+unlockCallback",
                "guard": r"require\s*\(\s*msg\.sender\s*==\s*(address\()?\s*poolManager|onlyPoolManager",
                "hazard": "unlockCallback without PoolManager authorization",
                "requiredGuard": "restrict caller to the PoolManager",
                "risk": "critical",
                "note": "Uniswap v4 unlock/callback must be gated to the PoolManager",
            },
            {
                "trigger": r"function\s+(beforeSwap|afterSwap|beforeAddLiquidity)",
                "guard": r"onlyPoolManager|require\s*\(\s*msg\.sender\s*==",
                "hazard": "hook entrypoint without PoolManager authorization",
                "requiredGuard": "gate hooks to the PoolManager; validate hookData",
                "risk": "high",
                "note": "v4 hooks receive attacker-influenced hookData and must restrict the caller",
            },
        ],
    },
    {
        "protocol": "aave", "version": "v2",
        "detect": [r"ILendingPool", r"LendingPoolAddressesProvider"],
        "hazards": [
            {
                "trigger": r"function\s+executeOperation",
                "guard": r"require\s*\(\s*msg\.sender|initiator\s*==\s*address\(this\)",
                "hazard": "flash-loan executeOperation without initiator/pool validation",
                "requiredGuard": "verify caller is the LendingPool and initiator is self",
                "risk": "critical",
                "note": "Aave v2 flash-loan callback must validate msg.sender and initiator",
            },
        ],
    },
    {
        "protocol": "aave", "version": "v3",
        "detect": [r"\bIPool\b", r"IPoolAddressesProvider", r"IAaveOracle"],
        "hazards": [
            {
                "trigger": r"function\s+executeOperation",
                "guard": r"require\s*\(\s*msg\.sender|initiator\s*==\s*address\(this\)",
                "hazard": "flash-loan executeOperation without initiator/pool validation",
                "requiredGuard": "verify caller is the Pool and initiator is self",
                "risk": "critical",
                "note": "Aave v3 flash-loan callback must validate msg.sender and initiator",
            },
        ],
    },
    {
        "protocol": "balancer", "version": "v2",
        "detect": [r"IVault", r"balancerVault", r"IBalancer"],
        "hazards": [
            {
                "trigger": r"\.getPoolTokens\s*\(|\.getRate\s*\(",
                "guard": r"ensureNotInVaultContext|VaultReentrancyLib|reentrancy",
                "hazard": "Balancer pool read without read-only reentrancy guard",
                "requiredGuard": "VaultReentrancyLib.ensureNotInVaultContext()",
                "risk": "high",
                "note": "Balancer v2 pool reads are read-only-reentrancy prone during join/exit",
            },
        ],
    },
    {
        "protocol": "morpho", "version": "blue",
        "detect": [r"IMorpho", r"onMorpho"],
        "hazards": [
            {
                "trigger": r"function\s+onMorpho\w+",
                "guard": r"require\s*\(\s*msg\.sender\s*==\s*address\(\s*MORPHO|onlyMorpho",
                "hazard": "Morpho callback without caller authorization",
                "requiredGuard": "restrict callback caller to the Morpho singleton",
                "risk": "high",
                "note": "Morpho callbacks must verify msg.sender is the Morpho contract",
            },
        ],
    },
    {
        "protocol": "compound", "version": "v2",
        "detect": [r"CToken", r"ICErc20", r"Comptroller"],
        "hazards": [
            {
                "trigger": r"\.exchangeRateStored\s*\(",
                "guard": r"exchangeRateCurrent|accrueInterest",
                "hazard": "exchangeRateStored() read without accrual",
                "requiredGuard": "use exchangeRateCurrent() or accrueInterest() first",
                "risk": "medium",
                "note": "Compound v2 exchangeRateStored is stale until interest is accrued",
            },
        ],
    },
]


def detect_integrations(text: str) -> list[tuple[str, str]]:
    """Return the ``(protocol, version)`` pairs the source appears to integrate."""
    found: list[tuple[str, str]] = []
    for pack in _PACKS:
        if any(re.search(p, text) for p in pack["detect"]):
            found.append((pack["protocol"], pack["version"]))
    return found


def scan_integration_hazards(
    repo: Path,
    scope: dict,
) -> list[IntegrationHazard]:
    """Scan sources for version-specific integration hazards."""
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _collect_source_files,
    )

    _log("scanning integration version packs")

    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])

    hazards: list[IntegrationHazard] = []
    seen: set[tuple[str, str, int, str]] = set()

    for f in _collect_source_files(repo):
        rel = str(f.relative_to(repo))
        if in_scope and not any(rel.startswith(s) for s in in_scope):
            continue
        if any(rel.startswith(s) for s in out_scope):
            continue
        try:
            raw = f.read_text(errors="replace")
        except OSError:
            continue

        cleaned = re.sub(r"/\*.*?\*/", "", raw, flags=re.DOTALL)
        cleaned = re.sub(r"//[^\n]*", "", cleaned)

        for pack in _PACKS:
            if not any(re.search(p, cleaned) for p in pack["detect"]):
                continue
            lines = cleaned.splitlines()
            for hz in pack["hazards"]:
                guard_found = bool(re.search(hz["guard"], cleaned))
                trigger = re.compile(hz["trigger"])
                for i, line in enumerate(lines):
                    if not trigger.search(line):
                        continue
                    key = (rel, pack["version"], i + 1, hz["hazard"])
                    if key in seen:
                        continue
                    seen.add(key)
                    risk = "low" if guard_found else hz["risk"]
                    note = hz["note"]
                    if guard_found:
                        note = f"{note} (mitigating guard present)"
                    hazards.append(IntegrationHazard(
                        protocol=pack["protocol"],
                        version=pack["version"],
                        file=rel,
                        line=i + 1,
                        hazard=hz["hazard"],
                        requiredGuard=hz["requiredGuard"],
                        guardFound=guard_found,
                        risk=risk,
                        note=note,
                    ))

    _log(f"found {len(hazards)} integration hazards")
    return hazards


def run_integration_packs_scan(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Standalone runner → dict ready for JSON serialisation."""
    hazards = scan_integration_hazards(repo, scope)
    protocols = sorted({f"{h.protocol}-{h.version}" for h in hazards})
    return {
        "integrationHazards": [asdict(h) for h in hazards[:200]],
        "summary": {
            "total": len(hazards),
            "critical": sum(1 for h in hazards if h.risk == "critical"),
            "high": sum(1 for h in hazards if h.risk == "high"),
            "unguarded": sum(1 for h in hazards if not h.guardFound),
            "protocols": protocols,
        },
    }
