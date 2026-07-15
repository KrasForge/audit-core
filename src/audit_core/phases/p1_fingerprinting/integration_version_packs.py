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

# Cap on how many hazards the runner serialises into the artifact array. The
# ``summary`` counts still describe the *full* set and flag ``truncated`` so a
# consumer can reconcile ``len(array)`` against ``summary.total``. (#1832)
_HAZARD_CAP = 200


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


def _enclosing_function_body(text: str, pos: int) -> str:
    """Body of the function that *pos* belongs to (brace-matched).

    Handles both a trigger inside a function body (e.g. ``pool.slot0()``) and a
    trigger AT the ``function`` keyword itself (e.g. a ``function
    uniswapV3SwapCallback`` declaration) — the ``+ 8`` upper bound lets rfind
    pick up a ``function`` token that starts exactly at *pos*. Falls back to a
    ±window slice when no function boundary is found, so a guard search is scoped
    to a single function rather than the whole file.

    A bodiless interface/abstract declaration (``function foo(...) external;``)
    has no body of its own, so brace-matching from the *next* ``{`` would jump
    into an unrelated later function — also falls back to the ±window in that
    case so the guard is never read from the wrong body. (#1832)
    """
    start = text.rfind("function", 0, pos + 8)
    if start == -1:
        return text[max(0, pos - 300):pos + 300]
    brace = text.find("{", start)
    if brace == -1:
        return text[start:pos + 300]
    # A terminating ``;`` before the next ``{`` marks a bodiless declaration:
    # the brace we found belongs to a later function, not this one. (#1832)
    semi = text.find(";", start)
    if semi != -1 and semi < brace:
        return text[max(0, pos - 300):pos + 300]
    depth, i = 0, brace
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[brace:i + 1]
        i += 1
    return text[brace:]


def scan_integration_hazards(
    repo: Path,
    scope: dict,
) -> list[IntegrationHazard]:
    """Scan sources for version-specific integration hazards."""
    from audit_core.phases.p1_fingerprinting.fork_delta import (
        _blank_block_comments,
    )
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

        # Blank block comments in place (preserve newlines) so hazard.line stays
        # accurate — deleting them shifted every subsequent line number. (#950)
        cleaned = _blank_block_comments(raw)
        cleaned = re.sub(r"//[^\n]*", "", cleaned)

        for pack in _PACKS:
            if not any(re.search(p, cleaned) for p in pack["detect"]):
                continue
            for hz in pack["hazards"]:
                trigger = re.compile(hz["trigger"], re.MULTILINE)
                guard_re = re.compile(hz["guard"])
                for tm in trigger.finditer(cleaned):
                    # A ``function <name>`` trigger that lands on a bodiless
                    # interface/abstract declaration (``function foo(...) external;``)
                    # is an ABI declaration, not an implementation: it carries no
                    # hazard and its guard would be misread from a later function's
                    # body. Skip it. Method-call triggers (``.slot0(``) never start
                    # with ``function`` and are unaffected. (#1832)
                    if tm.group(0).startswith("function"):
                        next_brace = cleaned.find("{", tm.start())
                        next_semi = cleaned.find(";", tm.start())
                        if next_semi != -1 and (next_brace == -1 or next_semi < next_brace):
                            continue
                    line_no = cleaned.count("\n", 0, tm.start()) + 1
                    key = (rel, pack["version"], line_no, hz["hazard"])
                    if key in seen:
                        continue
                    seen.add(key)
                    # Scope the guard search to the trigger's own function body,
                    # so an unrelated require/onlyOwner elsewhere in the file does
                    # not downgrade an unguarded callback critical→low. (#898)
                    body = _enclosing_function_body(cleaned, tm.start())
                    guard_found = bool(guard_re.search(body))
                    risk = "low" if guard_found else hz["risk"]
                    note = hz["note"]
                    if guard_found:
                        note = f"{note} (mitigating guard present)"
                    hazards.append(IntegrationHazard(
                        protocol=pack["protocol"],
                        version=pack["version"],
                        file=rel,
                        line=line_no,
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
    emitted = hazards[:_HAZARD_CAP]
    return {
        "integrationHazards": [asdict(h) for h in emitted],
        "summary": {
            # Counts describe the full hazard set; the array is capped at
            # _HAZARD_CAP. ``returned``/``truncated`` let a consumer reconcile
            # ``len(array)`` against ``total`` instead of reading the difference
            # as a bug. (#1832)
            "total": len(hazards),
            "critical": sum(1 for h in hazards if h.risk == "critical"),
            "high": sum(1 for h in hazards if h.risk == "high"),
            "unguarded": sum(1 for h in hazards if not h.guardFound),
            "returned": len(emitted),
            "truncated": len(hazards) > _HAZARD_CAP,
            "protocols": protocols,
        },
    }
