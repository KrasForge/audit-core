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
from dataclasses import asdict, dataclass
from pathlib import Path

from audit_core.models import IntegrationHazard
from audit_core.runner import log
from audit_core.sol_scope import rebase_scope_to_repo

PHASE = "1.2.6"

# Cap on how many hazards the runner serialises into the artifact array. The
# ``summary`` counts still describe the *full* set and flag ``truncated`` so a
# consumer can reconcile ``len(array)`` against ``summary.total``. (#1832)
# The set is severity-ordered before the cap applies, so what the array keeps is
# the most severe, not the first files off the filesystem walk. (#2852)
_HAZARD_CAP = 200


def _log(msg: str) -> None:
    log(PHASE, msg)


# Ranking used to order hazards before the array is capped, so the cap keeps the
# most severe rather than whichever files the filesystem walk happened to visit
# first. (#2852)
_RISK_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _hazard_order(h: IntegrationHazard) -> tuple[int, str, int, str]:
    """Sort key: most severe first, then a stable (file, line, hazard)."""
    return (_RISK_RANK.get(h.risk, 4), h.file, h.line, h.hazard)


# A correct caller check is written many ways: ``require(msg.sender == X)``, a
# custom-error ``if (msg.sender != X) revert NotX();``, or an ``onlyX`` modifier.
# The guards used to demand one hardcoded identifier spelling (``poolManager``,
# ``MORPHO``), so a fully-correct ``require(msg.sender == address(POOL_MANAGER))``
# read as unguarded and stayed critical. Match the *shape* of the check instead
# (guards are also compiled case-insensitively below). (#2902)
_CALLER_CHECK = r"require\s*\(\s*msg\.sender\s*==|if\s*\(\s*msg\.sender\s*!="

# LayerZero's own ``OAppReceiver`` writes its endpoint check with the operands
# the other way round -- ``if (address(endpoint) != msg.sender) revert
# OnlyEndpoint(msg.sender);`` -- and ``_CALLER_CHECK`` only recognises
# ``msg.sender`` on the LEFT. An override that copies the base contract's own
# spelling is correctly guarded and must not read as unauthenticated, so the
# LayerZero pack accepts either operand order. Kept as its own constant rather
# than widened into ``_CALLER_CHECK``: the other packs' guard verdicts are not
# this pack's to change. (#3838)
_ENDPOINT_CHECK = rf"{_CALLER_CHECK}|[!=]=\s*msg\.sender|onlyEndpoint"


def _univ3_callback_hazard(kind: str) -> dict:
    """Hazard entry for one of the Uniswap-v3 pay-back callbacks.

    The swap, mint and flash callbacks are the same trust problem — an
    unauthenticated caller invokes them with a forged amount-owed and the
    contract pays out — but the pack only triggered on ``uniswapV3SwapCallback``
    even though its own note said "swap/mint callbacks", so unauthenticated
    ``uniswapV3MintCallback`` / ``uniswapV3FlashCallback`` implementations were
    reported nowhere. (#2899)
    """
    return {
        "trigger": rf"function\s+uniswapV3{kind}Callback",
        "guard": rf"{_CALLER_CHECK}|CallbackValidation|verifyCallback",
        "hazard": f"uniswapV3{kind}Callback without caller verification",
        "requiredGuard": "verify msg.sender is the canonical pool",
        "risk": "critical",
        "note": (
            "swap/mint/flash callbacks must verify the caller is the expected "
            "pool or funds can be stolen"
        ),
    }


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
                # The proof is usually one frame up, not in the body that calls
                # `getReserves()`. A contract that maintains a cumulative-price
                # accumulator, or verifies a signed/Merkle/ZK price proof, is not
                # reading spot — and the two Mochi CSSR sites, which ARE the
                # correct half of that protocol's pricing, got the identical
                # `high` verdict as four genuinely naive LP-adapter spot reads.
                # An auditor who checks the first, finds it proof-backed, and
                # concludes the rule is noisy will dismiss the four real ones
                # with it. (#3566)
                "fileGuard": (
                    r"\bprice[01]CumulativeLast\b|\bobservations?\b"
                    r"|\bobservationCardinality\b|\bblockTimestampLast\b"
                    r"|\bverifyProof\b|\bMerkleP\w*Verifier\b"
                    r"|\bBlockVerifier\b|\bgetStateRoot\b"
                ),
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
            _univ3_callback_hazard("Swap"),
            _univ3_callback_hazard("Mint"),
            _univ3_callback_hazard("Flash"),
        ],
    },
    {
        "protocol": "uniswap", "version": "v4",
        "detect": [r"IPoolManager", r"unlockCallback", r"IHooks", r"BaseHook"],
        "hazards": [
            {
                "trigger": r"function\s+unlockCallback",
                "guard": rf"{_CALLER_CHECK}|onlyPoolManager|onlyManager",
                "hazard": "unlockCallback without PoolManager authorization",
                "requiredGuard": "restrict caller to the PoolManager",
                "risk": "critical",
                "note": "Uniswap v4 unlock/callback must be gated to the PoolManager",
            },
            {
                # All ten hook entrypoints are equally callable by anyone with
                # attacker-chosen hookData; the trigger used to name only
                # beforeSwap/afterSwap/beforeAddLiquidity, so an ungated
                # afterAddLiquidity / before|afterRemoveLiquidity /
                # before|afterDonate / before|afterInitialize was never
                # checked. (#2905)
                "trigger": (
                    r"function\s+(before|after)"
                    r"(Initialize|AddLiquidity|RemoveLiquidity|Swap|Donate)\b"
                ),
                "guard": rf"{_CALLER_CHECK}|onlyPoolManager|onlyManager",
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
                "guard": rf"{_CALLER_CHECK}|initiator\s*==\s*address\(this\)",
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
                "guard": rf"{_CALLER_CHECK}|initiator\s*==\s*address\(this\)",
                "hazard": "flash-loan executeOperation without initiator/pool validation",
                "requiredGuard": "verify caller is the Pool and initiator is self",
                "risk": "critical",
                "note": "Aave v3 flash-loan callback must validate msg.sender and initiator",
            },
        ],
    },
    {
        "protocol": "balancer", "version": "v2",
        # A bare ``IVault`` is the name thousands of unrelated vault protocols
        # give their own interface, and ``.getRate()`` is just as generic — the
        # pair produced a spurious "Balancer read-only reentrancy" high on code
        # that has never heard of Balancer. Require a Balancer-specific token
        # instead. (#2907)
        "detect": [
            r"IBalancer", r"balancerVault", r"@balancer-labs",
            r"VaultReentrancyLib", r"WeightedPool", r"IBasePool",
            r"\.getPoolTokens\s*\(",
        ],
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
                "guard": rf"{_CALLER_CHECK}|onlyMorpho",
                "hazard": "Morpho callback without caller authorization",
                "requiredGuard": "restrict callback caller to the Morpho singleton",
                "risk": "high",
                "note": "Morpho callbacks must verify msg.sender is the Morpho contract",
            },
        ],
    },
    {
        # There was no LayerZero pack at all, so a target built entirely on
        # LayerZero v2 OFT/OApp -- three Foundry roots, `lib/layerzero-v2` and
        # `lib/devtools` vendored as submodules, every bridged token an
        # `OFTCore`/`OFTAdapter` subclass -- reported "0 integrations, 0
        # integration hazards". That is not a narrow detector staying quiet:
        # the whole point of this pass is naming what the target composes
        # with, and it named nothing about the target's single largest
        # external dependency. (#3838)
        #
        # Scoped to **v2** deliberately. Every token below is one v1 does not
        # have: v1 is `@layerzerolabs/solidity-examples`, `LzApp` /
        # `NonblockingLzApp`, `ILayerZeroEndpoint` (no `V2`), `ProxyOFT`, and
        # its `lzReceive` takes `(uint16, bytes, uint64, bytes)` rather than an
        # `Origin`. A shared token (`OFTCore`, which both generations spell the
        # same) is left out rather than have the pack report a v1 target as v2.
        "protocol": "layerzero", "version": "v2",
        "detect": [
            r"ILayerZeroEndpointV2", r"@layerzerolabs/oapp-evm",
            r"@layerzerolabs/oft-evm", r"@layerzerolabs/lz-evm-protocol-v2",
            r"\bOApp(Core|Sender|Receiver)\b", r"\bIOApp\w*\b",
            r"\bOFTAdapter", r"\bMessagingFee\b", r"\bSendParam\b",
            r"Origin\s+calldata",
        ],
        "hazards": [
            {
                "trigger": r"function\s+lzReceive\s*\(",
                "guard": _ENDPOINT_CHECK,
                "hazard": "lzReceive without endpoint-caller verification",
                "requiredGuard": (
                    "verify msg.sender is the LayerZero endpoint, and "
                    "_origin.sender is the configured peer"
                ),
                "risk": "critical",
                "note": (
                    "LayerZero v2 delivers a message by calling lzReceive; the "
                    "OAppReceiver base reverts unless msg.sender is the endpoint "
                    "and _origin.sender is the peer for that source eid. An "
                    "override that implements lzReceive itself and drops those "
                    "checks lets anyone deliver a forged cross-chain message"
                ),
            },
            {
                "trigger": r"function\s+lzCompose\s*\(",
                "guard": _ENDPOINT_CHECK,
                "hazard": "lzCompose without endpoint-caller verification",
                "requiredGuard": (
                    "verify msg.sender is the LayerZero endpoint, and _from is "
                    "the OApp that composed the message"
                ),
                "risk": "critical",
                "note": (
                    "an IOAppComposer's lzCompose has no base implementation to "
                    "inherit the check from: unless it verifies msg.sender is "
                    "the endpoint and _from is the expected OApp, anyone can "
                    "call it with an attacker-built compose payload"
                ),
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
    """Signature *and* body of the function that *pos* belongs to.

    Handles both a trigger inside a function body (e.g. ``pool.slot0()``) and a
    trigger AT the ``function`` keyword itself (e.g. a ``function
    uniswapV3SwapCallback`` declaration) — the ``+ 8`` upper bound lets rfind
    pick up a ``function`` token that starts exactly at *pos*. Falls back to a
    ±window slice when no function boundary is found, so a guard search is scoped
    to a single function rather than the whole file.

    The span starts at the ``function`` keyword, not at the body's ``{``, so the
    modifier list is part of it. It used to start at the brace, which put every
    modifier out of reach: the ``onlyPoolManager`` / ``onlyMorpho`` guard
    alternatives could never match and an idiomatically-gated v4 hook or Morpho
    callback was reported unauthorized at critical/high. (#2728)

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
                return text[start:i + 1]
        i += 1
    return text[start:]


def scan_integrations_and_hazards(
    repo: Path,
    scope: dict,
) -> tuple[list[tuple[str, str]], list[IntegrationHazard]]:
    """Scan sources for the integrated ``(protocol, version)`` pairs *and* the
    version-specific hazards.

    The two travel together because the pack set that decides applicability is
    exactly the set of detected integrations — a caller that wants "what does
    this target compose with" must not have to re-walk and re-read the sources
    to get it. (#3068)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import (
        _blank_block_comments,
    )
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        _collect_source_files,
    )

    _log("scanning integration version packs")

    # A multi-root engagement's scope.json is rooted at the container while this
    # runs per root, so every prefix test below would be false for every file
    # and the scan would report zero integrations on a target full of them.
    # (#3742)
    rebased = rebase_scope_to_repo(scope, repo)
    if rebased is not scope:
        _log(f"re-rooted scope paths onto sub-repo {repo.name}/")
        scope = rebased

    # An explicit ``null`` in scope.json is not an absent key, so ``or []``
    # rather than a ``get`` default — otherwise the filter iterates None.
    # Individual entries need the same treatment: a partially-filled scope
    # (``{"outOfScope": [null]}``) handed a non-str to ``startswith`` and aborted
    # the whole phase with a TypeError, so no integration-hazards.json was
    # written at all. Drop non-str entries the way ``skeleton._in_scope``
    # does. (#3066)
    in_scope: list[str] = [
        s for s in (scope.get("inScope") or []) if isinstance(s, str)
    ]
    out_scope: list[str] = [
        s for s in (scope.get("outOfScope") or []) if isinstance(s, str)
    ]

    # Read and comment-strip every in-scope file up front. The walk is sorted so
    # the result — and in particular which hazards survive the array cap — is
    # reproducible across clones; ``_collect_source_files`` returns an unsorted
    # ``rglob``. (#2852)
    sources: list[tuple[str, str]] = []
    for f in sorted(_collect_source_files(repo)):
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
        sources.append((rel, cleaned))

    # Pack applicability is decided repo-wide, not per file: the interface import
    # that identifies the integration normally sits in a base contract while the
    # dangerous call sits in a derived contract in another file. Gating each file
    # on its OWN detect tokens exempted both of them, so an unguarded
    # single-block-manipulable ``pool.slot0()`` in a derived contract was
    # reported nowhere. (#2908)
    applicable = [
        pack for pack in _PACKS
        if any(re.search(p, text) for _rel, text in sources for p in pack["detect"])
    ]

    hazards: list[IntegrationHazard] = []
    # Keyed on the PROTOCOL, not the version, and mapped to the hazard already
    # emitted so a second pack for the same protocol merges into it rather than
    # appending a duplicate. (#3067)
    seen: dict[tuple[str, str, int, str], IntegrationHazard] = {}

    for rel, cleaned in sources:
        for pack in applicable:
            for hz in pack["hazards"]:
                trigger = re.compile(hz["trigger"], re.MULTILINE)
                # Guards match case-insensitively so a check written against
                # ``POOL_MANAGER``/``Morpho`` is not read as unguarded. (#2902)
                guard_re = re.compile(hz["guard"], re.IGNORECASE)
                file_guard_re = (
                    re.compile(hz["fileGuard"], re.IGNORECASE)
                    if hz.get("fileGuard") else None)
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
                    # The key carried the version, so a migration adapter that
                    # imports both ``ILendingPool`` (v2) and
                    # ``IPoolAddressesProvider`` (v3) made the aave v2 and v3
                    # packs — whose hazard text is identical — each emit the same
                    # ``executeOperation`` critical at the same file:line,
                    # inflating summary.total/critical and listing one bug twice
                    # in the report. Key on the protocol and collapse the
                    # duplicate into a single hazard that names both candidate
                    # versions; which one this callsite belongs to is not
                    # decidable from the source. (#3067)
                    key = (rel, pack["protocol"], line_no, hz["hazard"])
                    prior = seen.get(key)
                    if prior is not None:
                        versions = prior.version.split("/")
                        if pack["version"] not in versions:
                            prior.version = "/".join(sorted(
                                versions + [pack["version"]]
                            ))
                        continue
                    # Scope the guard search to the trigger's own function body,
                    # so an unrelated require/onlyOwner elsewhere in the file does
                    # not downgrade an unguarded callback critical→low. (#898)
                    body = _enclosing_function_body(cleaned, tm.start())
                    guard_found = bool(guard_re.search(body))
                    # A file-scope guard is weaker evidence than an in-body one,
                    # so it downgrades rather than clearing: the reserve read may
                    # still be the spot half of a contract that also keeps an
                    # accumulator. `medium` says "separate these by hand", which
                    # is the honest verdict; `high` said they are the same
                    # finding. (#3566)
                    file_guard = bool(
                        not guard_found and file_guard_re
                        and file_guard_re.search(cleaned))
                    risk = (
                        "low" if guard_found
                        else "medium" if file_guard and hz["risk"] == "high"
                        else hz["risk"])
                    note = hz["note"]
                    if guard_found:
                        note = f"{note} (mitigating guard present)"
                    elif file_guard:
                        note = (
                            f"{note}. This contract also maintains "
                            f"cumulative-price / proof-verification state, so "
                            f"this read may be one endpoint of a proof-backed "
                            f"TWAP rather than a spot price. Downgraded from "
                            f"{hz['risk']}: confirm which it is"
                        )
                    hazard = IntegrationHazard(
                        protocol=pack["protocol"],
                        version=pack["version"],
                        file=rel,
                        line=line_no,
                        hazard=hz["hazard"],
                        requiredGuard=hz["requiredGuard"],
                        guardFound=guard_found,
                        risk=risk,
                        note=note,
                    )
                    # Packs that collapse here share their hazard text, hence the
                    # same guard shape, so the first pack's guard verdict stands
                    # for the merged entry; only ``version`` accumulates. (#3067)
                    seen[key] = hazard
                    hazards.append(hazard)

    # Order most-severe-first before anyone slices this list: the artifact array
    # is capped, and keeping whichever hazards the filesystem walk yielded first
    # silently dropped criticals behind 200 low/high entries from earlier
    # files. (#2852)
    hazards.sort(key=_hazard_order)
    integrations = [(pack["protocol"], pack["version"]) for pack in applicable]
    _log(
        f"found {len(integrations)} integrations, "
        f"{len(hazards)} integration hazards"
    )
    return integrations, hazards


def scan_integration_hazards(
    repo: Path,
    scope: dict,
) -> list[IntegrationHazard]:
    """Scan sources for version-specific integration hazards."""
    return scan_integrations_and_hazards(repo, scope)[1]


def run_integration_packs_scan(
    repo: Path,
    scope: dict,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Standalone runner → dict ready for JSON serialisation."""
    # ``scan_integrations_and_hazards`` returns the set already severity-ordered,
    # so the cap keeps the criticals rather than evicting them. (#2852)
    integrations, hazards = scan_integrations_and_hazards(repo, scope)
    # ``protocols`` was derived from the hazard list, so a protocol the target
    # demonstrably composes with but happens to use *correctly* — a Uniswap-v3
    # price read through ``observe()``, no callbacks — vanished: the artifact
    # claimed the target composes with nothing while ``detect_integrations`` on
    # the same source returns ``uniswap v3``, and the composability/threat-model
    # consumers that read this key saw no dependency at all. Derive it from the
    # packs that actually matched, and keep the (narrower) "produced a hazard"
    # view under its own key so neither question needs the other's answer.
    # (#3068)
    protocols = sorted({f"{p}-{v}" for p, v in integrations})
    hazard_protocols = sorted({f"{h.protocol}-{h.version}" for h in hazards})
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
            # Every detected integration, hazard or not (#3068); the subset that
            # produced at least one hazard stays available separately.
            "protocols": protocols,
            "hazardProtocols": hazard_protocols,
        },
    }


# ── the callback surface, recoverable from bytecode alone (#3635) ──────────
#
# The hazard packs above are regex over `.sol`, so a bytecode-only target gets
# none of this knowledge — and composability is precisely where the source is
# missing. But one half of it needs no source at all: the presence of a
# well-known CALLBACK selector in a deployed dispatcher is a hard signal that
# this contract is a callee in somebody else's control flow. The caller is
# untrusted by default, and every one of these needs caller verification.
#
# Keyed by SIGNATURE, not by hex: the selector is derived, so a typo produces a
# selector that matches nothing rather than one that silently matches the wrong
# function. Kept in this module, beside the packs, so the two bodies of
# integration knowledge cannot drift apart.

@dataclass(frozen=True)
class CallbackEntry:
    """One inbound callback and what composing into it obliges you to check."""

    signature: str
    integration: str
    requiredGuard: str
    risk: str          # critical | high | medium | low
    #: Phase-4 review lanes this callback puts on the target, whatever the
    #: source scan concluded.
    lanes: tuple[str, ...] = ()
    #: Whether the derived selector has been checked against the published
    #: canonical value. An entry whose signature is subtly wrong yields a
    #: selector that matches NOTHING — a silent hole in a table that reads as
    #: complete — so the unverified ones are counted and reported rather than
    #: left to look like coverage. (#3635)
    verified: bool = True


_CALLER_IS_POOL = "verify msg.sender is the canonical pool for the claimed pair"
_CALLER_IS_LENDER = "verify msg.sender is the expected lender, and that this " \
                    "contract initiated the loan"

CALLBACK_ENTRIES: tuple[CallbackEntry, ...] = (
    # Uniswap v2/v3 pay-back callbacks: an unauthenticated caller invokes them
    # with a forged amount-owed and the contract pays out.
    CallbackEntry("uniswapV2Call(address,uint256,uint256,bytes)",
                  "uniswap v2 flash swap", _CALLER_IS_POOL, "critical",
                  ("reentrancy-composition-reviewer", "oracle-pricing-reviewer")),
    CallbackEntry("uniswapV3SwapCallback(int256,int256,bytes)",
                  "uniswap v3 swap", _CALLER_IS_POOL, "critical",
                  ("reentrancy-composition-reviewer", "oracle-pricing-reviewer")),
    CallbackEntry("uniswapV3MintCallback(uint256,uint256,bytes)",
                  "uniswap v3 mint", _CALLER_IS_POOL, "critical",
                  ("reentrancy-composition-reviewer",)),
    CallbackEntry("uniswapV3FlashCallback(uint256,uint256,bytes)",
                  "uniswap v3 flash", _CALLER_IS_POOL, "critical",
                  ("reentrancy-composition-reviewer",)),
    # Uniswap v4 hooks run INSIDE the PoolManager's control flow.
    # The v4 hook encodings depend on the released PoolKey / SwapParams struct
    # layout, which is not verified here — so they are marked, and the run
    # reports how much of the table is unverified rather than presenting a
    # possibly-inert entry as coverage.
    CallbackEntry("beforeSwap(address,(address,address,uint24,int24,address),"
                  "(bool,int256,uint160),bytes)",
                  "uniswap v4 hook",
                  "verify msg.sender is the PoolManager", "critical",
                  ("reentrancy-composition-reviewer", "mev-ordering-reviewer"),
                  verified=False),
    CallbackEntry("afterSwap(address,(address,address,uint24,int24,address),"
                  "(bool,int256,uint160),int256,bytes)",
                  "uniswap v4 hook",
                  "verify msg.sender is the PoolManager", "critical",
                  ("reentrancy-composition-reviewer", "mev-ordering-reviewer"),
                  verified=False),
    # Flash-loan callbacks.
    CallbackEntry("onFlashLoan(address,address,uint256,uint256,bytes)",
                  "ERC-3156 flash lender", _CALLER_IS_LENDER, "critical",
                  ("reentrancy-composition-reviewer", "accounting-reviewer")),
    CallbackEntry("executeOperation(address[],uint256[],uint256[],address,bytes)",
                  "aave flash loan", _CALLER_IS_LENDER, "critical",
                  ("reentrancy-composition-reviewer", "accounting-reviewer")),
    CallbackEntry("receiveFlashLoan(address[],uint256[],uint256[],bytes)",
                  "balancer flash loan", _CALLER_IS_LENDER, "critical",
                  ("reentrancy-composition-reviewer", "accounting-reviewer")),
    # Token-transfer callbacks: the classic reentrancy window.
    CallbackEntry("onERC721Received(address,address,uint256,bytes)",
                  "ERC-721 safeTransfer",
                  "treat the caller as untrusted; do not trust the token "
                  "address or the tokenId without checking", "high",
                  ("reentrancy-composition-reviewer",)),
    CallbackEntry("onERC1155Received(address,address,uint256,uint256,bytes)",
                  "ERC-1155 safeTransfer",
                  "treat the caller as untrusted", "high",
                  ("reentrancy-composition-reviewer",)),
    CallbackEntry("onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)",
                  "ERC-1155 batch safeTransfer",
                  "treat the caller as untrusted", "high",
                  ("reentrancy-composition-reviewer",)),
    CallbackEntry("tokensReceived(address,address,address,uint256,bytes,bytes)",
                  "ERC-777 hook",
                  "the hook fires DURING the transfer, before balances settle: "
                  "assume reentrancy", "critical",
                  ("reentrancy-composition-reviewer",)),
    # Account abstraction: the EntryPoint calls you.
    CallbackEntry("validateUserOp((address,uint256,bytes,bytes,uint256,uint256,"
                  "uint256,uint256,uint256,bytes,bytes),bytes32,uint256)",
                  "ERC-4337 account",
                  "verify msg.sender is the canonical EntryPoint", "critical",
                  ("account-abstraction-reviewer", "access-control-reviewer")),
    CallbackEntry("validatePaymasterUserOp((address,uint256,bytes,bytes,uint256,"
                  "uint256,uint256,uint256,uint256,bytes,bytes),bytes32,uint256)",
                  "ERC-4337 paymaster",
                  "verify msg.sender is the canonical EntryPoint, and bound "
                  "what you will pay for", "critical",
                  ("account-abstraction-reviewer",)),
)


def callback_selector_table() -> dict[str, CallbackEntry]:
    """``{selector_hex: entry}`` for every known inbound callback. Pure.

    Derived from the signatures at call time rather than stored as hex, so a
    typo yields a selector that matches nothing instead of one that silently
    matches somebody else's function.
    """
    from audit_core.keccak import function_selector

    return {f"0x{function_selector(e.signature)}": e for e in CALLBACK_ENTRIES}


def match_callback_selectors(selectors: object) -> list[CallbackEntry]:
    """The known callbacks among *selectors*, in table order. Pure. (#3635)

    *selectors* is any iterable of `0x`-prefixed 4-byte hex strings — the shape
    `_extract_dispatcher_selectors` already produces from deployed bytecode.
    """
    if not isinstance(selectors, (list, tuple, set, frozenset)):
        return []
    have = {str(s).strip().lower() for s in selectors}
    table = callback_selector_table()
    return [e for sel, e in table.items() if sel in have]
