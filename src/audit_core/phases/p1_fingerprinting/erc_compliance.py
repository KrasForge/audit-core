"""
Phase 1 extension — ERC Compliance Matrix

Analyses Solidity source files against common ERC standards for known
footgun patterns (ERC-4626 rounding, ERC-2612 replay, ERC-4337 validation,
ERC-1155 batch invariants, etc.).

→ produces ``erc-compliance.json``
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from audit_core.models import ErcComplianceCheck, ErcComplianceMatrix, ErcConformance
from audit_core.runner import log, save_raw

PHASE = "1-erc"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── Standard detection ──────────────────────────────────────────────────

_ERC_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    "ERC-20": [
        re.compile(r"\btotalSupply\b"),
        re.compile(r"\bbalanceOf\b"),
        re.compile(r"\btransfer\b.*\baddress\b.*\buint"),
        re.compile(r"\bapprove\b"),
        re.compile(r"\ballowance\b"),
    ],
    "ERC-721": [
        re.compile(r"\bownerOf\b"),
        re.compile(r"\bsafeTransferFrom\b"),
        re.compile(r"\bERC721\b", re.IGNORECASE),
    ],
    "ERC-1155": [
        re.compile(r"\bbalanceOfBatch\b"),
        re.compile(r"\bsafeBatchTransferFrom\b"),
        re.compile(r"\bERC1155\b", re.IGNORECASE),
    ],
    "ERC-4626": [
        re.compile(r"\bconvertToShares\b"),
        re.compile(r"\bconvertToAssets\b"),
        re.compile(r"\bERC4626\b", re.IGNORECASE),
    ],
    "ERC-2612": [
        re.compile(r"\bpermit\b.*\bdeadline\b"),
        re.compile(r"\bnonces\b"),
        re.compile(r"\bDOMAIN_SEPARATOR\b"),
    ],
    "ERC-4337": [
        re.compile(r"\bvalidateUserOp\b"),
        re.compile(r"\bIAccount\b"),
        re.compile(r"\bEntryPoint\b"),
    ],
}

_MIN_MATCHES_FOR_STANDARD = 2


def detect_standards(source_text: str) -> list[str]:
    """Return list of ERC standard names detected in the source."""
    detected: list[str] = []
    for standard, patterns in _ERC_PATTERNS.items():
        hits = sum(1 for p in patterns if p.search(source_text))
        if hits >= _MIN_MATCHES_FOR_STANDARD:
            detected.append(standard)
    return detected


# ── Check definitions ───────────────────────────────────────────────────

# Round-up idioms across common Solidity math libs (OZ Math, solmate/solady)
# plus the manual "add denominator minus one" ceil. Matching only ceilDiv /
# Rounding.Ceil missed mulDivUp / divUp / Rounding.Up / `+ denom - 1` — the exact
# convertToShares-rounds-up bug ERC-4626 §3 targets. (#915)
_ROUNDUP_IDIOMS = (
    r"\bceilDiv\b"
    r"|\bmulDivUp\b"
    r"|\bdivUp\b"
    # solmate/solady WAD helpers and solady's fullMulDivUp round up too — the
    # `\bmulDivUp\b` alternative misses them (no word boundary before "Mul" in
    # "fullMulDivUp"; "mulWadUp"/"divWadUp" contain neither token), so a vault
    # rounding shares/assets UP via these was reported compliant. (#915)
    r"|\bmulWadUp\b"
    r"|\bdivWadUp\b"
    r"|\bfullMulDivUp\b"
    r"|Rounding\.(?:Ceil|Up)\b"
    r"|mulDiv[^;{}]*Rounding\.(?:Ceil|Up)"
    # manual ceil: (a * b + denom - 1) / denom, where denom is a var or call().
    # The `- 1` MUST be followed by a division (optionally past a `)`); requiring
    # that division context stops ordinary `a + b - 1` index math from being
    # mistaken for a ceil idiom → false fail/high. (#1814)
    r"|\+\s*[\w.]+(?:\(\s*\))?\s*-\s*1\b\s*\)*\s*/"
)


def _fn_bodies(source: str, name: str) -> list[str]:
    """Return the brace-balanced body text of every ``function <name>`` definition.

    Scans from each declaration to its body's opening ``{`` (bailing on a
    ``;``-terminated interface declaration that has no body), then matches braces
    to the closing ``}`` so nested blocks — a zero-supply guard, a loop — stay
    *inside* the returned body. A ``NAME[^}]*`` scope instead stops at the first
    inner ``}``, hiding any operation behind a nested block. Malformed/unbalanced
    source simply yields no body for that declaration (no crash). (#1814)
    """
    bodies: list[str] = []
    n = len(source)
    for m in re.finditer(rf"\bfunction\s+{re.escape(name)}\b", source):
        i = m.end()
        # advance to the body's opening brace; a ';' first means it has no body
        while i < n and source[i] not in "{;":
            i += 1
        if i >= n or source[i] == ";":
            continue
        depth = 0
        start = i
        while i < n:
            ch = source[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    bodies.append(source[start:i + 1])
                    break
            i += 1
    return bodies


def _check_erc4626_rounding(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-4626 rounding direction compliance."""
    checks: list[ErcComplianceCheck] = []

    # convertToShares should round DOWN (favor vault)
    if re.search(r"\bconvertToShares\b", source):
        # Any round-up idiom inside convertToShares favours the depositor. Search
        # the full brace-balanced body so an idiom hidden behind a nested block
        # (e.g. the standard zero-supply guard) is still found. (#1814)
        has_roundup_in_shares = any(
            re.search(rf"(?:{_ROUNDUP_IDIOMS})", body)
            for body in _fn_bodies(source, "convertToShares")
        )
        checks.append(ErcComplianceCheck(
            checkId="ERC4626-ROUND-01",
            ercStandard="ERC-4626",
            requirement="convertToShares MUST round down (favor vault on deposit)",
            contract=contract,
            function="convertToShares",
            status="fail" if has_roundup_in_shares else "pass",
            detail="Rounding up detected in convertToShares" if has_roundup_in_shares
                   else "No improper rounding detected",
            severity="high" if has_roundup_in_shares else "",
        ))

    # convertToAssets should round DOWN (favor vault)
    if re.search(r"\bconvertToAssets\b", source):
        has_roundup_in_assets = any(
            re.search(rf"(?:{_ROUNDUP_IDIOMS})", body)
            for body in _fn_bodies(source, "convertToAssets")
        )
        checks.append(ErcComplianceCheck(
            checkId="ERC4626-ROUND-02",
            ercStandard="ERC-4626",
            requirement="convertToAssets MUST round down (favor vault on redeem)",
            contract=contract,
            function="convertToAssets",
            status="fail" if has_roundup_in_assets else "pass",
            detail="Rounding up detected in convertToAssets" if has_roundup_in_assets
                   else "No improper rounding detected",
            severity="high" if has_roundup_in_assets else "",
        ))

    # Inflation attack: first depositor check
    has_virtual_shares = bool(re.search(
        r"\b_decimalsOffset\b|\bvirtualAssets\b|\b_initialConvertToShares\b",
        source,
    ))
    if re.search(r"\bconvertToShares\b", source):
        checks.append(ErcComplianceCheck(
            checkId="ERC4626-INFLATE-01",
            ercStandard="ERC-4626",
            requirement="Vault SHOULD use virtual shares/assets or enforce min deposit to mitigate inflation attack",
            contract=contract,
            function="(vault setup)",
            status="pass" if has_virtual_shares else "warning",
            detail="Virtual shares/offset mechanism detected" if has_virtual_shares
                   else "No inflation attack mitigation found — manual review needed",
            severity="" if has_virtual_shares else "medium",
        ))

    return checks


def _check_erc2612_replay(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-2612 permit replay protection."""
    checks: list[ErcComplianceCheck] = []

    # Accept both `nonces[o]++` and `nonces[o] += 1` (and OZ's `_useNonce`); the
    # `+= 1` form was previously missed → false ERC2612-NONCE-01 fail/critical. (#1814)
    has_nonce_increment = bool(
        re.search(r"nonces\[.*\]\s*(?:\+\+|\+=\s*1)|_useNonce", source)
    )
    has_deadline_check = bool(re.search(r"block\.timestamp\s*[><=].*deadline|deadline.*block\.timestamp", source))
    has_chain_id = bool(re.search(r"block\.chainid|DOMAIN_SEPARATOR", source))

    checks.append(ErcComplianceCheck(
        checkId="ERC2612-NONCE-01",
        ercStandard="ERC-2612",
        requirement="Nonce MUST be incremented per permit to prevent replay",
        contract=contract,
        function="permit",
        status="pass" if has_nonce_increment else "fail",
        detail="Nonce increment found" if has_nonce_increment
               else "No nonce increment detected — replay risk",
        severity="" if has_nonce_increment else "critical",
    ))

    checks.append(ErcComplianceCheck(
        checkId="ERC2612-DEADLINE-01",
        ercStandard="ERC-2612",
        requirement="Permit MUST enforce deadline expiry",
        contract=contract,
        function="permit",
        status="pass" if has_deadline_check else "fail",
        detail="Deadline check found" if has_deadline_check
               else "No deadline enforcement — permits never expire",
        severity="" if has_deadline_check else "high",
    ))

    checks.append(ErcComplianceCheck(
        checkId="ERC2612-CHAINID-01",
        ercStandard="ERC-2612",
        requirement="DOMAIN_SEPARATOR SHOULD include chain ID for cross-chain replay protection",
        contract=contract,
        function="DOMAIN_SEPARATOR",
        status="pass" if has_chain_id else "warning",
        detail="Chain ID binding found" if has_chain_id
               else "No chain ID in domain separator — cross-chain replay possible",
        severity="" if has_chain_id else "medium",
    ))

    return checks


def _check_erc4337_validation(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-4337 account validation rules."""
    checks: list[ErcComplianceCheck] = []

    # validateUserOp must not use forbidden opcodes. Search the full brace-balanced
    # body so a forbidden opcode behind a nested block is still caught, rather than
    # stopping at the first inner `}`. (#1814)
    has_forbidden = any(
        re.search(
            r"block\.(?:timestamp|number|coinbase)|tx\.origin|gasleft|blockhash",
            body,
        )
        for body in _fn_bodies(source, "validateUserOp")
    )
    checks.append(ErcComplianceCheck(
        checkId="ERC4337-VALIDATE-01",
        ercStandard="ERC-4337",
        requirement="validateUserOp MUST NOT use forbidden opcodes (TIMESTAMP, NUMBER, etc.)",
        contract=contract,
        function="validateUserOp",
        status="fail" if has_forbidden else "pass",
        detail="Forbidden opcode used in validation" if has_forbidden
               else "No forbidden opcodes detected",
        severity="high" if has_forbidden else "",
    ))

    # Must return correct magic value. The old `0x[0-9a-fA-F]*` alternative
    # matched the bare `0x` in essentially every file, so this could never fail —
    # require the actual validationData / SIG_VALIDATION_* tokens. (#900)
    has_magic = bool(re.search(r"validationData|SIG_VALIDATION", source))
    checks.append(ErcComplianceCheck(
        checkId="ERC4337-VALIDATE-02",
        ercStandard="ERC-4337",
        requirement="validateUserOp MUST return validationData (0 for success)",
        contract=contract,
        function="validateUserOp",
        status="pass" if has_magic else "warning",
        detail="Returns validation data" if has_magic
               else "Could not confirm validationData return — manual review",
        severity="" if has_magic else "medium",
    ))

    return checks


def _check_erc1155_batch(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-1155 batch invariants."""
    checks: list[ErcComplianceCheck] = []

    # safeBatchTransferFrom should check ids.length == amounts.length. Match the
    # length-vs-length equality form specifically (either operand order, `==` or a
    # `!=`-revert guard); a bare `require(ids.length > 0)` is NOT this invariant and
    # must still fail rather than be accepted as one. (#1814)
    has_length_check = bool(re.search(
        r"\w+\.length\s*[=!]=\s*\w+\.length",
        source,
    ))
    if re.search(r"\bsafeBatchTransferFrom\b", source):
        checks.append(ErcComplianceCheck(
            checkId="ERC1155-BATCH-01",
            ercStandard="ERC-1155",
            requirement="safeBatchTransferFrom MUST revert if ids.length != amounts.length",
            contract=contract,
            function="safeBatchTransferFrom",
            status="pass" if has_length_check else "fail",
            detail="Length check found" if has_length_check
                   else "No array length validation in batch transfer",
            severity="" if has_length_check else "high",
        ))

    # onERC1155Received / onERC1155BatchReceived callback
    has_receiver_check = bool(re.search(
        r"\bonERC1155Received\b|\bonERC1155BatchReceived\b|_doSafeTransfer",
        source,
    ))
    checks.append(ErcComplianceCheck(
        checkId="ERC1155-CALLBACK-01",
        ercStandard="ERC-1155",
        requirement="Transfers to contracts MUST call onERC1155Received / onERC1155BatchReceived",
        contract=contract,
        function="safeTransferFrom",
        status="pass" if has_receiver_check else "warning",
        detail="Receiver callback check found" if has_receiver_check
               else "No receiver callback detected — may be in parent",
        severity="" if has_receiver_check else "medium",
    ))

    return checks


# ── ERC-20 / ERC-721 conformance (selector + event + behaviour) ─────────
#
# ERC-20 and ERC-721 are detected by ``detect_standards`` but historically had
# no checkers wired into ``_CHECK_DISPATCHERS`` — the two most common token
# standards got zero conformance checking (a USDT-style no-return-bool transfer
# was never flagged). (#916)


def _fn_signatures(source: str, name: str) -> list[str]:
    """Return the qualifier text after the params for each declaration of ``name``.

    Matches both interface declarations (``… );``) and implementations
    (``… ) { … }``), so a function that declares ``returns (bool)`` in either
    form is recognised.
    """
    return [
        m.group(1)
        for m in re.finditer(
            rf"\bfunction\s+{re.escape(name)}\s*\([^)]*\)([^{{;]*)[{{;]", source
        )
    ]


def _fn_present(source: str, name: str) -> bool:
    """True if the source declares or implements a function of this name."""
    return bool(re.search(rf"\bfunction\s+{re.escape(name)}\s*\(", source))


def _fn_returns_bool(source: str, name: str) -> bool:
    """True if any declaration of ``name`` returns ``bool`` (EIP-20 requirement)."""
    return any(
        re.search(r"returns\s*\(\s*bool\b", sig) for sig in _fn_signatures(source, name)
    )


def _event_present(source: str, name: str) -> bool:
    """True if the source declares (``event``) or emits (``emit``) an event."""
    return bool(
        re.search(rf"\bevent\s+{re.escape(name)}\b|\bemit\s+{re.escape(name)}\b", source)
    )


# Canonical interface: required function selectors + events per standard, used
# for the selector/event conformance diff emitted in ``ercConformance[]``.
_INTERFACE_SPEC: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "ERC-20": (
        ("totalSupply", "balanceOf", "transfer", "transferFrom", "approve",
         "allowance"),
        ("Transfer", "Approval"),
    ),
    "ERC-721": (
        ("balanceOf", "ownerOf", "safeTransferFrom", "transferFrom", "approve",
         "setApprovalForAll", "getApproved", "isApprovedForAll",
         "supportsInterface"),
        ("Transfer", "Approval", "ApprovalForAll"),
    ),
}

# Functions that EIP-20 requires to return bool. USDT & friends omit the
# return value entirely — SafeERC20 wrappers then revert and raw callers
# misread success. (docs "Common Deviation #2" / erc20-safety.md)
_ERC20_BOOL_FUNCTIONS = ("transfer", "transferFrom", "approve")


def _check_erc20_conformance(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-20 behavioural conformance (no-return-bool / USDT-style)."""
    checks: list[ErcComplianceCheck] = []

    for fn in _ERC20_BOOL_FUNCTIONS:
        if not _fn_present(source, fn):
            continue
        ok = _fn_returns_bool(source, fn)
        checks.append(ErcComplianceCheck(
            checkId=f"ERC20-RETBOOL-{fn.upper()}",
            ercStandard="ERC-20",
            requirement=f"{fn} MUST return bool (EIP-20)",
            contract=contract,
            function=fn,
            status="pass" if ok else "fail",
            detail="Returns bool" if ok
                   else f"{fn} does not return bool (USDT-style) — "
                        "SafeERC20 reverts, raw callers misread success",
            severity="" if ok else "medium",
        ))

    return checks


def _check_erc721_conformance(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-721 receiver-hook + ERC-165 conformance."""
    checks: list[ErcComplianceCheck] = []

    # ERC-165 supportsInterface is mandatory for ERC-721 discovery.
    has_supports = _fn_present(source, "supportsInterface")
    checks.append(ErcComplianceCheck(
        checkId="ERC721-ERC165-01",
        ercStandard="ERC-721",
        requirement="ERC-721 MUST implement ERC-165 supportsInterface(bytes4)",
        contract=contract,
        function="supportsInterface",
        status="pass" if has_supports else "fail",
        detail="supportsInterface found" if has_supports
               else "No ERC-165 supportsInterface — wallets/marketplaces "
                    "cannot detect ERC-721 support",
        severity="" if has_supports else "medium",
    ))

    # safeTransferFrom MUST invoke the onERC721Received receiver hook.
    if re.search(r"\bsafeTransferFrom\b", source):
        has_hook = bool(re.search(
            r"\bonERC721Received\b|_checkOnERC721Received", source,
        ))
        checks.append(ErcComplianceCheck(
            checkId="ERC721-RECEIVER-01",
            ercStandard="ERC-721",
            requirement="safeTransferFrom MUST call onERC721Received on contract recipients",
            contract=contract,
            function="safeTransferFrom",
            status="pass" if has_hook else "warning",
            detail="onERC721Received receiver-hook check found" if has_hook
                   else "No onERC721Received receiver-hook — tokens may lock "
                        "in non-aware contracts (may be in parent)",
            severity="" if has_hook else "medium",
        ))

    return checks


def _inherits_base(source: str) -> bool:
    """True if any contract in the source declares an inheritance (``is``) clause.

    Per-file analysis can't resolve base contracts, so ``contract Foo is ERC721``
    means the required selectors/events may simply be inherited (the common
    OpenZeppelin case) rather than genuinely absent. (#1814)

    But inheriting *only* non-interface mixins (Ownable/Pausable/AccessControl/…)
    cannot supply a token's selectors/events, so those must not excuse an absent
    interface — otherwise ``contract T is Ownable`` with no transfer/Transfer is
    falsely reported conformant. We therefore require at least one base that is
    not a known mixin (a base that *could* be the standard's implementation).
    """
    return any(not _is_mixin_base(b) for b in _base_names(source))


# OZ (and common) mixins that add roles/guards/upgradeability but never provide
# a token's ERC-20/721/1155 selectors or events. The ``Upgradeable`` suffix is
# stripped before lookup so the upgradeable variants match too.
_KNOWN_MIXIN_BASES = frozenset({
    "ownable", "ownable2step", "pausable", "accesscontrol",
    "accesscontrolenumerable", "accesscontroldefaultadminrules",
    "reentrancyguard", "reentrancyguardtransient", "context", "initializable",
    "uupsupgradeable", "erc1967upgrade", "multicall", "multicallable",
    "eip712", "nonces", "erc2771context", "erc165", "erc165storage",
    "votes", "timelockcontroller", "pullpayment", "escrow",
})


def _is_mixin_base(name: str) -> bool:
    return name.lower().removesuffix("upgradeable") in _KNOWN_MIXIN_BASES


def _base_names(source: str) -> list[str]:
    """Extract the inherited base contract names from every ``contract X is …``
    clause (constructor args stripped, ``A.B`` reduced to ``B``)."""
    names: list[str] = []
    for m in re.finditer(r"\bcontract\s+\w+\s+is\b([^{;]*)\{", source):
        clause = re.sub(r"\([^)]*\)", "", m.group(1))  # drop constructor args
        for part in clause.split(","):
            part = part.strip()
            if not part:
                continue
            ident = part.split()[0].split(".")[-1]
            if ident:
                names.append(ident)
    return names


def build_erc_conformance(
    standard: str, source: str, contract: str,
) -> ErcConformance | None:
    """Compute the interface/selector/event conformance diff for a standard.

    Only ERC-20 and ERC-721 have canonical interface specs here; returns
    ``None`` for standards without one.
    """
    spec = _INTERFACE_SPEC.get(standard)
    if spec is None:
        return None
    functions, events = spec

    missing_selectors = [fn for fn in functions if not _fn_present(source, fn)]
    missing_events = [ev for ev in events if not _event_present(source, ev)]

    deviations: list[str] = []
    if standard == "ERC-20":
        for fn in _ERC20_BOOL_FUNCTIONS:
            if _fn_present(source, fn) and not _fn_returns_bool(source, fn):
                deviations.append(f"{fn} does not return bool (USDT-style)")
    elif standard == "ERC-721":
        if re.search(r"\bsafeTransferFrom\b", source) and not re.search(
            r"\bonERC721Received\b|_checkOnERC721Received", source,
        ):
            deviations.append(
                "safeTransferFrom does not call onERC721Received receiver hook"
            )

    # A base contract (e.g. `is ERC721`) likely provides the absent selectors/
    # events; per-file analysis can't resolve inheritance, so don't assert
    # non-conformance from their absence alone (the false-positive OpenZeppelin
    # case). Only behavioural deviations in code actually present here are
    # load-bearing when the contract inherits. (#1814)
    if _inherits_base(source) and (missing_selectors or missing_events):
        return ErcConformance(
            ercStandard=standard,
            contract=contract,
            conformant=not deviations,
            missingSelectors=[],
            missingEvents=[],
            deviations=deviations,
            detail=(
                "inherits base contract(s); missing selectors/events likely "
                "provided by an unresolved base — "
                + ("behavioural deviations detected in overriding code"
                   if deviations else
                   "no behavioural deviations in overriding code")
            ),
        )

    conformant = not (missing_selectors or missing_events or deviations)
    return ErcConformance(
        ercStandard=standard,
        contract=contract,
        conformant=conformant,
        missingSelectors=missing_selectors,
        missingEvents=missing_events,
        deviations=deviations,
        detail="interface, selectors and events conform" if conformant
               else "selector/event/behaviour deviations detected",
    )


_CHECK_DISPATCHERS: dict[str, Callable[..., list]] = {
    "ERC-20": _check_erc20_conformance,
    "ERC-721": _check_erc721_conformance,
    "ERC-4626": _check_erc4626_rounding,
    "ERC-2612": _check_erc2612_replay,
    "ERC-4337": _check_erc4337_validation,
    "ERC-1155": _check_erc1155_batch,
}


# ── Orchestrator ────────────────────────────────────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")


def run_erc_compliance(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
) -> ErcComplianceMatrix:
    """Scan source files for ERC compliance issues.

    Returns an :class:`ErcComplianceMatrix` with per-check results.
    """
    _log("starting ERC compliance scan")

    # Find source root
    source_root = repo
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            source_root = candidate
            break

    # Collect Solidity files (skip test/script/lib)
    sol_files: list[Path] = []
    for sol in source_root.rglob("*.sol"):
        parts = sol.relative_to(repo).parts
        if any(p in ("test", "tests", "mock", "mocks", "script", "scripts",
                      "lib", "node_modules") for p in parts):
            continue
        if sol.name.endswith(".t.sol") or sol.name.startswith("Test"):
            continue
        sol_files.append(sol)

    if not sol_files:
        _log("no Solidity source files found")
        return ErcComplianceMatrix(notes="no Solidity source files found")

    _log(f"scanning {len(sol_files)} files")

    all_standards: set[str] = set()
    all_checks: list[ErcComplianceCheck] = []
    all_conformance: list[ErcConformance] = []

    for sol in sol_files:
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue

        contract_name = sol.stem
        standards = detect_standards(text)
        all_standards.update(standards)

        for std in standards:
            checker = _CHECK_DISPATCHERS.get(std)
            if checker:
                checks = checker(text, contract_name)
                all_checks.extend(checks)

            conformance = build_erc_conformance(std, text, contract_name)
            if conformance is not None:
                all_conformance.append(conformance)

    pass_count = sum(1 for c in all_checks if c.status == "pass")
    fail_count = sum(1 for c in all_checks if c.status == "fail")
    warn_count = sum(1 for c in all_checks if c.status == "warning")

    result = ErcComplianceMatrix(
        detectedStandards=sorted(all_standards),
        checks=all_checks,
        ercConformance=all_conformance,
        passCount=pass_count,
        failCount=fail_count,
        warningCount=warn_count,
        notes=(
            f"scanned {len(sol_files)} files, {len(all_standards)} standards detected; "
            "docCoverage (doc↔code drift, 1B.3) deferred pending doc/NatSpec "
            "parsing — see #916"
        ),
    )

    if output_dir:
        import json
        save_raw(
            output_dir, "erc-compliance",
            json.dumps(result.to_dict(), indent=2),
        )

    _log(f"done — {pass_count} pass, {fail_count} fail, {warn_count} warning")
    return result
