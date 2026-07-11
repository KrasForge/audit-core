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

from audit_core.models import ErcComplianceCheck, ErcComplianceMatrix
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
    r"|Rounding\.(?:Ceil|Up)\b"
    r"|mulDiv[^;{}]*Rounding\.(?:Ceil|Up)"
    # manual ceil: (a * b + denom - 1) / denom, where denom is a var or call().
    r"|\+\s*[\w.]+(?:\(\s*\))?\s*-\s*1\b"
)


def _check_erc4626_rounding(source: str, contract: str) -> list[ErcComplianceCheck]:
    """Check ERC-4626 rounding direction compliance."""
    checks: list[ErcComplianceCheck] = []

    # convertToShares should round DOWN (favor vault)
    if re.search(r"\bconvertToShares\b", source):
        # Any round-up idiom inside convertToShares favours the depositor.
        has_roundup_in_shares = bool(re.search(
            rf"convertToShares[^}}]*(?:{_ROUNDUP_IDIOMS})",
            source, re.DOTALL,
        ))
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
        has_roundup_in_assets = bool(re.search(
            rf"convertToAssets[^}}]*(?:{_ROUNDUP_IDIOMS})",
            source, re.DOTALL,
        ))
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

    has_nonce_increment = bool(re.search(r"nonces\[.*\]\s*\+\+|_useNonce", source))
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

    # validateUserOp must not use forbidden opcodes
    has_forbidden = bool(re.search(
        r"validateUserOp[^}]*(block\.(timestamp|number|coinbase)|tx\.origin|gasleft|blockhash)",
        source, re.DOTALL,
    ))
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

    # safeBatchTransferFrom should check ids.length == amounts.length
    has_length_check = bool(re.search(
        r"ids\.length\s*==\s*amounts\.length|require\([^)]*length",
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


_CHECK_DISPATCHERS: dict[str, Callable[..., list]] = {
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

    pass_count = sum(1 for c in all_checks if c.status == "pass")
    fail_count = sum(1 for c in all_checks if c.status == "fail")
    warn_count = sum(1 for c in all_checks if c.status == "warning")

    result = ErcComplianceMatrix(
        detectedStandards=sorted(all_standards),
        checks=all_checks,
        passCount=pass_count,
        failCount=fail_count,
        warningCount=warn_count,
        notes=f"scanned {len(sol_files)} files, {len(all_standards)} standards detected",
    )

    if output_dir:
        import json
        save_raw(
            output_dir, "erc-compliance",
            json.dumps(result.to_dict(), indent=2),
        )

    _log(f"done — {pass_count} pass, {fail_count} fail, {warn_count} warning")
    return result
