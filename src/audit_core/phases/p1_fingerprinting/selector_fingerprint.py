"""
Phase 1.3.2 — Interface & Selector Fingerprinting

Bytecode-only path: extract function selectors from bytecode,
resolve signatures via cast/4byte.directory, identify candidate
interfaces (ERC-20, ERC-721, etc.) → populates fingerprint.selectorFingerprints[]
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    CandidateInterface,
    DetectedSelector,
    SelectorFingerprint,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "1.3.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── known ERC interface selectors ──────────────────────────────────────────
# Canonical selectors for standard interfaces — used to classify contracts.

_ERC20_SELECTORS = {
    "06fdde03": "name()",
    "95d89b41": "symbol()",
    "313ce567": "decimals()",
    "18160ddd": "totalSupply()",
    "70a08231": "balanceOf(address)",
    "a9059cbb": "transfer(address,uint256)",
    "23b872dd": "transferFrom(address,address,uint256)",
    "095ea7b3": "approve(address,uint256)",
    "dd62ed3e": "allowance(address,address)",
}

_ERC721_SELECTORS = {
    "6352211e": "ownerOf(uint256)",
    "42842e0e": "safeTransferFrom(address,address,uint256)",
    "b88d4fde": "safeTransferFrom(address,address,uint256,bytes)",
    "095ea7b3": "approve(address,uint256)",
    "a22cb465": "setApprovalForAll(address,bool)",
    "e985e9c5": "isApprovedForAll(address,address)",
    "081812fc": "getApproved(uint256)",
    "70a08231": "balanceOf(address)",
}

_ERC1155_SELECTORS = {
    "00fdd58e": "balanceOf(address,uint256)",
    "4e1273f4": "balanceOfBatch(address[],uint256[])",
    "a22cb465": "setApprovalForAll(address,bool)",
    "e985e9c5": "isApprovedForAll(address,address)",
    "f242432a": "safeTransferFrom(address,address,uint256,uint256,bytes)",
    "2eb2c2d6": "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
}

_ERC4626_SELECTORS = {
    "07a2d13a": "convertToShares(uint256)",
    "b3d7f6b9": "convertToAssets(uint256)",
    "c63d75b6": "maxDeposit(address)",
    "6e553f65": "deposit(uint256,address)",
    "b460af94": "withdraw(uint256,address,address)",
    "ef8b30f7": "previewDeposit(uint256)",
    "4cdad506": "previewRedeem(uint256)",
    "38d52e0f": "asset()",
    "01e1d114": "totalAssets()",
}

_PROXY_SELECTORS = {
    "5c60da1b": "implementation()",
    "3659cfe6": "upgradeTo(address)",
    "4f1ef286": "upgradeToAndCall(address,bytes)",
    "f851a440": "admin()",
    "8f283970": "changeAdmin(address)",
}

_OWNABLE_SELECTORS = {
    "8da5cb5b": "owner()",
    "715018a6": "renounceOwnership()",
    "f2fde38b": "transferOwnership(address)",
}

_KNOWN_INTERFACES: dict[str, dict[str, str]] = {
    "ERC-20": _ERC20_SELECTORS,
    "ERC-721": _ERC721_SELECTORS,
    "ERC-1155": _ERC1155_SELECTORS,
    "ERC-4626": _ERC4626_SELECTORS,
    "Proxy": _PROXY_SELECTORS,
    "Ownable": _OWNABLE_SELECTORS,
}


# ── selector extraction from bytecode ──────────────────────────────────────

# Solidity dispatch table: PUSH4 <selector> EQ → jump
_PUSH4_PATTERN = re.compile(r"63([0-9a-f]{8})", re.IGNORECASE)


def extract_selectors_from_bytecode(bytecode_hex: str) -> list[str]:
    """Extract 4-byte function selectors from raw bytecode.

    Scans for PUSH4 instructions (0x63) which are used in the
    dispatcher switch table. Returns deduplicated sorted selectors.
    """
    raw = bytecode_hex.strip()
    if raw.startswith("0x") or raw.startswith("0X"):
        raw = raw[2:]

    selectors: set[str] = set()
    for m in _PUSH4_PATTERN.finditer(raw):
        sel = m.group(1).lower()
        # Filter out obvious non-selectors (all zeros, all f's)
        if sel not in ("00000000", "ffffffff"):
            selectors.add(sel)

    return sorted(selectors)


# ── signature resolution ──────────────────────────────────────────────────


def _resolve_selector_cast(
    selector: str, repo: Path
) -> list[str]:
    """Resolve a selector via ``cast 4byte``."""
    result = run(
        ["cast", "4byte", f"0x{selector}"],
        cwd=repo,
        timeout=10,
    )
    if result.returncode != 0 or not result.stdout:
        return []
    # cast 4byte returns one signature per line
    sigs = [
        line.strip()
        for line in result.stdout.strip().splitlines()
        if line.strip()
    ]
    return sigs


def _resolve_selector_4byte_directory(
    selector: str, repo: Path
) -> list[str]:
    """Resolve a selector via 4byte.directory API."""
    url = (
        f"https://www.4byte.directory/api/v1/signatures/"
        f"?hex_signature=0x{selector}"
    )
    result = run(
        ["curl", "-sf", url],
        cwd=repo,
        timeout=10,
    )
    if result.returncode != 0 or not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
        results = data.get("results", [])
        return [r["text_signature"] for r in results if "text_signature" in r]
    except (json.JSONDecodeError, KeyError):
        return []


def _resolve_selector_openchain(
    selector: str, repo: Path,
) -> list[str]:
    """Resolve a selector via openchain.xyz API."""
    url = (
        f"https://api.openchain.xyz/signature-database/v1/lookup"
        f"?function=0x{selector}"
    )
    result = run(["curl", "-sf", url], cwd=repo, timeout=10)
    if result.returncode != 0 or not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
        fn_results = data.get("result", {}).get("function", {}).get(
            f"0x{selector}", []
        )
        if isinstance(fn_results, list):
            return [r.get("name", "") for r in fn_results if r.get("name")]
        return []
    except (json.JSONDecodeError, KeyError, TypeError):
        return []


def _resolve_selector_etherface(
    selector: str, repo: Path,
) -> list[str]:
    """Resolve a selector via etherface API."""
    url = (
        f"https://api.etherface.io/v1/signatures/hash/function/"
        f"{selector}/1"
    )
    result = run(["curl", "-sf", url], cwd=repo, timeout=10)
    if result.returncode != 0 or not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
        if isinstance(data, list):
            return [r.get("text", "") for r in data if r.get("text")]
        return []
    except (json.JSONDecodeError, KeyError, TypeError):
        return []


def resolve_selectors_offline(
    selectors: list[str],
) -> dict[str, list[str]]:
    """Resolve selectors against the built-in known interface database.

    Returns {selector: [signature, ...]} for any matches.
    """
    # Build reverse lookup: selector → list of known signatures
    all_known: dict[str, list[str]] = {}
    for _iface_name, sigs in _KNOWN_INTERFACES.items():
        for sel, sig in sigs.items():
            all_known.setdefault(sel, []).append(sig)

    resolved: dict[str, list[str]] = {}
    for sel in selectors:
        if sel in all_known:
            resolved[sel] = all_known[sel]
    return resolved


# ── interface matching ────────────────────────────────────────────────────


def match_candidate_interfaces(
    selectors: list[str],
) -> list[CandidateInterface]:
    """Match extracted selectors against known ERC interfaces.

    Returns interfaces with overlap ratio → confidence (high/medium/low).
    """
    sel_set = set(selectors)
    candidates: list[CandidateInterface] = []

    for iface_name, iface_sels in _KNOWN_INTERFACES.items():
        iface_set = set(iface_sels.keys())
        overlap = sel_set & iface_set
        if not overlap:
            continue

        ratio = len(overlap) / len(iface_set)
        if ratio >= 0.8:
            confidence = "high"
        elif ratio >= 0.5:
            confidence = "medium"
        else:
            confidence = "low"

        candidates.append(
            CandidateInterface(
                name=iface_name,
                selectors=sorted(overlap),
                confidence=confidence,
            )
        )

    # Sort by confidence: high first
    order = {"high": 0, "medium": 1, "low": 2}
    candidates.sort(key=lambda c: order.get(c.confidence, 3))
    return candidates


# ── Foundry artifact selector extraction ──────────────────────────────────


def extract_selectors_from_foundry_artifact(
    artifact_path: Path,
) -> dict[str, str]:
    """Extract methodIdentifiers from a Foundry artifact JSON.

    Returns {selector: signature} from the authoritative compiler output.
    """
    try:
        data = json.loads(artifact_path.read_text())
    except (json.JSONDecodeError, OSError):
        return {}

    method_ids = data.get("methodIdentifiers", {})
    if isinstance(method_ids, dict):
        # Foundry stores as {signature: selector}
        return {v.lower(): k for k, v in method_ids.items()}
    return {}


# ── orchestrator ────────────────────────────────────────────────────────────


def _extract_addresses(scope: dict) -> list[dict]:
    """Extract address entries from scope.json chains[] structure."""
    entries: list[dict] = []
    chains = scope.get("chains", [])
    for chain in chains:
        chain_id = chain.get("chainId", 0)
        addrs = chain.get("addresses", {})
        if isinstance(addrs, dict):
            for name, addr in addrs.items():
                if isinstance(addr, str) and addr:
                    entries.append(
                        {"address": addr, "chainId": chain_id, "name": name}
                    )
        elif isinstance(addrs, list):
            for addr in addrs:
                if isinstance(addr, str) and addr:
                    entries.append({"address": addr, "chainId": chain_id})
    return entries


def _find_foundry_artifacts(repo: Path) -> list[Path]:
    """Find Foundry build artifacts in out/."""
    out_dir = repo / "out"
    if not out_dir.is_dir():
        return []
    artifacts = []
    for p in out_dir.rglob("*.json"):
        if ".dbg." in p.name or "debug" in p.name.lower() or "cache" in p.parts:
            continue
        artifacts.append(p)
    return sorted(artifacts)


def _fetch_bytecode_cast(address: str, rpc_url: str, repo: Path) -> str:
    """Fetch runtime bytecode via ``cast code``."""
    result = run(["cast", "code", address, "--rpc-url", rpc_url], cwd=repo, timeout=30)
    if result.returncode == 0 and result.stdout:
        return result.stdout.strip()
    return ""


def run_selector_fingerprint(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    environment: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> list[SelectorFingerprint]:
    """Phase 1.3.2 — Interface & Selector Fingerprinting.

    For bytecode-only targets: extract selectors from bytecode dispatch
    table, resolve signatures, match candidate interfaces.
    For source-available: also reads Foundry artifact methodIdentifiers.
    """
    _log("starting interface & selector fingerprinting")

    results: list[SelectorFingerprint] = []
    rpc_endpoints = environment.get("rpcEndpoints", [])
    default_rpc = rpc_endpoints[0] if rpc_endpoints else ""
    has_cast = not skip_tools and which("cast")
    has_curl = not skip_tools and which("curl")

    # ── on-chain targets ────────────────────────────────────────────────
    addr_entries = _extract_addresses(scope)
    _log(f"found {len(addr_entries)} on-chain addresses")

    for entry in addr_entries:
        address = entry["address"]
        chain_id = entry.get("chainId", 0)
        name = entry.get("name", "")
        _log(f"processing {name or address} (chain {chain_id})")

        sf = SelectorFingerprint(address=address, chainId=chain_id)

        # Fetch bytecode and extract selectors
        bytecode = ""
        if has_cast and default_rpc:
            bytecode = _fetch_bytecode_cast(address, default_rpc, repo)

        if bytecode:
            raw_selectors = extract_selectors_from_bytecode(bytecode)
            _log(f"  extracted {len(raw_selectors)} selectors from bytecode")

            # Resolve via offline DB first
            offline = resolve_selectors_offline(raw_selectors)

            # Resolve remaining via cast / 4byte.directory
            for sel in raw_selectors:
                sigs = list(offline.get(sel, []))

                if not sigs and has_cast:
                    sigs = _resolve_selector_cast(sel, repo)

                if not sigs and has_curl:
                    sigs = _resolve_selector_4byte_directory(sel, repo)

                if not sigs and has_curl:
                    sigs = _resolve_selector_openchain(sel, repo)

                if not sigs and has_curl:
                    sigs = _resolve_selector_etherface(sel, repo)

                source = "offline"
                if sel not in offline:
                    source = "cast" if has_cast else "4byte-api"
                if not sigs:
                    source = "unknown"

                sf.detectedSelectors.append(
                    DetectedSelector(
                        selector=sel,
                        signatures=sigs,
                        source=source,
                    )
                )

            # Match candidate interfaces
            sf.candidateInterfaces = match_candidate_interfaces(raw_selectors)

            # Raw output
            sel_lines = [
                f"0x{ds.selector}: {', '.join(ds.signatures) or '?'}"
                for ds in sf.detectedSelectors
            ]
            save_raw(
                output_dir,
                f"selectors-{name or address}",
                "\n".join(sel_lines),
            )

            iface_lines = [
                f"{ci.name} ({ci.confidence}): {', '.join(ci.selectors)}"
                for ci in sf.candidateInterfaces
            ]
            save_raw(
                output_dir,
                f"interfaces-{name or address}",
                "\n".join(iface_lines),
            )

        results.append(sf)

    # ── Foundry artifacts (source-available path) ───────────────────────
    foundry_artifacts = _find_foundry_artifacts(repo)
    if foundry_artifacts:
        _log(f"found {len(foundry_artifacts)} Foundry artifacts")
        artifact_lines: list[str] = []

        for art in foundry_artifacts:
            method_ids = extract_selectors_from_foundry_artifact(art)
            if not method_ids:
                continue

            try:
                rel = str(art.relative_to(repo))
            except ValueError:
                rel = art.name

            sf = SelectorFingerprint(notes=rel)
            for sel, sig in sorted(method_ids.items()):
                sf.detectedSelectors.append(
                    DetectedSelector(
                        selector=sel,
                        signatures=[sig],
                        source="foundry-artifact",
                    )
                )

            all_sels = list(method_ids.keys())
            sf.candidateInterfaces = match_candidate_interfaces(all_sels)

            results.append(sf)
            artifact_lines.append(
                f"{rel}: {len(method_ids)} selectors, "
                f"interfaces={[ci.name for ci in sf.candidateInterfaces]}"
            )

        save_raw(output_dir, "foundry-selectors", "\n".join(artifact_lines))

    _log(f"done: {len(results)} selector fingerprint entries")
    return results
