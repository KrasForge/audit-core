"""
Phase 0.6 — Deployment-Chain & Instance Enumeration

Discovers the *full* deployment set instead of trusting the client's summary:
proxy→implementation pairs, factory-spawned instances, beacons, diamonds, and
undeclared chains. Closes the "auditing the proxy, not the implementation"
failure mode. Emits ``deployment-set.json``.

Offline-first: parses Foundry ``broadcast/`` run artifacts, ``deployments/``
JSON, and deploy scripts for addresses and proxy/factory patterns, and detects
proxy/factory shapes in source. On-chain probing (``cast implementation`` /
``cast storage``) runs only when ``--rpc`` is supplied and ``cast`` is present.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    ContractInstance,
    DeploymentChain,
    DeploymentSet,
    FactoryEntry,
    ProxyImplPair,
)
from audit_core.runner import log, run, which

PHASE = "0.6"

# ERC-1967 standard storage slots (docs 0.6 §6.1).
ERC1967_IMPL_SLOT = (
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc")
ERC1967_ADMIN_SLOT = (
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103")
ERC1967_BEACON_SLOT = (
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50")

_ADDR_RE = re.compile(r"0x[a-fA-F0-9]{40}")

# Common EVM chain-id → canonical name, so broadcast artifacts (which record a
# numeric chainId) group under the same chain the client named in scope.
_CHAIN_NAMES: dict[str, str] = {
    "1": "ethereum", "10": "optimism", "56": "bnb", "100": "gnosis",
    "137": "polygon", "8453": "base", "42161": "arbitrum",
    "43114": "avalanche", "534352": "scroll", "324": "zksync",
    "59144": "linea", "11155111": "sepolia",
}


def _log(msg: str) -> None:
    log(PHASE, msg)


def _chain_name(chain_id: str) -> str:
    return _CHAIN_NAMES.get(str(chain_id), str(chain_id))


def _valid_addr(addr: str) -> bool:
    return bool(_ADDR_RE.fullmatch(addr)) and int(addr, 16) != 0


# ── source-pattern classification ───────────────────────────────────────────

_PROXY_HINTS: list[tuple[str, re.Pattern[str]]] = [
    ("uups", re.compile(r"UUPSUpgradeable|_authorizeUpgrade")),
    ("transparent", re.compile(r"TransparentUpgradeableProxy|ProxyAdmin")),
    ("beacon", re.compile(r"BeaconProxy|UpgradeableBeacon|IBeacon")),
    ("erc1967", re.compile(r"ERC1967|_implementation\(\)")),
    ("diamond", re.compile(r"DiamondCut|IDiamondCut|LibDiamond|facetAddress")),
    ("minimal-proxy", re.compile(r"Clones|clone\(|cloneDeterministic|EIP1167")),
]

_FACTORY_HINT = re.compile(
    r"function\s+(?:create|deploy|clone)\w*\s*\(|new\s+\w+\s*\{|"
    r"emit\s+\w*(?:Deployed|Created)\b|Clones\.")

_FACTORY_EVENT = re.compile(
    r"event\s+(\w*(?:Deployed|Created)\s*\([^)]*\))")


def detect_source_shapes(repo: Path, scope: dict) -> tuple[list[str], list[FactoryEntry]]:
    """Scan in-scope source for proxy shapes and factory declarations."""
    in_scope = scope.get("inScope", [])
    files: list[Path] = []
    if in_scope:
        files = [repo / f for f in in_scope]
    else:
        for d in ("src", "contracts", "solidity", "protocol"):
            src = repo / d
            if src.is_dir():
                files.extend(sorted(src.rglob("*.sol")))

    proxy_types: set[str] = set()
    factories: list[FactoryEntry] = []
    for f in files:
        p = f if isinstance(f, Path) else Path(f)
        if not p.is_file():
            continue
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for ptype, pat in _PROXY_HINTS:
            if pat.search(text):
                proxy_types.add(ptype)
        if _FACTORY_HINT.search(text):
            event = _FACTORY_EVENT.search(text)
            factories.append(FactoryEntry(
                address="",
                childEvent=event.group(1).strip() if event else "",
                source=f"deploy-script:{p.name}" if "script" in str(p).lower()
                else f"source:{p.name}",
            ))
    return sorted(proxy_types), factories


# ── deployment-artifact enumeration ─────────────────────────────────────────

def enumerate_deployment_artifacts(repo: Path) -> list[ContractInstance]:
    """Pull addresses from broadcast/, deployments/, and deploy scripts."""
    instances: list[ContractInstance] = []
    seen: set[str] = set()

    def _add(addr: str, source: str, label: str = "") -> None:
        addr = addr.lower()
        if _valid_addr(addr) and addr not in seen:
            seen.add(addr)
            instances.append(ContractInstance(
                address=addr, kind="unknown", source=source, label=label))

    # Foundry broadcast run artifacts: broadcast/<Script>/<chainId>/run-*.json
    broadcast = repo / "broadcast"
    if broadcast.is_dir():
        for run_json in sorted(broadcast.rglob("run-latest.json")):
            try:
                data = json.loads(run_json.read_text(errors="replace"))
            except (json.JSONDecodeError, OSError):
                continue
            chain_id = str(data.get("chain", ""))
            for tx in data.get("transactions", []) or []:
                addr = tx.get("contractAddress") or ""
                name = tx.get("contractName") or ""
                if addr:
                    inst = ContractInstance(
                        address=addr.lower(), kind="unknown",
                        source="broadcast", label=name,
                        chain=_chain_name(chain_id))
                    if inst.address not in seen and _valid_addr(inst.address):
                        seen.add(inst.address)
                        instances.append(inst)

    # hardhat-deploy / custom deployments/<network>/<Name>.json
    deployments = repo / "deployments"
    if deployments.is_dir():
        for dep_json in sorted(deployments.rglob("*.json")):
            try:
                data = json.loads(dep_json.read_text(errors="replace"))
            except (json.JSONDecodeError, OSError):
                continue
            if isinstance(data, dict) and data.get("address"):
                _add(data["address"], "deployments-json", dep_json.stem)

    return instances


# ── on-chain probing (optional) ─────────────────────────────────────────────

def _cast_call(args: list[str], repo: Path) -> str:
    r = run(["cast", *args], cwd=repo)
    return r.stdout.strip() if r.returncode == 0 else ""


def probe_onchain(
    instances: list[ContractInstance], repo: Path, rpc: str,
) -> list[ProxyImplPair]:
    """Classify each address on-chain via cast, resolving proxy→impl pairs."""
    pairs: list[ProxyImplPair] = []
    if not which("cast"):
        _log("cast not available — skipping on-chain probe")
        return pairs
    for inst in instances:
        impl = _cast_call(
            ["implementation", inst.address, "--rpc-url", rpc], repo)
        if impl and _valid_addr(impl):
            inst.kind = "proxy"
            pairs.append(ProxyImplPair(
                proxy=inst.address, implementation=impl.lower(),
                proxyType="erc1967", source="onchain"))
            continue
        beacon = _cast_call(
            ["storage", inst.address, ERC1967_BEACON_SLOT, "--rpc-url", rpc],
            repo)
        if beacon and int(beacon, 16) != 0:
            inst.kind = "beacon"
            continue
        facets = _cast_call(
            ["call", inst.address, "facetAddresses()(address[])",
             "--rpc-url", rpc], repo)
        if facets:
            inst.kind = "diamond"
    return pairs


# ── orchestrator ────────────────────────────────────────────────────────────

def run_deployment_set(
    repo: Path,
    scope: dict,
    intake: dict | None = None,
    *,
    rpc: str = "",
    output_dir: Path | None = None,
) -> DeploymentSet:
    """Build deployment-set.json from artifacts, source, and optional RPC."""
    _log("starting deployment enumeration")
    dset = DeploymentSet()

    # Seed chains from scope + intake (client-stated deployment targets).
    chain_names: list[str] = []
    for ch in scope.get("chains", []) or []:
        name = ch.get("name", "")
        if name and name not in chain_names:
            chain_names.append(name)
    if intake:
        for name in (intake.get("questionnaire", {}) or {}).get(
                "deploymentTargets", []) or []:
            if name and name not in chain_names:
                chain_names.append(name)

    # Addresses declared directly in scope.chains[].addresses.
    instances = enumerate_deployment_artifacts(repo)
    for ch in scope.get("chains", []) or []:
        for label, addr in (ch.get("addresses", {}) or {}).items():
            if isinstance(addr, str) and _valid_addr(addr.lower()):
                instances.append(ContractInstance(
                    address=addr.lower(), kind="unknown", source="intake",
                    label=label, chain=ch.get("name", "")))

    proxy_types, factories = detect_source_shapes(repo, scope)
    dset.factories = factories
    if proxy_types:
        dset.notes = f"source proxy shapes: {', '.join(proxy_types)}"

    if rpc:
        dset.proxyImplementationPairs = probe_onchain(instances, repo, rpc)
        dset.onchainProbed = True
    else:
        # Offline: flag every discovered address as needing classification,
        # and record proxy shapes seen in source as review leads.
        for inst in instances:
            if inst.kind == "unknown":
                dset.unresolved.append(
                    f"{inst.address}"
                    + (f" ({inst.label})" if inst.label else "")
                    + " — classify (proxy/factory/singleton) via RPC")

    # Group instances by chain for the output.
    by_chain: dict[str, DeploymentChain] = {}
    for name in chain_names:
        by_chain[name] = DeploymentChain(name=name)
    for inst in instances:
        key = inst.chain or "unknown"
        if key not in by_chain:
            by_chain[key] = DeploymentChain(name=key)
        by_chain[key].instances.append(inst)
    dset.chains = list(by_chain.values())

    _log(
        f"chains={len(dset.chains)}, instances={len(instances)}, "
        f"proxy-pairs={len(dset.proxyImplementationPairs)}, "
        f"factories={len(dset.factories)}, unresolved={len(dset.unresolved)}, "
        f"onchain={dset.onchainProbed}"
    )
    return dset
