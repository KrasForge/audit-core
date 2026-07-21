"""
Phase 0.6 — Deployment-Chain & Instance Enumeration

Discovers the *full* deployment set instead of trusting the client's summary:
proxy→implementation pairs, factory-spawned instances, beacons, diamonds, and
undeclared chains. Closes the "auditing the proxy, not the implementation"
failure mode. Emits ``deployment-set.json``.

Offline-first: parses Foundry ``broadcast/`` run artifacts, ``deployments/``
JSON, and deploy scripts for addresses and proxy/factory patterns, and detects
proxy/factory shapes in source. On-chain probing runs only when ``--rpc`` is
supplied and ``cast`` is present, and covers the two headline 0.6 defenses:

  * same-address probing across the chain registry (``cast code``) to surface
    UNDECLARED chains a client omitted (the "missing chain" defense, step 1);
  * factory / beacon / diamond *child* enumeration (``cast logs`` /
    ``implementation()`` / ``facetAddresses()``, steps 4–5).

Every on-chain call is gated on ``which("cast")`` and degrades to an empty
no-op when cast or a per-chain RPC is absent, so offline runs are unchanged.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core import chains as chain_registry
from audit_core.models import (
    ContractInstance,
    DeploymentChain,
    DeploymentSet,
    DiscoveredChain,
    FactoryEntry,
    ProxyImplPair,
    SameAddressGroup,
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

# An ABI-encoded 32-byte word holding a left-padded address: 12 zero bytes
# (24 hex zeros) followed by the 20-byte (40 hex) address. Used to pull created
# addresses out of `cast logs` topics/data and `cast storage` slot words.
_ADDR_WORD_RE = re.compile(r"0x0{24}([a-fA-F0-9]{40})")

# Common EVM chain-id → canonical name, so broadcast artifacts (which record a
# numeric chainId) group under the same chain the client named in scope.
_CHAIN_NAMES: dict[str, str] = {
    "1": "ethereum", "10": "optimism", "56": "bsc", "100": "gnosis",
    "137": "polygon", "8453": "base", "42161": "arbitrum",
    "43114": "avalanche", "534352": "scroll", "324": "zksync",
    "59144": "linea", "11155111": "sepolia",
}

# Public, keyless RPC endpoints for the registry chains, used ONLY as a
# candidate-RPC source for same-address cross-chain probing (doc 0.6 step 1)
# when a :class:`~audit_core.chains.ChainProfile` carries no ``rpc`` of its own.
# Without these the "missing chain" defense has no undeclared chain to probe
# (the client only supplies RPCs for the chains they *declared*, which are
# skipped), so the whole probe is inert through the orchestrator. Keyed by the
# canonical registry name; keyless on purpose — no secret is ever persisted.
_PUBLIC_RPC: dict[str, str] = {
    "ethereum": "https://eth.llamarpc.com",
    "optimism": "https://mainnet.optimism.io",
    "arbitrum": "https://arb1.arbitrum.io/rpc",
    "base": "https://mainnet.base.org",
    "polygon": "https://polygon-rpc.com",
    "bsc": "https://bsc-dataseed.binance.org",
    "avalanche": "https://api.avax.network/ext/bc/C/rpc",
    "zksync": "https://mainnet.era.zksync.io",
    "scroll": "https://rpc.scroll.io",
    "linea": "https://rpc.linea.build",
    "blast": "https://rpc.blast.io",
    "polygon-zkevm": "https://zkevm-rpc.com",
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
        if not isinstance(addr, str):
            return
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
            # Untrusted repo file — a hand-edited/truncated run-latest.json may
            # not be the expected {"chain": …, "transactions": [ {…}, … ]}
            # shape (e.g. a bare list, or a non-dict tx element). Guard each
            # access so a malformed artifact degrades rather than aborting p0.6.
            if not isinstance(data, dict):
                continue
            chain_id = str(data.get("chain", ""))
            txs = data.get("transactions")
            for tx in txs if isinstance(txs, list) else []:
                if not isinstance(tx, dict):
                    continue
                addr = tx.get("contractAddress")
                if not isinstance(addr, str) or not addr:
                    continue
                name = tx.get("contractName")
                inst = ContractInstance(
                    address=addr.lower(), kind="unknown",
                    source="broadcast",
                    label=name if isinstance(name, str) else "",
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


def _has_code(out: str) -> bool:
    """Whether a ``cast code`` result reports non-empty deployed bytecode."""
    out = (out or "").strip().lower()
    return bool(out) and out != "0x"


def _decode_addr(text: str) -> str:
    """Extract a single lowercase address from a cast call/storage result.

    Handles both an ABI-decoded ``0x<40hex>`` (``…(address)`` return) and a
    raw left-padded 32-byte word (``cast storage`` slot value). Returns ``""``
    when no non-zero address is present.
    """
    text = (text or "").strip()
    m = _ADDR_WORD_RE.search(text)
    cand = ("0x" + m.group(1)) if m else ""
    if not cand:
        m2 = _ADDR_RE.search(text)
        cand = m2.group(0) if m2 else ""
    cand = cand.lower()
    return cand if cand and _valid_addr(cand) else ""


def _addresses_from_logs(text: str) -> list[str]:
    """Pull created-contract addresses out of a ``cast logs`` text dump.

    Event-emitted addresses are ABI-encoded as left-padded 32-byte words in
    topics/data, so we extract every such word. Deduped, order-preserving.
    """
    out: list[str] = []
    seen: set[str] = set()
    for m in _ADDR_WORD_RE.finditer(text or ""):
        addr = ("0x" + m.group(1)).lower()
        if _valid_addr(addr) and addr not in seen:
            seen.add(addr)
            out.append(addr)
    return out


def _addresses_from_call(text: str) -> list[str]:
    """Pull plain (ABI-decoded) addresses out of a ``cast call`` result.

    ``cast`` decodes an ``…(address[])`` / ``…(address)`` return to plain
    ``0x<40hex>`` addresses (a bracketed array or whitespace-separated list),
    NOT the left-padded 32-byte words that appear in raw ``cast logs``
    topics/data — so this matches on :data:`_ADDR_RE` rather than
    :data:`_ADDR_WORD_RE` (which would find nothing here). Deduped,
    order-preserving, zero/invalid addresses dropped.
    """
    out: list[str] = []
    seen: set[str] = set()
    for m in _ADDR_RE.finditer(text or ""):
        addr = m.group(0).lower()
        if _valid_addr(addr) and addr not in seen:
            seen.add(addr)
            out.append(addr)
    return out


@dataclass
class ProbeResult:
    """On-chain probing output (doc 0.6 steps 1, 4–5).

    ``pairs`` are the proxy→implementation pairs (as before); ``discovered``
    are undeclared chains found via same-address probing; ``children`` are
    factory/beacon/diamond child instances enumerated on-chain.
    """

    pairs: list[ProxyImplPair] = field(default_factory=list)
    discovered: list[DiscoveredChain] = field(default_factory=list)
    children: list[ContractInstance] = field(default_factory=list)


def _probe_cross_chain(
    seed_addrs: list[str],
    declared: set[str],
    chain_rpcs: dict[str, str],
    repo: Path,
) -> list[DiscoveredChain]:
    """Same-address probing across chains → undeclared chains (doc 0.6 step 1).

    For every seed/declared address, run ``cast code`` on each candidate chain
    (any chain with a known RPC that is NOT in the declared scope). Non-empty
    bytecode on an undeclared chain is the "missing chain" signal.
    """
    discovered: list[DiscoveredChain] = []
    for chain_name, rpc in chain_rpcs.items():
        if not rpc or chain_name in declared:
            continue
        profile = chain_registry.resolve(chain_name)
        chain_id = profile.chain_id if profile else 0
        for addr in seed_addrs:
            code = _cast_call(["code", addr, "--rpc-url", rpc], repo)
            if _has_code(code):
                discovered.append(DiscoveredChain(
                    chain=chain_name, chainId=chain_id, address=addr,
                    source="onchain-crosschain"))
    return discovered


def _enumerate_factory_children(
    factory: str, event: str, rpc: str, repo: Path,
) -> list[str]:
    """Enumerate a factory's child instances via ``cast logs`` (doc 0.6 step 4).

    Filters logs to the factory address (optionally by its child-creation event
    signature) and extracts the created-contract addresses ABI-encoded in the
    log topics/data. Returns addresses other than the factory itself.
    """
    args = ["logs", "--address", factory, "--rpc-url", rpc]
    # ``childEvent`` may carry the declared name+params e.g.
    # ``InstanceDeployed(address)``; cast accepts it as the event signature and
    # narrows the query by topic0. Fall back to an unfiltered address query.
    ev = (event or "").strip()
    if ev and "(" in ev:
        args.append(ev)
    out = _cast_call(args, repo)
    factory_lc = factory.lower()
    return [a for a in _addresses_from_logs(out) if a != factory_lc]


def probe_onchain(
    instances: list[ContractInstance],
    repo: Path,
    rpc: str,
    *,
    factories: list[FactoryEntry] | None = None,
    declared_chains: set[str] | None = None,
    chain_rpcs: dict[str, str] | None = None,
) -> ProbeResult:
    """Classify addresses on-chain via cast; probe cross-chain; pull children.

    Beyond proxy→impl classification this now performs the two documented 0.6
    core capabilities (#891):
      * same-address cross-chain probing (step 1) → ``result.discovered``,
      * factory/beacon/diamond child enumeration (steps 4–5) →
        ``result.children``.

    Gated on ``which("cast")``; with cast absent it is a clean no-op returning
    an empty :class:`ProbeResult`, so offline runs behave exactly as before.
    """
    result = ProbeResult()
    if not which("cast"):
        _log("cast not available — skipping on-chain probe")
        return result

    factories = factories or []
    declared = {c.lower() for c in (declared_chains or set())}
    chain_rpcs = chain_rpcs or {}

    for inst in instances:
        impl = _cast_call(
            ["implementation", inst.address, "--rpc-url", rpc], repo)
        if impl and _valid_addr(impl):
            inst.kind = "proxy"
            result.pairs.append(ProxyImplPair(
                proxy=inst.address, implementation=impl.lower(),
                proxyType="erc1967", source="onchain", chain=inst.chain))
            continue
        beacon = _cast_call(
            ["storage", inst.address, ERC1967_BEACON_SLOT, "--rpc-url", rpc],
            repo)
        beacon_addr = _decode_addr(beacon)
        if beacon_addr:
            inst.kind = "beacon"
            # Resolve the beacon's implementation() — the shared child impl.
            impl_addr = _decode_addr(_cast_call(
                ["call", beacon_addr, "implementation()(address)",
                 "--rpc-url", rpc], repo))
            if impl_addr:
                result.children.append(ContractInstance(
                    address=impl_addr, kind="implementation",
                    source="onchain-beacon", label="beacon-impl",
                    chain=inst.chain))
            continue
        facets = _cast_call(
            ["call", inst.address, "facetAddresses()(address[])",
             "--rpc-url", rpc], repo)
        if facets:
            inst.kind = "diamond"
            # ``facetAddresses()`` returns a decoded ``address[]`` of plain
            # ``0x<40hex>`` addresses, not left-padded 32-byte log words, so
            # parse it with the plain-address extractor (mirrors the beacon
            # path's use of ``_decode_addr``).
            for facet in _addresses_from_call(facets):
                result.children.append(ContractInstance(
                    address=facet, kind="implementation",
                    source="onchain-diamond", label="facet",
                    chain=inst.chain))

    # Factory child enumeration (doc 0.6 step 4) for factories with an address.
    for fac in factories:
        addr = (fac.address or "").lower()
        if not _valid_addr(addr):
            continue
        frpc = chain_rpcs.get(fac.chain, "") or rpc
        child_addrs = _enumerate_factory_children(
            addr, fac.childEvent, frpc, repo)
        fac.childCount = len(child_addrs)
        for c in child_addrs:
            result.children.append(ContractInstance(
                address=c, kind="clone", source="onchain-factory",
                label="factory-child", chain=fac.chain))

    # Same-address cross-chain probing (doc 0.6 step 1) — "missing chain".
    seed_addrs: list[str] = []
    seen_seed: set[str] = set()
    for inst in instances:
        a = (inst.address or "").lower()
        if _valid_addr(a) and a not in seen_seed:
            seen_seed.add(a)
            seed_addrs.append(a)
    result.discovered = _probe_cross_chain(
        seed_addrs, declared, chain_rpcs, repo)

    return result


# ── orchestrator ────────────────────────────────────────────────────────────

def _build_chain_rpcs(scope: dict, default_rpc: str) -> dict[str, str]:
    """Map candidate-chain name → RPC url for cross-chain probing.

    Draws RPCs from (in increasing precedence) the chain registry — the
    ``ChainProfile.rpc`` if set, else the keyless ``_PUBLIC_RPC`` fallback so
    undeclared registry chains are actually probeable — and any
    ``scope.chains[].rpcUrl`` the client supplied. Returns an empty map only
    when no per-chain RPC is known at all, so cross-chain probing degrades to a
    no-op.
    """
    rpcs: dict[str, str] = {}
    for name, profile in chain_registry.CHAINS.items():
        rpc = profile.rpc or _PUBLIC_RPC.get(name, "")
        if rpc:
            rpcs[name] = rpc
    for ch in scope.get("chains", []) or []:
        if not isinstance(ch, dict):
            continue
        name = (ch.get("name", "") or "").lower()
        url = ch.get("rpcUrl", "") or ""
        if name and isinstance(url, str) and url:
            rpcs[name] = url
    return rpcs


def run_deployment_set(
    repo: Path,
    scope: dict,
    intake: dict | None = None,
    *,
    rpc: str = "",
    output_dir: Path | None = None,
) -> DeploymentSet:
    """Build deployment-set.json from artifacts, source, and optional RPC.

    ``output_dir`` is accepted for signature parity with the sibling p0
    ``run_*`` entrypoints — the caller persists ``deployment-set.json`` into it.
    It is deliberately NOT used to dump raw on-chain probe output: that transcript
    embeds the ``--rpc-url`` values (which may carry API keys), and this phase's
    contract is that RPC secrets stay in transient ``cast`` argv and are never
    written to disk.
    """
    _log("starting deployment enumeration")
    dset = DeploymentSet()

    # Seed chains from scope + intake (client-stated deployment targets).
    # scope/intake are untrusted inputs — guard member shapes so a malformed
    # entry (e.g. scope.chains = ["ethereum"]) degrades rather than crashing.
    chain_names: list[str] = []
    for ch in scope.get("chains", []) or []:
        if not isinstance(ch, dict):
            continue
        name = ch.get("name", "")
        if name and name not in chain_names:
            chain_names.append(name)
    if isinstance(intake, dict):
        questionnaire = intake.get("questionnaire")
        if isinstance(questionnaire, dict):
            targets = questionnaire.get("deploymentTargets")
            for name in targets if isinstance(targets, list) else []:
                if name and name not in chain_names:
                    chain_names.append(name)

    # Addresses declared directly in scope.chains[].addresses. Dedup against the
    # artifact-derived instances so an address present in both a broadcast/
    # deployments artifact and scope yields a single ContractInstance row.
    # Dedup is keyed on (chain, address), NOT address alone: the same
    # (CREATE2/deterministic) address legitimately lives on multiple chains, so
    # collapsing by address would silently drop a genuine cross-chain instance.
    instances = enumerate_deployment_artifacts(repo)
    seen_pairs: set[tuple[str, str]] = {
        ((inst.chain or "").lower(), inst.address)
        for inst in instances if inst.address
    }
    for ch in scope.get("chains", []) or []:
        if not isinstance(ch, dict):
            continue
        addresses = ch.get("addresses", {}) or {}
        if not isinstance(addresses, dict):
            continue
        chain_name = ch.get("name", "")
        for label, addr in addresses.items():
            if not (isinstance(addr, str) and _valid_addr(addr.lower())):
                continue
            low = addr.lower()
            key = ((chain_name or "").lower(), low)
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            instances.append(ContractInstance(
                address=low, kind="unknown", source="intake",
                label=label, chain=chain_name))

    proxy_types, factories = detect_source_shapes(repo, scope)
    dset.factories = factories
    if proxy_types:
        dset.notes = f"source proxy shapes: {', '.join(proxy_types)}"

    if rpc:
        # Canonicalize the declared set through the registry so a chain declared
        # by an alias ("mainnet") still matches the canonical candidate key
        # ("ethereum") in chain_rpcs — otherwise an explicitly-declared chain is
        # falsely surfaced as an *undeclared* cross-chain discovery.
        declared_chains: set[str] = set()
        for c in chain_names:
            declared_chains.add(str(c).lower())
            profile = (chain_registry.resolve(c)
                       if isinstance(c, (str, int)) else None)
            if profile:
                declared_chains.add(profile.name)
        chain_rpcs = _build_chain_rpcs(scope, rpc)
        probe = probe_onchain(
            instances, repo, rpc,
            factories=factories,
            declared_chains=declared_chains,
            chain_rpcs=chain_rpcs,
        )
        dset.proxyImplementationPairs = probe.pairs
        dset.discoveredChains = probe.discovered
        dset.enumeratedChildren = probe.children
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

    # Group instances by chain for the output. Resolve each chain's numeric id
    # from the registry so DeploymentChain.chainId is populated (was always 0).
    def _new_chain(name: str) -> DeploymentChain:
        profile = (chain_registry.resolve(name)
                   if isinstance(name, (str, int)) else None)
        return DeploymentChain(
            name=name, chainId=profile.chain_id if profile else 0)

    by_chain: dict[str, DeploymentChain] = {}
    for name in chain_names:
        by_chain[name] = _new_chain(name)
    for inst in instances:
        chain_key = inst.chain or "unknown"
        if chain_key not in by_chain:
            by_chain[chain_key] = _new_chain(chain_key)
        by_chain[chain_key].instances.append(inst)
    dset.chains = list(by_chain.values())

    # Same-address → chains map: group every address that appears on ≥2 chains
    # (the CREATE2/deterministic-deploy fingerprint) into one logical
    # multi-instance contract. Fold in same-address probe discoveries so an
    # address found live on an undeclared chain joins its group. (#1977)
    addr_chains: dict[str, dict[str, str]] = {}
    for inst in instances:
        if not inst.address:
            continue
        addr_chains.setdefault(inst.address.lower(), {})
        ch = inst.chain or "unknown"
        if ch != "unknown":
            addr_chains[inst.address.lower()][ch.lower()] = inst.kind
    for disc in dset.discoveredChains:
        if disc.address and disc.chain:
            addr_chains.setdefault(disc.address.lower(), {})[disc.chain.lower()] = "unknown"
    for addr, chains in addr_chains.items():
        if len(chains) < 2:
            continue
        kinds = {k for k in chains.values() if k and k != "unknown"}
        dset.sameAddressMap.append(SameAddressGroup(
            address=addr,
            chains=sorted(chains),
            kind=next(iter(kinds)) if len(kinds) == 1 else "unknown",
        ))

    _log(
        f"chains={len(dset.chains)}, instances={len(instances)}, "
        f"proxy-pairs={len(dset.proxyImplementationPairs)}, "
        f"factories={len(dset.factories)}, unresolved={len(dset.unresolved)}, "
        f"discovered-chains={len(dset.discoveredChains)}, "
        f"children={len(dset.enumeratedChildren)}, "
        f"onchain={dset.onchainProbed}"
    )
    return dset
