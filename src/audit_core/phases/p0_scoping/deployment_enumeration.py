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
A probe that could not run is never reported as a probe that found nothing:
``onchainProbed`` is claimed only once the RPC has actually answered, and every
degradation (unreachable RPC, abandoned chain, truncated seed list, disabled
public-RPC fallback) is recorded in ``notes``. (#2590)
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core import chains as chain_registry
from audit_core.kernel import strip_noncode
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
# (24 hex zeros) followed by the 20-byte (40 hex) address. Used by
# :func:`_decode_addr` to pull one address out of a single `cast storage` word.
_ADDR_WORD_RE = re.compile(r"0x0{24}([a-fA-F0-9]{40})")

# `cast logs` prints a topic / the whole data section as ONE `0x…` blob holding
# a RUN of 32-byte words. Anchoring the address pattern on a literal "0x" only
# ever matched the FIRST word of such a blob, so a non-indexed `address` param
# preceded by any other param was never seen. Match the blob, then walk it word
# by word. (#2759)
_HEX_BLOB_RE = re.compile(r"0x([a-fA-F0-9]{64,})")

# A left-padded word is only *plausibly* an address above the reserved
# precompile range: a small uint parameter (an id, an amount, a timestamp)
# encodes to a word indistinguishable from an address, and reporting
# ``uint256 id = 5`` as a deployed child is a fabricated instance an auditor
# has to chase down. Withhold rather than guess. (#2759)
_MIN_PLAUSIBLE_ADDR = 0xFFFF

# Any URL in a captured `cast` error is redacted before it can reach the
# artifact: an RPC url may embed an API key and this phase never writes one to
# disk. (#2590)
_URL_RE = re.compile(r"https?://\S+")

# Probe budget. Every probe call is a `cast` subprocess against a third-party
# RPC that routinely rate-limits or hangs; the runner's 600 s default meant one
# dead endpoint could stall Phase 0 for hours (40 addresses x 11 chains x 600 s).
# (#2769)
_PROBE_TIMEOUT = 15
# `cast logs` scans a block range, so it gets a longer budget than a single
# eth_call / eth_getStorageAt round-trip.
_LOGS_TIMEOUT = 60
# Abandon a candidate chain after this many consecutive failed calls: a dead or
# rate-limited endpoint fails for every address, so continuing costs
# len(seed_addrs) x _PROBE_TIMEOUT for no signal. (#2769)
_PROBE_CHAIN_FAILURE_LIMIT = 3
# Upper bound on the addresses probed per candidate chain, so a mid-size
# protocol's instance list cannot turn into hundreds of sequential calls. The
# truncation is recorded in the notes, never applied silently. (#2769)
_PROBE_SEED_CAP = 25
# Upper bound on the `cast code` calls spent verifying one factory's children.
# A busy factory's creation-event log can hold thousands of address words, and
# each check is a round-trip; beyond the cap the candidates are withheld (never
# reported unverified) and `childCount` is a floor, which the notes say. (#3702)
_CHILD_VERIFY_CAP = 250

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
# Keyed by the canonical registry name; keyless on purpose — no secret is ever
# persisted.
#
# OPT-IN ONLY (``allow_public_rpc``). Probing these discloses an undisclosed
# deployment address of a confidential target to a third-party operator who
# logs client IP + queried address; an auditor who passed their own ``--rpc``
# has not consented to that egress. With the fallback off the candidate set can
# be empty, which makes the "missing chain" defense inert — so that outcome is
# recorded in ``notes`` rather than read as "no undeclared chains". (#2776)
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
    "bob": "https://rpc.gobob.xyz",
}


def _log(msg: str) -> None:
    log(PHASE, msg)


def _canon(name: object) -> str:
    """Canonical registry name for a chain label, else its lowercased form.

    Every chain key in this phase goes through here. A chain declared under a
    registry alias ("mainnet") and the same chain derived from a broadcast
    chain-id ("ethereum") used to produce two ``DeploymentChain`` rows with the
    same chainId and a FABRICATED ``sameAddressMap`` CREATE2 group spanning one
    physical chain. (#2588)
    """
    if not isinstance(name, (str, int)) or isinstance(name, bool):
        return ""
    profile = chain_registry.resolve(name)
    if profile:
        return profile.name
    return str(name).strip().lower()


def _chain_name(chain_id: str) -> str:
    """Canonical chain name for a numeric chain id from a deploy artifact."""
    name = _CHAIN_NAMES.get(str(chain_id))
    if name:
        return name
    # Fall back to the registry so an id outside the hardcoded map still groups
    # under its canonical name instead of a bare numeric string. (#2588)
    profile = chain_registry.resolve(str(chain_id))
    return profile.name if profile else str(chain_id)


def _scope_chain_name(ch: dict) -> str:
    """Canonical chain name for one ``scope.chains[]`` entry.

    Prefers the declared numeric ``chainId``: it is authoritative when ``name``
    is free text an analyst typed ("Ethereum Mainnet") that the registry cannot
    resolve — which otherwise left the client's OWN declared chain outside
    ``declared_chains`` and reported it as an undeclared cross-chain discovery.
    (#2593)
    """
    cid = ch.get("chainId")
    if isinstance(cid, (str, int)) and not isinstance(cid, bool):
        profile = chain_registry.resolve(cid)
        if profile:
            return profile.name
    return _canon(ch.get("name", "") or "")


def _declared_chain_id(ch: dict) -> int:
    """Numeric ``chainId`` an entry declares, or 0 when it declares none.

    Kept separate from :func:`_scope_chain_name`, which only *resolves* an id
    against the registry and therefore discards one the registry does not
    carry. (#3706)
    """
    cid = ch.get("chainId")
    if isinstance(cid, bool):
        return 0
    if isinstance(cid, int):
        return cid if cid > 0 else 0
    if isinstance(cid, str) and cid.strip().isdigit():
        return int(cid.strip())
    return 0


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

# A CONTRACT-CREATION site: the only evidence that names something a factory.
#
# This used to also accept two pure NAMING heuristics — `function create…(` and
# `emit …Created`/`…Deployed` — which say nothing about whether the contract can
# deploy anything. A registry whose `createOrder(...)` writes a struct into
# `mapping(uint256 => Order) orders` and emits `OrderCreated(uint256, address,
# address, address, uint256)` matched BOTH, was named a factory, and had its
# whole event log enumerated as children: 473 "clones", 470 of them EOAs, the
# first one the protocol's own owner. `create`/`created` is the vocabulary of
# every order book, auction, vault-position and proposal in DeFi; it is not the
# vocabulary of CREATE. Require the deploy expression itself. (#3702)
#
# The raw-EVM deploy path is included: a CREATE2 deployer whose CONSTRUCTOR
# returns runtime code declares no `function create…`, constructs no `new X{}`
# and emits no `…Deployed` event, and on a beacon-proxy protocol that is the
# contract which mints every proxy. (#3552)
#
# `new bytes(n)` / `new string(n)` are memory allocations, not deployments;
# `new X[](n)` cannot match because the bracket precedes the paren.
_FACTORY_HINT = re.compile(
    r"\bnew\s+(?!bytes\b|string\b)\w+\s*[({]|"
    r"\bcreate2\s*\(|\bcreate\s*\(\s*0|"
    r"\bClones\s*\.|\bcloneDeterministic\s*\(|EIP1167|"
    r"type\s*\(\s*\w+\s*\)\s*\.\s*creationCode|\bCreate2\s*\.\s*deploy")

# The subset of the creation sites above that mint MINIMAL PROXIES, i.e. the
# only source evidence that a child is literally a `clone`. Without it a child
# is recorded as an "instance": kind is a claim later phases reason over (a
# clone shares its implementation's code and keeps its own storage), and it must
# follow the evidence rather than the enumeration path. (#3702)
_CLONE_HINT = re.compile(r"\bClones\s*\.|\bcloneDeterministic\s*\(|EIP1167")

#: A file that declares only interfaces. `function createVault(...) external;`
#: in an `interface` matches the factory hint above, but an interface has no
#: deploy path — it is a description of someone else's. `_CONTRACT_DECL` covers
#: only `contract`/`library`, so such a file contributed zero declarations and
#: was listed under its own filename. (#3552)
_INTERFACE_DECL = re.compile(r"\binterface\s+(\w+)")


def is_deployable_source(text: str) -> bool:
    """Whether *text* declares something that can actually deploy. Pure. (#3552)

    False for a file whose only declarations are interfaces. An abstract
    contract still counts: it carries a body, and a factory is routinely
    declared abstract and inherited.

    Comments are blanked first. `_CONTRACT_DECL` is a bare word match, so the
    NatSpec line `/// @notice The relay contract` followed by `function relay()`
    read as a `contract` declaration named `function` — which is how an
    interface-only file passed the very guard that exists to reject it. (#3702)
    """
    return bool(_CONTRACT_DECL.search(strip_noncode(text or "")))

_FACTORY_EVENT = re.compile(
    r"event\s+(\w*(?:Deployed|Created)\s*\([^)]*\))")

# Contract/library declarations in a factory source file — the identifiers an
# enumerated on-chain instance could carry for it. (#2579)
_CONTRACT_DECL = re.compile(r"\b(?:contract|library)\s+(\w+)")


@dataclass
class _SourceFactory:
    """A factory declaration found in source plus the names it may deploy under.

    ``names`` is the join key used to attach a real on-chain address to the
    entry (the file stem and every ``contract X`` declared in it), because
    ``FactoryEntry`` carries no contract-name field of its own. (#2579)
    """

    entry: FactoryEntry
    names: set[str] = field(default_factory=set)


def _resolve_scope_files(repo: Path, scope: dict) -> list[Path]:
    """Resolve the Solidity files to scan, respecting ``inScope``.

    ``scope`` is untrusted upstream input: a non-string ``inScope`` entry used
    to raise ``TypeError`` out of ``repo / entry`` and abort the whole phase, and
    an absolute or ``../`` entry escaped the repo root (``repo / "/etc/passwd"``
    evaluates to ``/etc/passwd``, which was then read). Mirrors the hardened
    resolver the sibling target-profile module already applies to this same
    field. (#2781)
    """
    in_scope = scope.get("inScope") or []
    if isinstance(in_scope, list) and in_scope:
        try:
            repo_root = repo.resolve()
        except OSError:
            return []
        files: list[Path] = []
        for entry in in_scope:
            if not isinstance(entry, str):
                continue
            candidate = repo / entry
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(repo_root):
                continue  # absolute path or ../ traversal escapes the repo
            if resolved.is_dir():
                files.extend(sorted(resolved.rglob("*.sol")))
            else:
                files.append(candidate)
        return files

    files = []
    for d in ("src", "contracts", "solidity", "protocol"):
        src = repo / d
        if src.is_dir():
            files.extend(sorted(src.rglob("*.sol")))
    return files


#: A state variable holding the beacon a proxy set points at.
_BEACON_VAR = re.compile(
    r"^\s*(?:address|I?[A-Z]\w*Beacon\w*|UpgradeableBeacon)\s+"
    r"(?:public|internal|private|immutable|constant|\s)*"
    r"(?P<name>\w*[Bb]eacon\w*)\s*[;=]",
    re.MULTILINE,
)

#: …and the implementation/template it serves.
_IMPL_VAR = re.compile(
    r"^\s*(?:address|I?[A-Z]\w*)\s+"
    r"(?:public|internal|private|immutable|constant|\s)*"
    r"(?P<name>\w*(?:[Tt]emplate|[Ii]mplementation|[Ll]ogic|[Mm]aster)\w*)"
    r"\s*[;=]",
    re.MULTILINE,
)


def static_proxy_pairs(text: str, source: str) -> list[ProxyImplPair]:
    """Beacon → implementation edges readable from source alone. Pure. (#3552)

    ``proxyImplementationPairs`` was produced only by on-chain probing, so an
    offline run on a protocol that is *entirely* beacon-proxied reported ``[]``
    — which reads as "no proxy/implementation relationship exists" rather than
    "nothing was probed". A contract holding both a beacon reference and the
    template it serves states that edge in its own declarations, and no RPC is
    needed to read it.

    Names, not addresses: offline there are no addresses, and ``source`` says
    so. Emitting an empty ``proxy`` would be worse than emitting the identifier
    a reviewer can grep for.
    """
    beacons = [m.group("name") for m in _BEACON_VAR.finditer(text or "")]
    impls = [m.group("name") for m in _IMPL_VAR.finditer(text or "")]
    if not beacons or not impls:
        return []
    return [
        ProxyImplPair(
            proxy=beacons[0], implementation=impls[0],
            proxyType="beacon", source=f"source:{source}",
        )
    ]


def _scan_factory_sources(
    repo: Path, scope: dict,
) -> tuple[list[str], list[_SourceFactory], list[ProxyImplPair]]:
    """Scan in-scope source for proxy shapes and factory declarations."""
    proxy_types: set[str] = set()
    factories: list[_SourceFactory] = []
    static_pairs: list[ProxyImplPair] = []
    for p in _resolve_scope_files(repo, scope):
        if not p.is_file():
            continue
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for ptype, pat in _PROXY_HINTS:
            if pat.search(text):
                proxy_types.add(ptype)
        static_pairs.extend(static_proxy_pairs(text, p.name))
        # Factory detection runs on comment-blanked code. A creation site is
        # now the sole factory evidence, and NatSpec routinely describes one
        # ("deploys a new Vault (...)", "@dev uses Clones.clone") in a file that
        # deploys nothing — the grep an auditor runs by hand to check the claim
        # hits exactly that prose. (#3702)
        code = strip_noncode(text)
        if _FACTORY_HINT.search(code) and is_deployable_source(text):
            event = _FACTORY_EVENT.search(code)
            entry = FactoryEntry(
                address="",
                childEvent=event.group(1).strip() if event else "",
                createsVia="clone" if _CLONE_HINT.search(code) else "create",
                source=f"deploy-script:{p.name}" if "script" in str(p).lower()
                else f"source:{p.name}",
            )
            # Join keys for the address correlation. A declared contract name is
            # only usable when the file declares exactly ONE contract: a file
            # holding both `contract Factory` and the `contract Vault` it
            # deploys would otherwise join to the VAULT's address and enumerate
            # that address's logs as factory children — a fabricated child set.
            # Withhold the ambiguous key rather than guess. (#2579)
            decls = _CONTRACT_DECL.findall(code)
            names = {p.stem}
            if len(decls) == 1:
                names.update(decls)
            factories.append(_SourceFactory(entry=entry, names=names))
    return sorted(proxy_types), factories, static_pairs


def detect_source_shapes(repo: Path, scope: dict) -> tuple[list[str], list[FactoryEntry]]:
    """Scan in-scope source for proxy shapes and factory declarations."""
    proxy_types, found, _pairs = _scan_factory_sources(repo, scope)
    return proxy_types, [f.entry for f in found]


def _correlate_factory_addresses(
    found: list[_SourceFactory], instances: list[ContractInstance],
) -> None:
    """Attach a deployed factory's address/chain to its source-detected entry.

    ``detect_source_shapes`` only sees the factory in *source*, so every entry
    it builds carries ``address=""`` — and ``probe_onchain`` skips any factory
    whose address fails :func:`_valid_addr`. Since it is the sole ``FactoryEntry``
    producer, factory child enumeration (doc 0.6 step 4) was unreachable through
    ``run_deployment_set`` on every real run. Join the source factory to an
    enumerated instance by contract name so the step actually fires. (#2579)
    """
    by_label: dict[str, ContractInstance] = {}
    for inst in instances:
        label = (inst.label or "").strip().lower()
        if label and label not in by_label and _valid_addr(inst.address):
            by_label[label] = inst
    for fac in found:
        if _valid_addr((fac.entry.address or "").lower()):
            continue
        for name in sorted(fac.names):
            match = by_label.get(name.strip().lower())
            if match is not None:
                fac.entry.address = match.address
                fac.entry.chain = match.chain
                break


# ── deployment-artifact enumeration ─────────────────────────────────────────

def _deployment_network(dep_json: Path, data: dict) -> str:
    """Canonical chain for a ``deployments/<network>/<Name>.json`` artifact.

    The network is the directory name (and hardhat-deploy sometimes writes a
    numeric ``chainId`` into the artifact itself, which wins). Without it every
    hardhat-deploy address filed under chain "unknown" with chainId 0 and was
    excluded from the same-address cross-chain grouping, which skips
    "unknown". (#2586)
    """
    cid = data.get("chainId")
    if isinstance(cid, (str, int)) and not isinstance(cid, bool):
        profile = chain_registry.resolve(str(cid).strip())
        if profile:
            return profile.name
    net = dep_json.parent.name
    return "" if net == "deployments" else _canon(net)


def enumerate_deployment_artifacts(repo: Path) -> list[ContractInstance]:
    """Pull addresses from broadcast/, deployments/, and deploy scripts."""
    instances: list[ContractInstance] = []
    # Dedup keyed on (chain, address), NOT address alone: a CREATE2/deterministic
    # deploy legitimately lands at the SAME address on several chains, and
    # collapsing by address silently dropped every chain after the first —
    # defeating sameAddressMap for the most common address source. Mirrors the
    # per-chain dedup ``run_deployment_set`` already applies to scope addresses.
    # (#2582)
    seen: set[tuple[str, str]] = set()

    def _add(addr: str, source: str, label: str = "", chain: str = "") -> None:
        if not isinstance(addr, str):
            return
        addr = addr.lower()
        key = ((chain or "").lower(), addr)
        if _valid_addr(addr) and key not in seen:
            seen.add(key)
            instances.append(ContractInstance(
                address=addr, kind="unknown", source=source, label=label,
                chain=chain))

    # Foundry broadcast run artifacts: broadcast/<Script>/<chainId>/run-*.json
    broadcast = repo / "broadcast"
    dry_runs = 0
    if broadcast.is_dir():
        for run_json in sorted(broadcast.rglob("run-latest.json")):
            # `forge script` WITHOUT --broadcast writes simulation-predicted
            # addresses to broadcast/<script>/<id>/dry-run/run-latest.json.
            # Those contracts were never deployed, so ingesting them as real
            # instances invents addresses for the auditor to classify and burns
            # a cross-chain probe per candidate chain on each phantom. (#2762)
            if "dry-run" in run_json.parts:
                dry_runs += 1
                continue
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
                _add(addr, "broadcast",
                     name if isinstance(name, str) else "",
                     _chain_name(chain_id))
    if dry_runs:
        _log(f"skipped {dry_runs} dry-run broadcast artifact(s) (simulated, "
             "never deployed)")

    # hardhat-deploy / custom deployments/<network>/<Name>.json
    deployments = repo / "deployments"
    if deployments.is_dir():
        for dep_json in sorted(deployments.rglob("*.json")):
            # hardhat-deploy sidecar: solcInputs/*.json are compiler inputs, not
            # deployment records. (#2586)
            if "solcInputs" in dep_json.parts:
                continue
            try:
                data = json.loads(dep_json.read_text(errors="replace"))
            except (json.JSONDecodeError, OSError):
                continue
            if isinstance(data, dict) and data.get("address"):
                _add(data["address"], "deployments-json", dep_json.stem,
                     _deployment_network(dep_json, data))

    return instances


#: Foundry ``transactionType`` values that denote a *deterministic* deploy.
#: CREATE3 is CREATE2 with a proxy in front, so it lands in the same bucket.
_CREATE2_TX_TYPES = {"CREATE2", "CREATE3"}


def _create2_provenance(repo: Path) -> dict[str, bool]:
    """Per-address deterministic-deploy provenance from broadcast artifacts.

    Foundry records a ``transactionType`` per deployment in
    ``broadcast/<Script>/<chainId>/run-latest.json`` — ``CREATE2`` for a
    deterministic deploy, ``CREATE`` for a nonce-derived one. That is the only
    authoritative per-address answer available offline, and it settles the
    question in BOTH directions: two independent nonce-0 deployments from the
    same EOA collide at the same address on two chains with plain CREATE, so
    "same address on ≥2 chains" is on its own no proof of CREATE2. An address
    with no deploy record is left OUT of the mapping (unknown) rather than
    reported as ``False`` — absent evidence is not evidence of absence. (#3102)
    """
    broadcast = repo / "broadcast"
    if not broadcast.is_dir():
        return {}
    seen: dict[str, set[str]] = {}
    for run_json in sorted(broadcast.rglob("run-latest.json")):
        if "dry-run" in run_json.parts:
            continue          # simulated, never deployed (#2762)
        # Untrusted repo file — mirror the defensive shape guards
        # ``enumerate_deployment_artifacts`` applies to the same artifact.
        try:
            data = json.loads(run_json.read_text(errors="replace"))
        except (json.JSONDecodeError, OSError):
            continue
        if not isinstance(data, dict):
            continue
        txs = data.get("transactions")
        for tx in txs if isinstance(txs, list) else []:
            if not isinstance(tx, dict):
                continue
            addr = tx.get("contractAddress")
            ttype = tx.get("transactionType")
            if not isinstance(addr, str) or not addr:
                continue
            if isinstance(ttype, str) and ttype.strip():
                seen.setdefault(addr.lower(), set()).add(ttype.strip().upper())
    return {a: bool(t & _CREATE2_TX_TYPES) for a, t in seen.items()}


# ── on-chain probing (optional) ─────────────────────────────────────────────

@dataclass
class CastStats:
    """Success/failure accounting for the ``cast`` calls of one probe.

    ``_cast_call`` returns ``""`` both for a call that succeeded and found
    nothing and for a call that never ran, and the non-zero exit was discarded
    without a log line — so an RPC that never answered (typo'd host, expired
    key, rate limit) produced an artifact indistinguishable from a clean probe
    that found nothing. (#2590)
    """

    ok: int = 0
    failed: int = 0
    first_error: str = ""


def _cast_probe(
    args: list[str],
    repo: Path,
    *,
    stats: CastStats | None = None,
    timeout: int = _PROBE_TIMEOUT,
) -> tuple[str, bool]:
    """Run ``cast`` and report BOTH its output and whether it actually ran."""
    r = run(["cast", *args], cwd=repo, timeout=timeout)
    if r.returncode == 0:
        if stats is not None:
            stats.ok += 1
        return r.stdout.strip(), True
    if stats is not None:
        stats.failed += 1
        if not stats.first_error:
            err = [ln.strip() for ln in
                   (getattr(r, "stderr", "") or "").splitlines() if ln.strip()]
            # cast echoes the failing URL back ("error sending request for url
            # (https://…/<key>)"), and this string reaches the artifact's notes.
            # This phase's contract is that RPC secrets stay in transient argv
            # and are never written to disk, so redact before recording. (#2590)
            first = _URL_RE.sub("<rpc>", err[0]) if err else ""
            stats.first_error = first[:160] or f"exit {r.returncode}"
            _log(f"cast {args[0]} failed: {stats.first_error}")
    return "", False


def _cast_call(
    args: list[str],
    repo: Path,
    *,
    stats: CastStats | None = None,
    timeout: int = _PROBE_TIMEOUT,
) -> str:
    return _cast_probe(args, repo, stats=stats, timeout=timeout)[0]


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
    topics/data, and cast prints a whole data section as ONE ``0x…`` blob of
    concatenated words — so match the blob and walk it word by word instead of
    anchoring on a literal ``0x`` (which saw only the first word, fabricating a
    child address from a leading uint parameter and dropping the real one).
    Words below the reserved precompile range are withheld: a small uint is
    indistinguishable from an address once encoded. Deduped, order-preserving.
    (#2759)
    """
    out: list[str] = []
    seen: set[str] = set()
    for blob in _HEX_BLOB_RE.findall(text or ""):
        for i in range(0, len(blob) - 63, 64):
            word = blob[i:i + 64]
            if word[:24] != "0" * 24:
                continue
            addr = ("0x" + word[24:]).lower()
            if not _valid_addr(addr) or int(addr, 16) <= _MIN_PLAUSIBLE_ADDR:
                continue
            if addr not in seen:
                seen.add(addr)
                out.append(addr)
    return out


def _addresses_from_call(text: str) -> list[str]:
    """Pull plain (ABI-decoded) addresses out of a ``cast call`` result.

    ``cast`` decodes an ``…(address[])`` / ``…(address)`` return to plain
    ``0x<40hex>`` addresses (a bracketed array or whitespace-separated list),
    NOT the left-padded 32-byte words that appear in raw ``cast logs``
    topics/data — so this matches on :data:`_ADDR_RE` rather than the word walk
    in :func:`_addresses_from_logs` (which would find nothing here). Deduped,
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
    factory/beacon/diamond child instances enumerated on-chain. ``rpcReachable``
    and ``notes`` carry the degradation record: a probe that could not run must
    never read as a probe that found nothing. (#2590)
    """

    pairs: list[ProxyImplPair] = field(default_factory=list)
    discovered: list[DiscoveredChain] = field(default_factory=list)
    children: list[ContractInstance] = field(default_factory=list)
    rpcReachable: bool = False
    notes: list[str] = field(default_factory=list)
    stats: CastStats = field(default_factory=CastStats)


def _probe_cross_chain(
    seed_addrs: list[str],
    declared: set[str],
    chain_rpcs: dict[str, str],
    repo: Path,
    *,
    stats: CastStats | None = None,
    notes: list[str] | None = None,
) -> list[DiscoveredChain]:
    """Same-address probing across chains → undeclared chains (doc 0.6 step 1).

    For every seed/declared address, run ``cast code`` on each candidate chain
    (any chain with a known RPC that is NOT in the declared scope). Non-empty
    bytecode on an undeclared chain is the "missing chain" signal. A chain is
    abandoned after :data:`_PROBE_CHAIN_FAILURE_LIMIT` consecutive failures so a
    dead endpoint costs three timeouts, not one per address. (#2769)
    """
    discovered: list[DiscoveredChain] = []
    for chain_name, rpc in chain_rpcs.items():
        if not rpc or chain_name in declared:
            continue
        profile = chain_registry.resolve(chain_name)
        chain_id = profile.chain_id if profile else 0
        failures = 0
        for addr in seed_addrs:
            code, ok = _cast_probe(
                ["code", addr, "--rpc-url", rpc], repo, stats=stats)
            if not ok:
                failures += 1
                if failures >= _PROBE_CHAIN_FAILURE_LIMIT:
                    msg = (f"cross-chain probe abandoned for {chain_name} after "
                           f"{failures} consecutive failed cast calls")
                    _log(msg)
                    if notes is not None:
                        notes.append(msg)
                    break
                continue
            failures = 0
            if _has_code(code):
                discovered.append(DiscoveredChain(
                    chain=chain_name, chainId=chain_id, address=addr,
                    source="onchain-crosschain"))
    return discovered


def _enumerate_factory_children(
    factory: str, event: str, rpc: str, repo: Path,
    *, stats: CastStats | None = None,
) -> list[str] | None:
    """Enumerate a factory's child instances via ``cast logs`` (doc 0.6 step 4).

    Filters logs to the factory address AND to its child-creation event
    signature, then extracts the created-contract addresses ABI-encoded in the
    log topics/data. Returns addresses other than the factory itself.

    Returns ``None`` — "not enumerated" — when there is no child-creation event
    to key the query on. This used to fall back to an UNFILTERED
    ``cast logs --address <factory>``, which returns every log the address has
    ever emitted, and :func:`_addresses_from_logs` then read every left-padded
    address word in those topics/data as a created contract. Those words are
    event *parameters*: a sender, an order owner, a token. On a BOB gateway
    registry whose source contains no contract-creation site at all (its
    "children" are struct records in a mapping) that fabricated 473 instances
    stamped ``kind="clone"``, the first of which was the registry's own
    ``owner()``. An unkeyed log dump cannot tell a created child from a
    counterparty, so withhold it: the caller records that step 4 did not run,
    which is not the same claim as "this factory spawned nothing". (#3831)
    """
    # ``childEvent`` carries the declared name+params e.g.
    # ``InstanceDeployed(address)``; cast accepts it as the event signature and
    # narrows the query by topic0.
    ev = (event or "").strip()
    if not ev or "(" not in ev:
        return None
    args = ["logs", "--address", factory, "--rpc-url", rpc, ev]
    out = _cast_call(args, repo, stats=stats, timeout=_LOGS_TIMEOUT)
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
    an empty :class:`ProbeResult` with ``rpcReachable`` False, so offline runs
    behave exactly as before.
    """
    result = ProbeResult()
    if not which("cast"):
        _log("cast not available, skipping on-chain probe")
        result.notes.append("cast not installed, on-chain probe skipped")
        return result

    factories = factories or []
    declared = {c.lower() for c in (declared_chains or set())}
    chain_rpcs = chain_rpcs or {}

    # One cheap reachability check before spending calls per address: a typo'd
    # host, an expired API key, or a rate-limited endpoint fails EVERY call, and
    # `cast` reports that with a non-zero exit that used to be swallowed whole.
    # Establish once whether the RPC answers at all. (#2590)
    _, default_rpc_reachable = _cast_probe(
        ["chain-id", "--rpc-url", rpc], repo, stats=result.stats)
    result.rpcReachable = default_rpc_reachable
    rpc_health: dict[str, bool] = {rpc: default_rpc_reachable}

    def _rpc_usable(url: str) -> bool:
        if not url:
            return False
        if url not in rpc_health:
            _, rpc_health[url] = _cast_probe(
                ["chain-id", "--rpc-url", url], repo, stats=result.stats)
        if rpc_health[url]:
            result.rpcReachable = True
        return rpc_health[url]

    if not default_rpc_reachable:
        msg = "default rpc unreachable; trying any chain-specific RPCs"
        if result.stats.first_error:
            msg += f" ({result.stats.first_error})"
        _log(msg)
        result.notes.append(msg)

    for inst in instances:
        # A deployment belongs to its own chain.  Using the single default RPC
        # for every instance silently classified Base/Arbitrum addresses against
        # Ethereum whenever a multi-chain scope was supplied.
        inst_rpc = chain_rpcs.get(_canon(inst.chain), "") or rpc
        if not _rpc_usable(inst_rpc):
            result.notes.append(
                f"RPC unavailable for {inst.chain or 'unknown chain'}; "
                f"{inst.address} was not classified on-chain")
            continue
        impl = _cast_call(
            ["implementation", inst.address, "--rpc-url", inst_rpc], repo,
            stats=result.stats)
        impl_addr = impl.lower() if impl and _valid_addr(impl) else ""
        if not impl_addr:
            # `cast implementation` is not in every foundry build and a
            # transparent proxy's implementation() reverts for a non-admin
            # caller, so fall back to reading the ERC-1967 implementation slot.
            impl_addr = _decode_addr(_cast_call(
                ["storage", inst.address, ERC1967_IMPL_SLOT,
                 "--rpc-url", inst_rpc], repo, stats=result.stats))
        if impl_addr:
            inst.kind = "proxy"
            admin_out, admin_ok = _cast_probe(
                ["storage", inst.address, ERC1967_ADMIN_SLOT,
                 "--rpc-url", inst_rpc], repo, stats=result.stats)
            if not admin_ok:
                proxy_type = "erc1967"
            else:
                proxy_type = "transparent" if _decode_addr(admin_out) else "uups"
            result.pairs.append(ProxyImplPair(
                proxy=inst.address, implementation=impl_addr,
                proxyType=proxy_type, source="onchain", chain=inst.chain))
            continue
        beacon = _cast_call(
            ["storage", inst.address, ERC1967_BEACON_SLOT,
             "--rpc-url", inst_rpc], repo, stats=result.stats)
        beacon_addr = _decode_addr(beacon)
        if beacon_addr:
            inst.kind = "beacon"
            impl_addr = _decode_addr(_cast_call(
                ["call", beacon_addr, "implementation()(address)",
                 "--rpc-url", inst_rpc], repo, stats=result.stats))
            if impl_addr:
                result.children.append(ContractInstance(
                    address=impl_addr, kind="implementation",
                    source="onchain-beacon", label="beacon-impl",
                    chain=inst.chain))
            continue
        facets = _cast_call(
            ["call", inst.address, "facetAddresses()(address[])",
             "--rpc-url", inst_rpc], repo, stats=result.stats)
        if facets:
            inst.kind = "diamond"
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
        frpc = chain_rpcs.get(_canon(fac.chain), "") or rpc
        if not _rpc_usable(frpc):
            continue
        child_addrs = _enumerate_factory_children(
            addr, fac.childEvent, frpc, repo, stats=result.stats)
        if child_addrs is None:
            # Not enumerable, not empty: ``childCount`` stays -1 (unknown) and
            # the gap is recorded, rather than the log dump's event
            # counterparties being reported as spawned instances. (#3831)
            msg = (f"factory {addr} on {fac.chain or 'the target chain'} not "
                   "enumerated: no child-creation event declared in source to "
                   "key the log query on")
            _log(msg)
            result.notes.append(msg)
            continue
        # Every candidate must HOLD CODE before it is named a child. Even a
        # creation-event-keyed query returns the event's other address
        # parameters — `event VaultDeployed(address vault, address owner)`
        # yields the owner too — and an address with no code is not a contract,
        # so it cannot be an instance of anything. This check was absent, and
        # `kind` / `storageIndependent` are claims p2 and p4 reason over: a
        # phantom per-instance trust surface costs review budget the target
        # never earned. A candidate whose `cast code` call FAILED is undecided,
        # not codeless, and is withheld with its own count. (#3702)
        verified: list[str] = []
        no_code = 0
        undecided = 0
        capped = max(0, len(child_addrs) - _CHILD_VERIFY_CAP)
        for c in child_addrs[:_CHILD_VERIFY_CAP]:
            out, ok = _cast_probe(
                ["code", c, "--rpc-url", frpc], repo, stats=result.stats)
            if not ok:
                undecided += 1
            elif _has_code(out):
                verified.append(c)
            else:
                no_code += 1
        kind = "clone" if fac.createsVia == "clone" else "instance"
        fac.childCount = len(verified)
        for c in verified:
            result.children.append(ContractInstance(
                address=c, kind=kind, source="onchain-factory",
                label="factory-child", chain=fac.chain))
        if no_code or undecided or capped:
            result.notes.append(
                f"factory {addr}: {len(verified)} of {len(child_addrs)} "
                f"address(es) in its creation-event logs hold code and are "
                f"reported as children ({no_code} had none, {undecided} could "
                f"not be checked, {capped} beyond the verification cap)")

    # Same-address cross-chain probing (doc 0.6 step 1) — "missing chain".
    seed_addrs: list[str] = []
    seen_seed: set[str] = set()
    for inst in instances:
        a = (inst.address or "").lower()
        if _valid_addr(a) and a not in seen_seed:
            seen_seed.add(a)
            seed_addrs.append(a)
    if len(seed_addrs) > _PROBE_SEED_CAP:
        msg = (f"cross-chain probe limited to the first {_PROBE_SEED_CAP} of "
               f"{len(seed_addrs)} addresses")
        _log(msg)
        result.notes.append(msg)
        seed_addrs = seed_addrs[:_PROBE_SEED_CAP]
    result.discovered = _probe_cross_chain(
        seed_addrs, declared, chain_rpcs, repo,
        stats=result.stats, notes=result.notes)

    return result


# ── orchestrator ────────────────────────────────────────────────────────────

def _build_chain_rpcs(
    scope: dict, default_rpc: str, *, allow_public: bool = False,
) -> dict[str, str]:
    """Map candidate-chain name → RPC url for cross-chain probing.

    Draws RPCs from (in increasing precedence) the chain registry — the
    ``ChainProfile.rpc`` if set, plus the keyless :data:`_PUBLIC_RPC` fallback
    when ``allow_public`` is set — and any ``scope.chains[].rpcUrl`` the client
    supplied. The public fallback is opt-in because probing it discloses the
    target's addresses to third-party operators (#2776). Returns an empty map
    when no per-chain RPC is known at all, so cross-chain probing degrades to a
    no-op.
    """
    rpcs: dict[str, str] = {}
    for name, profile in chain_registry.CHAINS.items():
        rpc = profile.rpc or (_PUBLIC_RPC.get(name, "") if allow_public else "")
        if rpc:
            rpcs[name] = rpc
    for ch in scope.get("chains", []) or []:
        if not isinstance(ch, dict):
            continue
        name = _scope_chain_name(ch)
        url = ch.get("rpcUrl", "") or ""
        if name and isinstance(url, str) and url:
            rpcs[name] = url
    return rpcs


def _classification_leads(instances: list[ContractInstance]) -> list[str]:
    """Offline leads: every unclassified address still needs an RPC lookup."""
    return [
        f"{inst.address}"
        + (f" ({inst.label})" if inst.label else "")
        + ": classify (proxy/factory/singleton) via RPC"
        for inst in instances if inst.kind == "unknown"
    ]


def run_deployment_set(
    repo: Path,
    scope: dict,
    intake: dict | None = None,
    *,
    rpc: str = "",
    output_dir: Path | None = None,
    allow_public_rpc: bool = False,
) -> DeploymentSet:
    """Build deployment-set.json from artifacts, source, and optional RPC.

    ``output_dir`` is accepted for signature parity with the sibling p0
    ``run_*`` entrypoints — the caller persists ``deployment-set.json`` into it.
    It is deliberately NOT used to dump raw on-chain probe output: that transcript
    embeds the ``--rpc-url`` values (which may carry API keys), and this phase's
    contract is that RPC secrets stay in transient ``cast`` argv and are never
    written to disk.

    ``allow_public_rpc`` opts the same-address cross-chain probe into the keyless
    public endpoints in :data:`_PUBLIC_RPC`. It is off by default: those hosts
    would otherwise receive every deployed address of a confidential target
    without the auditor ever asking for that egress. (#2776)
    """
    _log("starting deployment enumeration")
    dset = DeploymentSet()
    notes: list[str] = []

    # Seed chains from scope + intake (client-stated deployment targets).
    # scope/intake are untrusted inputs — guard member shapes so a malformed
    # entry (e.g. scope.chains = ["ethereum"]) degrades rather than crashing.
    # Names are canonicalised through the registry so one physical chain is one
    # chain key however the client spelled it. (#2588)
    chain_names: list[str] = []
    # Declared chain ids for chains the registry does not know, keyed by the
    # canonical chain key. Without this the id the client stated in
    # scope.chains[].chainId was dropped on the floor and the chain was
    # reported with `chainId: 0` — a positive assertion of a WRONG chain id,
    # which is worse than an absent field, and one that flows downstream into
    # p5/p6/p8 consumers of deployment-set.json. (#3706)
    declared_ids: dict[str, int] = {}
    unregistered_with_id: list[str] = []
    unregistered_no_id: list[str] = []
    for ch in scope.get("chains", []) or []:
        if not isinstance(ch, dict):
            continue
        name = _scope_chain_name(ch)
        if not name:
            continue
        if not chain_registry.resolve(name):
            cid = _declared_chain_id(ch)
            if cid:
                declared_ids.setdefault(name, cid)
                unregistered_with_id.append(f"{name} (chainId {cid})")
            else:
                unregistered_no_id.append(name)
        if name not in chain_names:
            chain_names.append(name)
    if isinstance(intake, dict):
        questionnaire = intake.get("questionnaire")
        if isinstance(questionnaire, dict):
            targets = questionnaire.get("deploymentTargets")
            for raw in targets if isinstance(targets, list) else []:
                name = _canon(raw)
                if name and name not in chain_names:
                    chain_names.append(name)
    # A declared chain the registry cannot resolve stays outside the declared
    # set, so the cross-chain probe can report the client's OWN chain as an
    # undeclared discovery. Surface the mislabelled entry rather than letting it
    # inflate discoveredChains silently. (#2593)
    #
    # The two cases carry DIFFERENT remediation, and merging them told an
    # operator who had already declared `chainId: 60808` to "add a chainId" —
    # advice that names a field they had populated, so following it changed
    # nothing. Only a missing id is the operator's to fix; an id audit-core
    # simply does not carry is audit-core's gap, and the honest thing is to name
    # the consequence instead of inventing a user action. (#3706)
    if unregistered_no_id:
        msg = ("declared chain(s) not in the registry and with no chainId: "
               + ", ".join(sorted(set(unregistered_no_id)))
               + ". Add a chainId to scope.chains[] so cross-chain discovery "
                 "can exclude them")
        _log(msg)
        notes.append(msg)
    if unregistered_with_id:
        msg = ("declared chain(s) not in audit-core's chain registry: "
               + ", ".join(sorted(set(unregistered_with_id)))
               + ". The declared chainId is carried through as-is; "
                 "same-address cross-chain probing is skipped for them")
        _log(msg)
        notes.append(msg)

    # Addresses declared directly in scope.chains[].addresses. Dedup against the
    # artifact-derived instances so an address present in both a broadcast/
    # deployments artifact and scope yields a single ContractInstance row.
    # Dedup is keyed on (chain, address), NOT address alone: the same
    # (CREATE2/deterministic) address legitimately lives on multiple chains, so
    # collapsing by address would silently drop a genuine cross-chain instance.
    instances = enumerate_deployment_artifacts(repo)
    for inst in instances:
        inst.chain = _canon(inst.chain) if inst.chain else ""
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
        chain_name = _scope_chain_name(ch)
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

    proxy_types, found_factories, static_pairs = _scan_factory_sources(
        repo, scope)
    # Join each source-detected factory to its deployed instance so it carries a
    # real address — without it every entry had address="" and child enumeration
    # was skipped for all of them. (#2579)
    _correlate_factory_addresses(found_factories, instances)
    factories = [f.entry for f in found_factories]
    dset.factories = factories
    # The statically-derivable proxy/implementation edges, set before the
    # on-chain probe so an OFFLINE run on a beacon-proxied protocol no longer
    # reports `[]` — which reads as 'no proxy/implementation relationship
    # exists' rather than 'nothing was probed'. An on-chain probe overwrites
    # them below, since a measured address beats an identifier. (#3552)
    dset.proxyImplementationPairs = static_pairs
    if static_pairs:
        notes.append(
            f'{len(static_pairs)} proxy/implementation edge(s) read from '
            f'source without an RPC')
    if proxy_types:
        notes.append(f"source proxy shapes: {', '.join(proxy_types)}")

    if rpc:
        # ``chain_names`` are already canonicalised (by registry name, alias, or
        # the declared numeric chainId), so a chain declared as "mainnet" or
        # "Ethereum Mainnet" + chainId 1 matches the canonical candidate key
        # "ethereum" in chain_rpcs instead of being falsely surfaced as an
        # *undeclared* cross-chain discovery. (#2588, #2593)
        declared_chains: set[str] = {str(c).lower() for c in chain_names}
        chain_rpcs = _build_chain_rpcs(
            scope, rpc, allow_public=allow_public_rpc)
        candidates = sorted(
            n for n, u in chain_rpcs.items() if u and n not in declared_chains)
        if not candidates:
            # Empty ≠ clean: with no candidate RPC the "missing chain" defense
            # never ran, and an empty discoveredChains must not read as "no
            # undeclared chains". (#2776)
            notes.append(
                "same-address cross-chain probing had no candidate RPC for an "
                "undeclared chain: public-endpoint fallback is off (opt in "
                "with allow_public_rpc)")
        else:
            _log(f"cross-chain candidates: {', '.join(candidates)}")
        probe = probe_onchain(
            instances, repo, rpc,
            factories=factories,
            declared_chains=declared_chains,
            chain_rpcs=chain_rpcs,
        )
        # On-chain evidence augments the deterministic source evidence.  An RPC
        # option must never make an already-known static beacon/implementation
        # edge disappear merely because cast was absent or the endpoint failed.
        merged_pairs: list[ProxyImplPair] = []
        seen_pairs_out: set[tuple[str, str, str, str]] = set()
        for pair in [*probe.pairs, *static_pairs]:
            key = (pair.proxy, pair.implementation, pair.proxyType, pair.chain)
            if key in seen_pairs_out:
                continue
            seen_pairs_out.add(key)
            merged_pairs.append(pair)
        dset.proxyImplementationPairs = merged_pairs
        dset.discoveredChains = probe.discovered
        dset.enumeratedChildren = probe.children
        notes.extend(probe.notes)
        # A probe whose RPC never answered found nothing because it could not
        # run, not because there was nothing to find. Claiming onchainProbed
        # there also suppressed the offline classification leads, leaving the
        # auditor with LESS than a run with no --rpc at all. (#2590)
        dset.onchainProbed = probe.rpcReachable
        if not probe.rpcReachable:
            detail = (f"{probe.stats.failed} failed cast call(s)"
                      if probe.stats.failed else "cast unavailable")
            notes.append(
                f"on-chain probe unusable ({detail}), treated as offline")
            dset.unresolved.extend(_classification_leads(instances))
        # A factory found in source but never joined to a deployed address
        # cannot be enumerated (childCount stays -1) — record the gap instead of
        # leaving an empty child list that reads like "this factory spawned
        # nothing". (#2579)
        for fac in factories:
            if not _valid_addr((fac.address or "").lower()):
                dset.unresolved.append(
                    f"{fac.source}: factory address unknown, child "
                    "enumeration (0.6 step 4) not run")
    else:
        # Offline: flag every discovered address as needing classification,
        # and record proxy shapes seen in source as review leads.
        dset.unresolved.extend(_classification_leads(instances))

    # Group instances by chain for the output. Resolve each chain's numeric id
    # from the registry so DeploymentChain.chainId is populated (was always 0).
    # Registry first, then the two ids that are already in hand for a chain the
    # registry does not carry: the one the client declared in scope.chains[],
    # and the bare numeric id `_chain_name` falls back to for a broadcast
    # artifact whose id is unknown. Both were previously dropped, so a chain
    # audit-core does not know shipped as `chainId: 0` while its real id sat in
    # the input. Only a chain with NO id anywhere stays 0. (#3706)
    def _new_chain(name: str) -> DeploymentChain:
        profile = (chain_registry.resolve(name)
                   if isinstance(name, (str, int)) else None)
        if profile:
            return DeploymentChain(name=name, chainId=profile.chain_id)
        key = str(name).strip().lower()
        chain_id = declared_ids.get(key, 0)
        if not chain_id and key.isdigit():
            chain_id = int(key)
        return DeploymentChain(name=name, chainId=chain_id)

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
        ch_key = inst.chain or "unknown"
        if ch_key != "unknown":
            addr_chains[inst.address.lower()][_canon(ch_key)] = inst.kind
    for disc in dset.discoveredChains:
        if disc.address and disc.chain:
            addr_chains.setdefault(
                disc.address.lower(), {})[_canon(disc.chain)] = "unknown"
    # ``likelyCreate2`` used to be left at its dataclass default, so every group
    # rendered "Yes" unconditionally — including a pair that is demonstrably NOT
    # a deterministic deploy (two nonce-0 deployments from one EOA collide at
    # the same address on two chains under plain CREATE). Prefer the broadcast
    # artifact's recorded transaction type, which settles it in both directions,
    # and fall back to the documented heuristic only where no deploy record
    # exists — recording there that the answer was assumed, not measured, so a
    # "Yes" an auditor acts on is traceable to evidence. (#3102)
    create2_by_addr = _create2_provenance(repo)
    assumed: list[str] = []
    for addr, chains in addr_chains.items():
        if len(chains) < 2:
            continue
        kinds = {k for k in chains.values() if k and k != "unknown"}
        # `.get` alone cannot distinguish "no record" from a recorded False.
        measured = create2_by_addr.get(addr)
        if measured is None:
            assumed.append(addr)
        dset.sameAddressMap.append(SameAddressGroup(
            address=addr,
            chains=sorted(chains),
            kind=next(iter(kinds)) if len(kinds) == 1 else "unknown",
            likelyCreate2=True if measured is None else measured,
        ))
    if assumed:
        dset.unresolved.append(
            "CREATE2 provenance assumed (no broadcast deploy record) for: "
            + ", ".join(sorted(assumed))
            + ". Confirm the deploy is deterministic before relying on the "
              "same-address grouping")

    dset.notes = "; ".join(notes)
    _log(
        f"chains={len(dset.chains)}, instances={len(instances)}, "
        f"proxy-pairs={len(dset.proxyImplementationPairs)}, "
        f"factories={len(dset.factories)}, unresolved={len(dset.unresolved)}, "
        f"discovered-chains={len(dset.discoveredChains)}, "
        f"children={len(dset.enumeratedChildren)}, "
        f"onchain={dset.onchainProbed}"
    )
    return dset
