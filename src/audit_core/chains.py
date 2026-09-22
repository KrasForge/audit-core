"""
Central chain / deployment registry.

Consolidates the chain knowledge that was previously scattered across
individual phase modules (gas defaults, L2 keyword lists, sequencer-uptime
awareness, chain-id mappings) into a single source of truth.

Consumers should resolve chains through this registry rather than hardcoding
per-chain constants.  See ``docs/architecture.md`` for the registry shape, how
consumers use it, and how to add a chain.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ChainProfile:
    """Static profile for a single chain / deployment target.

    Attributes:
        name:             Canonical lowercase chain name (registry key).
        chain_id:         EVM chain id (e.g. 1 for ethereum mainnet).
        l2:               Whether the chain is an L2 / rollup / sidechain.
        stack:            Rollup / execution stack family — one of
                          ``"l1"``, ``"op-stack"``, ``"arbitrum-nitro"``,
                          ``"zk"``, ``"other"``.
        gas_default:      Human-readable default gas price string used when a
                          scope does not specify one (e.g. ``"~30 gwei"``).
        sequencer_uptime: Whether the chain has a centralized sequencer whose
                          uptime is a documented assumption (L2 sequencer
                          feeds / grace periods).
        parallel_execution: Whether the chain executes transactions in
                          parallel (optimistic / deterministic parallelism),
                          which changes tx-ordering / MEV and state-contention
                          assumptions.  Defaults to ``False``.
        eips:             Notable supported EIPs (e.g. ``"push0"``,
                          ``"eip1153"``, ``"eip1559"``, ``"eip4844"``).
        explorer:         Block explorer base URL (optional).
        rpc:              Public RPC endpoint (optional).
        aliases:          Alternate names that resolve to this profile.
    """

    name: str
    chain_id: int
    l2: bool
    stack: str
    gas_default: str
    sequencer_uptime: bool = False
    parallel_execution: bool = False
    eips: frozenset[str] = frozenset()
    explorer: str = ""
    rpc: str = ""
    aliases: tuple[str, ...] = field(default_factory=tuple)


# Valid ``stack`` values — kept in sync with ChainProfile.stack docstring.
VALID_STACKS: frozenset[str] = frozenset(
    {"l1", "op-stack", "arbitrum-nitro", "zk", "other"}
)


# ── Registry ───────────────────────────────────────────────────────────────
#
# Keyed by canonical lowercase name.
#
# NOTE: the ``gas_default`` values for ethereum / polygon / arbitrum /
# optimism / base / bsc / avalanche (and the "mainnet" alias) MUST match the
# legacy ``_DEFAULT_GAS`` dict in
# ``phases/p6_exploit_development/automated_exploit_prep.py`` so that
# consolidating the constant changes no output.  ``tests/test_chains.py``
# asserts this.

CHAINS: dict[str, ChainProfile] = {
    "ethereum": ChainProfile(
        name="ethereum",
        chain_id=1,
        l2=False,
        stack="l1",
        gas_default="~30 gwei",
        eips=frozenset({"push0", "eip1153", "eip1559", "eip4844"}),
        explorer="https://etherscan.io",
        aliases=("mainnet",),
    ),
    "arbitrum": ChainProfile(
        name="arbitrum",
        chain_id=42161,
        l2=True,
        stack="arbitrum-nitro",
        gas_default="~0.1 gwei",
        sequencer_uptime=True,
        eips=frozenset({"push0", "eip1559"}),
        explorer="https://arbiscan.io",
        aliases=("arbitrum-one", "arb"),
    ),
    "optimism": ChainProfile(
        name="optimism",
        chain_id=10,
        l2=True,
        stack="op-stack",
        gas_default="~0.001 gwei",
        sequencer_uptime=True,
        eips=frozenset({"push0", "eip1559"}),
        explorer="https://optimistic.etherscan.io",
        aliases=("op", "op-mainnet"),
    ),
    "base": ChainProfile(
        name="base",
        chain_id=8453,
        l2=True,
        stack="op-stack",
        gas_default="~0.001 gwei",
        sequencer_uptime=True,
        eips=frozenset({"push0", "eip1559"}),
        explorer="https://basescan.org",
    ),
    "polygon": ChainProfile(
        name="polygon",
        chain_id=137,
        l2=False,
        stack="l1",
        gas_default="~30 gwei",
        eips=frozenset({"push0", "eip1559"}),
        explorer="https://polygonscan.com",
        aliases=("matic", "polygon-pos"),
    ),
    "bsc": ChainProfile(
        name="bsc",
        chain_id=56,
        l2=False,
        stack="other",
        gas_default="~3 gwei",
        eips=frozenset({"eip1559"}),
        explorer="https://bscscan.com",
        aliases=("binance", "bnb", "bnb-chain"),
    ),
    "avalanche": ChainProfile(
        name="avalanche",
        chain_id=43114,
        l2=False,
        stack="other",
        gas_default="~25 nAVAX",
        eips=frozenset({"eip1559"}),
        explorer="https://snowtrace.io",
        aliases=("avax", "avalanche-c", "c-chain"),
    ),
    "zksync": ChainProfile(
        name="zksync",
        chain_id=324,
        l2=True,
        stack="zk",
        gas_default="~0.05 gwei",
        sequencer_uptime=True,
        explorer="https://explorer.zksync.io",
        aliases=("zksync-era", "era"),
    ),
    "scroll": ChainProfile(
        name="scroll",
        chain_id=534352,
        l2=True,
        stack="zk",
        gas_default="~0.5 gwei",
        eips=frozenset({"push0"}),
        explorer="https://scrollscan.com",
    ),
    "linea": ChainProfile(
        name="linea",
        chain_id=59144,
        l2=True,
        stack="zk",
        gas_default="~0.5 gwei",
        explorer="https://lineascan.build",
    ),
    "blast": ChainProfile(
        name="blast",
        chain_id=81457,
        l2=True,
        stack="op-stack",
        gas_default="~0.001 gwei",
        sequencer_uptime=True,
        eips=frozenset({"push0", "eip1559"}),
        explorer="https://blastscan.io",
    ),
    "mantle": ChainProfile(
        name="mantle",
        chain_id=5000,
        l2=True,
        stack="op-stack",
        gas_default="~0.02 gwei",
        explorer="https://mantlescan.xyz",
    ),
    "polygon-zkevm": ChainProfile(
        name="polygon-zkevm",
        chain_id=1101,
        l2=True,
        stack="zk",
        gas_default="~0.5 gwei",
        explorer="https://zkevm.polygonscan.com",
        aliases=("zkevm",),
    ),
    # Parallel-execution, EVM-equivalent L1.  chain_id 143 is mainnet;
    # 10143 is Monad testnet (see docs/architecture.md).  Marked parallel_execution
    # because optimistic parallel execution changes tx-ordering / MEV and
    # state-contention assumptions relative to a serial-EVM L1.
    "monad": ChainProfile(
        name="monad",
        chain_id=143,
        l2=False,
        stack="l1",
        gas_default="~1 gwei",
        parallel_execution=True,
        eips=frozenset({"push0", "eip1153", "eip1559", "eip4844"}),
        explorer="https://explorer.monad.xyz",
        aliases=("monad-testnet",),
    ),
    # Real-time OP-stack L2.  chain_id 6342 is the MegaETH testnet;
    # mainnet is TBD (see docs/architecture.md).
    "megaeth": ChainProfile(
        name="megaeth",
        chain_id=6342,
        l2=True,
        stack="op-stack",
        gas_default="~0.001 gwei",
        sequencer_uptime=True,
        eips=frozenset({"push0", "eip1153", "eip1559", "eip4844"}),
        explorer="https://megaexplorer.xyz",
        aliases=("mega-eth", "megaeth-testnet"),
    ),
    # Ink Chain (Kraken) — OP-stack L2.  chain_id 57073 is mainnet; testnet
    # Ink Sepolia is 763373 (see docs/architecture.md).  NOTE: the registry is
    # EVM-only, so the key "ink" here is the EVM L2 and is unrelated to the
    # ink! Substrate language pack under ``src/audit_core/ink/``.
    "ink": ChainProfile(
        name="ink",
        chain_id=57073,
        l2=True,
        stack="op-stack",
        gas_default="~0.001 gwei",
        sequencer_uptime=True,
        eips=frozenset({"push0", "eip1559"}),
        explorer="https://explorer.inkonchain.com",
        aliases=("ink-chain", "inkchain"),
    ),
    # BOB (Build On Bitcoin): OP-Stack L2 with a centralized sequencer. Absent
    # from the registry, an engagement ON this chain resolved to no profile, so
    # `is_l2`/`needs_sequencer_uptime` answered False for a rollup — a wrong
    # answer, not a missing one, feeding p3 FP classification. chain_id and the
    # OP-Stack L1Block predeploy were read from https://rpc.gobob.xyz. (#3707)
    "bob": ChainProfile(
        name="bob",
        chain_id=60808,
        l2=True,
        stack="op-stack",
        gas_default="~0.001 gwei",
        sequencer_uptime=True,
        eips=frozenset({"push0", "eip1559"}),
        explorer="https://explorer.gobob.xyz",
        aliases=("bob-network", "gobob", "build-on-bitcoin"),
    ),
}


# ── Lookup indexes ─────────────────────────────────────────────────────────


def _build_name_index() -> dict[str, ChainProfile]:
    index: dict[str, ChainProfile] = {}
    for profile in CHAINS.values():
        index[profile.name.lower()] = profile
        for alias in profile.aliases:
            index[alias.lower()] = profile
    return index


def _build_id_index() -> dict[int, ChainProfile]:
    return {profile.chain_id: profile for profile in CHAINS.values()}


_NAME_INDEX: dict[str, ChainProfile] = _build_name_index()
_ID_INDEX: dict[int, ChainProfile] = _build_id_index()


# ── Public helpers ─────────────────────────────────────────────────────────


def resolve(name_or_id: str | int | None) -> ChainProfile | None:
    """Resolve a chain by canonical name, alias, or chain id.

    Accepts:
      * a case-insensitive canonical name or alias (``"Ethereum"``, ``"op"``),
      * an integer chain id (``1``, ``42161``),
      * a numeric string chain id (``"1"``, ``"42161"``).

    Returns the matching :class:`ChainProfile`, or ``None`` if unknown.
    """
    if name_or_id is None:
        return None

    if isinstance(name_or_id, int):
        return _ID_INDEX.get(name_or_id)

    key = name_or_id.strip().lower()
    if not key:
        return None

    profile = _NAME_INDEX.get(key)
    if profile is not None:
        return profile

    # numeric string chain id
    if key.isdigit():
        return _ID_INDEX.get(int(key))

    return None


def is_l2(name: str | int | None) -> bool:
    """Return whether the resolved chain is an L2 / rollup / sidechain."""
    profile = resolve(name)
    return bool(profile and profile.l2)


def gas_default(name: str | int | None) -> str | None:
    """Return the default gas-price string for a chain, or ``None`` if unknown."""
    profile = resolve(name)
    return profile.gas_default if profile else None


def needs_sequencer_uptime(name: str | int | None) -> bool:
    """Return whether the resolved chain has a sequencer-uptime assumption."""
    profile = resolve(name)
    return bool(profile and profile.sequencer_uptime)


def l2_names() -> frozenset[str]:
    """Return canonical + alias names of every L2 chain (lowercased).

    Used to reproduce / superset the legacy ``l2_keywords`` tuple used by
    the false-positive classifier.
    """
    names: set[str] = set()
    for profile in CHAINS.values():
        if not profile.l2:
            continue
        names.add(profile.name.lower())
        for alias in profile.aliases:
            names.add(alias.lower())
    return frozenset(names)
