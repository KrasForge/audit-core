# Chain / Deployment Registry

`audit_core.chains` is the single source of truth for per-chain and
per-deployment knowledge used across the pipeline: chain ids, L2 / rollup
classification, default gas prices, sequencer-uptime assumptions, and notable
supported EIPs.

Before this registry existed, this knowledge was duplicated in individual
phase modules (a `_DEFAULT_GAS` dict here, an `l2_keywords` tuple there). The
registry consolidates it so new chains are added in one place and every
consumer stays consistent.

## Registry shape

Each chain is a frozen `ChainProfile` dataclass:

```python
@dataclass(frozen=True)
class ChainProfile:
    name: str                       # canonical lowercase name (registry key)
    chain_id: int                   # EVM chain id, e.g. 1
    l2: bool                        # L2 / rollup / sidechain?
    stack: str                      # "l1" | "op-stack" | "arbitrum-nitro" | "zk" | "other"
    gas_default: str                # human-readable default gas price, e.g. "~30 gwei"
    sequencer_uptime: bool = False  # centralized-sequencer uptime assumption?
    parallel_execution: bool = False  # parallel tx execution? (tx-ordering / MEV / state-contention)
    eips: frozenset[str] = frozenset()   # e.g. {"push0", "eip1153", "eip1559", "eip4844"}
    explorer: str = ""              # block-explorer base URL
    rpc: str = ""                   # public RPC endpoint
    aliases: tuple[str, ...] = ()   # alternate names that resolve here
```

Profiles live in `CHAINS: dict[str, ChainProfile]`, keyed by canonical
lowercase name. Seeded chains: `ethereum` (`mainnet` alias), `arbitrum`,
`optimism`, `base`, `polygon`, `bsc`, `avalanche`, `zksync`, `scroll`,
`linea`, `blast`, `mantle`, `polygon-zkevm`, `monad`, `megaeth`, `ink`.

## Recently added chains (issue #695)

| Chain | Key | chain_id | l2 | stack | Notes |
| --- | --- | --- | --- | --- | --- |
| Monad | `monad` | 143 (mainnet) | No | `l1` | Parallel-execution, EVM-equivalent L1. `parallel_execution=True`. Alias `monad-testnet` — the registry keys one id per chain, so `monad-testnet` resolves to the same profile (mainnet id 143); the Monad **testnet** chain id is **10143**. |
| MegaETH | `megaeth` | 6342 (testnet) | Yes | `op-stack` | Real-time L2, `sequencer_uptime=True`. chain_id 6342 is the **testnet**; mainnet id is **TBD**. Aliases `mega-eth`, `megaeth-testnet`. |
| Ink Chain | `ink` | 57073 (mainnet) | Yes | `op-stack` | Kraken's OP-stack L2, `sequencer_uptime=True`. Testnet **Ink Sepolia** is **763373**. Aliases `ink-chain`, `inkchain`. |

**Monad** carries the `parallel_execution=True` flag: because transactions
execute in parallel, tx-ordering / MEV and state-contention assumptions differ
from a serial-EVM L1. The flag is a lightweight, opt-in signal on the profile
(default `False`, so every existing chain is unaffected).

### Ink Chain (`ink`) vs. ink! — disambiguation

The registry is **EVM-only**. The key `ink` here is **Ink Chain**, Kraken's
EVM OP-stack L2 (chain_id 57073). It is **not** related to **ink!**, the
Substrate / WASM smart-contract language whose support pack lives under
`src/audit_core/ink/`. They share a name by coincidence only; resolving
`chains.resolve("ink")` always returns the EVM L2 profile.

## Public API

| Helper | Returns | Notes |
| --- | --- | --- |
| `resolve(name_or_id)` | `ChainProfile \| None` | Case-insensitive name/alias, integer chain id, or numeric string chain id. |
| `is_l2(name)` | `bool` | Whether the resolved chain is an L2 / rollup / sidechain. |
| `gas_default(name)` | `str \| None` | Default gas-price string, or `None` if unknown. |
| `needs_sequencer_uptime(name)` | `bool` | Whether the chain has a sequencer-uptime assumption. |
| `l2_names()` | `frozenset[str]` | Canonical + alias names of every L2 (lowercased). |

```python
from audit_core import chains

chains.resolve("mainnet")          # ChainProfile(name="ethereum", chain_id=1, ...)
chains.resolve(42161)              # ChainProfile(name="arbitrum", ...)
chains.is_l2("base")               # True
chains.gas_default("optimism")     # "~0.001 gwei"
chains.needs_sequencer_uptime("arbitrum")  # True
```

## How consumers use it

- **`phases/p6_exploit_development/automated_exploit_prep.py`** builds its
  `_DEFAULT_GAS` fallback map from `chains.gas_default(...)` for the shared
  keys (`ethereum`, `mainnet`, `polygon`, `arbitrum`, `optimism`, `base`,
  `bsc`, `avalanche`), instead of hardcoding the strings.
- **`phases/p3_automated_triage/fp_classification.py`** derives its L2
  keyword set from `chains.l2_names()` unioned with the historical hardcoded
  tuple (`starknet` and friends), so the old list is the floor — no chain
  that used to be flagged stops being flagged.
- **`phases/p6_exploit_development/economic_modeling.py`** falls back to
  `chains.resolve(...).gas_default` when a scope does not provide an explicit
  gas price. Scope-provided gas always wins; the registry is only a fallback.

Because those consumers must not change existing output, the `gas_default`
strings for the shared keys are pinned to the legacy `_DEFAULT_GAS` values and
asserted in `tests/test_chains.py`.

## Adding a chain

1. Add a `ChainProfile` entry to `CHAINS` in `src/audit_core/chains.py`,
   keyed by its canonical lowercase name.
2. Pick a valid `stack` (`l1`, `op-stack`, `arbitrum-nitro`, `zk`, `other`)
   and set `l2=True` for any rollup / sidechain (an L2 must not use `stack="l1"`).
3. Set `sequencer_uptime=True` if the chain has a centralized sequencer whose
   liveness is a documented audit assumption.
4. Add any alternate spellings to `aliases` (they must be globally unique
   across all names and aliases).
5. Run `python -m pytest tests/test_chains.py` — the well-formedness tests
   check unique chain ids, unique names/aliases, valid stacks, and the
   `l2 ⇒ stack != "l1"` rule automatically.
