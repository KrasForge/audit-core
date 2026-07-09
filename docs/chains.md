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
    eips: frozenset[str] = frozenset()   # e.g. {"push0", "eip1153", "eip1559", "eip4844"}
    explorer: str = ""              # block-explorer base URL
    rpc: str = ""                   # public RPC endpoint
    aliases: tuple[str, ...] = ()   # alternate names that resolve here
```

Profiles live in `CHAINS: dict[str, ChainProfile]`, keyed by canonical
lowercase name. Seeded chains: `ethereum` (`mainnet` alias), `arbitrum`,
`optimism`, `base`, `polygon`, `bsc`, `avalanche`, `zksync`, `scroll`,
`linea`, `blast`, `mantle`, `polygon-zkevm`.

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
