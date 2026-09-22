"""Tests for the central chain / deployment registry (audit_core.chains)."""

from __future__ import annotations

from audit_core import chains
from audit_core.chains import CHAINS, VALID_STACKS, ChainProfile

# ── resolve ────────────────────────────────────────────────────────────────


def test_resolve_by_canonical_name() -> None:
    profile = chains.resolve("ethereum")
    assert profile is not None
    assert profile.name == "ethereum"
    assert profile.chain_id == 1


def test_resolve_is_case_insensitive() -> None:
    assert chains.resolve("Ethereum") is chains.resolve("ethereum")
    assert chains.resolve("  ARBITRUM  ") is chains.resolve("arbitrum")


def test_resolve_by_alias() -> None:
    # "mainnet" is a documented alias for ethereum.
    assert chains.resolve("mainnet") is chains.resolve("ethereum")
    assert chains.resolve("op") is chains.resolve("optimism")


def test_resolve_by_int_chain_id() -> None:
    assert chains.resolve(1) is chains.resolve("ethereum")
    assert chains.resolve(42161) is chains.resolve("arbitrum")


def test_resolve_by_str_chain_id() -> None:
    assert chains.resolve("1") is chains.resolve("ethereum")
    assert chains.resolve("8453") is chains.resolve("base")


def test_resolve_unknown_returns_none() -> None:
    assert chains.resolve("nonexistent-chain") is None
    assert chains.resolve(999_999_999) is None
    assert chains.resolve("") is None
    assert chains.resolve(None) is None


# ── helpers ────────────────────────────────────────────────────────────────


def test_is_l2() -> None:
    assert chains.is_l2("arbitrum") is True
    assert chains.is_l2("optimism") is True
    assert chains.is_l2("base") is True
    assert chains.is_l2("zksync") is True
    assert chains.is_l2("ethereum") is False
    assert chains.is_l2("bsc") is False
    assert chains.is_l2("unknown") is False


def test_gas_default() -> None:
    assert chains.gas_default("ethereum") == "~30 gwei"
    assert chains.gas_default("arbitrum") == "~0.1 gwei"
    assert chains.gas_default(1) == "~30 gwei"
    assert chains.gas_default("unknown") is None


def test_needs_sequencer_uptime() -> None:
    assert chains.needs_sequencer_uptime("arbitrum") is True
    assert chains.needs_sequencer_uptime("optimism") is True
    assert chains.needs_sequencer_uptime("base") is True
    assert chains.needs_sequencer_uptime("zksync") is True
    assert chains.needs_sequencer_uptime("ethereum") is False
    assert chains.needs_sequencer_uptime("unknown") is False


def test_l2_names_includes_canonical_and_aliases() -> None:
    names = chains.l2_names()
    assert "arbitrum" in names
    assert "arbitrum-one" in names  # alias
    assert "optimism" in names
    assert "op" in names  # alias
    assert "polygon-zkevm" in names
    # L1s must NOT be present
    assert "ethereum" not in names
    assert "bsc" not in names


def test_l2_names_superset_of_legacy_keywords() -> None:
    # The registry's L2 names must cover the EVM chains in the legacy tuple
    # (starknet is non-EVM and lives only in the classifier's legacy floor).
    legacy_evm = {
        "arbitrum", "optimism", "base", "zksync", "scroll",
        "linea", "polygon-zkevm", "mantle",
    }
    assert legacy_evm <= chains.l2_names()


# ── profile well-formedness ────────────────────────────────────────────────


def test_every_profile_is_well_formed() -> None:
    for key, profile in CHAINS.items():
        assert isinstance(profile, ChainProfile)
        # canonical key matches the profile's own name (lowercase)
        assert key == profile.name == profile.name.lower()
        assert profile.chain_id > 0
        assert profile.stack in VALID_STACKS
        assert isinstance(profile.gas_default, str) and profile.gas_default
        assert isinstance(profile.eips, frozenset)
        assert isinstance(profile.aliases, tuple)
        # l2 chains must use a non-l1 stack
        if profile.l2:
            assert profile.stack != "l1"


def test_chain_ids_are_unique() -> None:
    ids = [p.chain_id for p in CHAINS.values()]
    assert len(ids) == len(set(ids))


def test_names_and_aliases_are_unique() -> None:
    seen: set[str] = set()
    for profile in CHAINS.values():
        for name in (profile.name, *profile.aliases):
            key = name.lower()
            assert key not in seen, f"duplicate chain name/alias: {key}"
            seen.add(key)


def test_seeded_chains_present() -> None:
    expected = {
        "ethereum", "arbitrum", "optimism", "base", "polygon", "bsc",
        "avalanche", "zksync", "scroll", "linea", "blast", "mantle",
        "polygon-zkevm", "monad", "megaeth", "ink",
    }
    assert expected <= set(CHAINS)


# ── issue #695: Monad, MegaETH, Ink Chain ──────────────────────────────────


def test_monad_resolves_by_name_alias_and_id() -> None:
    profile = chains.resolve("monad")
    assert profile is not None
    assert profile.name == "monad"
    assert profile.chain_id == 143
    assert chains.resolve("monad-testnet") is profile
    assert chains.resolve(143) is profile


def test_monad_is_l1_with_parallel_execution() -> None:
    profile = chains.resolve("monad")
    assert profile is not None
    assert profile.l2 is False
    assert profile.stack == "l1"
    assert profile.parallel_execution is True
    assert chains.is_l2("monad") is False
    assert chains.needs_sequencer_uptime("monad") is False
    assert "monad" not in chains.l2_names()
    assert chains.gas_default("monad") == "~1 gwei"


def test_megaeth_resolves_and_is_l2_sequencer() -> None:
    profile = chains.resolve("megaeth")
    assert profile is not None
    assert profile.name == "megaeth"
    assert profile.chain_id == 6342
    assert chains.resolve("mega-eth") is profile
    assert chains.resolve("megaeth-testnet") is profile
    assert chains.resolve(6342) is profile
    assert profile.l2 is True
    assert profile.stack == "op-stack"
    assert chains.is_l2("megaeth") is True
    assert chains.needs_sequencer_uptime("megaeth") is True
    assert chains.gas_default("megaeth") == "~0.001 gwei"
    assert "megaeth" in chains.l2_names()


def test_ink_resolves_and_is_l2_sequencer() -> None:
    profile = chains.resolve("ink")
    assert profile is not None
    assert profile.name == "ink"
    assert profile.chain_id == 57073
    assert chains.resolve("ink-chain") is profile
    assert chains.resolve("inkchain") is profile
    assert chains.resolve(57073) is profile
    assert profile.l2 is True
    assert profile.stack == "op-stack"
    assert chains.is_l2("ink") is True
    assert chains.needs_sequencer_uptime("ink") is True
    assert chains.gas_default("ink") == "~0.001 gwei"
    assert "ink" in chains.l2_names()
    assert "ink-chain" in chains.l2_names()


def test_parallel_execution_defaults_false_for_existing_chains() -> None:
    # New optional field must not affect existing entries.
    for key in ("ethereum", "arbitrum", "optimism", "base", "ink", "megaeth"):
        profile = chains.resolve(key)
        assert profile is not None
        assert profile.parallel_execution is False


# ── legacy parity: registry defaults must match old _DEFAULT_GAS ────────────


def test_gas_defaults_match_legacy_default_gas() -> None:
    # These are the exact strings from the pre-refactor _DEFAULT_GAS dict in
    # automated_exploit_prep.py; the registry MUST reproduce them so the
    # consolidation changes no output.
    legacy_default_gas = {
        "ethereum": "~30 gwei",
        "mainnet": "~30 gwei",
        "polygon": "~30 gwei",
        "arbitrum": "~0.1 gwei",
        "optimism": "~0.001 gwei",
        "base": "~0.001 gwei",
        "bsc": "~3 gwei",
        "avalanche": "~25 nAVAX",
    }
    for key, expected_gas in legacy_default_gas.items():
        assert chains.gas_default(key) == expected_gas


def test_bob_resolves_and_is_l2_sequencer() -> None:
    # BOB was absent, so an engagement ON BOB resolved to no profile and
    # `is_l2` / `needs_sequencer_uptime` answered False for an OP-Stack rollup
    # with a centralized sequencer. chain_id verified against
    # https://rpc.gobob.xyz (eth_chainId -> 0xed88). (#3707)
    profile = chains.resolve("bob")
    assert profile is not None
    assert profile.name == "bob"
    assert profile.chain_id == 60808
    assert chains.resolve("gobob") is profile
    assert chains.resolve(60808) is profile
    assert chains.resolve("60808") is profile
    assert profile.l2 is True
    assert profile.stack == "op-stack"
    assert chains.is_l2("bob") is True
    assert chains.needs_sequencer_uptime("bob") is True
    assert "bob" in chains.l2_names()
