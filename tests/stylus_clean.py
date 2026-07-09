"""Fully-defensive Stylus fixtures for the cross-detector precision benchmark.

Unlike ``tests/stylus_golden.py`` (one minimal snippet per category, safe only
on *that* category's axis), each contract below is written to be safe on every
applicable axis simultaneously: access control, input validation, oracle
freshness, signature replay, decimal-aware scaling, checked arithmetic,
bounded loops, slippage protection, snapshot-based voting power, native-value
accounting, rounding direction, vault-share inflation guards, pause gating,
checks-effects-interactions ordering, handled interop-call results, payable
gating, commit-reveal randomness, safe narrowing casts, capped storage
growth, and zero-address checks. Later entries additionally exercise safe
paths whose *risky shape must be present* to be reached at all: the stylus-sdk
``reentrant`` feature enabled with checks-effects-interactions ordering, a raw
interop ``call(...)`` whose ``Result`` is checked rather than discarded, and a
randomness draw that reads a block-level value only as a non-authoritative
mix-in behind a verified VRF/commit-reveal source. See
``tests/test_pack_precision.py``, which runs the full Stylus detector registry
over each entry here and asserts zero findings.
"""

from __future__ import annotations

CLEAN: list[str] = [
    # A deposit/withdraw vault: internal balance accounting, checked
    # arithmetic, pause gating, owner rotation with a zero-address guard, and
    # inflation-safe share math (empty-vault special case + mul_div rounding).
    """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    owner: StorageAddress,
    paused: StorageBool,
    balances: StorageMap<Address, U256>,
    total_shares: StorageU256,
    total_assets: StorageU256,
}
#[public]
impl Vault {
    #[payable]
    pub fn deposit(&mut self) {
        let amount = msg::value();
        assert!(amount > U256::ZERO, "zero amount");
        let sender = msg::sender();
        let updated = self.balances.get(sender).checked_add(amount).expect("overflow");
        self.balances.setter(sender).set(updated);
    }

    pub fn withdraw(&mut self, to: Address, amount: U256) {
        assert!(!self.paused.get(), "paused");
        let sender = msg::sender();
        assert!(to == sender, "must withdraw to caller");
        assert!(amount > U256::ZERO, "zero amount");
        let bal = self.balances.get(sender);
        assert!(bal >= amount, "insufficient balance");
        let remaining = bal.checked_sub(amount).expect("underflow");
        self.balances.setter(sender).set(remaining);
        transfer_eth(to, amount).unwrap();
    }

    pub fn set_owner(&mut self, new_owner: Address) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        assert!(new_owner != Address::ZERO, "zero address");
        self.owner.set(new_owner);
    }

    pub fn deposit_shares(&mut self, token: Address, amount: U256) -> U256 {
        assert!(amount > U256::ZERO, "zero amount");
        let bal = TokenClient::new(token).balance_of(token);
        let shares = if bal.is_zero() {
            amount
        } else {
            mul_div(amount, self.total_shares.get(), bal)
        };
        let updated_shares = self.total_shares.get().checked_add(shares).expect("overflow");
        self.total_shares.set(updated_shares);
        shares
    }

    pub fn preview_redeem(&self, shares: U256, total_assets: U256, total_shares: U256) -> U256 {
        if total_shares.is_zero() {
            return U256::ZERO;
        }
        mul_div(shares, total_assets, total_shares)
    }
}
""",
    # An AMM-style swap contract: internal escrow balances, slippage
    # protection, an oracle sanity check with staleness binding, decimal-aware
    # token scaling, checks-effects-interactions on the payout path, and
    # checked fee/reserve math throughout.
    """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Amm {
    owner: StorageAddress,
    paused: StorageBool,
    balances_in: StorageMap<Address, U256>,
    reserve_in: StorageU256,
    last_price_update: StorageU256,
}
#[public]
impl Amm {
    #[payable]
    pub fn deposit_in(&mut self) {
        let amount = msg::value();
        assert!(amount > U256::ZERO, "zero amount");
        let sender = msg::sender();
        let updated = self.balances_in.get(sender).checked_add(amount).expect("overflow");
        self.balances_in.setter(sender).set(updated);
    }

    pub fn swap_exact(&mut self, amount_in: U256, min_out: U256, oracle: Address) -> U256 {
        assert!(!self.paused.get(), "paused");
        assert!(amount_in > U256::ZERO, "zero amount");
        let sender = msg::sender();
        assert!(self.balances_in.get(sender) >= amount_in, "insufficient balance for sender");
        let oracle_price = OracleClient::new(oracle).get_price();
        let last_update = self.last_price_update.get();
        assert!(last_update > U256::ZERO, "stale price");
        assert!(oracle_price > U256::ZERO, "invalid price");
        let fee_adjusted = amount_in.checked_mul(U256::from(997)).expect("overflow");
        let out = fee_adjusted.checked_div(U256::from(1000)).expect("div by zero");
        assert!(out >= min_out, "slippage");
        let remaining = self.balances_in.get(sender).checked_sub(amount_in).expect("underflow");
        self.balances_in.setter(sender).set(remaining);
        let new_reserve_in = self.reserve_in.get().checked_add(amount_in).expect("overflow");
        self.reserve_in.set(new_reserve_in);
        out
    }

    pub fn withdraw_out(&mut self, to: Address, amount: U256) {
        assert!(!self.paused.get(), "paused");
        let sender = msg::sender();
        assert!(to == sender, "must withdraw to caller");
        assert!(amount > U256::ZERO, "zero amount");
        let bal = self.balances_in.get(sender);
        assert!(bal >= amount, "insufficient balance");
        let remaining = bal.checked_sub(amount).expect("underflow");
        self.balances_in.setter(sender).set(remaining);
        transfer_eth(to, amount).unwrap();
    }

    pub fn normalize(&self, token: Address, amount: U256) -> U256 {
        let d = TokenClient::new(token).decimals();
        amount.checked_mul(U256::from(10).pow(d)).expect("overflow")
    }

    pub fn set_owner(&mut self, new_owner: Address) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        assert!(new_owner != Address::ZERO, "zero address");
        self.owner.set(new_owner);
    }
}
""",
    # A governance/claims contract: snapshot-based voting power (no spot
    # balance), nonce-bound signature verification, a commit-reveal outcome
    # with no block-level entropy, and a commit path guarded against replay.
    """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, B256, Bytes, U256}};
#[storage]
#[entrypoint]
pub struct Governance {
    votes: StorageMap<U256, StorageU256>,
    has_voted: StorageMap<Address, StorageBool>,
    used_nonces: StorageMap<U256, StorageBool>,
    claimed: StorageMap<Address, StorageBool>,
    commitments: StorageMap<Address, B256>,
}
#[public]
impl Governance {
    pub fn cast_vote(&mut self, proposal: U256, block_num: U256) {
        let sender = msg::sender();
        assert!(!self.has_voted.get(sender), "already voted for sender");
        let power = VotesClient::new(sender).balance_of_at(sender, block_num);
        self.has_voted.setter(sender).set(true);
        self.votes.setter(proposal).set(power);
    }

    pub fn claim(&mut self, msg_hash: B256, sig: Bytes, signer: Address, nonce: U256) {
        let ok = ecrecover(msg_hash, sig) == signer;
        assert!(ok && signer != Address::ZERO, "bad sig or signer");
        assert!(!self.used_nonces.get(nonce), "replay");
        self.used_nonces.setter(nonce).set(true);
        self.claimed.setter(signer).set(true);
    }

    pub fn commit_choice(&mut self, commitment: B256) {
        let sender = msg::sender();
        assert!(self.commitments.get(sender) == B256::ZERO, "already committed for sender");
        self.commitments.setter(sender).set(commitment);
    }

    pub fn pick_winner(&self, candidates: Vec<Address>, reveal_hash: B256, salt: B256) -> Address {
        let seed = self.verify_commit_reveal(reveal_hash, salt);
        let idx = (seed as usize) % candidates.len();
        let winner = candidates[idx];
        winner
    }
}
""",
    # A registry contract: owner-gated writes, a bounded batch loop, capped
    # storage growth, and a safe (try_from) narrowing cast.
    """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};
const MAX_ENTRIES: usize = 1000;
const MAX_BATCH: usize = 200;
#[storage]
#[entrypoint]
pub struct Registry {
    owner: StorageAddress,
    entries: StorageVec<StorageAddress>,
    scores: StorageMap<Address, U256>,
}
#[public]
impl Registry {
    pub fn register(&mut self, entry: Address) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        assert!(entry != Address::ZERO, "zero address");
        assert!(self.entries.len() < MAX_ENTRIES, "registry full");
        self.entries.push(entry);
    }

    pub fn batch_score(&mut self, accounts: Vec<Address>, score: u128) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        assert!(accounts.len() < MAX_BATCH, "too many");
        for a in accounts.iter() {
            self.scores.setter(*a).set(U256::from(score));
        }
    }

    pub fn set_owner(&mut self, new_owner: Address) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        assert!(new_owner != Address::ZERO, "zero address");
        self.owner.set(new_owner);
    }

    pub fn scale_down(&self, amount: u128) -> u64 {
        u64::try_from(amount).expect("amount overflow")
    }
}
""",
    # An escrow with the stylus-sdk `reentrant` feature explicitly enabled
    # (#[reentrant]), which removes the SDK's default same-contract reentrancy
    # guardrail. Every method is nonetheless checks-effects-interactions
    # correct: storage is written *before* the external transfer, so both the
    # generic reentrancy detector and the feature-gated reentrant-flag detector
    # traverse their SAFE path. Also payable-gated deposit, self-custody
    # withdraw with a caller check, owner rotation with a zero-address guard,
    # pause gating, and checked arithmetic throughout.
    """
#[reentrant]
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Escrow {
    owner: StorageAddress,
    paused: StorageBool,
    balances: StorageMap<Address, U256>,
}
#[public]
impl Escrow {
    #[payable]
    pub fn deposit(&mut self) {
        let amount = msg::value();
        assert!(amount > U256::ZERO, "zero amount");
        let sender = msg::sender();
        let updated = self.balances.get(sender).checked_add(amount).expect("overflow");
        self.balances.setter(sender).set(updated);
    }

    pub fn withdraw(&mut self, to: Address, amount: U256) {
        assert!(!self.paused.get(), "paused");
        let sender = msg::sender();
        assert!(to == sender, "must withdraw to caller");
        assert!(amount > U256::ZERO, "zero amount");
        let bal = self.balances.get(sender);
        assert!(bal >= amount, "insufficient balance");
        let remaining = bal.checked_sub(amount).expect("underflow");
        self.balances.setter(sender).set(remaining);
        transfer_eth(to, amount).unwrap();
    }

    pub fn set_owner(&mut self, new_owner: Address) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        assert!(new_owner != Address::ZERO, "zero address");
        self.owner.set(new_owner);
    }

    pub fn set_paused(&mut self, flag: bool) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        self.paused.set(flag);
    }
}
""",
    # A call forwarder: a raw interop ``call(...)`` into another contract whose
    # ``Result`` is bound and checked (``result.expect(...)``) rather than
    # discarded with ``let _ = ...`` -- the SAFE path of the unchecked-interop
    # -call detector, which is only reachable when a raw call is actually
    # present. Owner- and pause-gated, zero-address guarded, effects (the call
    # counter) applied before the interaction, and checked arithmetic.
    """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, Bytes, U256}};
#[storage]
#[entrypoint]
pub struct Forwarder {
    owner: StorageAddress,
    paused: StorageBool,
    call_count: StorageU256,
}
#[public]
impl Forwarder {
    pub fn forward(&mut self, target: Address, data: Bytes) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        assert!(!self.paused.get(), "paused");
        assert!(target != Address::ZERO, "zero target");
        let updated = self.call_count.get().checked_add(U256::from(1)).expect("overflow");
        self.call_count.set(updated);
        let result = call(self, target, &data);
        result.expect("forwarded call failed");
    }

    pub fn set_owner(&mut self, new_owner: Address) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        assert!(new_owner != Address::ZERO, "zero address");
        self.owner.set(new_owner);
    }

    pub fn set_paused(&mut self, flag: bool) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        self.paused.set(flag);
    }
}
""",
    # A commit-reveal lottery whose winner draw derives the winning index from a
    # verified VRF proof (a randomness beacon); ``block::timestamp()`` appears
    # only as a non-authoritative mix-in and is never the sole entropy source,
    # so the weak-randomness detector reaches its SAFE path with the weak source
    # actually PRESENT (rather than merely absent). Also capped player
    # registration (storage-growth), a per-caller commit replay guard,
    # owner/pause gating, and a zero-address owner guard.
    """
use stylus_sdk::{prelude::*, block, msg, alloy_primitives::{Address, B256}};
const MAX_PLAYERS: usize = 500;
#[storage]
#[entrypoint]
pub struct Lottery {
    owner: StorageAddress,
    paused: StorageBool,
    players: StorageVec<StorageAddress>,
    commitments: StorageMap<Address, B256>,
}
#[public]
impl Lottery {
    pub fn commit_entry(&mut self, commitment: B256) {
        assert!(!self.paused.get(), "paused");
        let sender = msg::sender();
        assert!(self.commitments.get(sender) == B256::ZERO, "already committed for sender");
        assert!(self.players.len() < MAX_PLAYERS, "lottery full");
        self.commitments.setter(sender).set(commitment);
        self.players.push(sender);
    }

    pub fn draw_winner(&self, vrf_proof: Vec<u8>) -> Address {
        let n = self.players.len();
        assert!(n > 0, "no players");
        let entropy = block::timestamp();
        let seed = self.verify_vrf(&vrf_proof, entropy);
        let idx = (seed as usize) % n;
        self.players.get(idx).unwrap()
    }

    pub fn set_owner(&mut self, new_owner: Address) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        assert!(new_owner != Address::ZERO, "zero address");
        self.owner.set(new_owner);
    }

    pub fn set_paused(&mut self, flag: bool) {
        let sender = msg::sender();
        assert!(sender == self.owner.get(), "not owner");
        self.paused.set(flag);
    }
}
""",
]
