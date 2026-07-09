"""Golden good/bad Stylus fixtures, one pair per Stylus detector.

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
contract (which the detector must flag) and a ``good`` contract (which it must
leave quiet). These are the golden corpus behind ``test_stylus_fixtures.py``,
which parametrizes over the live detector registry so every detector is proven
to have both a failing and a passing fixture.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "access-control": {
        "bad": """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    owner: StorageAddress,
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    pub fn withdraw(&mut self, to: Address, amount: U256) {
        self.balances.setter(to).set(amount);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    owner: StorageAddress,
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    pub fn withdraw(&mut self, to: Address, amount: U256) {
        if msg::sender() != self.owner.get() {
            panic!("not owner");
        }
        self.balances.setter(to).set(amount);
    }
}
""",
    },
    "input-validation": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Bank {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Bank {
    pub fn deposit(&mut self, to: Address, amount: U256) {
        let bal = self.balances.get(to);
        self.balances.setter(to).set(bal + amount);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Bank {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Bank {
    pub fn deposit(&mut self, to: Address, amount: U256) {
        assert!(amount > U256::ZERO, "zero amount");
        let bal = self.balances.get(to);
        self.balances.setter(to).set(bal + amount);
    }
}
""",
    },
    "oracle-validation": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Lender {
    last_update: StorageU256,
}
#[public]
impl Lender {
    pub fn liquidate(&mut self, oracle: Address) -> U256 {
        let data = OracleClient::new(oracle).get_price();
        data * U256::from(2)
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Lender {
    last_update: StorageU256,
}
#[public]
impl Lender {
    pub fn liquidate(&mut self, oracle: Address) -> U256 {
        let data = OracleClient::new(oracle).get_price();
        let timestamp = self.last_update.get();
        assert!(timestamp > U256::ZERO, "stale");
        data * U256::from(2)
    }
}
""",
    },
    "signature-safety": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, B256, U256}};
#[storage]
#[entrypoint]
pub struct Claimer {
    claimed: StorageMap<Address, StorageBool>,
}
#[public]
impl Claimer {
    pub fn claim(&mut self, msg_hash: B256, sig: Bytes, signer: Address) {
        let ok = ecrecover(msg_hash, sig) == signer;
        assert!(ok, "bad sig");
        self.claimed.setter(signer).set(true);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, B256, U256}};
#[storage]
#[entrypoint]
pub struct Claimer {
    claimed: StorageMap<Address, StorageBool>,
    used_nonces: StorageMap<U256, StorageBool>,
}
#[public]
impl Claimer {
    pub fn claim(&mut self, msg_hash: B256, sig: Bytes, signer: Address, nonce: U256) {
        let ok = ecrecover(msg_hash, sig) == signer;
        assert!(ok, "bad sig");
        assert!(!self.used_nonces.get(nonce), "replay");
        self.claimed.setter(signer).set(true);
    }
}
""",
    },
    "upgrade-authority": {
        "bad": """
use stylus_sdk::{prelude::*, msg, alloy_primitives::Address};
#[storage]
#[entrypoint]
pub struct Proxy {
    implementation: StorageAddress,
    admin: StorageAddress,
}
#[public]
impl Proxy {
    pub fn upgrade_to(&mut self, new_impl: Address) {
        self.implementation.set(new_impl);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, msg, alloy_primitives::Address};
#[storage]
#[entrypoint]
pub struct Proxy {
    implementation: StorageAddress,
    admin: StorageAddress,
}
#[public]
impl Proxy {
    pub fn upgrade_to(&mut self, new_impl: Address) {
        if msg::sender() != self.admin.get() {
            panic!("not admin");
        }
        self.implementation.set(new_impl);
    }
}
""",
    },
    "token-compatibility": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::U256};
#[storage]
#[entrypoint]
pub struct Pricer {
    scale: StorageU256,
}
#[public]
impl Pricer {
    pub fn normalize(&self, amount: U256) -> U256 {
        amount * U256::from(10).pow(U256::from(18))
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Pricer {
    scale: StorageU256,
}
#[public]
impl Pricer {
    pub fn normalize(&self, token: Address, amount: U256) -> U256 {
        let d = TokenClient::new(token).decimals();
        amount * U256::from(10).pow(d)
    }
}
""",
    },
    "unchecked-arithmetic": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::U256};
#[storage]
#[entrypoint]
pub struct Vault {
    balance: StorageU256,
}
#[public]
impl Vault {
    pub fn debit(&mut self, amount: U256) {
        let bal = self.balance.get();
        let remaining = bal - amount;
        self.balance.set(remaining);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::U256};
#[storage]
#[entrypoint]
pub struct Vault {
    balance: StorageU256,
}
#[public]
impl Vault {
    pub fn debit(&mut self, amount: U256) {
        let bal = self.balance.get();
        let remaining = bal.checked_sub(amount).unwrap();
        self.balance.set(remaining);
    }
}
""",
    },
    "dos-griefing": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Airdrop {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Airdrop {
    pub fn batch(&mut self, recipients: Vec<Address>) {
        for r in recipients.iter() {
            self.balances.setter(*r).set(U256::ZERO);
        }
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Airdrop {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Airdrop {
    pub fn batch(&mut self, recipients: Vec<Address>) {
        assert!(recipients.len() < 100, "too many");
        for r in recipients.iter() {
            self.balances.setter(*r).set(U256::ZERO);
        }
    }
}
""",
    },
    "mev-ordering": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::U256};
#[storage]
#[entrypoint]
pub struct Amm {
    reserve: StorageU256,
}
#[public]
impl Amm {
    pub fn swap_exact(&mut self, amount_in: U256) -> U256 {
        let out = amount_in * U256::from(997) / U256::from(1000);
        out
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::U256};
#[storage]
#[entrypoint]
pub struct Amm {
    reserve: StorageU256,
}
#[public]
impl Amm {
    pub fn swap_exact(&mut self, amount_in: U256, min_out: U256) -> U256 {
        let out = amount_in * U256::from(997) / U256::from(1000);
        assert!(out >= min_out, "slippage");
        out
    }
}
""",
    },
    "governance-flashloan": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Gov {
    votes: StorageMap<U256, StorageU256>,
}
#[public]
impl Gov {
    pub fn cast_vote(&mut self, voter: Address, token: Address, proposal: U256) {
        let power = TokenClient::new(token).balance_of(voter);
        self.votes.setter(proposal).set(power);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Gov {
    votes: StorageMap<U256, StorageU256>,
}
#[public]
impl Gov {
    pub fn cast_vote(&mut self, voter: Address, proposal: U256, block_num: U256) {
        let power = VotesClient::new(voter).balance_of_at(voter, block_num);
        self.votes.setter(proposal).set(power);
    }
}
""",
    },
    "native-value-accounting": {
        "bad": """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    #[payable]
    pub fn deposit(&mut self) {
        let amount = msg::value();
        let sender = msg::sender();
        self.balances.setter(sender).set(amount);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    #[payable]
    pub fn deposit(&mut self) {
        let amount = msg::value();
        let sender = msg::sender();
        self.balances.setter(sender).set(amount);
    }

    pub fn withdraw(&mut self, to: Address, amount: U256) {
        self.balances.setter(to).set(amount);
    }
}
""",
    },
    "rounding-direction": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::U256};
#[storage]
#[entrypoint]
pub struct Vault {
    total_assets: StorageU256,
}
#[public]
impl Vault {
    pub fn preview_redeem(&self, shares: U256, total_assets: U256, total_shares: U256) -> U256 {
        shares * total_assets / total_shares
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::U256};
#[storage]
#[entrypoint]
pub struct Vault {
    total_assets: StorageU256,
}
#[public]
impl Vault {
    pub fn preview_redeem(&self, shares: U256, total_assets: U256, total_shares: U256) -> U256 {
        mul_div(shares, total_assets, total_shares)
    }
}
""",
    },
    "vault-share-accounting": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    total_shares: StorageU256,
}
#[public]
impl Vault {
    pub fn deposit(&mut self, token: Address, amount: U256) -> U256 {
        let bal = TokenClient::new(token).balance_of(token);
        let shares = amount * U256::from(1000) / bal;
        shares
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    total_shares: StorageU256,
}
#[public]
impl Vault {
    pub fn deposit(&mut self, token: Address, amount: U256) -> U256 {
        let bal = TokenClient::new(token).balance_of(token);
        let shares = if bal.is_zero() { amount } else { amount * U256::from(1000) / bal };
        shares
    }
}
""",
    },
    "emergency-pause": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    pub fn withdraw(&mut self, to: Address, amount: U256) {
        transfer_eth(to, amount).unwrap();
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    paused: StorageBool,
}
#[public]
impl Vault {
    pub fn withdraw(&mut self, to: Address, amount: U256) {
        assert!(!self.paused.get(), "paused");
        transfer_eth(to, amount).unwrap();
    }
}
""",
    },
    "reentrancy": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    pub fn withdraw(&mut self, to: Address, amount: U256) {
        let _ = call(self, to, &[]);
        self.balances.setter(to).set(amount);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    pub fn withdraw(&mut self, to: Address, amount: U256) {
        self.balances.setter(to).set(amount);
        let _ = call(self, to, &[]);
    }
}
""",
    },
    "reentrant-flag": {
        "bad": """
#[reentrant]
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    pub fn withdraw(&mut self, to: Address, amount: U256) {
        let _ = call(self, to, &[]);
        self.balances.setter(to).set(amount);
    }
}
""",
        "good": """
#[reentrant]
use stylus_sdk::{prelude::*, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    pub fn withdraw(&mut self, to: Address, amount: U256) {
        self.balances.setter(to).set(amount);
        let _ = call(self, to, &[]);
    }
}
""",
    },
    "unchecked-interop-call": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, Bytes}};
#[storage]
#[entrypoint]
pub struct Router {
    target: StorageAddress,
}
#[public]
impl Router {
    pub fn route(&mut self, target: Address, data: Bytes) {
        let _ = call(self, target, &data);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::{Address, Bytes}};
#[storage]
#[entrypoint]
pub struct Router {
    target: StorageAddress,
}
#[public]
impl Router {
    pub fn route(&mut self, target: Address, data: Bytes) {
        let result = call(self, target, &data);
        result.expect("call failed");
    }
}
""",
    },
    "storage-layout-collision": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::Address};
#[storage]
#[entrypoint]
pub struct Proxy {
    implementation: StorageAddress,
    admin: StorageAddress,
}
#[public]
impl Proxy {
    pub fn upgrade_to(&mut self, new_impl: Address) {
        self.implementation.set(new_impl);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::U256};
#[storage]
#[entrypoint]
pub struct Vault {
    balance: StorageU256,
}
#[public]
impl Vault {
    pub fn deposit(&mut self, amount: U256) {
        self.balance.set(amount);
    }
}
""",
    },
    "msg-value-nonpayable": {
        "bad": """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    pub fn deposit(&mut self) {
        let amount = msg::value();
        let sender = msg::sender();
        self.balances.setter(sender).set(amount);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, msg, alloy_primitives::{Address, U256}};
#[storage]
#[entrypoint]
pub struct Vault {
    balances: StorageMap<Address, U256>,
}
#[public]
impl Vault {
    #[payable]
    pub fn deposit(&mut self) {
        let amount = msg::value();
        let sender = msg::sender();
        self.balances.setter(sender).set(amount);
    }
}
""",
    },
    "weak-randomness": {
        "bad": """
use stylus_sdk::{prelude::*, block, alloy_primitives::Address};
#[storage]
#[entrypoint]
pub struct Lottery {
    players: StorageVec<StorageAddress>,
}
#[public]
impl Lottery {
    pub fn pick_winner(&mut self, players: Vec<Address>) -> Address {
        let seed = block::timestamp();
        let idx = (seed as usize) % players.len();
        let winner = players[idx];
        winner
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::Address};
#[storage]
#[entrypoint]
pub struct Lottery {
    players: StorageVec<StorageAddress>,
}
#[public]
impl Lottery {
    pub fn pick_winner(&mut self, players: Vec<Address>, vrf_proof: Vec<u8>) -> Address {
        let seed = self.verify_vrf(&vrf_proof);
        let idx = (seed as usize) % players.len();
        let winner = players[idx];
        winner
    }
}
""",
    },
    "precision-loss": {
        "bad": """
use stylus_sdk::prelude::*;
#[storage]
#[entrypoint]
pub struct Vault {
    balance: StorageU256,
}
#[public]
impl Vault {
    pub fn scale_down(&self, amount: u128) -> u64 {
        amount as u64
    }
}
""",
        "good": """
use stylus_sdk::prelude::*;
#[storage]
#[entrypoint]
pub struct Vault {
    balance: StorageU256,
}
#[public]
impl Vault {
    pub fn scale_down(&self, amount: u128) -> u64 {
        u64::try_from(amount).expect("amount overflow")
    }
}
""",
    },
    "storage-growth": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::Address};
#[storage]
#[entrypoint]
pub struct Registry {
    entries: StorageVec<StorageAddress>,
}
#[public]
impl Registry {
    pub fn register(&mut self, entry: Address) {
        self.entries.push(entry);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::Address};
#[storage]
#[entrypoint]
pub struct Registry {
    entries: StorageVec<StorageAddress>,
}
#[public]
impl Registry {
    pub fn register(&mut self, entry: Address) {
        assert!(self.entries.len() < MAX_ENTRIES, "registry full");
        self.entries.push(entry);
    }
}
""",
    },
    "zero-address": {
        "bad": """
use stylus_sdk::{prelude::*, msg, alloy_primitives::Address};
#[storage]
#[entrypoint]
pub struct Vault {
    owner: StorageAddress,
}
#[public]
impl Vault {
    pub fn set_owner(&mut self, new_owner: Address) {
        if msg::sender() != self.owner.get() {
            panic!("not owner");
        }
        self.owner.set(new_owner);
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, msg, alloy_primitives::Address};
#[storage]
#[entrypoint]
pub struct Vault {
    owner: StorageAddress,
}
#[public]
impl Vault {
    pub fn set_owner(&mut self, new_owner: Address) {
        if msg::sender() != self.owner.get() {
            panic!("not owner");
        }
        assert!(new_owner != Address::ZERO, "zero address");
        self.owner.set(new_owner);
    }
}
""",
    },
    "division-by-zero": {
        "bad": """
use stylus_sdk::{prelude::*, alloy_primitives::U256};
#[storage]
#[entrypoint]
pub struct Vault {
    total_shares: StorageU256,
}
#[public]
impl Vault {
    pub fn price_per_share(&self, total_value: U256, total_shares: U256) -> U256 {
        total_value / total_shares
    }
}
""",
        "good": """
use stylus_sdk::{prelude::*, alloy_primitives::U256};
#[storage]
#[entrypoint]
pub struct Vault {
    total_shares: StorageU256,
}
#[public]
impl Vault {
    pub fn price_per_share(&self, total_value: U256, total_shares: U256) -> U256 {
        assert!(total_shares > U256::ZERO, "no shares");
        total_value / total_shares
    }
}
""",
    },
}
