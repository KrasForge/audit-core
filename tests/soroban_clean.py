"""Fully-defensive Soroban clean corpus (#742 per-pack precision benchmark).

Each entry in ``CLEAN`` is a self-contained, idiomatic soroban_sdk contract that
is safe on every applicable axis of the soroban detector categories, modeled on
the "good" idioms in ``tests/soroban_golden.py``. The harness in
``tests/test_pack_precision.py`` runs the full detector registry over each one
and asserts zero findings — any finding here is a genuine cross-detector false
positive. The contracts deliberately avoid the risky shapes entirely (no swaps,
votes, oracles, randomness, cross-contract calls, upgrades, unbounded growth) and
use the safe idiom where an axis is exercised (require_auth, checked math,
guarded division, typed DataKey, TTL extension, bounded loops).
"""

from __future__ import annotations

_CONFIG = """
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
    Fee(Address),
}

#[contract]
pub struct Config;

#[contractimpl]
impl Config {
    pub fn set_fee(env: Env, who: Address, fee: i128) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        if fee < 0 {
            panic!("fee must be non-negative");
        }
        env.storage().persistent().set(&DataKey::Fee(who.clone()), &fee);
        env.storage().persistent().extend_ttl(&DataKey::Fee(who), 100, 1000);
    }
}
"""

_MATH = """
use soroban_sdk::{contract, contractimpl, Address, Env, Symbol};

#[contract]
pub struct Ledger;

#[contractimpl]
impl Ledger {
    pub fn credit(env: Env, to: Address, amount: i128, decimals: u32) -> i128 {
        to.require_auth();
        if amount <= 0 {
            panic!("amount must be positive");
        }
        let paused: bool = env.storage().instance()
            .get(&Symbol::new(&env, "PAUSED")).unwrap_or(false);
        if paused {
            panic!("paused");
        }
        let scale = 10i128.checked_pow(decimals).unwrap();
        let scaled = amount.checked_mul(scale).unwrap();
        scaled
    }

    pub fn share_value(shares: i128, total_assets: i128, total_shares: i128) -> i128 {
        if total_shares == 0 {
            return 0;
        }
        mul_div_floor(shares, total_assets, total_shares)
    }
}

fn mul_div_floor(a: i128, b: i128, c: i128) -> i128 {
    a.checked_mul(b).unwrap() / c
}
"""

_REGISTRY = """
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env, Vec};

#[contracttype]
pub enum DataKey {
    Member(u32),
    Admin,
}

#[contract]
pub struct Registry;

#[contractimpl]
impl Registry {
    pub fn enroll(env: Env, id: u32, member: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage().persistent().set(&DataKey::Member(id), &member);
        env.storage().persistent().extend_ttl(&DataKey::Member(id), 100, 1000);
    }

    pub fn sum_ids(ids: Vec<u32>) -> u32 {
        if ids.len() > 100 {
            panic!("too many");
        }
        let mut total: u32 = 0;
        for x in ids.iter() {
            total = total.checked_add(x).unwrap();
        }
        total
    }
}
"""

CLEAN: list[str] = [_CONFIG, _MATH, _REGISTRY]
