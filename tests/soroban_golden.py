"""Golden good/bad Soroban fixtures, one pair per Soroban detector.

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
contract (which the detector must flag) and a ``good`` contract (which it must
leave quiet). These are the golden corpus behind ``test_soroban_fixtures.py``,
which parametrizes over the live detector registry so every detector is proven
to have both a failing and a passing fixture.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "missing-require-auth": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Token;
#[contractimpl]
impl Token {
    pub fn withdraw(env: Env, from: Address, amount: i128) {
        env.storage().persistent().set(&from, &amount);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Token;
#[contractimpl]
impl Token {
    pub fn withdraw(env: Env, from: Address, amount: i128) {
        from.require_auth();
        env.storage().persistent().set(&from, &amount);
    }
}
""",
    },
    "storage-ttl-archival": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Ledger;
#[contractimpl]
impl Ledger {
    pub fn record(env: Env, who: Address, amount: i128) {
        env.storage().persistent().set(&who, &amount);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Ledger;
#[contractimpl]
impl Ledger {
    pub fn record(env: Env, who: Address, amount: i128) {
        env.storage().persistent().set(&who, &amount);
        env.storage().persistent().extend_ttl(&who, 100, 1000);
    }
}
""",
    },
    "unchecked-arithmetic": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn debit(env: Env, balance: i128, amount: i128) -> i128 {
        let remaining = balance - amount;
        remaining
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn debit(env: Env, balance: i128, amount: i128) -> i128 {
        let remaining = balance.checked_sub(amount).unwrap();
        remaining
    }
}
""",
    },
    "unsafe-cross-contract": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Router;
#[contractimpl]
impl Router {
    pub fn route(env: Env, token: Address, to: Address, amount: i128) {
        let client = TokenClient::new(&env, &token);
        client.transfer(&to, &amount);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Router;
#[contractimpl]
impl Router {
    pub fn route(env: Env, to: Address, amount: i128) {
        let token: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let client = TokenClient::new(&env, &token);
        client.transfer(&to, &amount);
    }
}
""",
    },
    "upgrade-authority": {
        "bad": """
use soroban_sdk::{contract, contractimpl, BytesN, Env};
#[contract]
pub struct Upgradeable;
#[contractimpl]
impl Upgradeable {
    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, BytesN, Env};
#[contract]
pub struct Upgradeable;
#[contractimpl]
impl Upgradeable {
    pub fn upgrade(env: Env, admin: Address, new_wasm_hash: BytesN<32>) {
        admin.require_auth();
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }
}
""",
    },
    "admin-access-control": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Config;
#[contractimpl]
impl Config {
    pub fn set_admin(env: Env, new_admin: Address) {
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Config;
#[contractimpl]
impl Config {
    pub fn set_admin(env: Env, new_admin: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage().instance().set(&DataKey::Admin, &new_admin);
    }
}
""",
    },
    "input-validation": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Bank;
#[contractimpl]
impl Bank {
    pub fn deposit(env: Env, to: Address, amount: i128) {
        to.require_auth();
        env.storage().persistent().set(&to, &amount);
        env.storage().persistent().extend_ttl(&to, 100, 1000);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Bank;
#[contractimpl]
impl Bank {
    pub fn deposit(env: Env, to: Address, amount: i128) {
        to.require_auth();
        if amount <= 0 {
            panic!("amount must be positive");
        }
        env.storage().persistent().set(&to, &amount);
        env.storage().persistent().extend_ttl(&to, 100, 1000);
    }
}
""",
    },
    "unsafe-storage-key": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Env};
#[contract]
pub struct Registry;
#[contractimpl]
impl Registry {
    pub fn store(env: Env, id: u32, amount: i128) {
        env.storage().persistent().set(&id, &amount);
        env.storage().persistent().extend_ttl(&id, 100, 1000);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Env};
#[contract]
pub struct Registry;
#[contractimpl]
impl Registry {
    pub fn store(env: Env, id: u32, amount: i128) {
        env.storage().persistent().set(&DataKey::Balance(id), &amount);
        env.storage().persistent().extend_ttl(&DataKey::Balance(id), 100, 1000);
    }
}
""",
    },
}
