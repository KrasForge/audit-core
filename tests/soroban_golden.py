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
    "reentrancy": {
        "bad": """
use soroban_sdk::{contract, contractimpl, token, Address, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        to.require_auth();
        let client = token::Client::new(&env, &to);
        client.transfer(&env.current_contract_address(), &to, &amount);
        env.storage().persistent().set(&to, &amount);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, token, Address, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        to.require_auth();
        env.storage().persistent().set(&to, &amount);
        let client = token::Client::new(&env, &to);
        client.transfer(&env.current_contract_address(), &to, &amount);
    }
}
""",
    },
    "oracle-validation": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Lender;
#[contractimpl]
impl Lender {
    pub fn liquidate(env: Env, oracle: Address) -> i128 {
        let client = OracleClient::new(&env, &oracle);
        let data = client.lastprice(&env);
        data.price * 2
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Lender;
#[contractimpl]
impl Lender {
    pub fn liquidate(env: Env, oracle: Address) -> i128 {
        let client = OracleClient::new(&env, &oracle);
        let data = client.lastprice(&env);
        if data.timestamp + 300 < env.ledger().timestamp() { panic!("stale"); }
        data.price * 2
    }
}
""",
    },
    "rounding-direction": {
        "bad": """
use soroban_sdk::{contract, contractimpl};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn preview_redeem(shares: i128, total_assets: i128, total_shares: i128) -> i128 {
        shares * total_assets / total_shares
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn preview_redeem(shares: i128, total_assets: i128, total_shares: i128) -> i128 {
        mul_div(shares, total_assets, total_shares)
    }
}
""",
    },
    "vault-share-accounting": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn deposit(env: Env, token: Address, amount: i128) -> i128 {
        let bal = TokenClient::new(&env, &token).balance(&env.current_contract_address());
        let shares = amount * 1000 / bal;
        shares
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn deposit(env: Env, token: Address, amount: i128) -> i128 {
        let bal = TokenClient::new(&env, &token).balance(&env.current_contract_address());
        let shares = if bal == 0 { amount } else { amount * 1000 / bal };
        shares
    }
}
""",
    },
    "token-compatibility": {
        "bad": """
use soroban_sdk::{contract, contractimpl};
#[contract]
pub struct Pricer;
#[contractimpl]
impl Pricer {
    pub fn normalize(amount: i128) -> i128 {
        amount * 10i128.pow(7)
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Pricer;
#[contractimpl]
impl Pricer {
    pub fn normalize(env: Env, token: Address, amount: i128) -> i128 {
        let d = TokenClient::new(&env, &token).decimals();
        amount * 10i128.pow(d)
    }
}
""",
    },
    "dos-griefing": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env, Vec};
#[contract]
pub struct Airdrop;
#[contractimpl]
impl Airdrop {
    pub fn batch(env: Env, recipients: Vec<Address>) {
        for r in recipients.iter() {
            env.storage().persistent().set(&r, &0i128);
        }
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env, Vec};
#[contract]
pub struct Airdrop;
#[contractimpl]
impl Airdrop {
    pub fn batch(env: Env, recipients: Vec<Address>) {
        if recipients.len() > 100 { panic!("too many"); }
        for r in recipients.iter() {
            env.storage().persistent().set(&r, &0i128);
        }
    }
}
""",
    },
    "emergency-pause": {
        "bad": """
use soroban_sdk::{contract, contractimpl, token, Address, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        to.require_auth();
        let client = token::Client::new(&env, &to);
        client.transfer(&env.current_contract_address(), &to, &amount);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, token, Address, Env, Symbol};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn withdraw(env: Env, to: Address, amount: i128) {
        to.require_auth();
        let paused: bool = env.storage().instance()
            .get(&Symbol::new(&env, "PAUSED")).unwrap_or(false);
        if paused { panic!("paused"); }
        let client = token::Client::new(&env, &to);
        client.transfer(&env.current_contract_address(), &to, &amount);
    }
}
""",
    },
    "signature-safety": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env};
#[contract]
pub struct Claimer;
#[contractimpl]
impl Claimer {
    pub fn claim(env: Env, msg: Bytes, sig: BytesN<64>, pk: BytesN<32>) {
        env.crypto().ed25519_verify(&pk, &msg, &sig);
        env.storage().persistent().set(&pk, &true);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env};
#[contract]
pub struct Claimer;
#[contractimpl]
impl Claimer {
    pub fn claim(env: Env, msg: Bytes, sig: BytesN<64>, pk: BytesN<32>, nonce: u64) {
        env.crypto().ed25519_verify(&pk, &msg, &sig);
        if env.storage().persistent().has(&nonce) { panic!("replay"); }
        env.storage().persistent().set(&nonce, &true);
    }
}
""",
    },
    "temporary-storage-critical": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        env.storage().temporary().set(&DataKey::Balance(from), &amount);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn deposit(env: Env, from: Address, amount: i128) {
        from.require_auth();
        env.storage().persistent().set(&DataKey::Balance(from), &amount);
    }
}
""",
    },
    "mev-ordering": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Amm;
#[contractimpl]
impl Amm {
    pub fn swap(env: Env, to: Address, amount_in: i128) -> i128 {
        to.require_auth();
        let out = amount_in * 997 / 1000;
        out
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Amm;
#[contractimpl]
impl Amm {
    pub fn swap(env: Env, to: Address, amount_in: i128, min_out: i128) -> i128 {
        to.require_auth();
        let out = amount_in * 997 / 1000;
        if out < min_out { panic!("slippage"); }
        out
    }
}
""",
    },
    "governance-flashloan": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Gov;
#[contractimpl]
impl Gov {
    pub fn vote(env: Env, voter: Address, token: Address, proposal: u32) {
        voter.require_auth();
        let power = TokenClient::new(&env, &token).balance(&voter);
        env.storage().persistent().set(&proposal, &power);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env};
#[contract]
pub struct Gov;
#[contractimpl]
impl Gov {
    pub fn vote(env: Env, voter: Address, proposal: u32, ledger: u32) {
        voter.require_auth();
        let power = VotesClient::new(&env, &voter).balance_at(&voter, &ledger);
        env.storage().persistent().set(&proposal, &power);
    }
}
""",
    },
    "native-value-accounting": {
        "bad": """
use soroban_sdk::{contract, contractimpl, token, Address, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn deposit(env: Env, from: Address, token: Address, amount: i128) {
        from.require_auth();
        let client = token::Client::new(&env, &token);
        client.transfer(&from, &env.current_contract_address(), &amount);
        env.storage().persistent().set(&from, &amount);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, token, Address, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn deposit(env: Env, from: Address, token: Address, amount: i128) {
        from.require_auth();
        let client = token::Client::new(&env, &token);
        client.transfer(&from, &env.current_contract_address(), &amount);
        env.storage().persistent().set(&from, &amount);
    }
    pub fn withdraw(env: Env, to: Address, token: Address, amount: i128) {
        to.require_auth();
        let client = token::Client::new(&env, &token);
        client.transfer(&env.current_contract_address(), &to, &amount);
    }
}
""",
    },
    "weak-randomness": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env, Vec};
#[contract]
pub struct Lottery;
#[contractimpl]
impl Lottery {
    pub fn pick_winner(env: Env, players: Vec<Address>) -> Address {
        let seed = env.ledger().timestamp();
        let idx = (seed as u32) % players.len();
        let winner = players.get(idx).unwrap();
        winner
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env, Vec};
#[contract]
pub struct Lottery;
#[contractimpl]
impl Lottery {
    pub fn pick_winner(env: Env, players: Vec<Address>, commit_reveal_seed: u32) -> Address {
        let seed = env.ledger().timestamp() as u32 ^ commit_reveal_seed;
        let idx = seed % players.len();
        let winner = players.get(idx).unwrap();
        winner
    }
}
""",
    },
    "precision-loss": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Env};
#[contract]
pub struct Payout;
#[contractimpl]
impl Payout {
    pub fn scale_down(env: Env, amount: i128) -> u64 {
        let scaled = amount as u64;
        scaled
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Env};
#[contract]
pub struct Payout;
#[contractimpl]
impl Payout {
    pub fn scale_down(env: Env, amount: i128) -> u64 {
        let scaled: u64 = amount.try_into().expect("amount overflow");
        scaled
    }
}
""",
    },
    "storage-growth": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Address, Env, Vec};
#[contract]
pub struct Waitlist;
#[contractimpl]
impl Waitlist {
    pub fn join(env: Env, who: Address) {
        let mut entries: Vec<Address> = env.storage().persistent()
            .get(&DataKey::Entries).unwrap_or(Vec::new(&env));
        entries.push_back(who);
        env.storage().persistent().set(&DataKey::Entries, &entries);
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Address, Env, Vec};
#[contract]
pub struct Waitlist;
#[contractimpl]
impl Waitlist {
    pub fn join(env: Env, who: Address) {
        let mut entries: Vec<Address> = env.storage().persistent()
            .get(&DataKey::Entries).unwrap_or(Vec::new(&env));
        if entries.len() >= 500 { panic!("waitlist full"); }
        entries.push_back(who);
        env.storage().persistent().set(&DataKey::Entries, &entries);
    }
}
""",
    },
    "division-by-zero": {
        "bad": """
use soroban_sdk::{contract, contractimpl, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn price_per_share(env: Env, total_assets: i128, total_shares: i128) -> i128 {
        total_assets / total_shares
    }
}
""",
        "good": """
use soroban_sdk::{contract, contractimpl, Env};
#[contract]
pub struct Vault;
#[contractimpl]
impl Vault {
    pub fn price_per_share(env: Env, total_assets: i128, total_shares: i128) -> i128 {
        if total_shares > 0 {
            total_assets / total_shares
        } else {
            panic!("no shares");
        }
    }
}
""",
    },
}
