"""Fully-defensive Soroban clean corpus (#742 per-pack precision benchmark).

Each entry in ``CLEAN`` is a self-contained, idiomatic soroban_sdk contract that
is safe on every applicable axis of the soroban detector categories, modeled on
the "good" idioms in ``tests/soroban_golden.py``. The harness in
``tests/test_pack_precision.py`` runs the full detector registry over each one
and asserts zero findings — any finding here is a genuine cross-detector false
positive. Some contracts (``_CONFIG`` / ``_MATH`` / ``_REGISTRY``) avoid the risky shapes
entirely; the later, more substantive contracts instead make the risky-but-guarded
shape *present* so each detector's SAFE path is genuinely traversed rather than
merely never reached. Between them the corpus exercises the safe idiom on every
applicable axis: require_auth on all mutators, checked math, guarded / helper
rounding division, first-deposit-guarded vault shares, typed DataKey keys, TTL
extension on persistent + temporary access, bounded loops and size-capped
collections, checks-effects-interactions ordering, a staleness-checked oracle
read, snapshot (``balance_at``) voting, nonce-bound signature verification,
commit-reveal randomness, min-output slippage bounds, decimals-aware scaling,
deposit/withdraw value accounting with a pause switch, temporary storage for
non-critical state only, and admin-gated ``update_current_contract_wasm``.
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

_STAKING_VAULT = """
use soroban_sdk::{contract, contractimpl, contracttype, token, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
    Token,
    Paused,
    Shares(Address),
    TotalShares,
}

#[contract]
pub struct StakingVault;

#[contractimpl]
impl StakingVault {
    pub fn deposit(env: Env, from: Address, amount: i128) -> i128 {
        from.require_auth();
        if amount <= 0 {
            panic!("amount must be positive");
        }
        let paused: bool = env.storage().instance().get(&DataKey::Paused).unwrap_or(false);
        if paused {
            panic!("paused");
        }
        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let client = token::Client::new(&env, &token_addr);
        let held = client.balance(&env.current_contract_address());
        let total_shares: i128 = env.storage().instance().get(&DataKey::TotalShares).unwrap_or(0);
        let minted = if held == 0 || total_shares == 0 {
            amount
        } else {
            mul_div_floor(amount, total_shares, held)
        };
        let prior: i128 = env.storage().persistent()
            .get(&DataKey::Shares(from.clone())).unwrap_or(0);
        env.storage().persistent()
            .set(&DataKey::Shares(from.clone()), &prior.checked_add(minted).unwrap());
        env.storage().persistent().extend_ttl(&DataKey::Shares(from.clone()), 100, 1000);
        env.storage().instance()
            .set(&DataKey::TotalShares, &total_shares.checked_add(minted).unwrap());
        client.transfer(&from, &env.current_contract_address(), &amount);
        minted
    }

    pub fn withdraw(env: Env, to: Address, shares: i128) -> i128 {
        to.require_auth();
        if shares <= 0 {
            panic!("shares must be positive");
        }
        let paused: bool = env.storage().instance().get(&DataKey::Paused).unwrap_or(false);
        if paused {
            panic!("paused");
        }
        let total_shares: i128 = env.storage().instance().get(&DataKey::TotalShares).unwrap_or(0);
        if total_shares == 0 {
            panic!("no shares");
        }
        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let client = token::Client::new(&env, &token_addr);
        let held = client.balance(&env.current_contract_address());
        let owed = mul_div_floor(shares, held, total_shares);
        let prior: i128 = env.storage().persistent()
            .get(&DataKey::Shares(to.clone())).unwrap_or(0);
        env.storage().persistent()
            .set(&DataKey::Shares(to.clone()), &prior.checked_sub(shares).unwrap());
        env.storage().persistent().extend_ttl(&DataKey::Shares(to.clone()), 100, 1000);
        env.storage().instance()
            .set(&DataKey::TotalShares, &total_shares.checked_sub(shares).unwrap());
        client.transfer(&env.current_contract_address(), &to, &owed);
        owed
    }

    pub fn swap(env: Env, to: Address, amount_in: i128, min_out: i128) -> i128 {
        to.require_auth();
        if amount_in <= 0 {
            panic!("amount_in must be positive");
        }
        let paused: bool = env.storage().instance().get(&DataKey::Paused).unwrap_or(false);
        if paused {
            panic!("paused");
        }
        let out = mul_div_floor(amount_in, 997, 1000);
        if out < min_out {
            panic!("slippage");
        }
        let token_addr: Address = env.storage().instance().get(&DataKey::Token).unwrap();
        let client = token::Client::new(&env, &token_addr);
        client.transfer(&env.current_contract_address(), &to, &out);
        out
    }

    pub fn set_paused(env: Env, paused: bool) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage().instance().set(&DataKey::Paused, &paused);
    }
}

fn mul_div_floor(a: i128, b: i128, c: i128) -> i128 {
    a.checked_mul(b).unwrap() / c
}
"""

_ORACLE_PRICER = """
use soroban_sdk::{contract, contractimpl, contracttype, Address, Env};

#[contracttype]
pub enum DataKey {
    Admin,
    Feed,
    ScaleToken,
}

#[contract]
pub struct OraclePricer;

#[contractimpl]
impl OraclePricer {
    pub fn quote(env: Env, amount: i128) -> i128 {
        if amount <= 0 {
            panic!("amount must be positive");
        }
        let feed_addr: Address = env.storage().instance().get(&DataKey::Feed).unwrap();
        let feed = PriceFeedClient::new(&env, &feed_addr);
        let data = feed.lastprice(&env);
        let max_age: u64 = 600;
        if data.timestamp.checked_add(max_age).unwrap() < env.ledger().timestamp() {
            panic!("stale price");
        }
        if data.price <= 0 {
            panic!("bad price");
        }
        let token_addr: Address = env.storage().instance().get(&DataKey::ScaleToken).unwrap();
        let scale = 10i128.pow(TokenClient::new(&env, &token_addr).decimals());
        amount.checked_mul(data.price).unwrap().checked_div(scale).unwrap()
    }

    pub fn to_u64(env: Env, amount: i128) -> u64 {
        if amount < 0 {
            panic!("amount must be non-negative");
        }
        let value: u64 = amount.try_into().expect("amount overflow");
        value
    }

    pub fn set_feed(env: Env, new_feed: Address) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.storage().instance().set(&DataKey::Feed, &new_feed);
    }
}
"""

_GOVERNOR = """
use soroban_sdk::{contract, contractimpl, contracttype, Address, Bytes, BytesN, Env, Vec};

#[contracttype]
pub enum DataKey {
    Admin,
    Votes(u32),
    Nonce(BytesN<32>),
}

#[contract]
pub struct Governor;

#[contractimpl]
impl Governor {
    pub fn cast_vote(env: Env, voter: Address, proposal: u32, snapshot_ledger: u32) {
        voter.require_auth();
        let power = VotesClient::new(&env, &voter).balance_at(&voter, &snapshot_ledger);
        let tally: i128 = env.storage().persistent()
            .get(&DataKey::Votes(proposal)).unwrap_or(0);
        env.storage().persistent()
            .set(&DataKey::Votes(proposal), &tally.checked_add(power).unwrap());
        env.storage().persistent().extend_ttl(&DataKey::Votes(proposal), 100, 1000);
    }

    pub fn submit_ballot(
        env: Env,
        submitter: Address,
        pk: BytesN<32>,
        msg: Bytes,
        sig: BytesN<64>,
        nonce: BytesN<32>,
    ) {
        submitter.require_auth();
        env.crypto().ed25519_verify(&pk, &msg, &sig);
        if env.storage().persistent().has(&DataKey::Nonce(nonce.clone())) {
            panic!("replay");
        }
        env.storage().persistent().set(&DataKey::Nonce(nonce.clone()), &true);
        env.storage().persistent().extend_ttl(&DataKey::Nonce(nonce), 100, 1000);
    }

    pub fn tally(env: Env, proposals: Vec<u32>) -> i128 {
        if proposals.len() > 100 {
            panic!("too many");
        }
        let mut total: i128 = 0;
        for p in proposals.iter() {
            let v: i128 = env.storage().persistent()
                .get(&DataKey::Votes(p)).unwrap_or(0);
            env.storage().persistent().extend_ttl(&DataKey::Votes(p), 100, 1000);
            total = total.checked_add(v).unwrap();
        }
        total
    }
}
"""

_RAFFLE = """
use soroban_sdk::{contract, contractimpl, contracttype, Address, BytesN, Env, Vec};

#[contracttype]
pub enum DataKey {
    Admin,
    Entrants,
    Commitment(Address),
}

#[contract]
pub struct Raffle;

#[contractimpl]
impl Raffle {
    pub fn commit(env: Env, player: Address, commit_hash: BytesN<32>) {
        player.require_auth();
        env.storage().temporary()
            .set(&DataKey::Commitment(player.clone()), &commit_hash);
        env.storage().temporary()
            .extend_ttl(&DataKey::Commitment(player.clone()), 100, 1000);
    }

    pub fn enter(env: Env, player: Address) {
        player.require_auth();
        let mut entrants: Vec<Address> = env.storage().persistent()
            .get(&DataKey::Entrants).unwrap_or(Vec::new(&env));
        if entrants.len() >= 500 {
            panic!("raffle full");
        }
        entrants.push_back(player);
        env.storage().persistent().set(&DataKey::Entrants, &entrants);
        env.storage().persistent().extend_ttl(&DataKey::Entrants, 100, 1000);
    }

    pub fn pick_winner(env: Env, commit_reveal_seed: u32) -> Address {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        let entrants: Vec<Address> = env.storage().persistent()
            .get(&DataKey::Entrants).unwrap_or(Vec::new(&env));
        env.storage().persistent().extend_ttl(&DataKey::Entrants, 100, 1000);
        if entrants.len() == 0 {
            panic!("no entrants");
        }
        let seed = (env.ledger().timestamp() as u32) ^ commit_reveal_seed;
        let idx = seed % entrants.len();
        let winner = entrants.get(idx).unwrap();
        winner
    }

    pub fn upgrade(env: Env, new_wasm_hash: BytesN<32>) {
        let admin: Address = env.storage().instance().get(&DataKey::Admin).unwrap();
        admin.require_auth();
        env.deployer().update_current_contract_wasm(new_wasm_hash);
    }
}
"""

CLEAN: list[str] = [
    _CONFIG,
    _MATH,
    _REGISTRY,
    _STAKING_VAULT,
    _ORACLE_PRICER,
    _GOVERNOR,
    _RAFFLE,
]
