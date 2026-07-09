"""Golden good/bad Move fixtures, one pair per Move detector (Aptos + Sui).

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
package (which the detector must flag), a ``good`` package (which it must leave
quiet), and the ``chain`` the fixture targets. These are the golden corpus
behind ``test_move_fixtures.py``, which parametrizes over the live detector
registry so every detector is proven to have both fixtures. The corpus spans
both chains: the Sui object-ownership detector uses a Sui package, the rest use
Aptos packages.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "capability-leak": {
        "chain": "aptos",
        "bad": """
module 0xA::mint {
    struct MintCap has store {}
    public fun new_cap(): MintCap { MintCap {} }
}
""",
        "good": """
module 0xA::mint {
    struct MintCap has store {}
    fun new_cap(): MintCap { MintCap {} }
}
""",
    },
    "arithmetic-overflow": {
        "chain": "aptos",
        "bad": """
module 0xA::fees {
    public fun payout(amount: u64, total: u64, reward: u64): u64 {
        amount / total * reward
    }
}
""",
        "good": """
module 0xA::fees {
    public fun payout(amount: u64, total: u64, reward: u64): u64 {
        amount * reward / total
    }
}
""",
    },
    "generic-type-confusion": {
        "chain": "aptos",
        "bad": """
module 0xA::coin {
    struct Coin<phantom T> has store { value: u64 }
    public fun mint<T>(value: u64): Coin<T> { Coin<T> { value } }
}
""",
        "good": """
module 0xA::coin {
    struct Coin<phantom T> has store { value: u64 }
    public fun mint<T>(_witness: T, value: u64): Coin<T> { Coin<T> { value } }
}
""",
    },
    "resource-leak": {
        "chain": "aptos",
        "bad": """
module 0xA::bank {
    struct Vault has key { balance: u64 }
    public fun read(addr: address): u64 {
        borrow_global<Vault>(addr).balance
    }
}
""",
        "good": """
module 0xA::bank {
    struct Vault has key { balance: u64 }
    public fun read(addr: address): u64 acquires Vault {
        borrow_global<Vault>(addr).balance
    }
}
""",
    },
    "public-entry-exposure": {
        "chain": "aptos",
        "bad": """
module 0xA::admin {
    struct Config has key { fee: u64 }
    public entry fun set_fee(new_fee: u64) acquires Config {
        let c = borrow_global_mut<Config>(@0xA);
        c.fee = new_fee;
    }
}
""",
        "good": """
module 0xA::admin {
    struct Config has key { fee: u64 }
    public entry fun set_fee(s: &signer, new_fee: u64) acquires Config {
        assert!(signer::address_of(s) == @0xA, 1);
        let c = borrow_global_mut<Config>(@0xA);
        c.fee = new_fee;
    }
}
""",
    },
    "sui-object-ownership": {
        "chain": "sui",
        "bad": """
module ex::registry {
    use sui::transfer;
    struct Registry has key, store { id: UID, count: u64 }
    public entry fun publish(reg: Registry) {
        transfer::share_object(reg);
    }
}
""",
        "good": """
module ex::registry {
    use sui::transfer;
    struct Registry has key { id: UID, count: u64 }
    public entry fun publish(reg: Registry) {
        transfer::share_object(reg);
    }
}
""",
    },
    "economic-invariant": {
        "chain": "aptos",
        "bad": """
module 0xA::pool {
    struct Receipt { amount: u64 }
    public fun flash_borrow<T>(amount: u64): (Coin<T>, Receipt) {
        (withdraw(amount), Receipt { amount })
    }
}
""",
        "good": """
module 0xA::pool {
    public fun withdraw<T>(amount: u64): Coin<T> { take(amount) }
}
""",
    },
    "oracle-validation": {
        "chain": "aptos",
        "bad": """
module 0xA::feed {
    public fun spot(id: PriceId): u64 {
        let p = pyth::get_price_unsafe(id);
        price::get_price(&p)
    }
}
""",
        "good": """
module 0xA::feed {
    public fun spot(id: PriceId): u64 {
        let p = pyth::get_price_no_older_than(id, 60);
        price::get_price(&p)
    }
}
""",
    },
    "precision-loss": {
        "chain": "aptos",
        "bad": """
module 0xA::shares {
    public fun to_shares(amount: u64, supply: u64, assets: u64): u64 {
        amount * supply / assets
    }
}
""",
        "good": """
module 0xA::shares {
    public fun to_shares(amount: u64, supply: u64, assets: u64): u64 {
        (((amount as u128) * (supply as u128)) / (assets as u128) as u64)
    }
}
""",
    },
    "access-control": {
        "chain": "aptos",
        "bad": """
module 0xA::treasury {
    struct Vault has key { admin: address }
    public(friend) fun set_admin(new_admin: address) acquires Vault {
        let v = borrow_global_mut<Vault>(@0xA);
        v.admin = new_admin;
    }
}
""",
        "good": """
module 0xA::treasury {
    struct Vault has key { admin: address }
    public(friend) fun set_admin(cap: &AdminCap, new_admin: address) acquires Vault {
        let v = borrow_global_mut<Vault>(@0xA);
        v.admin = new_admin;
    }
}
""",
    },
    "upgrade-authority": {
        "chain": "aptos",
        "bad": """
module 0xA::upgrader {
    use aptos_framework::code;
    public entry fun upgrade(meta: vector<u8>, pkg: vector<u8>) {
        code::publish_package_txn(meta, pkg);
    }
}
""",
        "good": """
module 0xA::upgrader {
    use aptos_framework::code;
    public entry fun upgrade(admin: &signer, meta: vector<u8>, pkg: vector<u8>) {
        assert!(signer::address_of(admin) == @0xA, 1);
        code::publish_package_txn(meta, pkg);
    }
}
""",
    },
    "reentrancy": {
        "chain": "aptos",
        "bad": """
module 0xA::bank {
    struct Bank has key { bal: u64 }
    public fun withdraw(user: &signer, amount: u64) acquires Bank {
        let bank = borrow_global_mut<Bank>(@0xA);
        coin::transfer(user, amount);
        bank.bal = bank.bal - amount;
    }
}
""",
        "good": """
module 0xA::bank {
    struct Bank has key { bal: u64 }
    public fun withdraw(user: &signer, amount: u64) acquires Bank {
        let bank = borrow_global_mut<Bank>(@0xA);
        bank.bal = bank.bal - amount;
        coin::transfer(user, amount);
    }
}
""",
    },
    "dos-griefing": {
        "chain": "aptos",
        "bad": """
module 0xA::airdrop {
    public fun payout(recipients: vector<address>) {
        let i = 0;
        while (i < vector::length(&recipients)) {
            send(*vector::borrow(&recipients, i));
            i = i + 1;
        }
    }
}
""",
        "good": """
module 0xA::airdrop {
    public fun payout(recipients: vector<address>) {
        assert!(vector::length(&recipients) <= 100, 1);
        let i = 0;
        while (i < vector::length(&recipients)) {
            send(*vector::borrow(&recipients, i));
            i = i + 1;
        }
    }
}
""",
    },
    "rounding-direction": {
        "chain": "aptos",
        "bad": """
module 0xA::vault {
    public fun redeem(shares: u64, assets: u64, supply: u64): u64 {
        shares * assets / supply
    }
}
""",
        "good": """
module 0xA::vault {
    public fun redeem(shares: u64, assets: u64, supply: u64): u64 {
        math::mul_div_floor(shares, assets, supply)
    }
}
""",
    },
    "vault-share-accounting": {
        "chain": "aptos",
        "bad": """
module 0xA::vault {
    public fun deposit(amount: u64, supply: u64, assets: u64): u64 {
        amount * supply / assets
    }
}
""",
        "good": """
module 0xA::vault {
    public fun deposit(amount: u64, supply: u64, assets: u64): u64 {
        if (supply == 0) { amount } else { amount * supply / assets }
    }
}
""",
    },
    "signature-safety": {
        "chain": "aptos",
        "bad": """
module 0xA::auth {
    public fun claim(sig: vector<u8>, pk: vector<u8>, msg: vector<u8>) {
        assert!(ed25519::signature_verify_strict(sig, pk, msg), 1);
    }
}
""",
        "good": """
module 0xA::auth {
    struct Used has key { seen: u64 }
    public fun claim(sig: vector<u8>, pk: vector<u8>, msg: vector<u8>, nonce: u64) {
        assert!(!is_used(nonce), 2);
        assert!(ed25519::signature_verify_strict(sig, pk, msg), 1);
    }
}
""",
    },
    "token-compatibility": {
        "chain": "aptos",
        "bad": """
module 0xA::price {
    public fun normalize(amount: u64): u64 {
        amount / 1000000
    }
}
""",
        "good": """
module 0xA::price {
    public fun normalize<T>(amount: u64): u64 {
        amount / math::pow(10, (coin::decimals<T>() as u64))
    }
}
""",
    },
    "input-validation": {
        "chain": "aptos",
        "bad": """
module 0xA::sale {
    public entry fun buy(user: &signer, amount: u64) {
        do_transfer(user, amount);
    }
}
""",
        "good": """
module 0xA::sale {
    public entry fun buy(user: &signer, amount: u64) {
        assert!(amount > 0, 1);
        do_transfer(user, amount);
    }
}
""",
    },
    "emergency-pause": {
        "chain": "aptos",
        "bad": """
module 0xA::vault {
    struct State has key { paused: bool }
    public entry fun withdraw(user: &signer, amount: u64) acquires State {
        assert!(!borrow_global<State>(@0xA).paused, 1);
        do_withdraw(user, amount);
    }
}
""",
        "good": """
module 0xA::vault {
    struct State has key { paused: bool }
    public entry fun withdraw(user: &signer, amount: u64) acquires State {
        do_withdraw(user, amount);
    }
}
""",
    },
    "native-value-accounting": {
        "chain": "aptos",
        "bad": """
module 0xA::pay {
    public fun collect(fee: Coin<AptosCoin>) {
        let amt = coin::value(&fee);
        record(amt);
    }
}
""",
        "good": """
module 0xA::pay {
    public fun collect(fee: Coin<AptosCoin>) {
        coin::merge(&mut treasury(), fee);
    }
}
""",
    },
    "mev-ordering": {
        "chain": "aptos",
        "bad": """
module 0xA::dex {
    public entry fun swap(user: &signer, amount_in: u64) {
        do_swap(user, amount_in);
    }
}
""",
        "good": """
module 0xA::dex {
    public entry fun swap(user: &signer, amount_in: u64, min_out: u64, deadline: u64) {
        assert!(timestamp::now_seconds() <= deadline, 1);
        do_swap(user, amount_in, min_out);
    }
}
""",
    },
    "witness-ownership": {
        "chain": "sui",
        "bad": """
module ex::registry {
    use sui::transfer;
    struct REGISTRY has drop {}
    public fun create(witness: REGISTRY, ctx: &mut TxContext) {
        transfer::share_object(make(witness, ctx));
    }
}
""",
        "good": """
module ex::registry {
    use sui::types;
    struct REGISTRY has drop {}
    public fun create(witness: REGISTRY, ctx: &mut TxContext) {
        assert!(types::is_one_time_witness(&witness), 0);
        transfer::share_object(make(witness, ctx));
    }
}
""",
    },
    "randomness-undergasing": {
        "chain": "aptos",
        "bad": """
module 0xA::lottery {
    use aptos_framework::randomness;
    public entry fun draw(user: &signer) {
        let winner = randomness::u64_range(0, 100);
        settle(user, winner);
    }
}
""",
        "good": """
module 0xA::lottery {
    use aptos_framework::randomness;
    #[randomness]
    entry fun draw(user: &signer) {
        let winner = randomness::u64_range(0, 100);
        settle(user, winner);
    }
}
""",
    },
}
