"""Cross-detector false-positive corpus for the Move pack (#742).

Each entry is a small but fully self-defensive Move module (mixing Aptos and
Sui idioms) that legitimately touches several of the pack's 23 detector
categories at once. Every defensive idiom mirrors the corresponding "good"
half of ``tests/move_golden.py`` (single-axis, per-detector fixtures); this
file combines them into coherent, multi-axis contracts so the full detector
registry (``all_detectors()``) can be run over each one and assert zero
findings -- see ``tests/test_pack_precision.py``.
"""

from __future__ import annotations

CLEAN: list[str] = [
    # 1. Aptos share-vault: vault-share-accounting (empty-vault branch),
    #    rounding-direction (mul_div_floor, never a bare div), reentrancy
    #    (state written before the external coin::transfer), resource-leak
    #    (acquires matches every borrow_global), input-validation (assert on
    #    every entry amount), emergency-pause (guarding deposit, never the
    #    withdrawal path), arithmetic-overflow / precision-loss (no bare
    #    mul-then-div, no narrowing casts -- all share math goes through the
    #    math:: library instead of raw operators).
    """
module 0xA::vault {
    struct VaultState has key {
        paused: bool,
        total_shares: u64,
        total_assets: u64,
    }

    public entry fun deposit(user: &signer, amount: u64) acquires VaultState {
        assert!(amount > 0, 1);
        let state = borrow_global_mut<VaultState>(@0xA);
        assert!(!state.paused, 2);
        let shares = if (state.total_shares == 0) {
            amount
        } else {
            math::mul_div_floor(amount, state.total_shares, state.total_assets)
        };
        state.total_shares = state.total_shares + shares;
        state.total_assets = state.total_assets + amount;
        coin::transfer(user, amount);
    }

    public entry fun withdraw(user: &signer, shares: u64) acquires VaultState {
        assert!(shares > 0, 1);
        let state = borrow_global_mut<VaultState>(@0xA);
        let assets = math::mul_div_floor(shares, state.total_assets, state.total_shares);
        state.total_shares = state.total_shares - shares;
        state.total_assets = state.total_assets - assets;
        coin::transfer(user, assets);
    }
}
""",
    # 2. Aptos governance/admin: capability-leak (private capability
    #    constructor), access-control (public(friend) gated by a Cap param),
    #    upgrade-authority (signer-checked publish), signature-safety
    #    (nonce-bound ed25519 verification), dos-griefing (length-capped
    #    batch loop), randomness-undergasing (private #[randomness] entry,
    #    never a composable public entry).
    """
module 0xA::governance {
    struct AdminCap has key { owner: address }
    struct Config has key { admin: address }
    struct MintCap has store {}
    struct Used has key { seen: u64 }

    fun new_cap(): MintCap { MintCap {} }

    public(friend) fun set_admin(cap: &AdminCap, new_admin: address) acquires Config {
        let c = borrow_global_mut<Config>(@0xA);
        c.admin = new_admin;
    }

    public entry fun upgrade(admin: &signer, meta: vector<u8>, pkg: vector<u8>) {
        assert!(signer::address_of(admin) == @0xA, 1);
        code::publish_package_txn(meta, pkg);
    }

    public fun claim(sig: vector<u8>, pk: vector<u8>, msg: vector<u8>, nonce: u64) {
        assert!(!is_used(nonce), 2);
        assert!(ed25519::signature_verify_strict(sig, pk, msg), 1);
    }

    public fun payout(recipients: vector<address>) {
        assert!(vector::length(&recipients) <= 100, 1);
        let i = 0;
        while (i < vector::length(&recipients)) {
            send(*vector::borrow(&recipients, i));
            i = i + 1;
        }
    }

    #[randomness]
    entry fun draw(user: &signer) {
        let winner = randomness::u64_range(0, 100);
        settle(user, winner);
    }
}
""",
    # 3. Sui object registry: sui-object-ownership (shared Registry has
    #    `key` only, never `store`, and the module's other key object --
    #    AdminCap -- also stays store-free so it can't be swept up by the
    #    module-wide shared/store check), witness-ownership (the one-time
    #    witness is consumed by `init`, which the detector always exempts,
    #    and is validated with `is_one_time_witness` there too), and a
    #    capability-gated entry function (no Aptos-style global storage, so
    #    the borrow_global-based detectors don't apply here at all).
    """
module ex::defi_registry {
    use sui::transfer;
    use sui::types;

    struct REGISTRY has drop {}

    struct AdminCap has key { id: UID, owner: address }

    struct Registry has key { id: UID, count: u64 }

    fun init(witness: REGISTRY, ctx: &mut TxContext) {
        assert!(types::is_one_time_witness(&witness), 0);
        transfer::share_object(Registry { id: object::new(ctx), count: 0 });
        transfer::transfer(
            AdminCap { id: object::new(ctx), owner: tx_context::sender(ctx) },
            tx_context::sender(ctx)
        );
    }

    public entry fun bump(_cap: &AdminCap, reg: &mut Registry) {
        reg.count = reg.count + 1;
    }
}
""",
    # 4. Aptos token/DEX: oracle-validation (staleness-bounded price read),
    #    mev-ordering (swap takes both min_out and a deadline),
    #    token-compatibility (decimals read from coin metadata, never a
    #    hardcoded scale), generic-type-confusion (mint<T> requires a
    #    witness of T), native-value-accounting (a Coin taken by value is
    #    always merged, never just inspected and dropped).
    """
module 0xA::dex {
    struct Treasury has key { coin: coin::Coin<AptosCoin> }

    public fun spot_price(id: PriceId): u64 {
        let p = pyth::get_price_no_older_than(id, 60);
        price::get_price(&p)
    }

    public fun normalize<T>(amount: u64): u64 {
        amount / math::pow(10, (coin::decimals<T>() as u64))
    }

    public entry fun swap(user: &signer, amount_in: u64, min_out: u64, deadline: u64) {
        assert!(amount_in > 0, 1);
        assert!(timestamp::now_seconds() <= deadline, 2);
        do_swap(user, amount_in, min_out);
    }

    public fun mint<T>(_witness: T, value: u64): coin::Coin<T> {
        coin::mint_internal<T>(value)
    }

    public fun collect(fee: coin::Coin<AptosCoin>) acquires Treasury {
        let t = borrow_global_mut<Treasury>(@0xA);
        coin::merge(&mut t.coin, fee);
    }
}
""",
]
