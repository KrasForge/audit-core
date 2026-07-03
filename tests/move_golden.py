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
}
