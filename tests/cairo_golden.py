"""Golden good/bad Cairo fixtures, one pair per Cairo detector.

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
contract (which the detector must flag) and a ``good`` contract (which it must
leave quiet). These are the golden corpus behind ``test_cairo_fixtures.py``,
which parametrizes over the live detector registry so every detector is proven
to have both fixtures.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "felt-overflow": {
        "bad": """
fn add(a: felt252, b: felt252) -> felt252 {
    a + b
}
""",
        "good": """
fn add(a: u256, b: u256) -> u256 {
    a + b
}
""",
    },
    "l1l2-message-replay": {
        "bad": """
#[l1_handler]
fn handle(ref self: ContractState, from_address: felt252, user: ContractAddress, amount: u256) {
    self.balances.write(user, self.balances.read(user) + amount);
}
""",
        "good": """
#[l1_handler]
fn handle(ref self: ContractState, from_address: felt252, nonce: felt252, user: ContractAddress, amount: u256) {
    assert(!self.processed.read(nonce), 'replayed');
    self.processed.write(nonce, true);
    self.balances.write(user, self.balances.read(user) + amount);
}
""",
    },
    "l1-handler-auth": {
        "bad": """
#[l1_handler]
fn credit(ref self: ContractState, from_address: felt252, amount: u256) {
    self.total.write(self.total.read() + amount);
}
""",
        "good": """
#[l1_handler]
fn credit(ref self: ContractState, from_address: felt252, amount: u256) {
    assert(from_address == self.l1_bridge.read(), 'bad sender');
    self.total.write(self.total.read() + amount);
}
""",
    },
    "account-abstraction": {
        "bad": """
fn __validate__(ref self: ContractState, calls: Array<Call>) -> felt252 {
    starknet::VALIDATED
}
""",
        "good": """
fn __validate__(ref self: ContractState, calls: Array<Call>) -> felt252 {
    let ok = check_ecdsa_signature(tx_hash, self.public_key.read(), r, s);
    assert(ok, 'bad sig');
    starknet::VALIDATED
}
""",
    },
    "storage-collision": {
        "bad": """
#[starknet::contract]
mod c {
    fn poke(ref self: ContractState) {
        storage_write_syscall(0, addr, value);
    }
}
""",
        "good": """
#[starknet::contract]
mod c {
    #[storage]
    struct Storage { balance: u256 }
    #[abi(embed_v0)]
    impl I of IC*<ContractState> {
        fn set(ref self: ContractState, v: u256) { self.balance.write(v); }
    }
}
""",
    },
    "reentrancy": {
        "bad": """
fn withdraw(ref self: ContractState, amount: u256) {
    let token = IERC20Dispatcher { contract_address: self.token.read() };
    token.transfer(get_caller_address(), amount);
    self.balance.write(self.balance.read() - amount);
}
""",
        "good": """
fn withdraw(ref self: ContractState, amount: u256) {
    self.balance.write(self.balance.read() - amount);
    let token = IERC20Dispatcher { contract_address: self.token.read() };
    token.transfer(get_caller_address(), amount);
}
""",
    },
    "library-call-upgrade": {
        "bad": """
fn upgrade(ref self: ContractState, new_class: ClassHash) {
    replace_class_syscall(new_class).unwrap();
}
""",
        "good": """
fn upgrade(ref self: ContractState, new_class: ClassHash) {
    assert(get_caller_address() == self.owner.read(), 'not owner');
    replace_class_syscall(new_class).unwrap();
}
""",
    },
}
