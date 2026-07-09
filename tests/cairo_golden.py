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
    "oracle-validation": {
        "bad": """
fn price(self: @ContractState) -> u256 {
    let oracle = IPragmaABIDispatcher { contract_address: self.oracle.read() };
    let output = oracle.get_data_median(DataType::SpotEntry('ETH/USD'));
    output.price.into()
}
""",
        "good": """
fn price(self: @ContractState) -> u256 {
    let oracle = IPragmaABIDispatcher { contract_address: self.oracle.read() };
    let output = oracle.get_data_median(DataType::SpotEntry('ETH/USD'));
    assert(get_block_timestamp() - output.last_updated_timestamp < 3600, 'stale');
    output.price.into()
}
""",
    },
    "arithmetic-precision": {
        "bad": """
fn share_price(total: u256, supply: u256) -> u256 {
    total / supply
}
""",
        "good": """
fn share_price(total: u256, supply: u256) -> u256 {
    assert(supply != 0, 'zero supply');
    total / supply
}
""",
    },
    "access-control": {
        "bad": """
fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
    self.owner.write(new_owner);
}
""",
        "good": """
fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
    assert(get_caller_address() == self.owner.read(), 'not owner');
    self.owner.write(new_owner);
}
""",
    },
    "upgrade-authority": {
        "bad": """
fn upgrade_to(ref self: ContractState, new_class: ClassHash) {
    replace_class_syscall(new_class).unwrap();
}
""",
        "good": """
fn upgrade_to(ref self: ContractState, new_class: ClassHash) {
    self.ownable.assert_only_owner();
    replace_class_syscall(new_class).unwrap();
}
""",
    },
    "reentrancy-callback": {
        "bad": """
fn claim(ref self: ContractState) {
    let receiver = IReceiverDispatcher { contract_address: get_caller_address() };
    receiver.on_reward(self.pending.read(get_caller_address()));
    self.pending.write(get_caller_address(), 0);
}
""",
        "good": """
fn claim(ref self: ContractState) {
    let amount = self.pending.read(get_caller_address());
    self.pending.write(get_caller_address(), 0);
    let receiver = IReceiverDispatcher { contract_address: get_caller_address() };
    receiver.on_reward(amount);
}
""",
    },
    "dos-griefing": {
        "bad": """
fn distribute(ref self: ContractState) {
    let n = self.users.len();
    let mut i = 0;
    loop {
        if i >= n { break; }
        self.pay(i);
        i += 1;
    };
}
""",
        "good": """
fn distribute(ref self: ContractState, start: u32, count: u32) {
    assert(count <= 100, 'batch too large');
    let mut i = start;
    loop {
        if i >= start + count { break; }
        self.pay(i);
        i += 1;
    };
}
""",
    },
    "rounding-direction": {
        "bad": """
fn preview_mint(self: @ContractState, assets: u256) -> u256 {
    assets * self.total_shares.read() / self.total_assets.read()
}
""",
        "good": """
fn preview_mint(self: @ContractState, assets: u256) -> u256 {
    let num = assets * self.total_shares.read();
    let denom = self.total_assets.read();
    (num + denom - 1) / denom
}
""",
    },
    "vault-share-accounting": {
        "bad": """
fn deposit(ref self: ContractState, assets: u256) -> u256 {
    let total = self.token.read().balance_of(get_contract_address());
    let shares = assets * self.total_shares.read() / total;
    self.total_shares.write(self.total_shares.read() + shares);
    shares
}
""",
        "good": """
fn deposit(ref self: ContractState, assets: u256) -> u256 {
    let total = self.total_assets.read();
    let supply = self.total_shares.read();
    let shares = assets * supply / total;
    self.total_shares.write(supply + shares);
    shares
}
""",
    },
    "signature-safety": {
        "bad": """
fn execute_meta(ref self: ContractState, r: felt252, s: felt252, to: ContractAddress, amount: felt252) {
    let hash = pedersen(to.into(), amount);
    assert(check_ecdsa_signature(hash, self.signer.read(), r, s), 'bad sig');
    self.paid.write(to, amount);
}
""",
        "good": """
fn execute_meta(ref self: ContractState, r: felt252, s: felt252, to: ContractAddress, amount: felt252, nonce: felt252) {
    assert(!self.used_nonce.read(nonce), 'replay');
    let hash = pedersen(pedersen(to.into(), amount), pedersen(nonce, get_tx_info().unbox().chain_id));
    assert(check_ecdsa_signature(hash, self.signer.read(), r, s), 'bad sig');
    self.used_nonce.write(nonce, true);
    self.paid.write(to, amount);
}
""",
    },
    "token-compatibility": {
        "bad": """
fn to_base_units(self: @ContractState, amount: u256) -> u256 {
    amount * 1000000000000000000
}
""",
        "good": """
fn to_base_units(self: @ContractState, amount: u256) -> u256 {
    let decimals = self.token.read().decimals();
    amount * pow(10, decimals)
}
""",
    },
    "input-validation": {
        "bad": """
fn set_recipient(ref self: ContractState, recipient: ContractAddress) {
    self.recipient.write(recipient);
}
""",
        "good": """
fn set_recipient(ref self: ContractState, recipient: ContractAddress) {
    assert(!recipient.is_zero(), 'zero addr');
    self.recipient.write(recipient);
}
""",
    },
    "emergency-pause": {
        "bad": """
fn withdraw(ref self: ContractState, amount: u256) {
    assert(!self.paused.read(), 'paused');
    self.balances.write(get_caller_address(), self.balances.read(get_caller_address()) - amount);
}
""",
        "good": """
fn withdraw(ref self: ContractState, amount: u256) {
    self.balances.write(get_caller_address(), self.balances.read(get_caller_address()) - amount);
}
""",
    },
    "native-value-accounting": {
        "bad": """
fn fund(ref self: ContractState, amount: u256) {
    let eth = IERC20Dispatcher { contract_address: self.eth.read() };
    eth.transfer_from(get_caller_address(), get_contract_address(), amount);
}
""",
        "good": """
fn fund(ref self: ContractState, amount: u256) {
    let eth = IERC20Dispatcher { contract_address: self.eth.read() };
    eth.transfer_from(get_caller_address(), get_contract_address(), amount);
    self.deposits.write(get_caller_address(), self.deposits.read(get_caller_address()) + amount);
}
""",
    },
    "mev-ordering": {
        "bad": """
fn swap(ref self: ContractState, amount_in: u256) -> u256 {
    let out = self.get_amount_out(amount_in);
    self.reserve.write(self.reserve.read() + amount_in);
    out
}
""",
        "good": """
fn swap(ref self: ContractState, amount_in: u256, min_out: u256, deadline: u64) -> u256 {
    assert(get_block_timestamp() <= deadline, 'expired');
    let out = self.get_amount_out(amount_in);
    assert(out >= min_out, 'slippage');
    self.reserve.write(self.reserve.read() + amount_in);
    out
}
""",
    },
    "governance-flashloan": {
        "bad": """
fn cast_vote(ref self: ContractState, proposal: u32, support: bool) {
    let weight = self.token.read().balance_of(get_caller_address());
    self.votes.write(proposal, self.votes.read(proposal) + weight);
}
""",
        "good": """
fn cast_vote(ref self: ContractState, proposal: u32, support: bool) {
    let weight = self.get_past_votes(get_caller_address(), self.snapshot_block.read(proposal));
    self.votes.write(proposal, self.votes.read(proposal) + weight);
}
""",
    },
    "unchecked-syscall-result": {
        "bad": """
fn forward(ref self: ContractState, target: ContractAddress, selector: felt252, data: Span<felt252>) {
    let _ = call_contract_syscall(target, selector, data);
    self.forwarded.write(true);
}
""",
        "good": """
fn forward(ref self: ContractState, target: ContractAddress, selector: felt252, data: Span<felt252>) {
    call_contract_syscall(target, selector, data).unwrap_syscall();
    self.forwarded.write(true);
}
""",
    },
}
