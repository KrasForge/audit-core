"""Cross-detector false-positive corpus for the Cairo pack (#742).

Each entry in ``CLEAN`` is a small but fully-defensive Cairo 1 / Starknet
contract that combines several of the pack's 23 taxonomy categories at once
(unlike ``tests/cairo_golden.py``, whose ``good`` fixtures are deliberately
single-axis). ``tests/test_pack_precision.py`` runs the *entire* detector
registry over each contract and asserts zero findings -- any detector that
fires here is a genuine cross-detector false positive.

Shapes:
  * ``Vault``           -- an ERC4626-style vault (deposit/withdraw/upgrade).
  * ``L1L2Bridge``      -- an L1<->L2 messaging bridge with an upgrade path.
  * ``AmmGovernor``     -- an AMM swap + oracle read + on-chain governance.
  * ``AccountRegistry`` -- a Starknet account (__validate__) + meta-tx relay.
"""

from __future__ import annotations

_VAULT = """
#[starknet::contract]
mod Vault {
    #[storage]
    struct Storage {
        owner: ContractAddress,
        paused: bool,
        total_assets: u256,
        total_shares: u256,
        token: ContractAddress,
        recipient: ContractAddress,
    }

    fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
        assert(get_caller_address() == self.owner.read(), 'not owner');
        assert(!new_owner.is_zero(), 'zero addr');
        self.owner.write(new_owner);
    }

    fn set_paused(ref self: ContractState, val: bool) {
        assert(get_caller_address() == self.owner.read(), 'not owner');
        self.paused.write(val);
    }

    fn set_recipient(ref self: ContractState, recipient: ContractAddress) {
        assert(!recipient.is_zero(), 'zero addr');
        self.recipient.write(recipient);
    }

    fn deposit(ref self: ContractState, assets: u256) -> u256 {
        assert(!self.paused.read(), 'paused');
        let supply = self.total_shares.read();
        let total = self.total_assets.read();
        let shares = if total != 0 {
            mul_div_round_down(assets, supply, total)
        } else {
            assets
        };
        self.total_assets.write(total + assets);
        self.total_shares.write(supply + shares);
        let token = IERC20Dispatcher { contract_address: self.token.read() };
        token.transfer_from(get_caller_address(), get_contract_address(), assets);
        shares
    }

    fn withdraw(ref self: ContractState, shares: u256) -> u256 {
        let supply = self.total_shares.read();
        let total = self.total_assets.read();
        assert(supply != 0, 'no shares');
        let assets = mul_div_round_down(shares, total, supply);
        self.total_assets.write(total - assets);
        self.total_shares.write(supply - shares);
        let token = IERC20Dispatcher { contract_address: self.token.read() };
        token.transfer(get_caller_address(), assets);
        assets
    }

    fn preview_mint(self: @ContractState, assets: u256) -> u256 {
        let supply = self.total_shares.read();
        let total = self.total_assets.read();
        if total != 0 {
            let num = assets * supply;
            (num + total - 1) / total
        } else {
            assets
        }
    }

    fn distribute(ref self: ContractState, start: u32, count: u32) {
        assert(count <= 100, 'batch too large');
        let mut i = start;
        loop {
            if i >= start + count { break; }
            self.pay(i);
            i += 1;
        };
    }
}
"""

_BRIDGE = """
#[starknet::contract]
mod L1L2Bridge {
    #[storage]
    struct Storage {
        owner: ContractAddress,
        l1_bridge: felt252,
        processed: LegacyMap<felt252, bool>,
        balances: LegacyMap<ContractAddress, u256>,
        forwarded: bool,
    }

    #[l1_handler]
    fn deposit_from_l1(ref self: ContractState, from_address: felt252, nonce: felt252, user: ContractAddress, amount: u256) {
        assert(from_address == self.l1_bridge.read(), 'bad sender');
        assert(!self.processed.read(nonce), 'replayed');
        assert(!user.is_zero(), 'zero addr');
        self.processed.write(nonce, true);
        self.balances.write(user, self.balances.read(user) + amount);
    }

    fn upgrade(ref self: ContractState, new_class: ClassHash) {
        assert(get_caller_address() == self.owner.read(), 'not owner');
        replace_class_syscall(new_class).unwrap_syscall();
    }

    fn forward(ref self: ContractState, target: ContractAddress, selector: felt252, data: Span<felt252>) {
        assert(!target.is_zero(), 'zero addr');
        self.forwarded.write(true);
        call_contract_syscall(target, selector, data).unwrap_syscall();
    }
}
"""

_AMM_GOVERNOR = """
#[starknet::contract]
mod AmmGovernor {
    #[storage]
    struct Storage {
        reserve: u256,
        oracle: ContractAddress,
        votes: LegacyMap<u32, u256>,
        snapshot_block: LegacyMap<u32, u64>,
        pending: LegacyMap<ContractAddress, u256>,
    }

    fn swap(ref self: ContractState, amount_in: u256, min_out: u256, deadline: u64) -> u256 {
        assert(get_block_timestamp() <= deadline, 'expired');
        let out = self.get_amount_out(amount_in);
        assert(out >= min_out, 'slippage');
        self.reserve.write(self.reserve.read() + amount_in);
        out
    }

    fn price(self: @ContractState) -> u256 {
        let oracle = IPragmaABIDispatcher { contract_address: self.oracle.read() };
        let output = oracle.get_data_median(DataType::SpotEntry('ETH/USD'));
        assert(get_block_timestamp() - output.last_updated_timestamp < 3600, 'stale');
        output.price.into()
    }

    fn cast_vote(ref self: ContractState, proposal: u32, support: bool) {
        let weight = self.get_past_votes(get_caller_address(), self.snapshot_block.read(proposal));
        self.votes.write(proposal, self.votes.read(proposal) + weight);
    }

    fn claim(ref self: ContractState) {
        let amount = self.pending.read(get_caller_address());
        self.pending.write(get_caller_address(), 0);
        let receiver = IReceiverDispatcher { contract_address: get_caller_address() };
        receiver.on_reward(amount);
    }
}
"""

_ACCOUNT_REGISTRY = """
#[starknet::contract]
mod AccountRegistry {
    #[storage]
    struct Storage {
        owner: ContractAddress,
        recipient: ContractAddress,
        public_key: felt252,
        signer: felt252,
        expected_nonce: felt252,
        used_nonce: LegacyMap<felt252, bool>,
        paid: LegacyMap<ContractAddress, felt252>,
        token: ContractAddress,
    }

    fn __validate__(ref self: ContractState, calls: Array<Call>) -> felt252 {
        let tx_info = get_tx_info().unbox();
        assert(tx_info.nonce == self.expected_nonce.read(), 'bad nonce');
        let ok = check_ecdsa_signature(tx_info.transaction_hash, self.public_key.read(), tx_info.signature.at(0), tx_info.signature.at(1));
        assert(ok, 'bad sig');
        starknet::VALIDATED
    }

    fn execute_meta(ref self: ContractState, r: felt252, s: felt252, to: ContractAddress, amount: felt252, nonce: felt252) {
        assert(!to.is_zero(), 'zero addr');
        assert(!self.used_nonce.read(nonce), 'replay');
        let hash = pedersen(pedersen(to.into(), amount), pedersen(nonce, get_tx_info().unbox().chain_id));
        assert(check_ecdsa_signature(hash, self.signer.read(), r, s), 'bad sig');
        self.used_nonce.write(nonce, true);
        self.paid.write(to, amount);
    }

    fn to_base_units(self: @ContractState, value: u256) -> u256 {
        let decimals = self.token.read().decimals();
        value * pow(10, decimals)
    }

    fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
        assert(get_caller_address() == self.owner.read(), 'not owner');
        assert(!new_owner.is_zero(), 'zero addr');
        self.owner.write(new_owner);
    }

    fn set_recipient(ref self: ContractState, recipient: ContractAddress) {
        assert(!recipient.is_zero(), 'zero addr');
        self.recipient.write(recipient);
    }
}
"""

CLEAN: list[str] = [_VAULT, _BRIDGE, _AMM_GOVERNOR, _ACCOUNT_REGISTRY]
