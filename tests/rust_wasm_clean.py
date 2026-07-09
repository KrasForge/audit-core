"""Fully-defensive Rust-WASM contracts for the cross-detector precision benchmark.

Unlike ``tests/rust_wasm_golden.py`` (one minimal snippet per category, safe on
*that* axis only), every contract below is meant to be safe on all 22
rust_wasm categories simultaneously: checked/saturating arithmetic throughout,
an owner/self-scoped auth guard on every privileged or state-mutating pub
function, checks-effects-interactions ordering around every external call,
staleness-checked oracle reads, slippage/deadline-bounded swaps, snapshot-based
voting power, replay-safe signatures, bounded loops/collections, explicit
zero-denominator/zero-address/zero-amount guards, dynamic token decimals, and
no ``unsafe`` blocks anywhere.

See ``tests/test_pack_precision.py`` for the harness that runs the full
rust_wasm detector registry over ``CLEAN`` and asserts zero findings.
"""

from __future__ import annotations

CLEAN: list[str] = [
    # --- Vault: ERC-4626-style share vault with pause guard and checked
    # accounting. Exercises vault-share-accounting, reentrancy,
    # emergency-pause, division-by-zero, token-compatibility, zero-address,
    # access-control, arithmetic-overflow and input-validation.
    """
pub fn new(admin: Address, token: Address) -> Self {
    Self {
        admin,
        token,
        paused: false,
        total_assets: 0,
        total_shares: 0,
        balances: Default::default(),
    }
}

pub fn deposit(&mut self, amount: u128) -> u128 {
    require(amount > 0, "zero amount");
    require(!self.paused, "paused");
    let caller = self.caller();
    let shares = if self.total_shares == 0 {
        amount
    } else {
        amount.checked_mul(self.total_shares).unwrap().checked_div(self.total_assets).unwrap()
    };
    self.total_shares = self.total_shares.checked_add(shares).unwrap();
    self.total_assets = self.total_assets.checked_add(amount).unwrap();
    let bal = self.balances.get(&caller).unwrap_or(0);
    self.balances.insert(caller, bal.checked_add(amount).unwrap());
    self.token.transfer_from(caller, self.address(), amount).expect("transfer failed");
    shares
}

pub fn withdraw(&mut self, amount: u128) -> u128 {
    require(!self.paused, "paused");
    require(amount > 0, "zero amount");
    let caller = self.caller();
    require(self.balances.get(&caller).unwrap_or(0) >= amount, "insufficient balance");
    let shares = amount.checked_mul(self.total_shares).unwrap().checked_div(self.total_assets).unwrap();
    let bal = self.balances.get(&caller).unwrap_or(0);
    self.balances.insert(caller, bal.checked_sub(amount).unwrap());
    self.total_shares = self.total_shares.checked_sub(shares).unwrap();
    self.total_assets = self.total_assets.checked_sub(amount).unwrap();
    self.token.transfer(caller, amount).expect("transfer failed");
    amount
}

pub fn set_paused(&mut self, p: bool) {
    require(self.caller() == self.admin, "only owner");
    self.paused = p;
}

pub fn set_admin(&mut self, new_admin: Address) {
    require(self.caller() == self.admin, "unauthorized");
    require(new_admin != Address::zero(), "zero address");
    self.admin = new_admin;
}

pub fn price_per_share(&self, total_value: u128, total_shares: u128) -> u64 {
    require(total_shares > 0, "no shares");
    let price = total_value.checked_div(total_shares).unwrap();
    u64::try_from(price).expect("price overflow")
}

pub fn normalize(&self, amount: u128) -> u128 {
    let decimals = self.token.decimals();
    let exponent = decimals as u32;
    amount.checked_mul(10u128.pow(exponent)).unwrap()
}
""",
    # --- AMM: constant-product-style swap pool with slippage/deadline and
    # oracle-staleness guards. Exercises oracle-validation, mev-ordering,
    # reentrancy, emergency-pause, division-by-zero, access-control and
    # zero-address.
    """
pub fn new(admin: Address, token_in: Address, token_out: Address, feed: Address) -> Self {
    Self {
        admin,
        token_in,
        token_out,
        feed,
        paused: false,
        fee_bps: 0,
        reserve_in: 0,
        reserve_out: 0,
        scale: SCALE,
    }
}

pub fn set_paused(&mut self, p: bool) {
    require(self.caller() == self.admin, "only owner");
    self.paused = p;
}

pub fn set_fee(&mut self, fee_bps: u16) {
    require(self.caller() == self.admin, "only owner");
    require(fee_bps <= MAX_BPS, "fee out of range");
    self.fee_bps = fee_bps;
}

fn quote_output(&self, amount_in: u128, price: u128) -> u128 {
    amount_in.checked_mul(price).unwrap().checked_div(self.scale).unwrap()
}

pub fn swap(&mut self, amount_in: u128, min_out: u128, deadline: u64, recipient: Address) -> u128 {
    require(!self.paused, "paused");
    require(amount_in > 0, "zero amount");
    require(recipient != Address::zero(), "zero address");
    require(self.now() <= deadline, "expired");
    let caller = self.caller();
    require(self.token_in.balance_of(caller) >= amount_in, "insufficient balance");
    let (price, updated_at) = self.feed.latest_price();
    let age = self.now() - updated_at;
    require(age < MAX_STALENESS, "stale price");
    let out = self.quote_output(amount_in, price);
    require(out >= min_out, "slippage");
    self.reserve_in = self.reserve_in.checked_add(amount_in).unwrap();
    self.reserve_out = self.reserve_out.checked_sub(out).unwrap();
    self.token_out.transfer(recipient, out).expect("transfer failed");
    out
}
""",
    # --- Governance: admin-gated upgrades, snapshot voting, replay-safe
    # claims, VRF-backed randomness and accounted native funding. Exercises
    # upgrade-authority, governance-flashloan, signature-safety,
    # native-value-accounting, weak-randomness, zero-address and
    # access-control.
    """
pub fn new(admin: Address) -> Self {
    Self {
        admin,
        paused: false,
        total_native: 0,
    }
}

pub fn set_admin(&mut self, new_admin: Address) {
    require(self.caller() == self.admin, "unauthorized");
    require(new_admin != Address::zero(), "zero address");
    self.admin = new_admin;
}

pub fn set_paused(&mut self, p: bool) {
    require(self.caller() == self.admin, "only owner");
    self.paused = p;
}

pub fn upgrade(&mut self, new_code: Hash) {
    require(self.caller() == self.admin, "only owner");
    self.env().set_code_hash(&new_code);
}

pub fn cast_vote(&mut self, proposal_id: u64, support: bool) {
    let caller = self.caller();
    require(!self.has_voted(proposal_id, caller), "already voted");
    let snap = self.proposals.get(proposal_id).snapshot_block;
    let power = self.token.balance_of_at(caller, snap);
    self.votes.insert((proposal_id, caller), support);
    self.tally(proposal_id, support, power);
}

pub fn claim(&mut self, msg: Vec<u8>, sig: Vec<u8>, signer: Address, nonce: u64) {
    require(nonce == self.nonces.get(signer), "replay");
    require(verify_sig(&msg, &sig, &signer, DOMAIN), "bad signature");
    self.nonces.insert(signer, nonce.checked_add(1).unwrap());
    self.paid.insert(signer, true);
}

pub fn fund(&mut self) {
    let caller = self.caller();
    require(!self.blocked.contains(&caller), "caller blocked");
    let received = self.env().attached_deposit();
    self.contributions.insert(caller, received);
    self.total_native = self.total_native.checked_add(received).unwrap();
}

pub fn withdraw_native(&mut self, amount: u128) {
    require(self.caller() == self.admin, "only owner");
    require(amount > 0, "zero amount");
    require(!self.paused, "paused");
    self.total_native = self.total_native.checked_sub(amount).unwrap();
    self.env().transfer(self.admin, amount);
}

pub fn pick_winner(&mut self, players: Vec<Address>, vrf_proof: Vec<u8>) -> Address {
    require(players.len() <= MAX_BATCH, "too many players");
    let seed = self.verify_vrf(&vrf_proof);
    let idx = (seed as usize) % players.len();
    players[idx]
}
""",
    # --- Registry: self-registration with a capped store, an admin-gated
    # bounded-batch payout loop and a safe narrowing cast. Exercises
    # storage-growth, dos-griefing, unchecked-call-result, precision-loss,
    # zero-address and access-control.
    """
pub fn new(admin: Address, token: Address) -> Self {
    Self {
        admin,
        token,
        paused: false,
        entries: Vec::new(),
        registered: Default::default(),
        paid: Default::default(),
    }
}

pub fn register(&mut self, entry: Address) {
    let caller = self.caller();
    require(caller == entry, "can only register self");
    require(entry != Address::zero(), "zero address");
    require(self.entries.len() < MAX_ENTRIES, "registry full");
    self.registered.insert(entry, true);
    self.entries.push(entry);
}

pub fn set_paused(&mut self, p: bool) {
    require(self.caller() == self.admin, "only owner");
    self.paused = p;
}

pub fn distribute(&mut self, users: Vec<Address>, amounts: Vec<u128>) {
    require(self.caller() == self.admin, "only owner");
    require(!self.paused, "paused");
    require(users.len() <= MAX_BATCH, "too many recipients");
    require(users.len() == amounts.len(), "length mismatch");
    let mut i = 0;
    while i < users.len() {
        let user = users[i];
        let owed = amounts[i];
        self.paid.insert(user, owed);
        self.token.transfer(user, owed).expect("transfer failed");
        i = i.checked_add(1).unwrap();
    }
}

pub fn payout(&mut self, to: Address, amount: u128) {
    require(self.caller() == self.admin, "only owner");
    require(to != Address::zero(), "zero address");
    require(amount > 0, "zero amount");
    self.paid.insert(to, amount);
    self.token.transfer(to, amount).expect("transfer failed");
}

pub fn scale_down(&self, amount: u128) -> u64 {
    u64::try_from(amount).expect("amount overflow")
}

pub fn entry_count(&self) -> usize {
    self.entries.len()
}
""",
]
