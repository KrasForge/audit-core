"""Golden good/bad fixtures, one pair per rust_wasm detector.

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
program (which the detector must flag) and a ``good`` program (which it must
leave quiet). These are the golden corpus behind ``test_rust_wasm_fixtures.py``,
which parametrizes over the live detector registry so every detector is proven
to have both a failing and a passing fixture.

Snippets are framework-agnostic Rust smart-contract fragments (ink!/near-sdk
style pseudo-Rust) kept minimal on purpose.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "oracle-validation": {
        "bad": """
pub fn collateral_value(&self, feed: &PriceFeed, qty: u128) -> u128 {
    let price = feed.latest_price();
    qty.saturating_mul(price)
}
""",
        "good": """
pub fn collateral_value(&self, feed: &PriceFeed, qty: u128) -> u128 {
    let (price, updated_at) = feed.latest_price();
    require(self.now() - updated_at < MAX_STALENESS, "stale price");
    qty.saturating_mul(price)
}
""",
    },
    "arithmetic-overflow": {
        "bad": """
pub fn deposit(&mut self, amount: u128) {
    self.balance = self.balance + amount;
}
""",
        "good": """
pub fn deposit(&mut self, amount: u128) {
    self.balance = self.balance.checked_add(amount).unwrap();
}
""",
    },
    "access-control": {
        "bad": """
pub fn set_admin(&mut self, new_admin: Address) {
    self.admin = new_admin;
}
""",
        "good": """
pub fn set_admin(&mut self, new_admin: Address) {
    require(self.caller() == self.admin, "unauthorized");
    self.admin = new_admin;
}
""",
    },
    "upgrade-authority": {
        "bad": """
pub fn upgrade(&mut self, new_code: Hash) {
    self.env().set_code_hash(&new_code);
}
""",
        "good": """
pub fn upgrade(&mut self, new_code: Hash) {
    require(self.caller() == self.admin, "only owner");
    self.env().set_code_hash(&new_code);
}
""",
    },
    "reentrancy": {
        "bad": """
pub fn withdraw(&mut self, amount: u128) {
    self.token.transfer(self.caller(), amount);
    self.balance = self.balance - amount;
}
""",
        "good": """
pub fn withdraw(&mut self, amount: u128) {
    self.balance = self.balance - amount;
    self.token.transfer(self.caller(), amount);
}
""",
    },
    "dos-griefing": {
        "bad": """
pub fn distribute(&mut self, users: Vec<Address>) {
    for user in users.iter() {
        self.token.transfer(*user, self.owed(*user));
    }
}
""",
        "good": """
pub fn distribute(&mut self, users: Vec<Address>) {
    require(users.len() <= MAX_BATCH, "too many recipients");
    for user in users.iter() {
        self.token.transfer(*user, self.owed(*user));
    }
}
""",
    },
    "rounding-direction": {
        "bad": """
pub fn preview_mint(&self, shares: u128) -> u128 {
    shares * self.total_assets / self.total_shares
}
""",
        "good": """
pub fn preview_mint(&self, shares: u128) -> u128 {
    (shares * self.total_assets + self.total_shares - 1) / self.total_shares
}
""",
    },
    "vault-share-accounting": {
        "bad": """
pub fn deposit(&mut self, amount: u128) -> u128 {
    let shares = amount * self.total_shares / self.token.balance_of(self.address());
    self.total_shares += shares;
    shares
}
""",
        "good": """
pub fn deposit(&mut self, amount: u128) -> u128 {
    if self.total_shares == 0 {
        self.total_shares = amount;
        return amount;
    }
    let shares = amount * self.total_shares / self.total_assets;
    self.total_shares += shares;
    shares
}
""",
    },
    "signature-safety": {
        "bad": """
pub fn claim(&mut self, msg: Vec<u8>, sig: Vec<u8>, signer: Address) {
    require(verify_sig(&msg, &sig, &signer), "bad signature");
    self.paid.insert(signer, true);
}
""",
        "good": """
pub fn claim(&mut self, msg: Vec<u8>, sig: Vec<u8>, signer: Address, nonce: u64) {
    require(nonce == self.nonces.get(signer), "replay");
    require(verify_sig(&msg, &sig, &signer, DOMAIN), "bad signature");
    self.nonces.insert(signer, nonce + 1);
}
""",
    },
    "token-compatibility": {
        "bad": """
pub fn normalize(&self, amount: u128) -> u128 {
    amount * 10u128.pow(18)
}
""",
        "good": """
pub fn normalize(&self, amount: u128) -> u128 {
    amount * 10u128.pow(self.token.decimals() as u32)
}
""",
    },
    "input-validation": {
        "bad": """
pub fn set_fee(&mut self, fee_bps: u16) {
    self.fee_bps = fee_bps;
}
""",
        "good": """
pub fn set_fee(&mut self, fee_bps: u16) {
    require(fee_bps <= 10_000, "fee out of range");
    self.fee_bps = fee_bps;
}
""",
    },
    "emergency-pause": {
        "bad": """
pub fn withdraw(&mut self, amount: u128) {
    self.balance -= amount;
    self.token.transfer(self.caller(), amount);
}
pub fn deposit(&mut self, amount: u128) {
    self.balance += amount;
}
""",
        "good": """
pub fn withdraw(&mut self, amount: u128) {
    require(!self.paused, "paused");
    self.balance -= amount;
    self.token.transfer(self.caller(), amount);
}
pub fn set_paused(&mut self, p: bool) {
    require(self.caller() == self.admin, "only owner");
    self.paused = p;
}
""",
    },
    "native-value-accounting": {
        "bad": """
pub fn fund(&mut self) {
    let received = self.env().attached_deposit();
    self.total = self.total + received;
}
""",
        "good": """
pub fn fund(&mut self) {
    let received = self.env().attached_deposit();
    self.total = self.total + received;
}
pub fn withdraw(&mut self, amount: u128) {
    require(self.caller() == self.admin, "only owner");
    self.env().transfer(self.admin, amount);
}
""",
    },
    "mev-ordering": {
        "bad": """
pub fn swap(&mut self, amount_in: u128) -> u128 {
    let out = self.get_amount_out(amount_in);
    self.execute_swap(amount_in, out);
    out
}
""",
        "good": """
pub fn swap(&mut self, amount_in: u128, min_out: u128, deadline: u64) -> u128 {
    require(self.now() <= deadline, "expired");
    let out = self.get_amount_out(amount_in);
    require(out >= min_out, "slippage");
    self.execute_swap(amount_in, out);
    out
}
""",
    },
    "governance-flashloan": {
        "bad": """
pub fn cast_vote(&mut self, proposal: u64, support: bool) {
    let power = self.token.balance_of(self.caller());
    self.tally(proposal, support, power);
}
""",
        "good": """
pub fn cast_vote(&mut self, proposal: u64, support: bool) {
    let snap = self.proposals.get(proposal).snapshot_block;
    let power = self.token.balance_of_at(self.caller(), snap);
    self.tally(proposal, support, power);
}
""",
    },
    "unchecked-call-result": {
        "bad": """
pub fn payout(&mut self, to: AccountId, amount: Balance) {
    let _ = self.token.transfer(to, amount);
    self.paid.insert(to, &amount);
}
""",
        "good": """
pub fn payout(&mut self, to: AccountId, amount: Balance) {
    self.token.transfer(to, amount).expect("transfer failed");
    self.paid.insert(to, &amount);
}
""",
    },
    "weak-randomness": {
        "bad": """
pub fn pick_winner(&mut self, players: Vec<Address>) -> Address {
    let seed = self.env().block_timestamp();
    let idx = (seed as usize) % players.len();
    let winner = players[idx];
    winner
}
""",
        "good": """
pub fn pick_winner(&mut self, players: Vec<Address>, vrf_proof: Vec<u8>) -> Address {
    let seed = self.verify_vrf(&vrf_proof);
    let idx = (seed as usize) % players.len();
    let winner = players[idx];
    winner
}
""",
    },
    "precision-loss": {
        "bad": """
pub fn scale_down(&self, amount: u128) -> u64 {
    amount as u64
}
""",
        "good": """
pub fn scale_down(&self, amount: u128) -> u64 {
    u64::try_from(amount).expect("amount overflow")
}
""",
    },
    "storage-growth": {
        "bad": """
pub fn register(&mut self, entry: Address) {
    self.entries.push(entry);
}
""",
        "good": """
pub fn register(&mut self, entry: Address) {
    require(self.entries.len() < MAX_ENTRIES, "registry full");
    self.entries.push(entry);
}
""",
    },
    "zero-address": {
        "bad": """
pub fn set_admin(&mut self, new_admin: Address) {
    require(self.caller() == self.admin, "unauthorized");
    self.admin = new_admin;
}
""",
        "good": """
pub fn set_admin(&mut self, new_admin: Address) {
    require(self.caller() == self.admin, "unauthorized");
    require(new_admin != Address::zero(), "zero address");
    self.admin = new_admin;
}
""",
    },
    "unsafe-code": {
        "bad": """
pub fn read_raw(&self, ptr: *const u8, len: usize) -> Vec<u8> {
    unsafe {
        std::slice::from_raw_parts(ptr, len).to_vec()
    }
}
""",
        "good": """
pub fn read_raw(&self, ptr: *const u8, len: usize) -> Vec<u8> {
    // SAFETY: ptr is derived from a Vec of len elements allocated by this
    // contract and never freed before this call.
    unsafe {
        std::slice::from_raw_parts(ptr, len).to_vec()
    }
}
""",
    },
    "division-by-zero": {
        "bad": """
pub fn price_per_share(&self, total_value: u128, total_shares: u128) -> u128 {
    total_value / total_shares
}
""",
        "good": """
pub fn price_per_share(&self, total_value: u128, total_shares: u128) -> u128 {
    require(total_shares > 0, "no shares");
    total_value / total_shares
}
""",
    },
}
