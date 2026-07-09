"""Golden good/bad ink! fixtures, one pair per ink! detector.

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
contract (which the detector must flag) and a ``good`` contract (which it must
leave quiet). These are the golden corpus behind ``test_ink_fixtures.py``, which
parametrizes over the live detector registry so every detector is proven to have
both fixtures.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "cross-contract-reentrancy": {
        "bad": """
#[ink(message)]
pub fn withdraw(&mut self, amount: Balance) {
    let other: OtherRef = self.other.clone();
    other.notify();
    self.balances.insert(self.env().caller(), &amount);
}
""",
        "good": """
#[ink(message)]
pub fn withdraw(&mut self, amount: Balance) {
    self.balances.insert(self.env().caller(), &amount);
    let other: OtherRef = self.other.clone();
    other.notify();
}
""",
    },
    "integer-overflow": {
        "bad": "pub fn deposit(&mut self, amount: Balance) { self.balance = self.balance + amount; }",
        "good": "pub fn deposit(&mut self, amount: Balance) { self.balance = self.balance.checked_add(amount).unwrap(); }",
    },
    "missing-access-control": {
        "bad": """
#[ink(message)]
pub fn set_owner(&mut self, new_owner: AccountId) {
    self.owner = new_owner;
}
""",
        "good": """
#[ink(message)]
pub fn set_owner(&mut self, new_owner: AccountId) {
    assert!(self.env().caller() == self.owner, "not owner");
    self.owner = new_owner;
}
""",
    },
    "storage-exhaustion": {
        "bad": """
#[ink(message)]
pub fn total_supply(&self) -> Balance {
    let mut total = 0;
    for holder in self.holders.iter() {
        total += self.balances.get(holder).unwrap_or(0);
    }
    total
}
""",
        "good": """
#[ink(message)]
pub fn balance_of(&self, who: AccountId) -> Balance {
    self.balances.get(who).unwrap_or(0)
}
""",
    },
    "unchecked-call-result": {
        "bad": """
#[ink(message)]
pub fn forward(&mut self) {
    let _ = build_call::<DefaultEnvironment>()
        .call(self.token)
        .returns::<Result<(), Error>>()
        .try_invoke();
}
""",
        "good": """
#[ink(message)]
pub fn forward(&mut self) -> Result<(), Error> {
    let other: OtherRef = self.other.clone();
    other.receive()?;
    Ok(())
}
""",
    },
    "oracle-validation": {
        "bad": """
#[ink(message)]
pub fn collateral_value(&self, qty: Balance) -> Balance {
    let price = self.oracle.get_price();
    qty.saturating_mul(price)
}
""",
        "good": """
#[ink(message)]
pub fn collateral_value(&self, qty: Balance) -> Balance {
    let (price, updated_at) = self.oracle.get_price();
    assert!(self.env().block_timestamp().saturating_sub(updated_at) < MAX_AGE, "stale");
    qty.saturating_mul(price)
}
""",
    },
    "arithmetic-precision": {
        "bad": """
#[ink(message)]
pub fn scale_down(&self, amount: u128) -> u64 {
    (amount.saturating_mul(self.rate)) as u64
}
""",
        "good": """
#[ink(message)]
pub fn scale_down(&self, amount: u128) -> u64 {
    u64::try_from(amount.saturating_mul(self.rate)).unwrap_or(u64::MAX)
}
""",
    },
    "caller-authorization": {
        "bad": """
#[ink(message)]
pub fn sweep(&mut self, to: AccountId) {
    let bal = self.env().balance();
    self.env().transfer(to, bal).unwrap();
}
""",
        "good": """
#[ink(message)]
pub fn sweep(&mut self, to: AccountId) {
    ensure!(self.env().caller() == self.owner, Error::NotOwner);
    let bal = self.env().balance();
    self.env().transfer(to, bal).unwrap();
}
""",
    },
    "upgrade-authority": {
        "bad": """
#[ink(message)]
pub fn upgrade(&mut self, code_hash: Hash) {
    self.env().set_code_hash(&code_hash).unwrap();
}
""",
        "good": """
#[ink(message)]
pub fn upgrade(&mut self, code_hash: Hash) {
    assert!(self.env().caller() == self.admin, "not admin");
    self.env().set_code_hash(&code_hash).unwrap();
}
""",
    },
    "external-call-ordering": {
        "bad": """
#[ink(message)]
pub fn claim(&mut self) {
    let caller = self.env().caller();
    let amount = self.pending.get(caller).unwrap_or(0);
    self.env().transfer(caller, amount).unwrap();
    self.pending.insert(caller, &0);
}
""",
        "good": """
#[ink(message)]
pub fn claim(&mut self) {
    let caller = self.env().caller();
    let amount = self.pending.get(caller).unwrap_or(0);
    self.pending.insert(caller, &0);
    self.env().transfer(caller, amount).unwrap();
}
""",
    },
    "dos-griefing": {
        "bad": """
#[ink(message)]
pub fn distribute(&mut self, recipients: Vec<AccountId>) {
    for r in recipients.iter() {
        self.env().transfer(*r, 100).unwrap();
    }
}
""",
        "good": """
#[ink(message)]
pub fn claim_one(&mut self, who: AccountId) {
    let amount = self.pending.get(who).unwrap_or(0);
    self.env().transfer(who, amount).unwrap();
}
""",
    },
    "rounding-direction": {
        "bad": """
#[ink(message)]
pub fn shares_for(&self, amount: Balance) -> Balance {
    amount.saturating_mul(self.total_shares) / self.total_assets
}
""",
        "good": """
#[ink(message)]
pub fn shares_for(&self, amount: Balance) -> Balance {
    let num = amount.saturating_mul(self.total_shares);
    (num + self.total_assets - 1) / self.total_assets
}
""",
    },
    "vault-share-accounting": {
        "bad": """
#[ink(message, payable)]
pub fn deposit(&mut self) -> Balance {
    let total = self.env().balance();
    let value = self.env().transferred_value();
    let shares = value.saturating_mul(self.total_shares).saturating_div(total);
    shares
}
""",
        "good": """
#[ink(message, payable)]
pub fn deposit(&mut self) -> Balance {
    let value = self.env().transferred_value();
    let shares = if self.total_shares == 0 { value }
        else { value.saturating_mul(self.total_shares).saturating_div(self.total_assets) };
    self.total_assets = self.total_assets.saturating_add(value);
    shares
}
""",
    },
    "signature-safety": {
        "bad": """
#[ink(message)]
pub fn execute(&mut self, sig: [u8; 65], hash: [u8; 32]) {
    let mut pk = [0u8; 33];
    self.env().ecdsa_recover(&sig, &hash, &mut pk).unwrap();
    self.act(pk);
}
""",
        "good": """
#[ink(message)]
pub fn execute(&mut self, sig: [u8; 65], hash: [u8; 32], nonce: u64) {
    assert!(nonce == self.nonce, "replay");
    self.nonce = self.nonce.saturating_add(1);
    let mut pk = [0u8; 33];
    self.env().ecdsa_recover(&sig, &hash, &mut pk).unwrap();
    self.act(pk);
}
""",
    },
    "token-compatibility": {
        "bad": """
#[ink(message)]
pub fn to_base_units(&self, amount: Balance) -> Balance {
    amount.saturating_mul(1_000_000_000_000_000_000)
}
""",
        "good": """
#[ink(message)]
pub fn to_base_units(&self, amount: Balance) -> Balance {
    amount.saturating_mul(10u128.pow(self.decimals as u32))
}
""",
    },
    "input-validation": {
        "bad": """
#[ink(message)]
pub fn set_beneficiary(&mut self, beneficiary: AccountId) {
    self.beneficiary = beneficiary;
}
""",
        "good": """
#[ink(message)]
pub fn set_beneficiary(&mut self, beneficiary: AccountId) {
    assert!(beneficiary != AccountId::from([0u8; 32]), "zero address");
    self.beneficiary = beneficiary;
}
""",
    },
    "emergency-pause": {
        "bad": """
#[ink(message)]
pub fn withdraw(&mut self, amount: Balance) {
    assert!(!self.paused, "paused");
    self.env().transfer(self.env().caller(), amount).unwrap();
}
""",
        "good": """
#[ink(message)]
pub fn withdraw(&mut self, amount: Balance) {
    self.env().transfer(self.env().caller(), amount).unwrap();
}
""",
    },
    "native-value-accounting": {
        "bad": """
#[ink(message, payable)]
pub fn fund(&mut self) {
    self.deposit_count = self.deposit_count.saturating_add(1);
}
""",
        "good": """
#[ink(message, payable)]
pub fn fund(&mut self) {
    let value = self.env().transferred_value();
    let caller = self.env().caller();
    self.balances.insert(caller, &value);
}
""",
    },
    "mev-ordering": {
        "bad": """
#[ink(message)]
pub fn swap(&mut self, amount_in: Balance) -> Balance {
    let out = self.quote(amount_in);
    out
}
""",
        "good": """
#[ink(message)]
pub fn swap(&mut self, amount_in: Balance, min_out: Balance, deadline: u64) -> Balance {
    let out = self.quote(amount_in);
    assert!(out >= min_out, "slippage");
    assert!(self.env().block_timestamp() <= deadline, "expired");
    out
}
""",
    },
    "governance-flashloan": {
        "bad": """
#[ink(message)]
pub fn vote(&mut self, proposal: u32) {
    let caller = self.env().caller();
    let weight = self.balances.get(caller).unwrap_or(0);
    self.tally.insert(proposal, &weight);
}
""",
        "good": """
#[ink(message)]
pub fn vote(&mut self, proposal: u32) {
    let caller = self.env().caller();
    let weight = self.snapshot_balances.get((proposal, caller)).unwrap_or(0);
    self.tally.insert(proposal, &weight);
}
""",
    },
    "allow-reentry-flag": {
        "bad": """
#[ink(message)]
pub fn forward(&mut self, to: AccountId) {
    build_call::<DefaultEnvironment>()
        .call(to)
        .call_flags(CallFlags::ALLOW_REENTRY)
        .invoke();
}
""",
        "good": """
#[ink(message)]
pub fn forward(&mut self, to: AccountId) {
    build_call::<DefaultEnvironment>()
        .call(to)
        .invoke();
}
""",
    },
    "weak-randomness": {
        "bad": """
#[ink(message)]
pub fn pick_winner(&mut self, players: Vec<AccountId>) -> AccountId {
    let seed = self.env().block_timestamp();
    let index = (seed as usize) % players.len();
    let winner = players[index];
    winner
}
""",
        "good": """
#[ink(message)]
pub fn pick_winner(&mut self, players: Vec<AccountId>, revealed_seed: u64) -> AccountId {
    let fallback = self.env().block_timestamp();
    let seed = if revealed_seed != 0 { revealed_seed } else { fallback };
    // seed sourced via commit_reveal scheme when available
    let index = (seed as usize) % players.len();
    let winner = players[index];
    winner
}
""",
    },
    "zero-address": {
        "bad": """
#[ink(message)]
pub fn set_guardian(&mut self, new_guardian: AccountId) {
    self.guardian = new_guardian;
}
""",
        "good": """
#[ink(message)]
pub fn set_guardian(&mut self, new_guardian: AccountId) {
    assert!(new_guardian != AccountId::from([0u8; 32]), "zero address");
    self.guardian = new_guardian;
}
""",
    },
    "division-by-zero": {
        "bad": """
#[ink(message)]
pub fn price_per_share(&self, total_value: Balance, total_shares: Balance) -> Balance {
    total_value / total_shares
}
""",
        "good": """
#[ink(message)]
pub fn price_per_share(&self, total_value: Balance, total_shares: Balance) -> Balance {
    assert!(total_shares > 0, "no shares");
    total_value / total_shares
}
""",
    },
}
