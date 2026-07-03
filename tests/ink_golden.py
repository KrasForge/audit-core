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
}
