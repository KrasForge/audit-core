"""Golden good/bad Aiken fixtures, one pair per Cardano detector.

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
program (which the detector must flag) and a ``good`` program (which it must
leave quiet). These are the golden corpus behind ``test_cardano_fixtures.py``,
which parametrizes over the live detector registry so every detector is proven
to have both a failing and a passing fixture.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "missing-value-check": {
        "bad": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  owner: ByteArray,
  amount: Int,
}

pub type Redeemer {
  Withdraw
}

validator vault {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    let amount = d.amount
    amount > 0
  }
}
""",
        "good": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  owner: ByteArray,
  amount: Int,
}

pub type Redeemer {
  Withdraw
}

validator vault {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    let amount = d.amount
    let continuing = list.any(self.outputs, fn(o) { o.value == amount })
    continuing
  }
}
""",
    },
    "double-satisfaction": {
        "bad": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  seller_address: ByteArray,
  price: Int,
}

pub type Redeemer {
  Buy
}

validator escrow {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    list.any(self.outputs, fn(o) { o.address == d.seller_address })
  }
}
""",
        "good": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  seller_address: ByteArray,
  price: Int,
}

pub type Redeemer {
  Buy
}

validator escrow {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    let own_input = find_input(self.inputs, own_ref)
    let script_inputs = list.filter(self.inputs, fn(i) { i.output.address == own_input.output.address })
    expect list.length(script_inputs) == 1
    list.any(self.outputs, fn(o) { o.address == d.seller_address })
  }
}
""",
    },
    "missing-signer-check": {
        "bad": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  owner: ByteArray,
}

pub type Redeemer {
  Withdraw
}

validator vault {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect d.owner != #""
    True
  }
}
""",
        "good": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  owner: ByteArray,
}

pub type Redeemer {
  Withdraw
}

validator vault {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    must_be_signed_by(self, d.owner)
  }
}
""",
    },
    "unbounded-datum": {
        "bad": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Recipient {
  address: ByteArray,
  amount: Int,
}

pub type Datum {
  recipients: List<Recipient>,
}

pub type Redeemer {
  Payout
}

validator batch_pay {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    list.all(d.recipients, fn(r) { r.amount > 0 })
  }
}
""",
        "good": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Recipient {
  address: ByteArray,
  amount: Int,
}

pub type Datum {
  recipients: List<Recipient>,
}

pub type Redeemer {
  Payout
}

validator batch_pay {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect list.length(d.recipients) <= 25
    list.all(d.recipients, fn(r) { r.amount > 0 })
  }
}
""",
    },
    "unchecked-mint": {
        "bad": """
use cardano/transaction.{Transaction}
use cardano/assets.{PolicyId}

pub type Redeemer {
  MintGiftCard
}

validator gift_card {
  mint(redeemer: Redeemer, policy_id: PolicyId, self: Transaction) {
    True
  }
}
""",
        "good": """
use aiken/collection/dict
use cardano/transaction.{Transaction}
use cardano/assets.{PolicyId}

pub type Redeemer {
  MintGiftCard
}

validator gift_card {
  mint(redeemer: Redeemer, policy_id: PolicyId, self: Transaction) {
    let minted = assets.tokens(self.mint, policy_id)
    expect [Pair(asset_name, quantity)] = dict.to_pairs(minted)
    asset_name == "GiftCard" && quantity == 1
  }
}
""",
    },
    "arithmetic-overflow": {
        "bad": """
fn remaining_balance(balance: Int, amount: Int) -> Int {
  balance - amount
}
""",
        "good": """
fn remaining_balance(balance: Int, amount: Int) -> Int {
  expect amount <= balance
  balance - amount
}
""",
    },
    "input-validation": {
        "bad": """
fn compute_payout(amount: Int) -> Int {
  amount * 2
}
""",
        "good": """
fn compute_payout(amount: Int) -> Int {
  expect amount > 0
  amount * 2
}
""",
    },
    "rounding-direction": {
        "bad": """
fn preview_redeem(shares: Int, total_assets: Int, total_shares: Int) -> Int {
  shares * total_assets / total_shares
}
""",
        "good": """
fn preview_redeem(shares: Int, total_assets: Int, total_shares: Int) -> Int {
  mul_div(shares, total_assets, total_shares)
}
""",
    },
    "oracle-datum-staleness": {
        "bad": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  loan_amount: Int,
}

pub type Redeemer {
  Liquidate
}

validator lending {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(oracle_datum) = find_oracle_datum(self.reference_inputs)
    oracle_datum.price > 0
  }
}
""",
        "good": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  loan_amount: Int,
}

pub type Redeemer {
  Liquidate
}

validator lending {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(oracle_datum) = find_oracle_datum(self.reference_inputs)
    let fresh = oracle_datum.updated_at + 300 > interval_start(self.validity_range)
    fresh && oracle_datum.price > 0
  }
}
""",
    },
    "upgrade-authority": {
        "bad": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  admin_credential: ByteArray,
}

pub type Redeemer {
  UpdateAdmin(ByteArray)
}

validator config {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect UpdateAdmin(new_admin_credential) = redeemer
    d.admin_credential != new_admin_credential
  }
}
""",
        "good": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  admin_credential: ByteArray,
}

pub type Redeemer {
  UpdateAdmin(ByteArray)
}

validator config {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect UpdateAdmin(new_admin_credential) = redeemer
    must_be_signed_by(self, d.admin_credential) && new_admin_credential != #""
  }
}
""",
    },
    "unbounded-validity-range": {
        "bad": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  beneficiary: ByteArray,
  unlock_time: Int,
}

pub type Redeemer {
  Claim
}

validator vesting {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    let _ = d.unlock_time
    d.beneficiary != #""
  }
}
""",
        "good": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  beneficiary: ByteArray,
  unlock_time: Int,
}

pub type Redeemer {
  Claim
}

validator vesting {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    let after_unlock = interval_start(self.validity_range) >= d.unlock_time
    after_unlock && d.beneficiary != #""
  }
}
""",
    },
    "missing-datum-check": {
        "bad": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  expected_value: Int,
}

pub type Redeemer {
  Step
}

validator escrow_state {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    list.any(self.outputs, fn(o) { o.value == d.expected_value })
  }
}
""",
        "good": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  expected_value: Int,
}

pub type Redeemer {
  Step
}

validator escrow_state {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Some(out) = list.find(self.outputs, fn(o) { o.value == d.expected_value })
    expect InlineDatum(next_datum) = out.datum
    next_datum == d
  }
}
""",
    },
    "dos-griefing": {
        "bad": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  expected_value: Int,
}

pub type Redeemer {
  ClaimAll
}

validator claim_all {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    list.all(self.outputs, fn(o) { o.value == d.expected_value })
  }
}
""",
        "good": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  expected_value: Int,
}

pub type Redeemer {
  ClaimAll
}

validator claim_all {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect list.length(self.outputs) <= 10
    list.all(self.outputs, fn(o) { o.value == d.expected_value })
  }
}
""",
    },
    "division-by-zero": {
        "bad": """
fn price_per_share(total_value: Int, total_shares: Int) -> Int {
  total_value / total_shares
}
""",
        "good": """
fn price_per_share(total_value: Int, total_shares: Int) -> Int {
  expect total_shares > 0
  total_value / total_shares
}
""",
    },
    "precision-loss": {
        "bad": """
fn compute_share(amount: Int, total: Int, rate: Int) -> Int {
  amount / total * rate
}
""",
        "good": """
fn compute_share(amount: Int, total: Int, rate: Int) -> Int {
  amount * rate / total
}
""",
    },
    "missing-value-conservation": {
        "bad": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  seller: ByteArray,
  amount: Int,
}

pub type Redeemer {
  Claim
}

validator escrow {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    let amount = d.amount
    expect Some(out) = list.find(self.outputs, fn(o) { o.address == d.seller })
    out.address == d.seller && amount > 0
  }
}
""",
        "good": """
use aiken/collection/list
use cardano/assets
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  seller: ByteArray,
  amount: Int,
}

pub type Redeemer {
  Claim
}

validator escrow {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Some(out) = list.find(self.outputs, fn(o) { o.address == d.seller })
    expect assets.lovelace_of(out.value) >= d.amount
    out.address == d.seller
  }
}
""",
    },
    "reference-input-trust": {
        "bad": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  loan_amount: Int,
}

pub type Redeemer {
  Liquidate
}

validator lending {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(ref_input) = list.find(self.reference_inputs, fn(_i) { True })
    let price = ref_input.output.datum
    price != #""
  }
}
""",
        "good": """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  loan_amount: Int,
}

pub type Redeemer {
  Liquidate
}

validator lending {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(ref_input) =
      list.find(self.reference_inputs, fn(i) { i.output.address.payment_credential == oracle_credential })
    let price = ref_input.output.datum
    price != #""
  }
}
""",
    },
    "redeemer-datum-confusion": {
        "bad": """
use cardano/transaction.{Transaction, OutputReference}

validator claim {
  spend(datum: Data, redeemer: Data, own_ref: OutputReference, self: Transaction) {
    let is_valid = redeemer == datum
    is_valid
  }
}
""",
        "good": """
use cardano/transaction.{Transaction, OutputReference}

pub type ClaimDatum {
  owner: ByteArray,
}

pub type ClaimRedeemer {
  owner: ByteArray,
}

validator claim {
  spend(datum: Data, redeemer: Data, own_ref: OutputReference, self: Transaction) {
    expect claim_datum: ClaimDatum = datum
    expect claim_redeemer: ClaimRedeemer = redeemer
    claim_datum.owner == claim_redeemer.owner
  }
}
""",
    },
    "mev-ordering": {
        "bad": """
use aiken/collection/list
use cardano/assets
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  trader: ByteArray,
  amount_out: Int,
}

pub type Redeemer {
  Swap
}

validator dex_swap {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Some(out) = list.find(self.outputs, fn(o) { o.address == d.trader })
    assets.lovelace_of(out.value) > 0
  }
}
""",
        "good": """
use aiken/collection/list
use cardano/assets
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  trader: ByteArray,
  min_receive: Int,
}

pub type Redeemer {
  Swap
}

validator dex_swap {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Some(out) = list.find(self.outputs, fn(o) { o.address == d.trader })
    // enforce the trader-specified minimum received amount (slippage bound)
    assets.lovelace_of(out.value) >= d.min_receive
  }
}
""",
    },
    "weak-randomness": {
        "bad": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  players: List<ByteArray>,
}

pub type Redeemer {
  DrawWinner
}

validator lottery {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    let seed = interval_start(self.validity_range)
    let winner_index = seed % 10
    winner_index >= 0
  }
}
""",
        "good": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  commitment: ByteArray,
}

pub type Redeemer {
  RevealWinner(ByteArray, ByteArray)
}

validator lottery {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect RevealWinner(salt, revealed) = redeemer
    // commit-reveal: the seed was committed ahead of time and is revealed here
    expect commit_hash(salt, revealed) == d.commitment
    let winner_index = draw_from(revealed) % 10
    winner_index >= 0
  }
}
""",
    },
    "signature-safety": {
        "bad": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  pubkey: ByteArray,
}

pub type Redeemer {
  Authorize(ByteArray, ByteArray)
}

validator gate {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Authorize(message, sig) = redeemer
    verify_ed25519_signature(d.pubkey, message, sig)
  }
}
""",
        "good": """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  pubkey: ByteArray,
  deadline: Int,
}

pub type Redeemer {
  Authorize(ByteArray, ByteArray)
}

validator gate {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Authorize(message, sig) = redeemer
    // the signed message is bound to a deadline enforced against the tx clock
    let before_deadline = interval_start(self.validity_range) <= d.deadline
    before_deadline && verify_ed25519_signature(d.pubkey, message, sig)
  }
}
""",
    },
    "staking-control": {
        "bad": """
use cardano/transaction.{Transaction}
use cardano/address.{Credential}

pub type Redeemer {
  WithdrawRewards
}

validator staking {
  withdraw(redeemer: Redeemer, credential: Credential, self: Transaction) {
    True
  }
}
""",
        "good": """
use cardano/transaction.{Transaction}
use cardano/address.{Credential}

pub type Redeemer {
  WithdrawRewards
}

validator staking(owner: ByteArray) {
  withdraw(redeemer: Redeemer, credential: Credential, self: Transaction) {
    // only the operator may withdraw this script's staking rewards
    must_be_signed_by(self, owner)
  }
}
""",
    },
    "output-address-check": {
        "bad": """
use aiken/collection/list
use cardano/assets
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  recipient: ByteArray,
  amount: Int,
}

pub type Redeemer {
  Payout
}

validator payout {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Some(out) = list.find(self.outputs, fn(o) { assets.lovelace_of(o.value) >= d.amount })
    assets.lovelace_of(out.value) >= d.amount
  }
}
""",
        "good": """
use aiken/collection/list
use cardano/assets
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  recipient: ByteArray,
  amount: Int,
}

pub type Redeemer {
  Payout
}

validator payout {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    // the payout output is pinned to the recorded recipient address
    expect Some(out) = list.find(self.outputs, fn(o) { o.address == d.recipient })
    assets.lovelace_of(out.value) >= d.amount
  }
}
""",
    },
}
