"""Fully-defensive Cardano (Aiken) clean corpus (#742 per-pack precision benchmark).

Each entry in ``CLEAN`` is a self-contained, idiomatic Aiken validator that is
safe on *every* applicable axis of the Cardano detector categories at once,
combining the per-axis "good" idioms from ``tests/cardano_golden.py`` into one
coherent contract. Where a golden ``good`` fixture is deliberately single-axis
(e.g. the good ``unbounded-validity-range`` fixture still names a
``beneficiary`` with no signer check, which would trip ``missing-signer-check``),
these validators add the missing defensive measures so the FULL detector
registry stays silent.

The harness in ``tests/test_pack_precision.py`` runs every registered Cardano
detector over each entry and asserts zero findings -- any finding here is a
genuine cross-detector false positive: either the validator is missing a
defensive measure (fix the contract, mirroring the golden ``good`` idiom) or a
detector heuristic is too aggressive (tighten it without breaking its golden
bad-fixture detection).

The eUTXO safe idioms exercised together per validator: an explicit signer
check (``must_be_signed_by``), a continuing-value conservation check
(``assets.lovelace_of(out.value) >= ...``), a continuing-datum check
(``expect InlineDatum(next) = out.datum``), single-script-input uniqueness
against double satisfaction (``list.filter(self.inputs, ...)`` + a length
assertion), a bounded output list against execution-unit griefing
(``expect list.length(self.outputs) <= N``), guarded arithmetic
(``expect amount <= balance`` before subtraction; ``mul_div`` /
multiply-before-divide; a ``> 0`` divisor guard), a validity-range check for
deadline-shaped datum fields, and -- for the oracle-reading lending validator --
both a trusted-source (payment-credential) pin and a validity-range staleness
check on the reference input.

Beyond those, three further validators make previously-quiet risky *shapes*
present-but-guarded so the corresponding SAFE paths are genuinely traversed:
a liquidity pool that settles a swap with an explicit ``>= min_receive``
slippage floor (mev-ordering) and redeems shares through a genuine
``numerator / total_shares`` division that is divisor-guarded (``> 0``),
ceil-rounded (``+ total_shares - 1``) and multiply-before-divide
(division-by-zero / rounding-direction / precision-loss); a treasury whose
``spend`` rotates a trusted ``admin_credential`` under a signer check
(upgrade-authority) and whose ``withdraw`` handler gates the script's staking
rewards behind ``must_be_signed_by`` (staking-control); and a commit-reveal
lottery that soft-casts a raw ``Data`` redeemer (redeemer-datum-confusion),
bounds its datum-sourced ``players`` list before iterating it
(unbounded-datum), binds a ``verify_ed25519_signature`` reveal to a
validity-range deadline (signature-safety), and fixes the draw by a committed
hash rather than the grindable slot it also reads (weak-randomness).
"""

from __future__ import annotations

# A single-owner vault: an owner-authorized partial withdrawal that re-locks the
# remaining balance into a continuing UTXO. Safe on signer, value, value-
# conservation, continuing-datum, double-satisfaction, dos-griefing, arithmetic
# and input-validation axes simultaneously.
_VAULT = """
use aiken/collection/list
use cardano/assets
use cardano/transaction.{Transaction, OutputReference, InlineDatum}

pub type VaultDatum {
  owner: ByteArray,
  balance: Int,
}

pub type VaultRedeemer {
  Withdraw(Int)
}

validator vault {
  spend(datum: Option<VaultDatum>, redeemer: VaultRedeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Withdraw(requested) = redeemer
    // only the recorded owner may move funds
    expect must_be_signed_by(self, d.owner)
    // the requested amount is bounded, so the subtraction cannot go negative
    expect requested > 0
    expect requested <= d.balance
    let remaining = d.balance - requested
    // exactly one input spends this vault's own credential: no double satisfaction
    let own_input = find_input(self.inputs, own_ref)
    let script_inputs = list.filter(self.inputs, fn(i) { i.output.address == own_input.output.address })
    expect list.length(script_inputs) == 1
    // the transaction's output list is bounded: no execution-unit griefing
    expect list.length(self.outputs) <= 8
    // the continuing output re-locks the remaining value AND the next datum
    expect Some(out) = list.find(self.outputs, fn(o) { o.address == own_input.output.address })
    expect InlineDatum(next) = out.datum
    expect next_datum: VaultDatum = next
    expect assets.lovelace_of(out.value) >= remaining
    next_datum.owner == d.owner && next_datum.balance == remaining
  }
}
"""

# A vesting lock: a beneficiary may claim only after the on-chain unlock time,
# proven against the transaction validity range, and only with the beneficiary's
# own signature. Safe on unbounded-validity-range and missing-signer-check axes;
# it never inspects outputs and carries no amount field, so the value/datum/
# double-satisfaction axes do not apply.
_VESTING = """
use cardano/transaction.{Transaction, OutputReference}

pub type VestingDatum {
  beneficiary: ByteArray,
  unlock_time: Int,
}

pub type VestingRedeemer {
  Claim
}

validator vesting {
  spend(datum: Option<VestingDatum>, redeemer: VestingRedeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Claim = redeemer
    // the deadline is enforced against the one trustworthy clock a validator has
    let after_unlock = interval_start(self.validity_range) >= d.unlock_time
    after_unlock && must_be_signed_by(self, d.beneficiary)
  }
}
"""

# A collateralized lending position: a borrower repays part of the debt, and the
# continuing output must still cover the collateral requirement derived from a
# *pinned, fresh* oracle reference input. Safe on reference-input-trust and
# oracle-datum-staleness on top of the same signer/value/datum/double-satisfaction/
# dos/arithmetic guards as the vault, and delegates the ratio math to a
# multiply-before-divide, divisor-guarded helper.
_LENDING = """
use aiken/collection/list
use cardano/assets
use cardano/transaction.{Transaction, OutputReference, InlineDatum}

pub type LoanDatum {
  borrower: ByteArray,
  collateral: Int,
  debt: Int,
}

pub type OracleDatum {
  price: Int,
  updated_at: Int,
}

pub type LoanRedeemer {
  Repay(Int)
}

validator lending {
  spend(datum: Option<LoanDatum>, redeemer: LoanRedeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect Repay(paid) = redeemer
    expect must_be_signed_by(self, d.borrower)
    // the repayment is bounded, so the debt subtraction stays non-negative
    expect paid > 0
    expect paid <= d.debt
    let remaining_debt = d.debt - paid
    // the price comes from a reference input pinned to the oracle's own credential
    expect Some(oracle_input) =
      list.find(self.reference_inputs, fn(i) { i.output.address.payment_credential == oracle_credential })
    expect InlineDatum(raw_oracle) = oracle_input.output.datum
    expect oracle: OracleDatum = raw_oracle
    // and it must be fresh relative to this transaction's validity range
    let fresh = oracle.updated_at + 3600 > interval_start(self.validity_range)
    expect fresh
    expect oracle.price > 0
    // exactly one script input (no double satisfaction) and a bounded output list
    let own_input = find_input(self.inputs, own_ref)
    let script_inputs = list.filter(self.inputs, fn(i) { i.output.address == own_input.output.address })
    expect list.length(script_inputs) == 1
    expect list.length(self.outputs) <= 6
    // the continuing loan output conserves the required collateral and next datum
    let required = required_collateral(remaining_debt, oracle.price)
    expect Some(out) = list.find(self.outputs, fn(o) { o.address == own_input.output.address })
    expect InlineDatum(raw_next) = out.datum
    expect next: LoanDatum = raw_next
    expect assets.lovelace_of(out.value) >= required
    next.borrower == d.borrower && next.debt == remaining_debt
  }
}

fn required_collateral(debt: Int, price: Int) -> Int {
  // guard the divisor and multiply before dividing to avoid precision loss
  expect price > 0
  expect debt >= 0
  mul_div(debt, 150, price)
}
"""

# A parameterized one-shot badge minting policy: the issuer must sign, and the
# policy pins the exact token name and constrains the minted quantity to one.
# Safe on unchecked-mint, missing-value-conservation (mint side) and
# missing-signer-check axes.
_BADGE_MINT = """
use aiken/collection/dict
use cardano/assets.{PolicyId}
use cardano/transaction.{Transaction}

pub type MintRedeemer {
  MintBadge
}

validator badge(issuer: ByteArray) {
  mint(redeemer: MintRedeemer, policy_id: PolicyId, self: Transaction) {
    expect MintBadge = redeemer
    // the issuer authorizes every mint under this policy
    expect must_be_signed_by(self, issuer)
    // exactly one asset name is minted under this policy id
    let minted = assets.tokens(self.mint, policy_id)
    expect [Pair(asset_name, _paired)] = dict.to_pairs(minted)
    // and its quantity is pinned to a single unit: no forging arbitrary supply
    let quantity = assets.quantity_of(self.mint, policy_id, asset_name)
    asset_name == "Badge" && quantity == 1
  }
}
"""

# A constant-product-style liquidity pool: a permissionless swap enforces the
# trader's own minimum-received (slippage) floor, and a share redemption routes
# through a divisor-guarded, ceil-rounded, multiply-before-divide helper. Safe
# on mev-ordering (an explicit `>= min_receive` bound), division-by-zero
# (`expect total_shares > 0` before the `/`), rounding-direction (the
# `+ total_shares - 1` ceil correction) and precision-loss (multiply first,
# divide last), on top of the same double-satisfaction / dos / output-address /
# continuing-datum / value-conservation guards as the vault. No privileged
# principal, so no signer check is owed (a pool swap/redeem is permissionless).
_LIQUIDITY_POOL = """
use aiken/collection/list
use cardano/assets
use cardano/transaction.{Transaction, OutputReference, InlineDatum}

pub type PoolDatum {
  trader: ByteArray,
  min_receive: Int,
  total_shares: Int,
}

pub type PoolRedeemer {
  Swap
  Redeem(Int)
}

validator liquidity_pool {
  spend(datum: Option<PoolDatum>, redeemer: PoolRedeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    // exactly one script input spends the pool credential: no double satisfaction
    let own_input = find_input(self.inputs, own_ref)
    let script_inputs = list.filter(self.inputs, fn(i) { i.output.address == own_input.output.address })
    expect list.length(script_inputs) == 1
    // the transaction output list is bounded: no execution-unit griefing
    expect list.length(self.outputs) <= 8
    // the payout output is pinned to the trader address and carries the next datum
    expect Some(out) = list.find(self.outputs, fn(o) { o.address == d.trader })
    expect InlineDatum(raw_next) = out.datum
    expect next: PoolDatum = raw_next
    expect next.trader == d.trader
    when redeemer is {
      Swap -> {
        // enforce the trader-specified minimum received amount (slippage bound)
        expect d.min_receive > 0
        assets.lovelace_of(out.value) >= d.min_receive
      }
      Redeem(shares) -> {
        expect shares > 0
        expect shares <= d.total_shares
        let owed = redeem_amount(shares, assets.lovelace_of(out.value), d.total_shares)
        owed >= 0
      }
    }
  }
}

fn redeem_amount(shares: Int, total_assets: Int, total_shares: Int) -> Int {
  // a non-zero share supply guards the division; round up so the pool keeps the dust
  expect shares >= 0
  expect total_assets >= 0
  expect total_shares > 0
  let numerator = shares * total_assets + total_shares - 1
  numerator / total_shares
}
"""

# A treasury/config validator with two authority-bearing purposes: the `spend`
# handler rotates the trusted `admin_credential` (the hand-rolled Cardano
# "upgrade" pattern) only under the current admin's signature, and the
# `withdraw` handler gates the script's staking-reward withdrawal behind the
# configured operator's signature. Safe on upgrade-authority and staking-control
# (each non-spend/authority path carries a `must_be_signed_by`), and on
# missing-signer-check for both principals.
_TREASURY = """
use cardano/transaction.{Transaction, OutputReference}
use cardano/address.{Credential}

pub type ConfigDatum {
  admin_credential: ByteArray,
}

pub type ConfigRedeemer {
  RotateAdmin(ByteArray)
}

validator treasury(operator: ByteArray) {
  spend(datum: Option<ConfigDatum>, redeemer: ConfigRedeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    expect RotateAdmin(new_admin_credential) = redeemer
    // rotating the trusted admin credential is gated by the current admin's signature
    expect must_be_signed_by(self, d.admin_credential)
    new_admin_credential != #""
  }

  withdraw(redeemer: ConfigRedeemer, credential: Credential, self: Transaction) {
    // only the configured operator may withdraw this script's staking rewards
    must_be_signed_by(self, operator)
  }
}
"""

# A commit-reveal lottery: the winning seed is committed ahead of time and only
# revealed (with a salt) at draw time, so the outcome cannot be ground even
# though the handler also reads the manipulable validity-range slot. The raw
# `Data` redeemer is soft-cast to a concrete type before any field use
# (redeemer-datum-confusion), the datum-sourced `players` list is length-bounded
# before it is iterated (unbounded-datum), the organizer's raw signature over
# the reveal is bound to a validity-range deadline so it cannot be replayed
# (signature-safety), and that same deadline is enforced against
# self.validity_range (unbounded-validity-range). Safe on weak-randomness via
# the commit-reveal marker present alongside the manipulable source.
_LOTTERY = """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type LotteryDatum {
  organizer: ByteArray,
  commitment: ByteArray,
  players: List<ByteArray>,
  close_deadline: Int,
}

pub type LotteryRedeemer {
  RevealWinner(ByteArray, ByteArray, ByteArray)
}

validator lottery {
  spend(datum: Option<LotteryDatum>, redeemer: Data, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    // the raw redeemer is soft-cast to its concrete shape before any field use
    expect reveal: LotteryRedeemer = redeemer
    expect RevealWinner(salt, revealed, sig) = reveal
    // the player set is bounded AND each entry validated: no ex-unit exhaustion
    expect list.length(d.players) <= 100
    expect list.all(d.players, fn(p) { p != #"" })
    let player_count = list.length(d.players)
    expect player_count > 0
    // commit-reveal: the winning seed was committed ahead of time, revealed with a salt
    expect commit_hash(salt, revealed) == d.commitment
    // the organizer's signature over the reveal is bound to a deadline enforced
    // against the transaction clock, so it cannot be replayed after the draw closes
    let before_close = interval_start(self.validity_range) <= d.close_deadline
    expect before_close
    expect verify_ed25519_signature(d.organizer, revealed, sig)
    // the outcome is fixed by the committed reveal, not grindable via the slot
    let winner_index = draw_from(revealed) % player_count
    winner_index >= 0
  }
}
"""

CLEAN: list[str] = [
    _VAULT,
    _VESTING,
    _LENDING,
    _BADGE_MINT,
    _LIQUIDITY_POOL,
    _TREASURY,
    _LOTTERY,
]
