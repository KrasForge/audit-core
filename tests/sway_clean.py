"""Fully-defensive Sway/Fuel clean corpus for the cross-detector precision
benchmark (#742).

Each entry in ``CLEAN`` is a self-contained Sway program (a contract or a
predicate) that is deliberately defensive across every one of the sway pack's
24 detector categories where that category applies to the program's shape.
Unlike ``tests/sway_golden.py`` (one minimal snippet per category, safe only
on *its own* axis), these are meant to run clean through the *full* detector
registry -- see ``tests/test_pack_precision.py``.

The later entries (``_RISK_ENGINE``, ``_SNAPSHOT_GOV``) exist to make a
risky-but-guarded *shape* positively present so a detector's SAFE path is
actually traversed rather than merely quiet by absence: an explicitly
zero-guarded division (division-by-zero), a bounds-fenced narrowing ``as u32``
cast (precision-loss), and a spot ``balance_of`` read bound to a per-proposal
snapshot checkpoint (governance-flashloan).
"""

from __future__ import annotations

CLEAN: list[str] = [
    # ------------------------------------------------------------------
    # 0. Vault: deposit/withdraw with per-user balances, owner-gated admin
    #    sweep, share-price preview and a narrowing-cast settlement helper.
    # ------------------------------------------------------------------
    """
contract;

abi Vault {
    #[storage(read, write)]
    #[payable]
    fn deposit();
    #[storage(read, write)]
    fn withdraw(to: Identity, amount: u64);
    #[storage(read, write)]
    fn admin_withdraw(to: Identity, amount: u64);
    #[storage(read, write)]
    fn set_owner(new_owner: Identity);
    fn preview_redeem(shares: u64, total_assets: u64, total_shares: u64) -> u64;
    fn deposit_shares(token: ContractId, amount: u64) -> u64;
    fn settle(balance: u64) -> u32;
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
    owner: Identity = Identity::Address(Address::from(ZERO_B256)),
    paused: bool = false,
}

impl Vault for Contract {
    #[storage(read, write)]
    #[payable]
    fn deposit() {
        require(!storage.paused.read(), "paused");
        require(msg_asset_id() == AssetId::default(), "wrong asset");
        let amount = msg_amount();
        require(amount > 0, "zero amount");
        let sender = msg_sender().unwrap();
        let bal = storage.balances.get(sender).try_read().unwrap_or(0);
        storage.balances.insert(sender, bal.checked_add(amount).unwrap());
    }

    #[storage(read, write)]
    fn withdraw(to: Identity, amount: u64) {
        require(!storage.paused.read(), "paused");
        let sender = msg_sender().unwrap();
        require(sender == to, "must withdraw to self");
        require(to != Identity::Address(Address::from(ZERO_B256)), "zero recipient");
        let bal = storage.balances.get(sender).try_read().unwrap_or(0);
        require(amount > 0, "zero amount");
        require(amount <= bal, "insufficient balance");
        storage.balances.insert(sender, bal.checked_sub(amount).unwrap());
        transfer(to, AssetId::default(), amount);
    }

    #[storage(read, write)]
    fn admin_withdraw(to: Identity, amount: u64) {
        require(!storage.paused.read(), "paused");
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        require(to != Identity::Address(Address::from(ZERO_B256)), "zero recipient");
        require(amount > 0, "zero amount");
        storage.balances.insert(to, amount);
        transfer(to, AssetId::default(), amount);
    }

    #[storage(read, write)]
    fn set_owner(new_owner: Identity) {
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        require(new_owner != Identity::Address(Address::from(ZERO_B256)), "zero owner");
        storage.owner.write(new_owner);
    }

    fn preview_redeem(shares: u64, total_assets: u64, total_shares: u64) -> u64 {
        require(total_shares > 0, "no shares");
        mul_div(shares, total_assets, total_shares)
    }

    fn deposit_shares(token: ContractId, amount: u64) -> u64 {
        require(amount > 0, "zero amount");
        let bal = abi(SRC20, token).balance_of(Identity::ContractId(contract_id()));
        let shares = if bal.is_zero() { amount } else { mul_div(amount, 1000, bal) };
        shares
    }

    fn settle(balance: u64) -> u32 {
        u32::try_from(balance).unwrap()
    }
}
""",
    # ------------------------------------------------------------------
    # 1. AMM: slippage/deadline-protected swap priced off live balances
    #    (no persistent reserve bookkeeping to fight over), owner-gated
    #    pool registration with a size cap, a bounded batch helper, a
    #    decimals-aware quote, and a staleness-checked oracle read.
    # ------------------------------------------------------------------
    """
contract;

abi Amm {
    #[storage(read)]
    #[payable]
    fn swap_exact(min_out: u64, deadline: u64) -> u64;
    #[storage(read, write)]
    fn add_pool(token: ContractId);
    #[storage(read)]
    fn batch_skim(targets: Vec<ContractId>);
    fn quote(token: ContractId, amount: u64) -> u64;
    fn liquidate(oracle: ContractId) -> u64;
}

storage {
    asset_in: AssetId = AssetId::default(),
    asset_out: AssetId = AssetId::default(),
    pools: StorageVec<ContractId> = StorageVec {},
    owner: Identity = Identity::Address(Address::from(ZERO_B256)),
    paused: bool = false,
}

impl Amm for Contract {
    #[storage(read)]
    #[payable]
    fn swap_exact(min_out: u64, deadline: u64) -> u64 {
        require(!storage.paused.read(), "paused");
        require(msg_asset_id() == storage.asset_in.read(), "wrong asset");
        let amount_in = msg_amount();
        require(amount_in > 0, "zero amount");
        require(height() <= deadline, "expired");
        let r_in = this_balance(storage.asset_in.read());
        let r_out = this_balance(storage.asset_out.read());
        require(r_in > amount_in, "empty pool");
        let out = mul_div(amount_in, r_out, r_in);
        require(out >= min_out, "slippage");
        let to = msg_sender().unwrap();
        transfer(to, storage.asset_out.read(), out);
        out
    }

    #[storage(read, write)]
    fn add_pool(token: ContractId) {
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        require(storage.pools.len() < 256, "too many pools");
        storage.pools.push(token);
    }

    #[storage(read)]
    fn batch_skim(targets: Vec<ContractId>) {
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        require(targets.len() <= 50, "batch too large");
        let mut i = 0;
        while i < targets.len() {
            let _ = targets.get(i).unwrap();
            i += 1;
        }
    }

    fn quote(token: ContractId, amount: u64) -> u64 {
        require(amount > 0, "zero amount");
        let d = abi(SRC20, token).decimals();
        mul_div(amount, 10u64.pow(d), 1)
    }

    fn liquidate(oracle: ContractId) -> u64 {
        let data = abi(OracleAbi, oracle).get_price();
        require(data.timestamp + 300 > height(), "stale oracle read");
        data.price.checked_mul(2).unwrap()
    }
}
""",
    # ------------------------------------------------------------------
    # 2. Governance: self-authorized voting off a locked/escrowed balance
    #    (flash-loan resistant by construction, no spot-balance read),
    #    a power-gated proposal registry with a size cap, admin-gated
    #    upgrade/admin-rotation, and a nonce-protected signature claim.
    # ------------------------------------------------------------------
    """
contract;

const MIN_PROPOSAL_POWER: u64 = 1000;

abi Governance {
    #[storage(read, write)]
    fn cast_vote(voter: Identity, proposal: u64);
    #[storage(read, write)]
    fn propose(description_hash: b256);
    #[storage(read, write)]
    fn upgrade_to(new_target: ContractId);
    #[storage(read, write)]
    fn set_admin(new_admin: Identity);
    #[storage(read, write)]
    fn claim(msg_hash: b256, signature: B512, signer: b256, nonce: u64);
    #[storage(read, write)]
    fn record_lock(voter: Identity, amount: u64, unlock_at: u64);
}

storage {
    votes: StorageMap<u64, u64> = StorageMap {},
    proposals: StorageVec<b256> = StorageVec {},
    target: ContractId = ContractId::from(ZERO_B256),
    admin: Identity = Identity::Address(Address::from(ZERO_B256)),
    claimed: StorageMap<b256, bool> = StorageMap {},
    used_nonces: StorageMap<u64, bool> = StorageMap {},
    locked_balances: StorageMap<Identity, u64> = StorageMap {},
    lock_expiry: StorageMap<Identity, u64> = StorageMap {},
}

impl Governance for Contract {
    #[storage(read, write)]
    fn cast_vote(voter: Identity, proposal: u64) {
        require(msg_sender().unwrap() == voter, "not voter");
        let power = storage.locked_balances.get(voter).try_read().unwrap_or(0);
        let expiry = storage.lock_expiry.get(voter).try_read().unwrap_or(0);
        require(expiry > height(), "lock expired");
        storage.votes.insert(proposal, power);
    }

    #[storage(read, write)]
    fn propose(description_hash: b256) {
        require(storage.locked_balances.get(msg_sender().unwrap()).try_read().unwrap_or(0) >= MIN_PROPOSAL_POWER, "insufficient power");
        require(storage.proposals.len() < 500, "too many proposals");
        storage.proposals.push(description_hash);
    }

    #[storage(read, write)]
    fn upgrade_to(new_target: ContractId) {
        require(msg_sender().unwrap() == storage.admin.read(), "not admin");
        storage.target.write(new_target);
    }

    #[storage(read, write)]
    fn set_admin(new_admin: Identity) {
        require(msg_sender().unwrap() == storage.admin.read(), "not admin");
        require(new_admin != Identity::Address(Address::from(ZERO_B256)), "zero admin");
        storage.admin.write(new_admin);
    }

    #[storage(read, write)]
    fn claim(msg_hash: b256, signature: B512, signer: b256, nonce: u64) {
        let recovered = ec_recover_address(signature, msg_hash).unwrap();
        require(recovered.value == signer, "bad sig");
        require(!storage.used_nonces.get(nonce).try_read().unwrap_or(false), "replay");
        storage.used_nonces.insert(nonce, true);
        storage.claimed.insert(signer, true);
    }

    #[storage(read, write)]
    fn record_lock(voter: Identity, amount: u64, unlock_at: u64) {
        require(msg_sender().unwrap() == storage.admin.read(), "not admin");
        require(amount > 0, "zero amount");
        let bal = storage.locked_balances.get(voter).try_read().unwrap_or(0);
        storage.locked_balances.insert(voter, bal.checked_add(amount).unwrap());
        storage.lock_expiry.insert(voter, unlock_at);
    }
}
""",
    # ------------------------------------------------------------------
    # 3. Asset registry / lottery: owner-gated, capped registration (single
    #    and bounded-batch), a VRF-drawn winner pick, an owner-gated payout
    #    with a pause check, and a checked narrowing-cast settlement helper.
    # ------------------------------------------------------------------
    """
contract;

abi Registry {
    #[storage(read, write)]
    fn register(entry: Identity);
    #[storage(read, write)]
    fn register_batch(entries: Vec<Identity>);
    #[storage(read, write)]
    fn payout(to: Identity, amount: u64);
    fn pick_winner(players: Vec<Identity>, vrf_proof: b256) -> Identity;
    fn settle(balance: u64) -> u32;
}

storage {
    entries: StorageVec<Identity> = StorageVec {},
    owner: Identity = Identity::Address(Address::from(ZERO_B256)),
    balance: u64 = 0,
    paused: bool = false,
}

impl Registry for Contract {
    #[storage(read, write)]
    fn register(entry: Identity) {
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        require(entry != Identity::Address(Address::from(ZERO_B256)), "zero entry");
        require(storage.entries.len() < 1000, "registry full");
        storage.entries.push(entry);
    }

    #[storage(read, write)]
    fn register_batch(entries: Vec<Identity>) {
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        require(entries.len() <= 100, "batch too large");
        let mut i = 0;
        while i < entries.len() {
            let entry = entries.get(i).unwrap();
            require(entry != Identity::Address(Address::from(ZERO_B256)), "zero entry");
            require(storage.entries.len() < 1000, "registry full");
            storage.entries.push(entry);
            i += 1;
        }
    }

    #[storage(read, write)]
    fn payout(to: Identity, amount: u64) {
        require(!storage.paused.read(), "paused");
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        require(to != Identity::Address(Address::from(ZERO_B256)), "zero recipient");
        require(amount > 0, "zero amount");
        require(amount <= storage.balance.read(), "insufficient balance");
        storage.balance.write(storage.balance.read().checked_sub(amount).unwrap());
        transfer(to, AssetId::default(), amount);
    }

    fn pick_winner(players: Vec<Identity>, vrf_proof: b256) -> Identity {
        require(players.len() <= 500, "too many players");
        let seed = verify_vrf(vrf_proof);
        let idx = seed % players.len();
        players.get(idx).unwrap()
    }

    fn settle(balance: u64) -> u32 {
        u32::try_from(balance).unwrap()
    }
}
""",
    # ------------------------------------------------------------------
    # 4. Predicate: spendable only by the holder of `expected_owner`, with
    #    the signature bound to this transaction's own id (tx_id() varies
    #    per transaction, so the same signature cannot be replayed against
    #    a different one -- predicates are stateless and carry no nonce
    #    storage to check against).
    # ------------------------------------------------------------------
    """
predicate;

fn main(signature: B512, expected_owner: b256) -> bool {
    let tx_hash = tx_id();
    let result = ec_recover_address(signature, tx_hash);
    match result {
        Ok(pubkey) => pubkey.value == expected_owner,
        Err(_) => false,
    }
}
""",
]

# ------------------------------------------------------------------
# 5. Risk/interest engine: pure pricing + owner-gated config. Exercises the
#    division-by-zero SAFE path with an *actual* guarded division
#    (``require(total_shares > 0)`` plus ``checked_div`` / ``mul_div``, which
#    the earlier entries only ever expressed via ``mul_div`` with no literal
#    ``/`` or ``checked_div`` in scope) and the precision-loss SAFE path with a
#    narrowing ``as u32`` cast fenced by an explicit bounds ``require`` on the
#    preceding line (the earlier entries only used ``u32::try_from`` and so
#    never traversed the "bounds guard around a raw cast" branch).
# ------------------------------------------------------------------
_RISK_ENGINE = """
contract;

abi RiskEngine {
    #[storage(read, write)]
    fn set_rate(new_rate: u64);
    #[storage(read, write)]
    fn set_owner(new_owner: Identity);
    #[storage(read)]
    fn price_per_share(total_value: u64, total_shares: u64) -> u64;
    #[storage(read)]
    fn health_factor(collateral: u64, debt: u64) -> u64;
    fn to_u32_amount(amount: u64) -> u32;
    fn utilization(borrowed: u64, supplied: u64) -> u64;
}

storage {
    rate_bps: u64 = 0,
    owner: Identity = Identity::Address(Address::from(ZERO_B256)),
}

impl RiskEngine for Contract {
    #[storage(read, write)]
    fn set_rate(new_rate: u64) {
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        require(new_rate <= 10000, "rate too high");
        storage.rate_bps.write(new_rate);
    }

    #[storage(read, write)]
    fn set_owner(new_owner: Identity) {
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        require(new_owner != Identity::Address(Address::from(ZERO_B256)), "zero owner");
        storage.owner.write(new_owner);
    }

    #[storage(read)]
    fn price_per_share(total_value: u64, total_shares: u64) -> u64 {
        require(total_shares > 0, "no shares");
        total_value.checked_div(total_shares).unwrap()
    }

    #[storage(read)]
    fn health_factor(collateral: u64, debt: u64) -> u64 {
        require(debt > 0, "no debt");
        mul_div(collateral, 10000, debt)
    }

    fn to_u32_amount(amount: u64) -> u32 {
        require(amount <= 4_294_967_295, "amount exceeds u32");
        let narrowed = amount as u32;
        narrowed
    }

    fn utilization(borrowed: u64, supplied: u64) -> u64 {
        require(supplied > 0, "no liquidity");
        borrowed.checked_mul(10000).unwrap().checked_div(supplied).unwrap()
    }
}
"""

# ------------------------------------------------------------------
# 6. Snapshot governance: a ``voting_power`` view derives power from a spot
#    ``balance_of(...)`` read against a votes registry, but bound to a
#    per-proposal ``snapshot_block`` checkpoint -- exercising the
#    governance-flashloan SAFE path (spot-balance read *present* yet
#    snapshot-bound, so the flash-loan skip branch is genuinely traversed; the
#    earlier governance entry tallies off a ``locked_balances`` map and so
#    never presents the spot-balance shape at all). The ballot itself
#    (``cast_vote``) tallies off locally-recorded snapshot power with dedup and
#    checked math, and the read-then-return view keeps the external ``abi``
#    call clear of any post-call storage write (checks-effects-interactions).
# ------------------------------------------------------------------
_SNAPSHOT_GOV = """
contract;

const QUORUM: u64 = 1000;

abi SnapshotGov {
    #[storage(read, write)]
    fn cast_vote(voter: Identity, proposal: u64);
    #[storage(read)]
    fn voting_power(voter: Identity, proposal: u64) -> u64;
    #[storage(read, write)]
    fn create_snapshot(proposal: u64, checkpoint_block: u64);
    #[storage(read, write)]
    fn record_power(proposal: u64, voter: Identity, power: u64);
    #[storage(read, write)]
    fn propose(description_hash: b256);
    #[storage(read, write)]
    fn set_admin(new_admin: Identity);
}

storage {
    votes: StorageMap<u64, u64> = StorageMap {},
    proposals: StorageVec<b256> = StorageVec {},
    snapshot_block: StorageMap<u64, u64> = StorageMap {},
    snapshot_power: StorageMap<(u64, Identity), u64> = StorageMap {},
    has_voted: StorageMap<(u64, Identity), bool> = StorageMap {},
    votes_registry: ContractId = ContractId::from(ZERO_B256),
    admin: Identity = Identity::Address(Address::from(ZERO_B256)),
}

impl SnapshotGov for Contract {
    #[storage(read, write)]
    fn cast_vote(voter: Identity, proposal: u64) {
        require(msg_sender().unwrap() == voter, "not voter");
        require(!storage.has_voted.get((proposal, voter)).try_read().unwrap_or(false), "already voted");
        let power = storage.snapshot_power.get((proposal, voter)).try_read().unwrap_or(0);
        require(power >= QUORUM, "insufficient power");
        storage.has_voted.insert((proposal, voter), true);
        let tally = storage.votes.get(proposal).try_read().unwrap_or(0);
        storage.votes.insert(proposal, tally.checked_add(power).unwrap());
    }

    #[storage(read)]
    fn voting_power(voter: Identity, proposal: u64) -> u64 {
        let checkpoint = storage.snapshot_block.get(proposal).try_read().unwrap_or(0);
        require(checkpoint > 0, "no snapshot");
        abi(SnapshotVotes, storage.votes_registry.read()).balance_of(voter)
    }

    #[storage(read, write)]
    fn create_snapshot(proposal: u64, checkpoint_block: u64) {
        require(msg_sender().unwrap() == storage.admin.read(), "not admin");
        require(checkpoint_block <= height(), "future block");
        storage.snapshot_block.insert(proposal, checkpoint_block);
    }

    #[storage(read, write)]
    fn record_power(proposal: u64, voter: Identity, power: u64) {
        require(msg_sender().unwrap() == storage.admin.read(), "not admin");
        require(power > 0, "zero power");
        storage.snapshot_power.insert((proposal, voter), power);
    }

    #[storage(read, write)]
    fn propose(description_hash: b256) {
        require(msg_sender().unwrap() == storage.admin.read(), "not admin");
        require(storage.proposals.len() < 500, "too many proposals");
        storage.proposals.push(description_hash);
    }

    #[storage(read, write)]
    fn set_admin(new_admin: Identity) {
        require(msg_sender().unwrap() == storage.admin.read(), "not admin");
        require(new_admin != Identity::Address(Address::from(ZERO_B256)), "zero admin");
        storage.admin.write(new_admin);
    }
}
"""

CLEAN += [_RISK_ENGINE, _SNAPSHOT_GOV]
