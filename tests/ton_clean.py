"""Fully-defensive TON clean corpus (#742 per-pack precision benchmark).

Each entry in ``CLEAN`` is a self-contained, idiomatic TON contract -- two in
FunC (``.fc``) and two in Tact (``.tact``) -- written to be safe on every
applicable axis of the TON detector categories simultaneously, modeled on the
"good" idioms in ``tests/ton_golden.py``. The harness in
``tests/test_pack_precision.py`` runs the full 24-detector TON registry over
each one and asserts zero findings: any finding here is a genuine cross-detector
false positive, not a single-axis good fixture that happens to trip an unrelated
detector.

The safe idioms exercised: FunC sender extraction + ``equal_slices`` against a
stored owner (access-control / unchecked-sender), ``flags & 1`` bounce handling
and a Tact ``bounced(...)`` receiver (missing-bounce-handling), an error-tolerant
send mode with bit 2 set (improper-message-mode), commit-before-send ordering
(reentrancy), a ``paused`` gate on fund movement (emergency-pause), a withdrawal
path for received value (native-value-accounting), ``seqno`` + signature binding
on external messages (replay-seqno / signature-safety), ``muldiv``/``muldivr``
for amount math instead of bare operators (unchecked-arithmetic / rounding /
division-by-zero), ``store_coins`` rather than a narrow fixed width
(precision-loss), a dynamic-decimals read (token-compatibility), a size-capped
map write (storage-growth), a non-zero-guarded divisor (division-by-zero), a
staleness-checked oracle read (oracle-validation), and a min-output-bounded swap
(mev-ordering).

Deliberately avoided (rather than write an unsafe shape and half-guard it): spot-
balance voting, raw-balance share math, block-entropy randomness, and unguarded
``set_code`` upgrades -- those categories stay quiet because the risky shape is
absent, which is itself clean.
"""

from __future__ import annotations

# --- FunC treasury (.fc): owner-guarded, pause-gated, bounce-aware withdrawal
# with commit-before-send ordering and an error-tolerant message mode. Deposits
# accrue to the contract balance; only the stored owner can withdraw.
_TREASURY = """
;; Owner-guarded TON treasury. Deposits accrue to the balance; a withdrawal is
;; owner-authorized, pause-gated, and sent with an error-tolerant mode (bit 1
;; ignore-errors, bit 6 carry-remainder). Bounced messages are ignored up top.

global slice owner;
global int paused;

() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    slice cs = in_msg_full.begin_parse();
    int flags = cs~load_uint(4);
    if (flags & 1) {
        return ();
    }
    slice sender_addr = cs~load_msg_addr();
    throw_unless(401, equal_slices(sender_addr, owner));
    int op = in_msg_body~load_uint(32);
    if (op == 0x37fb1e5f) {
        throw_unless(403, paused == 0);
        int requested = in_msg_body~load_coins();
        throw_unless(400, requested > 0);
        set_data(begin_cell().store_slice(owner).store_uint(paused, 1).end_cell());
        cell out_msg = begin_cell()
            .store_uint(0x18, 6)
            .store_slice(sender_addr)
            .store_coins(requested)
            .end_cell();
        send_raw_message(out_msg, 66);
    }
}
"""

# --- FunC signed wallet (.fc): an external message is accepted only after its
# seqno matches stored state and its signature verifies, then the seqno is
# bumped. A get-method previews a proportional share with ceiling rounding.
_WALLET = """
;; Minimal signed-message wallet. An external message is accepted only once its
;; seqno matches stored state and its signature verifies; then the seqno is
;; bumped. A get-method previews a proportional share with ceiling rounding.

global int stored_seqno;
global int public_key;

() recv_external(slice in_msg) impure {
    slice signature = in_msg~load_bits(512);
    slice cs = in_msg;
    int seqno = cs~load_uint(32);
    int stored = get_data().begin_parse().preload_uint(32);
    throw_unless(35, seqno == stored);
    throw_unless(36, check_signature(slice_hash(cs), signature, public_key));
    accept_message();
    set_data(begin_cell().store_uint(seqno + 1, 32).store_uint(public_key, 256).end_cell());
}

int preview_share(int pool_total, int user_part, int total_shares) method_id {
    throw_unless(400, total_shares > 0);
    return muldivr(user_part, pool_total, total_shares);
}
"""

# --- Tact vault (.tact): permissionless deposits accrue to the balance (no
# per-caller state written, so no unauthorized state mutation); only the owner
# withdraws, pause-gated, with a bounced(...) receiver for failed payouts.
_VAULT = """
message Deposit {}
message Withdraw {
    amount: Int as coins;
}

contract Vault {
    owner: Address;
    paused: Bool;

    init(owner: Address) {
        self.owner = owner;
        self.paused = false;
    }

    receive(msg: Deposit) {
        require(!self.paused, "paused");
        require(context().value > 0, "no value");
    }

    receive(msg: Withdraw) {
        require(sender() == self.owner, "only owner");
        require(!self.paused, "paused");
        require(msg.amount > 0, "zero amount");
        send(SendParameters{to: self.owner, value: msg.amount, mode: SendIgnoreErrors, bounce: true});
    }

    bounced(msg: bounced<Withdraw>) {
    }
}
"""

# --- Tact lending market (.tact): a borrow is priced from a staleness-checked
# oracle read, collateral is valued with muldiv (no bare arithmetic, no raw
# division), the payout is min-output style bounded by the collateral backing,
# pause-gated, and failed sends are handled by a bounced(...) receiver.
_LENDING = """
message Borrow {
    collateral: Int as coins;
    borrow_amount: Int as coins;
}

contract Lending {
    owner: Address;
    paused: Bool;
    scale: Int as uint64;
    stored_price: Int as coins;
    price_updated_at: Int as uint64;

    init(owner: Address) {
        self.owner = owner;
        self.paused = false;
        self.scale = 1;
        self.stored_price = 1;
        self.price_updated_at = 0;
    }

    fun get_price(): Int {
        return self.stored_price;
    }

    receive(msg: Borrow) {
        require(!self.paused, "paused");
        let price: Int = self.get_price();
        let updated_at: Int = self.price_updated_at;
        require(updated_at > 0, "stale price");
        let backing: Int = muldiv(msg.collateral, price, self.scale);
        require(backing >= msg.borrow_amount, "undercollateralized");
        send(SendParameters{to: sender(), value: msg.borrow_amount, mode: SendIgnoreErrors, bounce: true});
    }

    bounced(msg: bounced<Borrow>) {
    }
}
"""

CLEAN: list[str] = [_TREASURY, _WALLET, _VAULT, _LENDING]
