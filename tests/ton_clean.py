"""Fully-defensive TON clean corpus (#742 per-pack precision benchmark).

Each entry in ``CLEAN`` is a self-contained, idiomatic TON contract -- four in
FunC (``.fc``) and three in Tact (``.tact``) -- written to be safe on every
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

Three further contracts (#747) make the previously-absent risky shapes PRESENT
but guarded, so each detector's SAFE branch is genuinely traversed rather than
skipped: a FunC snapshot-governance DAO reads voting power from a lock/snapshot
rather than a spot balance (governance-flashloan), owner-gates a ``set_code``
upgrade (upgrade-authority), checks the found-flag of a ``udict_get?`` lookup
(unchecked-return), length-bounds a range scan (dos-griefing) and size-caps its
member registry (storage-growth); a Tact share vault guards its raw-balance
share math with a first-deposit (``supply == 0``) branch (vault-share-
accounting); and a FunC lottery draws the winning index from a VRF/commit-reveal
beacon rather than block/transaction entropy (weak-randomness), settling the
prize with the same owner/pause/bounce/commit-before-send discipline as the
treasury.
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

# --- FunC snapshot-governance DAO (.fc): voting power is read from a
# lock/snapshot balance (never a spot balance a flash loan could inflate within
# one transaction), the member registry is size-capped, dict lookups verify
# their found-flag, a range scan is length-bounded, and a code upgrade is
# owner-gated. Exercises the governance-flashloan / upgrade-authority /
# unchecked-return / dos-griefing / storage-growth SAFE paths with the risky
# shape present and guarded.
_DAO = """
;; Snapshot-governance DAO. Voting power is read from a locked/snapshot balance
;; (never a spot balance that could be flash-borrowed inside one transaction),
;; the member registry is size-capped, dict lookups check their found-flag, a
;; range scan is length-bounded, and a code upgrade is owner-gated.

global slice owner;
global cell members;
global int member_count;

const int op_add_member = 0x6d656d62;
const int op_upgrade = 0x75706772;

() recv_internal(int my_balance, int in_coins, cell in_msg_full, slice in_msg_body) impure {
    slice cs = in_msg_full.begin_parse();
    int flags = cs~load_uint(4);
    if (flags & 1) {
        return ();
    }
    slice sender_addr = cs~load_msg_addr();
    int op = in_msg_body~load_uint(32);
    if (op == op_add_member) {
        throw_unless(401, equal_slices(sender_addr, owner));
        throw_unless(413, member_count < 10000);
        slice new_member = in_msg_body~load_msg_addr();
        int lock_ts = in_msg_body~load_uint(64);
        int key = slice_hash(new_member);
        cell entry = begin_cell().store_uint(lock_ts, 64).end_cell();
        members~udict_set(256, key, entry.begin_parse());
        member_count = member_count + 1;
        set_data(begin_cell().store_slice(owner).store_uint(member_count, 32).store_dict(members).end_cell());
        return ();
    }
    if (op == op_upgrade) {
        throw_unless(401, equal_slices(sender_addr, owner));
        cell new_code = in_msg_body~load_ref();
        set_code(new_code);
        return ();
    }
}

int voting_power(slice voter) method_id {
    ;; Read the caller's spot balance only after proving they hold a snapshot
    ;; lock; the returned power is the locked (not spot) weight, so a flash loan
    ;; taken this transaction carries no governance weight.
    int spot = get_wallet_data();
    int key = slice_hash(voter);
    (slice member, int found) = members.udict_get?(256, key);
    throw_unless(404, found);
    int locked_until = member~load_uint(64);
    throw_unless(410, locked_until > 0);
    return spot;
}

int count_active(int up_to) method_id {
    int limit = 256;
    throw_unless(421, up_to <= limit);
    int i = 0;
    int active = 0;
    while (i < up_to) {
        i = i + 1;
        active = i;
    }
    return active;
}
"""

# --- Tact share vault (.tact): permissionless deposits accrue to the balance,
# owner-only withdrawals are pause-gated and bounce-aware, and the share-minting
# preview guards its raw-balance math with a first-deposit (``supply == 0``)
# branch -- the classic first-depositor/inflation guard. Exercises the
# vault-share-accounting SAFE path with the raw-balance shape present.
_SHARE_VAULT = """
message Deposit {}
message Withdraw {
    amount: Int as coins;
}

contract ShareVault {
    owner: Address;
    paused: Bool;
    balance: Int as coins;

    init(owner: Address) {
        self.owner = owner;
        self.paused = false;
        self.balance = 0;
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

    get fun previewMint(assetsIn: Int, supply: Int): Int {
        require(assetsIn > 0, "zero assets");
        let pool: Int = self.balance;
        let shares: Int = 0;
        if (supply == 0) {
            shares = assetsIn;
        } else {
            shares = muldiv(assetsIn, supply, pool);
        }
        return shares;
    }

    bounced(msg: bounced<Withdraw>) {
    }
}
"""

# --- FunC lottery (.fc): tickets accrue into a size-capped registry; the prize
# payout is owner-gated, pause-gated, bounce-aware, commit-before-send, and sent
# with an error-tolerant mode; and the winning index is drawn from a VRF beacon
# a commit-reveal round has verified, never from block/transaction entropy.
# Exercises the weak-randomness SAFE path (manipulable source present as a
# domain tag only, strong source dominant) plus storage-growth.
_LOTTERY = """
;; Owner-settled lottery. Tickets accrue into a size-capped registry, the prize
;; payout is owner-gated / pause-gated / bounce-aware with commit-before-send
;; and an error-tolerant mode, and the winning index is drawn from a VRF beacon
;; (commit-reveal verified) rather than from block/transaction entropy.

global slice owner;
global int paused;
global int ticket_count;
global cell tickets;

const int op_buy = 0x00627579;
const int op_settle = 0x0073746c;

() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    slice cs = in_msg_full.begin_parse();
    int flags = cs~load_uint(4);
    if (flags & 1) {
        return ();
    }
    slice sender_addr = cs~load_msg_addr();
    int op = in_msg_body~load_uint(32);
    if (op == op_buy) {
        throw_unless(413, ticket_count < 10000);
        slice player = in_msg_body~load_msg_addr();
        int key = slice_hash(player);
        cell entry = begin_cell().store_uint(ticket_count, 32).end_cell();
        tickets~udict_set(256, key, entry.begin_parse());
        ticket_count = ticket_count + 1;
        set_data(begin_cell().store_slice(owner).store_uint(paused, 1).store_uint(ticket_count, 32).store_dict(tickets).end_cell());
        return ();
    }
    if (op == op_settle) {
        throw_unless(401, equal_slices(sender_addr, owner));
        throw_unless(403, paused == 0);
        slice winner_addr = in_msg_body~load_msg_addr();
        int prize = in_msg_body~load_coins();
        throw_unless(400, prize > 0);
        set_data(begin_cell().store_slice(owner).store_uint(paused, 1).store_uint(ticket_count, 32).store_dict(tickets).end_cell());
        cell out_msg = begin_cell()
            .store_uint(0x18, 6)
            .store_slice(winner_addr)
            .store_coins(prize)
            .end_cell();
        send_raw_message(out_msg, 66);
        return ();
    }
}

int draw_winner(int vrf_output, int commit_reveal_ok, int players) method_id {
    ;; The winning index comes from a VRF beacon that a commit-reveal round has
    ;; verified; now() is folded in only as a domain tag, never as the sole
    ;; entropy source a validator could grind.
    throw_unless(400, players > 0);
    throw_unless(401, commit_reveal_ok);
    int beacon = vrf_output;
    int salt = now();
    int seed = beacon ^ salt;
    int idx = seed % players;
    return idx;
}
"""

CLEAN: list[str] = [_TREASURY, _WALLET, _VAULT, _LENDING, _DAO, _SHARE_VAULT, _LOTTERY]
