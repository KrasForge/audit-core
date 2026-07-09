"""Golden good/bad TON fixtures, one pair per TON detector.

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
program (which the detector must flag) and a ``good`` program (which it must
leave quiet), plus the ``file`` name to load it as (its extension selects the
FunC vs. Tact parser: ``.fc`` for FunC, ``.tact`` for Tact). These are the
golden corpus behind ``test_ton_fixtures.py``, which parametrizes over the
live detector registry so every detector is proven to have both a failing and
a passing fixture.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "access-control": {
        "file": "main.fc",
        "bad": """
() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    int op = in_msg_body~load_uint(32);
    int amount = in_msg_body~load_coins();
    save_data(amount);
}
""",
        "good": """
() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    slice cs = in_msg_full.begin_parse();
    cs~load_uint(4);
    slice sender_addr = cs~load_msg_addr();
    slice owner = get_owner();
    throw_unless(401, equal_slices(sender_addr, owner));
    int amount = in_msg_body~load_coins();
    save_data(amount);
}
""",
    },
    "input-validation": {
        "file": "main.fc",
        "bad": """
() withdraw(int amount) impure {
    save_data(amount);
}
""",
        "good": """
() withdraw(int amount) impure {
    throw_unless(400, amount > 0);
    save_data(amount);
}
""",
    },
    "oracle-validation": {
        "file": "main.fc",
        "bad": """
int check_price(int oracle_addr) {
    int price = get_price(oracle_addr);
    return price;
}
""",
        "good": """
int check_price(int oracle_addr) {
    int price = get_price(oracle_addr);
    int updated_at = get_price_timestamp(oracle_addr);
    throw_unless(500, updated_at + 300 > now());
    return price;
}
""",
    },
    "signature-safety": {
        "file": "main.fc",
        "bad": """
int claim(slice sig, int hash, int pubkey) {
    int ok = check_signature(hash, sig, pubkey);
    return ok;
}
""",
        "good": """
int claim(slice sig, int hash, int pubkey, int nonce) {
    throw_unless(600, nonce == get_data().begin_parse().preload_uint(32));
    int ok = check_signature(hash, sig, pubkey);
    return ok;
}
""",
    },
    "upgrade-authority": {
        "file": "main.fc",
        "bad": """
() upgrade_to(cell new_code) impure {
    set_code(new_code);
}
""",
        "good": """
() upgrade_to(cell new_code) impure {
    slice owner = get_owner();
    throw_unless(401, equal_slices(my_address(), owner));
    set_code(new_code);
}
""",
    },
    "token-compatibility": {
        "file": "main.tact",
        "bad": """
contract Pricer {
    fun normalize(amount: Int): Int {
        return amount * 1000000000;
    }
}
""",
        "good": """
contract Pricer {
    fun normalize(amount: Int): Int {
        let scale: Int = get_wallet_data();
        return amount * scale;
    }
}
""",
    },
    "unchecked-arithmetic": {
        "file": "main.fc",
        "bad": """
() debit(int amount) impure {
    int balance = get_balance();
    int remaining = balance - amount;
    save_data(remaining);
}
""",
        "good": """
() debit(int amount) impure {
    int balance = get_balance();
    int remaining = muldiv(balance, 1, 1);
    save_data(remaining);
}
""",
    },
    "dos-griefing": {
        "file": "main.fc",
        "bad": """
() batch(int count) impure {
    int i = 0;
    while (i < count) {
        i += 1;
    }
}
""",
        "good": """
() batch(int count) impure {
    int limit = 100;
    throw_unless(500, count <= limit);
    int i = 0;
    while (i < count) {
        i += 1;
    }
}
""",
    },
    "mev-ordering": {
        "file": "main.fc",
        "bad": """
int swap_exact(int amount_in) {
    int out = amount_in * 997 / 1000;
    return out;
}
""",
        "good": """
int swap_exact(int amount_in, int min_out) {
    int out = amount_in * 997 / 1000;
    throw_unless(600, out >= min_out);
    return out;
}
""",
    },
    "governance-flashloan": {
        "file": "main.fc",
        "bad": """
() cast_vote(int proposal_id) impure {
    int power = get_wallet_data();
    save_data(power);
}
""",
        "good": """
() cast_vote(int proposal_id, int block_height) impure {
    int power = get_wallet_data();
    int locked = block_height;
    throw_unless(600, locked > 0);
    save_data(power);
}
""",
    },
    "native-value-accounting": {
        "file": "main.tact",
        "bad": """
contract Vault {
    balance: Int as coins;

    receive(msg: Slice) {
        self.balance += context().value;
    }
}
""",
        "good": """
contract Vault {
    balance: Int as coins;

    receive(msg: Slice) {
        self.balance += context().value;
    }

    receive("withdraw") {
        send(SendParameters{to: sender(), value: self.balance, mode: 0});
        self.balance = 0;
    }
}
""",
    },
    "rounding-direction": {
        "file": "main.fc",
        "bad": """
int preview_redeem(int shares, int total_assets, int total_shares) {
    return shares * total_assets / total_shares;
}
""",
        "good": """
int preview_redeem(int shares, int total_assets, int total_shares) {
    return muldivr(shares, total_assets, total_shares);
}
""",
    },
    "vault-share-accounting": {
        "file": "main.fc",
        "bad": """
int deposit(int amount) {
    int bal = get_wallet_data();
    int shares = amount * 1000 / bal;
    return shares;
}
""",
        "good": """
int deposit(int amount) {
    int bal = get_wallet_data();
    int shares = 0;
    if (bal == 0) {
        shares = amount;
    } else {
        shares = amount * 1000 / bal;
    }
    return shares;
}
""",
    },
    "emergency-pause": {
        "file": "main.tact",
        "bad": """
contract Vault {
    balance: Int as coins;

    receive("withdraw") {
        self.reply(self.balance);
        self.balance = 0;
    }
}
""",
        "good": """
contract Vault {
    balance: Int as coins;
    paused: Bool;

    receive("withdraw") {
        require(!self.paused, "paused");
        self.reply(self.balance);
        self.balance = 0;
    }
}
""",
    },
    "reentrancy": {
        "file": "main.tact",
        "bad": """
contract Vault {
    balance: Int as coins;

    receive("withdraw") {
        send(SendParameters{to: sender(), value: self.balance, mode: 0});
        self.balance = 0;
    }
}
""",
        "good": """
contract Vault {
    balance: Int as coins;

    receive("withdraw") {
        self.balance = 0;
        send(SendParameters{to: sender(), value: self.balance, mode: 0});
    }
}
""",
    },
    "missing-bounce-handling": {
        "file": "main.tact",
        "bad": """
contract Vault {
    balance: Int as coins;

    receive("withdraw") {
        send(SendParameters{to: sender(), value: self.balance, mode: 0});
        self.balance = 0;
    }
}
""",
        "good": """
contract Vault {
    balance: Int as coins;

    receive("withdraw") {
        send(SendParameters{to: sender(), value: self.balance, mode: 0});
        self.balance = 0;
    }

    bounced(msg: bounced<Slice>) {
        self.balance += 0;
    }
}
""",
    },
    "unchecked-sender": {
        "file": "main.fc",
        "bad": """
() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    int op = in_msg_body~load_uint(32);
    int amount = in_msg_body~load_coins();
    save_data(amount);
}
""",
        "good": """
() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    slice cs = in_msg_full.begin_parse();
    cs~load_uint(4);
    slice sender_address = cs~load_msg_addr();
    slice owner = get_owner();
    throw_unless(401, equal_slices(sender_address, owner));
    int amount = in_msg_body~load_coins();
    save_data(amount);
}
""",
    },
    "improper-message-mode": {
        "file": "main.fc",
        "bad": """
() notify(slice to, int amount) impure {
    cell msg = begin_cell().store_slice(to).store_coins(amount).end_cell();
    send_raw_message(msg, 64);
}
""",
        "good": """
() notify(slice to, int amount) impure {
    cell msg = begin_cell().store_slice(to).store_coins(amount).end_cell();
    send_raw_message(msg, 66);
}
""",
    },
    "replay-seqno": {
        "file": "main.fc",
        "bad": """
() recv_external(slice in_msg) impure {
    var signature = in_msg~load_bits(512);
    accept_message();
}
""",
        "good": """
() recv_external(slice in_msg) impure {
    var signature = in_msg~load_bits(512);
    var cs = in_msg;
    int seqno = cs~load_uint(32);
    throw_unless(33, seqno == get_data().begin_parse().preload_uint(32));
    accept_message();
}
""",
    },
    "weak-randomness": {
        "file": "main.fc",
        "bad": """
int pick_winner(int players_count) {
    int seed = now();
    int idx = seed % players_count;
    return idx;
}
""",
        "good": """
int pick_winner(int players_count, int vrf_proof) {
    int seed = verify_vrf(vrf_proof);
    int idx = seed % players_count;
    return idx;
}
""",
    },
    "precision-loss": {
        "file": "main.fc",
        "bad": """
() save_amount(int amount) impure {
    builder b = begin_cell();
    b~store_uint(amount, 32);
}
""",
        "good": """
() save_amount(int amount) impure {
    builder b = begin_cell();
    b~store_coins(amount);
}
""",
    },
    "storage-growth": {
        "file": "main.tact",
        "bad": """
contract Registry {
    entries: map<Int, Int>;

    receive("register") {
        self.entries.set(1, 1);
    }
}
""",
        "good": """
contract Registry {
    entries: map<Int, Int>;
    count: Int;

    receive("register") {
        require(self.count < 1000, "registry full");
        self.entries.set(1, 1);
        self.count += 1;
    }
}
""",
    },
    "division-by-zero": {
        "file": "main.fc",
        "bad": """
int price_per_share(int total_value, int total_shares) {
    return total_value / total_shares;
}
""",
        "good": """
int price_per_share(int total_value, int total_shares) {
    throw_unless(500, total_shares > 0);
    return total_value / total_shares;
}
""",
    },
    "unchecked-return": {
        "file": "main.fc",
        "bad": """
(int, int) balances_get(cell balances, int key) {
    (int amount, int found) = balances.udict_get?(256, key);
    return (amount, 1);
}
""",
        "good": """
(int, int) balances_get(cell balances, int key) {
    (int amount, int found) = balances.udict_get?(256, key);
    throw_unless(404, found);
    return (amount, 1);
}
""",
    },
}
