"""Golden good/bad Sway fixtures, one pair per Sway detector.

Each entry is keyed by the detector's taxonomy category and holds a ``bad``
program (which the detector must flag) and a ``good`` program (which it must
leave quiet). These are the golden corpus behind ``test_sway_fixtures.py``,
which parametrizes over the live detector registry so every detector is proven
to have both a failing and a passing fixture.
"""

from __future__ import annotations

GOLDEN: dict[str, dict[str, str]] = {
    "access-control": {
        "bad": """
contract;

abi Vault {
    #[storage(write)]
    fn withdraw(to: Identity, amount: u64);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Vault for Contract {
    #[storage(write)]
    fn withdraw(to: Identity, amount: u64) {
        storage.balances.insert(to, amount);
    }
}
""",
        "good": """
contract;

abi Vault {
    #[storage(read, write)]
    fn withdraw(to: Identity, amount: u64);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
    owner: Identity = Identity::Address(Address::from(ZERO_B256)),
}

impl Vault for Contract {
    #[storage(read, write)]
    fn withdraw(to: Identity, amount: u64) {
        let sender = msg_sender().unwrap();
        require(sender == storage.owner.read(), "not owner");
        storage.balances.insert(to, amount);
    }
}
""",
    },
    "input-validation": {
        "bad": """
contract;

abi Bank {
    #[storage(read, write)]
    fn deposit(to: Identity, amount: u64);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Bank for Contract {
    #[storage(read, write)]
    fn deposit(to: Identity, amount: u64) {
        let bal = storage.balances.get(to).try_read().unwrap_or(0);
        storage.balances.insert(to, bal + amount);
    }
}
""",
        "good": """
contract;

abi Bank {
    #[storage(read, write)]
    fn deposit(to: Identity, amount: u64);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Bank for Contract {
    #[storage(read, write)]
    fn deposit(to: Identity, amount: u64) {
        require(amount > 0, "zero amount");
        let bal = storage.balances.get(to).try_read().unwrap_or(0);
        storage.balances.insert(to, bal + amount);
    }
}
""",
    },
    "oracle-validation": {
        "bad": """
contract;

abi Lender {
    fn liquidate(oracle: ContractId) -> u64;
}

impl Lender for Contract {
    fn liquidate(oracle: ContractId) -> u64 {
        let data = abi(OracleAbi, oracle).get_price();
        data * 2
    }
}
""",
        "good": """
contract;

abi Lender {
    fn liquidate(oracle: ContractId) -> u64;
}

impl Lender for Contract {
    fn liquidate(oracle: ContractId) -> u64 {
        let data = abi(OracleAbi, oracle).get_price();
        require(data.timestamp + 300 > height(), "stale price");
        data.price * 2
    }
}
""",
    },
    "signature-safety": {
        "bad": """
contract;

abi Claimer {
    #[storage(write)]
    fn claim(msg_hash: b256, signature: B512, signer: b256);
}

storage {
    claimed: StorageMap<b256, bool> = StorageMap {},
}

impl Claimer for Contract {
    #[storage(write)]
    fn claim(msg_hash: b256, signature: B512, signer: b256) {
        let recovered = ec_recover_address(signature, msg_hash).unwrap();
        require(recovered.value == signer, "bad sig");
        storage.claimed.insert(signer, true);
    }
}
""",
        "good": """
contract;

abi Claimer {
    #[storage(read, write)]
    fn claim(msg_hash: b256, signature: B512, signer: b256, nonce: u64);
}

storage {
    claimed: StorageMap<b256, bool> = StorageMap {},
    used_nonces: StorageMap<u64, bool> = StorageMap {},
}

impl Claimer for Contract {
    #[storage(read, write)]
    fn claim(msg_hash: b256, signature: B512, signer: b256, nonce: u64) {
        let recovered = ec_recover_address(signature, msg_hash).unwrap();
        require(recovered.value == signer, "bad sig");
        require(!storage.used_nonces.get(nonce).try_read().unwrap_or(false), "replay");
        storage.used_nonces.insert(nonce, true);
        storage.claimed.insert(signer, true);
    }
}
""",
    },
    "upgrade-authority": {
        "bad": """
contract;

abi Proxy {
    #[storage(write)]
    fn upgrade_to(new_target: ContractId);
}

storage {
    target: ContractId = ContractId::from(ZERO_B256),
}

impl Proxy for Contract {
    #[storage(write)]
    fn upgrade_to(new_target: ContractId) {
        storage.target.write(new_target);
    }
}
""",
        "good": """
contract;

abi Proxy {
    #[storage(read, write)]
    fn upgrade_to(new_target: ContractId);
}

storage {
    target: ContractId = ContractId::from(ZERO_B256),
    admin: Identity = Identity::Address(Address::from(ZERO_B256)),
}

impl Proxy for Contract {
    #[storage(read, write)]
    fn upgrade_to(new_target: ContractId) {
        require(msg_sender().unwrap() == storage.admin.read(), "not admin");
        storage.target.write(new_target);
    }
}
""",
    },
    "token-compatibility": {
        "bad": """
contract;

abi Pricer {
    fn normalize(amount: u64) -> u64;
}

impl Pricer for Contract {
    fn normalize(amount: u64) -> u64 {
        amount * 1_000_000_000
    }
}
""",
        "good": """
contract;

abi Pricer {
    fn normalize(token: ContractId, amount: u64) -> u64;
}

impl Pricer for Contract {
    fn normalize(token: ContractId, amount: u64) -> u64 {
        let d = abi(SRC20, token).decimals();
        amount * 10u64.pow(d)
    }
}
""",
    },
    "unchecked-arithmetic": {
        "bad": """
contract;

abi Vault {
    #[storage(read, write)]
    fn debit(amount: u64) -> u64;
}

storage {
    balance: u64 = 0,
}

impl Vault for Contract {
    #[storage(read, write)]
    fn debit(amount: u64) -> u64 {
        let bal = storage.balance.read();
        let remaining = bal - amount;
        storage.balance.write(remaining);
        remaining
    }
}
""",
        "good": """
contract;

abi Vault {
    #[storage(read, write)]
    fn debit(amount: u64) -> u64;
}

storage {
    balance: u64 = 0,
}

impl Vault for Contract {
    #[storage(read, write)]
    fn debit(amount: u64) -> u64 {
        let bal = storage.balance.read();
        let remaining = bal.checked_sub(amount).unwrap();
        storage.balance.write(remaining);
        remaining
    }
}
""",
    },
    "dos-griefing": {
        "bad": """
contract;

abi Airdrop {
    #[storage(write)]
    fn batch(recipients: Vec<Identity>);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Airdrop for Contract {
    #[storage(write)]
    fn batch(recipients: Vec<Identity>) {
        let mut i = 0;
        while i < recipients.len() {
            storage.balances.insert(recipients.get(i).unwrap(), 0);
            i += 1;
        }
    }
}
""",
        "good": """
contract;

abi Airdrop {
    #[storage(write)]
    fn batch(recipients: Vec<Identity>);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Airdrop for Contract {
    #[storage(write)]
    fn batch(recipients: Vec<Identity>) {
        require(recipients.len() <= 100, "too many recipients");
        let mut i = 0;
        while i < recipients.len() {
            storage.balances.insert(recipients.get(i).unwrap(), 0);
            i += 1;
        }
    }
}
""",
    },
    "mev-ordering": {
        "bad": """
contract;

abi Amm {
    fn swap_exact(amount_in: u64) -> u64;
}

impl Amm for Contract {
    fn swap_exact(amount_in: u64) -> u64 {
        let out = amount_in * 997 / 1000;
        out
    }
}
""",
        "good": """
contract;

abi Amm {
    fn swap_exact(amount_in: u64, min_out: u64) -> u64;
}

impl Amm for Contract {
    fn swap_exact(amount_in: u64, min_out: u64) -> u64 {
        let out = amount_in * 997 / 1000;
        require(out >= min_out, "slippage");
        out
    }
}
""",
    },
    "governance-flashloan": {
        "bad": """
contract;

abi Gov {
    #[storage(write)]
    fn cast_vote(voter: Identity, token: ContractId, proposal: u64);
}

storage {
    votes: StorageMap<u64, u64> = StorageMap {},
}

impl Gov for Contract {
    #[storage(write)]
    fn cast_vote(voter: Identity, token: ContractId, proposal: u64) {
        let power = abi(SRC20, token).balance_of(voter);
        storage.votes.insert(proposal, power);
    }
}
""",
        "good": """
contract;

abi Gov {
    #[storage(write)]
    fn cast_vote(voter: Identity, proposal: u64, block_height: u32);
}

storage {
    votes: StorageMap<u64, u64> = StorageMap {},
}

impl Gov for Contract {
    #[storage(write)]
    fn cast_vote(voter: Identity, proposal: u64, block_height: u32) {
        let power = abi(VotesAbi, voter_registry()).balance_of_at(voter, block_height);
        storage.votes.insert(proposal, power);
    }
}
""",
    },
    "native-value-accounting": {
        "bad": """
contract;

abi Vault {
    #[storage(write)]
    #[payable]
    fn deposit();
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Vault for Contract {
    #[storage(write)]
    #[payable]
    fn deposit() {
        let amount = msg_amount();
        let sender = msg_sender().unwrap();
        storage.balances.insert(sender, amount);
    }
}
""",
        "good": """
contract;

abi Vault {
    #[storage(write)]
    #[payable]
    fn deposit();
    #[storage(read, write)]
    fn withdraw(to: Identity, amount: u64);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Vault for Contract {
    #[storage(write)]
    #[payable]
    fn deposit() {
        let amount = msg_amount();
        let sender = msg_sender().unwrap();
        storage.balances.insert(sender, amount);
    }

    #[storage(read, write)]
    fn withdraw(to: Identity, amount: u64) {
        transfer(to, AssetId::default(), amount);
    }
}
""",
    },
    "rounding-direction": {
        "bad": """
contract;

abi Vault {
    fn preview_redeem(shares: u64, total_assets: u64, total_shares: u64) -> u64;
}

impl Vault for Contract {
    fn preview_redeem(shares: u64, total_assets: u64, total_shares: u64) -> u64 {
        shares * total_assets / total_shares
    }
}
""",
        "good": """
contract;

abi Vault {
    fn preview_redeem(shares: u64, total_assets: u64, total_shares: u64) -> u64;
}

impl Vault for Contract {
    fn preview_redeem(shares: u64, total_assets: u64, total_shares: u64) -> u64 {
        mul_div(shares, total_assets, total_shares)
    }
}
""",
    },
    "vault-share-accounting": {
        "bad": """
contract;

abi Vault {
    fn deposit(token: ContractId, amount: u64) -> u64;
}

impl Vault for Contract {
    fn deposit(token: ContractId, amount: u64) -> u64 {
        let bal = abi(SRC20, token).balance_of(Identity::ContractId(contract_id()));
        let shares = amount * 1000 / bal;
        shares
    }
}
""",
        "good": """
contract;

abi Vault {
    fn deposit(token: ContractId, amount: u64) -> u64;
}

impl Vault for Contract {
    fn deposit(token: ContractId, amount: u64) -> u64 {
        let bal = abi(SRC20, token).balance_of(Identity::ContractId(contract_id()));
        let shares = if bal == 0 { amount } else { amount * 1000 / bal };
        shares
    }
}
""",
    },
    "emergency-pause": {
        "bad": """
contract;

abi Vault {
    #[storage(write)]
    fn withdraw(to: Identity, amount: u64);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Vault for Contract {
    #[storage(write)]
    fn withdraw(to: Identity, amount: u64) {
        transfer(to, AssetId::default(), amount);
    }
}
""",
        "good": """
contract;

abi Vault {
    #[storage(read, write)]
    fn withdraw(to: Identity, amount: u64);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
    paused: bool = false,
}

impl Vault for Contract {
    #[storage(read, write)]
    fn withdraw(to: Identity, amount: u64) {
        require(!storage.paused.read(), "paused");
        transfer(to, AssetId::default(), amount);
    }
}
""",
    },
    "reentrancy": {
        "bad": """
contract;

abi Vault {
    #[storage(write)]
    fn withdraw(to: Identity, amount: u64);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Vault for Contract {
    #[storage(write)]
    fn withdraw(to: Identity, amount: u64) {
        transfer(to, AssetId::default(), amount);
        storage.balances.insert(to, amount);
    }
}
""",
        "good": """
contract;

abi Vault {
    #[storage(write)]
    fn withdraw(to: Identity, amount: u64);
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Vault for Contract {
    #[storage(write)]
    fn withdraw(to: Identity, amount: u64) {
        storage.balances.insert(to, amount);
        transfer(to, AssetId::default(), amount);
    }
}
""",
    },
    "missing-storage-attr": {
        "bad": """
contract;

abi Counter {
    fn increment();
}

storage {
    counter: u64 = 0,
}

impl Counter for Contract {
    fn increment() {
        storage.counter.write(storage.counter.read() + 1);
    }
}
""",
        "good": """
contract;

abi Counter {
    #[storage(read, write)]
    fn increment();
}

storage {
    counter: u64 = 0,
}

impl Counter for Contract {
    #[storage(read, write)]
    fn increment() {
        storage.counter.write(storage.counter.read() + 1);
    }
}
""",
    },
    "unchecked-msg-asset": {
        "bad": """
contract;

abi Vault {
    #[storage(write)]
    #[payable]
    fn deposit();
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Vault for Contract {
    #[storage(write)]
    #[payable]
    fn deposit() {
        let amount = msg_amount();
        let sender = msg_sender().unwrap();
        storage.balances.insert(sender, amount);
    }
}
""",
        "good": """
contract;

abi Vault {
    #[storage(write)]
    #[payable]
    fn deposit();
}

storage {
    balances: StorageMap<Identity, u64> = StorageMap {},
}

impl Vault for Contract {
    #[storage(write)]
    #[payable]
    fn deposit() {
        require(msg_asset_id() == AssetId::default(), "wrong asset");
        let amount = msg_amount();
        let sender = msg_sender().unwrap();
        storage.balances.insert(sender, amount);
    }
}
""",
    },
    "predicate-auth": {
        "bad": """
predicate;

fn main() -> bool {
    true
}
""",
        "good": """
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
    },
    "unchecked-transfer": {
        "bad": """
contract;

abi Wallet {
    #[storage(read, write)]
    fn withdraw(amount: u64);
}

storage {
    balance: u64 = 0,
}

impl Wallet for Contract {
    #[storage(read, write)]
    fn withdraw(amount: u64) {
        let to = msg_sender().unwrap();
        transfer(to, AssetId::default(), amount);
    }
}
""",
        "good": """
contract;

abi Wallet {
    #[storage(read, write)]
    fn withdraw(amount: u64);
}

storage {
    balance: u64 = 0,
}

impl Wallet for Contract {
    #[storage(read, write)]
    fn withdraw(amount: u64) {
        require(amount <= storage.balance.read(), "insufficient balance");
        let to = msg_sender().unwrap();
        transfer(to, AssetId::default(), amount);
    }
}
""",
    },
    "weak-randomness": {
        "bad": """
contract;

abi Lottery {
    fn pick_winner(players: Vec<Identity>) -> Identity;
}

impl Lottery for Contract {
    fn pick_winner(players: Vec<Identity>) -> Identity {
        let seed = height();
        let idx = seed % players.len();
        players.get(idx).unwrap()
    }
}
""",
        "good": """
contract;

abi Lottery {
    fn pick_winner(players: Vec<Identity>, vrf_proof: b256) -> Identity;
}

impl Lottery for Contract {
    fn pick_winner(players: Vec<Identity>, vrf_proof: b256) -> Identity {
        let seed = verify_vrf(vrf_proof);
        let idx = seed % players.len();
        players.get(idx).unwrap()
    }
}
""",
    },
    "precision-loss": {
        "bad": """
contract;

abi Vault {
    fn settle(balance: u64) -> u32;
}

impl Vault for Contract {
    fn settle(balance: u64) -> u32 {
        let amount32 = balance as u32;
        amount32
    }
}
""",
        "good": """
contract;

abi Vault {
    fn settle(balance: u64) -> u32;
}

impl Vault for Contract {
    fn settle(balance: u64) -> u32 {
        let amount32 = u32::try_from(balance).unwrap();
        amount32
    }
}
""",
    },
    "storage-growth": {
        "bad": """
contract;

abi Registry {
    #[storage(write)]
    fn register(entry: Identity);
}

storage {
    entries: StorageVec<Identity> = StorageVec {},
}

impl Registry for Contract {
    #[storage(write)]
    fn register(entry: Identity) {
        storage.entries.push(entry);
    }
}
""",
        "good": """
contract;

abi Registry {
    #[storage(read, write)]
    fn register(entry: Identity);
}

storage {
    entries: StorageVec<Identity> = StorageVec {},
}

impl Registry for Contract {
    #[storage(read, write)]
    fn register(entry: Identity) {
        require(storage.entries.len() < 100, "registry full");
        storage.entries.push(entry);
    }
}
""",
    },
    "zero-address": {
        "bad": """
contract;

abi Admin {
    #[storage(write)]
    fn set_owner(new_owner: Identity);
}

storage {
    owner: Identity = Identity::Address(Address::from(ZERO_B256)),
}

impl Admin for Contract {
    #[storage(write)]
    fn set_owner(new_owner: Identity) {
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        storage.owner.write(new_owner);
    }
}
""",
        "good": """
contract;

abi Admin {
    #[storage(read, write)]
    fn set_owner(new_owner: Identity);
}

storage {
    owner: Identity = Identity::Address(Address::from(ZERO_B256)),
}

impl Admin for Contract {
    #[storage(read, write)]
    fn set_owner(new_owner: Identity) {
        require(msg_sender().unwrap() == storage.owner.read(), "not owner");
        require(new_owner != Identity::Address(Address::from(ZERO_B256)), "zero owner");
        storage.owner.write(new_owner);
    }
}
""",
    },
    "division-by-zero": {
        "bad": """
contract;

abi Vault {
    fn price_per_share(total_value: u64, total_shares: u64) -> u64;
}

impl Vault for Contract {
    fn price_per_share(total_value: u64, total_shares: u64) -> u64 {
        total_value / total_shares
    }
}
""",
        "good": """
contract;

abi Vault {
    fn price_per_share(total_value: u64, total_shares: u64) -> u64;
}

impl Vault for Contract {
    fn price_per_share(total_value: u64, total_shares: u64) -> u64 {
        require(total_shares > 0, "no shares");
        total_value / total_shares
    }
}
""",
    },
}
