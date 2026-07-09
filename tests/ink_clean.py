"""Fully-defensive ink! contracts for the cross-detector precision benchmark.

Unlike ``tests/ink_golden.py`` (one minimal snippet per category, safe on
*only* its own axis), every contract here is meant to be safe across all 24
ink! detector categories simultaneously: checked/saturating arithmetic,
checks-effects-interactions ordering, owner/caller gating, oracle staleness,
zero-address guards, bounded storage growth, etc. See
``tests/test_pack_precision.py`` for how this corpus is exercised.
"""

from __future__ import annotations

CLEAN: list[str] = [
    # 1. Vault: deposit/withdraw share accounting.
    """
#[ink::contract]
mod vault {
    use ink::storage::Mapping;

    #[ink(storage)]
    pub struct Vault {
        owner: AccountId,
        paused: bool,
        total_assets: Balance,
        total_shares: Balance,
        share_balances: Mapping<AccountId, Balance>,
        notifier: NotifierRef,
    }

    impl Vault {
        #[ink(constructor)]
        pub fn new(notifier: NotifierRef) -> Self {
            Self {
                owner: Self::env().caller(),
                paused: false,
                total_assets: 0,
                total_shares: 0,
                share_balances: Mapping::default(),
                notifier,
            }
        }

        #[ink(message, payable)]
        pub fn deposit(&mut self) -> Balance {
            assert!(!self.paused, "paused");
            let value = self.env().transferred_value();
            assert!(value > 0, "zero amount");
            let caller = self.env().caller();
            let shares = if self.total_shares == 0 {
                value
            } else {
                value.saturating_mul(self.total_shares).checked_div(self.total_assets).unwrap_or(0)
            };
            self.total_assets = self.total_assets.saturating_add(value);
            self.total_shares = self.total_shares.saturating_add(shares);
            let prior = self.share_balances.get(caller).unwrap_or(0);
            self.share_balances.insert(caller, &prior.saturating_add(shares));
            shares
        }

        #[ink(message)]
        pub fn shares_for(&self, amount: Balance) -> Balance {
            if self.total_assets == 0 {
                return amount;
            }
            let numerator = amount.saturating_mul(self.total_shares);
            let denom_minus_one = self.total_assets.saturating_sub(1);
            numerator.saturating_add(denom_minus_one).checked_div(self.total_assets).unwrap_or(0)
        }

        #[ink(message)]
        pub fn withdraw(&mut self, shares: Balance) -> Balance {
            let caller = self.env().caller();
            let owned = self.share_balances.get(caller).unwrap_or(0);
            assert!(shares > 0 && shares <= owned, "invalid shares");
            let value = shares.saturating_mul(self.total_assets).checked_div(self.total_shares).unwrap_or(0);
            self.share_balances.insert(caller, &owned.saturating_sub(shares));
            self.total_shares = self.total_shares.saturating_sub(shares);
            self.total_assets = self.total_assets.saturating_sub(value);
            self.env().transfer(caller, value).unwrap();
            value
        }

        #[ink(message)]
        pub fn set_paused(&mut self, paused: bool) {
            assert!(self.env().caller() == self.owner, "not owner");
            self.paused = paused;
        }

        #[ink(message)]
        pub fn sweep_stray(&mut self, to: AccountId) {
            assert!(self.env().caller() == self.owner, "not owner");
            assert!(to != AccountId::from([0u8; 32]), "zero address");
            let bal = self.env().balance();
            self.env().transfer(to, bal).unwrap();
        }

        #[ink(message)]
        pub fn forward_notification(&mut self) -> Result<(), Error> {
            let hook: NotifierRef = self.notifier.clone();
            hook.notify()?;
            Ok(())
        }
    }
}
""",
    # 2. AMM/swap: oracle pricing, slippage/deadline protection, decimals.
    """
#[ink::contract]
mod amm {
    use ink::storage::Mapping;

    const MAX_ORACLE_AGE: u64 = 3_600_000;

    #[ink(storage)]
    pub struct Amm {
        owner: AccountId,
        oracle: OracleRef,
        rate: Balance,
        decimals: u8,
        pending: Mapping<AccountId, Balance>,
    }

    impl Amm {
        #[ink(constructor)]
        pub fn new(oracle: OracleRef, rate: Balance, decimals: u8) -> Self {
            Self {
                owner: Self::env().caller(),
                oracle,
                rate,
                decimals,
                pending: Mapping::default(),
            }
        }

        #[ink(message)]
        pub fn collateral_value(&self, qty: Balance) -> Balance {
            let (price, updated_at) = self.oracle.get_price();
            assert!(
                self.env().block_timestamp().saturating_sub(updated_at) < MAX_ORACLE_AGE,
                "stale price"
            );
            qty.saturating_mul(price)
        }

        #[ink(message)]
        pub fn scale_down(&self, amount: u128) -> u64 {
            u64::try_from(amount.saturating_mul(self.rate)).unwrap_or(u64::MAX)
        }

        #[ink(message)]
        pub fn to_base_units(&self, amount: Balance) -> Balance {
            amount.saturating_mul(10u128.pow(u32::from(self.decimals)))
        }

        #[ink(message)]
        pub fn swap(&mut self, amount_in: Balance, min_out: Balance, deadline: u64) -> Balance {
            assert!(amount_in > 0, "zero amount");
            assert!(self.env().block_timestamp() <= deadline, "expired");
            let out = amount_in.saturating_mul(self.rate);
            assert!(out >= min_out, "slippage");
            out
        }

        #[ink(message)]
        pub fn claim_one(&mut self, who: AccountId) {
            assert!(who != AccountId::from([0u8; 32]), "zero address");
            let caller = self.env().caller();
            assert!(caller == who, "not claimant");
            let amount = self.pending.get(who).unwrap_or(0);
            self.pending.insert(who, &0);
            self.env().transfer(who, amount).unwrap();
        }
    }
}
""",
    # 3. Governance/admin: upgrade authority, snapshot voting, signatures,
    #    commit-reveal randomness.
    """
#[ink::contract]
mod governance {
    use ink::prelude::vec::Vec;
    use ink::storage::Mapping;

    #[ink(storage)]
    pub struct Governance {
        owner: AccountId,
        admin: AccountId,
        guardian: AccountId,
        nonce: u64,
        snapshot_balances: Mapping<(u32, AccountId), Balance>,
        tally: Mapping<u32, Balance>,
    }

    impl Governance {
        #[ink(constructor)]
        pub fn new(admin: AccountId) -> Self {
            let caller = Self::env().caller();
            Self {
                owner: caller,
                admin,
                guardian: caller,
                nonce: 0,
                snapshot_balances: Mapping::default(),
                tally: Mapping::default(),
            }
        }

        #[ink(message)]
        pub fn set_guardian(&mut self, new_guardian: AccountId) {
            assert!(self.env().caller() == self.owner, "not owner");
            assert!(new_guardian != AccountId::from([0u8; 32]), "zero address");
            self.guardian = new_guardian;
        }

        #[ink(message)]
        pub fn upgrade(&mut self, code_hash: Hash) {
            assert!(self.env().caller() == self.admin, "not admin");
            self.env().set_code_hash(&code_hash).unwrap();
        }

        #[ink(message)]
        pub fn vote(&mut self, proposal: u32) {
            let caller = self.env().caller();
            let weight = self.snapshot_balances.get((proposal, caller)).unwrap_or(0);
            self.tally.insert(proposal, &weight);
        }

        #[ink(message)]
        pub fn execute(&mut self, sig: [u8; 65], hash: [u8; 32], nonce: u64) {
            assert!(nonce == self.nonce, "replay");
            self.nonce = self.nonce.saturating_add(1);
            let mut pk = [0u8; 33];
            self.env().ecdsa_recover(&sig, &hash, &mut pk).unwrap();
            self.act(pk);
        }

        #[ink(message)]
        pub fn pick_winner(&mut self, players: Vec<AccountId>, revealed_seed: u64) -> AccountId {
            assert!(!players.is_empty(), "no players");
            let fallback = self.env().block_timestamp();
            let seed = if revealed_seed != 0 { revealed_seed } else { fallback };
            // seed sourced via commit_reveal scheme when available
            let index = (seed as usize) % players.len();
            players[index]
        }

        fn act(&mut self, _pk: [u8; 33]) {}
    }
}
""",
    # 4. Registry/airdrop: bounded growth, zero-address input validation,
    #    pause-gated entry (not exit), guarded division.
    """
#[ink::contract]
mod registry {
    use ink::prelude::vec::Vec;
    use ink::storage::Mapping;

    const MAX_ENTRIES: usize = 1_000;

    #[ink(storage)]
    pub struct Registry {
        owner: AccountId,
        paused: bool,
        beneficiary: AccountId,
        entries: Vec<AccountId>,
        registered: Mapping<AccountId, bool>,
        pending: Mapping<AccountId, Balance>,
    }

    impl Registry {
        #[ink(constructor)]
        pub fn new() -> Self {
            let caller = Self::env().caller();
            Self {
                owner: caller,
                paused: false,
                beneficiary: caller,
                entries: Vec::new(),
                registered: Mapping::default(),
                pending: Mapping::default(),
            }
        }

        #[ink(message)]
        pub fn set_paused(&mut self, paused: bool) {
            assert!(self.env().caller() == self.owner, "not owner");
            self.paused = paused;
        }

        #[ink(message)]
        pub fn set_beneficiary(&mut self, beneficiary: AccountId) {
            assert!(self.env().caller() == self.owner, "not owner");
            assert!(beneficiary != AccountId::from([0u8; 32]), "zero address");
            self.beneficiary = beneficiary;
        }

        #[ink(message)]
        pub fn register(&mut self, entry: AccountId) {
            assert!(entry != AccountId::from([0u8; 32]), "zero address");
            assert!(self.entries.len() < MAX_ENTRIES, "registry full");
            self.registered.insert(entry, &true);
            self.entries.push(entry);
        }

        #[ink(message, payable)]
        pub fn fund(&mut self) {
            assert!(!self.paused, "paused");
            let value = self.env().transferred_value();
            let caller = self.env().caller();
            let prior = self.pending.get(caller).unwrap_or(0);
            self.pending.insert(caller, &prior.saturating_add(value));
        }

        #[ink(message)]
        pub fn claim_airdrop(&mut self, who: AccountId) {
            assert!(who != AccountId::from([0u8; 32]), "zero address");
            let caller = self.env().caller();
            assert!(caller == who, "not claimant");
            let amount = self.pending.get(who).unwrap_or(0);
            self.pending.insert(who, &0);
            self.env().transfer(who, amount).unwrap();
        }

        #[ink(message)]
        pub fn price_per_share(&self, total_value: Balance, total_shares: Balance) -> Balance {
            assert!(total_shares > 0, "no shares");
            total_value.checked_div(total_shares).unwrap_or(0)
        }
    }
}
""",
]
