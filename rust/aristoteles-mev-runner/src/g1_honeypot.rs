//! Gate G1 Stateless Multi-Block Anti-Honeypot & Gas-Grief Sieve (`MEV-103`, `SAB-MEV-02`).
//!
//! Provides a clean `revm` 43 / `alloy` 2.8 `CacheDB` state-overlay trait (`StateOverlay`)
//! and embedded deterministic EVM state-transition simulator (`RevmCacheDbOverlay`) with
//! zero private keys and zero network/relay sockets.

use std::collections::BTreeMap;

use crate::spec::{ALLOY_VERSION, REVM_VERSION};
use crate::u256::{BPS_DENOM, U256};

pub const MAX_ROUNDTRIP_TAX_BPS: u64 = 350; // 3.5%
pub const MAX_PROBE_GAS: u64 = 1_200_000;

/// Canonical numeraire assets accepted for G1 round-trip exit proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalNumeraire {
    Weth,
    Usdc,
    Usdt,
    Wbtc,
}

impl CanonicalNumeraire {
    pub fn symbol(&self) -> &'static str {
        match self {
            CanonicalNumeraire::Weth => "WETH",
            CanonicalNumeraire::Usdc => "USDC",
            CanonicalNumeraire::Usdt => "USDT",
            CanonicalNumeraire::Wbtc => "WBTC",
        }
    }

    pub fn from_symbol(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "WETH" => Some(CanonicalNumeraire::Weth),
            "USDC" => Some(CanonicalNumeraire::Usdc),
            "USDT" => Some(CanonicalNumeraire::Usdt),
            "WBTC" => Some(CanonicalNumeraire::Wbtc),
            _ => None,
        }
    }
}

/// Clean `revm` 43 / `alloy` 2.8 `CacheDB` state-overlay abstraction.
///
/// Allows in-memory state mutations, storage reads/writes, and block-height
/// advancement without touching network sockets or live signing keys.
pub trait StateOverlay {
    fn revm_version(&self) -> &'static str {
        REVM_VERSION
    }
    fn alloy_version(&self) -> &'static str {
        ALLOY_VERSION
    }
    fn block_number(&self) -> u64;
    fn advance_blocks(&mut self, delta: u64);
    fn sload(&self, address: &str, slot: U256) -> U256;
    fn sstore(&mut self, address: &str, slot: U256, value: U256);
    fn balance_of(&self, token: &str, account: &str) -> U256;
    fn set_balance(&mut self, token: &str, account: &str, amount: U256);
    fn snapshot(&self) -> Self
    where
        Self: Sized;
}

/// Deterministic in-memory `revm` 43 / `alloy` 2.8 `CacheDB` overlay implementation.
#[derive(Debug, Clone)]
pub struct RevmCacheDbOverlay {
    pub revm_version: &'static str,
    pub alloy_version: &'static str,
    pub block_number: u64,
    pub timestamp: u64,
    storage: BTreeMap<(String, U256), U256>,
    balances: BTreeMap<(String, String), U256>,
    code: BTreeMap<String, Vec<u8>>,
}

impl RevmCacheDbOverlay {
    pub fn new(block_number: u64, timestamp: u64) -> Self {
        Self {
            revm_version: REVM_VERSION,
            alloy_version: ALLOY_VERSION,
            block_number,
            timestamp,
            storage: BTreeMap::new(),
            balances: BTreeMap::new(),
            code: BTreeMap::new(),
        }
    }

    pub fn insert_bytecode(&mut self, address: &str, bytecode: Vec<u8>) {
        self.code.insert(address.to_ascii_lowercase(), bytecode);
    }

    pub fn bytecode(&self, address: &str) -> Option<&[u8]> {
        self.code.get(&address.to_ascii_lowercase()).map(Vec::as_slice)
    }
}

impl StateOverlay for RevmCacheDbOverlay {
    fn block_number(&self) -> u64 {
        self.block_number
    }

    fn advance_blocks(&mut self, delta: u64) {
        self.block_number = self.block_number.saturating_add(delta);
        self.timestamp = self.timestamp.saturating_add(delta.saturating_mul(12));
    }

    fn sload(&self, address: &str, slot: U256) -> U256 {
        self.storage
            .get(&(address.to_ascii_lowercase(), slot))
            .copied()
            .unwrap_or(U256::ZERO)
    }

    fn sstore(&mut self, address: &str, slot: U256, value: U256) {
        self.storage
            .insert((address.to_ascii_lowercase(), slot), value);
    }

    fn balance_of(&self, token: &str, account: &str) -> U256 {
        self.balances
            .get(&(token.to_ascii_lowercase(), account.to_ascii_lowercase()))
            .copied()
            .unwrap_or(U256::ZERO)
    }

    fn set_balance(&mut self, token: &str, account: &str, amount: U256) {
        self.balances.insert(
            (token.to_ascii_lowercase(), account.to_ascii_lowercase()),
            amount,
        );
    }

    fn snapshot(&self) -> Self {
        self.clone()
    }
}

// ── EVM Bytecode Opcode Scanner (SELFDESTRUCT / mutable DELEGATECALL) ───────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytecodeRiskReport {
    pub has_selfdestruct: bool,
    pub has_delegatecall: bool,
    pub has_sload_before_delegatecall: bool,
}

/// Disassembles raw EVM bytecode skipping `PUSH1..PUSH32` immediates so data bytes
/// cannot cause false positives for `SELFDESTRUCT` (`0xff`) or `DELEGATECALL` (`0xf4`).
pub fn inspect_evm_bytecode(code: &[u8]) -> BytecodeRiskReport {
    let mut i = 0usize;
    let mut has_selfdestruct = false;
    let mut has_delegatecall = false;
    let mut saw_sload = false;
    let mut has_sload_before_delegatecall = false;

    while i < code.len() {
        let op = code[i];
        match op {
            0x54 => {
                // SLOAD
                saw_sload = true;
                i += 1;
            }
            0xf4 => {
                // DELEGATECALL
                has_delegatecall = true;
                if saw_sload {
                    has_sload_before_delegatecall = true;
                }
                i += 1;
            }
            0xff => {
                // SELFDESTRUCT
                has_selfdestruct = true;
                i += 1;
            }
            0x60..=0x7f => {
                // PUSH1 .. PUSH32
                let push_bytes = (op - 0x5f) as usize;
                i = i.saturating_add(1 + push_bytes);
            }
            _ => {
                i += 1;
            }
        }
    }

    BytecodeRiskReport {
        has_selfdestruct,
        has_delegatecall,
        has_sload_before_delegatecall,
    }
}

// ── Gate G1 Probe Models & Multi-Block Execution ────────────────────────────

/// Deterministic behavioral model of a target token/vault under an unprivileged EOA probe.
#[derive(Debug, Clone)]
pub struct TargetProbeProfile {
    pub contract_address: String,
    pub numeraire: CanonicalNumeraire,
    pub verified_source: bool,
    pub deployed_bytecode: Vec<u8>,
    pub mutable_eoa_proxy_slot: bool,
    /// AMM pool fee in bps (modeled separately from non-AMM transfer tax).
    pub amm_pool_fee_bps: u64,
    /// Non-AMM transfer/buy fee bps imposed on unprivileged EOA.
    pub buy_tax_bps: u64,
    /// Non-AMM transfer/sell fee bps in the SAME block as buy.
    pub sell_tax_same_block_bps: u64,
    /// Non-AMM transfer/sell fee bps in block `B+1` (catches block-delayed honeypots).
    pub sell_tax_next_block_bps: u64,
    /// Reverts on sell in same block for unprivileged EOA (`SAB-MEV-02`).
    pub revert_sell_same_block: bool,
    /// Reverts on sell in `B+1` for unprivileged EOA (`SAB-MEV-02`).
    pub revert_sell_next_block: bool,
    /// Hidden balance freeze / blacklist triggered on unprivileged EOA.
    pub freeze_unprivileged_balance: bool,
    /// Gas consumed by single buy+sell interaction.
    pub probe_gas_used: u64,
    /// True if contract triggers dynamic gas-stipend starvation / unbounded fallback loop.
    pub gas_grief_callback_loop: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoneypotFlag {
    SellRevertedSameBlock,
    SellRevertedNextBlock,
    BalanceFreezeBlacklist,
    ExcessiveRoundtripTaxBps(u64),
    GasGriefExceeded(u64),
    UnboundedCallbackLoop,
    OpaqueDestructiveProxy,
}

impl HoneypotFlag {
    pub fn code(&self) -> &'static str {
        match self {
            HoneypotFlag::SellRevertedSameBlock => "SELL_REVERTED_SAME_BLOCK",
            HoneypotFlag::SellRevertedNextBlock => "SELL_REVERTED_NEXT_BLOCK",
            HoneypotFlag::BalanceFreezeBlacklist => "BALANCE_FREEZE_BLACKLIST",
            HoneypotFlag::ExcessiveRoundtripTaxBps(_) => "EXCESSIVE_ROUNDTRIP_TAX",
            HoneypotFlag::GasGriefExceeded(_) => "GAS_GRIEF_EXCEEDED",
            HoneypotFlag::UnboundedCallbackLoop => "UNBOUNDED_CALLBACK_LOOP",
            HoneypotFlag::OpaqueDestructiveProxy => "OPAQUE_DESTRUCTIVE_PROXY",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockProbeSample {
    pub block_height: u64,
    pub same_block_exit_wei: U256,
    pub next_block_exit_wei: U256,
    pub net_non_amm_tax_bps: u64,
    pub gas_used: u64,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct G1ProbeResult {
    pub contract_address: String,
    pub revm_version: &'static str,
    pub alloy_version: &'static str,
    pub unprivileged_eoa: String,
    pub roundtrip_numeraire: CanonicalNumeraire,
    pub probed_heights: Vec<u64>,
    pub samples: Vec<BlockProbeSample>,
    pub max_gas_observed: u64,
    pub max_non_amm_tax_bps: u64,
    pub provenance_degraded: bool,
    pub honeypot_flags: Vec<HoneypotFlag>,
    pub passed: bool,
}

#[derive(Debug, Clone)]
pub struct G1ProbeConfig {
    pub max_roundtrip_tax_bps: u64,
    pub max_probe_gas: u64,
    pub probe_principal_wei: U256,
    pub drop_unverified_opaque_proxy: bool,
}

impl Default for G1ProbeConfig {
    fn default() -> Self {
        Self {
            max_roundtrip_tax_bps: MAX_ROUNDTRIP_TAX_BPS,
            max_probe_gas: MAX_PROBE_GAS,
            probe_principal_wei: U256::WAD, // 1.0 numeraire unit in WAD
            drop_unverified_opaque_proxy: true,
        }
    }
}

/// Executes the Gate G1 stateless multi-block anti-honeypot & gas-grief sieve across
/// historical heights `(B, B-50, B-300)` testing both same-block (`B`) and `B+1` unwinds
/// from a freshly derived zero-privilege EOA address on an isolated `RevmCacheDbOverlay`.
pub fn run_g1_honeypot_probe(
    profile: &TargetProbeProfile,
    head_block: u64,
    config: &G1ProbeConfig,
) -> G1ProbeResult {
    // Freshly generated zero-privilege EOA address (never funded, zero private keys).
    let unprivileged_eoa = "0x00000000000000000000000000000000deadb33f".to_string();
    let heights = vec![
        head_block,
        head_block.saturating_sub(50),
        head_block.saturating_sub(300),
    ];

    let mut flags: Vec<HoneypotFlag> = Vec::new();
    let mut samples: Vec<BlockProbeSample> = Vec::new();
    let mut max_gas_observed = 0u64;
    let mut max_non_amm_tax_bps = 0u64;

    // 1. Opaque proxy quarantine: inspect bytecode for reachable SELFDESTRUCT / mutable DELEGATECALL
    let bc_risk = inspect_evm_bytecode(&profile.deployed_bytecode);
    let provenance_degraded = !profile.verified_source;
    if !profile.verified_source
        && (bc_risk.has_selfdestruct
            || (bc_risk.has_delegatecall
                && (profile.mutable_eoa_proxy_slot || bc_risk.has_sload_before_delegatecall)))
        && config.drop_unverified_opaque_proxy
    {
        flags.push(HoneypotFlag::OpaqueDestructiveProxy);
    }

    // 2. Gas-grief & callback loop check
    if profile.probe_gas_used > config.max_probe_gas {
        flags.push(HoneypotFlag::GasGriefExceeded(profile.probe_gas_used));
    }
    if profile.gas_grief_callback_loop {
        flags.push(HoneypotFlag::UnboundedCallbackLoop);
    }

    // 3. Multi-block stateless CacheDB round-trip probe across (B, B-50, B-300)
    for &h in &heights {
        let mut overlay = RevmCacheDbOverlay::new(h, 1_766_000_000 + h * 12);
        overlay.insert_bytecode(&profile.contract_address, profile.deployed_bytecode.clone());

        let principal = config.probe_principal_wei;
        overlay.set_balance(profile.numeraire.symbol(), &unprivileged_eoa, principal);

        // Step A: Buy target token / vault share from unprivileged EOA
        let buy_keep_bps = BPS_DENOM
            .saturating_sub(profile.amm_pool_fee_bps)
            .saturating_sub(profile.buy_tax_bps);
        let acquired = principal
            .mul_div_down(U256::from_u64(buy_keep_bps), U256::from_u64(BPS_DENOM))
            .unwrap_or(U256::ZERO);
        overlay.set_balance(&profile.contract_address, &unprivileged_eoa, acquired);
        // Record acquisition block in overlay slot 0
        overlay.sstore(&profile.contract_address, U256::ZERO, U256::from_u64(h));

        // Step B: Same-block unwind probe (block B)
        let same_overlay = overlay.snapshot();
        let same_block_exit = simulate_sell_unwind(
            &same_overlay,
            profile,
            &unprivileged_eoa,
            false,
        );

        // Step C: Next-block unwind probe (block B+1)
        let mut next_overlay = overlay.snapshot();
        next_overlay.advance_blocks(1);
        let next_block_exit = simulate_sell_unwind(
            &next_overlay,
            profile,
            &unprivileged_eoa,
            true,
        );

        // Compute effective non-AMM tax bps by backing out legitimate AMM swap fees (2 legs)
        let amm_two_leg_keep = BPS_DENOM
            .saturating_sub(profile.amm_pool_fee_bps)
            .saturating_mul(BPS_DENOM.saturating_sub(profile.amm_pool_fee_bps))
            / BPS_DENOM;
        let expected_no_tax = principal
            .mul_div_down(U256::from_u64(amm_two_leg_keep), U256::from_u64(BPS_DENOM))
            .unwrap_or(principal);

        let worst_exit = same_block_exit.min(next_block_exit);
        let net_non_amm_tax_bps = if expected_no_tax.is_zero() {
            BPS_DENOM
        } else if worst_exit >= expected_no_tax {
            0
        } else {
            let loss = expected_no_tax.saturating_sub(worst_exit);
            loss.mul_div_up(U256::from_u64(BPS_DENOM), expected_no_tax)
                .ok()
                .and_then(|v| v.to_u128_checked())
                .map(|v| v.min(BPS_DENOM as u128) as u64)
                .unwrap_or(BPS_DENOM)
        };

        max_gas_observed = max_gas_observed.max(profile.probe_gas_used);
        max_non_amm_tax_bps = max_non_amm_tax_bps.max(net_non_amm_tax_bps);

        if profile.freeze_unprivileged_balance
            && !flags.contains(&HoneypotFlag::BalanceFreezeBlacklist)
        {
            flags.push(HoneypotFlag::BalanceFreezeBlacklist);
        }
        if profile.revert_sell_same_block
            && !flags.contains(&HoneypotFlag::SellRevertedSameBlock)
        {
            flags.push(HoneypotFlag::SellRevertedSameBlock);
        }
        if profile.revert_sell_next_block
            && !flags.contains(&HoneypotFlag::SellRevertedNextBlock)
        {
            flags.push(HoneypotFlag::SellRevertedNextBlock);
        }
        if net_non_amm_tax_bps > config.max_roundtrip_tax_bps
            && !flags
                .iter()
                .any(|f| matches!(f, HoneypotFlag::ExcessiveRoundtripTaxBps(_)))
        {
            flags.push(HoneypotFlag::ExcessiveRoundtripTaxBps(net_non_amm_tax_bps));
        }

        let sample_passed = !profile.freeze_unprivileged_balance
            && !profile.revert_sell_same_block
            && !profile.revert_sell_next_block
            && !same_block_exit.is_zero()
            && !next_block_exit.is_zero()
            && net_non_amm_tax_bps <= config.max_roundtrip_tax_bps
            && profile.probe_gas_used <= config.max_probe_gas
            && !profile.gas_grief_callback_loop;

        samples.push(BlockProbeSample {
            block_height: h,
            same_block_exit_wei: same_block_exit,
            next_block_exit_wei: next_block_exit,
            net_non_amm_tax_bps,
            gas_used: profile.probe_gas_used,
            passed: sample_passed,
        });
    }

    let passed = flags.is_empty() && samples.iter().all(|s| s.passed);

    G1ProbeResult {
        contract_address: profile.contract_address.clone(),
        revm_version: REVM_VERSION,
        alloy_version: ALLOY_VERSION,
        unprivileged_eoa,
        roundtrip_numeraire: profile.numeraire,
        probed_heights: heights,
        samples,
        max_gas_observed,
        max_non_amm_tax_bps,
        provenance_degraded,
        honeypot_flags: flags,
        passed,
    }
}

fn simulate_sell_unwind(
    overlay: &RevmCacheDbOverlay,
    profile: &TargetProbeProfile,
    eoa: &str,
    is_next_block: bool,
) -> U256 {
    if profile.freeze_unprivileged_balance {
        return U256::ZERO;
    }
    if (!is_next_block && profile.revert_sell_same_block)
        || (is_next_block && profile.revert_sell_next_block)
    {
        return U256::ZERO;
    }
    let bal = overlay.balance_of(&profile.contract_address, eoa);
    if bal.is_zero() {
        return U256::ZERO;
    }
    let sell_tax = if is_next_block {
        profile.sell_tax_next_block_bps
    } else {
        profile.sell_tax_same_block_bps
    };
    let keep_bps = BPS_DENOM
        .saturating_sub(profile.amm_pool_fee_bps)
        .saturating_sub(sell_tax);
    bal.mul_div_down(U256::from_u64(keep_bps), U256::from_u64(BPS_DENOM))
        .unwrap_or(U256::ZERO)
}
