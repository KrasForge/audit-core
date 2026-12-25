//! Gate G0 Collector: Custody Air-Gap Sieve, 4 Event Classes, Liquidity Band,
//! and Trailing-14d Competition Density `C_comp` (`MEV-102`, `SAB-MEV-01`, `SAB-MEV-05`).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::spec::{parse_json, JsonValue, SpecError};

pub const CUSTODY_BLOCKED_AUDIT_SCOPE: &str = "CUSTODY_BLOCKED_AUDIT_SCOPE";
pub const DEFAULT_MIN_LIQUIDITY_USD: f64 = 25_000.0;
pub const DEFAULT_MAX_LIQUIDITY_USD: f64 = 15_000_000.0;

// ── Self-contained FIPS 180-4 SHA-256 (zero external deps) ──────────────────

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn normalize_identifier(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

pub fn sha256_identifier(raw: &str) -> String {
    sha256_hex(normalize_identifier(raw).as_bytes())
}

// ── Engagement Air-Gap Bloom / SHA-256 Registry (`SAB-MEV-01`) ──────────────

/// SHA-256 `engagement_airgap.bloom` filter blocking client audit scopes at Gate G0.
///
/// Stores both a deterministic bitset (4096 bits, 3 hash probes derived from SHA-256)
/// and exact SHA-256 hex digests loaded from `engagement_airgap.bloom` so either
/// bloom-encoded or SHA-256-registry bloom files are honored fail-closed.
#[derive(Debug, Clone)]
pub struct EngagementAirgapBloom {
    exact_sha256: BTreeSet<String>,
    bitset: Vec<u8>,
    bit_count: usize,
    registry_sha256: String,
}

impl Default for EngagementAirgapBloom {
    fn default() -> Self {
        Self::new()
    }
}

impl EngagementAirgapBloom {
    pub const DEFAULT_BITS: usize = 4096;

    pub fn new() -> Self {
        Self {
            exact_sha256: BTreeSet::new(),
            bitset: vec![0u8; Self::DEFAULT_BITS / 8],
            bit_count: Self::DEFAULT_BITS,
            registry_sha256: sha256_hex(b""),
        }
    }

    /// Insert a raw identifier (contract address, bytecode hex, repo remote, or deployer)
    /// by hashing it with SHA-256.
    pub fn insert_identifier(&mut self, raw: &str) {
        let norm = normalize_identifier(raw);
        if norm.is_empty() {
            return;
        }
        let digest = sha256_hex(norm.as_bytes());
        self.insert_sha256_hex(&digest);
    }

    /// Insert an already-computed 64-char lowercase SHA-256 hex digest.
    pub fn insert_sha256_hex(&mut self, hex_digest: &str) {
        let clean = hex_digest
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(hex_digest.trim())
            .to_ascii_lowercase();
        if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            self.exact_sha256.insert(clean.clone());
            self.set_bloom_bits(&clean);
            self.recompute_registry_hash();
        }
    }

    fn set_bloom_bits(&mut self, hex_digest: &str) {
        for idx in self.probe_indices(hex_digest) {
            self.bitset[idx / 8] |= 1u8 << (idx % 8);
        }
    }

    fn probe_indices(&self, hex_digest: &str) -> [usize; 3] {
        let h1 = u64::from_str_radix(&hex_digest[0..16], 16).unwrap_or(0);
        let h2 = u64::from_str_radix(&hex_digest[16..32], 16).unwrap_or(0);
        let h3 = u64::from_str_radix(&hex_digest[32..48], 16).unwrap_or(0);
        let m = self.bit_count as u64;
        [(h1 % m) as usize, (h2 % m) as usize, (h3 % m) as usize]
    }

    fn recompute_registry_hash(&mut self) {
        let mut buf = String::new();
        for d in &self.exact_sha256 {
            buf.push_str(d);
            buf.push('\n');
        }
        self.registry_sha256 = sha256_hex(buf.as_bytes());
    }

    pub fn registry_sha256(&self) -> &str {
        &self.registry_sha256
    }

    /// Returns true if the SHA-256 of `raw` (or `raw` itself if already a SHA-256 digest)
    /// matches the airgap bloom filter.
    pub fn contains_identifier(&self, raw: &str) -> bool {
        let norm = normalize_identifier(raw);
        if norm.is_empty() {
            return false;
        }
        let digest = sha256_hex(norm.as_bytes());
        if self.contains_sha256_hex(&digest) {
            return true;
        }
        // Also check if caller passed a pre-hashed 64-hex SHA-256 digest directly
        let stripped = norm.strip_prefix("sha256:").unwrap_or(&norm);
        if stripped.len() == 64 && stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
            return self.contains_sha256_hex(stripped);
        }
        false
    }

    pub fn contains_sha256_hex(&self, hex_digest: &str) -> bool {
        let clean = hex_digest
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(hex_digest.trim())
            .to_ascii_lowercase();
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        if self.exact_sha256.contains(&clean) {
            return true;
        }
        if self.exact_sha256.is_empty() && self.bitset.iter().any(|&b| b != 0) {
            return self
                .probe_indices(&clean)
                .iter()
                .all(|&idx| (self.bitset[idx / 8] & (1u8 << (idx % 8))) != 0);
        }
        false
    }

    /// Load `engagement_airgap.bloom` from disk (JSON or newline-delimited SHA-256 / identifiers).
    pub fn load_from_path(path: &Path) -> Result<Self, SpecError> {
        let raw = fs::read_to_string(path).map_err(|e| {
            SpecError::ParseError(format!("failed to read {}: {e}", path.display()))
        })?;
        Self::load_from_str(&raw)
    }

    pub fn load_from_str(raw: &str) -> Result<Self, SpecError> {
        let mut bloom = Self::new();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(bloom);
        }
        if trimmed.starts_with('{') {
            let val = parse_json(trimmed)?;
            if let Some(arr) = val.get("sha256_entries").and_then(JsonValue::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        bloom.insert_sha256_hex(s);
                    }
                }
            }
            if let Some(arr) = val.get("identifiers").and_then(JsonValue::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        bloom.insert_identifier(s);
                    }
                }
            }
            return Ok(bloom);
        }

        // Line-oriented SHA-256 hex list or raw identifiers (skip comments starting with '#')
        for line in trimmed.lines() {
            let entry = line.trim();
            if entry.is_empty() || entry.starts_with('#') {
                continue;
            }
            let stripped = entry.strip_prefix("sha256:").unwrap_or(entry);
            if stripped.len() == 64 && stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
                bloom.insert_sha256_hex(stripped);
            } else {
                bloom.insert_identifier(entry);
            }
        }
        Ok(bloom)
    }
}

// ── Gate G0 Event Classes, Competition Density C_comp & Collector ───────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateEventClass {
    FactoryOrProxyBirth,
    GovernanceOrParamMutation,
    AnomalousStateTouchOrBribeCluster,
    OracleOrEpochDrift,
}

impl CandidateEventClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            CandidateEventClass::FactoryOrProxyBirth => "factory_or_proxy_birth",
            CandidateEventClass::GovernanceOrParamMutation => "governance_or_param_mutation",
            CandidateEventClass::AnomalousStateTouchOrBribeCluster => {
                "anomalous_state_touch_or_bribe_cluster"
            }
            CandidateEventClass::OracleOrEpochDrift => "oracle_or_epoch_drift",
        }
    }
}

/// Trailing 14-day historical competition telemetry for a candidate's primary storage slots.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompetitionTelemetry {
    pub trailing_14d_unique_searchers: u32,
    /// Fraction of touches landed in top-of-block bundles (`[0.0, 1.0]`).
    pub top_of_block_bundle_concentration: f64,
    /// Median builder-bribe-to-gross-profit ratio (`[0.0, 1.0]`).
    pub median_bribe_ratio: f64,
}

/// Compute Competition Density `C_comp in [0.0, 1.0]` (`MEV-102`, `SAB-MEV-05`).
///
/// Short-tail pools with 98% builder bribes and saturated searchers receive `C_comp`
/// very close to `1.0`, heavily penalizing `(1 - C_comp)` in Gate G4 ranking.
pub fn compute_competition_density(t: &CompetitionTelemetry) -> f64 {
    let searcher_norm = if t.trailing_14d_unique_searchers == 0 {
        0.0
    } else {
        // 1 searcher -> ~0.12, 5 searchers -> ~0.55, >= 16 searchers -> 1.0
        ((t.trailing_14d_unique_searchers as f64).ln_1p() / 16.0_f64.ln_1p()).clamp(0.0, 1.0)
    };
    let tob = t.top_of_block_bundle_concentration.clamp(0.0, 1.0);
    let bribe = t.median_bribe_ratio.clamp(0.0, 1.0);

    // Weighted blend emphasizing builder bribe capture ratio (55%), searcher count (25%), ToB concentration (20%).
    let mut c = 0.55 * bribe + 0.25 * searcher_norm + 0.20 * tob;
    // Hard escalation when median bribe ratio exceeds 90% (short-tail builder-dominated regime).
    if bribe >= 0.90 {
        let floor = 0.85 + 0.15 * ((bribe - 0.90) / 0.10);
        if c < floor {
            c = floor;
        }
    }
    c.clamp(0.0, 1.0)
}

#[derive(Debug, Clone)]
pub struct G0CandidateInput {
    pub contract_address: String,
    pub bytecode_hash: Option<String>,
    pub repo_remote: Option<String>,
    pub deployer_address: Option<String>,
    pub event_class: CandidateEventClass,
    pub accessible_liquidity_usd: f64,
    pub competition: CompetitionTelemetry,
    pub oracle_heartbeat_sec: Option<u64>,
    pub oracle_deviation_bps: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum G0Decision {
    Admitted {
        contract_address: String,
        event_class: CandidateEventClass,
        competition_density_c: f64,
        accessible_liquidity_usd: f64,
    },
    Dropped {
        contract_address: String,
        reason_code: String,
        detail: String,
    },
}

#[derive(Debug, Clone)]
pub struct G0CollectorConfig {
    pub min_liquidity_usd: f64,
    pub max_liquidity_usd: f64,
    pub max_competition_density: f64,
}

impl Default for G0CollectorConfig {
    fn default() -> Self {
        Self {
            min_liquidity_usd: DEFAULT_MIN_LIQUIDITY_USD,
            max_liquidity_usd: DEFAULT_MAX_LIQUIDITY_USD,
            max_competition_density: 0.92,
        }
    }
}

pub struct G0Collector {
    pub bloom: EngagementAirgapBloom,
    pub config: G0CollectorConfig,
}

impl G0Collector {
    pub fn new(bloom: EngagementAirgapBloom, config: G0CollectorConfig) -> Self {
        Self { bloom, config }
    }

    pub fn evaluate(&self, candidate: &G0CandidateInput) -> G0Decision {
        // 1. Hard Custody Firewall (`engagement_airgap` — `SAB-MEV-01`)
        if self.bloom.contains_identifier(&candidate.contract_address) {
            return G0Decision::Dropped {
                contract_address: candidate.contract_address.clone(),
                reason_code: CUSTODY_BLOCKED_AUDIT_SCOPE.to_string(),
                detail: "contract_address matched engagement_airgap.bloom".to_string(),
            };
        }
        if let Some(bc) = &candidate.bytecode_hash {
            if self.bloom.contains_identifier(bc) {
                return G0Decision::Dropped {
                    contract_address: candidate.contract_address.clone(),
                    reason_code: CUSTODY_BLOCKED_AUDIT_SCOPE.to_string(),
                    detail: "bytecode_hash matched engagement_airgap.bloom".to_string(),
                };
            }
        }
        if let Some(remote) = &candidate.repo_remote {
            if self.bloom.contains_identifier(remote) {
                return G0Decision::Dropped {
                    contract_address: candidate.contract_address.clone(),
                    reason_code: CUSTODY_BLOCKED_AUDIT_SCOPE.to_string(),
                    detail: "repo_remote matched engagement_airgap.bloom".to_string(),
                };
            }
        }
        if let Some(dep) = &candidate.deployer_address {
            if self.bloom.contains_identifier(dep) {
                return G0Decision::Dropped {
                    contract_address: candidate.contract_address.clone(),
                    reason_code: CUSTODY_BLOCKED_AUDIT_SCOPE.to_string(),
                    detail: "deployer_address matched engagement_airgap.bloom".to_string(),
                };
            }
        }

        // 2. Liquidity band filter ($25k..$15M default)
        if candidate.accessible_liquidity_usd < self.config.min_liquidity_usd {
            return G0Decision::Dropped {
                contract_address: candidate.contract_address.clone(),
                reason_code: "LIQUIDITY_BELOW_FLOOR".to_string(),
                detail: format!(
                    "liquidity ${:.2} < floor ${:.2}",
                    candidate.accessible_liquidity_usd, self.config.min_liquidity_usd
                ),
            };
        }
        if candidate.event_class == CandidateEventClass::FactoryOrProxyBirth
            && candidate.accessible_liquidity_usd > self.config.max_liquidity_usd
        {
            return G0Decision::Dropped {
                contract_address: candidate.contract_address.clone(),
                reason_code: "LIQUIDITY_ABOVE_HFT_CAP".to_string(),
                detail: format!(
                    "liquidity ${:.2} > HFT soft cap ${:.2}",
                    candidate.accessible_liquidity_usd, self.config.max_liquidity_usd
                ),
            };
        }

        // 3. Oracle drift threshold check for OracleOrEpochDrift class
        if candidate.event_class == CandidateEventClass::OracleOrEpochDrift {
            let wide_dev = candidate.oracle_deviation_bps.unwrap_or(0) >= 50; // >= 0.5%
            let wide_hb = candidate.oracle_heartbeat_sec.unwrap_or(0) >= 3600; // >= 1 hr
            if !wide_dev && !wide_hb {
                return G0Decision::Dropped {
                    contract_address: candidate.contract_address.clone(),
                    reason_code: "ORACLE_DRIFT_BELOW_THRESHOLD".to_string(),
                    detail: "oracle heartbeat < 3600s and deviation < 50 bps".to_string(),
                };
            }
        }

        // 4. Trailing-14d Competition Density C_comp (`SAB-MEV-05`)
        let c_comp = compute_competition_density(&candidate.competition);
        if c_comp > self.config.max_competition_density {
            return G0Decision::Dropped {
                contract_address: candidate.contract_address.clone(),
                reason_code: "COMPETITION_SATURATED".to_string(),
                detail: format!(
                    "C_comp={c_comp:.4} exceeds cap {:.4} (median_bribe={:.2}%)",
                    self.config.max_competition_density,
                    candidate.competition.median_bribe_ratio * 100.0
                ),
            };
        }

        G0Decision::Admitted {
            contract_address: candidate.contract_address.clone(),
            event_class: candidate.event_class,
            competition_density_c: c_comp,
            accessible_liquidity_usd: candidate.accessible_liquidity_usd,
        }
    }
}
