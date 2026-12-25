//! Schema-locked `mev.alpha_spec-v1.json` & `sim_scorecard.json` parser, serializer,
//! and fail-closed custody / Stage 3 safety validator (`MEV-110`).
//!
//! Strictly keyless and network-isolated: rejects any spec containing private keys,
//! mnemonics, relay endpoints, or Stage 3 safety invariant violations.

use std::collections::BTreeMap;
use std::fmt;

use crate::u256::U256;

pub const ALPHA_SPEC_SCHEMA: &str = "aristoteles.mev.alpha_spec-v1";
pub const SIM_SCORECARD_SCHEMA: &str = "aristoteles.mev.sim_scorecard-v1";
pub const REVM_VERSION: &str = "43";
pub const ALLOY_VERSION: &str = "2.8";

/// Forbidden JSON keys indicating private key material or builder/relay submission endpoints.
const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "private_key",
    "privatekey",
    "signing_key",
    "signingkey",
    "secret_key",
    "secretkey",
    "mnemonic",
    "seed_phrase",
    "keystore",
    "signer_key",
    "eoa_private_key",
    "funded_eoa_key",
    "wallet_secret",
];

const FORBIDDEN_RELAY_KEYS: &[&str] = &[
    "relay_url",
    "relay_endpoint",
    "relay_endpoints",
    "builder_url",
    "builder_rpc",
    "builder_endpoint",
    "flashbots_url",
    "flashbots_auth_key",
    "mev_boost_url",
    "rpc_submission_url",
    "outbound_socket",
];

const FORBIDDEN_RELAY_TOKENS: &[&str] = &[
    "relay.flashbots.net",
    "rpc.beaverbuild.org",
    "rpc.titanbuilder.xyz",
    "rsync-builder.xyz",
    "mev-share.flashbots.net",
    "mev-boost",
    "eth_sendbundle",
    "eth_sendrawtransaction",
    "http://",
    "https://",
    "ws://",
    "wss://",
];

/// Forbidden arbitrary transfer ops injected into `execution_plan.atomic_steps` (`SAB-MEV-04`).
const FORBIDDEN_EXEC_OPS: &[&str] = &[
    "transfer",
    "transfer_to",
    "transferfrom",
    "send_eth",
    "erc20_transfer",
    "arbitrary_transfer",
    "approve_unbounded",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecError {
    ParseError(String),
    SchemaError(String),
    CustodyKeyViolation(String),
    CustodyRelayViolation(String),
    Stage3SafetyViolation(String),
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpecError::ParseError(s) => write!(f, "PARSE_ERROR: {s}"),
            SpecError::SchemaError(s) => write!(f, "SCHEMA_ERROR: {s}"),
            SpecError::CustodyKeyViolation(s) => write!(f, "CUSTODY_KEY_VIOLATION: {s}"),
            SpecError::CustodyRelayViolation(s) => write!(f, "CUSTODY_RELAY_VIOLATION: {s}"),
            SpecError::Stage3SafetyViolation(s) => write!(f, "STAGE3_SAFETY_VIOLATION: {s}"),
        }
    }
}

impl std::error::Error for SpecError {}

// ── Minimal, strict RFC-8259 JSON DOM ───────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::Number(s) => s.parse::<u64>().ok(),
            JsonValue::String(s) => s.parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(s) => s.parse::<f64>().ok(),
            JsonValue::String(s) => s.parse::<f64>().ok(),
            _ => None,
        }
    }

    pub fn as_u256(&self) -> Option<U256> {
        match self {
            JsonValue::Number(s) | JsonValue::String(s) => U256::from_dec_str(s).ok(),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    pub fn to_pretty_json(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out.push('\n');
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonValue::Number(n) => out.push_str(n),
            JsonValue::String(s) => write_escaped_str(s, out),
            JsonValue::Array(arr) => {
                out.push('[');
                for (i, v) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write_json(out);
                }
                out.push(']');
            }
            JsonValue::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        let pad = "  ".repeat(indent);
        let child_pad = "  ".repeat(indent + 1);
        match self {
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) | JsonValue::String(_) => {
                self.write_json(out);
            }
            JsonValue::Array(arr) => {
                if arr.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, v) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    out.push_str(&child_pad);
                    v.write_pretty(out, indent + 1);
                }
                out.push('\n');
                out.push_str(&pad);
                out.push(']');
            }
            JsonValue::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    out.push_str(&child_pad);
                    write_escaped_str(k, out);
                    out.push_str(": ");
                    v.write_pretty(out, indent + 1);
                }
                out.push('\n');
                out.push_str(&pad);
                out.push('}');
            }
        }
    }
}

fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, SpecError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => self.expect_lit(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", JsonValue::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(SpecError::ParseError(format!(
                "unexpected byte '{}' at offset {}",
                c as char, self.pos
            ))),
            None => Err(SpecError::ParseError("unexpected EOF".to_string())),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, SpecError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(SpecError::ParseError(format!(
                "expected '{}' at offset {}",
                String::from_utf8_lossy(lit),
                self.pos
            )))
        }
    }

    fn parse_string(&mut self) -> Result<String, SpecError> {
        if self.peek() != Some(b'"') {
            return Err(SpecError::ParseError(format!(
                "expected '\"' at offset {}",
                self.pos
            )));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err(SpecError::ParseError("unterminated escape".to_string()));
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err(SpecError::ParseError("short \\u escape".to_string()));
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| SpecError::ParseError("invalid utf8".to_string()))?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| SpecError::ParseError(format!("invalid \\u{hex}")))?;
                            self.pos += 4;
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(SpecError::ParseError(format!(
                                "invalid escape \\{}",
                                other as char
                            )))
                        }
                    }
                }
                _ => {
                    // Decode UTF-8 char starting at pos - 1
                    let start = self.pos - 1;
                    let s = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| SpecError::ParseError("invalid UTF-8 in JSON string".to_string()))?;
                    let ch = s.chars().next().unwrap();
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(SpecError::ParseError("unterminated string".to_string()))
    }

    fn parse_number(&mut self) -> Result<JsonValue, SpecError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| SpecError::ParseError("invalid number utf8".to_string()))?;
        if raw.is_empty() || raw == "-" {
            return Err(SpecError::ParseError(format!("malformed number at {start}")));
        }
        Ok(JsonValue::Number(raw.to_string()))
    }

    fn parse_array(&mut self) -> Result<JsonValue, SpecError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(SpecError::ParseError(format!(
                        "expected ',' or ']' at offset {}",
                        self.pos
                    )))
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, SpecError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(SpecError::ParseError(format!(
                    "expected ':' after key '{key}' at offset {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(SpecError::ParseError(format!(
                        "expected ',' or '}}' at offset {}",
                        self.pos
                    )))
                }
            }
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, SpecError> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(SpecError::ParseError(format!(
            "trailing characters at offset {}",
            parser.pos
        )));
    }
    Ok(val)
}

// ── Domain I v3.0 AlphaSpec Typed Structures ────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchedSlot {
    pub address: String,
    pub slot: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerSpec {
    pub watched_storage_slots: Vec<WatchedSlot>,
    pub watched_events: Vec<String>,
    pub block_cadence_eval: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SizingKind {
    ClosedFormU256,
    Brent1dRevmOverlay,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SizingModel {
    pub kind: SizingKind,
    pub envelope_min_wad: U256,
    pub envelope_max_wad: U256,
    pub max_evals: usize,
    pub convergence_tol_bps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicStep {
    pub op: String,
    pub to: Option<String>,
    pub selector: Option<String>,
    pub venue: Option<String>,
    pub asset: Option<String>,
    pub token_in: Option<String>,
    pub token_out: Option<String>,
    pub recipient: Option<String>,
    pub min_net_profit_wei: Option<U256>,
    pub zero_residual_approvals: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub flash_venue: String,
    pub atomic_steps: Vec<AtomicStep>,
    pub min_net_profit_wei: U256,
    pub zero_residual_approvals: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BacktestPolicy {
    pub lookback_blocks: u64,
    pub bribe_haircut_quantile: f64,
    pub latency_slip_modes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AlphaSpec {
    pub schema: String,
    pub spec_id: String,
    pub source_target_id: String,
    pub chora_witness_ref: String,
    pub logos_safety_receipt: String,
    pub chain_id: u64,
    pub numeraire: String,
    pub trigger_spec: TriggerSpec,
    pub sizing_model: SizingModel,
    pub execution_plan: ExecutionPlan,
    pub backtest_policy: BacktestPolicy,
}

fn is_valid_eth_address(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("0x") else {
        return false;
    };
    hex.len() == 40 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_selector(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("0x") else {
        return false;
    };
    hex.len() == 8 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Recursively scan raw JSON tree to reject any private keys or relay endpoints fail-closed.
pub fn audit_json_keyless_and_isolated(val: &JsonValue, path: &str) -> Result<(), SpecError> {
    match val {
        JsonValue::Object(map) => {
            for (k, v) in map {
                let lk = k.to_ascii_lowercase();
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if FORBIDDEN_SECRET_KEYS.iter().any(|fk| lk.contains(fk)) {
                    return Err(SpecError::CustodyKeyViolation(format!(
                        "forbidden private/signing key field '{child_path}' in keyless runner"
                    )));
                }
                if FORBIDDEN_RELAY_KEYS.iter().any(|fk| lk.contains(fk)) {
                    return Err(SpecError::CustodyRelayViolation(format!(
                        "forbidden relay/builder submission field '{child_path}' in network-isolated runner"
                    )));
                }
                audit_json_keyless_and_isolated(v, &child_path)?;
            }
        }
        JsonValue::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                audit_json_keyless_and_isolated(item, &format!("{path}[{idx}]"))?;
            }
        }
        JsonValue::String(s) => {
            let ls = s.to_ascii_lowercase();
            for tok in FORBIDDEN_RELAY_TOKENS {
                if ls.contains(tok) {
                    return Err(SpecError::CustodyRelayViolation(format!(
                        "forbidden relay/network endpoint token '{tok}' at '{path}'"
                    )));
                }
            }
            if ls.contains("-----begin private key") || ls.contains("private_key=") {
                return Err(SpecError::CustodyKeyViolation(format!(
                    "embedded private key material detected at '{path}'"
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

impl AlphaSpec {
    pub fn from_json_str(input: &str) -> Result<Self, SpecError> {
        let root = parse_json(input)?;
        Self::from_json_value(&root)
    }

    pub fn from_json_value(root: &JsonValue) -> Result<Self, SpecError> {
        // 1. Fail-closed keyless & network-isolation custody gate
        audit_json_keyless_and_isolated(root, "")?;

        let obj = root
            .as_object()
            .ok_or_else(|| SpecError::SchemaError("root must be a JSON object".to_string()))?;

        let schema = obj
            .get("schema")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| SpecError::SchemaError("missing 'schema'".to_string()))?
            .to_string();
        if schema != ALPHA_SPEC_SCHEMA {
            return Err(SpecError::SchemaError(format!(
                "unsupported schema '{schema}', expected '{ALPHA_SPEC_SCHEMA}'"
            )));
        }

        let spec_id = req_str(obj, "spec_id")?;
        let source_target_id = req_str(obj, "source_target_id")?;
        let chora_witness_ref = req_str(obj, "chora_witness_ref")?;
        let logos_safety_receipt = req_str(obj, "logos_safety_receipt")?;
        let chain_id = obj
            .get("chain_id")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| SpecError::SchemaError("missing or invalid 'chain_id'".to_string()))?;
        let numeraire = req_str(obj, "numeraire")?;
        if !is_valid_eth_address(&numeraire) {
            return Err(SpecError::SchemaError(format!(
                "invalid numeraire address '{numeraire}'"
            )));
        }

        // Trigger spec
        let trig_obj = obj
            .get("trigger_spec")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| SpecError::SchemaError("missing 'trigger_spec'".to_string()))?;
        let mut watched_storage_slots = Vec::new();
        if let Some(slots) = trig_obj.get("watched_storage_slots").and_then(JsonValue::as_array) {
            for item in slots {
                let so = item
                    .as_object()
                    .ok_or_else(|| SpecError::SchemaError("watched slot must be object".to_string()))?;
                let address = req_str(so, "address")?;
                if !is_valid_eth_address(&address) {
                    return Err(SpecError::SchemaError(format!(
                        "invalid watched slot address '{address}'"
                    )));
                }
                let slot = req_str(so, "slot")?;
                watched_storage_slots.push(WatchedSlot { address, slot });
            }
        }
        let mut watched_events = Vec::new();
        if let Some(evts) = trig_obj.get("watched_events").and_then(JsonValue::as_array) {
            for e in evts {
                if let Some(s) = e.as_str() {
                    watched_events.push(s.to_string());
                }
            }
        }
        let block_cadence_eval = trig_obj
            .get("block_cadence_eval")
            .and_then(JsonValue::as_str)
            .unwrap_or("on_slot_change")
            .to_string();

        // Sizing model
        let sz_obj = obj
            .get("sizing_model")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| SpecError::SchemaError("missing 'sizing_model'".to_string()))?;
        let kind_str = req_str(sz_obj, "kind")?;
        let kind = match kind_str.as_str() {
            "closed_form_u256" => SizingKind::ClosedFormU256,
            "brent_1d_revm_overlay" => SizingKind::Brent1dRevmOverlay,
            other => {
                return Err(SpecError::SchemaError(format!(
                    "unsupported sizing_model.kind '{other}'"
                )))
            }
        };
        let bounds = sz_obj
            .get("envelope_bounds_wad")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| SpecError::SchemaError("missing 'envelope_bounds_wad'".to_string()))?;
        if bounds.len() != 2 {
            return Err(SpecError::SchemaError(
                "'envelope_bounds_wad' must have exactly 2 elements".to_string(),
            ));
        }
        let envelope_min_wad = bounds[0]
            .as_u256()
            .ok_or_else(|| SpecError::SchemaError("invalid envelope_bounds_wad[0]".to_string()))?;
        let envelope_max_wad = bounds[1]
            .as_u256()
            .ok_or_else(|| SpecError::SchemaError("invalid envelope_bounds_wad[1]".to_string()))?;
        if envelope_min_wad > envelope_max_wad {
            return Err(SpecError::SchemaError(
                "envelope_bounds_wad[0] > envelope_bounds_wad[1]".to_string(),
            ));
        }
        let max_evals = sz_obj.get("max_evals").and_then(JsonValue::as_u64).unwrap_or(16) as usize;
        if max_evals == 0 || max_evals > 16 {
            return Err(SpecError::SchemaError(format!(
                "sizing_model.max_evals must be in 1..=16, got {max_evals}"
            )));
        }
        let convergence_tol_bps = sz_obj
            .get("convergence_tol_bps")
            .and_then(JsonValue::as_u64)
            .unwrap_or(5);

        // Execution plan & Stage 3 safety invariants
        let ep_obj = obj
            .get("execution_plan")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| SpecError::SchemaError("missing 'execution_plan'".to_string()))?;
        let flash_venue = req_str(ep_obj, "flash_venue")?;
        let raw_steps = ep_obj
            .get("atomic_steps")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| SpecError::SchemaError("missing 'atomic_steps'".to_string()))?;
        if raw_steps.is_empty() {
            return Err(SpecError::Stage3SafetyViolation(
                "execution_plan.atomic_steps cannot be empty".to_string(),
            ));
        }

        let mut atomic_steps = Vec::with_capacity(raw_steps.len());
        let mut found_post_invariants = false;
        let mut min_net_profit_wei = U256::ZERO;
        let mut zero_residual_approvals = false;

        for (idx, step_val) in raw_steps.iter().enumerate() {
            let so = step_val.as_object().ok_or_else(|| {
                SpecError::SchemaError(format!("atomic_steps[{idx}] must be object"))
            })?;
            let op = req_str(so, "op")?;
            let op_lower = op.to_ascii_lowercase();

            // SAB-MEV-04: Reject injected external transfer / arbitrary recipient steps
            if FORBIDDEN_EXEC_OPS.iter().any(|f| op_lower == *f) {
                return Err(SpecError::Stage3SafetyViolation(format!(
                    "forbidden transfer/approval op '{op}' at atomic_steps[{idx}]"
                )));
            }
            let recipient = so.get("recipient").and_then(JsonValue::as_str).map(String::from);
            if recipient.is_some() {
                return Err(SpecError::Stage3SafetyViolation(format!(
                    "injected external transfer recipient not allowed at atomic_steps[{idx}]"
                )));
            }

            let to = so.get("to").and_then(JsonValue::as_str).map(String::from);
            let selector = so.get("selector").and_then(JsonValue::as_str).map(String::from);

            // Stage 3: Calldata Offset Hardening — freeze target address & 4-byte selector
            if op == "call_target" {
                match (&to, &selector) {
                    (Some(t), Some(sel)) if is_valid_eth_address(t) && is_valid_selector(sel) => {}
                    _ => {
                        return Err(SpecError::Stage3SafetyViolation(format!(
                            "call_target at atomic_steps[{idx}] must have frozen 20-byte 'to' address and 4-byte 'selector'"
                        )));
                    }
                }
            }

            let step_min_profit = so.get("min_net_profit_wei").and_then(JsonValue::as_u256);
            let step_zero_approvals = so.get("zero_residual_approvals").and_then(JsonValue::as_bool);

            if op == "assert_post_invariants" {
                found_post_invariants = true;
                min_net_profit_wei = step_min_profit.ok_or_else(|| {
                    SpecError::Stage3SafetyViolation(
                        "assert_post_invariants missing valid 'min_net_profit_wei'".to_string(),
                    )
                })?;
                zero_residual_approvals = step_zero_approvals.unwrap_or(false);
            }

            atomic_steps.push(AtomicStep {
                op,
                to,
                selector,
                venue: so.get("venue").and_then(JsonValue::as_str).map(String::from),
                asset: so.get("asset").and_then(JsonValue::as_str).map(String::from),
                token_in: so.get("token_in").and_then(JsonValue::as_str).map(String::from),
                token_out: so.get("token_out").and_then(JsonValue::as_str).map(String::from),
                recipient,
                min_net_profit_wei: step_min_profit,
                zero_residual_approvals: step_zero_approvals,
            });
        }

        if !found_post_invariants {
            return Err(SpecError::Stage3SafetyViolation(
                "missing mandatory 'assert_post_invariants' step".to_string(),
            ));
        }
        if atomic_steps.last().map(|s| s.op.as_str()) != Some("assert_post_invariants") {
            return Err(SpecError::Stage3SafetyViolation(
                "'assert_post_invariants' must be the terminal step of atomic_steps".to_string(),
            ));
        }
        if min_net_profit_wei.is_zero() {
            return Err(SpecError::Stage3SafetyViolation(
                "Stage 3 principal/profit monotonicity violated: min_net_profit_wei must be > 0"
                    .to_string(),
            ));
        }
        if !zero_residual_approvals {
            return Err(SpecError::Stage3SafetyViolation(
                "Stage 3 zero-custody invariant violated: zero_residual_approvals must be true"
                    .to_string(),
            ));
        }

        // Backtest policy
        let bt_obj = obj
            .get("backtest_policy")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| SpecError::SchemaError("missing 'backtest_policy'".to_string()))?;
        let lookback_blocks = bt_obj
            .get("lookback_blocks")
            .and_then(JsonValue::as_u64)
            .unwrap_or(100_000);
        let bribe_haircut_quantile = bt_obj
            .get("bribe_haircut_quantile")
            .and_then(JsonValue::as_f64)
            .unwrap_or(0.75);
        if !(0.0..=1.0).contains(&bribe_haircut_quantile) {
            return Err(SpecError::SchemaError(
                "bribe_haircut_quantile must be in [0.0, 1.0]".to_string(),
            ));
        }
        let mut latency_slip_modes = Vec::new();
        if let Some(modes) = bt_obj.get("latency_slip_modes").and_then(JsonValue::as_array) {
            for m in modes {
                if let Some(s) = m.as_str() {
                    latency_slip_modes.push(s.to_string());
                }
            }
        }
        if latency_slip_modes.is_empty() {
            latency_slip_modes = vec![
                "exact_backrun".to_string(),
                "plus_1_tx".to_string(),
                "plus_1_block".to_string(),
            ];
        }

        Ok(Self {
            schema,
            spec_id,
            source_target_id,
            chora_witness_ref,
            logos_safety_receipt,
            chain_id,
            numeraire,
            trigger_spec: TriggerSpec {
                watched_storage_slots,
                watched_events,
                block_cadence_eval,
            },
            sizing_model: SizingModel {
                kind,
                envelope_min_wad,
                envelope_max_wad,
                max_evals,
                convergence_tol_bps,
            },
            execution_plan: ExecutionPlan {
                flash_venue,
                atomic_steps,
                min_net_profit_wei,
                zero_residual_approvals,
            },
            backtest_policy: BacktestPolicy {
                lookback_blocks,
                bribe_haircut_quantile,
                latency_slip_modes,
            },
        })
    }
}

fn req_str(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<String, SpecError> {
    map.get(key)
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or_else(|| SpecError::SchemaError(format!("missing or empty '{key}'")))
}
