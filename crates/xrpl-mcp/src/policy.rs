//! Agent-native transaction policy engine (`AgentPolicy`) and strict builders for
//! machine payment rails (`PaymentChannel*` and `Escrow*`).
//!
//! All checks are **fail-closed**: missing or non-numeric `Fee`/`Amount` fields, unknown
//! transaction types, blocked or non-allowlisted destinations, oversized spend/fees, and
//! missing or unsuccessful simulations are rejected deterministically.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use xrpl_crypto::{AccountId, PublicKey};

use crate::sandbox::MAX_SAFE_FEE_DROPS;

/// Default hard cap on XRP value per transaction (`100 XRP` = `100,000,000` drops).
pub const DEFAULT_MAX_XRP_PER_TX_DROPS: u64 = 100_000_000;

/// Default hard cap on transaction `Fee` (`0.1 XRP` = `100,000` drops).
pub const DEFAULT_MAX_FEE_DROPS: u64 = 100_000;

/// Maximum legal native XRP amount on XRPL (`100,000,000,000 XRP` in drops).
pub const MAX_XRP_DROPS: u64 = 100_000_000_000_000_000;

/// Minimum allowed `SettleDelay` for `PaymentChannelCreate` (60 seconds).
pub const MIN_CHANNEL_SETTLE_DELAY_SECS: u32 = 60;

/// Maximum allowed `SettleDelay` for `PaymentChannelCreate` (365 days in seconds).
pub const MAX_CHANNEL_SETTLE_DELAY_SECS: u32 = 31_536_000;

/// Maximum serialized DER length for an XRPL cryptocondition in bytes.
const MAX_CONDITION_BYTES: usize = 128;

/// Maximum serialized DER length for an XRPL cryptocondition fulfillment in bytes.
const MAX_FULFILLMENT_BYTES: usize = 256;

/// `tfRenew` flag for `PaymentChannelClaim`.
const TF_RENEW: u32 = 0x0001_0000;

/// `tfClose` flag for `PaymentChannelClaim`.
const TF_CLOSE: u32 = 0x0002_0000;

/// Default safe subset of XRPL transaction types permitted for autonomous agents.
pub const DEFAULT_ALLOWED_TX_TYPES: &[&str] = &[
    "Payment",
    "PaymentChannelCreate",
    "PaymentChannelFund",
    "PaymentChannelClaim",
    "EscrowCreate",
    "EscrowFinish",
    "OfferCreate",
    "OfferCancel",
];

const FORBIDDEN_SECRET_KEYS: &[&str] = &[
    "secret",
    "seed",
    "master_seed",
    "master_key",
    "private_key",
    "passphrase",
    "seed_hex",
    "mnemonic",
];

const MAX_DECIMAL_LEN: usize = 128;
const MAX_JSON_INSPECT_DEPTH: usize = 32;

fn find_forbidden_secret_key(val: &Value, depth: usize) -> Option<&str> {
    if depth > MAX_JSON_INSPECT_DEPTH {
        return Some("<nesting_depth_exceeded>");
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if FORBIDDEN_SECRET_KEYS
                    .iter()
                    .any(|forbidden| k.eq_ignore_ascii_case(forbidden))
                {
                    return Some(k.as_str());
                }
                if let Some(found) = find_forbidden_secret_key(v, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(arr) => {
            for item in arr {
                if let Some(found) = find_forbidden_secret_key(item, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn default_max_xrp_per_tx_drops() -> u64 {
    DEFAULT_MAX_XRP_PER_TX_DROPS
}

fn default_max_fee_drops() -> u64 {
    DEFAULT_MAX_FEE_DROPS
}

fn default_allowed_tx_types() -> Vec<String> {
    DEFAULT_ALLOWED_TX_TYPES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn default_require_simulation() -> bool {
    true
}

/// Deterministic guardrail policy evaluated against proposed XRPL transactions before
/// approving a signing handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPolicy {
    /// Hard cap on native XRP value per transaction (in drops).
    #[serde(default = "default_max_xrp_per_tx_drops")]
    pub max_xrp_per_tx_drops: u64,
    /// Hard cap on transaction `Fee` (in drops).
    #[serde(default = "default_max_fee_drops")]
    pub max_fee_drops: u64,
    /// Allowlist of permitted XRPL `TransactionType` names.
    #[serde(default = "default_allowed_tx_types")]
    pub allowed_tx_types: Vec<String>,
    /// Optional destination allowlist. Empty means any non-blocked destination is permitted.
    #[serde(default)]
    pub allowed_destinations: Vec<String>,
    /// Explicit destination denylist (always enforced, even if also present in allowlist).
    #[serde(default)]
    pub blocked_destinations: Vec<String>,
    /// When `true` (default), requires a passing simulation (`simulated_ok: true` and
    /// `engine_result == "tesSUCCESS"`) before approving signing handoff.
    #[serde(default = "default_require_simulation")]
    pub require_simulation: bool,
    /// When `false` (default, fail-closed), rejects `OfferCreate` transactions whose
    /// `TakerGets` leg is a non-XRP IOU so default policies cannot spend uncapped IOUs.
    #[serde(default)]
    pub allow_iou_offers: bool,
    /// Optional cap on the numeric `value` of an IOU `TakerGets` leg when `allow_iou_offers`
    /// is `true`. When `Some(cap)`, any IOU `TakerGets.value > cap` is rejected.
    #[serde(default)]
    pub max_iou_taker_gets_value: Option<String>,
    /// Optional allowlist of permitted IOU issuers (classic r-addresses) for `OfferCreate`.
    /// Empty means any non-blocked issuer is permitted (subject to `allow_iou_offers`).
    #[serde(default)]
    pub allowed_iou_issuers: Vec<String>,
    /// Explicit denylist of IOU issuers (classic r-addresses) for `OfferCreate`.
    /// Always enforced, even if also present in `allowed_iou_issuers`.
    #[serde(default)]
    pub blocked_iou_issuers: Vec<String>,
    /// When `false` (default, fail-closed), denies value-moving or untargeted transaction types
    /// without a verifiable `Destination` field (e.g. `PaymentChannelFund`, `PaymentChannelClaim`,
    /// `EscrowFinish`, `OfferCreate`; everything except destination-bearing txs and non-value
    /// cancellations like `OfferCancel` / `EscrowCancel`) whenever `allowed_destinations` is
    /// non-empty. Set to `true` to explicitly opt in.
    #[serde(default)]
    pub allow_untargeted_value_txs: bool,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            max_xrp_per_tx_drops: DEFAULT_MAX_XRP_PER_TX_DROPS,
            max_fee_drops: DEFAULT_MAX_FEE_DROPS,
            allowed_tx_types: default_allowed_tx_types(),
            allowed_destinations: Vec::new(),
            blocked_destinations: Vec::new(),
            require_simulation: true,
            allow_iou_offers: false,
            max_iou_taker_gets_value: None,
            allowed_iou_issuers: Vec::new(),
            blocked_iou_issuers: Vec::new(),
            allow_untargeted_value_txs: false,
        }
    }
}

/// Deterministic outcome of evaluating a transaction against an [`AgentPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerdict {
    /// `true` iff every policy guardrail passed with zero violations.
    pub allowed: bool,
    /// Human-readable list of policy violations (empty when `allowed == true`).
    pub reasons: Vec<String>,
    /// Effective native XRP value extracted from the transaction (in drops).
    pub effective_xrp_drops: u64,
    /// Transaction fee extracted from the transaction (in drops).
    pub fee_drops: u64,
}

impl AgentPolicy {
    /// Evaluates a proposed XRPL transaction JSON and optional simulation result against
    /// this policy using strict fail-closed validation.
    #[must_use]
    pub fn evaluate(&self, tx_json: &Value, sim_result: Option<&Value>) -> PolicyVerdict {
        let mut reasons = Vec::new();
        let mut effective_xrp_drops = 0u64;
        let mut fee_drops = 0u64;

        let Some(obj) = tx_json.as_object() else {
            return PolicyVerdict {
                allowed: false,
                reasons: vec!["tx_json must be a JSON object".to_owned()],
                effective_xrp_drops: 0,
                fee_drops: 0,
            };
        };

        // 1. Never allow secret material anywhere in transaction payloads (case-insensitive, recursive).
        if let Some(key) = find_forbidden_secret_key(tx_json, 0) {
            reasons.push(format!("tx_json contains forbidden secret field `{key}`"));
        }

        // 2. TransactionType allowlist check (fail-closed on missing/non-string/whitespace/unknown).
        let tx_type = match obj.get("TransactionType").and_then(Value::as_str) {
            Some(s) if !s.is_empty() && s == s.trim() => {
                if !self
                    .allowed_tx_types
                    .iter()
                    .any(|allowed| allowed.trim() == s)
                {
                    reasons.push(format!("TransactionType `{s}` is not permitted by policy"));
                }
                Some(s)
            }
            Some(_) => {
                reasons.push(
                    "`TransactionType` must not be empty or contain leading/trailing whitespace"
                        .to_owned(),
                );
                None
            }
            None => {
                reasons.push("missing or non-string `TransactionType`".to_owned());
                None
            }
        };

        // 3. Account validation (fail-closed on missing or invalid classic r-address).
        match obj.get("Account").and_then(Value::as_str) {
            Some(acct) if AccountId::from_base58(acct).is_ok() => {}
            Some(acct) => reasons.push(format!("invalid `Account` classic address `{acct}`")),
            None => reasons.push("missing or non-string `Account`".to_owned()),
        }

        // 4. Fee validation (strictly numeric drops required).
        match obj.get("Fee") {
            Some(fee_val) => match parse_strict_drops(fee_val, "Fee") {
                Ok(drops) => {
                    fee_drops = drops;
                    if drops > self.max_fee_drops {
                        reasons.push(format!(
                            "Fee {drops} drops exceeds policy max_fee_drops ({})",
                            self.max_fee_drops
                        ));
                    }
                }
                Err(e) => reasons.push(e),
            },
            None => reasons.push("missing required numeric `Fee`".to_owned()),
        }

        // 5. Amount / effective XRP value extraction & spend cap check.
        if let Some(tt) = tx_type {
            match extract_effective_xrp_drops(tt, obj, self) {
                Ok(drops) => {
                    effective_xrp_drops = drops;
                    if drops > self.max_xrp_per_tx_drops {
                        reasons.push(format!(
                            "effective XRP value {drops} drops exceeds policy max_xrp_per_tx_drops ({})",
                            self.max_xrp_per_tx_drops
                        ));
                    }
                }
                Err(e) => reasons.push(e),
            }
        }

        // 6. Destination validation, denylist, and optional allowlist.
        let requires_destination = matches!(
            tx_type,
            Some("Payment" | "PaymentChannelCreate" | "EscrowCreate" | "CheckCreate")
        );
        let non_value_untargeted_tx = matches!(
            tx_type,
            Some("OfferCancel" | "EscrowCancel" | "CheckCancel")
        );
        let untargeted_value_tx =
            tx_type.is_some() && !requires_destination && !non_value_untargeted_tx;
        if !self.allowed_destinations.is_empty()
            && untargeted_value_tx
            && !self.allow_untargeted_value_txs
        {
            reasons.push(format!(
                "{} has no verifiable `Destination` and is rejected when `allowed_destinations` is set (set `allow_untargeted_value_txs: true` to opt in)",
                tx_type.unwrap_or("transaction")
            ));
        }
        match obj.get("Destination") {
            Some(Value::String(dest)) => {
                if AccountId::from_base58(dest).is_err() {
                    reasons.push(format!("invalid `Destination` classic address `{dest}`"));
                } else {
                    if self.blocked_destinations.iter().any(|b| b.trim() == dest) {
                        reasons.push(format!(
                            "Destination `{dest}` is explicitly blocked by policy"
                        ));
                    }
                    if !self.allowed_destinations.is_empty()
                        && !self.allowed_destinations.iter().any(|a| a.trim() == dest)
                    {
                        reasons.push(format!(
                            "Destination `{dest}` is not in policy allowed_destinations"
                        ));
                    }
                }
            }
            Some(_) => {
                reasons.push("`Destination` must be a classic XRPL address string".to_owned())
            }
            None if requires_destination => {
                reasons.push(format!(
                    "missing required `Destination` for {}",
                    tx_type.unwrap_or("transaction")
                ));
            }
            None => {}
        }

        // 7. Simulation gate.
        if self.require_simulation {
            validate_simulation_gate(sim_result, &mut reasons);
        }

        PolicyVerdict {
            allowed: reasons.is_empty(),
            reasons,
            effective_xrp_drops,
            fee_drops,
        }
    }
}

fn validate_simulation_gate(sim_result: Option<&Value>, reasons: &mut Vec<String>) {
    let Some(sim) = sim_result else {
        reasons.push("simulation required by policy but no sim_result was provided".to_owned());
        return;
    };
    let Some(sim_obj) = sim.as_object() else {
        reasons.push("sim_result must be a JSON object".to_owned());
        return;
    };

    let is_rpc_xls69 = sim_obj.get("simulation_mode").and_then(Value::as_str) == Some("rpc_xls69");
    let nested_engine_result = if is_rpc_xls69 {
        sim_obj
            .get("result")
            .and_then(|r| {
                r.get("engine_result")
                    .or_else(|| r.pointer("/meta/TransactionResult"))
            })
            .and_then(Value::as_str)
    } else {
        None
    };
    let top_engine_result = sim_obj.get("engine_result").and_then(Value::as_str);

    // For rpc_xls69, treat the nested RPC result as authoritative and reject disagreement.
    if is_rpc_xls69 {
        let Some(nested_obj) = sim_obj.get("result").and_then(Value::as_object) else {
            reasons.push("simulation gate failed: rpc_xls69 missing `result` object".to_owned());
            return;
        };
        if nested_obj.get("error").is_some()
            || nested_obj.get("status").and_then(Value::as_str) == Some("error")
        {
            reasons.push("simulation gate failed: rpc_xls69 returned an RPC error".to_owned());
            return;
        }
        if let (Some(top), Some(nested)) = (top_engine_result, nested_engine_result) {
            if top != nested {
                reasons.push(format!(
                    "simulation gate failed: contradictory engine_result `{top}` vs nested `{nested}`"
                ));
                return;
            }
        }
    }

    let engine_result = if is_rpc_xls69 {
        nested_engine_result
    } else {
        top_engine_result
    };

    // Determine whether simulation explicitly reported success (fail-closed if missing).
    let simulated_ok = if let Some(v) = sim_obj.get("simulated_ok") {
        v.as_bool() == Some(true)
    } else if sim_obj.get("simulated").and_then(Value::as_bool) == Some(true) {
        sim_obj.get("success").and_then(Value::as_bool) == Some(true)
    } else if is_rpc_xls69 {
        engine_result == Some("tesSUCCESS")
    } else {
        false
    };

    if !simulated_ok {
        reasons.push(
            "simulation gate failed: `simulated_ok` must be true (or `simulated: true` with `success: true`)"
                .to_owned(),
        );
    }

    match engine_result {
        Some("tesSUCCESS") => {}
        Some(other) => reasons.push(format!(
            "simulation gate failed: engine_result is `{other}`, expected `tesSUCCESS`"
        )),
        None => {
            reasons.push("simulation gate failed: missing `engine_result` in sim_result".to_owned())
        }
    }
}

fn parse_strict_drops(val: &Value, field: &str) -> Result<u64, String> {
    let drops = match val {
        Value::String(s) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "`{field}` must be a non-negative numeric drops string"
                ));
            }
            s.parse::<u64>()
                .map_err(|_| format!("`{field}` drops integer overflow"))?
        }
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| format!("`{field}` must be a non-negative integer drops value"))?,
        _ => {
            return Err(format!(
                "`{field}` must be a numeric drops string or non-negative integer"
            ));
        }
    };
    if drops > MAX_XRP_DROPS {
        return Err(format!(
            "`{field}` ({drops} drops) exceeds maximum legal XRP supply ({MAX_XRP_DROPS} drops)"
        ));
    }
    Ok(drops)
}

fn parse_positive_drops(val: &Value, field: &str) -> Result<u64, String> {
    let drops = parse_strict_drops(val, field)?;
    if drops == 0 {
        return Err(format!("`{field}` must be > 0 drops"));
    }
    Ok(drops)
}

/// Exact normalized positive base-10 decimal (`d_0.d_1...d_k * 10^msb_exp` with
/// `d_0 != '0'` and `d_k != '0'`). Avoids `f64` precision loss on 16+ digit IOU values.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PositiveDecimal {
    msb_exp: i64,
    sig_digits: String,
}

impl Ord for PositiveDecimal {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.msb_exp
            .cmp(&other.msb_exp)
            .then_with(|| self.sig_digits.as_bytes().cmp(other.sig_digits.as_bytes()))
    }
}

impl PartialOrd for PositiveDecimal {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_positive_decimal(raw: &str, field: &str) -> Result<PositiveDecimal, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > MAX_DECIMAL_LEN {
        return Err(format!(
            "`{field}` must be a finite positive decimal number"
        ));
    }
    let s = if let Some(rest) = s.strip_prefix('+') {
        rest
    } else if s.starts_with('-') {
        return Err(format!(
            "`{field}` must be a finite positive decimal number"
        ));
    } else {
        s
    };

    let (mantissa, exp_part) = match s.find(['e', 'E']) {
        Some(idx) => {
            let exp_str = &s[idx + 1..];
            if exp_str.is_empty() {
                return Err(format!(
                    "`{field}` has invalid scientific notation exponent"
                ));
            }
            let exp_val: i64 = exp_str
                .parse()
                .map_err(|_| format!("`{field}` has invalid scientific notation exponent"))?;
            if !(-10_000..=10_000).contains(&exp_val) {
                return Err(format!("`{field}` exponent out of allowed range"));
            }
            (&s[..idx], exp_val)
        }
        None => (s, 0i64),
    };

    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return Err(format!("`{field}` is not a valid decimal number"));
            }
            (i, f)
        }
        None => (mantissa, ""),
    };

    if (int_part.is_empty() && frac_part.is_empty())
        || !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("`{field}` is not a valid decimal number"));
    }

    let mut all_digits = String::with_capacity(int_part.len() + frac_part.len());
    all_digits.push_str(int_part);
    all_digits.push_str(frac_part);

    let Some(first_nz) = all_digits.bytes().position(|b| b != b'0') else {
        return Err(format!(
            "`{field}` must be a finite positive decimal number"
        ));
    };
    let last_nz = all_digits
        .bytes()
        .rposition(|b| b != b'0')
        .unwrap_or(first_nz);
    let sig_digits = all_digits[first_nz..=last_nz].to_owned();

    let msb_exp = exp_part
        .checked_add(int_part.len() as i64)
        .and_then(|v| v.checked_sub(1))
        .and_then(|v| v.checked_sub(first_nz as i64))
        .ok_or_else(|| format!("`{field}` decimal exponent overflow"))?;

    Ok(PositiveDecimal {
        msb_exp,
        sig_digits,
    })
}

fn validate_iou_object<'a>(
    val: &'a Value,
    field: &str,
) -> Result<(&'a str, &'a str, PositiveDecimal), String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("`{field}` must be an XRP drops string or IOU object"))?;
    let currency = obj
        .get("currency")
        .and_then(Value::as_str)
        .filter(|s| {
            !s.is_empty()
                && *s == s.trim()
                && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        })
        .ok_or_else(|| {
            format!("`{field}.currency` must be a non-empty string without whitespace")
        })?;
    if currency.eq_ignore_ascii_case("XRP")
        || (currency.len() == 40
            && currency.eq_ignore_ascii_case("0000000000000000000000005852500000000000"))
    {
        return Err(format!(
            "`{field}` IOU object cannot use currency `XRP`; specify drops string instead"
        ));
    }
    let issuer = obj
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("`{field}.issuer` must be a classic XRPL address"))?;
    if AccountId::from_base58(issuer).is_err() {
        return Err(format!(
            "`{field}.issuer` is not a valid classic XRPL address"
        ));
    }
    let value_str = obj
        .get("value")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("`{field}.value` must be a numeric string"))?;
    let parsed = parse_positive_decimal(value_str, &format!("{field}.value"))?;
    Ok((issuer, value_str, parsed))
}

fn check_iou_issuer_policy(policy: &AgentPolicy, issuer: &str, field: &str) -> Result<(), String> {
    if policy
        .blocked_iou_issuers
        .iter()
        .any(|b| b.trim() == issuer)
        || policy
            .blocked_destinations
            .iter()
            .any(|b| b.trim() == issuer)
    {
        return Err(format!(
            "`{field}.issuer` `{issuer}` is explicitly blocked by policy"
        ));
    }
    if !policy.allowed_iou_issuers.is_empty()
        && !policy
            .allowed_iou_issuers
            .iter()
            .any(|a| a.trim() == issuer)
    {
        return Err(format!(
            "`{field}.issuer` `{issuer}` is not in policy allowed_iou_issuers"
        ));
    }
    Ok(())
}

fn extract_effective_xrp_drops(
    tx_type: &str,
    obj: &Map<String, Value>,
    policy: &AgentPolicy,
) -> Result<u64, String> {
    // Reject conflicting Amount + DeliverMax aliases.
    if let (Some(amt), Some(dm)) = (obj.get("Amount"), obj.get("DeliverMax")) {
        if amt != dm {
            return Err("tx_json specifies conflicting `Amount` and `DeliverMax`".to_owned());
        }
    }

    match tx_type {
        "Payment" => {
            let amt_val = obj
                .get("Amount")
                .or_else(|| obj.get("DeliverMax"))
                .ok_or_else(|| "missing required numeric `Amount` for Payment".to_owned())?;
            let mut drops = parse_strict_drops(amt_val, "Amount")?;
            if let Some(send_max) = obj.get("SendMax") {
                let sm_drops = parse_strict_drops(send_max, "SendMax")?;
                drops = drops.max(sm_drops);
            }
            if let Some(deliver_min) = obj.get("DeliverMin") {
                let dm_drops = parse_strict_drops(deliver_min, "DeliverMin")?;
                drops = drops.max(dm_drops);
            }
            Ok(drops)
        }
        "PaymentChannelCreate" | "PaymentChannelFund" | "EscrowCreate" => {
            let amt_val = obj
                .get("Amount")
                .ok_or_else(|| format!("missing required numeric `Amount` for {tx_type}"))?;
            parse_strict_drops(amt_val, "Amount")
        }
        "PaymentChannelClaim" => {
            let mut drops = 0u64;
            if let Some(amt_val) = obj.get("Amount") {
                drops = drops.max(parse_strict_drops(amt_val, "Amount")?);
            }
            if let Some(bal_val) = obj.get("Balance") {
                drops = drops.max(parse_strict_drops(bal_val, "Balance")?);
            }
            Ok(drops)
        }
        "OfferCreate" => {
            let taker_pays = obj
                .get("TakerPays")
                .ok_or_else(|| "missing required `TakerPays` for OfferCreate".to_owned())?;
            let taker_gets = obj
                .get("TakerGets")
                .ok_or_else(|| "missing required `TakerGets` for OfferCreate".to_owned())?;
            let mut drops = 0u64;
            if taker_pays.is_object() {
                let (issuer, _val_str, _val) = validate_iou_object(taker_pays, "TakerPays")?;
                check_iou_issuer_policy(policy, issuer, "TakerPays")?;
            } else {
                drops = drops.max(parse_strict_drops(taker_pays, "TakerPays")?);
            }
            if taker_gets.is_object() {
                let (issuer, val_str, parsed_val) = validate_iou_object(taker_gets, "TakerGets")?;
                if !policy.allow_iou_offers {
                    return Err(
                        "OfferCreate with non-XRP IOU `TakerGets` is rejected by policy (set `allow_iou_offers: true` to opt in)"
                            .to_owned(),
                    );
                }
                check_iou_issuer_policy(policy, issuer, "TakerGets")?;
                if let Some(ref cap_str) = policy.max_iou_taker_gets_value {
                    let cap = parse_positive_decimal(cap_str, "max_iou_taker_gets_value")?;
                    if parsed_val > cap {
                        return Err(format!(
                            "OfferCreate IOU `TakerGets.value` ({val_str}) exceeds policy max_iou_taker_gets_value ({cap_str})"
                        ));
                    }
                }
            } else {
                drops = drops.max(parse_strict_drops(taker_gets, "TakerGets")?);
            }
            Ok(drops)
        }
        "CheckCreate" => {
            let send_max = obj
                .get("SendMax")
                .ok_or_else(|| "missing required numeric `SendMax` for CheckCreate".to_owned())?;
            parse_strict_drops(send_max, "SendMax")
        }
        "CheckCash" => {
            let mut drops = 0u64;
            let mut has_amount = false;
            if let Some(amt_val) = obj.get("Amount") {
                drops = drops.max(parse_strict_drops(amt_val, "Amount")?);
                has_amount = true;
            }
            if let Some(dm_val) = obj.get("DeliverMin") {
                drops = drops.max(parse_strict_drops(dm_val, "DeliverMin")?);
                has_amount = true;
            }
            if !has_amount {
                return Err(
                    "missing required numeric `Amount` or `DeliverMin` for CheckCash".to_owned(),
                );
            }
            Ok(drops)
        }
        "EscrowFinish" | "EscrowCancel" | "OfferCancel" | "CheckCancel" => {
            if let Some(amt_val) = obj.get("Amount") {
                parse_strict_drops(amt_val, "Amount")
            } else {
                Ok(0)
            }
        }
        _ => Err(format!(
            "TransactionType `{tx_type}` has no XRP value extractor in AgentPolicy; cannot enforce max_xrp_per_tx_drops"
        )),
    }
}

pub(crate) fn reject_forbidden_secrets(args: &Value) -> Result<(), String> {
    if let Some(key) = find_forbidden_secret_key(args, 0) {
        return Err(format!(
            "refusing to accept `{key}`: challenger-mcp never handles private keys"
        ));
    }
    Ok(())
}

fn require_classic_address<'a>(args: &'a Value, field: &str) -> Result<&'a str, String> {
    let raw = args
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required parameter `{field}`"))?;
    AccountId::from_base58(raw)
        .map_err(|_| format!("invalid XRPL classic address for `{field}`: `{raw}`"))?;
    Ok(raw)
}

fn require_hex_64(args: &Value, field: &str) -> Result<String, String> {
    let raw = args
        .get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| format!("missing required parameter `{field}` (64-char hex)"))?;
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("`{field}` must be a 64-character hex string"));
    }
    Ok(raw.to_ascii_uppercase())
}

fn validate_public_key_hex(raw: &str, field: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 66 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "`{field}` must be a 66-character hex compressed XRPL public key (33 bytes)"
        ));
    }
    let bytes = hex::decode(trimmed).map_err(|_| format!("invalid hex for `{field}`"))?;
    PublicKey::from_slice(&bytes)
        .map_err(|_| format!("`{field}` is not a valid Ed25519 or secp256k1 XRPL public key"))?;
    Ok(trimmed.to_ascii_uppercase())
}

fn validate_hex_bytes(raw: &str, field: &str, max_bytes: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.len().is_multiple_of(2)
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!(
            "`{field}` must be a non-empty even-length hex string"
        ));
    }
    let byte_len = trimmed.len() / 2;
    if byte_len > max_bytes {
        return Err(format!(
            "`{field}` ({byte_len} bytes) exceeds maximum of {max_bytes} bytes"
        ));
    }
    Ok(trimmed.to_ascii_uppercase())
}

fn parse_optional_u32(args: &Value, field: &str) -> Result<Option<u32>, String> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .and_then(|u| u32::try_from(u).ok())
                .ok_or_else(|| format!("`{field}` must be an unsigned 32-bit integer"))?;
            Ok(Some(n))
        }
    }
}

fn parse_optional_positive_u32(args: &Value, field: &str) -> Result<Option<u32>, String> {
    match parse_optional_u32(args, field)? {
        Some(0) => Err(format!("`{field}` must be > 0")),
        other => Ok(other),
    }
}

fn apply_optional_fee(args: &Value, tx: &mut Map<String, Value>) -> Result<(), String> {
    if let Some(fee_val) = args.get("fee_drops").filter(|v| !v.is_null()) {
        let drops = parse_positive_drops(fee_val, "fee_drops")?;
        if drops > MAX_SAFE_FEE_DROPS {
            return Err(format!(
                "`fee_drops` ({drops}) exceeds safety cap ({MAX_SAFE_FEE_DROPS} drops)"
            ));
        }
        tx.insert("Fee".to_owned(), Value::String(drops.to_string()));
    }
    Ok(())
}

/// Validates parameters and builds an unsigned XRPL Payment Channel transaction JSON
/// (`PaymentChannelCreate`, `PaymentChannelFund`, or `PaymentChannelClaim`).
pub fn build_channel_tx_json(args: &Value) -> Result<Value, String> {
    reject_forbidden_secrets(args)?;
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "missing required parameter `action` (`create`, `fund`, or `claim`)".to_owned()
        })?;
    let account = require_classic_address(args, "account")?;

    let mut tx = Map::new();
    tx.insert("Account".to_owned(), json!(account));

    match action.to_ascii_lowercase().as_str() {
        "create" | "paymentchannelcreate" => {
            let destination = require_classic_address(args, "destination")?;
            if destination == account {
                return Err("`destination` must differ from `account`".to_owned());
            }
            let amount_val = args
                .get("amount_drops")
                .ok_or_else(|| "missing required parameter `amount_drops`".to_owned())?;
            let amount_drops = parse_positive_drops(amount_val, "amount_drops")?;

            let settle_delay = parse_optional_u32(args, "settle_delay")?
                .ok_or_else(|| "missing required parameter `settle_delay` (seconds)".to_owned())?;
            if !(MIN_CHANNEL_SETTLE_DELAY_SECS..=MAX_CHANNEL_SETTLE_DELAY_SECS)
                .contains(&settle_delay)
            {
                return Err(format!(
                    "`settle_delay` ({settle_delay}s) must be within [{MIN_CHANNEL_SETTLE_DELAY_SECS}, {MAX_CHANNEL_SETTLE_DELAY_SECS}] seconds"
                ));
            }

            let pk_raw = args
                .get("public_key")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required parameter `public_key` (66-hex)".to_owned())?;
            let public_key = validate_public_key_hex(pk_raw, "public_key")?;

            tx.insert("TransactionType".to_owned(), json!("PaymentChannelCreate"));
            tx.insert("Destination".to_owned(), json!(destination));
            tx.insert("Amount".to_owned(), json!(amount_drops.to_string()));
            tx.insert("SettleDelay".to_owned(), json!(settle_delay));
            tx.insert("PublicKey".to_owned(), json!(public_key));

            if let Some(cancel_after) = parse_optional_positive_u32(args, "cancel_after")? {
                tx.insert("CancelAfter".to_owned(), json!(cancel_after));
            }
            if let Some(tag) = parse_optional_u32(args, "destination_tag")? {
                tx.insert("DestinationTag".to_owned(), json!(tag));
            }
            if let Some(tag) = parse_optional_u32(args, "source_tag")? {
                tx.insert("SourceTag".to_owned(), json!(tag));
            }
        }
        "fund" | "paymentchannelfund" => {
            let channel = require_hex_64(args, "channel")?;
            let amount_val = args
                .get("amount_drops")
                .ok_or_else(|| "missing required parameter `amount_drops`".to_owned())?;
            let amount_drops = parse_positive_drops(amount_val, "amount_drops")?;

            tx.insert("TransactionType".to_owned(), json!("PaymentChannelFund"));
            tx.insert("Channel".to_owned(), json!(channel));
            tx.insert("Amount".to_owned(), json!(amount_drops.to_string()));

            if let Some(expiration) = parse_optional_positive_u32(args, "expiration")? {
                tx.insert("Expiration".to_owned(), json!(expiration));
            }
        }
        "claim" | "paymentchannelclaim" => {
            let channel = require_hex_64(args, "channel")?;
            let balance_drops = match args.get("balance_drops").filter(|v| !v.is_null()) {
                Some(v) => Some(parse_positive_drops(v, "balance_drops")?),
                None => None,
            };
            let amount_drops = match args.get("amount_drops").filter(|v| !v.is_null()) {
                Some(v) => Some(parse_positive_drops(v, "amount_drops")?),
                None => None,
            };
            if let (Some(bal), Some(amt)) = (balance_drops, amount_drops) {
                if bal > amt {
                    return Err(format!(
                        "`balance_drops` ({bal}) cannot exceed `amount_drops` ({amt})"
                    ));
                }
            }

            let signature = match args.get("signature").filter(|v| !v.is_null()) {
                Some(Value::String(s)) => Some(validate_hex_bytes(s, "signature", 128)?),
                Some(_) => return Err("`signature` must be a hex string".to_owned()),
                None => None,
            };
            let public_key = match args.get("public_key").filter(|v| !v.is_null()) {
                Some(Value::String(s)) => Some(validate_public_key_hex(s, "public_key")?),
                Some(_) => return Err("`public_key` must be a 66-char hex string".to_owned()),
                None => None,
            };
            if signature.is_some() && public_key.is_none() {
                return Err(
                    "`public_key` is required when `signature` is provided on PaymentChannelClaim"
                        .to_owned(),
                );
            }

            let renew = match args.get("renew") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err("`renew` must be a boolean".to_owned()),
            };
            let close = match args.get("close") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err("`close` must be a boolean".to_owned()),
            };

            tx.insert("TransactionType".to_owned(), json!("PaymentChannelClaim"));
            tx.insert("Channel".to_owned(), json!(channel));
            if let Some(bal) = balance_drops {
                tx.insert("Balance".to_owned(), json!(bal.to_string()));
            }
            if let Some(amt) = amount_drops {
                tx.insert("Amount".to_owned(), json!(amt.to_string()));
            }
            if let Some(sig) = signature {
                tx.insert("Signature".to_owned(), json!(sig));
            }
            if let Some(pk) = public_key {
                tx.insert("PublicKey".to_owned(), json!(pk));
            }
            if renew && close {
                return Err(
                    "PaymentChannelClaim cannot set both `renew` and `close` simultaneously"
                        .to_owned(),
                );
            }
            let mut flags = 0u32;
            if renew {
                flags |= TF_RENEW;
            }
            if close {
                flags |= TF_CLOSE;
            }
            if flags != 0 {
                tx.insert("Flags".to_owned(), json!(flags));
            }
        }
        other => {
            return Err(format!(
                "unsupported channel action `{other}`: expected `create`, `fund`, or `claim`"
            ));
        }
    }

    apply_optional_fee(args, &mut tx)?;
    Ok(Value::Object(tx))
}

/// Validates parameters and builds an unsigned XRPL Escrow transaction JSON
/// (`EscrowCreate`, `EscrowFinish`, or `EscrowCancel`).
pub fn build_escrow_tx_json(args: &Value) -> Result<Value, String> {
    reject_forbidden_secrets(args)?;
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "missing required parameter `action` (`create`, `finish`, or `cancel`)".to_owned()
        })?;
    let account = require_classic_address(args, "account")?;

    let mut tx = Map::new();
    tx.insert("Account".to_owned(), json!(account));

    match action.to_ascii_lowercase().as_str() {
        "create" | "escrowcreate" => {
            let destination = require_classic_address(args, "destination")?;
            let amount_val = args
                .get("amount_drops")
                .ok_or_else(|| "missing required parameter `amount_drops`".to_owned())?;
            let amount_drops = parse_positive_drops(amount_val, "amount_drops")?;

            let finish_after = parse_optional_positive_u32(args, "finish_after")?;
            let cancel_after = parse_optional_positive_u32(args, "cancel_after")?;
            let condition = match args.get("condition").filter(|v| !v.is_null()) {
                Some(Value::String(s)) => {
                    Some(validate_hex_bytes(s, "condition", MAX_CONDITION_BYTES)?)
                }
                Some(_) => return Err("`condition` must be a hex string".to_owned()),
                None => None,
            };

            if finish_after.is_none() && cancel_after.is_none() {
                return Err(
                    "EscrowCreate requires at least one time bound (`finish_after` or `cancel_after`)"
                        .to_owned(),
                );
            }
            if finish_after.is_none() && condition.is_none() {
                return Err(
                    "EscrowCreate requires at least one of `finish_after` or `condition`"
                        .to_owned(),
                );
            }
            if let (Some(fa), Some(ca)) = (finish_after, cancel_after) {
                if ca <= fa {
                    return Err(format!(
                        "`cancel_after` ({ca}) must be strictly greater than `finish_after` ({fa})"
                    ));
                }
            }

            tx.insert("TransactionType".to_owned(), json!("EscrowCreate"));
            tx.insert("Destination".to_owned(), json!(destination));
            tx.insert("Amount".to_owned(), json!(amount_drops.to_string()));
            if let Some(fa) = finish_after {
                tx.insert("FinishAfter".to_owned(), json!(fa));
            }
            if let Some(ca) = cancel_after {
                tx.insert("CancelAfter".to_owned(), json!(ca));
            }
            if let Some(cond) = condition {
                tx.insert("Condition".to_owned(), json!(cond));
            }
            if let Some(tag) = parse_optional_u32(args, "destination_tag")? {
                tx.insert("DestinationTag".to_owned(), json!(tag));
            }
            if let Some(tag) = parse_optional_u32(args, "source_tag")? {
                tx.insert("SourceTag".to_owned(), json!(tag));
            }
        }
        "finish" | "escrowfinish" => {
            let owner = require_classic_address(args, "owner")?;
            let offer_sequence = parse_optional_positive_u32(args, "offer_sequence")?
                .ok_or_else(|| "missing required parameter `offer_sequence` (> 0)".to_owned())?;

            let condition = match args.get("condition").filter(|v| !v.is_null()) {
                Some(Value::String(s)) => {
                    Some(validate_hex_bytes(s, "condition", MAX_CONDITION_BYTES)?)
                }
                Some(_) => return Err("`condition` must be a hex string".to_owned()),
                None => None,
            };
            let fulfillment = match args.get("fulfillment").filter(|v| !v.is_null()) {
                Some(Value::String(s)) => {
                    Some(validate_hex_bytes(s, "fulfillment", MAX_FULFILLMENT_BYTES)?)
                }
                Some(_) => return Err("`fulfillment` must be a hex string".to_owned()),
                None => None,
            };
            if condition.is_some() != fulfillment.is_some() {
                return Err(
                    "EscrowFinish requires both `condition` and `fulfillment` together, or neither"
                        .to_owned(),
                );
            }

            tx.insert("TransactionType".to_owned(), json!("EscrowFinish"));
            tx.insert("Owner".to_owned(), json!(owner));
            tx.insert("OfferSequence".to_owned(), json!(offer_sequence));
            if let Some(cond) = condition {
                tx.insert("Condition".to_owned(), json!(cond));
            }
            if let Some(ful) = fulfillment {
                tx.insert("Fulfillment".to_owned(), json!(ful));
            }
        }
        "cancel" | "escrowcancel" => {
            let owner = require_classic_address(args, "owner")?;
            let offer_sequence = parse_optional_positive_u32(args, "offer_sequence")?
                .ok_or_else(|| "missing required parameter `offer_sequence` (> 0)".to_owned())?;

            tx.insert("TransactionType".to_owned(), json!("EscrowCancel"));
            tx.insert("Owner".to_owned(), json!(owner));
            tx.insert("OfferSequence".to_owned(), json!(offer_sequence));
        }
        other => {
            return Err(format!(
                "unsupported escrow action `{other}`: expected `create`, `finish`, or `cancel`"
            ));
        }
    }

    apply_optional_fee(args, &mut tx)?;
    Ok(Value::Object(tx))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
    const BOB: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
    const VALID_ED_PK: &str = "ED04EEC318D6B15C512EF26C8D1271E22F3F552F542C2F67B1B036CD24DC2D1DAE";
    const VALID_CHAN_ID: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    fn charlie_addr() -> String {
        AccountId([0x42; 20]).to_base58()
    }

    fn ok_sim() -> Value {
        json!({
            "simulated_ok": true,
            "engine_result": "tesSUCCESS"
        })
    }

    fn base_payment() -> Value {
        json!({
            "TransactionType": "Payment",
            "Account": ALICE,
            "Destination": BOB,
            "Amount": "5000000",
            "Fee": "12"
        })
    }

    #[test]
    fn policy_allows_valid_payment_with_passing_simulation() {
        let policy = AgentPolicy::default();
        let verdict = policy.evaluate(&base_payment(), Some(&ok_sim()));
        assert!(verdict.allowed, "unexpected reasons: {:?}", verdict.reasons);
        assert!(verdict.reasons.is_empty());
        assert_eq!(verdict.effective_xrp_drops, 5_000_000);
        assert_eq!(verdict.fee_drops, 12);
    }

    #[test]
    fn policy_fail_closed_on_missing_or_non_numeric_fee_and_amount() {
        let policy = AgentPolicy::default();

        // Missing Fee
        let v_no_fee = policy.evaluate(
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000"
            }),
            Some(&ok_sim()),
        );
        assert!(!v_no_fee.allowed);
        assert!(v_no_fee.reasons.iter().any(|r| r.contains("Fee")));

        // Non-numeric Fee
        for bad_fee in [
            json!("abc"),
            json!("-10"),
            json!("+10"),
            json!(""),
            json!(null),
        ] {
            let v = policy.evaluate(
                &json!({
                    "TransactionType": "Payment",
                    "Account": ALICE,
                    "Destination": BOB,
                    "Amount": "1000",
                    "Fee": bad_fee
                }),
                Some(&ok_sim()),
            );
            assert!(!v.allowed, "expected bad fee {bad_fee} to be rejected");
        }

        // Missing Amount
        let v_no_amt = policy.evaluate(
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Fee": "12"
            }),
            Some(&ok_sim()),
        );
        assert!(!v_no_amt.allowed);
        assert!(v_no_amt.reasons.iter().any(|r| r.contains("Amount")));

        // Non-numeric Amount
        for bad_amt in [
            json!("10.5"),
            json!("nope"),
            json!(-5),
            json!(null),
            json!({}),
        ] {
            let v = policy.evaluate(
                &json!({
                    "TransactionType": "Payment",
                    "Account": ALICE,
                    "Destination": BOB,
                    "Amount": bad_amt,
                    "Fee": "12"
                }),
                Some(&ok_sim()),
            );
            assert!(!v.allowed, "expected bad amount {bad_amt} to be rejected");
        }
    }

    #[test]
    fn policy_enforces_spend_cap_fee_cap_and_tx_type_allowlist() {
        let policy = AgentPolicy {
            max_xrp_per_tx_drops: 10_000_000,
            max_fee_drops: 50,
            ..AgentPolicy::default()
        };

        // Oversized amount
        let v_amt = policy.evaluate(
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "10000001",
                "Fee": "12"
            }),
            Some(&ok_sim()),
        );
        assert!(!v_amt.allowed);
        assert_eq!(v_amt.effective_xrp_drops, 10_000_001);
        assert!(v_amt
            .reasons
            .iter()
            .any(|r| r.contains("max_xrp_per_tx_drops")));

        // Oversized fee
        let v_fee = policy.evaluate(
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000",
                "Fee": "51"
            }),
            Some(&ok_sim()),
        );
        assert!(!v_fee.allowed);
        assert_eq!(v_fee.fee_drops, 51);
        assert!(v_fee.reasons.iter().any(|r| r.contains("max_fee_drops")));

        // Disallowed tx type (e.g. AccountSet / SetRegularKey / AccountDelete)
        let v_type = policy.evaluate(
            &json!({
                "TransactionType": "SetRegularKey",
                "Account": ALICE,
                "Fee": "12"
            }),
            Some(&ok_sim()),
        );
        assert!(!v_type.allowed);
        assert!(v_type.reasons.iter().any(|r| r.contains("SetRegularKey")));
    }

    #[test]
    fn policy_enforces_destination_allowlist_and_denylist() {
        let charlie = charlie_addr();
        let policy = AgentPolicy {
            allowed_destinations: vec![BOB.to_owned()],
            blocked_destinations: vec![charlie.clone()],
            ..AgentPolicy::default()
        };

        // Allowed destination passes
        assert!(policy.evaluate(&base_payment(), Some(&ok_sim())).allowed);

        // Non-allowlisted destination fails
        let v_other = policy.evaluate(
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": charlie,
                "Amount": "1000",
                "Fee": "12"
            }),
            Some(&ok_sim()),
        );
        assert!(!v_other.allowed);
        assert!(v_other.reasons.iter().any(|r| r.contains("blocked")));
        assert!(v_other
            .reasons
            .iter()
            .any(|r| r.contains("allowed_destinations")));

        // Explicit denylist overrides allowlist if both contain the same address
        let conflict_policy = AgentPolicy {
            allowed_destinations: vec![BOB.to_owned()],
            blocked_destinations: vec![BOB.to_owned()],
            ..AgentPolicy::default()
        };
        assert!(
            !conflict_policy
                .evaluate(&base_payment(), Some(&ok_sim()))
                .allowed
        );
    }

    #[test]
    fn policy_enforces_simulation_gate() {
        let policy = AgentPolicy::default();

        // Missing sim_result -> rejected
        let v_none = policy.evaluate(&base_payment(), None);
        assert!(!v_none.allowed);
        assert!(v_none
            .reasons
            .iter()
            .any(|r| r.contains("simulation required")));

        // simulated_ok: false -> rejected even if engine_result says tesSUCCESS
        let v_not_ok = policy.evaluate(
            &base_payment(),
            Some(&json!({ "simulated_ok": false, "engine_result": "tesSUCCESS" })),
        );
        assert!(!v_not_ok.allowed);

        // Failed TER -> rejected
        let v_tec = policy.evaluate(
            &base_payment(),
            Some(&json!({ "simulated_ok": true, "engine_result": "tecUNFUNDED_PAYMENT" })),
        );
        assert!(!v_tec.allowed);
        assert!(v_tec
            .reasons
            .iter()
            .any(|r| r.contains("tecUNFUNDED_PAYMENT")));

        // Missing simulated_ok -> rejected (fail-closed)
        let v_missing_flag = policy.evaluate(
            &base_payment(),
            Some(&json!({ "engine_result": "tesSUCCESS" })),
        );
        assert!(!v_missing_flag.allowed);

        // Output shape of simulate_tx_sync -> accepted
        let v_local_sim = policy.evaluate(
            &base_payment(),
            Some(&json!({ "simulated": true, "success": true, "engine_result": "tesSUCCESS" })),
        );
        assert!(v_local_sim.allowed);

        // When require_simulation is false, None sim_result is allowed
        let relaxed = AgentPolicy {
            require_simulation: false,
            ..AgentPolicy::default()
        };
        assert!(relaxed.evaluate(&base_payment(), None).allowed);
    }

    #[test]
    fn channel_builder_validates_create_fund_and_claim() {
        // Valid create
        let create = build_channel_tx_json(&json!({
            "action": "create",
            "account": ALICE,
            "destination": BOB,
            "amount_drops": "10000000",
            "settle_delay": 3600,
            "public_key": VALID_ED_PK,
            "fee_drops": "15"
        }))
        .unwrap();
        assert_eq!(create["TransactionType"], "PaymentChannelCreate");
        assert_eq!(create["Amount"], "10000000");
        assert_eq!(create["SettleDelay"], 3600);
        assert_eq!(create["Fee"], "15");

        // Rejects invalid settle_delay (too low / too high), zero amount, self-destination, bad pubkey
        assert!(build_channel_tx_json(&json!({
            "action": "create",
            "account": ALICE,
            "destination": BOB,
            "amount_drops": "1000",
            "settle_delay": 10,
            "public_key": VALID_ED_PK
        }))
        .unwrap_err()
        .contains("settle_delay"));

        assert!(build_channel_tx_json(&json!({
            "action": "create",
            "account": ALICE,
            "destination": ALICE,
            "amount_drops": "1000",
            "settle_delay": 300,
            "public_key": VALID_ED_PK
        }))
        .unwrap_err()
        .contains("differ"));

        assert!(build_channel_tx_json(&json!({
            "action": "create",
            "account": ALICE,
            "destination": BOB,
            "amount_drops": "0",
            "settle_delay": 300,
            "public_key": VALID_ED_PK
        }))
        .unwrap_err()
        .contains("> 0"));

        // Valid fund
        let fund = build_channel_tx_json(&json!({
            "action": "fund",
            "account": ALICE,
            "channel": VALID_CHAN_ID,
            "amount_drops": 5_000_000u64,
            "expiration": 810_000_000u32
        }))
        .unwrap();
        assert_eq!(fund["TransactionType"], "PaymentChannelFund");
        assert_eq!(fund["Amount"], "5000000");

        // Valid claim with close flag
        let claim = build_channel_tx_json(&json!({
            "action": "claim",
            "account": BOB,
            "channel": VALID_CHAN_ID,
            "balance_drops": "2000000",
            "amount_drops": "5000000",
            "close": true
        }))
        .unwrap();
        assert_eq!(claim["TransactionType"], "PaymentChannelClaim");
        assert_eq!(claim["Flags"], TF_CLOSE);

        // Claim rejects balance_drops > amount_drops
        assert!(build_channel_tx_json(&json!({
            "action": "claim",
            "account": BOB,
            "channel": VALID_CHAN_ID,
            "balance_drops": "6000000",
            "amount_drops": "5000000"
        }))
        .unwrap_err()
        .contains("cannot exceed"));

        // Claim rejects signature without public_key
        assert!(build_channel_tx_json(&json!({
            "action": "claim",
            "account": BOB,
            "channel": VALID_CHAN_ID,
            "signature": "AABBCCDD"
        }))
        .unwrap_err()
        .contains("public_key"));
    }

    #[test]
    fn escrow_builder_validates_create_finish_and_cancel() {
        // Valid create with finish_after & cancel_after
        let create = build_escrow_tx_json(&json!({
            "action": "create",
            "account": ALICE,
            "destination": BOB,
            "amount_drops": "25000000",
            "finish_after": 810_000_000u32,
            "cancel_after": 810_086_400u32
        }))
        .unwrap();
        assert_eq!(create["TransactionType"], "EscrowCreate");
        assert_eq!(create["Amount"], "25000000");
        assert_eq!(create["FinishAfter"], 810_000_000);
        assert_eq!(create["CancelAfter"], 810_086_400);

        // Rejects create with neither finish_after nor condition
        assert!(build_escrow_tx_json(&json!({
            "action": "create",
            "account": ALICE,
            "destination": BOB,
            "amount_drops": "25000000"
        }))
        .unwrap_err()
        .contains("finish_after"));

        // Rejects cancel_after <= finish_after
        assert!(build_escrow_tx_json(&json!({
            "action": "create",
            "account": ALICE,
            "destination": BOB,
            "amount_drops": "25000000",
            "finish_after": 810_000_000u32,
            "cancel_after": 810_000_000u32
        }))
        .unwrap_err()
        .contains("strictly greater"));

        // Valid finish (time-based, no condition/fulfillment)
        let finish = build_escrow_tx_json(&json!({
            "action": "finish",
            "account": BOB,
            "owner": ALICE,
            "offer_sequence": 42
        }))
        .unwrap();
        assert_eq!(finish["TransactionType"], "EscrowFinish");
        assert_eq!(finish["Owner"], ALICE);
        assert_eq!(finish["OfferSequence"], 42);

        // Rejects finish with condition but no fulfillment
        assert!(build_escrow_tx_json(&json!({
            "action": "finish",
            "account": BOB,
            "owner": ALICE,
            "offer_sequence": 42,
            "condition": "A0258020E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855810100"
        }))
        .unwrap_err()
        .contains("together"));

        // Valid cancel
        let cancel = build_escrow_tx_json(&json!({
            "action": "cancel",
            "account": ALICE,
            "owner": ALICE,
            "offer_sequence": 42
        }))
        .unwrap();
        assert_eq!(cancel["TransactionType"], "EscrowCancel");
        assert_eq!(cancel["OfferSequence"], 42);

        // Rejects invalid classic address
        assert!(build_escrow_tx_json(&json!({
            "action": "cancel",
            "account": "not-an-r-address",
            "owner": ALICE,
            "offer_sequence": 42
        }))
        .unwrap_err()
        .contains("invalid XRPL classic address"));
    }

    #[test]
    fn policy_rejects_iou_taker_gets_offer_create_by_default_and_enforces_opt_in_caps() {
        let iou_sell_tx = json!({
            "TransactionType": "OfferCreate",
            "Account": ALICE,
            "TakerGets": {
                "currency": "USD",
                "issuer": BOB,
                "value": "1000000"
            },
            "TakerPays": "1",
            "Fee": "12"
        });

        // 1. Default policy fails closed on non-XRP IOU TakerGets.
        let default_verdict = AgentPolicy::default().evaluate(&iou_sell_tx, Some(&ok_sim()));
        assert!(
            !default_verdict.allowed,
            "default policy must reject IOU TakerGets"
        );
        assert!(
            default_verdict
                .reasons
                .iter()
                .any(|r| r.contains("allow_iou_offers")),
            "expected allow_iou_offers reason, got: {:?}",
            default_verdict.reasons
        );

        // 2. Opt-in policy enforces max_iou_taker_gets_value and issuer allowlist/denylist.
        let capped_policy = AgentPolicy {
            allow_iou_offers: true,
            max_iou_taker_gets_value: Some("500".to_owned()),
            allowed_iou_issuers: vec![BOB.to_owned()],
            ..AgentPolicy::default()
        };
        let over_cap = capped_policy.evaluate(&iou_sell_tx, Some(&ok_sim()));
        assert!(!over_cap.allowed);
        assert!(over_cap
            .reasons
            .iter()
            .any(|r| r.contains("max_iou_taker_gets_value")));

        let within_cap_tx = json!({
            "TransactionType": "OfferCreate",
            "Account": ALICE,
            "TakerGets": {
                "currency": "USD",
                "issuer": BOB,
                "value": "250"
            },
            "TakerPays": "1000000",
            "Fee": "12"
        });
        assert!(
            capped_policy
                .evaluate(&within_cap_tx, Some(&ok_sim()))
                .allowed
        );

        // 3. Explicit issuer denylist overrides allowlist.
        let blocked_issuer_policy = AgentPolicy {
            blocked_iou_issuers: vec![BOB.to_owned()],
            ..capped_policy
        };
        let v_blocked = blocked_issuer_policy.evaluate(&within_cap_tx, Some(&ok_sim()));
        assert!(!v_blocked.allowed);
        assert!(v_blocked.reasons.iter().any(|r| r.contains("blocked")));

        // 4. Exact decimal comparison preserves 16-digit precision (where f64 rounds 9007199254740993 == 9007199254740992).
        let precise_policy = AgentPolicy {
            allow_iou_offers: true,
            max_iou_taker_gets_value: Some("9007199254740992".to_owned()),
            allowed_iou_issuers: vec![BOB.to_owned()],
            ..AgentPolicy::default()
        };
        let exact_cap_tx = json!({
            "TransactionType": "OfferCreate",
            "Account": ALICE,
            "TakerGets": {
                "currency": "USD",
                "issuer": BOB,
                "value": "9007199254740992"
            },
            "TakerPays": "1000000",
            "Fee": "12"
        });
        assert!(
            precise_policy
                .evaluate(&exact_cap_tx, Some(&ok_sim()))
                .allowed
        );

        let over_by_one_tx = json!({
            "TransactionType": "OfferCreate",
            "Account": ALICE,
            "TakerGets": {
                "currency": "USD",
                "issuer": BOB,
                "value": "9007199254740993"
            },
            "TakerPays": "1000000",
            "Fee": "12"
        });
        let v_over_one = precise_policy.evaluate(&over_by_one_tx, Some(&ok_sim()));
        assert!(
            !v_over_one.allowed,
            "9007199254740993 must exceed cap 9007199254740992 without f64 rounding"
        );
        assert!(v_over_one
            .reasons
            .iter()
            .any(|r| r.contains("max_iou_taker_gets_value")));
    }

    #[test]
    fn policy_denies_payment_channel_fund_and_offer_create_when_allowed_destinations_set() {
        let policy = AgentPolicy {
            allowed_destinations: vec![BOB.to_owned()],
            ..AgentPolicy::default()
        };

        let fund_tx = json!({
            "TransactionType": "PaymentChannelFund",
            "Account": ALICE,
            "Channel": VALID_CHAN_ID,
            "Amount": "50000000",
            "Fee": "12"
        });
        let v_fund = policy.evaluate(&fund_tx, Some(&ok_sim()));
        assert!(
            !v_fund.allowed,
            "PaymentChannelFund must be denied when allowed_destinations is non-empty"
        );
        assert!(v_fund
            .reasons
            .iter()
            .any(|r| r.contains("PaymentChannelFund") && r.contains("allowed_destinations")));

        // Injecting a spoofed Destination field must not bypass the restriction.
        let spoofed_fund_tx = json!({
            "TransactionType": "PaymentChannelFund",
            "Account": ALICE,
            "Destination": BOB,
            "Channel": VALID_CHAN_ID,
            "Amount": "50000000",
            "Fee": "12"
        });
        assert!(!policy.evaluate(&spoofed_fund_tx, Some(&ok_sim())).allowed);

        let offer_tx = json!({
            "TransactionType": "OfferCreate",
            "Account": ALICE,
            "TakerGets": "50000000",
            "TakerPays": {
                "currency": "USD",
                "issuer": BOB,
                "value": "10"
            },
            "Fee": "12"
        });
        let v_offer = policy.evaluate(&offer_tx, Some(&ok_sim()));
        assert!(
            !v_offer.allowed,
            "OfferCreate must be denied when allowed_destinations is non-empty"
        );
        assert!(v_offer
            .reasons
            .iter()
            .any(|r| r.contains("OfferCreate") && r.contains("allowed_destinations")));

        // Explicitly opting in via allow_untargeted_value_txs permits both.
        let opt_in = AgentPolicy {
            allow_untargeted_value_txs: true,
            ..policy
        };
        assert!(opt_in.evaluate(&fund_tx, Some(&ok_sim())).allowed);
        assert!(opt_in.evaluate(&offer_tx, Some(&ok_sim())).allowed);
    }

    #[test]
    fn policy_rejects_case_variant_and_nested_secret_fields() {
        let policy = AgentPolicy::default();
        for bad_tx in [
            json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000",
                "Fee": "12",
                "Secret": "sEdT..."
            }),
            json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000",
                "Fee": "12",
                "PRIVATE_KEY": "deadbeef"
            }),
            json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000",
                "Fee": "12",
                "Memos": [{"Memo": {"seed_hex": "001122"}}]
            }),
            json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000",
                "Fee": "12",
                "Memos": [{"Memo": {"Mnemonic": "word1 word2"}}]
            }),
        ] {
            let v = policy.evaluate(&bad_tx, Some(&ok_sim()));
            assert!(
                !v.allowed,
                "expected secret payload to be rejected: {bad_tx}"
            );
            assert!(
                v.reasons.iter().any(|r| r.contains("forbidden secret")),
                "expected forbidden secret reason, got: {:?}",
                v.reasons
            );
        }
    }

    #[test]
    fn policy_rejects_whitespace_bypass_deliver_min_and_conflicting_deliver_max() {
        let policy = AgentPolicy {
            max_xrp_per_tx_drops: 10_000_000,
            blocked_destinations: vec![format!("  {BOB}  ")],
            ..AgentPolicy::default()
        };

        // Whitespace in policy blocked_destinations still blocks BOB.
        let v_blocked = policy.evaluate(&base_payment(), Some(&ok_sim()));
        assert!(!v_blocked.allowed);
        assert!(v_blocked.reasons.iter().any(|r| r.contains("blocked")));

        // Leading/trailing whitespace in TransactionType is rejected.
        let base_policy = AgentPolicy {
            max_xrp_per_tx_drops: 10_000_000,
            ..AgentPolicy::default()
        };
        let v_ws_tt = base_policy.evaluate(
            &json!({
                "TransactionType": " Payment ",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000",
                "Fee": "12"
            }),
            Some(&ok_sim()),
        );
        assert!(!v_ws_tt.allowed);

        // DeliverMin exceeding max_xrp_per_tx_drops is rejected.
        let v_dm = base_policy.evaluate(
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000",
                "DeliverMin": "10000001",
                "Fee": "12"
            }),
            Some(&ok_sim()),
        );
        assert!(!v_dm.allowed);
        assert_eq!(v_dm.effective_xrp_drops, 10_000_001);

        // Conflicting Amount and DeliverMax are rejected.
        let v_conflict = base_policy.evaluate(
            &json!({
                "TransactionType": "Payment",
                "Account": ALICE,
                "Destination": BOB,
                "Amount": "1000",
                "DeliverMax": "2000",
                "Fee": "12"
            }),
            Some(&ok_sim()),
        );
        assert!(!v_conflict.allowed);
        assert!(v_conflict.reasons.iter().any(|r| r.contains("conflicting")));

        // Whitespace-padded XRP currency or 40-hex XRP currency in IOU is rejected.
        let iou_policy = AgentPolicy {
            allow_iou_offers: true,
            ..AgentPolicy::default()
        };
        for bad_ccy in [
            " XRP ",
            "XRP",
            "xrp",
            "0000000000000000000000005852500000000000",
        ] {
            let v_ccy = iou_policy.evaluate(
                &json!({
                    "TransactionType": "OfferCreate",
                    "Account": ALICE,
                    "TakerGets": { "currency": bad_ccy, "issuer": BOB, "value": "10" },
                    "TakerPays": "1000",
                    "Fee": "12"
                }),
                Some(&ok_sim()),
            );
            assert!(
                !v_ccy.allowed,
                "expected currency {bad_ccy:?} to be rejected"
            );
        }
    }

    #[test]
    fn positive_decimal_handles_scientific_notation_ordering_and_rejects_malformed() {
        // Exact equivalence across scientific notation and leading/trailing zeros.
        assert_eq!(
            parse_positive_decimal("001.500", "v").unwrap(),
            parse_positive_decimal("15e-1", "v").unwrap()
        );
        assert_eq!(
            parse_positive_decimal("0.001", "v").unwrap(),
            parse_positive_decimal("1E-3", "v").unwrap()
        );
        assert_eq!(
            parse_positive_decimal("+100.0", "v").unwrap(),
            parse_positive_decimal("1e+2", "v").unwrap()
        );

        // Strict ordering across exponents, fractional prefixes, and 30-digit integers.
        let ordered = [
            "1e-100",
            "0.0000001",
            "0.999999999999999999999",
            "1",
            "1.000000000000000000001",
            "1.2",
            "1.23",
            "1.9",
            "9.9999",
            "10",
            "9007199254740992",
            "9007199254740993",
            "123456789012345678901234567890",
            "123456789012345678901234567891",
            "1e+100",
        ];
        for pair in ordered.windows(2) {
            let a = parse_positive_decimal(pair[0], "v").unwrap();
            let b = parse_positive_decimal(pair[1], "v").unwrap();
            assert!(a < b, "expected {} < {}", pair[0], pair[1]);
        }

        // Malformed, zero, negative, NaN/Inf, out-of-range exponent, and oversized inputs fail closed.
        let huge_zeros = format!("0.{}1", "0".repeat(MAX_DECIMAL_LEN + 10));
        for bad in [
            "",
            "   ",
            "0",
            "0.0",
            "-0",
            "+0",
            "0e10",
            "-1",
            "-1e5",
            "NaN",
            "nan",
            "inf",
            "Infinity",
            "-Infinity",
            "1e",
            "1e+",
            "1e-",
            "1e10001",
            "1e-10001",
            "1e999999999999999999999999",
            "1.2.3",
            ".",
            "++1",
            "1_000",
            "1e+ 2",
            huge_zeros.as_str(),
        ] {
            assert!(
                parse_positive_decimal(bad, "v").is_err(),
                "expected malformed decimal {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn allowed_destinations_rejects_payment_channel_claim_and_escrow_finish_by_default() {
        let strict_policy = AgentPolicy {
            allowed_destinations: vec![BOB.to_owned()],
            ..AgentPolicy::default()
        };
        let opt_in_policy = AgentPolicy {
            allowed_destinations: vec![BOB.to_owned()],
            allow_untargeted_value_txs: true,
            ..AgentPolicy::default()
        };

        let claim_tx = json!({
            "TransactionType": "PaymentChannelClaim",
            "Account": ALICE,
            "Channel": "5DB01B7FFED6B67E6B0414DED11E051D2EE2B7619CE0EAA6286D67A3A4D5BDB3",
            "Balance": "1000000",
            "Fee": "12"
        });
        let escrow_finish_tx = json!({
            "TransactionType": "EscrowFinish",
            "Account": ALICE,
            "Owner": ALICE,
            "OfferSequence": 42,
            "Fee": "12"
        });
        let offer_cancel_tx = json!({
            "TransactionType": "OfferCancel",
            "Account": ALICE,
            "OfferSequence": 7,
            "Fee": "12"
        });

        let v_claim = strict_policy.evaluate(&claim_tx, Some(&ok_sim()));
        assert!(!v_claim.allowed);
        assert!(v_claim
            .reasons
            .iter()
            .any(|r| r.contains("PaymentChannelClaim") && r.contains("allowed_destinations")));

        let v_escrow = strict_policy.evaluate(&escrow_finish_tx, Some(&ok_sim()));
        assert!(!v_escrow.allowed);
        assert!(v_escrow
            .reasons
            .iter()
            .any(|r| r.contains("EscrowFinish") && r.contains("allowed_destinations")));

        // Non-value cancellation remains allowed even with strict allowed_destinations.
        let v_cancel = strict_policy.evaluate(&offer_cancel_tx, Some(&ok_sim()));
        assert!(
            v_cancel.allowed,
            "unexpected reasons: {:?}",
            v_cancel.reasons
        );

        // Explicit opt-in allows PaymentChannelClaim and EscrowFinish.
        let v_claim_opt = opt_in_policy.evaluate(&claim_tx, Some(&ok_sim()));
        assert!(
            v_claim_opt.allowed,
            "unexpected reasons: {:?}",
            v_claim_opt.reasons
        );

        let v_escrow_opt = opt_in_policy.evaluate(&escrow_finish_tx, Some(&ok_sim()));
        assert!(
            v_escrow_opt.allowed,
            "unexpected reasons: {:?}",
            v_escrow_opt.reasons
        );
    }

    #[test]
    fn spend_cap_enforces_check_create_send_max_and_rejects_unmodeled_tx_types() {
        // CheckCreate with SendMax exceeding max_xrp_per_tx_drops must be rejected.
        let check_policy = AgentPolicy {
            allowed_tx_types: vec!["CheckCreate".to_owned()],
            max_xrp_per_tx_drops: 1_000_000,
            ..AgentPolicy::default()
        };
        let oversized_check = json!({
            "TransactionType": "CheckCreate",
            "Account": ALICE,
            "Destination": BOB,
            "SendMax": "1000000000000",
            "Fee": "12"
        });
        let v_over = check_policy.evaluate(&oversized_check, Some(&ok_sim()));
        assert!(!v_over.allowed, "oversized CheckCreate must be rejected");
        assert_eq!(v_over.effective_xrp_drops, 1_000_000_000_000);
        assert!(v_over
            .reasons
            .iter()
            .any(|r| r.contains("max_xrp_per_tx_drops")));

        // CheckCreate within cap is allowed.
        let small_check = json!({
            "TransactionType": "CheckCreate",
            "Account": ALICE,
            "Destination": BOB,
            "SendMax": "500000",
            "Fee": "12"
        });
        let v_ok = check_policy.evaluate(&small_check, Some(&ok_sim()));
        assert!(v_ok.allowed, "unexpected reasons: {:?}", v_ok.reasons);
        assert_eq!(v_ok.effective_xrp_drops, 500_000);

        // Opted-in transaction types without a value extractor (AccountDelete, Batch, AMMDeposit)
        // must fail closed rather than reporting effective_xrp_drops == 0.
        for tx_type in ["AccountDelete", "Batch", "AMMDeposit"] {
            let policy = AgentPolicy {
                allowed_tx_types: vec![tx_type.to_owned()],
                max_xrp_per_tx_drops: 1_000_000,
                ..AgentPolicy::default()
            };
            let tx = json!({
                "TransactionType": tx_type,
                "Account": ALICE,
                "Destination": BOB,
                "Fee": "12"
            });
            let v = policy.evaluate(&tx, Some(&ok_sim()));
            assert!(
                !v.allowed,
                "{tx_type} without value extractor must fail closed"
            );
            assert!(
                v.reasons
                    .iter()
                    .any(|r| r.contains("no XRP value extractor")),
                "unexpected reasons for {tx_type}: {:?}",
                v.reasons
            );
        }
    }
}
