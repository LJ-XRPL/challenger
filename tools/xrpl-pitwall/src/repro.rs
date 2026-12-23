//! Minimal self-contained transaction reproducers and offline deterministic replay verification.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use xrpl_codec::{
    deserialize, deserialize_with_options, read_vl, sf, stobject_to_json, transaction_id,
};
use xrpl_crypto::Hash256;
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};
use xrpl_tx_engine::amendments::{retired_amendment_ids, Rules};
use xrpl_tx_engine::{ApplyFlags, FeeSettings, OpenView, TransactionEngine};

use crate::error::PitwallError;

/// Current Pitwall conformance fixture namespaced SemVer schema identifier
/// (`schema/fixture-v1.schema.json`).
pub const PITWALL_SCHEMA_ID: &str = "xrpl-pitwall/fixture/1.0.0";

fn default_schema_id() -> String {
    PITWALL_SCHEMA_ID.to_string()
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

mod string_u64 {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&val.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum StrOrU64 {
            Str(String),
            Num(u64),
        }
        match StrOrU64::deserialize(d)? {
            StrOrU64::Str(s) => s.parse::<u64>().map_err(de::Error::custom),
            StrOrU64::Num(n) => Ok(n),
        }
    }
}

/// Optional provenance metadata identifying the network and `rippled` build that produced a fixture.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureProvenance {
    /// Network name (e.g. `"mainnet"`, `"testnet"`, `"devnet"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Upstream `rippled` build version string, if captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rippled_version: Option<String>,
    /// Canonical 64-char hex transaction hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
}

/// Minimal self-contained binary reproducer for a single XRPL transaction harvested from a
/// validated `rippled` ledger (Mainnet, Testnet, or Devnet).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxReproducer {
    /// Namespaced SemVer schema identifier (`"xrpl-pitwall/fixture/1.0.0"`).
    #[serde(default = "default_schema_id")]
    pub schema: String,
    /// Human-readable label / provenance (e.g. `"devnet#97005/tx03/Payment/ABCD1234"`).
    pub label: String,
    /// Optional `NetworkID` (None for Mainnet/Testnet, `Some(2)` for Devnet, etc.).
    pub network_id: Option<u32>,
    /// Ledger sequence in which the transaction executed (`parent_seq + 1`).
    pub ledger_seq: u32,
    /// Parent ledger hash (uppercase 64-char hex).
    pub parent_hash: String,
    /// Parent ledger close time (Ripple epoch seconds).
    pub parent_close_time: u32,
    /// Parent ledger close time resolution in seconds (typically `10`).
    pub close_time_resolution: u8,
    /// Parent ledger total XRP drops (serialized as a decimal string to preserve exact
    /// precision in IEEE-754 / JavaScript JSON parsers where `10^17 > 2^53`).
    #[serde(with = "string_u64")]
    pub parent_drops: u64,
    /// Enabled amendment IDs (uppercase 64-char hex) from the parent ledger's `Amendments` SLE.
    /// Retired (`XRPL_RETIRE`) amendments are automatically included during replay.
    pub enabled_amendments: Vec<String>,
    /// Active fee settings in the parent ledger.
    pub fees: FeeSettings,
    /// `TransactionIndex` within the ledger.
    pub tx_index: u32,
    /// Optional `ApplyFlags` bitmask (defaults to `0` = `tapNONE`).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub apply_flags: u32,
    /// Canonical binary transaction blob (uppercase hex).
    pub tx_blob: String,
    /// Minimal pre-state ledger entries read or modified by this transaction:
    /// `ledger_index_hex -> canonical_sle_bytes_hex`.
    pub pre_state: BTreeMap<String, String>,
    /// Expected `rippled` TER code name (e.g. `"tesSUCCESS"`).
    pub expected_ter: String,
    /// Expected `rippled` canonical binary `TransactionMetaData` (uppercase hex).
    pub expected_meta_blob: String,
    /// Expected canonical binary `TransactionMetaData` (uppercase hex) for each committed
    /// inner transaction of an outer `Batch`, keyed by uppercase 64-char inner `tx_hash`.
    /// `Some(empty)` asserts that a `Batch` committed zero inner transactions (all rolled back);
    /// `None` skips inner-transaction checks (non-`Batch` or legacy fixtures).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_inner_metas: Option<BTreeMap<String, String>>,
    /// Expected post-state SLEs for all modified/created/deleted keys (`None` = deleted).
    #[serde(default)]
    pub expected_post_state: BTreeMap<String, Option<String>>,
    /// Optional provenance metadata (`network`, `rippled_version`, `tx_hash`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<FixtureProvenance>,
}

/// Result of replaying a [`TxReproducer`] through `xrpl-tx-engine`.
#[derive(Debug, Clone)]
pub struct ReplayOutcome {
    /// Reproducer label.
    pub label: String,
    /// `true` iff TER, binary `TransactionMetaData`, and all checked post-state SLEs match
    /// `rippled` byte-for-byte.
    pub matched: bool,
    /// Actual TER returned by `xrpl-tx-engine`.
    pub actual_ter: String,
    /// Expected TER from `rippled`.
    pub expected_ter: String,
    /// Whether canonical `TransactionMetaData` bytes matched bit-for-bit.
    pub meta_matched: bool,
    /// Number of checked post-state SLEs that differed from `rippled`.
    pub post_state_mismatches: usize,
    /// Human-readable diagnostic diff lines (empty when `matched == true`).
    pub diffs: Vec<String>,
}

/// Output produced by an XRPL client execution adapter (`exec-response-v1.schema.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResponse {
    /// TER token name produced by the client (e.g. `"tesSUCCESS"`).
    pub ter: String,
    /// Canonical binary `TransactionMetaData` hex (empty string if not applied).
    pub meta_blob: String,
    /// Canonical binary `TransactionMetaData` hex for each committed inner `Batch` transaction,
    /// keyed by uppercase 64-char inner `tx_hash`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inner_metas: BTreeMap<String, String>,
    /// Post-state SLE bytes (uppercase hex, or `None` if deleted) for keys in `expected_post_state`.
    #[serde(default)]
    pub post_state: BTreeMap<String, Option<String>>,
}

fn prepare_replay(
    repro: &TxReproducer,
) -> Result<(OpenView, TransactionEngine, xrpl_codec::STObject), PitwallError> {
    let mut parent_hash = [0u8; 32];
    if !repro.parent_hash.is_empty() {
        let raw = hex::decode(&repro.parent_hash)?;
        if raw.len() == 32 {
            parent_hash.copy_from_slice(&raw);
        }
    }

    let mut state_map = SHAMap::new(SHAMapKind::State);
    for (k_hex, v_hex) in &repro.pre_state {
        let key = decode_hash256(k_hex)?;
        let val = hex::decode(v_hex)?;
        state_map
            .upsert(key.0, val)
            .map_err(|e| PitwallError::TxEngine(e.into()))?;
    }

    let mut rule_ids: Vec<Hash256> = Vec::with_capacity(repro.enabled_amendments.len() + 64);
    for id_hex in &repro.enabled_amendments {
        rule_ids.push(decode_hash256(id_hex)?);
    }
    rule_ids.extend(retired_amendment_ids());
    let rules = Rules::from_ids(rule_ids);

    let parent_header = LedgerHeader {
        ledger_seq: repro.ledger_seq.saturating_sub(1),
        drops: repro.parent_drops,
        parent_hash: [0u8; 32],
        tx_hash: [0u8; 32],
        account_hash: state_map.root_hash(),
        parent_close_time: 0,
        close_time: repro.parent_close_time,
        close_time_resolution: repro.close_time_resolution,
        close_flags: 0,
        hash: parent_hash,
        validated: true,
        accepted: true,
    };

    let mut view = OpenView::new_closing(&parent_header, &state_map, rules, repro.fees);
    view.set_tx_count(repro.tx_index);

    let tx_bytes = hex::decode(&repro.tx_blob)?;
    let tx_obj = deserialize_with_options(&tx_bytes, false)?;

    let mut engine = TransactionEngine::new();
    if let Some(nid) = repro.network_id {
        engine = engine.with_network_id(nid);
    }

    Ok((view, engine, tx_obj))
}

/// Executes a [`TxReproducer`] through Challenger's built-in `xrpl-tx-engine` and returns
/// an [`ExecResponse`] (used both by [`replay_reproducer`] and `xrpl-pitwall eval`).
pub fn eval_builtin(repro: &TxReproducer) -> Result<ExecResponse, PitwallError> {
    eval_builtin_with_view(repro).map(|(resp, _)| resp)
}

/// Executes a [`TxReproducer`] through Challenger's built-in `xrpl-tx-engine` and returns
/// both the [`ExecResponse`] and the resulting post-execution [`OpenView`].
pub fn eval_builtin_with_view(
    repro: &TxReproducer,
) -> Result<(ExecResponse, OpenView), PitwallError> {
    let (mut view, engine, tx_obj) = prepare_replay(repro)?;
    let res = engine.apply(&mut view, &tx_obj, ApplyFlags(repro.apply_flags))?;
    let actual_ter = res.ter.token().to_string();
    let actual_meta_bytes = match &res.meta {
        Some(m) => m.to_bytes()?,
        None => Vec::new(),
    };

    let mut inner_metas = BTreeMap::new();
    if let Some(expected_inner) = &repro.expected_inner_metas {
        let mut candidate_ids: Vec<Hash256> = Vec::new();
        if let Some(raw_txns) = tx_obj.get_array(&sf::RAW_TRANSACTIONS) {
            for (_w, inner_tx) in raw_txns.iter() {
                if let Ok(id) = transaction_id(inner_tx) {
                    if !candidate_ids.contains(&id) {
                        candidate_ids.push(id);
                    }
                }
            }
        }
        for k_hex in expected_inner.keys() {
            if let Ok(id) = decode_hash256(k_hex) {
                if !candidate_ids.contains(&id) {
                    candidate_ids.push(id);
                }
            }
        }
        for id in candidate_ids {
            if let Some(leaf) = view
                .tx_map()
                .try_get(id.as_bytes())
                .map_err(|e| PitwallError::TxEngine(e.into()))?
            {
                let mut cur: &[u8] = leaf;
                let _ = read_vl(&mut cur)?;
                let meta_b = read_vl(&mut cur)?;
                inner_metas.insert(hex::encode_upper(id.as_bytes()), hex::encode_upper(meta_b));
            }
        }
    }

    let mut post_state = BTreeMap::new();
    for k_hex in repro.expected_post_state.keys() {
        let key = decode_hash256(k_hex)?;
        let actual_opt = view
            .state_map()
            .try_get(key.as_bytes())
            .map_err(|e| PitwallError::TxEngine(e.into()))?
            .map(hex::encode_upper);
        post_state.insert(k_hex.clone(), actual_opt);
    }

    Ok((
        ExecResponse {
            ter: actual_ter,
            meta_blob: hex::encode_upper(&actual_meta_bytes),
            inner_metas,
            post_state,
        },
        view,
    ))
}

/// Compares any client's [`ExecResponse`] byte-for-byte against a [`TxReproducer`]'s
/// expected `rippled` outputs and produces field-level diffs on mismatch.
pub fn compare_exec_response(
    repro: &TxReproducer,
    actual: &ExecResponse,
) -> Result<ReplayOutcome, PitwallError> {
    let mut diffs = Vec::new();
    if actual.ter != repro.expected_ter {
        diffs.push(format!(
            "TER mismatch: actual={} expected={}",
            actual.ter, repro.expected_ter
        ));
    }

    let expected_meta_bytes = hex::decode(&repro.expected_meta_blob)?;
    let actual_meta_bytes = hex::decode(&actual.meta_blob)?;
    let mut meta_matched = actual_meta_bytes == expected_meta_bytes;
    if !meta_matched {
        diffs.push(format!(
            "TxMeta binary mismatch: actual_len={} expected_len={}",
            actual_meta_bytes.len(),
            expected_meta_bytes.len()
        ));
        if let (Ok(actual_obj), Ok(expected_obj)) = (
            deserialize(&actual_meta_bytes),
            deserialize(&expected_meta_bytes),
        ) {
            if let (Ok(aj), Ok(ej)) = (
                stobject_to_json(&actual_obj),
                stobject_to_json(&expected_obj),
            ) {
                diff_json_objects("meta", &aj, &ej, &mut diffs);
            }
        }
    }

    if let Some(expected_inner) = &repro.expected_inner_metas {
        for (inner_hash, exp_hex) in expected_inner {
            let short = &inner_hash[..12.min(inner_hash.len())];
            match actual.inner_metas.get(inner_hash) {
                None => {
                    meta_matched = false;
                    diffs.push(format!("Inner Batch tx {short} missing (not committed)"));
                }
                Some(act_hex) => {
                    let exp_b = hex::decode(exp_hex)?;
                    let act_b = hex::decode(act_hex)?;
                    if act_b != exp_b {
                        meta_matched = false;
                        diffs.push(format!(
                            "Inner Batch TxMeta mismatch [{short}]: actual_len={} expected_len={}",
                            act_b.len(),
                            exp_b.len()
                        ));
                        if let (Ok(ao), Ok(eo)) = (deserialize(&act_b), deserialize(&exp_b)) {
                            if let (Ok(aj), Ok(ej)) = (stobject_to_json(&ao), stobject_to_json(&eo))
                            {
                                diff_json_objects(
                                    &format!("inner_meta[{short}]"),
                                    &aj,
                                    &ej,
                                    &mut diffs,
                                );
                            }
                        }
                    }
                }
            }
        }
        for act_hash in actual.inner_metas.keys() {
            if !expected_inner.contains_key(act_hash) {
                meta_matched = false;
                let short = &act_hash[..12.min(act_hash.len())];
                diffs.push(format!("Unexpected inner Batch tx {short} committed"));
            }
        }
    }

    let mut post_state_mismatches = 0usize;
    for (k_hex, expected_opt) in &repro.expected_post_state {
        let actual_opt = actual
            .post_state
            .get(k_hex)
            .and_then(|v| v.as_ref())
            .map(|s| s.to_ascii_uppercase());
        let expected_norm = expected_opt.as_ref().map(|s| s.to_ascii_uppercase());
        if actual_opt != expected_norm {
            post_state_mismatches += 1;
            diffs.push(format!(
                "Post-state SLE mismatch for {}: actual={} expected={}",
                k_hex,
                actual_opt
                    .as_ref()
                    .map_or_else(|| "NONE".to_string(), |s| format!("{}B", s.len() / 2)),
                expected_norm
                    .as_ref()
                    .map_or_else(|| "NONE".to_string(), |s| format!("{}B", s.len() / 2)),
            ));
            if let (Some(a_hex), Some(e_hex)) = (&actual_opt, &expected_norm) {
                if let (Ok(ab), Ok(eb)) = (hex::decode(a_hex), hex::decode(e_hex)) {
                    if let (Ok(ao), Ok(eo)) = (deserialize(&ab), deserialize(&eb)) {
                        if let (Ok(aj), Ok(ej)) = (stobject_to_json(&ao), stobject_to_json(&eo)) {
                            diff_json_objects(
                                &format!("sle[{}]", &k_hex[..12.min(k_hex.len())]),
                                &aj,
                                &ej,
                                &mut diffs,
                            );
                        }
                    }
                }
            }
        }
    }

    let matched = actual.ter == repro.expected_ter && meta_matched && post_state_mismatches == 0;
    Ok(ReplayOutcome {
        label: repro.label.clone(),
        matched,
        actual_ter: actual.ter.clone(),
        expected_ter: repro.expected_ter.clone(),
        meta_matched,
        post_state_mismatches,
        diffs,
    })
}

/// Replays a [`TxReproducer`] completely offline through Challenger's `xrpl-tx-engine` and
/// verifies byte-for-byte parity on `TER`, `TransactionMetaData`, and post-state SLEs.
pub fn replay_reproducer(repro: &TxReproducer) -> Result<ReplayOutcome, PitwallError> {
    let actual = eval_builtin(repro)?;
    compare_exec_response(repro, &actual)
}

/// Like [`replay_reproducer`], also returning the exact post-execution [`OpenView`] that
/// produced the verified [`ReplayOutcome`].
pub fn replay_reproducer_with_view(
    repro: &TxReproducer,
) -> Result<(ReplayOutcome, OpenView), PitwallError> {
    let (actual, view) = eval_builtin_with_view(repro)?;
    let outcome = compare_exec_response(repro, &actual)?;
    Ok((outcome, view))
}

/// Loads a [`TxReproducer`] JSON file from disk.
pub fn load_reproducer(path: &Path) -> Result<TxReproducer, PitwallError> {
    let raw = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&raw)?)
}

/// Saves a [`TxReproducer`] as pretty-printed JSON (creating parent directories as needed).
pub fn save_reproducer(path: &Path, repro: &TxReproducer) -> Result<(), PitwallError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(repro)?;
    fs::write(path, json)?;
    Ok(())
}

/// Verifies every `.json` reproducer file inside `dir` (sorted deterministically by filename).
pub fn verify_dir(dir: &Path) -> Result<Vec<(PathBuf, ReplayOutcome)>, PitwallError> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if dir.is_file() {
        paths.push(dir.to_path_buf());
    } else if dir.is_dir() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                paths.push(path);
            }
        }
    }
    paths.sort();

    let mut results = Vec::with_capacity(paths.len());
    for path in paths {
        let repro = load_reproducer(&path)?;
        let outcome = replay_reproducer(&repro)?;
        results.push((path, outcome));
    }
    Ok(results)
}

pub(crate) fn decode_hash256(hex_str: &str) -> Result<Hash256, PitwallError> {
    let bytes = hex::decode(hex_str)?;
    if bytes.len() != 32 {
        return Err(PitwallError::InvalidArg(format!(
            "expected 32-byte hex hash, got {} bytes: {}",
            bytes.len(),
            hex_str
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(Hash256(arr))
}

fn diff_json_objects(
    prefix: &str,
    actual: &serde_json::Value,
    expected: &serde_json::Value,
    out: &mut Vec<String>,
) {
    if actual == expected || out.len() >= 24 {
        return;
    }
    match (actual, expected) {
        (serde_json::Value::Object(a), serde_json::Value::Object(e)) => {
            let mut keys: Vec<&String> = a.keys().chain(e.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                let next = format!("{prefix}.{k}");
                match (a.get(k), e.get(k)) {
                    (Some(av), Some(ev)) => diff_json_objects(&next, av, ev, out),
                    (Some(av), None) => out.push(format!("  + {next} (only ours): {av}")),
                    (None, Some(ev)) => out.push(format!("  - {next} (only rippled): {ev}")),
                    (None, None) => {}
                }
            }
        }
        (serde_json::Value::Array(a), serde_json::Value::Array(e)) => {
            if a.len() != e.len() {
                out.push(format!(
                    "  ! {prefix}.len: ours={} rippled={}",
                    a.len(),
                    e.len()
                ));
            }
            for i in 0..a.len().min(e.len()) {
                diff_json_objects(&format!("{prefix}[{i}]"), &a[i], &e[i], out);
            }
        }
        _ => {
            out.push(format!("  ! {prefix}: ours={actual} rippled={expected}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_probes_match_disposable_clones_without_ledger_writes() {
        use xrpl_tx_engine::ReadView;
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
        let mut count = 0;
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            let repro = load_reproducer(&path).unwrap();
            let (mut view, engine, tx) = prepare_replay(&repro).unwrap();
            let flags = ApplyFlags(repro.apply_flags);
            let expected = engine.apply(&mut view.clone(), &tx, flags).unwrap();
            let snapshot = |v: &OpenView| {
                (
                    v.state_map().root_hash(),
                    v.tx_map().root_hash(),
                    v.tx_count(),
                    v.header().drops,
                    *v.fees(),
                )
            };
            let before = snapshot(&view);
            view.set_write_tracking(true);
            let probe = engine.probe(&mut view, &tx, flags).unwrap();
            assert_eq!(probe, expected, "{}", repro.label);
            assert_eq!(snapshot(&view), before, "{}", repro.label);
            assert!(view.drain_tracked_writes().is_empty(), "{}", repro.label);
            let committed = engine.apply(&mut view, &tx, flags).unwrap();
            assert_eq!(committed, expected, "{}", repro.label);
            count += 1;
        }
        assert!(count > 0);
    }

    #[test]
    fn compare_flags_unexpected_inner_batch_tx_when_expected_is_empty() {
        let repro = TxReproducer {
            schema: PITWALL_SCHEMA_ID.to_string(),
            label: "test#1/tx000/Batch/000000000000".to_string(),
            network_id: None,
            ledger_seq: 1,
            parent_hash: "00".repeat(32),
            parent_close_time: 0,
            close_time_resolution: 10,
            parent_drops: 100_000_000_000,
            enabled_amendments: Vec::new(),
            fees: FeeSettings::default(),
            tx_index: 0,
            apply_flags: 0,
            tx_blob: String::new(),
            pre_state: BTreeMap::new(),
            expected_ter: "tesSUCCESS".to_string(),
            expected_meta_blob: String::new(),
            expected_inner_metas: Some(BTreeMap::new()),
            expected_post_state: BTreeMap::new(),
            provenance: None,
        };
        let mut inner_metas = BTreeMap::new();
        inner_metas.insert("AA".repeat(32), "0102".to_string());
        let actual = ExecResponse {
            ter: "tesSUCCESS".to_string(),
            meta_blob: String::new(),
            inner_metas,
            post_state: BTreeMap::new(),
        };

        let outcome = compare_exec_response(&repro, &actual).expect("compare succeeds");
        assert!(!outcome.matched);
        assert!(!outcome.meta_matched);
        assert!(
            outcome
                .diffs
                .iter()
                .any(|d| d.contains("Unexpected inner Batch tx AAAAAAAAAAAA committed")),
            "expected unexpected inner batch diff, got: {:?}",
            outcome.diffs
        );
    }
}
