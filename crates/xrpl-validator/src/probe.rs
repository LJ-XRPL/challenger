//! `xrpl-validator peer-probe`: dial one peer with the production overlay and report what
//! the peer protocol looks like from this node's side.
//!
//! The probe starts a real [`OverlayManager`] in [`TransportMode::Tls`] with a node key that
//! is generated for the run and never written anywhere, connects outbound, and then only
//! listens (plus one read-only ledger header request). It never relays or submits anything.
//! Everything it reports comes from [`OverlayEvent`]s, so a frame the overlay cannot decode
//! shows up as a disconnect with that reason rather than being skipped.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::Serialize;
use xrpl_codec::{
    deserialize, deserialize_with_options, serialize, serialize_for_signing, sf,
    verify_transaction_signature, verify_validation_signature, CodecError, STObject,
};
use xrpl_crypto::{HashPrefix, KeyType, PublicKey, Seed};
use xrpl_overlay::{
    OverlayConfig, OverlayEvent, OverlayEventReceiver, OverlayHandle, OverlayManager, PeerId,
    PeerInfo, PeerMessage, PingType, TMGetLedger, TMLedgerData, TMLedgerInfoType, TMLedgerType,
    TransportMode,
};

use crate::error::ValidatorError;
use crate::telemetry::message_type_wire_name;

/// `rippled` pings every 60 s and drops a peer whose pong is still outstanding at the next
/// tick, so a connection that is still up after this long has had a pong accepted.
pub const PING_SURVIVAL_SECS: u64 = 120;

/// Delay after the handshake before the single `liBASE` ledger request is sent.
const LEDGER_REQUEST_DELAY: Duration = Duration::from_secs(5);

/// How often a progress line is printed while connected.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum number of distinct error strings kept per tally.
const MAX_ERROR_SAMPLES: usize = 5;

/// Maximum number of distinct validation signing keys tracked in memory.
const MAX_TRACKED_SIGNERS: usize = 4096;

/// Maximum time to wait for `PeerConnected` after `overlay.connect` returns.
const PEER_CONNECTED_TIMEOUT: Duration = Duration::from_secs(10);

/// Parsed arguments for `xrpl-validator peer-probe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerProbeArgs {
    /// Peer to dial, as `host:port`.
    pub target: String,
    /// `Network-ID` to send and require (`--network-id`).
    pub network_id: Option<u32>,
    /// Observation window in seconds, counted from the first accepted handshake (`--seconds`).
    pub seconds: u64,
    /// Send one read-only `TMGetLedger` (`liBASE`, closed ledger) and check the reply.
    pub request_ledger: bool,
    /// How many times to dial again after a failed dial or a lost connection.
    pub max_reconnects: u32,
    /// Print `peer-probe` help.
    pub help: bool,
}

impl Default for PeerProbeArgs {
    fn default() -> Self {
        Self {
            target: String::new(),
            network_id: None,
            seconds: 180,
            request_ledger: true,
            max_reconnects: 3,
            help: false,
        }
    }
}

impl PeerProbeArgs {
    /// Parses `xrpl-validator peer-probe` flags (excluding the leading `peer-probe` token).
    pub fn parse_from<I, S>(args: I) -> Result<Self, ValidatorError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        fn number<T: std::str::FromStr>(flag: &str, val: &str) -> Result<T, ValidatorError> {
            val.trim()
                .parse()
                .map_err(|_| ValidatorError::Config(format!("invalid {flag} value `{val}`")))
        }

        let mut parsed = Self::default();
        let mut iter = args.into_iter().map(|s| s.as_ref().to_owned());
        while let Some(arg) = iter.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f.to_owned(), Some(v.to_owned())),
                _ => (arg.clone(), None),
            };
            let mut value = |flag: &str| -> Result<String, ValidatorError> {
                inline
                    .clone()
                    .or_else(|| iter.next())
                    .ok_or_else(|| ValidatorError::Config(format!("missing value after {flag}")))
            };
            match flag.as_str() {
                "--network-id" => parsed.network_id = Some(number(&flag, &value(&flag)?)?),
                "--seconds" => parsed.seconds = number(&flag, &value(&flag)?)?,
                "--max-reconnects" => parsed.max_reconnects = number(&flag, &value(&flag)?)?,
                "--no-ledger-request" => parsed.request_ledger = false,
                "--help" | "-h" => parsed.help = true,
                other if other.starts_with('-') => {
                    return Err(ValidatorError::Config(format!(
                        "unrecognized peer-probe CLI flag `{other}`"
                    )));
                }
                _ if parsed.target.is_empty() => parsed.target = arg,
                _ => {
                    return Err(ValidatorError::Config(format!(
                        "unexpected extra peer-probe argument `{arg}`"
                    )));
                }
            }
        }
        if !parsed.help {
            if parsed.target.is_empty() {
                return Err(ValidatorError::Config(
                    "peer-probe needs a <host:port> target".to_owned(),
                ));
            }
            if parsed.seconds == 0 {
                return Err(ValidatorError::Config("--seconds must be >= 1".to_owned()));
            }
        }
        Ok(parsed)
    }

    /// Returns `peer-probe` subcommand usage text.
    #[must_use]
    pub fn help_text() -> &'static str {
        "Usage: xrpl-validator peer-probe <host:port> [OPTIONS]\n\n\
         Dials one peer over TLS with the production overlay and a throwaway node key,\n\
         listens for the given time, and reports the handshake, message counts by type,\n\
         decode errors and signature checks. Never relays or submits anything.\n\n\
         Options:\n\
         \x20 --network-id <N>      Network-ID to send and require (1 = testnet, 2 = devnet)\n\
         \x20 --seconds <S>         Observation window after the handshake (default: 180)\n\
         \x20 --max-reconnects <N>  Dial again this many times after a failure (default: 3)\n\
         \x20 --no-ledger-request   Do not send the single read-only liBASE ledger request\n\
         \x20 -h, --help            Show peer-probe help\n\n\
         Exit status: 0 if the handshake was accepted, one connection lasted the whole\n\
         window, and the overlay decoder rejected nothing; 2 otherwise; 1 on a usage or\n\
         startup error.\n"
    }
}

/// Counts for one kind of XRPL-serialized object carried inside overlay messages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ObjectTally {
    /// Objects received.
    pub received: u64,
    /// Objects `xrpl-codec` deserialized into an `STObject`.
    pub decoded: u64,
    /// Decoded objects whose fields were not in canonical order on the wire. `rippled`
    /// parses these; `xrpl_codec::deserialize` rejects them unless order enforcement is
    /// switched off, which is what the probe then does.
    pub non_canonical_field_order: u64,
    /// Decoded objects whose re-serialization is byte-identical to what was received.
    pub reserialized_identically: u64,
    /// Objects whose signature(s) verified with `xrpl-crypto`.
    pub signature_verified: u64,
    /// Objects whose signature check ran and failed.
    pub signature_failed: u64,
    /// Objects for which no signature check was attempted (for example multi-signed).
    pub signature_not_checked: u64,
    /// Objects `xrpl-codec` could not deserialize.
    pub decode_failed: u64,
    /// Up to five distinct error strings.
    pub errors: Vec<String>,
}

impl ObjectTally {
    fn note_error(&mut self, err: String) {
        if self.errors.len() < MAX_ERROR_SAMPLES && !self.errors.contains(&err) {
            self.errors.push(err);
        }
    }

    /// Deserializes `raw`, checks the byte-exact round trip, and runs `verify` on the object.
    /// `verify` returns `Ok(Some(valid))`, `Ok(None)` when it does not apply, or an error.
    fn check<F>(&mut self, raw: &[u8], verify: F) -> Option<STObject>
    where
        F: FnOnce(&STObject) -> Result<Option<bool>, String>,
    {
        self.received += 1;
        let (parsed, canonical) = match deserialize(raw) {
            Err(CodecError::NonCanonicalFieldOrder) => {
                (deserialize_with_options(raw, false), false)
            }
            other => (other, true),
        };
        let obj = match parsed {
            Ok(obj) => obj,
            Err(e) => {
                self.decode_failed += 1;
                self.note_error(format!("decode: {e}"));
                return None;
            }
        };
        self.decoded += 1;
        if !canonical {
            // Re-serialization is canonical, so it cannot equal these wire bytes.
            self.non_canonical_field_order += 1;
        }
        match serialize(&obj) {
            Ok(bytes) if bytes == raw => self.reserialized_identically += 1,
            Ok(_) if !canonical => {}
            Ok(_) => self.note_error("re-serialization differs from wire bytes".to_owned()),
            Err(e) => self.note_error(format!("re-serialize: {e}")),
        }
        match verify(&obj) {
            Ok(Some(true)) => self.signature_verified += 1,
            Ok(Some(false)) => {
                self.signature_failed += 1;
                self.note_error("signature did not verify".to_owned());
            }
            Ok(None) => self.signature_not_checked += 1,
            Err(e) => {
                self.signature_failed += 1;
                self.note_error(format!("signature check: {e}"));
            }
        }
        Some(obj)
    }
}

/// One accepted connection during the probe.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProbeConnection {
    /// Remote socket address.
    pub addr: String,
    /// Peer node public key (`n...`) whose `Session-Signature` verified.
    pub peer_public_key: String,
    /// Peer's `Server` header.
    pub server: Option<String>,
    /// Negotiated `XRPL/x.y` protocol.
    pub protocol: String,
    /// Negotiated TLS version.
    pub tls_version: Option<String>,
    /// How long the connection was up, in seconds.
    pub connected_secs: f64,
    /// Why observation of this connection ended.
    pub ended: String,
}

/// Outcome of the single read-only `liBASE` ledger request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LedgerBaseCheck {
    /// Ledger sequence in the reply.
    pub ledger_seq: u32,
    /// Ledger hash in the reply.
    pub ledger_hash: String,
    /// Whether the header decoded and its `LWR\0` hash equals `ledger_hash`.
    pub header_hash_matches: bool,
    /// Decode error, if any.
    pub error: Option<String>,
}

/// Everything the probe observed.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct PeerProbeReport {
    /// Target as given on the command line.
    pub target: String,
    /// `Network-ID` sent, if any.
    pub network_id: Option<u32>,
    /// Requested observation window.
    pub requested_seconds: u64,
    /// Public half of the throwaway node key used for this run.
    pub local_public_key: String,
    /// Dial or handshake failures, as `addr: error`.
    pub handshake_failures: Vec<String>,
    /// Accepted connections in order.
    pub connections: Vec<ProbeConnection>,
    /// Longest single connection, in seconds.
    pub longest_connection_secs: f64,
    /// Decoded overlay messages by `mt*` type.
    pub messages_by_type: BTreeMap<String, u64>,
    /// Total decoded overlay messages.
    pub messages_total: u64,
    /// Disconnects caused by the overlay rejecting a frame or a message body.
    pub overlay_decode_errors: Vec<String>,
    /// `ptPING` received from the peer (each is answered by the session with `ptPONG`).
    pub peer_pings_received: u64,
    /// `ptPONG` received for this node's own pings.
    pub pongs_received: u64,
    /// `STValidation` blobs from `mtVALIDATION`.
    pub validations: ObjectTally,
    /// Lowest and highest `LedgerSequence` among decoded validations.
    pub validation_ledger_seq_range: Option<(u32, u32)>,
    /// Distinct validation signing keys seen.
    pub validation_signers: usize,
    /// Of those, how many are the ephemeral key of a manifest whose signatures verified.
    pub validation_signers_with_manifest: usize,
    /// `mtPROPOSE_LEDGER` messages received.
    pub proposals_received: u64,
    /// Proposals whose signature verified.
    pub proposals_verified: u64,
    /// Proposals whose signature did not verify.
    pub proposals_failed: u64,
    /// Manifests from `mtMANIFESTS` (master and ephemeral signatures checked).
    pub manifests: ObjectTally,
    /// Transactions from `mtTRANSACTION` / `mtTRANSACTIONS` (single signatures checked).
    pub transactions: ObjectTally,
    /// Validator-list blobs carried by `mtVALIDATOR_LIST_COLLECTION` (counted, not applied).
    pub validator_list_blobs: u64,
    /// Peer addresses carried by `mtENDPOINTS` (counted, not used).
    pub endpoints_advertised: u64,
    /// Reply to the `liBASE` ledger request, if one arrived.
    pub ledger_base: Option<LedgerBaseCheck>,
}

impl PeerProbeReport {
    /// Whether at least one handshake was accepted.
    #[must_use]
    pub fn handshake_ok(&self) -> bool {
        !self.connections.is_empty()
    }

    /// Whether one connection outlasted `rippled`'s ping-timeout window.
    #[must_use]
    pub fn survived_ping_window(&self) -> bool {
        self.longest_connection_secs >= PING_SURVIVAL_SECS as f64
    }

    /// Whether the probe met its pass criteria: handshake accepted, one connection lasted
    /// the whole requested window, and the overlay decoder rejected nothing.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.handshake_ok()
            && self.overlay_decode_errors.is_empty()
            && self.longest_connection_secs + 1.0 >= self.requested_seconds as f64
    }
}

struct Probe {
    report: PeerProbeReport,
    started: Instant,
    /// Ephemeral signing key -> master key, from manifests whose signatures verified.
    ephemeral_to_master: HashMap<Vec<u8>, Vec<u8>>,
    signers: BTreeSet<Vec<u8>>,
}

/// Keys named by a manifest whose signatures verified.
struct VerifiedManifest {
    master: Vec<u8>,
    /// Absent on a revocation.
    ephemeral: Option<Vec<u8>>,
}

/// Verifies a validator manifest the way `rippled`'s `Manifest::verify` does: the master
/// signature always, and the ephemeral key's signature when the manifest carries one.
/// Returns `Ok(None)` when a signature does not verify.
fn verify_manifest(obj: &STObject) -> Result<Option<VerifiedManifest>, String> {
    let master_bytes = obj.get_vl(&sf::PUBLIC_KEY).ok_or("no PublicKey")?;
    let master = PublicKey::from_slice(master_bytes).map_err(|e| e.to_string())?;
    let payload = serialize_for_signing(obj).map_err(|e| e.to_string())?;
    let master_sig = obj
        .get_vl(&sf::MASTER_SIGNATURE)
        .ok_or("no MasterSignature")?;
    if !master.verify_prefixed(HashPrefix::Manifest, &[&payload], master_sig) {
        return Ok(None);
    }
    let Some(ephemeral_bytes) = obj.get_vl(&sf::SIGNING_PUB_KEY) else {
        return Ok(Some(VerifiedManifest {
            master: master_bytes.to_vec(),
            ephemeral: None,
        }));
    };
    let ephemeral = PublicKey::from_slice(ephemeral_bytes).map_err(|e| e.to_string())?;
    let sig = obj.get_vl(&sf::SIGNATURE).ok_or("no Signature")?;
    if !ephemeral.verify_prefixed(HashPrefix::Manifest, &[&payload], sig) {
        return Ok(None);
    }
    Ok(Some(VerifiedManifest {
        master: master_bytes.to_vec(),
        ephemeral: Some(ephemeral_bytes.to_vec()),
    }))
}

impl Probe {
    fn log(&self, line: impl AsRef<str>) {
        println!(
            "[{:7.1}s] {}",
            self.started.elapsed().as_secs_f64(),
            line.as_ref()
        );
    }

    fn on_message(&mut self, message: &PeerMessage) {
        self.report.messages_total += 1;
        *self
            .report
            .messages_by_type
            .entry(message_type_wire_name(message.message_type()))
            .or_insert(0) += 1;

        match message {
            PeerMessage::Ping(ping) => match ping.ping_type {
                PingType::PtPing => self.report.peer_pings_received += 1,
                PingType::PtPong => self.report.pongs_received += 1,
            },
            PeerMessage::Validation(val) => {
                let mut sig_ok = false;
                let obj = self.report.validations.check(&val.validation, |obj| {
                    let ok = verify_validation_signature(obj).map_err(|e| e.to_string())?;
                    sig_ok = ok;
                    Ok(Some(ok))
                });
                if sig_ok {
                    if let Some(key) = obj.as_ref().and_then(|o| o.get_vl(&sf::SIGNING_PUB_KEY)) {
                        if self.signers.len() < MAX_TRACKED_SIGNERS {
                            self.signers.insert(key.to_vec());
                        }
                    }
                }
                if let Some(seq) = obj.as_ref().and_then(|o| o.get_u32(&sf::LEDGER_SEQUENCE)) {
                    let range = &mut self.report.validation_ledger_seq_range;
                    *range = Some(range.map_or((seq, seq), |(lo, hi)| (lo.min(seq), hi.max(seq))));
                }
            }
            PeerMessage::ProposeSet(proposal) => {
                self.report.proposals_received += 1;
                if matches!(proposal.verify_signature(), Ok(true)) {
                    self.report.proposals_verified += 1;
                } else {
                    self.report.proposals_failed += 1;
                }
            }
            PeerMessage::Manifests(manifests) => {
                for manifest in &manifests.list {
                    let mut verified = None;
                    self.report.manifests.check(&manifest.stobject, |obj| {
                        verified = verify_manifest(obj)?;
                        Ok(Some(verified.is_some()))
                    });
                    if let Some(VerifiedManifest {
                        master,
                        ephemeral: Some(ephemeral),
                    }) = verified
                    {
                        self.ephemeral_to_master.insert(ephemeral, master);
                    }
                }
            }
            PeerMessage::Transaction(tx) => self.on_transaction(&tx.raw_transaction),
            PeerMessage::Transactions(batch) => {
                for tx in &batch.transactions {
                    self.on_transaction(&tx.raw_transaction);
                }
            }
            PeerMessage::ValidatorListCollection(vl) => {
                self.report.validator_list_blobs += vl.blobs.len() as u64;
            }
            PeerMessage::Endpoints(endpoints) => {
                self.report.endpoints_advertised += endpoints.endpoints_v2.len() as u64;
            }
            PeerMessage::LedgerData(data) if data.info_type == TMLedgerInfoType::LiBase => {
                self.on_ledger_base(data);
            }
            _ => {}
        }
    }

    fn on_transaction(&mut self, raw: &[u8]) {
        self.report.transactions.check(raw, |obj| {
            // Multi-signed transactions carry an empty SigningPubKey; only the single
            // signature path is checked here.
            match obj.get_vl(&sf::SIGNING_PUB_KEY) {
                Some(key) if !key.is_empty() => verify_transaction_signature(obj)
                    .map(Some)
                    .map_err(|e| e.to_string()),
                _ => Ok(None),
            }
        });
    }

    fn on_ledger_base(&mut self, data: &TMLedgerData) {
        let decoded = data.decode_base_header();
        let check = LedgerBaseCheck {
            ledger_seq: data.ledger_seq,
            ledger_hash: data.ledger_hash.to_string(),
            header_hash_matches: decoded.is_ok(),
            error: decoded.as_ref().err().map(ToString::to_string),
        };
        self.log(format!(
            "ledger base reply: seq={} hash={} header_hash_matches={}{}",
            check.ledger_seq,
            check.ledger_hash,
            check.header_hash_matches,
            check
                .error
                .as_ref()
                .map(|e| format!(" error={e}"))
                .unwrap_or_default()
        ));
        self.report.ledger_base = Some(check);
    }

    fn refresh_signer_counts(&mut self) {
        self.report.validation_signers = self.signers.len();
        self.report.validation_signers_with_manifest = self
            .signers
            .iter()
            .filter(|k| self.ephemeral_to_master.contains_key(*k))
            .count();
    }

    fn progress_line(&self) -> String {
        let counts: Vec<String> = self
            .report
            .messages_by_type
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        format!(
            "progress: {} messages [{}]",
            self.report.messages_total,
            counts.join(" ")
        )
    }

    /// Consumes overlay events for one connection until it drops or `deadline` passes.
    /// Returns the reason observation ended.
    async fn observe(
        &mut self,
        overlay: &OverlayHandle,
        events: &mut OverlayEventReceiver,
        peer_id: PeerId,
        deadline: Instant,
        request_ledger: bool,
    ) -> String {
        let connected_at = Instant::now();
        let mut ledger_request_due = request_ledger.then_some(connected_at + LEDGER_REQUEST_DELAY);
        let mut next_progress = connected_at + PROGRESS_INTERVAL;

        loop {
            let now = Instant::now();
            if now >= deadline {
                return "observation window elapsed, still connected".to_owned();
            }
            if ledger_request_due.is_some_and(|due| now >= due) {
                ledger_request_due = None;
                let request = TMGetLedger {
                    itype: TMLedgerInfoType::LiBase,
                    ltype: Some(TMLedgerType::LtClosed),
                    ledger_hash: None,
                    ledger_seq: None,
                    node_ids: Vec::new(),
                    request_cookie: None,
                    query_type: None,
                    query_depth: None,
                };
                match overlay.request_ledger(peer_id, request).await {
                    Ok(()) => self.log("sent one TMGetLedger (liBASE, closed ledger)"),
                    Err(e) => self.log(format!("could not send TMGetLedger: {e}")),
                }
            }
            if now >= next_progress {
                next_progress += PROGRESS_INTERVAL;
                self.log(self.progress_line());
            }

            let wake = [Some(deadline), ledger_request_due, Some(next_progress)]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(deadline);
            let event = match tokio::time::timeout_at(wake.into(), events.recv()).await {
                Err(_) => continue,
                Ok(None) => return "overlay event channel closed".to_owned(),
                Ok(Some(event)) => event,
            };
            match event {
                OverlayEvent::Message {
                    peer_id: id,
                    message,
                    ..
                } if id == peer_id => self.on_message(&message),
                OverlayEvent::PeerDisconnected {
                    peer_id: id,
                    reason,
                    ..
                } if id == peer_id => return reason,
                _ => {}
            }
        }
    }
}

fn describe_connection(info: &PeerInfo) -> ProbeConnection {
    ProbeConnection {
        addr: info.addr.to_string(),
        peer_public_key: info.public_key.to_base58(),
        server: info.user_agent.clone(),
        protocol: info.protocol_version.to_string(),
        tls_version: info.tls_version.clone(),
        connected_secs: 0.0,
        ended: String::new(),
    }
}

async fn resolve_target(target: &str) -> Result<Vec<SocketAddr>, ValidatorError> {
    let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host(target)
        .await
        .map_err(|e| ValidatorError::Config(format!("cannot resolve `{target}`: {e}")))?
        .collect();
    // IPv4 first: many hosts have no IPv6 route.
    addrs.sort_by_key(|a| !a.is_ipv4());
    addrs.dedup();
    if addrs.is_empty() {
        return Err(ValidatorError::Config(format!(
            "`{target}` resolved to no addresses"
        )));
    }
    Ok(addrs)
}

/// Runs the probe described by `args` and returns what it observed. Progress and the final
/// summary are printed to stdout.
pub async fn run_peer_probe(args: &PeerProbeArgs) -> Result<PeerProbeReport, ValidatorError> {
    let (public_key, private_key) = Seed::random().derive_node_keypair(KeyType::Secp256k1)?;
    // The listener is a side effect of starting the overlay; bind it to an ephemeral
    // loopback port so the probe is never reachable from outside.
    let listen_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut cfg = OverlayConfig::new(public_key, private_key, listen_addr);
    cfg.transport_mode = TransportMode::Tls;
    cfg.network_id = args.network_id;
    cfg.event_channel_capacity = 16_384;
    // Peer-probe is a diagnostic wire inspector that explicitly counts invalid signatures.
    cfg.verify_consensus_signatures = false;
    let (overlay, mut events) = OverlayManager::start(cfg).await?;

    let mut probe = Probe {
        report: PeerProbeReport {
            target: args.target.clone(),
            network_id: args.network_id,
            requested_seconds: args.seconds,
            local_public_key: public_key.to_base58(),
            ..PeerProbeReport::default()
        },
        started: Instant::now(),
        ephemeral_to_master: HashMap::new(),
        signers: BTreeSet::new(),
    };
    probe.log(format!(
        "peer-probe target={} network_id={} window={}s transport=tls",
        args.target,
        args.network_id
            .map_or_else(|| "none".to_owned(), |n| n.to_string()),
        args.seconds
    ));
    probe.log(format!(
        "local node key {public_key} (throwaway: generated for this run, never stored)"
    ));

    let addrs = match resolve_target(&args.target).await {
        Ok(addrs) => addrs,
        Err(e) => {
            overlay.shutdown().await;
            return Err(e);
        }
    };
    probe.log(format!("resolved {} address(es): {addrs:?}", addrs.len()));

    let window = Duration::from_secs(args.seconds);
    let mut deadline: Option<Instant> = None;
    let mut request_ledger = args.request_ledger;
    let mut dials = 0u32;
    for addr in addrs.iter().cycle() {
        if deadline.is_some_and(|d| Instant::now() >= d) || dials > args.max_reconnects {
            break;
        }
        dials += 1;
        probe.log(format!("dialing {addr} (attempt {dials})"));
        let peer_id = match overlay.connect(*addr).await {
            Ok(peer_id) => peer_id,
            Err(e) => {
                probe.log(format!("handshake FAILED with {addr}: {e}"));
                probe.report.handshake_failures.push(format!("{addr}: {e}"));
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let connected_at = Instant::now();
        let deadline = *deadline.get_or_insert(connected_at + window);

        // PeerConnected is always the first event for a new peer.
        let wait_until = Instant::now() + PEER_CONNECTED_TIMEOUT;
        let mut channel_closed = false;
        let info = loop {
            match tokio::time::timeout_at(wait_until.into(), events.recv()).await {
                Ok(Some(OverlayEvent::PeerConnected(info))) if info.id == peer_id => {
                    break Some(info);
                }
                Ok(Some(OverlayEvent::PeerDisconnected {
                    peer_id: id,
                    reason,
                    ..
                })) if id == peer_id => {
                    probe.log(format!(
                        "peer {addr} disconnected before PeerConnected: {reason}"
                    ));
                    break None;
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    channel_closed = true;
                    break None;
                }
                Err(_) => {
                    probe.log(format!("timed out waiting for PeerConnected from {addr}"));
                    break None;
                }
            }
        };
        let Some(info) = info else {
            if channel_closed {
                probe.log("overlay event channel closed before PeerConnected");
                break;
            }
            continue;
        };
        let mut connection = describe_connection(&info);
        probe.log(format!(
            "handshake OK: HTTP 101 from {} protocol={} tls={}",
            connection.addr,
            connection.protocol,
            connection.tls_version.as_deref().unwrap_or("none")
        ));
        probe.log(format!(
            "peer Server header: {}",
            connection.server.as_deref().unwrap_or("(none)")
        ));
        probe.log(format!(
            "peer Public-Key {}: Session-Signature verified against the cookie derived from \
             this TLS session's Finished messages",
            connection.peer_public_key
        ));

        connection.ended = probe
            .observe(&overlay, &mut events, peer_id, deadline, request_ledger)
            .await;
        request_ledger = false;
        connection.connected_secs = connected_at.elapsed().as_secs_f64();
        probe.log(format!(
            "connection to {} ended after {:.1}s: {}",
            connection.addr, connection.connected_secs, connection.ended
        ));
        if connection.ended.starts_with("decode error")
            || connection.ended.starts_with("frame error")
        {
            probe
                .report
                .overlay_decode_errors
                .push(connection.ended.clone());
        }
        probe.report.longest_connection_secs = probe
            .report
            .longest_connection_secs
            .max(connection.connected_secs);
        probe.report.connections.push(connection);
    }

    let latency = overlay
        .peers()
        .await
        .first()
        .and_then(|p| p.latency)
        .map(|d| d.as_secs_f64() * 1000.0);
    overlay.shutdown().await;
    probe.refresh_signer_counts();

    let report = probe.report.clone();
    probe.log("---- summary ----");
    probe.log(format!(
        "handshake accepted: {} ({} connection(s), {} failed dial(s))",
        report.handshake_ok(),
        report.connections.len(),
        report.handshake_failures.len()
    ));
    for c in &report.connections {
        probe.log(format!(
            "  {} server={} protocol={} tls={} up={:.1}s ended: {}",
            c.addr,
            c.server.as_deref().unwrap_or("(none)"),
            c.protocol,
            c.tls_version.as_deref().unwrap_or("none"),
            c.connected_secs,
            c.ended
        ));
    }
    probe.log(format!(
        "longest connection: {:.1}s (requested {}s; survived the {}s ping window: {})",
        report.longest_connection_secs,
        report.requested_seconds,
        PING_SURVIVAL_SECS,
        report.survived_ping_window()
    ));
    probe.log(format!(
        "pings: {} ptPING from peer (answered with ptPONG), {} ptPONG for our pings{}",
        report.peer_pings_received,
        report.pongs_received,
        latency
            .map(|ms| format!(", smoothed RTT {ms:.1} ms"))
            .unwrap_or_default()
    ));
    probe.log(format!(
        "overlay messages decoded: {} total",
        report.messages_total
    ));
    for (name, count) in &report.messages_by_type {
        probe.log(format!("  {name:<28} {count}"));
    }
    probe.log(format!(
        "overlay decode errors: {}{}",
        report.overlay_decode_errors.len(),
        if report.overlay_decode_errors.is_empty() {
            String::new()
        } else {
            format!(" {:?}", report.overlay_decode_errors)
        }
    ));
    for (label, tally) in [
        ("validations (STValidation)", &report.validations),
        ("manifests", &report.manifests),
        ("transactions", &report.transactions),
    ] {
        probe.log(format!(
            "{label}: received={} decoded={} non_canonical_order={} byte_exact_roundtrip={} \
             sig_verified={} sig_failed={} sig_not_checked={} decode_failed={}",
            tally.received,
            tally.decoded,
            tally.non_canonical_field_order,
            tally.reserialized_identically,
            tally.signature_verified,
            tally.signature_failed,
            tally.signature_not_checked,
            tally.decode_failed
        ));
        for err in &tally.errors {
            probe.log(format!("  {label} error sample: {err}"));
        }
    }
    probe.log(format!(
        "validation signers: {} distinct signing keys, {} of them named by a verified manifest; \
         ledger sequences {}",
        report.validation_signers,
        report.validation_signers_with_manifest,
        report
            .validation_ledger_seq_range
            .map_or_else(|| "none".to_owned(), |(lo, hi)| format!("{lo}..={hi}"))
    ));
    probe.log(format!(
        "proposals: received={} sig_verified={} sig_failed={}",
        report.proposals_received, report.proposals_verified, report.proposals_failed
    ));
    probe.log(format!(
        "validator-list blobs seen: {}; endpoints advertised: {} (neither is applied)",
        report.validator_list_blobs, report.endpoints_advertised
    ));
    match &report.ledger_base {
        Some(l) => probe.log(format!(
            "ledger base: seq={} hash={} header_hash_matches={}",
            l.ledger_seq, l.ledger_hash, l.header_hash_matches
        )),
        None => probe.log("ledger base: no reply received"),
    }
    probe.log(format!(
        "RESULT: {}",
        if report.passed() { "PASS" } else { "FAIL" }
    ));
    println!(
        "SUMMARY_JSON: {}",
        serde_json::to_string(&report).map_err(ValidatorError::Json)?
    );
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{sign_validation, VF_FULL_VALIDATION};
    use xrpl_crypto::Hash256;
    use xrpl_overlay::{TMProposeSet, TMValidation};

    #[test]
    fn parses_peer_probe_arguments() {
        let args = PeerProbeArgs::parse_from([
            "s.altnet.rippletest.net:51235",
            "--network-id",
            "1",
            "--seconds=200",
            "--no-ledger-request",
        ])
        .unwrap();
        assert_eq!(args.target, "s.altnet.rippletest.net:51235");
        assert_eq!(args.network_id, Some(1));
        assert_eq!(args.seconds, 200);
        assert!(!args.request_ledger);
        assert_eq!(args.max_reconnects, 3);

        assert!(PeerProbeArgs::parse_from(["--help"]).unwrap().help);
        assert!(PeerProbeArgs::parse_from(Vec::<String>::new()).is_err());
        assert!(PeerProbeArgs::parse_from(["a:1", "b:2"]).is_err());
        assert!(PeerProbeArgs::parse_from(["a:1", "--seconds", "0"]).is_err());
        assert!(PeerProbeArgs::parse_from(["a:1", "--network-id"]).is_err());
        assert!(PeerProbeArgs::parse_from(["a:1", "--network-id", "x"]).is_err());
        assert!(PeerProbeArgs::parse_from(["a:1", "--bogus"]).is_err());
    }

    #[test]
    fn manifest_with_non_canonical_field_order_is_decoded_counted_and_verified() {
        let (master_pk, master_sk) = Seed::from_passphrase("probe-manifest-master")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let (eph_pk, eph_sk) = Seed::from_passphrase("probe-manifest-ephemeral")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut manifest = STObject::new();
        manifest.set_u32(sf::SEQUENCE, 7).unwrap();
        manifest
            .set_vl(sf::PUBLIC_KEY, master_pk.as_bytes().to_vec())
            .unwrap();
        manifest
            .set_vl(sf::SIGNING_PUB_KEY, eph_pk.as_bytes().to_vec())
            .unwrap();
        let payload = serialize_for_signing(&manifest).unwrap();
        let eph_sig = eph_sk
            .sign_prefixed(KeyType::Secp256k1, HashPrefix::Manifest, &[&payload])
            .unwrap();
        let master_sig = master_sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
            .unwrap();
        manifest
            .set_vl(sf::SIGNATURE, eph_sig.as_bytes().to_vec())
            .unwrap();
        manifest
            .set_vl(sf::MASTER_SIGNATURE, master_sig.as_bytes().to_vec())
            .unwrap();
        let canonical = serialize(&manifest).unwrap();

        let check = |tally: &mut ObjectTally, raw: &[u8]| {
            let mut verified = None;
            tally.check(raw, |obj| {
                verified = verify_manifest(obj)?;
                Ok(Some(verified.is_some()))
            });
            verified.map(|v| (v.master, v.ephemeral))
        };
        let expected_keys = Some((
            master_pk.as_bytes().to_vec(),
            Some(eph_pk.as_bytes().to_vec()),
        ));

        let mut tally = ObjectTally::default();
        assert_eq!(check(&mut tally, &canonical), expected_keys);

        // Move the leading Sequence field (1 header byte + 4 value bytes) to the end.
        assert_eq!(canonical[0], 0x24);
        let mut reordered = canonical[5..].to_vec();
        reordered.extend_from_slice(&canonical[..5]);
        assert_eq!(
            deserialize(&reordered),
            Err(CodecError::NonCanonicalFieldOrder)
        );
        assert_eq!(check(&mut tally, &reordered), expected_keys);

        // A flipped bit in the master key still decodes but must not verify.
        let mut tampered = canonical.clone();
        let key_at = tampered
            .windows(master_pk.as_bytes().len())
            .position(|w| w == master_pk.as_bytes())
            .unwrap();
        tampered[key_at + 5] ^= 0x01;
        assert_eq!(check(&mut tally, &tampered), None);

        assert_eq!(
            tally,
            ObjectTally {
                received: 3,
                decoded: 3,
                non_canonical_field_order: 1,
                reserialized_identically: 2,
                signature_verified: 2,
                signature_failed: 1,
                signature_not_checked: 0,
                decode_failed: 0,
                errors: tally.errors.clone(),
            }
        );
        assert_eq!(tally.errors.len(), 1);
    }

    #[tokio::test]
    async fn probe_reports_handshake_messages_and_signatures_from_a_local_tls_peer() {
        // A local xrpl-rs node in TLS mode stands in for the remote peer.
        let (server_pk, server_sk) = Seed::from_passphrase("probe-test-server")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg =
            OverlayConfig::new(server_pk, server_sk.clone(), "127.0.0.1:0".parse().unwrap());
        cfg.transport_mode = TransportMode::Tls;
        cfg.network_id = Some(77);
        let (server, mut server_events) = OverlayManager::start(cfg).await.unwrap();
        let server_addr = server.local_addr();

        let feeder = server.clone();
        let feed = tokio::spawn(async move {
            while let Some(event) = server_events.recv().await {
                if !matches!(event, OverlayEvent::PeerConnected(_)) {
                    continue;
                }
                let mut val = STObject::new();
                val.set_u32(sf::FLAGS, VF_FULL_VALIDATION).unwrap();
                val.set_u32(sf::LEDGER_SEQUENCE, 100).unwrap();
                val.set_u32(sf::SIGNING_TIME, 700_000_000).unwrap();
                val.set_h256(sf::LEDGER_HASH, Hash256([0xAA; 32])).unwrap();
                sign_validation(
                    &mut val,
                    server_pk.as_public_key(),
                    server_sk.as_secret_key(),
                )
                .unwrap();
                let good = serialize(&val).unwrap();
                // Same validation with one signed byte changed: decodes, must not verify.
                let mut forged = val.clone();
                forged.set_u32(sf::LEDGER_SEQUENCE, 101).unwrap();
                let forged = serialize(&forged).unwrap();
                for validation in [good, forged] {
                    feeder
                        .broadcast_validation(TMValidation {
                            validation,
                            checked_signature: None,
                            hops: None,
                            sig_preverified: false,
                        })
                        .await;
                }

                let mut proposal = TMProposeSet {
                    propose_seq: 0,
                    current_tx_hash: Hash256([0x44; 32]),
                    node_pub_key: Vec::new(),
                    close_time: 750_000_100,
                    signature: Vec::new(),
                    previous_ledger: Hash256([0x33; 32]),
                    checked_signature: None,
                    added_transactions: Vec::new(),
                    removed_transactions: Vec::new(),
                    hops: None,
                    sig_preverified: false,
                };
                proposal.sign(&server_sk, KeyType::Secp256k1).unwrap();
                feeder.broadcast_proposal(proposal).await;
            }
        });

        let args = PeerProbeArgs {
            target: server_addr.to_string(),
            network_id: Some(77),
            seconds: 2,
            ..PeerProbeArgs::default()
        };
        let report = run_peer_probe(&args).await.unwrap();

        assert!(report.handshake_ok(), "{report:?}");
        assert!(report.passed(), "{report:?}");
        assert!(!report.survived_ping_window());
        assert_eq!(report.connections.len(), 1);
        let conn = &report.connections[0];
        assert_eq!(conn.peer_public_key, server_pk.to_base58());
        assert_eq!(conn.server.as_deref(), Some("challenger/0.1.0"));
        assert_eq!(conn.tls_version.as_deref(), Some("TLSv1.3"));
        assert_eq!(conn.ended, "observation window elapsed, still connected");
        assert!(conn.connected_secs >= 1.9);
        assert_ne!(report.local_public_key, server_pk.to_base58());

        assert_eq!(report.messages_by_type.get("mtVALIDATION"), Some(&2));
        assert_eq!(report.messages_by_type.get("mtPROPOSE_LEDGER"), Some(&1));
        assert_eq!(report.validations.received, 2);
        assert_eq!(report.validations.decoded, 2);
        assert_eq!(report.validations.reserialized_identically, 2);
        assert_eq!(report.validations.signature_verified, 1);
        assert_eq!(report.validations.signature_failed, 1);
        assert_eq!(report.validation_signers, 1);
        assert_eq!(report.validation_signers_with_manifest, 0);
        assert_eq!(report.validation_ledger_seq_range, Some((100, 101)));
        assert_eq!(
            (report.proposals_received, report.proposals_verified),
            (1, 1)
        );
        assert!(report.overlay_decode_errors.is_empty());

        // A wrong Network-ID is a failed handshake, not a pass.
        let wrong_network = PeerProbeArgs {
            target: server_addr.to_string(),
            network_id: Some(78),
            seconds: 1,
            max_reconnects: 0,
            ..PeerProbeArgs::default()
        };
        let failed = run_peer_probe(&wrong_network).await.unwrap();
        assert!(!failed.handshake_ok());
        assert!(!failed.passed());
        assert_eq!(failed.handshake_failures.len(), 1);

        feed.abort();
        server.shutdown().await;
    }
}
