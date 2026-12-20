//! Standalone mini-Jev System-1 AI peering sidecar for stock `xrpld` / `rippled` nodes.
//!
//! Polls `xrpld`'s local admin JSON-RPC (`peers`), scores active peers with
//! [`xrpl_decider::MiniJevDecider`] (8->16->4 online-SGD MLP), promotes and persists
//! high-utility outbound peers (redialing via `connect` and optionally reserving slots via
//! `peer_reservations_add`), and flags (or optionally evicts via `ss -K`) low-utility peers.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use xrpl_decider::{MiniJevDecider, PeerAction, PeerFeatures};

const MIN_PEERS_FOR_EVICTION: usize = 8;
const MIN_TENURE_SECS: f32 = 300.0;
const EVICTION_COOLDOWN: Duration = Duration::from_secs(300);
const MIN_EVICT_CONFIDENCE: f32 = 0.65;
const MIN_KEEP_CONFIDENCE: f32 = 0.85;
const MAX_PREFERRED_PEERS: usize = 8;
const RPC_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
struct Config {
    rpc_host: String,
    rpc_port: u16,
    interval_secs: u64,
    state_path: PathBuf,
    fixed_ips: Vec<IpAddr>,
    reserve: bool,
    evict_ss: bool,
    dry_run: bool,
    once: bool,
}

impl Config {
    fn from_args<I: IntoIterator<Item = String>>(args: I) -> Result<Self, String> {
        let mut cfg = Self {
            rpc_host: "127.0.0.1".into(),
            rpc_port: 5005,
            interval_secs: 60,
            state_path: PathBuf::from("decider_peers.txt"),
            fixed_ips: Vec::new(),
            reserve: false,
            evict_ss: false,
            dry_run: false,
            once: false,
        };
        let mut it = args.into_iter();
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--rpc" => {
                    let v = it.next().ok_or("--rpc requires host:port")?;
                    let (h, p) = parse_rpc_endpoint(&v)?;
                    cfg.rpc_host = h;
                    cfg.rpc_port = p;
                }
                "--interval" => {
                    let v = it.next().ok_or("--interval requires seconds")?;
                    cfg.interval_secs =
                        v.parse().map_err(|_| format!("invalid --interval: {v}"))?;
                }
                "--state" => {
                    cfg.state_path = PathBuf::from(it.next().ok_or("--state requires a path")?);
                }
                "--fixed" => {
                    let v = it.next().ok_or("--fixed requires comma-separated IPs")?;
                    for tok in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let ip: IpAddr = tok.parse().map_err(|_| format!("invalid IP: {tok}"))?;
                        cfg.fixed_ips.push(ip);
                    }
                }
                "--reserve" => cfg.reserve = true,
                "--evict-ss" => cfg.evict_ss = true,
                "--dry-run" => cfg.dry_run = true,
                "--once" => cfg.once = true,
                "-h" | "--help" => {
                    return Err(USAGE.to_string());
                }
                other => return Err(format!("unknown argument: {other}\n\n{USAGE}")),
            }
        }
        Ok(cfg)
    }
}

const USAGE: &str = "\
xrpl-decider-xrpld — standalone mini-Jev AI peering sidecar for stock xrpld/rippled

USAGE:
  xrpl-decider-xrpld [OPTIONS]

OPTIONS:
  --rpc <host:port>      Admin JSON-RPC endpoint (default: 127.0.0.1:5005)
  --interval <secs>      Evaluation interval in seconds (default: 60)
  --state <path>         Preferred-peers persistence file (default: decider_peers.txt)
  --fixed <ip,ip,...>    Protected peer IPs never to evict
  --reserve              Call peer_reservations_add for promoted peers with a public_key
  --evict-ss             Actively evict low-utility peers via `ss -K` (Linux, CAP_NET_ADMIN)
  --dry-run              Log decisions without mutating xrpld or sockets
  --once                 Run a single evaluation tick and exit";

#[derive(Debug, Clone, PartialEq)]
struct XrpldPeer {
    addr: SocketAddr,
    public_key: Option<String>,
    rtt_ms: f32,
    inbound: bool,
    uptime_secs: Option<f32>,
    insane: bool,
    has_ledger: bool,
    recv_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PreferredPeer {
    addr: SocketAddr,
    public_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
struct TickOutcome {
    promoted: Vec<(PreferredPeer, f32, f32)>,
    redial: Vec<SocketAddr>,
    evict: Option<(SocketAddr, PeerAction, f32)>,
    scored: usize,
}

struct SidecarState {
    model: MiniJevDecider,
    first_seen_at: HashMap<SocketAddr, Instant>,
    prev_recv: HashMap<SocketAddr, u64>,
    preferred: Vec<PreferredPeer>,
    last_eviction: Option<Instant>,
}

impl SidecarState {
    fn new(preferred: Vec<PreferredPeer>) -> Self {
        Self {
            model: MiniJevDecider::new(),
            first_seen_at: HashMap::new(),
            prev_recv: HashMap::new(),
            preferred,
            last_eviction: None,
        }
    }

    fn evaluate(&mut self, peers: &[XrpldPeer], fixed_ips: &[IpAddr], now: Instant) -> TickOutcome {
        self.first_seen_at
            .retain(|a, _| peers.iter().any(|p| p.addr == *a));
        self.prev_recv
            .retain(|a, _| peers.iter().any(|p| p.addr == *a));

        let mut delta_recv: Vec<u64> = Vec::with_capacity(peers.len());
        let mut total_delta = 0u64;
        for p in peers {
            self.first_seen_at.entry(p.addr).or_insert(now);
            let prev = self.prev_recv.insert(p.addr, p.recv_count).unwrap_or(0);
            let d = p.recv_count.saturating_sub(prev);
            total_delta = total_delta.saturating_add(d);
            delta_recv.push(d);
        }

        let can_evict = peers.len() > MIN_PEERS_FOR_EVICTION
            && !self
                .last_eviction
                .is_some_and(|t| now.duration_since(t) < EVICTION_COOLDOWN);

        let mut best_evict: Option<(SocketAddr, PeerAction, f32)> = None;
        let mut good_candidates: Vec<(PreferredPeer, f32, f32)> = Vec::new();
        let mut scored = 0usize;

        for (p, &d_recv) in peers.iter().zip(&delta_recv) {
            let tenure_secs = p.uptime_secs.unwrap_or_else(|| {
                now.duration_since(self.first_seen_at[&p.addr])
                    .as_secs_f32()
            });
            if tenure_secs < MIN_TENURE_SECS {
                continue;
            }
            scored += 1;

            let activity_rate = if total_delta > 0 {
                (d_recv as f32 / total_delta as f32).min(1.0)
            } else if !p.insane && p.has_ledger && p.rtt_ms < 400.0 {
                0.15
            } else {
                0.0
            };

            let features = PeerFeatures {
                rtt_ms: p.rtt_ms,
                first_seen_rate: activity_rate,
                sync_useful_ratio: if p.insane {
                    0.0
                } else if p.has_ledger {
                    0.85
                } else {
                    0.4
                },
                timeout_rate: if p.insane || p.rtt_ms > 2000.0 {
                    0.25
                } else {
                    0.0
                },
                subnet_density: peers
                    .iter()
                    .filter(|q| same_subnet(p.addr.ip(), q.addr.ip()))
                    .count() as f32,
                fault_rate: if p.insane { 0.35 } else { 0.0 },
                tenure_secs,
                is_inbound: p.inbound,
            };

            if !p.insane && p.has_ledger && p.rtt_ms < 250.0 {
                self.model.update_peer_outcome(&features, PeerAction::Keep);
            } else if p.insane || (p.rtt_ms > 1500.0 && activity_rate == 0.0) {
                self.model.update_peer_outcome(&features, PeerAction::Evict);
            }

            let d = self.model.classify_peer(&features);
            if d.value == PeerAction::Keep
                && d.confidence >= MIN_KEEP_CONFIDENCE
                && !p.inbound
                && !p.insane
            {
                good_candidates.push((
                    PreferredPeer {
                        addr: p.addr,
                        public_key: p.public_key.clone(),
                    },
                    d.confidence,
                    p.rtt_ms,
                ));
            }

            if !can_evict || fixed_ips.contains(&p.addr.ip()) {
                continue;
            }
            if matches!(d.value, PeerAction::Evict | PeerAction::Ban)
                && d.confidence >= MIN_EVICT_CONFIDENCE
                && best_evict.is_none_or(|(_, _, c)| d.confidence > c)
            {
                best_evict = Some((p.addr, d.value, d.confidence));
            }
        }

        good_candidates.sort_by(|a, b| b.1.total_cmp(&a.1));
        let mut promoted = Vec::new();
        for (cand, confidence, rtt_ms) in good_candidates.into_iter().take(MAX_PREFERRED_PEERS) {
            if !self.preferred.iter().any(|x| x.addr == cand.addr) {
                if self.preferred.len() >= MAX_PREFERRED_PEERS {
                    self.preferred.pop();
                }
                self.preferred.insert(0, cand.clone());
                promoted.push((cand, confidence, rtt_ms));
            }
        }

        let redial: Vec<SocketAddr> = self
            .preferred
            .iter()
            .map(|p| p.addr)
            .filter(|addr| {
                !peers
                    .iter()
                    .any(|p| p.addr == *addr || p.addr.ip() == addr.ip())
            })
            .take(2)
            .collect();

        if best_evict.is_some() {
            self.last_eviction = Some(now);
        }

        TickOutcome {
            promoted,
            redial,
            evict: best_evict,
            scored,
        }
    }
}

fn parse_rpc_endpoint(raw: &str) -> Result<(String, u16), String> {
    let stripped = raw
        .strip_prefix("http://")
        .unwrap_or(raw)
        .trim_end_matches('/');
    let (host, port_str) = stripped
        .rsplit_once(':')
        .ok_or_else(|| format!("expected host:port, got {raw}"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in {raw}"))?;
    Ok((host.trim_matches(['[', ']']).to_string(), port))
}

fn parse_peer_addr(raw: &str) -> Option<SocketAddr> {
    let normalized = raw.strip_prefix("[::ffff:").map_or_else(
        || raw.strip_prefix("::ffff:").unwrap_or(raw).to_string(),
        |rest| rest.replace("]:", ":"),
    );
    normalized.parse::<SocketAddr>().ok()
}

fn parse_peers_response(v: &Value) -> Result<Vec<XrpldPeer>, String> {
    let arr = v
        .get("result")
        .and_then(|r| r.get("peers"))
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing result.peers in response: {v}"))?;

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(addr) = item
            .get("address")
            .and_then(Value::as_str)
            .and_then(parse_peer_addr)
        else {
            continue;
        };
        let rtt_ms = item
            .get("latency")
            .and_then(Value::as_f64)
            .map_or(200.0, |x| x as f32);
        let inbound = item
            .get("inbound")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let uptime_secs = item.get("uptime").and_then(Value::as_f64).map(|x| x as f32);
        let insane = item
            .get("sanity")
            .and_then(Value::as_str)
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("insane"));
        let has_ledger = item.get("ledger").is_some()
            || item
                .get("complete_ledgers")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty() && s != "empty");
        let recv_count = item
            .get("metrics")
            .and_then(|m| m.get("recv_count").or_else(|| m.get("total")))
            .and_then(Value::as_u64)
            .or_else(|| item.get("packets").and_then(Value::as_u64))
            .unwrap_or(0);
        let public_key = item
            .get("public_key")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        out.push(XrpldPeer {
            addr,
            public_key,
            rtt_ms,
            inbound,
            uptime_secs,
            insane,
            has_ledger,
            recv_count,
        });
    }
    Ok(out)
}

fn rpc_call(host: &str, port: u16, body: &Value) -> Result<Value, String> {
    let payload = serde_json::to_string(body).map_err(|e| e.to_string())?;
    let mut stream =
        TcpStream::connect((host, port)).map_err(|e| format!("connect {host}:{port}: {e}"))?;
    let _ = stream.set_read_timeout(Some(RPC_TIMEOUT));
    let _ = stream.set_write_timeout(Some(RPC_TIMEOUT));

    let req = format!(
        "POST / HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write rpc: {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read rpc: {e}"))?;
    let body_bytes = extract_http_body(&raw)?;
    serde_json::from_slice(&body_bytes).map_err(|e| format!("json parse: {e}"))
}

fn extract_http_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let headers = String::from_utf8_lossy(&raw[..sep]).to_ascii_lowercase();
    let body = &raw[sep + 4..];
    if !headers.contains("transfer-encoding: chunked") {
        return Ok(body.to_vec());
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(crlf) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_hex = String::from_utf8_lossy(&body[pos..pos + crlf]);
        let size = usize::from_str_radix(len_hex.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "invalid chunk size".to_string())?;
        pos += crlf + 2;
        if size == 0 || pos + size > body.len() {
            break;
        }
        out.extend_from_slice(&body[pos..pos + size]);
        pos += size + 2;
    }
    Ok(out)
}

fn load_preferred(path: &Path) -> Vec<PreferredPeer> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| {
            s.lines()
                .filter_map(|line| {
                    let mut parts = line.split_whitespace();
                    let addr = parts.next()?.parse::<SocketAddr>().ok()?;
                    let public_key = parts.next().map(ToString::to_string);
                    Some(PreferredPeer { addr, public_key })
                })
                .take(MAX_PREFERRED_PEERS)
                .collect()
        })
        .unwrap_or_default()
}

fn save_preferred(path: &Path, peers: &[PreferredPeer]) -> Result<(), String> {
    let body = peers
        .iter()
        .map(|p| match &p.public_key {
            Some(k) => format!("{} {k}", p.addr),
            None => p.addr.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(path, body).map_err(|e| format!("write {}: {e}", path.display()))
}

fn same_subnet(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets()[..3] == y.octets()[..3],
        (IpAddr::V6(x), IpAddr::V6(y)) => x.octets()[..6] == y.octets()[..6],
        _ => false,
    }
}

fn evict_via_ss(addr: SocketAddr) -> Result<(), String> {
    let status = Command::new("ss")
        .args([
            "-K",
            "dst",
            &addr.ip().to_string(),
            "dport",
            "=",
            &addr.port().to_string(),
        ])
        .status()
        .map_err(|e| format!("spawn ss -K: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("ss -K exited with {status}"))
    }
}

fn run_tick(cfg: &Config, state: &mut SidecarState) -> Result<(), String> {
    let resp = rpc_call(&cfg.rpc_host, cfg.rpc_port, &json!({ "method": "peers" }))?;
    let peers = parse_peers_response(&resp)?;
    let outcome = state.evaluate(&peers, &cfg.fixed_ips, Instant::now());

    eprintln!(
        "[decider-xrpld] peers={} scored={} promoted={} redial={} evict={}",
        peers.len(),
        outcome.scored,
        outcome.promoted.len(),
        outcome.redial.len(),
        outcome
            .evict
            .map_or_else(|| "none".into(), |(a, _, _)| a.to_string())
    );

    if !outcome.promoted.is_empty() {
        for (p, conf, rtt) in &outcome.promoted {
            eprintln!(
                "[decider-xrpld] PROMOTE addr={} rtt_ms={:.0} confidence={:.4}",
                p.addr, rtt, conf
            );
            if cfg.reserve && !cfg.dry_run {
                if let Some(pk) = &p.public_key {
                    let _ = rpc_call(
                        &cfg.rpc_host,
                        cfg.rpc_port,
                        &json!({
                            "method": "peer_reservations_add",
                            "params": [{ "public_key": pk, "description": "mini-jev-decider" }]
                        }),
                    );
                }
            }
        }
        if !cfg.dry_run {
            let _ = save_preferred(&cfg.state_path, &state.preferred);
        }
    }

    for addr in &outcome.redial {
        eprintln!("[decider-xrpld] REDIAL addr={addr} dry_run={}", cfg.dry_run);
        if !cfg.dry_run {
            let _ = rpc_call(
                &cfg.rpc_host,
                cfg.rpc_port,
                &json!({
                    "method": "connect",
                    "params": [{ "ip": addr.ip().to_string(), "port": addr.port() }]
                }),
            );
        }
    }

    if let Some((addr, action, conf)) = outcome.evict {
        eprintln!(
            "[decider-xrpld] EVICT_CANDIDATE addr={addr} action={action:?} confidence={conf:.4} active={}",
            cfg.evict_ss && !cfg.dry_run
        );
        if cfg.evict_ss && !cfg.dry_run {
            if let Err(e) = evict_via_ss(addr) {
                eprintln!("[decider-xrpld] ss -K failed for {addr}: {e}");
            }
        }
    }
    Ok(())
}

fn main() {
    let cfg = match Config::from_args(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(if msg == USAGE { 0 } else { 2 });
        }
    };
    let preferred = load_preferred(&cfg.state_path);
    if !preferred.is_empty() {
        eprintln!(
            "[decider-xrpld] loaded {} preferred peers from {}",
            preferred.len(),
            cfg.state_path.display()
        );
    }
    let mut state = SidecarState::new(preferred);
    loop {
        if let Err(e) = run_tick(&cfg, &mut state) {
            eprintln!("[decider-xrpld] tick error: {e}");
        }
        if cfg.once {
            break;
        }
        std::thread::sleep(Duration::from_secs(cfg.interval_secs));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_peer(ip: &str, rtt_ms: f32, inbound: bool, insane: bool, recv: u64) -> XrpldPeer {
        XrpldPeer {
            addr: format!("{ip}:51235").parse().unwrap(),
            public_key: Some(format!("n9Key{ip}")),
            rtt_ms,
            inbound,
            uptime_secs: Some(1800.0),
            insane,
            has_ledger: !insane,
            recv_count: recv,
        }
    }

    #[test]
    fn parses_rippled_peers_json_including_ipv4_mapped_ipv6() {
        let raw = json!({
            "result": {
                "peers": [
                    {
                        "address": "[::ffff:34.234.89.242]:2459",
                        "latency": 42,
                        "inbound": false,
                        "uptime": 3600,
                        "complete_ledgers": "100-200",
                        "public_key": "n9GoodPeer",
                        "metrics": { "recv_count": 5000 }
                    },
                    {
                        "address": "10.0.0.5:51235",
                        "latency": 2100,
                        "inbound": true,
                        "uptime": 900,
                        "sanity": "insane"
                    }
                ]
            }
        });
        let peers = parse_peers_response(&raw).unwrap();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].addr, "34.234.89.242:2459".parse().unwrap());
        assert_eq!(peers[0].rtt_ms, 42.0);
        assert!(!peers[0].inbound);
        assert!(!peers[0].insane);
        assert_eq!(peers[0].recv_count, 5000);
        assert!(peers[1].insane);
        assert!(peers[1].inbound);
    }

    #[test]
    fn promotes_good_outbound_and_evicts_insane_respecting_fixed_ips() {
        let mut peers: Vec<XrpldPeer> = (1..=9)
            .map(|i| mk_peer(&format!("198.51.100.{i}"), 45.0, false, false, 1000))
            .collect();
        let bad = mk_peer("203.0.113.99", 2400.0, true, true, 0);
        peers.push(bad.clone());

        let mut state = SidecarState::new(Vec::new());
        let t0 = Instant::now();
        let out = state.evaluate(&peers, &[], t0);
        assert!(
            !out.promoted.is_empty(),
            "should promote fast sane outbound peers"
        );
        assert_eq!(out.evict.map(|(a, _, _)| a), Some(bad.addr));

        // Fixed IP protection blocks eviction even after cooldown.
        let out_fixed = state.evaluate(
            &peers,
            &[bad.addr.ip()],
            t0 + EVICTION_COOLDOWN + Duration::from_secs(1),
        );
        assert!(out_fixed.evict.is_none());

        // Dropping a promoted peer schedules it for redial.
        let dropped = state.preferred[0].addr;
        let remaining: Vec<_> = peers.into_iter().filter(|p| p.addr != dropped).collect();
        let out_redial = state.evaluate(&remaining, &[], t0 + Duration::from_secs(60));
        assert!(out_redial.redial.contains(&dropped));
    }

    #[test]
    fn decodes_chunked_http_body() {
        let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n4\r\n:1}\n\r\n0\r\n\r\n";
        let body = extract_http_body(resp).unwrap();
        assert_eq!(body, b"{\"a\":1}\n");
    }
}
