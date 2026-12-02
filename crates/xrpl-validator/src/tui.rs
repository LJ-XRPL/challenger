//! Built-in zero-dependency terminal TUI (`challenger tui`).
//!
//! Connects to one or more validator HTTP `/api/telemetry` endpoints over raw
//! `tokio::net::TcpStream` HTTP/1.1, renders a responsive dark-theme dashboard
//! using Unicode box-drawing and ANSI truecolor, and restores terminal state
//! via an RAII drop guard on exit, Ctrl-C, or panic.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::ValidatorError;

// ---------------------------------------------------------------------------
// ANSI Truecolor Palette (XRP Brand 2026 dark terminal aesthetic)
// ---------------------------------------------------------------------------

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";

const EMERALD: &str = "\x1b[38;2;34;197;94m"; // #22c55e
const CYAN: &str = "\x1b[38;2;56;189;248m"; // #38bdf8
const AMBER: &str = "\x1b[38;2;245;158;11m"; // #f59e0b
const RED: &str = "\x1b[38;2;239;68;68m"; // #ef4444
const SLATE: &str = "\x1b[38;2;100;116;139m"; // #64748b
const BORDER: &str = "\x1b[38;2;51;65;85m"; // #334155
const WHITE: &str = "\x1b[38;2;248;250;252m"; // #f8fafc
const SOFT: &str = "\x1b[38;2;203;213;225m"; // #cbd5e1

const SPARK_BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const SPARK_HISTORY_CAP: usize = 24;
const RIPPLE_EPOCH_UNIX: u64 = 946_684_800;
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_RPC_URL: &str = "http://127.0.0.1:5005";

// ---------------------------------------------------------------------------
// CLI Arguments
// ---------------------------------------------------------------------------

/// Parsed arguments for `challenger tui`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiArgs {
    /// One or more validator RPC base URLs (default `http://127.0.0.1:5005`).
    pub rpcs: Vec<String>,
    /// Optional validator log file paths for the recent log tail panel.
    pub logs: Vec<PathBuf>,
    /// Telemetry polling interval in milliseconds (default `500`).
    pub interval_ms: u64,
    /// Render a single frame to stdout without alternate screen or raw mode, then exit.
    pub once: bool,
    /// Print `tui` help.
    pub help: bool,
}

impl Default for TuiArgs {
    fn default() -> Self {
        Self {
            rpcs: vec![DEFAULT_RPC_URL.to_owned()],
            logs: Vec::new(),
            interval_ms: 500,
            once: false,
            help: false,
        }
    }
}

impl TuiArgs {
    /// Parses `challenger tui` flags (excluding the leading `tui` token).
    pub fn parse_from<I, S>(args: I) -> Result<Self, ValidatorError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Self::default();
        let mut explicit_rpcs = Vec::new();
        let mut iter = args.into_iter().map(|s| s.as_ref().to_owned());

        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--rpc" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing URL after --rpc".to_owned())
                    })?;
                    explicit_rpcs.push(normalize_rpc_url(&val)?);
                }
                s if s.starts_with("--rpc=") => {
                    let val = &s["--rpc=".len()..];
                    explicit_rpcs.push(normalize_rpc_url(val)?);
                }
                "--log" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing path after --log".to_owned())
                    })?;
                    if val.is_empty() {
                        return Err(ValidatorError::Config(
                            "empty path provided for --log".to_owned(),
                        ));
                    }
                    parsed.logs.push(PathBuf::from(val));
                }
                s if s.starts_with("--log=") => {
                    let val = &s["--log=".len()..];
                    if val.is_empty() {
                        return Err(ValidatorError::Config(
                            "empty path provided for --log=".to_owned(),
                        ));
                    }
                    parsed.logs.push(PathBuf::from(val));
                }
                "--interval-ms" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing integer after --interval-ms".to_owned())
                    })?;
                    parsed.interval_ms = parse_interval_ms(&val)?;
                }
                s if s.starts_with("--interval-ms=") => {
                    let val = &s["--interval-ms=".len()..];
                    parsed.interval_ms = parse_interval_ms(val)?;
                }
                "--once" => parsed.once = true,
                "--help" | "-h" => parsed.help = true,
                other => {
                    return Err(ValidatorError::Config(format!(
                        "unrecognized tui CLI flag `{other}`"
                    )));
                }
            }
        }

        if !explicit_rpcs.is_empty() {
            parsed.rpcs = explicit_rpcs;
        }

        Ok(parsed)
    }

    /// Returns `tui` subcommand usage text.
    #[must_use]
    pub fn help_text() -> &'static str {
        "Usage: challenger tui [OPTIONS]\n\n\
         Live terminal telemetry dashboard for one or more Challenger validators.\n\n\
         Options:\n\
         \x20 --rpc <URL>           Validator RPC base URL (repeatable; default: http://127.0.0.1:5005)\n\
         \x20 --log <PATH>          Optional validator log file for recent tail (repeatable)\n\
         \x20 --interval-ms <MS>    Telemetry refresh interval in ms (default: 500, min: 50)\n\
         \x20 --once                Render a single frame to stdout without raw mode / alt screen\n\
         \x20 -h, --help            Show tui help\n\n\
         Controls:\n\
         \x20 q / Ctrl-C            Quit\n\
         \x20 r                     Refresh immediately\n\
         \x20 1-9 / Tab             Switch active node in multi-node mode\n"
    }
}

fn normalize_rpc_url(raw: &str) -> Result<String, ValidatorError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ValidatorError::Config(
            "empty URL provided for --rpc".to_owned(),
        ));
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("http://{trimmed}"))
    }
}

fn parse_interval_ms(raw: &str) -> Result<u64, ValidatorError> {
    let ms: u64 = raw.trim().parse().map_err(|_| {
        ValidatorError::Config(format!("invalid --interval-ms value `{raw}`"))
    })?;
    if ms < 50 {
        return Err(ValidatorError::Config(
            "--interval-ms must be >= 50".to_owned(),
        ));
    }
    Ok(ms)
}

// ---------------------------------------------------------------------------
// Minimal Async HTTP/1.1 Client (zero external crates)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedEndpoint {
    host: String,
    port: u16,
    base_path: String,
    host_header: String,
    display_label: String,
}

fn parse_http_url(url: &str) -> Result<ParsedEndpoint, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// URLs are supported (got `{url}`)"))?;

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
        None => (rest, String::new()),
    };

    if authority.is_empty() {
        return Err(format!("missing host in URL `{url}`"));
    }

    let (host, port, host_header) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| format!("malformed IPv6 host in `{url}`"))?;
        let host = bracketed[..end].to_owned();
        let after = &bracketed[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid port `{p}` in `{url}`"))?
        } else if after.is_empty() {
            80
        } else {
            return Err(format!("unexpected authority suffix `{after}` in `{url}`"));
        };
        let hdr = format!("[{host}]:{port}");
        (host, port, hdr)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid port `{p}` in `{url}`"))?;
        (h.to_owned(), port, format!("{h}:{port}"))
    } else {
        (authority.to_owned(), 80, authority.to_owned())
    };

    let display_label = format!("{host}:{port}");
    Ok(ParsedEndpoint {
        host,
        port,
        base_path,
        host_header,
        display_label,
    })
}

async fn fetch_telemetry_json(url: &str) -> Result<Value, String> {
    let ep = parse_http_url(url)?;
    let addr = if ep.host.contains(':') {
        format!("[{}]:{}", ep.host, ep.port)
    } else {
        format!("{}:{}", ep.host, ep.port)
    };

    let mut stream = tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("connect timeout to {addr}"))?
        .map_err(|e| format!("connect {addr}: {e}"))?;

    let path = format!("{}/api/telemetry", ep.base_path);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        ep.host_header
    );

    tokio::time::timeout(Duration::from_millis(1000), stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "write timeout".to_owned())?
        .map_err(|e| format!("write error: {e}"))?;

    let mut raw = Vec::with_capacity(16 * 1024);
    let mut buf = [0u8; 8192];
    let read_res = tokio::time::timeout(Duration::from_millis(1500), async {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > MAX_HTTP_RESPONSE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "telemetry response exceeded 4 MiB limit",
                ));
            }
            raw.extend_from_slice(&buf[..n]);
        }
        Ok::<(), io::Error>(())
    })
    .await;

    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(format!("read error: {e}")),
        Err(_) => return Err("read timeout".to_owned()),
    }

    let Some(header_end) = find_subsequence(&raw, b"\r\n\r\n") else {
        return Err("malformed HTTP response (missing header terminator)".to_owned());
    };
    let header_bytes = &raw[..header_end];
    let body_bytes = &raw[header_end + 4..];

    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| "non-UTF8 HTTP response headers".to_owned())?;
    let mut lines = header_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(format!("HTTP {status_code} from {url}/api/telemetry"));
    }

    let is_chunked = lines.any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });

    let decoded = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };

    serde_json::from_slice::<Value>(&decoded)
        .map_err(|e| format!("invalid telemetry JSON: {e}"))
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = find_subsequence(data, b"\r\n") else {
            return Err("truncated chunked HTTP body".to_owned());
        };
        let size_line = std::str::from_utf8(&data[..crlf])
            .map_err(|_| "non-UTF8 chunk size".to_owned())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size `{size_hex}`"))?;
        data = &data[crlf + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err("truncated chunk payload".to_owned());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Node State & Rate / Sparkline Tracking
// ---------------------------------------------------------------------------

/// Per-node live telemetry state maintained across TUI refresh ticks.
#[derive(Debug, Clone)]
pub struct NodeState {
    /// Base RPC URL (e.g. `http://127.0.0.1:5005`).
    pub rpc_url: String,
    /// Short label for tab strip (e.g. `node0:5005`).
    pub label: String,
    /// Clickable dashboard URL (`<rpc_url>/dashboard`).
    pub dashboard_url: String,
    /// Optional log file path for this node.
    pub log_path: Option<PathBuf>,
    /// Most recent parsed `/api/telemetry` JSON snapshot.
    pub snapshot: Option<Value>,
    /// Most recent fetch error, if the last poll failed.
    pub last_error: Option<String>,
    /// Rolling history of `runtime.last_close_ledger_ms` samples (up to 24).
    pub close_ms_history: VecDeque<u64>,
    /// Rolling history of overlay RX messages/sec samples (up to 24).
    pub rx_rate_history: VecDeque<u64>,
    /// Previous overlay RX total for rate calculation.
    prev_rx_total: Option<u64>,
    /// Previous overlay TX total for rate calculation.
    prev_tx_total: Option<u64>,
    /// Previous `overlay.sync.nodes_applied_total` for sync rate calculation.
    prev_nodes_applied: Option<u64>,
    /// Timestamp of previous successful snapshot.
    prev_sample_at: Option<Instant>,
    /// Computed overlay RX messages/sec.
    pub rx_rate_per_s: f64,
    /// Computed overlay TX messages/sec.
    pub tx_rate_per_s: f64,
    /// Computed sync nodes applied per second.
    pub nodes_applied_rate: f64,
    /// Recent log lines (only populated if `log_path` is set).
    pub log_tail: Vec<String>,
}

impl NodeState {
    /// Creates a new `NodeState` for `index` and `rpc_url`.
    #[must_use]
    pub fn new(index: usize, rpc_url: String, log_path: Option<PathBuf>) -> Self {
        let port_suffix = parse_http_url(&rpc_url)
            .map(|ep| ep.port.to_string())
            .unwrap_or_else(|_| rpc_url.clone());
        let label = format!("node{index}:{port_suffix}");
        let dashboard_url = format!("{}/dashboard", rpc_url.trim_end_matches('/'));
        Self {
            rpc_url,
            label,
            dashboard_url,
            log_path,
            snapshot: None,
            last_error: None,
            close_ms_history: VecDeque::with_capacity(SPARK_HISTORY_CAP),
            rx_rate_history: VecDeque::with_capacity(SPARK_HISTORY_CAP),
            prev_rx_total: None,
            prev_tx_total: None,
            prev_nodes_applied: None,
            prev_sample_at: None,
            rx_rate_per_s: 0.0,
            tx_rate_per_s: 0.0,
            nodes_applied_rate: 0.0,
            log_tail: Vec::new(),
        }
    }

    /// Updates this node's rolling metrics from a newly fetched JSON snapshot.
    pub fn apply_snapshot(&mut self, snap: Value, now: Instant) {
        let close_ms = json_u64(&snap, &["runtime", "last_close_ledger_ms"]);
        if self.close_ms_history.len() >= SPARK_HISTORY_CAP {
            self.close_ms_history.pop_front();
        }
        self.close_ms_history.push_back(close_ms);

        let rx_total = json_u64(&snap, &["overlay", "message_counters", "rx_total"]);
        let tx_total = json_u64(&snap, &["overlay", "message_counters", "tx_total"]);
        let nodes_applied = json_u64(&snap, &["overlay", "sync", "nodes_applied_total"]);
        if let (Some(prev_rx), Some(prev_tx), Some(prev_at)) =
            (self.prev_rx_total, self.prev_tx_total, self.prev_sample_at)
        {
            let dt = now.saturating_duration_since(prev_at).as_secs_f64();
            if dt >= 0.05 {
                self.rx_rate_per_s = rx_total.saturating_sub(prev_rx) as f64 / dt;
                self.tx_rate_per_s = tx_total.saturating_sub(prev_tx) as f64 / dt;
                if self.rx_rate_history.len() >= SPARK_HISTORY_CAP {
                    self.rx_rate_history.pop_front();
                }
                self.rx_rate_history
                    .push_back(self.rx_rate_per_s.round() as u64);
                if let Some(prev_nodes) = self.prev_nodes_applied {
                    self.nodes_applied_rate = nodes_applied.saturating_sub(prev_nodes) as f64 / dt;
                }
            }
        }
        self.prev_rx_total = Some(rx_total);
        self.prev_tx_total = Some(tx_total);
        self.prev_nodes_applied = Some(nodes_applied);
        self.prev_sample_at = Some(now);
        self.snapshot = Some(snap);
        self.last_error = None;
    }

    /// Refreshes the tail of `self.log_path` if configured.
    pub fn refresh_log_tail(&mut self, max_lines: usize) {
        let Some(path) = &self.log_path else {
            return;
        };
        self.log_tail = read_log_tail(path, max_lines);
    }
}

fn read_log_tail(path: &Path, max_lines: usize) -> Vec<String> {
    let Ok(mut file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    let tail_window = if max_lines > 20 { 64 * 1024u64 } else { 16 * 1024u64 };
    if len > tail_window {
        use std::io::Seek;
        let _ = file.seek(io::SeekFrom::Start(len - tail_window));
    }
    let mut buf = String::new();
    if file.read_to_string(&mut buf).is_err() {
        return Vec::new();
    }
    let mut lines: Vec<String> = buf
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if lines.len() > max_lines {
        lines = lines.split_off(lines.len() - max_lines);
    }
    lines
}

// ---------------------------------------------------------------------------
// Terminal Size & RAII Raw-Mode / Alt-Screen Guard (macOS + Linux)
// ---------------------------------------------------------------------------

/// Queries `(cols, rows)` via `stty size`, falling back to `COLUMNS`/`LINES` or `(100, 32)`.
#[must_use]
pub fn query_terminal_size() -> (usize, usize) {
    if let Some(output) = run_stty(&["size"]) {
        if let Ok(text) = std::str::from_utf8(&output.stdout) {
            let mut parts = text.split_whitespace();
            if let (Some(rows_s), Some(cols_s)) = (parts.next(), parts.next()) {
                if let (Ok(rows), Ok(cols)) = (rows_s.parse::<usize>(), cols_s.parse::<usize>()) {
                    if cols >= 40 && rows >= 10 {
                        return (cols, rows);
                    }
                }
            }
        }
    }

    let cols = std::env::var("COLUMNS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&c| c >= 40)
        .unwrap_or(100);
    let rows = std::env::var("LINES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&r| r >= 10)
        .unwrap_or(32);
    (cols, rows)
}

fn run_stty(args: &[&str]) -> Option<std::process::Output> {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("stty");
        cmd.arg("-f").arg("/dev/tty").args(args).stderr(Stdio::null());
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                return Some(out);
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut cmd = Command::new("stty");
        cmd.arg("-F").arg("/dev/tty").args(args).stderr(Stdio::null());
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                return Some(out);
            }
        }
    }
    Command::new("stty")
        .args(args)
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    #[cfg(not(unix))]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", "start", "", url]);
        c
    };
    let _ = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Log severity filter for the TUI log panel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogFilter {
    /// Show all log lines (`ALL`).
    #[default]
    All,
    /// Show `INFO`, `WARN`, and `ERROR` lines (`INFO+`).
    InfoPlus,
    /// Show `WARN` and `ERROR` lines (`WARN+`).
    WarnPlus,
    /// Show `ERROR` lines only (`ERROR`).
    ErrorOnly,
}

impl LogFilter {
    /// Cycles `ALL -> WARN+ -> ERROR -> ALL`.
    #[must_use]
    pub const fn cycle(self) -> Self {
        match self {
            Self::All | Self::InfoPlus => Self::WarnPlus,
            Self::WarnPlus => Self::ErrorOnly,
            Self::ErrorOnly => Self::All,
        }
    }

    /// Short badge label for the log card title (`None` for `All`).
    #[must_use]
    pub const fn badge_label(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::InfoPlus => Some("INFO+"),
            Self::WarnPlus => Some("WARN+"),
            Self::ErrorOnly => Some("ERROR"),
        }
    }

    /// Display name for status toasts.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::InfoPlus => "INFO+",
            Self::WarnPlus => "WARN+",
            Self::ErrorOnly => "ERROR",
        }
    }

    /// Returns `true` if `line` passes this severity filter.
    #[must_use]
    pub fn matches(self, line: &str) -> bool {
        if self == Self::All {
            return true;
        }
        let level = parse_tracing_log_line(line).map(|p| p.level);
        match self {
            Self::All => true,
            Self::InfoPlus => matches!(level, Some("INFO" | "WARN" | "ERROR")),
            Self::WarnPlus => matches!(level, Some("WARN" | "ERROR")),
            Self::ErrorOnly => matches!(level, Some("ERROR")),
        }
    }
}

/// Interactive TUI display toggles controlled by hotkeys.
#[derive(Debug, Clone, Default)]
pub struct TuiViewState {
    /// Pause periodic polling (`p`).
    pub paused: bool,
    /// Full-screen live log tail view (`l`).
    pub full_logs: bool,
    /// Connected peers inspector table (`n`).
    pub show_peers: bool,
    /// Show hotkey reference card (`?`).
    pub show_help: bool,
    /// Active log severity filter (`f` / `w` / `e` / `a`).
    pub log_filter: LogFilter,
    /// Monotonic render/poll tick counter for spinner & activity animations.
    pub tick_count: usize,
    /// Transient status toast shown in the bottom bar (e.g. `Opened dashboard`).
    pub toast: Option<String>,
}

/// RAII guard that enters alternate screen + non-blocking cbreak mode and
/// unconditionally restores the terminal on drop (normal exit, Ctrl-C, or panic).
struct TerminalGuard {
    saved_stty: Option<String>,
    alt_screen_active: bool,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        let saved_stty = run_stty(&["-g"])
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        // Keep `isig` enabled so Ctrl-C always delivers SIGINT immediately on both
        // macOS and Linux even while an HTTP poll is in flight.
        let _ = run_stty(&["-icanon", "-echo", "min", "0", "time", "0"]);

        let mut stdout = io::stdout().lock();
        stdout.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")?;
        stdout.flush()?;

        Ok(Self {
            saved_stty,
            alt_screen_active: true,
        })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.alt_screen_active {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
            let _ = stdout.flush();
            self.alt_screen_active = false;
        }
        if let Some(ref saved) = self.saved_stty {
            let _ = run_stty(&[saved.as_str()]);
        }
    }
}

// ---------------------------------------------------------------------------
// Main Async Event Loop
// ---------------------------------------------------------------------------

/// Runs the `challenger tui` command.
pub async fn run_tui(args: &TuiArgs) -> Result<(), ValidatorError> {
    let mut nodes: Vec<NodeState> = args
        .rpcs
        .iter()
        .enumerate()
        .map(|(i, url)| {
            let log_path = args
                .logs
                .get(i)
                .or_else(|| (args.logs.len() == 1).then(|| &args.logs[0]))
                .cloned();
            NodeState::new(i, url.clone(), log_path)
        })
        .collect();

    if args.once {
        poll_all_nodes(&mut nodes, 5).await;
        let (cols, rows) = query_terminal_size();
        let frame = render_frame(&nodes, 0, cols, rows);
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(frame.as_bytes())
            .map_err(|e| ValidatorError::Config(format!("stdout write failed: {e}")))?;
        stdout
            .write_all(b"\n")
            .map_err(|e| ValidatorError::Config(format!("stdout write failed: {e}")))?;
        let _ = stdout.flush();
        return Ok(());
    }

    let _guard = TerminalGuard::enter()
        .map_err(|e| ValidatorError::Config(format!("failed to initialize terminal: {e}")))?;

    let mut active_idx: usize = 0;
    let mut view = TuiViewState::default();
    let poll_interval = Duration::from_millis(args.interval_ms.max(50));
    let mut next_poll = Instant::now();
    let mut force_poll = true;
    let mut need_redraw = true;

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(unix)]
    let mut sigint =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();

    let mut key_buf = [0u8; 32];

    loop {
        let now = Instant::now();
        let log_lines = if view.full_logs || view.log_filter != LogFilter::All {
            200
        } else {
            5
        };
        if force_poll || (!view.paused && now >= next_poll) {
            // Allow SIGINT/SIGTERM to interrupt an in-flight telemetry poll immediately.
            let cancelled = {
                #[cfg(unix)]
                {
                    tokio::select! {
                        biased;
                        _ = async {
                            if let Some(ref mut s) = sigint { s.recv().await; } else { std::future::pending::<()>().await; }
                        } => true,
                        _ = async {
                            if let Some(ref mut s) = sigterm { s.recv().await; } else { std::future::pending::<()>().await; }
                        } => true,
                        _ = poll_all_nodes(&mut nodes, log_lines) => false,
                    }
                }
                #[cfg(not(unix))]
                {
                    poll_all_nodes(&mut nodes, log_lines).await;
                    false
                }
            };
            if cancelled {
                break;
            }
            view.tick_count = view.tick_count.wrapping_add(1);
            force_poll = false;
            need_redraw = true;
            next_poll = Instant::now() + poll_interval;
        }

        if need_redraw {
            let (cols, rows) = query_terminal_size();
            let frame = render_frame_with_state(&nodes, active_idx, cols, rows, &view);
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(b"\x1b[H");
            for (i, line) in frame.lines().enumerate() {
                if i > 0 {
                    let _ = stdout.write_all(b"\r\n");
                }
                let _ = stdout.write_all(line.as_bytes());
                let _ = stdout.write_all(b"\x1b[K");
            }
            let _ = stdout.write_all(b"\x1b[J");
            let _ = stdout.flush();
            need_redraw = false;
        }

        // Poll keyboard input (non-blocking due to `stty min 0 time 0`).
        let mut quit = false;
        if let Ok(n) = io::stdin().read(&mut key_buf) {
            let slice = &key_buf[..n];
            // Treat a lone ESC byte as quit (ignore multi-byte arrow/CSI escape sequences).
            if slice == [0x1b] {
                quit = true;
            } else {
                for &b in slice {
                    match b {
                        b'q' | b'Q' | 0x03 => {
                            quit = true;
                            break;
                        }
                        b'r' | b'R' => {
                            view.toast = Some("Refreshed".to_owned());
                            force_poll = true;
                        }
                        b'p' | b'P' => {
                            view.paused = !view.paused;
                            view.toast = Some(if view.paused {
                                "Paused (press p to resume)".to_owned()
                            } else {
                                "Resumed".to_owned()
                            });
                            if !view.paused {
                                force_poll = true;
                            }
                            need_redraw = true;
                        }
                        b'l' | b'L' => {
                            view.full_logs = !view.full_logs;
                            view.show_peers = false;
                            view.show_help = false;
                            view.toast = None;
                            force_poll = true;
                            need_redraw = true;
                        }
                        b'n' | b'N' => {
                            view.show_peers = !view.show_peers;
                            view.full_logs = false;
                            view.show_help = false;
                            view.toast = None;
                            need_redraw = true;
                        }
                        b'f' | b'F' => {
                            view.log_filter = view.log_filter.cycle();
                            view.toast = Some(format!("Logs: {}", view.log_filter.name()));
                            force_poll = true;
                            need_redraw = true;
                        }
                        b'w' | b'W' => {
                            view.log_filter = LogFilter::WarnPlus;
                            view.toast = Some("Logs: WARN+".to_owned());
                            force_poll = true;
                            need_redraw = true;
                        }
                        b'e' | b'E' => {
                            view.log_filter = LogFilter::ErrorOnly;
                            view.toast = Some("Logs: ERROR".to_owned());
                            force_poll = true;
                            need_redraw = true;
                        }
                        b'a' | b'A' => {
                            view.log_filter = LogFilter::All;
                            view.toast = Some("Logs: ALL".to_owned());
                            force_poll = true;
                            need_redraw = true;
                        }
                        b'?' | b'h' | b'H' => {
                            view.show_help = !view.show_help;
                            view.show_peers = false;
                            view.full_logs = false;
                            view.toast = None;
                            need_redraw = true;
                        }
                        b'o' | b'O' => {
                            if let Some(node) = nodes.get(active_idx) {
                                open_in_browser(&node.dashboard_url);
                                view.toast = Some(format!("Opened {}", node.dashboard_url));
                                need_redraw = true;
                            }
                        }
                        b'\t' if nodes.len() > 1 => {
                            active_idx = (active_idx + 1) % nodes.len();
                            view.toast = None;
                            force_poll = true;
                            need_redraw = true;
                        }
                        b'1'..=b'9' => {
                            let idx = (b - b'1') as usize;
                            if idx < nodes.len() {
                                active_idx = idx;
                                view.toast = None;
                                force_poll = true;
                                need_redraw = true;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        if quit {
            break;
        }
        if force_poll || need_redraw {
            continue;
        }

        #[cfg(unix)]
        {
            tokio::select! {
                biased;
                _ = async {
                    if let Some(ref mut s) = sigint { s.recv().await; } else { std::future::pending::<()>().await; }
                } => { break; }
                _ = async {
                    if let Some(ref mut s) = sigterm { s.recv().await; } else { std::future::pending::<()>().await; }
                } => { break; }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }

        #[cfg(not(unix))]
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    Ok(())
}

async fn poll_all_nodes(nodes: &mut [NodeState], max_log_lines: usize) {
    let urls: Vec<String> = nodes.iter().map(|n| n.rpc_url.clone()).collect();
    let mut handles = Vec::with_capacity(urls.len());
    for url in urls {
        handles.push(tokio::spawn(async move { fetch_telemetry_json(&url).await }));
    }

    let now = Instant::now();
    for (node, handle) in nodes.iter_mut().zip(handles) {
        match handle.await {
            Ok(Ok(snap)) => node.apply_snapshot(snap, now),
            Ok(Err(err)) => {
                node.last_error = Some(err);
            }
            Err(join_err) => {
                node.last_error = Some(format!("poll task failed: {join_err}"));
            }
        }
        node.refresh_log_tail(max_log_lines);
    }
}

// ---------------------------------------------------------------------------
// Frame Rendering
// ---------------------------------------------------------------------------

/// Renders a complete TUI frame for `nodes[active_idx]` at terminal `(cols, rows)`.
#[must_use]
pub fn render_frame(nodes: &[NodeState], active_idx: usize, cols: usize, rows: usize) -> String {
    render_frame_with_state(nodes, active_idx, cols, rows, &TuiViewState::default())
}

/// Renders a complete TUI frame honoring interactive [`TuiViewState`] toggles
/// (`paused`, `full_logs`, `show_help`, and status `toast`).
#[must_use]
pub fn render_frame_with_state(
    nodes: &[NodeState],
    active_idx: usize,
    cols: usize,
    rows: usize,
    view: &TuiViewState,
) -> String {
    let width = cols.clamp(76, 180);
    let active = nodes.get(active_idx).or_else(|| nodes.first());
    let mut out_lines: Vec<String> = Vec::with_capacity(rows.max(32));

    let Some(node) = active else {
        return format!("{RED}No validator RPC endpoints configured.{RESET}");
    };

    // 1. Top Banner
    out_lines.extend(render_banner(nodes, active_idx, width));

    if view.show_help {
        out_lines.extend(render_help_card(nodes.len() > 1, width));
    } else if view.show_peers {
        let max_peer_rows = rows.saturating_sub(out_lines.len() + 6).clamp(6, 40);
        out_lines.extend(render_peers_card(node, width, max_peer_rows));
    } else if view.full_logs {
        let max_log_lines = rows.saturating_sub(out_lines.len() + 4).clamp(6, 40);
        out_lines.extend(render_log_card(node, view.log_filter, width, max_log_lines));
    } else {
        // Side-by-side column geometry (2-col gap between cards)
        let gap = 2usize;
        let left_w = (width - gap) / 2;
        let right_w = width - gap - left_w;

        // 2. Row 1: LEDGER & CONSENSUS | PERFORMANCE & ENGINE
        let ledger_card = render_ledger_consensus_card(node, left_w);
        let perf_card = render_performance_card(node, right_w);
        out_lines.extend(join_side_by_side(ledger_card, perf_card, left_w, right_w, gap));

        // 3. Row 2: OVERLAY & NETWORK | SYNC & RECENT LEDGERS
        let overlay_card = render_overlay_card(node, left_w);
        let sync_card = render_sync_recent_card(node, view, right_w);
        out_lines.extend(join_side_by_side(overlay_card, sync_card, left_w, right_w, gap));

        // 4. Optional Log Tail card when `--log` is provided and terminal is tall enough
        if node.log_path.is_some() && rows >= out_lines.len() + 6 {
            let max_log_lines = (rows.saturating_sub(out_lines.len() + 4)).clamp(2, 5);
            out_lines.extend(render_log_card(node, view.log_filter, width, max_log_lines));
        }
    }

    // 5. Bottom Control Bar
    out_lines.push(render_bottom_bar(node, nodes.len() > 1, view, width));

    out_lines.join("\n")
}

fn render_banner(nodes: &[NodeState], active_idx: usize, width: usize) -> Vec<String> {
    let node = &nodes[active_idx];
    let inner = width.saturating_sub(4);

    let (badge_color, badge_text) = match (&node.snapshot, &node.last_error) {
        (Some(snap), None) => {
            let state = json_str(snap, &["node", "server_state"]).to_ascii_lowercase();
            match state.as_str() {
                "validating" => (EMERALD, "● VALIDATING".to_owned()),
                "proposing" => (CYAN, "● PROPOSING".to_owned()),
                "full" => (EMERALD, "● FULL".to_owned()),
                "connected" => (AMBER, "● SYNCING".to_owned()),
                other if !other.is_empty() => (AMBER, format!("● {}", other.to_ascii_uppercase())),
                _ => (AMBER, "● SYNCING".to_owned()),
            }
        }
        (Some(_), Some(_)) => (AMBER, "● STALE".to_owned()),
        (None, _) => (RED, "● CONNECTING".to_owned()),
    };

    let title_left = format!("{BOLD}{WHITE}CHALLENGER{RESET} {CYAN}·{RESET} {SOFT}XRPL RUST VALIDATOR{RESET}");
    let title_right = if let Some(snap) = &node.snapshot {
        let (net_color, net_label) = network_badge(snap);
        format!("{BOLD}{net_color}[{net_label}]{RESET}  {BOLD}{badge_color}{badge_text}{RESET}")
    } else {
        format!("{BOLD}{badge_color}{badge_text}{RESET}")
    };
    let line1 = split_left_right(&title_left, &title_right, inner);

    let line2 = if let Some(snap) = &node.snapshot {
        let pubkey = if inner >= 92 {
            short_middle(json_str(snap, &["node", "pubkey_node"]), 14, 6)
        } else {
            short_middle(json_str(snap, &["node", "pubkey_node"]), 8, 4)
        };
        let uptime = format_duration(json_u64(snap, &["node", "uptime_s"]));
        let tls = json_str(snap, &["node", "transport_mode"]);
        let tls_badge = if tls.eq_ignore_ascii_case("tls") {
            format!("{EMERALD}TLS{RESET}")
        } else {
            format!("{AMBER}{tls}{RESET}")
        };
        let sep = if inner >= 92 { "  ·  " } else { " · " };
        let meta_left = format!(
            "{SLATE}Key{RESET} {SOFT}{pubkey}{RESET}{SLATE}{sep}Up{RESET} {WHITE}{uptime}{RESET}{SLATE}{sep}Peer{RESET} {tls_badge}"
        );
        let meta_right = format!("{CYAN}{}{RESET}", node.dashboard_url);
        split_left_right(&meta_left, &meta_right, inner)
    } else {
        let msg = node
            .last_error
            .as_deref()
            .unwrap_or("Waiting for telemetry...");
        format!(
            "{AMBER}Connecting to {}{RESET}  {SLATE}({}){RESET}",
            node.rpc_url,
            truncate_plain(msg, inner.saturating_sub(36))
        )
    };

    let mut body = vec![line1, line2];

    if nodes.len() > 1 {
        let mut tabs = String::new();
        for (i, n) in nodes.iter().enumerate() {
            if i > 0 {
                tabs.push_str("  ");
            }
            let dot = match (&n.snapshot, &n.last_error) {
                (Some(_), None) => format!("{EMERALD}●{RESET}"),
                (Some(_), Some(_)) => format!("{AMBER}●{RESET}"),
                (None, _) => format!("{RED}●{RESET}"),
            };
            if i == active_idx {
                let _ = write!(
                    tabs,
                    "{BOLD}{CYAN}[{}]{RESET} {dot} {BOLD}{WHITE}{}{RESET}",
                    i + 1,
                    n.label
                );
            } else {
                let _ = write!(
                    tabs,
                    "{SLATE}[{}]{RESET} {dot} {SLATE}{}{RESET}",
                    i + 1,
                    n.label
                );
            }
        }
        body.push(tabs);
    }

    render_card_plain(&body, width)
}

fn render_ledger_consensus_card(node: &NodeState, width: usize) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card(
            "LEDGER & CONSENSUS",
            CYAN,
            &[
                format!("{SLATE}Awaiting telemetry snapshot...{RESET}"),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            width,
        );
    };

    let val_seq = json_u64(snap, &["ledger", "validated", "ledger_seq"]);
    let val_hash = short_hash(json_str(snap, &["ledger", "validated", "ledger_hash"]), 10);
    let lcl_seq = json_u64(snap, &["ledger", "lcl", "ledger_seq"]);
    let complete_raw = json_str(snap, &["node", "complete_ledgers"]);
    let gaps = json_u64(snap, &["runtime", "complete_ledgers_gaps"]);

    let complete_summary = format_complete_ledgers(complete_raw, gaps, inner.saturating_sub(18));

    let phase = json_str(snap, &["consensus", "phase"]);
    let mode = json_str(snap, &["consensus", "mode"]);
    let phase_color = match phase.to_ascii_lowercase().as_str() {
        "open" => CYAN,
        "establish" => AMBER,
        "processing" | "accepted" => EMERALD,
        _ => SOFT,
    };
    let mode_color = match mode.to_ascii_lowercase().as_str() {
        "proposing" => EMERALD,
        "observing" => CYAN,
        "wrongledger" | "switchedledger" => RED,
        _ => SOFT,
    };

    let round_elapsed = json_u64(snap, &["consensus", "round_elapsed_ms"]);
    let prev_round = json_u64(snap, &["consensus", "prev_round_ms"]).max(1);
    let converge_pct = json_i64(snap, &["consensus", "converge_percent"]);
    let pct = if converge_pct > 0 {
        (converge_pct as u64).min(100)
    } else {
        ((round_elapsed.saturating_mul(100)) / prev_round).min(100)
    };
    let bar_w = if inner >= 46 { 12 } else { 8 };
    let bar = render_progress_bar(pct, bar_w, phase_color);

    let lcl_vals = json_u64(snap, &["consensus", "lcl_validations_count"]);
    let unl_quorum = json_u64(snap, &["consensus", "unl_quorum"]);
    let unl_size = json_u64(snap, &["consensus", "unl_size"]);
    let quorum_color = if lcl_vals >= unl_quorum && unl_quorum > 0 {
        EMERALD
    } else {
        AMBER
    };

    let proposers = json_u64(snap, &["consensus", "peer_proposals_count"]);
    let disputes = json_u64(snap, &["consensus", "disputed_txs_count"]);
    let dispute_color = if disputes == 0 { EMERALD } else { AMBER };

    let am_enabled = json_u64(snap, &["amendments", "summary", "enabled"]);
    let am_total = json_u64(snap, &["amendments", "summary", "total"]);
    let next_flag = json_u64(snap, &["amendments", "flag_ledger", "next_flag_seq"]);
    let until_flag = json_u64(snap, &["amendments", "flag_ledger", "ledgers_until_flag"]);

    let rows = vec![
        kv_row(
            "Validated",
            &format!("{BOLD}{WHITE}#{val_seq}{RESET} {SLATE}{val_hash}{RESET}"),
            inner,
        ),
        kv_row(
            "LCL / Range",
            &format!("{WHITE}#{lcl_seq}{RESET} {SLATE}·{RESET} {complete_summary}"),
            inner,
        ),
        kv_row(
            "RCPA Phase",
            &format!("{BOLD}{phase_color}{phase}{RESET} {SLATE}/{RESET} {mode_color}{mode}{RESET}"),
            inner,
        ),
        kv_row(
            "Round Timer",
            &format!("{bar} {WHITE}{round_elapsed}ms{RESET}"),
            inner,
        ),
        kv_row(
            "UNL Quorum",
            &format!("{BOLD}{quorum_color}{lcl_vals} / {unl_quorum}{RESET} {SLATE}(UNL {unl_size}){RESET}"),
            inner,
        ),
        kv_row(
            "Proposers",
            &format!("{WHITE}{proposers}{RESET} active {SLATE}·{RESET} {dispute_color}{disputes}{RESET} disputes"),
            inner,
        ),
        kv_row(
            "Amendments",
            &if inner >= 40 {
                format!("{EMERALD}{am_enabled}{RESET}{SLATE}/{am_total} · Flag #{next_flag} (-{until_flag}){RESET}")
            } else {
                format!("{EMERALD}{am_enabled}{RESET}{SLATE}/{am_total} · #{next_flag} (-{until_flag}){RESET}")
            },
            inner,
        ),
    ];

    render_titled_card("LEDGER & CONSENSUS", CYAN, &rows, width)
}

fn render_performance_card(node: &NodeState, width: usize) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card(
            "PERFORMANCE & ENGINE",
            EMERALD,
            &[
                format!("{SLATE}Awaiting runtime metrics...{RESET}"),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            width,
        );
    };

    let close_ms = json_u64(snap, &["runtime", "last_close_ledger_ms"]);
    let close_color = if close_ms < 100 {
        EMERALD
    } else if close_ms < 300 {
        AMBER
    } else {
        RED
    };
    let spark_w = if inner >= 46 { 18 } else { 12 };
    let spark = render_sparkline(&node.close_ms_history, spark_w);

    let persist_ms = json_u64(snap, &["runtime", "last_store_persist_ms"]);
    let stall_ms = json_u64(snap, &["runtime", "event_loop_max_stall_ms"]);
    let stall_color = if stall_ms < 50 {
        EMERALD
    } else if stall_ms < 200 {
        AMBER
    } else {
        RED
    };

    let open_txs = json_u64(snap, &["ledger", "open", "candidate_tx_count"]);
    let base_fee = json_u64(snap, &["ledger", "open", "fees", "base_drops"]);
    let acquire_ms = json_u64(snap, &["runtime", "last_ledger_acquire_ms"]);
    let tip_lag = json_u64(snap, &["runtime", "validated_tip_lag_ledgers"]);

    let rss_bytes = json_u64(snap, &["runtime", "rss_bytes"]);
    let rss_str = if rss_bytes > 0 {
        format_bytes(rss_bytes)
    } else {
        "n/a".to_owned()
    };

    let backend = json_str(snap, &["nodestore", "backend"]);
    let log_bytes = json_u64(snap, &["nodestore", "log_bytes"]);
    let idx_bytes = json_u64(snap, &["nodestore", "idx_bytes"]);
    let disk_str = format_bytes(log_bytes.saturating_add(idx_bytes));

    let rows = vec![
        kv_row(
            "Close Ledger",
            &format!("{BOLD}{WHITE}{close_ms}ms{RESET} {close_color}{spark}{RESET}"),
            inner,
        ),
        kv_row(
            "Store Persist",
            &format!("{WHITE}{persist_ms} ms{RESET}"),
            inner,
        ),
        kv_row(
            "Loop Max Stall",
            &format!("{BOLD}{stall_color}{stall_ms} ms{RESET}"),
            inner,
        ),
        kv_row(
            "Open Ledger",
            &format!("{WHITE}{open_txs} txs{RESET} {SLATE}· fee {base_fee} drops{RESET}"),
            inner,
        ),
        kv_row(
            "Ledger Acquire",
            &format!("{WHITE}{acquire_ms} ms{RESET} {SLATE}· lag {tip_lag}{RESET}"),
            inner,
        ),
        kv_row("RSS Memory", &format!("{WHITE}{rss_str}{RESET}"), inner),
        kv_row(
            "NodeStore",
            &format!("{SOFT}{backend}{RESET} {SLATE}· {disk_str}{RESET}"),
            inner,
        ),
    ];

    render_titled_card("PERFORMANCE & ENGINE", EMERALD, &rows, width)
}

fn render_overlay_card(node: &NodeState, width: usize) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card(
            "OVERLAY & NETWORK",
            CYAN,
            &[
                format!("{SLATE}Awaiting overlay telemetry...{RESET}"),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            width,
        );
    };

    let peers = json_u64(snap, &["overlay", "peer_count"]);
    let tls_peers = json_u64(snap, &["overlay", "tls_peer_count"]);
    let peer_color = if peers > 0 { EMERALD } else { SLATE };

    let rx_total = json_u64(snap, &["overlay", "message_counters", "rx_total"]);
    let tx_total = json_u64(snap, &["overlay", "message_counters", "tx_total"]);

    let propose = msg_counter_sum(snap, "mtPROPOSE_LEDGER");
    let validation = msg_counter_sum(snap, "mtVALIDATION");
    let tx_msg = msg_counter_sum(snap, "mtTRANSACTION");
    let ledger_data = msg_counter_sum(snap, "mtLEDGER_DATA");

    let bulk_drops = json_u64(snap, &["runtime", "overlay_bulk_dropped_total"]);
    let drop_color = if bulk_drops == 0 { EMERALD } else { AMBER };

    let rpc_total = json_u64(snap, &["runtime", "rpc_requests_total"]);
    let http_active = json_u64(snap, &["runtime", "http_connections_active"]);

    let rx_spark_w = if inner >= 44 { 8 } else { 6 };
    let rx_spark = render_sparkline(&node.rx_rate_history, rx_spark_w);
    let rx_rate_s = format_rate(node.rx_rate_per_s);
    let tx_rate_s = format_rate(node.tx_rate_per_s);

    let rows = vec![
        kv_row(
            "Peers",
            &format!("{BOLD}{peer_color}{peers}{RESET} {SLATE}({tls_peers} TLS){RESET}"),
            inner,
        ),
        kv_row(
            "Msg Rate",
            &format!(
                "{CYAN}RX {rx_rate_s}/s {rx_spark}{RESET} {SLATE}·{RESET} {EMERALD}TX {tx_rate_s}/s{RESET}"
            ),
            inner,
        ),
        kv_row(
            "Totals",
            &format!("{SOFT}RX {}{RESET} {SLATE}·{RESET} {SOFT}TX {}{RESET}", format_count(rx_total), format_count(tx_total)),
            inner,
        ),
        kv_row(
            "PROPOSE / VAL",
            &format!("{WHITE}{}{RESET} {SLATE}/{RESET} {WHITE}{}{RESET}", format_count(propose), format_count(validation)),
            inner,
        ),
        kv_row(
            "TX / LGR_DATA",
            &format!("{WHITE}{}{RESET} {SLATE}/{RESET} {WHITE}{}{RESET}", format_count(tx_msg), format_count(ledger_data)),
            inner,
        ),
        kv_row(
            "Bulk Drops",
            &format!("{BOLD}{drop_color}{bulk_drops}{RESET}"),
            inner,
        ),
        kv_row(
            "HTTP / RPC",
            &format!("{WHITE}{} reqs{RESET} {SLATE}· {http_active} active{RESET}", format_count(rpc_total)),
            inner,
        ),
    ];

    render_titled_card("OVERLAY & NETWORK", CYAN, &rows, width)
}

fn render_sync_recent_card(node: &NodeState, view: &TuiViewState, width: usize) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card(
            "SYNC & RECENT LEDGERS",
            AMBER,
            &[
                format!("{SLATE}Awaiting ledger history...{RESET}"),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            width,
        );
    };

    let pending = json_u64(snap, &["overlay", "sync", "pending_ledgers_count"]);
    let hdr_only = json_u64(snap, &["overlay", "sync", "header_only_count"]);
    let resident = json_u64(snap, &["overlay", "sync", "resident_trees_count"]);
    let q_depth = json_u64(snap, &["overlay", "sync", "coordinator_queue_depth"]);
    let slots_sent = json_u64(snap, &["overlay", "sync", "peer_slots_sent"]);
    let slots_app = json_u64(snap, &["overlay", "sync", "peer_slots_applying"]);
    let local_hits = json_u64(snap, &["overlay", "sync", "local_hits_total"]);
    let nodes_applied = json_u64(snap, &["overlay", "sync", "nodes_applied_total"]);

    let mut rows = vec![
        kv_row(
            "Sync Queue",
            &format!(
                "{WHITE}pend {pending}{RESET} {SLATE}· hdr {hdr_only} · res {resident}{RESET}"
            ),
            inner,
        ),
        kv_row(
            "Pipeline",
            &format!(
                "{WHITE}q {q_depth}{RESET} {SLATE}· slots {slots_sent}/{slots_app} · hits {}{RESET}",
                format_count(local_hits)
            ),
            inner,
        ),
        format!("{BORDER}{}{RESET}", "─".repeat(inner)),
    ];

    let history = snap
        .get("ledger")
        .and_then(|l| l.get("history"))
        .and_then(Value::as_array);
    let has_history = history.is_some_and(|e| !e.is_empty());

    if pending > 0 {
        let spin = SPINNER_FRAMES[view.tick_count % SPINNER_FRAMES.len()];
        let rate_str = if node.nodes_applied_rate >= 1.0 {
            format!(" (+{}/s)", format_count(node.nodes_applied_rate.round() as u64))
        } else {
            String::new()
        };
        rows.push(format!(
            "{CYAN}{spin}{RESET} {BOLD}{WHITE}Syncing ledger{RESET} {SOFT}nodes {}{rate_str}{RESET} {SLATE}· slots {slots_sent}/{slots_app}{RESET}",
            format_count(nodes_applied),
        ));
        if !has_history {
            let bar_w = inner.clamp(12, 32);
            rows.push(format!(
                "  {}",
                render_activity_bar(view.tick_count, bar_w, CYAN)
            ));
        }
    }

    if has_history {
        let hash_chars = if inner >= 46 { 10 } else { 8 };
        rows.push(format!(
            "{SLATE}{:<10} {:>4}  {:^8}  {}{RESET}",
            "LEDGER", "TXS", "CLOSE", "HASH"
        ));
        let max_entries = if pending > 0 { 4 } else { 5 };
        if let Some(entries) = history {
            for entry in entries.iter().take(max_entries) {
                let seq = entry.get("ledger_seq").and_then(Value::as_u64).unwrap_or(0);
                let txs = entry
                    .get("tx_leaf_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let close_time = entry
                    .get("close_time")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u32;
                let hash = entry
                    .get("ledger_hash")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let validated = entry
                    .get("validated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let mark = if validated {
                    format!("{EMERALD}✓{RESET}")
                } else {
                    format!("{SLATE}·{RESET}")
                };
                let seq_str = format!("#{seq}");
                rows.push(format!(
                    "{mark} {BOLD}{WHITE}{:<8}{RESET} {CYAN}{:>4}{RESET}  {SOFT}{}{RESET}  {SLATE}{}{RESET}",
                    seq_str,
                    txs,
                    format_ripple_hms(close_time),
                    short_hash(hash, hash_chars)
                ));
            }
        }
    } else if pending == 0 {
        rows.push(format!(
            "{SLATE}{:<10} {:>4}  {:^8}  {}{RESET}",
            "LEDGER", "TXS", "CLOSE", "HASH"
        ));
        rows.push(format!("{SLATE}No closed ledgers yet{RESET}"));
    }

    render_titled_card("SYNC & RECENT LEDGERS", AMBER, &rows, width)
}

fn render_peers_card(node: &NodeState, width: usize, max_rows: usize) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card(
            "CONNECTED PEERS",
            CYAN,
            &[format!("{SLATE}Awaiting overlay telemetry...{RESET}")],
            width,
        );
    };

    let peers = snap
        .get("overlay")
        .and_then(|o| o.get("peers"))
        .and_then(Value::as_array);
    let peer_count = peers.map_or(0, Vec::len);
    let title = format!("CONNECTED PEERS ({peer_count})");

    let Some(entries) = peers else {
        return render_titled_card(
            &title,
            CYAN,
            &[format!("{SLATE}No peer table available{RESET}")],
            width,
        );
    };
    if entries.is_empty() {
        return render_titled_card(
            &title,
            CYAN,
            &[format!("{SLATE}No connected peers{RESET}")],
            width,
        );
    }

    let addr_w = if inner >= 92 { 24 } else { 20 };
    let mut rows = Vec::with_capacity(max_rows.min(entries.len()) + 2);
    rows.push(format!(
        "{SLATE}{:<addr_w$}  {:<3}  {:<7}  {:>6}  {:<11}  {}{RESET}",
        "PEER ADDRESS", "DIR", "TLS", "RTT", "LEDGER SEQ", "STATUS"
    ));
    rows.push(format!("{BORDER}{}{RESET}", "─".repeat(inner)));

    for peer in entries.iter().take(max_rows) {
        let addr = truncate_plain(
            peer.get("addr").and_then(Value::as_str).unwrap_or("-"),
            addr_w,
        );
        let dir_raw = peer
            .get("direction")
            .and_then(Value::as_str)
            .unwrap_or("");
        let (dir_color, dir_label) = if dir_raw.eq_ignore_ascii_case("inbound") {
            (CYAN, "IN")
        } else if dir_raw.eq_ignore_ascii_case("outbound") {
            (EMERALD, "OUT")
        } else {
            (SLATE, "-")
        };

        let is_tls = peer.get("tls").and_then(Value::as_bool).unwrap_or(false);
        let tls_ver = peer
            .get("tls_version")
            .and_then(Value::as_str)
            .unwrap_or(if is_tls { "TLS" } else { "plain" });
        let tls_color = if is_tls { EMERALD } else { AMBER };

        let rtt_ms = peer.get("latency_ms").and_then(Value::as_u64);
        let (rtt_color, rtt_str) = match rtt_ms {
            Some(ms) if ms < 100 => (EMERALD, format!("{ms}ms")),
            Some(ms) if ms < 250 => (AMBER, format!("{ms}ms")),
            Some(ms) => (RED, format!("{ms}ms")),
            None => (SLATE, "-".to_owned()),
        };

        let seq_str = peer
            .get("ledger_seq")
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), |s| format!("#{s}"));

        let status = peer
            .get("tracking")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
            .or_else(|| peer.get("node_status").and_then(Value::as_str))
            .or_else(|| peer.get("state").and_then(Value::as_str))
            .unwrap_or("-");
        let status_color = match status.to_ascii_lowercase().as_str() {
            "converged" | "active" | "proposing" | "validating" => EMERALD,
            "diverged" => RED,
            _ => SOFT,
        };

        rows.push(format!(
            "{WHITE}{:<addr_w$}{RESET}  {dir_color}{:<3}{RESET}  {tls_color}{:<7}{RESET}  {rtt_color}{:>6}{RESET}  {CYAN}{:<11}{RESET}  {status_color}{}{RESET}",
            addr, dir_label, tls_ver, rtt_str, seq_str, status
        ));
    }

    render_titled_card(&title, CYAN, &rows, width)
}

fn render_log_card(
    node: &NodeState,
    filter: LogFilter,
    width: usize,
    max_lines: usize,
) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let title = match filter.badge_label() {
        Some(badge) => format!("RECENT LOGS · {badge}"),
        None => "RECENT LOGS".to_owned(),
    };
    let accent = match filter {
        LogFilter::ErrorOnly => RED,
        LogFilter::WarnPlus => AMBER,
        LogFilter::InfoPlus => CYAN,
        LogFilter::All => SLATE,
    };
    let filtered: Vec<&String> = node
        .log_tail
        .iter()
        .filter(|line| filter.matches(line))
        .collect();
    let mut rows = Vec::with_capacity(max_lines);
    if filtered.is_empty() {
        let msg = match filter.badge_label() {
            Some(badge) => format!("(no matching {badge} log lines)"),
            None => "(no recent log lines)".to_owned(),
        };
        rows.push(format!("{SLATE}{msg}{RESET}"));
    } else {
        let start = filtered.len().saturating_sub(max_lines);
        for line in &filtered[start..] {
            rows.push(format_log_line(line, inner));
        }
    }
    render_titled_card(&title, accent, &rows, width)
}

fn render_help_card(multi_node: bool, width: usize) -> Vec<String> {
    let mut rows = vec![
        format!("{BOLD}{WHITE}q / Esc / Ctrl-C{RESET}   {SOFT}Quit TUI and stop validator cleanly{RESET}"),
        format!("{BOLD}{WHITE}o{RESET}                  {SOFT}Open web dashboard in default browser{RESET}"),
        format!("{BOLD}{WHITE}n{RESET}                  {SOFT}Toggle connected peers inspector table{RESET}"),
        format!("{BOLD}{WHITE}l{RESET}                  {SOFT}Toggle full-screen live log view{RESET}"),
        format!("{BOLD}{WHITE}f / w / e / a{RESET}      {SOFT}Filter logs: cycle / WARN+ / ERROR / ALL{RESET}"),
        format!("{BOLD}{WHITE}p{RESET}                  {SOFT}Pause / resume live telemetry polling{RESET}"),
        format!("{BOLD}{WHITE}r{RESET}                  {SOFT}Force immediate telemetry refresh{RESET}"),
    ];
    if multi_node {
        rows.push(format!(
            "{BOLD}{WHITE}1-9 / Tab{RESET}          {SOFT}Switch active node in cluster mode{RESET}"
        ));
    }
    rows.push(format!(
        "{BOLD}{WHITE}? / h{RESET}              {SOFT}Toggle this hotkey reference{RESET}"
    ));
    render_titled_card("KEYBOARD SHORTCUTS", CYAN, &rows, width)
}

fn render_bottom_bar(
    node: &NodeState,
    multi_node: bool,
    view: &TuiViewState,
    width: usize,
) -> String {
    let pause_label = if view.paused { "resume" } else { "pause" };
    let log_label = if view.full_logs { "dash" } else { "logs" };
    let peers_label = if view.show_peers { "dash" } else { "peers" };
    let compact = width < 108;

    let mut nav = if compact {
        format!(
            "{BOLD}{WHITE}q{RESET}{SLATE} quit · {RESET}{BOLD}{WHITE}o{RESET}{SLATE} web · {RESET}{BOLD}{WHITE}n{RESET}{SLATE} {peers_label} · {RESET}{BOLD}{WHITE}l{RESET}{SLATE} {log_label} · {RESET}{BOLD}{WHITE}p{RESET}{SLATE} {pause_label}{RESET}"
        )
    } else {
        format!(
            "{BOLD}{WHITE}q{RESET}{SLATE}/Esc quit · {RESET}{BOLD}{WHITE}o{RESET}{SLATE} web · {RESET}{BOLD}{WHITE}n{RESET}{SLATE} {peers_label} · {RESET}{BOLD}{WHITE}l{RESET}{SLATE} {log_label} · {RESET}{BOLD}{WHITE}p{RESET}{SLATE} {pause_label} · {RESET}{BOLD}{WHITE}r{RESET}{SLATE} refresh{RESET}"
        )
    };
    if view.full_logs {
        nav.push_str(&format!(
            "{SLATE} · {RESET}{BOLD}{WHITE}f{RESET}{SLATE} filter{RESET}"
        ));
    }
    nav.push_str(&format!(
        "{SLATE} · {RESET}{BOLD}{WHITE}?{RESET}{SLATE} help{RESET}"
    ));
    if multi_node && !compact {
        nav.push_str(&format!(
            "{SLATE} · {RESET}{BOLD}{WHITE}1-9/Tab{RESET}{SLATE} node{RESET}"
        ));
    }

    let right = if let Some(toast) = &view.toast {
        format!("{AMBER}{}{RESET}", truncate_plain(toast, width / 3))
    } else if view.paused {
        format!("{AMBER}PAUSED{RESET}")
    } else if let Some(err) = &node.last_error {
        format!("{RED}{}{RESET}", truncate_plain(err, width / 2))
    } else if compact {
        format!("{CYAN}{}{RESET}", node.dashboard_url)
    } else {
        format!("{SLATE}Dashboard: {RESET}{CYAN}{}{RESET}", node.dashboard_url)
    };

    let inner = width.saturating_sub(2);
    format!(" {} ", split_bar_with_divider(&nav, &right, inner))
}

fn split_bar_with_divider(left: &str, right: &str, width: usize) -> String {
    let sep = format!(" {BORDER}│{RESET} ");
    let sep_w = 3usize;
    let lw = visible_width(left);
    let rw = visible_width(right);
    if lw + sep_w + rw <= width {
        let extra = width - lw - sep_w - rw;
        let pad_left = extra / 2;
        let pad_right = extra - pad_left;
        format!(
            "{left}{}{sep}{}{right}",
            " ".repeat(pad_left),
            " ".repeat(pad_right)
        )
    } else if lw + sep_w + 4 <= width {
        let avail_r = width - lw - sep_w;
        let r_trunc = truncate_visible(right, avail_r);
        let pad = width.saturating_sub(lw + sep_w + visible_width(&r_trunc));
        format!("{left}{sep}{}{r_trunc}", " ".repeat(pad))
    } else if rw + sep_w + 8 <= width {
        let avail_l = width - rw - sep_w;
        let l_trunc = truncate_visible(left, avail_l);
        format!("{l_trunc}{sep}{right}")
    } else {
        truncate_visible(left, width)
    }
}

// ---------------------------------------------------------------------------
// Box-Drawing & ANSI-Aware Layout Helpers
// ---------------------------------------------------------------------------

fn render_card_plain(rows: &[String], width: usize) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let mut out = Vec::with_capacity(rows.len() + 2);
    out.push(format!(
        "{BORDER}╭{}╮{RESET}",
        "─".repeat(width.saturating_sub(2))
    ));
    for row in rows {
        let content = pad_visible(row, inner);
        out.push(format!("{BORDER}│{RESET} {content} {BORDER}│{RESET}"));
    }
    out.push(format!(
        "{BORDER}╰{}╯{RESET}",
        "─".repeat(width.saturating_sub(2))
    ));
    out
}

fn render_titled_card(title: &str, accent: &str, rows: &[String], width: usize) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let title_vis = title.chars().count();
    // ╭─ TITLE ────╮  -> 1 + 1 + 1 + title + 1 + dashes + 1 = width
    let dashes = width.saturating_sub(title_vis + 5);
    let mut out = Vec::with_capacity(rows.len() + 2);
    out.push(format!(
        "{BORDER}╭─{RESET} {BOLD}{accent}{title}{RESET} {BORDER}{}╮{RESET}",
        "─".repeat(dashes)
    ));
    for row in rows {
        let content = pad_visible(row, inner);
        out.push(format!("{BORDER}│{RESET} {content} {BORDER}│{RESET}"));
    }
    out.push(format!(
        "{BORDER}╰{}╯{RESET}",
        "─".repeat(width.saturating_sub(2))
    ));
    out
}

fn join_side_by_side(
    mut left: Vec<String>,
    mut right: Vec<String>,
    left_w: usize,
    right_w: usize,
    gap: usize,
) -> Vec<String> {
    // Pad the shorter card by inserting blank interior rows right before its bottom border.
    let target_h = left.len().max(right.len());
    pad_card_height(&mut left, left_w, target_h);
    pad_card_height(&mut right, right_w, target_h);

    let spacer = " ".repeat(gap);
    left.into_iter()
        .zip(right)
        .map(|(l, r)| format!("{l}{spacer}{r}"))
        .collect()
}

fn pad_card_height(card: &mut Vec<String>, width: usize, target_h: usize) {
    if card.len() >= target_h || card.len() < 2 {
        return;
    }
    let bottom = card.pop().expect("card has bottom border");
    let blank = format!(
        "{BORDER}│{RESET} {} {BORDER}│{RESET}",
        " ".repeat(width.saturating_sub(4))
    );
    while card.len() + 1 < target_h {
        card.push(blank.clone());
    }
    card.push(bottom);
}

fn kv_row(label: &str, value: &str, inner_width: usize) -> String {
    let left = format!("{SLATE}{label}{RESET}");
    split_left_right(&left, value, inner_width)
}

fn split_left_right(left: &str, right: &str, width: usize) -> String {
    let lw = visible_width(left);
    let rw = visible_width(right);
    if lw + 1 + rw <= width {
        let spaces = width - lw - rw;
        format!("{left}{}{right}", " ".repeat(spaces))
    } else if lw + 2 < width {
        let avail_r = width - lw - 1;
        let r_trunc = truncate_visible(right, avail_r);
        let pad = width.saturating_sub(lw + visible_width(&r_trunc));
        format!("{left}{}{r_trunc}", " ".repeat(pad))
    } else {
        truncate_visible(left, width)
    }
}

/// Counts visible terminal columns in `s`, ignoring ANSI CSI escape sequences.
#[must_use]
pub fn visible_width(s: &str) -> usize {
    let mut width = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for esc in chars.by_ref() {
                if ('@'..='~').contains(&esc) {
                    break;
                }
            }
            continue;
        }
        width += 1;
    }
    width
}

fn truncate_visible(s: &str, max_cols: usize) -> String {
    if visible_width(s) <= max_cols {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut cols = 0usize;
    let mut saw_ansi = false;
    let mut chars = s.chars().peekable();
    let limit = max_cols.saturating_sub(1);
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            saw_ansi = true;
            out.push(c);
            out.push(chars.next().expect("peeked"));
            for esc in chars.by_ref() {
                out.push(esc);
                if ('@'..='~').contains(&esc) {
                    break;
                }
            }
            continue;
        }
        if cols >= limit {
            break;
        }
        out.push(c);
        cols += 1;
    }
    if max_cols >= 1 {
        out.push('…');
    }
    if saw_ansi {
        out.push_str(RESET);
    }
    out
}

fn pad_visible(s: &str, width: usize) -> String {
    let truncated = truncate_visible(s, width);
    let w = visible_width(&truncated);
    if w < width {
        format!("{truncated}{}", " ".repeat(width - w))
    } else {
        truncated
    }
}

fn truncate_plain(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    if max_chars <= 1 {
        return "…".to_owned();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

// ---------------------------------------------------------------------------
// Formatting & Visualization Helpers
// ---------------------------------------------------------------------------

/// Renders a Unicode block sparkline (`▁▂▃▄▅▆▇█`) of fixed width `width`.
#[must_use]
pub fn render_sparkline(samples: &VecDeque<u64>, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    if samples.is_empty() {
        return "·".repeat(width);
    }

    let slice: Vec<u64> = if samples.len() > width {
        samples.iter().skip(samples.len() - width).copied().collect()
    } else {
        samples.iter().copied().collect()
    };

    let min_v = slice.iter().copied().min().unwrap_or(0);
    let max_v = slice.iter().copied().max().unwrap_or(0);
    let span = max_v.saturating_sub(min_v);

    let mut out = String::with_capacity(width * 3);
    for _ in 0..width.saturating_sub(slice.len()) {
        out.push('·');
    }
    for v in slice {
        let idx = ((v - min_v) * 7)
            .checked_div(span)
            .map_or(if v == 0 { 0 } else { 3 }, |q| q as usize);
        out.push(SPARK_BLOCKS[idx.min(7)]);
    }
    out
}

fn render_progress_bar(pct: u64, width: usize, color: &str) -> String {
    let clamped = pct.min(100);
    let filled = ((clamped as usize) * width + 50) / 100;
    let filled = filled.min(width);
    let empty = width.saturating_sub(filled);
    format!(
        "{color}{}{RESET}{BORDER}{}{RESET}",
        "━".repeat(filled),
        "─".repeat(empty)
    )
}

/// Formats a byte count into a compact human-readable string (`B`, `KB`, `MB`, `GB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats seconds into a compact human-readable uptime string (`1d 2h 03m`, `4m 12s`, `9s`).
#[must_use]
pub fn format_duration(total_secs: u64) -> String {
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins:02}m")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m {secs:02}s")
    } else if mins > 0 {
        format!("{mins}m {secs:02}s")
    } else {
        format!("{secs}s")
    }
}

fn format_count(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 10_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn format_ripple_hms(ripple_secs: u32) -> String {
    if ripple_secs == 0 {
        return "--:--:--".to_owned();
    }
    let unix = RIPPLE_EPOCH_UNIX + u64::from(ripple_secs);
    let sod = unix % 86_400;
    let h = sod / 3_600;
    let m = (sod % 3_600) / 60;
    let s = sod % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn short_hash(h: &str, n: usize) -> String {
    if h.is_empty() || h == "-" {
        return "-".to_owned();
    }
    h.chars().take(n).collect()
}

fn short_middle(s: &str, head: usize, tail: usize) -> String {
    let len = s.chars().count();
    if len <= head + tail + 1 {
        return s.to_owned();
    }
    let left: String = s.chars().take(head).collect();
    let right: String = s.chars().skip(len - tail).collect();
    format!("{left}…{right}")
}

fn format_complete_ledgers(raw: &str, gaps: u64, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "empty" {
        return format!("{SLATE}empty{RESET}");
    }
    if gaps == 0 {
        let compact = truncate_plain(trimmed, max_chars.max(8));
        format!("{EMERALD}{compact}{RESET}")
    } else {
        let suffix = format!(" ({gaps}g)");
        let budget = max_chars.saturating_sub(suffix.len()).max(6);
        let compact = if trimmed.len() <= budget {
            trimmed.to_owned()
        } else {
            let parts: Vec<&str> = trimmed.split(',').collect();
            if parts.len() >= 2 {
                truncate_plain(&format!("{}..{}", parts[0], parts[parts.len() - 1]), budget)
            } else {
                truncate_plain(trimmed, budget)
            }
        };
        format!("{AMBER}{compact}{suffix}{RESET}")
    }
}

fn format_rate(rate: f64) -> String {
    if rate >= 100.0 {
        format!("{:.0}", rate)
    } else if rate >= 10.0 {
        format!("{:.0}", rate)
    } else {
        format!("{:.1}", rate)
    }
}

fn network_badge(snap: &Value) -> (&'static str, &'static str) {
    let unl_size = json_u64(snap, &["consensus", "unl_size"]);
    let network_id = json_get(snap, &["node", "network_id"]).and_then(Value::as_u64);
    let standalone = json_get(snap, &["node", "standalone"])
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if unl_size >= 20 {
        (EMERALD, "MAINNET")
    } else if network_id == Some(1) {
        (CYAN, "TESTNET")
    } else if network_id == Some(2) {
        (AMBER, "DEVNET")
    } else if standalone || unl_size <= 5 {
        (SLATE, "LOCAL")
    } else if network_id == Some(0) {
        (EMERALD, "MAINNET")
    } else {
        (CYAN, "CUSTOM")
    }
}

fn render_activity_bar(tick: usize, width: usize, color: &str) -> String {
    if width == 0 {
        return String::new();
    }
    let pulse_w = (width / 4).clamp(3, 6).min(width);
    let travel = width.saturating_sub(pulse_w);
    let pos = if travel == 0 {
        0
    } else {
        let cycle = travel * 2;
        let step = tick % cycle;
        if step <= travel {
            step
        } else {
            cycle - step
        }
    };
    let left_empty = pos;
    let right_empty = width.saturating_sub(pos + pulse_w);
    format!(
        "{BORDER}{}{RESET}{color}{}{RESET}{BORDER}{}{RESET}",
        "─".repeat(left_empty),
        "━".repeat(pulse_w),
        "─".repeat(right_empty)
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParsedLogLine<'a> {
    timestamp_hms: Option<&'a str>,
    level: &'a str,
    module: Option<&'a str>,
    message: &'a str,
}

fn parse_tracing_log_line(line: &str) -> Option<ParsedLogLine<'_>> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Split first token (often ISO-8601 timestamp or date) and remainder.
    let (first, rest_after_first) = split_first_token(trimmed);
    let (timestamp_hms, level, rest_after_level) = if is_log_level(first) {
        (None, first, rest_after_first)
    } else {
        let (second, rest_after_second) = split_first_token(rest_after_first);
        if !is_log_level(second) {
            return None;
        }
        let hms = extract_hms(first);
        (hms, second, rest_after_second)
    };

    let (maybe_mod, after_mod) = split_first_token(rest_after_level);
    let (module, message) = if let Some(target) = maybe_mod.strip_suffix(':') {
        if !target.is_empty()
            && target
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
        {
            (Some(target), after_mod)
        } else {
            (None, rest_after_level)
        }
    } else {
        (None, rest_after_level)
    };

    Some(ParsedLogLine {
        timestamp_hms,
        level,
        module,
        message,
    })
}

fn split_first_token(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], s[idx..].trim_start()),
        None => (s, ""),
    }
}

fn is_log_level(token: &str) -> bool {
    matches!(token, "INFO" | "WARN" | "ERROR" | "DEBUG" | "TRACE")
}

fn extract_hms(ts: &str) -> Option<&str> {
    if let Some((_, time_part)) = ts.split_once('T') {
        let hms = time_part.get(..8)?;
        if hms.as_bytes().get(2) == Some(&b':') && hms.as_bytes().get(5) == Some(&b':') {
            return Some(hms);
        }
    }
    if ts.len() >= 8 && ts.as_bytes().get(2) == Some(&b':') && ts.as_bytes().get(5) == Some(&b':') {
        return ts.get(..8);
    }
    None
}

fn shorten_log_module(module: &str) -> &str {
    match module {
        "xrpl_validator::sync" => "sync",
        "xrpl_validator::node" => "node",
        "xrpl_consensus::engine" => "consensus",
        "xrpl_validator::ledger_store" => "store",
        "challenger" => "challenger",
        other => {
            if other.starts_with("xrpl_validator::sync::") {
                "sync"
            } else if other.starts_with("xrpl_consensus::") {
                "consensus"
            } else if other.starts_with("xrpl_overlay::") {
                "overlay"
            } else if other.starts_with("xrpl_rpc::") {
                "rpc"
            } else {
                other.rsplit("::").next().unwrap_or(other)
            }
        }
    }
}

/// Formats a tracing log line into a compact, colorized single-line entry for the TUI log card.
#[must_use]
pub fn format_log_line(line: &str, max_width: usize) -> String {
    let Some(parsed) = parse_tracing_log_line(line) else {
        return format!("{SOFT}{}{RESET}", truncate_plain(line.trim(), max_width));
    };

    let (level_color, msg_color) = match parsed.level {
        "ERROR" => (format!("{BOLD}{RED}"), WHITE),
        "WARN" => (AMBER.to_owned(), WHITE),
        "INFO" => (CYAN.to_owned(), SOFT),
        _ => (SLATE.to_owned(), SLATE),
    };

    let mut formatted = String::with_capacity(line.len() + 48);
    if let Some(hms) = parsed.timestamp_hms {
        let _ = write!(formatted, "{SLATE}{hms}{RESET} ");
    }
    let _ = write!(formatted, "{level_color}{}{RESET}", parsed.level);
    if let Some(module) = parsed.module {
        let short = shorten_log_module(module);
        let _ = write!(formatted, " {SLATE}{short}:{RESET}");
    }
    if !parsed.message.is_empty() {
        let _ = write!(formatted, " {msg_color}{}{RESET}", parsed.message);
    }

    truncate_visible(&formatted, max_width)
}

// ---------------------------------------------------------------------------
// JSON Accessors
// ---------------------------------------------------------------------------

fn json_get<'a>(root: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = root;
    for key in path {
        cur = cur.get(*key)?;
    }
    Some(cur)
}

fn json_str<'a>(root: &'a Value, path: &[&str]) -> &'a str {
    json_get(root, path).and_then(Value::as_str).unwrap_or("")
}

fn json_u64(root: &Value, path: &[&str]) -> u64 {
    json_get(root, path).and_then(Value::as_u64).unwrap_or(0)
}

fn json_i64(root: &Value, path: &[&str]) -> i64 {
    json_get(root, path).and_then(Value::as_i64).unwrap_or(0)
}

fn msg_counter_sum(snap: &Value, msg_type: &str) -> u64 {
    let rx = json_u64(snap, &["overlay", "message_counters", "rx", msg_type]);
    let tx = json_u64(snap, &["overlay", "message_counters", "tx", msg_type]);
    rx.saturating_add(tx)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mock_telemetry() -> Value {
        json!({
            "schema_version": 1,
            "node": {
                "build_version": "xrpl-rs-0.1.0",
                "server_state": "validating",
                "pubkey_node": "n9K4J8P2mR7xQ3vW1zA5bC6dE8fG9hI0jK1lM2nO3pQ4rS5tU6v",
                "uptime_s": 3725,
                "transport_mode": "tls",
                "complete_ledgers": "1-128",
                "quorum": 4
            },
            "consensus": {
                "phase": "Establish",
                "mode": "Proposing",
                "round_elapsed_ms": 1450,
                "prev_round_ms": 3000,
                "converge_percent": 48,
                "peer_proposals_count": 4,
                "disputed_txs_count": 0,
                "unl_size": 5,
                "unl_quorum": 4,
                "lcl_validations_count": 5
            },
            "ledger": {
                "lcl": {
                    "ledger_seq": 128,
                    "ledger_hash": "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
                },
                "validated": {
                    "ledger_seq": 128,
                    "ledger_hash": "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
                },
                "open": {
                    "seq": 129,
                    "candidate_tx_count": 12,
                    "fees": {
                        "base_drops": 10,
                        "reserve_base_drops": 1000000,
                        "reserve_increment_drops": 200000
                    }
                },
                "history": [
                    {
                        "ledger_seq": 128,
                        "ledger_hash": "ABCDEF0123456789ABCDEF0123456789",
                        "close_time": 800000100,
                        "tx_leaf_count": 7,
                        "validated": true
                    },
                    {
                        "ledger_seq": 127,
                        "ledger_hash": "11223344556677889900AABBCCDDEEFF",
                        "close_time": 800000096,
                        "tx_leaf_count": 3,
                        "validated": true
                    },
                    {
                        "ledger_seq": 126,
                        "ledger_hash": "99887766554433221100FFEEDDCCBBAA",
                        "close_time": 800000092,
                        "tx_leaf_count": 0,
                        "validated": true
                    }
                ]
            },
            "overlay": {
                "transport_mode": "tls",
                "peer_count": 4,
                "tls_peer_count": 4,
                "message_counters": {
                    "rx": {
                        "mtPROPOSE_LEDGER": 210,
                        "mtVALIDATION": 512,
                        "mtTRANSACTION": 44,
                        "mtLEDGER_DATA": 18
                    },
                    "tx": {
                        "mtPROPOSE_LEDGER": 128,
                        "mtVALIDATION": 128,
                        "mtTRANSACTION": 12,
                        "mtLEDGER_DATA": 9
                    },
                    "rx_total": 1200,
                    "tx_total": 640
                },
                "sync": {
                    "pending_ledgers_count": 0,
                    "header_only_count": 0,
                    "resident_trees_count": 2,
                    "coordinator_queue_depth": 0,
                    "peer_slots_sent": 0,
                    "peer_slots_applying": 0,
                    "local_hits_total": 420
                }
            },
            "amendments": {
                "flag_ledger": {
                    "next_flag_seq": 256,
                    "ledgers_until_flag": 128
                },
                "summary": {
                    "total": 96,
                    "enabled": 96
                }
            },
            "nodestore": {
                "backend": "Bonneville",
                "object_count": 1024,
                "log_bytes": 5242880,
                "idx_bytes": 0
            },
            "runtime": {
                "rss_bytes": 134217728,
                "event_loop_max_stall_ms": 14,
                "last_ledger_acquire_ms": 8,
                "last_store_persist_ms": 6,
                "last_close_ledger_ms": 11,
                "validated_tip_lag_ledgers": 0,
                "complete_ledgers_gaps": 0,
                "http_connections_active": 2,
                "rpc_requests_total": 85,
                "overlay_bulk_dropped_total": 0
            }
        })
    }

    #[test]
    fn parse_tui_args_defaults_and_flags() {
        let def = TuiArgs::parse_from(Vec::<String>::new()).unwrap();
        assert_eq!(def.rpcs, vec!["http://127.0.0.1:5005"]);
        assert_eq!(def.interval_ms, 500);
        assert!(!def.once);

        let custom = TuiArgs::parse_from([
            "--rpc",
            "http://127.0.0.1:5005",
            "--rpc=127.0.0.1:5006/",
            "--log",
            "/tmp/node0.log",
            "--interval-ms",
            "250",
            "--once",
        ])
        .unwrap();
        assert_eq!(
            custom.rpcs,
            vec!["http://127.0.0.1:5005", "http://127.0.0.1:5006"]
        );
        assert_eq!(custom.logs, vec![PathBuf::from("/tmp/node0.log")]);
        assert_eq!(custom.interval_ms, 250);
        assert!(custom.once);
    }

    #[test]
    fn parse_tui_args_rejects_invalid() {
        assert!(TuiArgs::parse_from(["--interval-ms", "10"]).is_err());
        assert!(TuiArgs::parse_from(["--unknown-flag"]).is_err());
        assert!(TuiArgs::parse_from(["--rpc"]).is_err());
    }

    #[test]
    fn sparkline_and_formatting_helpers() {
        let empty = VecDeque::new();
        assert_eq!(render_sparkline(&empty, 6), "······");

        let samples = VecDeque::from([10, 20, 40, 80]);
        let spark = render_sparkline(&samples, 6);
        assert_eq!(spark.chars().count(), 6);
        assert!(spark.starts_with("··"));
        assert!(spark.ends_with('█'));

        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");

        assert_eq!(format_duration(45), "45s");
        assert_eq!(format_duration(125), "2m 05s");
        assert_eq!(format_duration(3725), "1h 02m 05s");
        assert_eq!(format_duration(90_060), "1d 1h 01m");
    }

    #[test]
    fn render_frame_clean_borders_at_80_and_120_cols() {
        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        let now = Instant::now();
        for ms in [8, 12, 9, 15, 11] {
            let mut snap = mock_telemetry();
            snap["runtime"]["last_close_ledger_ms"] = json!(ms);
            node.apply_snapshot(snap, now);
        }

        for width in [80usize, 120usize] {
            let frame = render_frame(&[node.clone()], 0, width, 32);
            assert!(frame.contains("CHALLENGER"));
            assert!(frame.contains("VALIDATING"));
            assert!(frame.contains("LEDGER & CONSENSUS"));
            assert!(frame.contains("PERFORMANCE & ENGINE"));
            assert!(frame.contains("OVERLAY & NETWORK"));
            assert!(frame.contains("SYNC & RECENT LEDGERS"));
            assert!(frame.contains("#128"));
            assert!(frame.contains("Bonneville"));
            assert!(frame.contains("128.0 MB"));

            for line in frame.lines() {
                let vis = visible_width(line);
                assert!(
                    vis <= width,
                    "line exceeded width {width} (got {vis}): {line}"
                );
            }
        }
    }

    #[test]
    fn cli_command_parses_tui_subcommand_and_multi_node_tabs() {
        let cmd = crate::config::CliCommand::parse_from([
            "tui",
            "--rpc",
            "http://127.0.0.1:5005",
            "--rpc",
            "http://127.0.0.1:5006",
            "--once",
        ])
        .unwrap();
        let crate::config::CliCommand::Tui(args) = cmd else {
            panic!("expected CliCommand::Tui");
        };
        assert_eq!(args.rpcs.len(), 2);
        assert!(args.once);

        let mut n0 = NodeState::new(0, args.rpcs[0].clone(), None);
        n0.apply_snapshot(mock_telemetry(), Instant::now());
        let n1 = NodeState::new(1, args.rpcs[1].clone(), None);
        let frame = render_frame(&[n0, n1], 0, 100, 32);
        assert!(frame.contains("node0:5005"));
        assert!(frame.contains("node1:5006"));
        for line in frame.lines() {
            assert!(visible_width(line) <= 100);
        }
    }

    #[test]
    fn hotkey_view_modes_render_help_full_logs_and_paused() {
        let mut node = NodeState::new(0, "http://127.0.0.1:5055".to_owned(), None);
        node.apply_snapshot(mock_telemetry(), Instant::now());
        node.log_tail = vec![
            "2026-12-02 INFO closed ledger seq=128".to_owned(),
            "2026-12-02 INFO validated ledger seq=128".to_owned(),
        ];

        let help_state = TuiViewState {
            show_help: true,
            ..TuiViewState::default()
        };
        let help_frame = render_frame_with_state(&[node.clone()], 0, 100, 32, &help_state);
        assert!(help_frame.contains("KEYBOARD SHORTCUTS"));
        assert!(help_frame.contains("Open web dashboard"));
        for line in help_frame.lines() {
            assert!(visible_width(line) <= 100);
        }

        let log_state = TuiViewState {
            full_logs: true,
            paused: true,
            ..TuiViewState::default()
        };
        let log_frame = render_frame_with_state(&[node], 0, 100, 32, &log_state);
        assert!(log_frame.contains("RECENT LOGS"));
        assert!(log_frame.contains("closed ledger seq=128"));
        assert!(log_frame.contains("PAUSED"));
        for line in log_frame.lines() {
            assert!(visible_width(line) <= 100);
        }
    }

    #[test]
    fn format_log_line_compacts_timestamp_colors_level_and_shortens_module() {
        let info_line =
            "2026-12-02T01:44:21.725838Z  INFO xrpl_validator::sync: syncing ledger progress seq=128";
        let formatted = format_log_line(info_line, 120);
        assert!(formatted.contains("01:44:21"));
        assert!(!formatted.contains("2026-12-02T"));
        assert!(formatted.contains(&format!("{CYAN}INFO{RESET}")));
        assert!(formatted.contains("sync:"));
        assert!(!formatted.contains("xrpl_validator::sync"));
        assert!(formatted.contains("syncing ledger progress seq=128"));

        let warn_line =
            "2026-12-02T01:44:22.100000Z  WARN xrpl_consensus::engine: peer stalled";
        let warn_fmt = format_log_line(warn_line, 120);
        assert!(warn_fmt.contains(&format!("{AMBER}WARN{RESET}")));
        assert!(warn_fmt.contains("consensus:"));

        let err_line =
            "2026-12-02T01:44:23.500000Z ERROR xrpl_validator::ledger_store: disk write failed";
        let err_fmt = format_log_line(err_line, 120);
        assert!(err_fmt.contains(&format!("{BOLD}{RED}ERROR{RESET}")));
        assert!(err_fmt.contains("store:"));

        let debug_line = "2026-12-02T01:44:24.000000Z DEBUG xrpl_validator::node: tick";
        let debug_fmt = format_log_line(debug_line, 120);
        assert!(debug_fmt.contains(&format!("{SLATE}DEBUG{RESET}")));
        assert!(debug_fmt.contains("node:"));

        let plain = "plain unformatted startup banner";
        let plain_fmt = format_log_line(plain, 120);
        assert!(plain_fmt.contains(plain));
    }

    #[test]
    fn log_filter_modes_filter_lines_and_update_card_title() {
        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        node.apply_snapshot(mock_telemetry(), Instant::now());
        node.log_tail = vec![
            "2026-12-02T01:44:20.000Z DEBUG xrpl_validator::node: verbose debug".to_owned(),
            "2026-12-02T01:44:21.000Z  INFO xrpl_validator::sync: normal info".to_owned(),
            "2026-12-02T01:44:22.000Z  WARN xrpl_consensus::engine: minor warning".to_owned(),
            "2026-12-02T01:44:23.000Z ERROR xrpl_validator::ledger_store: fatal error".to_owned(),
        ];

        assert_eq!(LogFilter::All.cycle(), LogFilter::WarnPlus);
        assert_eq!(LogFilter::WarnPlus.cycle(), LogFilter::ErrorOnly);
        assert_eq!(LogFilter::ErrorOnly.cycle(), LogFilter::All);

        let warn_state = TuiViewState {
            full_logs: true,
            log_filter: LogFilter::WarnPlus,
            ..TuiViewState::default()
        };
        let warn_frame = render_frame_with_state(&[node.clone()], 0, 100, 32, &warn_state);
        assert!(warn_frame.contains("RECENT LOGS · WARN+"));
        assert!(warn_frame.contains("minor warning"));
        assert!(warn_frame.contains("fatal error"));
        assert!(!warn_frame.contains("normal info"));
        assert!(!warn_frame.contains("verbose debug"));
        assert!(warn_frame.contains("filter"));

        let err_state = TuiViewState {
            full_logs: true,
            log_filter: LogFilter::ErrorOnly,
            ..TuiViewState::default()
        };
        let err_frame = render_frame_with_state(&[node], 0, 100, 32, &err_state);
        assert!(err_frame.contains("RECENT LOGS · ERROR"));
        assert!(err_frame.contains("fatal error"));
        assert!(!err_frame.contains("minor warning"));
    }

    #[test]
    fn show_peers_view_renders_connected_peers_table() {
        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        let mut snap = mock_telemetry();
        snap["overlay"]["peers"] = json!([
            {
                "id": "peer-1",
                "addr": "52.14.88.10:51235",
                "direction": "outbound",
                "tls": true,
                "tls_version": "TLSv1.3",
                "state": "Active",
                "ledger_seq": 94500123,
                "tracking": "Converged",
                "latency_ms": 42
            },
            {
                "id": "peer-2",
                "addr": "198.51.100.7:51235",
                "direction": "inbound",
                "tls": false,
                "tls_version": null,
                "state": "Active",
                "ledger_seq": 94500122,
                "tracking": "Diverged",
                "latency_ms": 280
            }
        ]);
        node.apply_snapshot(snap, Instant::now());

        let view = TuiViewState {
            show_peers: true,
            ..TuiViewState::default()
        };
        for width in [80usize, 100usize, 120usize] {
            let frame = render_frame_with_state(&[node.clone()], 0, width, 32, &view);
            assert!(frame.contains("CONNECTED PEERS (2)"));
            assert!(frame.contains("PEER ADDRESS"));
            assert!(frame.contains("52.14.88.10:51235"));
            assert!(frame.contains("OUT"));
            assert!(frame.contains("TLSv1.3"));
            assert!(frame.contains("42ms"));
            assert!(frame.contains("#94500123"));
            assert!(frame.contains("Converged"));
            assert!(frame.contains("198.51.100.7:51235"));
            assert!(frame.contains("IN"));
            assert!(frame.contains("plain"));
            for line in frame.lines() {
                assert!(
                    visible_width(line) <= width,
                    "peers view exceeded width {width}: {line}"
                );
            }
        }
    }

    #[test]
    fn rx_sparkline_sync_spinner_network_pill_and_bottom_bar_separation() {
        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        let t0 = Instant::now();

        let mut snap1 = mock_telemetry();
        snap1["consensus"]["unl_size"] = json!(35);
        snap1["ledger"]["history"] = json!([]);
        snap1["overlay"]["sync"]["pending_ledgers_count"] = json!(1);
        snap1["overlay"]["sync"]["peer_slots_sent"] = json!(2);
        snap1["overlay"]["sync"]["peer_slots_applying"] = json!(0);
        snap1["overlay"]["sync"]["nodes_applied_total"] = json!(38_700);
        snap1["overlay"]["message_counters"]["rx_total"] = json!(1_000);
        snap1["overlay"]["message_counters"]["tx_total"] = json!(500);
        node.apply_snapshot(snap1, t0);

        let mut snap2 = mock_telemetry();
        snap2["consensus"]["unl_size"] = json!(35);
        snap2["ledger"]["history"] = json!([]);
        snap2["overlay"]["sync"]["pending_ledgers_count"] = json!(1);
        snap2["overlay"]["sync"]["peer_slots_sent"] = json!(2);
        snap2["overlay"]["sync"]["peer_slots_applying"] = json!(0);
        snap2["overlay"]["sync"]["nodes_applied_total"] = json!(42_100);
        snap2["overlay"]["message_counters"]["rx_total"] = json!(1_120);
        snap2["overlay"]["message_counters"]["tx_total"] = json!(520);
        node.apply_snapshot(snap2, t0 + Duration::from_secs(1));

        assert!(!node.rx_rate_history.is_empty());
        assert!((node.nodes_applied_rate - 3400.0).abs() < 1.0);

        let view = TuiViewState {
            tick_count: 3,
            ..TuiViewState::default()
        };

        for width in [80usize, 100usize, 120usize] {
            let frame = render_frame_with_state(&[node.clone()], 0, width, 32, &view);
            assert!(frame.contains("[MAINNET]"));
            assert!(frame.contains("Syncing ledger"));
            assert!(frame.contains("42.1k"));
            assert!(frame.contains(SPINNER_FRAMES[3]));
            // Bottom bar must cleanly separate left hotkeys from right dashboard URL with `│`
            let bottom = frame.lines().last().expect("bottom bar");
            assert!(
                bottom.contains('│'),
                "expected clean divider in bottom bar at {width} cols: {bottom}"
            );
            for line in frame.lines() {
                let vis = visible_width(line);
                assert!(
                    vis <= width,
                    "line exceeded width {width} (got {vis}): {line}"
                );
            }
        }
    }
}
