//! Built-in zero-dependency terminal TUI (`challenger tui`).
//!
//! Connects to one or more validator HTTP `/api/telemetry` endpoints over raw
//! `tokio::net::TcpStream` HTTP/1.1, renders a responsive dark-theme dashboard
//! using Unicode box-drawing and ANSI truecolor, and restores terminal state
//! via an RAII drop guard on exit, Ctrl-C, or panic.

use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::ValidatorError;
use xrpl_tui_arcade::{parse_key as parse_arcade_key, ArcadeState, ArcadeTheme, NodeHud};

// ---------------------------------------------------------------------------
// ANSI Truecolor Palette & Live Color Themes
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

/// Resolved ANSI color palette for a [`TuiTheme`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemePalette {
    /// Primary healthy / highlight color (default: emerald).
    pub primary: &'static str,
    /// Secondary accent color (default: cyan).
    pub accent: &'static str,
    /// Warning / caution color (default: amber).
    pub warn: &'static str,
    /// Error / critical color (default: red).
    pub danger: &'static str,
    /// Muted label / metadata color (default: slate).
    pub muted: &'static str,
    /// Card border / divider color.
    pub border: &'static str,
    /// High-contrast foreground text.
    pub bright: &'static str,
    /// Secondary readable foreground text.
    pub soft: &'static str,
}

/// Interactive color themes cycled via the `t` hotkey.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TuiTheme {
    /// Default XRP Pitwall dark terminal theme (emerald + cyan).
    #[default]
    PitwallEmerald,
    /// Retro mainframe phosphor amber CRT theme.
    AmberCrt,
    /// High-contrast neon magenta + electric cyan synthwave theme.
    SynthwaveNeon,
    /// Crisp high-contrast monochrome theme inspired by reMarkable Paper Pro e-ink.
    PaperProMono,
}

impl TuiTheme {
    /// All supported TUI themes in cycle order.
    pub const ALL: [Self; 4] = [
        Self::PitwallEmerald,
        Self::AmberCrt,
        Self::SynthwaveNeon,
        Self::PaperProMono,
    ];

    /// Cycles to the next theme.
    #[must_use]
    pub const fn cycle(self) -> Self {
        match self {
            Self::PitwallEmerald => Self::AmberCrt,
            Self::AmberCrt => Self::SynthwaveNeon,
            Self::SynthwaveNeon => Self::PaperProMono,
            Self::PaperProMono => Self::PitwallEmerald,
        }
    }

    /// Human-readable display name for status toasts.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PitwallEmerald => "Pitwall Emerald",
            Self::AmberCrt => "Amber CRT",
            Self::SynthwaveNeon => "Synthwave Neon",
            Self::PaperProMono => "Paper Pro Mono",
        }
    }

    /// Returns the ANSI color palette for this theme.
    #[must_use]
    pub const fn palette(self) -> ThemePalette {
        match self {
            Self::PitwallEmerald => ThemePalette {
                primary: EMERALD,
                accent: CYAN,
                warn: AMBER,
                danger: RED,
                muted: SLATE,
                border: BORDER,
                bright: WHITE,
                soft: SOFT,
            },
            Self::AmberCrt => ThemePalette {
                primary: "\x1b[38;5;214m", // warm phosphor amber
                accent: "\x1b[38;5;220m",  // gold
                warn: "\x1b[38;5;226m",    // bright yellow
                danger: "\x1b[38;5;196m",  // CRT crimson
                muted: "\x1b[38;5;136m",   // dim ochre
                border: "\x1b[38;5;94m",   // dim brown/ochre border
                bright: "\x1b[38;5;229m",  // bright yellow highlight
                soft: "\x1b[38;5;222m",    // soft amber
            },
            Self::SynthwaveNeon => ThemePalette {
                primary: "\x1b[38;5;201m", // hot magenta
                accent: "\x1b[38;5;51m",   // electric cyan
                warn: "\x1b[38;5;226m",    // neon yellow
                danger: "\x1b[38;5;197m",  // neon crimson
                muted: "\x1b[38;5;141m",   // lavender slate
                border: "\x1b[38;5;93m",   // violet border
                bright: "\x1b[38;5;231m",  // pure white
                soft: "\x1b[38;5;195m",    // icy cyan
            },
            Self::PaperProMono => ThemePalette {
                primary: "\x1b[38;2;248;250;252m", // crisp bright white
                accent: "\x1b[38;2;226;232;240m",  // light e-ink gray
                warn: "\x1b[38;2;203;213;225m",    // soft gray
                danger: "\x1b[38;2;255;255;255m",  // pure white contrast
                muted: "\x1b[38;2;148;163;184m",   // dim slate
                border: "\x1b[38;2;100;116;139m",  // slate border
                bright: "\x1b[38;2;255;255;255m",  // pure white
                soft: "\x1b[38;2;203;213;225m",    // soft gray
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust Unicode Braille (U+2800..U+28FF) 2x4 Sub-Pixel Canvas
// ---------------------------------------------------------------------------

/// High-resolution 2×4 dot-per-cell Unicode Braille canvas for sub-pixel waveforms.
#[derive(Debug, Clone)]
pub struct BrailleCanvas {
    char_cols: usize,
    char_rows: usize,
    cells: Vec<u8>,
}

impl BrailleCanvas {
    /// Creates an empty Braille canvas of `char_cols` × `char_rows` terminal cells
    /// (`char_cols * 2` × `char_rows * 4` sub-pixels).
    #[must_use]
    pub fn new(char_cols: usize, char_rows: usize) -> Self {
        Self {
            char_cols,
            char_rows,
            cells: vec![0u8; char_cols.saturating_mul(char_rows)],
        }
    }

    /// Horizontal sub-pixel resolution (`char_cols * 2`).
    #[must_use]
    pub const fn pixel_width(&self) -> usize {
        self.char_cols.saturating_mul(2)
    }

    /// Vertical sub-pixel resolution (`char_rows * 4`).
    #[must_use]
    pub const fn pixel_height(&self) -> usize {
        self.char_rows.saturating_mul(4)
    }

    /// Lights sub-pixel `(px, py)` (origin top-left). Out-of-bounds coordinates are ignored.
    pub fn set(&mut self, px: usize, py: usize) {
        if px >= self.pixel_width() || py >= self.pixel_height() {
            return;
        }
        let cx = px / 2;
        let cy = py / 4;
        let dx = px % 2;
        let dy = py % 4;
        let bit = if dx == 0 {
            const COL0: [u8; 4] = [0x01, 0x02, 0x04, 0x40];
            COL0[dy]
        } else {
            const COL1: [u8; 4] = [0x08, 0x10, 0x20, 0x80];
            COL1[dy]
        };
        if let Some(cell) = self.cells.get_mut(cy * self.char_cols + cx) {
            *cell |= bit;
        }
    }

    /// Draws an integer Bresenham line between `(x0, y0)` and `(x1, y1)`.
    pub fn draw_line(&mut self, x0: usize, y0: usize, x1: usize, y1: usize) {
        let mut x = x0 as isize;
        let mut y = y0 as isize;
        let x_end = x1 as isize;
        let y_end = y1 as isize;
        let dx = (x_end - x).abs();
        let sx = if x < x_end { 1 } else { -1 };
        let dy = -(y_end - y).abs();
        let sy = if y < y_end { 1 } else { -1 };
        let mut err = dx + dy;

        loop {
            if x >= 0 && y >= 0 {
                self.set(x as usize, y as usize);
            }
            if x == x_end && y == y_end {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x += sx;
            }
            if e2 <= dx {
                err += dx;
                y += sy;
            }
        }
    }

    /// Plots a time series left-to-right across the canvas with connected line segments.
    pub fn plot_series(&mut self, samples: &VecDeque<u64>) {
        let pw = self.pixel_width();
        let ph = self.pixel_height();
        if pw == 0 || ph == 0 || samples.is_empty() {
            return;
        }

        let max_v = samples.iter().copied().max().unwrap_or(0);
        let min_v = samples.iter().copied().min().unwrap_or(0);
        let span = max_v.saturating_sub(min_v);
        let bottom_y = ph - 1;

        let map_y = |v: u64| -> usize {
            match ((v - min_v) * (bottom_y as u64)).checked_div(span) {
                Some(norm) => bottom_y.saturating_sub(norm as usize),
                None if v == 0 => bottom_y,
                None => ph / 2,
            }
        };

        let n = samples.len();
        if n == 1 {
            let y = map_y(samples[0]);
            self.set(pw - 1, y);
            return;
        }

        let mut prev: Option<(usize, usize)> = None;
        for (i, &val) in samples.iter().enumerate() {
            let x = (i * (pw - 1)) / (n - 1);
            let y = map_y(val);
            if let Some((px, py)) = prev {
                self.draw_line(px, py, x, y);
            } else {
                self.set(x, y);
            }
            prev = Some((x, y));
        }
    }

    /// Renders each character row of the canvas wrapped in `color` .. `RESET`.
    #[must_use]
    pub fn render_rows(&self, color: &str) -> Vec<String> {
        let mut rows = Vec::with_capacity(self.char_rows);
        for cy in 0..self.char_rows {
            let mut line = String::with_capacity(self.char_cols * 3 + color.len() + RESET.len());
            line.push_str(color);
            for cx in 0..self.char_cols {
                let bits = self.cells[cy * self.char_cols + cx];
                let ch = char::from_u32(0x2800 + u32::from(bits)).unwrap_or('\u{2800}');
                line.push(ch);
            }
            line.push_str(RESET);
            rows.push(line);
        }
        rows
    }
}

const SPARK_BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
const SPINNER_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const SCOPE_HISTORY_CAP: usize = 60;
const HEARTBEAT_HISTORY_CAP: usize = 24;
const RIPPLE_EPOCH_UNIX: u64 = 946_684_800;
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_RPC_URL: &str = "http://127.0.0.1:5005";
/// Default Challenger Mesh directory manifest URL polled in the background.
pub const DEFAULT_MESH_MANIFEST_URL: &str = "https://challenger.lukejudges.com/network.json";
const MESH_POLL_INTERVAL: Duration = Duration::from_secs(10);
const MESH_POLL_TIMEOUT: Duration = Duration::from_secs(3);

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
    /// Challenger Mesh `/network.json` manifest URL for live relay fleet telemetry.
    pub mesh_manifest: String,
    /// Optional shell command to execute when confirming `Shift+U` upgrade (default: `git pull --ff-only && cargo build --release -p xrpl-validator`).
    pub upgrade_cmd: Option<String>,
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
            mesh_manifest: DEFAULT_MESH_MANIFEST_URL.to_owned(),
            upgrade_cmd: None,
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
                "--mesh-manifest" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing URL after --mesh-manifest".to_owned())
                    })?;
                    parsed.mesh_manifest = normalize_mesh_manifest_url(&val)?;
                }
                s if s.starts_with("--mesh-manifest=") => {
                    let val = &s["--mesh-manifest=".len()..];
                    parsed.mesh_manifest = normalize_mesh_manifest_url(val)?;
                }
                "--upgrade-cmd" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing command after --upgrade-cmd".to_owned())
                    })?;
                    if val.trim().is_empty() {
                        return Err(ValidatorError::Config(
                            "empty command provided for --upgrade-cmd".to_owned(),
                        ));
                    }
                    parsed.upgrade_cmd = Some(val);
                }
                s if s.starts_with("--upgrade-cmd=") => {
                    let val = &s["--upgrade-cmd=".len()..];
                    if val.trim().is_empty() {
                        return Err(ValidatorError::Config(
                            "empty command provided for --upgrade-cmd".to_owned(),
                        ));
                    }
                    parsed.upgrade_cmd = Some(val.to_owned());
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
         \x20 --mesh-manifest <URL> Mesh relay manifest URL (default: https://challenger.lukejudges.com/network.json)\n\
         \x20 --upgrade-cmd <CMD>   Shell command to run on confirmed Shift+U upgrade\n\
         \x20 --once                Render a single frame to stdout without raw mode / alt screen\n\
         \x20 -h, --help            Show tui help\n\n\
         Controls:\n\
         \x20 u                     Toggle 35-validator UNL quorum grid\n\
         \x20 U (Shift+U)           Check for updates / upgrade Challenger to latest main\n\
         \x20 s                     Toggle Braille telemetry oscilloscope (Scope)\n\
         \x20 m                     Toggle Mesh Relay Fleet performance table\n\
         \x20 g                     Toggle Node Arcade (Snake / Tetris / Breakout / Invaders)\n\
         \x20 t                     Cycle live color theme\n\
         \x20 n / l / o / p / r     Peers / Logs / Web / Pause / Refresh\n\
         \x20 h / ? / Esc           Help / Back (close overlay)\n\
         \x20 q / Ctrl-C            Quit\n\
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

fn normalize_mesh_manifest_url(raw: &str) -> Result<String, ValidatorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ValidatorError::Config(
            "empty URL provided for --mesh-manifest".to_owned(),
        ));
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Ok(trimmed.to_owned())
    } else {
        Err(ValidatorError::Config(format!(
            "--mesh-manifest URL must start with http:// or https:// (got `{trimmed}`)"
        )))
    }
}

fn parse_interval_ms(raw: &str) -> Result<u64, ValidatorError> {
    let ms: u64 = raw
        .trim()
        .parse()
        .map_err(|_| ValidatorError::Config(format!("invalid --interval-ms value `{raw}`")))?;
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

    tokio::time::timeout(
        Duration::from_millis(1000),
        stream.write_all(req.as_bytes()),
    )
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

    serde_json::from_slice::<Value>(&decoded).map_err(|e| format!("invalid telemetry JSON: {e}"))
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
        let size_line =
            std::str::from_utf8(&data[..crlf]).map_err(|_| "non-UTF8 chunk size".to_owned())?;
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
// Challenger Mesh Relay Fleet Telemetry (/network.json)
// ---------------------------------------------------------------------------

/// Live performance telemetry for a single Challenger Mesh relay node,
/// parsed from `/network.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RelayNodeTelemetry {
    /// Unique relay identifier (e.g. `eu-relayer`, `us-east-relayer`).
    pub id: String,
    /// Geographic region label (e.g. `eu-central`, `us-east`).
    pub region: String,
    /// Whether the mesh directory's latest health probe succeeded.
    pub healthy: bool,
    /// Number of connected XRPL overlay peers.
    pub peers: u64,
    /// Number of active WebSocket/RPC clients.
    pub clients: u64,
    /// Latest quorum-validated ledger sequence observed by this relay.
    pub latest_ledger_seq: u32,
    /// Total state/tx proofs served.
    pub proofs_served: u64,
    /// Proofs satisfied from the in-memory proof cache; `None` when the relay omits it.
    pub proof_cache_hits: Option<u64>,
    /// Concurrent identical proof requests coalesced onto an in-flight lookup.
    pub proof_coalesced: u64,
    /// Hedged secondary proof lookups issued after slow primary peer response.
    pub proof_hedged: u64,
    /// Upstream peer proof requests that timed out.
    pub proof_peer_timeouts: u64,
    /// Transaction submits rejected locally during preflight validation.
    pub submit_preflight_rejected: u64,
    /// Transaction submits forwarded upstream to an XRPL hub.
    pub submit_hub_forwarded: u64,
    /// Total JSON-RPC requests handled.
    pub rpc_total: u64,
    /// Total JSON-RPC error responses.
    pub rpc_errors: u64,
    /// Median (p50) RPC latency in milliseconds, if samples exist.
    pub p50_ms: Option<u64>,
    /// 95th percentile (p95) RPC latency in milliseconds, if samples exist.
    pub p95_ms: Option<u64>,
    /// 99th percentile (p99) RPC latency in milliseconds, if samples exist.
    pub p99_ms: Option<u64>,
    /// RPC latency sample count (`rpc_telemetry.samples`), if published.
    pub rpc_samples: Option<u64>,
    /// Operator-facing display label (community relays publish `label`).
    pub label: Option<String>,
    /// Directory `kind` (e.g. `relay`, `community-relay`), if published.
    pub kind: Option<String>,
    /// Directory `identity_verified`, if published.
    pub identity_verified: Option<bool>,
    /// Relay uptime in seconds (`uptime_secs`), if published.
    pub uptime_secs: Option<u64>,
}

impl RelayNodeTelemetry {
    /// Proof cache hit percentage (`0..=100`), or `None` when no proofs have been served.
    #[must_use]
    pub fn cache_hit_pct(&self) -> Option<u64> {
        let hits = self.proof_cache_hits?;
        if self.proofs_served == 0 {
            None
        } else {
            let clamped = u128::from(hits.min(self.proofs_served));
            let served = u128::from(self.proofs_served);
            Some((clamped * 100 / served) as u64)
        }
    }

    /// Display name: the community `label` when present, otherwise the raw `id`.
    #[must_use]
    pub fn display_name(&self) -> &str {
        match self.label.as_deref().map(str::trim) {
            Some(label) if !label.is_empty() => label,
            _ => self.id.as_str(),
        }
    }
}

fn relay_u64(node: &Value, key: &str) -> u64 {
    node.get(key)
        .and_then(Value::as_u64)
        .or_else(|| {
            node.get("telemetry")
                .and_then(|t| t.get(key))
                .and_then(Value::as_u64)
        })
        .unwrap_or(0)
}

fn relay_opt_u64(node: &Value, key: &str, rpc_key: &str) -> Option<u64> {
    node.get(key).and_then(Value::as_u64).or_else(|| {
        node.get("rpc_telemetry")
            .and_then(|r| r.get(rpc_key))
            .and_then(Value::as_u64)
    })
}

/// A parsed Challenger Mesh `/network.json` manifest: relay rows plus freshness metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct MeshManifest {
    /// Relay rows from the manifest `nodes` array.
    pub relays: Vec<RelayNodeTelemetry>,
    /// Manifest `generated_at` (Unix seconds), if published.
    pub generated_at: Option<u64>,
    /// Manifest `ttl_secs`, if published.
    pub ttl_secs: Option<u64>,
}

/// Maximum length (in chars) kept from untrusted directory strings such as `label`.
const MESH_TEXT_MAX_CHARS: usize = 64;

/// Maximum length (in chars) kept from untrusted manifest poll error strings.
const MESH_ERROR_MAX_CHARS: usize = 120;

/// Hard upper bound on relay entries parsed from a single `/network.json` manifest.
const MAX_MESH_MANIFEST_RELAYS: usize = 512;

/// Upper bound on manifest `ttl_secs` so an untrusted manifest cannot suppress expiry indefinitely.
const MESH_MAX_TTL_SECS: u64 = 86_400;

fn is_unsafe_terminal_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// Sanitizes an untrusted string for terminal display: drops control and bidi-override
/// characters and caps length at `max_chars` (ending in `…` when truncated).
fn sanitize_terminal_text(raw: &str, max_chars: usize) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !is_unsafe_terminal_char(*c))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().count() <= max_chars {
        return Some(trimmed.to_owned());
    }
    let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    Some(out)
}

/// Sanitizes an untrusted directory string for terminal display: drops control characters
/// (ESC, newline, tab, C1 controls, ...) and caps the length at [`MESH_TEXT_MAX_CHARS`]
/// (ending in `…` when truncated). Returns `None` if nothing printable remains.
fn sanitize_mesh_text(raw: &str) -> Option<String> {
    sanitize_terminal_text(raw, MESH_TEXT_MAX_CHARS)
}

/// Sanitizes an untrusted manifest poll error string before storing or rendering it.
fn sanitize_mesh_error(raw: &str) -> String {
    sanitize_terminal_text(raw, MESH_ERROR_MAX_CHARS)
        .unwrap_or_else(|| "manifest poll error".to_owned())
}

fn relay_opt_str(node: &Value, key: &str) -> Option<String> {
    node.get(key)
        .and_then(Value::as_str)
        .and_then(sanitize_mesh_text)
}

/// Normalizes a manifest `generated_at` to Unix seconds; values that look like milliseconds
/// (> 1e11, i.e. year 5138 in seconds) are divided by 1000.
fn normalize_mesh_timestamp(ts: u64) -> u64 {
    if ts > 100_000_000_000 {
        ts / 1000
    } else {
        ts
    }
}

/// Parses a Challenger Mesh `/network.json` payload into a list of [`RelayNodeTelemetry`].
///
/// Accepts both flat per-node metric fields (as emitted by `challenger-mesh`) and
/// nested `rpc_telemetry` / `telemetry` sub-objects.
pub fn parse_mesh_manifest(body: &str) -> Result<Vec<RelayNodeTelemetry>, String> {
    parse_mesh_manifest_full(body).map(|m| m.relays)
}

/// Parses a Challenger Mesh `/network.json` payload including `generated_at` / `ttl_secs`.
pub(crate) fn parse_mesh_manifest_full(body: &str) -> Result<MeshManifest, String> {
    let root: Value =
        serde_json::from_str(body).map_err(|e| format!("invalid mesh manifest JSON: {e}"))?;
    let nodes = root
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| "mesh manifest missing `nodes` array".to_owned())?;

    let mut out = Vec::with_capacity(nodes.len().min(MAX_MESH_MANIFEST_RELAYS));
    for item in nodes.iter().take(MAX_MESH_MANIFEST_RELAYS) {
        if !item.is_object() {
            continue;
        }
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .and_then(sanitize_mesh_text)
            .unwrap_or_else(|| "-".to_owned());
        let region = item
            .get("region")
            .and_then(Value::as_str)
            .and_then(sanitize_mesh_text)
            .unwrap_or_else(|| "-".to_owned());
        let healthy = item
            .get("healthy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let peers = item
            .get("peers")
            .or_else(|| item.get("peers_connected"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let clients = relay_u64(item, "clients");
        let latest_ledger_seq = item
            .get("latest_ledger_seq")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let proofs_served = relay_u64(item, "proofs_served");
        let proof_cache_hits = item
            .get("proof_cache_hits")
            .and_then(Value::as_u64)
            .or_else(|| {
                item.get("telemetry")
                    .and_then(|t| t.get("proof_cache_hits"))
                    .and_then(Value::as_u64)
            });
        let proof_coalesced = relay_u64(item, "proof_coalesced");
        let proof_hedged = relay_u64(item, "proof_hedged");
        let proof_peer_timeouts = relay_u64(item, "proof_peer_timeouts");
        let submit_preflight_rejected = relay_u64(item, "submit_preflight_rejected");
        let submit_hub_forwarded = relay_u64(item, "submit_hub_forwarded");
        let rpc_total = relay_opt_u64(item, "rpc_total", "total")
            .or_else(|| relay_opt_u64(item, "rpc_total", "rpc_total"))
            .unwrap_or(0);
        let rpc_errors = relay_opt_u64(item, "rpc_errors", "errors")
            .or_else(|| relay_opt_u64(item, "rpc_errors", "rpc_errors"))
            .unwrap_or(0);
        let p50_ms = relay_opt_u64(item, "p50_ms", "p50_ms");
        let p95_ms = relay_opt_u64(item, "p95_ms", "p95_ms");
        let p99_ms = relay_opt_u64(item, "p99_ms", "p99_ms");
        let rpc_samples = relay_opt_u64(item, "samples", "samples");
        let label = relay_opt_str(item, "label");
        let kind = relay_opt_str(item, "kind");
        let identity_verified = item.get("identity_verified").and_then(Value::as_bool);
        let uptime_secs = item.get("uptime_secs").and_then(Value::as_u64);

        out.push(RelayNodeTelemetry {
            id,
            region,
            healthy,
            peers,
            clients,
            latest_ledger_seq,
            proofs_served,
            proof_cache_hits,
            proof_coalesced,
            proof_hedged,
            proof_peer_timeouts,
            submit_preflight_rejected,
            submit_hub_forwarded,
            rpc_total,
            rpc_errors,
            p50_ms,
            p95_ms,
            p99_ms,
            rpc_samples,
            label,
            kind,
            identity_verified,
            uptime_secs,
        });
    }
    Ok(MeshManifest {
        relays: out,
        generated_at: root
            .get("generated_at")
            .and_then(Value::as_u64)
            .map(normalize_mesh_timestamp),
        ttl_secs: root.get("ttl_secs").and_then(Value::as_u64),
    })
}

async fn fetch_mesh_manifest(url: &str) -> Result<MeshManifest, String> {
    let (status, body) = xrpl_overlay::http::http_request(
        "GET",
        url,
        None,
        &[("Accept", "application/json")],
        MESH_POLL_TIMEOUT,
        MAX_HTTP_RESPONSE_BYTES,
    )
    .await?;
    if status != 200 {
        return Err(format!("mesh manifest HTTP {status}"));
    }
    parse_mesh_manifest_full(&body)
}

/// A relay whose `latest_ledger_seq` trails the node's validated ledger by more than this
/// many ledgers is flagged as lagging. ~10 ledgers is roughly 40 s of mainnet closes,
/// comfortably beyond normal probe/manifest skew of a few ledgers.
const MESH_TIP_LAG_LEDGERS: u64 = 10;

/// RPC latency percentiles computed from fewer samples than this are shown as low-sample
/// (`low`) instead of a millisecond value, so e.g. `0/0ms` from 5 samples is not read as fast.
const MESH_MIN_RPC_SAMPLES: u64 = 10;

/// Fallback staleness window used only when the manifest omits `ttl_secs`.
const MESH_DEFAULT_TTL_SECS: u64 = 300;

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Freshness of the Mesh Fleet data held by the TUI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MeshFleetStatus {
    /// `generated_at` of the last successfully parsed manifest (Unix seconds).
    pub generated_at: Option<u64>,
    /// `ttl_secs` of the last successfully parsed manifest.
    pub ttl_secs: Option<u64>,
    /// Local Unix time of the last successful poll.
    pub fetched_at: Option<u64>,
    /// Error from the most recent poll, if it failed.
    pub last_error: Option<String>,
}

impl MeshFleetStatus {
    /// Records a successful poll.
    ///
    /// If the manifest's `generated_at` is unchanged from the previous poll, preserve the
    /// initial `fetched_at` so a stuck or future-dated manifest continues aging monotonically
    /// (including across clock crossover) until a genuinely newer manifest is published.
    fn record_ok(&mut self, manifest: &MeshManifest, now: u64) {
        let same_manifest = manifest.generated_at.is_some()
            && self.generated_at == manifest.generated_at
            && self.fetched_at.is_some();
        self.generated_at = manifest.generated_at;
        self.ttl_secs = manifest.ttl_secs;
        if !same_manifest {
            self.fetched_at = Some(now);
        }
        self.last_error = None;
    }

    /// Records a failed poll; previously fetched rows and metadata are kept.
    fn record_err(&mut self, err: String) {
        self.last_error = Some(sanitize_mesh_error(&err));
    }
}

/// State sent from the background manifest poller to the render loop.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MeshFleetState {
    relays: std::sync::Arc<[RelayNodeTelemetry]>,
    status: MeshFleetStatus,
}

/// Why the Mesh Fleet data should be treated as stale.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MeshStaleness {
    /// The most recent poll failed.
    PollFailed(String),
    /// The manifest is older than its TTL.
    Expired { age_secs: u64, ttl_secs: u64 },
}

/// Age of the manifest in seconds: `now - min(generated_at, fetched_at)` when `generated_at`
/// is published and `<= now` (preventing a future-dated manifest from becoming fresh again at
/// clock crossover), otherwise the time since the initial local fetch.
/// `None` if nothing was ever fetched.
fn mesh_manifest_age_secs(status: &MeshFleetStatus, now: u64) -> Option<u64> {
    match (status.generated_at, status.fetched_at) {
        (Some(generated), Some(fetched)) if generated <= now => {
            Some(now.saturating_sub(generated.min(fetched)))
        }
        (Some(generated), None) if generated <= now => Some(now - generated),
        (_, Some(fetched)) => Some(now.saturating_sub(fetched)),
        _ => None,
    }
}

/// Returns the staleness reason, if any. A failed poll wins over an expired manifest.
fn mesh_staleness(status: &MeshFleetStatus, now: u64) -> Option<MeshStaleness> {
    if let Some(err) = &status.last_error {
        return Some(MeshStaleness::PollFailed(sanitize_mesh_error(err)));
    }
    let age = mesh_manifest_age_secs(status, now)?;
    let ttl = status
        .ttl_secs
        .unwrap_or(MESH_DEFAULT_TTL_SECS)
        .min(MESH_MAX_TTL_SECS);
    (age > ttl).then_some(MeshStaleness::Expired {
        age_secs: age,
        ttl_secs: ttl,
    })
}

/// Compact duration for ages/uptimes: `42s`, `5m`, `3h`, `2d`.
fn format_mesh_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3_600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

/// Human-readable stale/offline warning, including data age and the last error.
fn mesh_stale_warning(stale: &MeshStaleness, age_secs: Option<u64>, has_rows: bool) -> String {
    let age = age_secs.map_or_else(|| "unknown".to_owned(), format_mesh_duration);
    match stale {
        MeshStaleness::PollFailed(err) if has_rows => {
            format!("⚠ STALE · manifest poll failed: {err} · showing data {age} old")
        }
        MeshStaleness::PollFailed(err) => format!("⚠ OFFLINE · manifest poll failed: {err}"),
        MeshStaleness::Expired { age_secs, ttl_secs } => format!(
            "⚠ STALE · manifest {} old exceeds ttl {ttl_secs}s",
            format_mesh_duration(*age_secs)
        ),
    }
}

/// Ledgers by which a relay tip trails the node's validated ledger, when that exceeds
/// [`MESH_TIP_LAG_LEDGERS`]. `None` when either ledger is unknown or the relay is not lagging.
fn mesh_tip_lag(relay_tip: u32, node_validated: Option<u64>) -> Option<u64> {
    let node = node_validated.filter(|v| *v > 0)?;
    if relay_tip == 0 {
        return None;
    }
    let lag = node.saturating_sub(u64::from(relay_tip));
    (lag > MESH_TIP_LAG_LEDGERS).then_some(lag)
}

/// CACHE% cell: `n/a` when the relay does not report cache hits (or served no proofs).
fn format_mesh_cache(relay: &RelayNodeTelemetry) -> String {
    relay
        .cache_hit_pct()
        .map_or_else(|| "n/a".to_owned(), |pct| format!("{pct}%"))
}

/// Classified RPC latency for a relay, used for both the cell text and its color.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MeshRpcLatency {
    /// Latency not reported.
    Missing,
    /// Percentiles computed from fewer than [`MESH_MIN_RPC_SAMPLES`] samples.
    LowSamples,
    /// Usable percentiles (at least one of p50/p95 present).
    Values { p50: Option<u64>, p95: Option<u64> },
}

fn mesh_rpc_latency(relay: &RelayNodeTelemetry) -> MeshRpcLatency {
    if relay.rpc_samples.is_some_and(|n| n < MESH_MIN_RPC_SAMPLES) {
        MeshRpcLatency::LowSamples
    } else if relay.p50_ms.is_none() && relay.p95_ms.is_none() {
        MeshRpcLatency::Missing
    } else {
        MeshRpcLatency::Values {
            p50: relay.p50_ms,
            p95: relay.p95_ms,
        }
    }
}

/// RPC p50/p95 cell: `n/a` when latency is not reported, `low` when the sample count is
/// known and below [`MESH_MIN_RPC_SAMPLES`].
fn format_mesh_rpc_latency(relay: &RelayNodeTelemetry) -> String {
    match mesh_rpc_latency(relay) {
        MeshRpcLatency::LowSamples => "low".to_owned(),
        MeshRpcLatency::Missing => "n/a".to_owned(),
        MeshRpcLatency::Values { p50, p95 } => match (p50, p95) {
            (Some(p50), Some(p95)) => format!("{p50}/{p95}ms"),
            (Some(p50), None) => format!("{p50}/-ms"),
            (None, Some(p95)) => format!("-/{p95}ms"),
            (None, None) => "n/a".to_owned(),
        },
    }
}

/// Identity tag: kind (`core` for `relay`, `comm` for `community-relay`, other kinds as
/// published) plus `✓`/`✗` when `identity_verified` is published.
fn format_mesh_identity(relay: &RelayNodeTelemetry) -> String {
    let kind = match relay.kind.as_deref() {
        Some("relay") => "core".to_owned(),
        Some("community-relay") => "comm".to_owned(),
        Some(other) => other.to_owned(),
        None => String::new(),
    };
    let verified = match relay.identity_verified {
        Some(true) => "✓",
        Some(false) => "✗",
        None => "",
    };
    format!("{kind}{verified}")
}

/// Maximum chars of the identity tag folded into the RELAY column on narrower terminals.
const MESH_FOLDED_TAG_MAX_CHARS: usize = 6;

/// Display names for all relays: the community `label` when present, otherwise the `id`.
/// When several relays share the same name (e.g. two community relays labelled `Alaska2`),
/// the last 4 chars of the relay id are appended (`Alaska2·c1cd`) to tell them apart.
fn mesh_display_names(relays: &[RelayNodeTelemetry]) -> Vec<String> {
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for relay in relays {
        *counts.entry(relay.display_name()).or_default() += 1;
    }
    relays
        .iter()
        .map(|relay| {
            let name = relay.display_name();
            if counts.get(name).copied().unwrap_or(0) > 1 {
                let skip = relay.id.chars().count().saturating_sub(4);
                let suffix: String = relay.id.chars().skip(skip).collect();
                format!("{name}·{suffix}")
            } else {
                name.to_owned()
            }
        })
        .collect()
}

/// Truncates a relay display name like [`truncate_plain`], but when the name carries a
/// duplicate-label suffix (`Alaska2·cd3b`) the suffix is kept so the rows stay distinguishable.
fn truncate_mesh_name(name: &str, max_chars: usize) -> String {
    if name.chars().count() <= max_chars {
        return name.to_owned();
    }
    if let Some((head, suffix)) = name.rsplit_once('·') {
        let suffix_len = suffix.chars().count() + 2; // "…" + "·" + suffix
        if max_chars > suffix_len {
            let mut out: String = head.chars().take(max_chars - suffix_len).collect();
            out.push('…');
            out.push('·');
            out.push_str(suffix);
            return out;
        }
    }
    truncate_plain(name, max_chars)
}

/// Uptime cell from `uptime_secs`; `n/a` when the relay does not publish it.
fn format_mesh_uptime(uptime_secs: Option<u64>) -> String {
    uptime_secs.map_or_else(|| "n/a".to_owned(), format_mesh_duration)
}

const LOCAL_GIT_SHA: &str = env!("CHALLENGER_GIT_SHA");
const DEFAULT_UPDATE_REPO: &str = "LJ-XRPL/challenger";
const UPDATE_POLL_INTERVAL: Duration = Duration::from_secs(15 * 60);
const UPDATE_POLL_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_UPGRADE_CMD: &str = "git pull --ff-only && cargo build --release -p xrpl-validator";

/// Background GitHub `main` update check status for the Pitwall TUI.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpdateStatus {
    /// No check completed yet.
    #[default]
    Unknown,
    /// Manual check currently in flight.
    Checking,
    /// Running binary matches latest `main`.
    UpToDate {
        /// 7-char commit SHA on `main`.
        sha: String,
    },
    /// Newer commit is available on `main`.
    Available {
        /// 7-char baked-in SHA of the running binary.
        local_sha: String,
        /// 7-char latest SHA on GitHub `main`.
        remote_sha: String,
    },
    /// Last check failed (offline, rate limit, HTTP error).
    Error(String),
}

/// Parses a plain-text GitHub commit SHA response (`Accept: application/vnd.github.sha`)
/// into a normalized 7-character lowercase short SHA.
#[must_use]
pub fn parse_github_sha_response(body: &str) -> Option<String> {
    let trimmed = body.trim().trim_matches('"');
    if trimmed.len() < 7 || trimmed.len() > 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed[..7].to_ascii_lowercase())
}

/// Compares the running binary's baked-in git SHA against the latest remote SHA on `main`.
#[must_use]
pub fn evaluate_update_status(local_sha: &str, remote_sha: &str) -> UpdateStatus {
    let local = local_sha.trim();
    let remote = remote_sha.trim();
    if !local.is_empty()
        && !local.eq_ignore_ascii_case("unknown")
        && !remote.eq_ignore_ascii_case(local)
    {
        UpdateStatus::Available {
            local_sha: local.to_ascii_lowercase(),
            remote_sha: remote.to_ascii_lowercase(),
        }
    } else {
        UpdateStatus::UpToDate {
            sha: remote.to_ascii_lowercase(),
        }
    }
}

async fn fetch_latest_main_sha(repo: &str) -> Result<String, String> {
    let url = format!("https://api.github.com/repos/{repo}/commits/main");
    let (status, body) = xrpl_overlay::http::http_request(
        "GET",
        &url,
        None,
        &[("Accept", "application/vnd.github.sha")],
        UPDATE_POLL_TIMEOUT,
        64 * 1024,
    )
    .await?;
    if status != 200 {
        return Err(format!("GitHub API HTTP {status}"));
    }
    parse_github_sha_response(&body).ok_or_else(|| "invalid SHA from GitHub API".to_owned())
}

async fn execute_boundary_upgrade(
    rpc_url: &str,
    upgrade_cmd: Option<&str>,
) -> Result<(), ValidatorError> {
    println!("Challenger TUI upgrade triggered (local={LOCAL_GIT_SHA}).");
    if let Ok(res) =
        crate::ops::json_rpc_call(rpc_url, "ledger_closed", serde_json::json!({})).await
    {
        let start_seq = res["ledger_index"].as_u64().unwrap_or(0);
        if start_seq > 0 {
            println!("Waiting for clean ledger close boundary after #{start_seq}...");
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if let Ok(next) =
                    crate::ops::json_rpc_call(rpc_url, "ledger_closed", serde_json::json!({})).await
                {
                    let seq = next["ledger_index"].as_u64().unwrap_or(0);
                    if seq > start_seq {
                        println!("Clean ledger close boundary reached at #{seq}.");
                        break;
                    }
                }
            }
        }
    }
    let cmd = upgrade_cmd.unwrap_or(DEFAULT_UPGRADE_CMD);
    println!("Running: {cmd}");
    let status = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .status()
        .map_err(|e| ValidatorError::Startup(format!("failed to launch upgrade command: {e}")))?;
    if !status.success() {
        return Err(ValidatorError::Startup(format!(
            "upgrade command exited with {status}"
        )));
    }
    println!("Upgrade complete. Restart your Challenger node process to run the new binary.");
    Ok(())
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
    /// Rolling history of `runtime.last_close_ledger_ms` samples (up to 60).
    pub close_ms_history: VecDeque<u64>,
    /// Rolling history of overlay RX messages/sec samples (up to 60).
    pub rx_rate_history: VecDeque<u64>,
    /// Rolling history of transactions per closed ledger (up to 60).
    pub tx_per_ledger_history: VecDeque<u64>,
    /// Best (minimum positive) ledger close latency observed in ms ("PB").
    pub best_close_ms: Option<u64>,
    /// Remaining redraw ticks to highlight the Ledger & Consensus card border on new validated ledger.
    pub close_flash_ticks: u8,
    /// Rolling heartbeat pulse history (`1` = new validated ledger on tick, `0` = idle).
    pub heartbeat_history: VecDeque<u8>,
    /// Previously observed `ledger.validated.ledger_seq` for edge detection.
    prev_validated_seq: Option<u64>,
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
            close_ms_history: VecDeque::with_capacity(SCOPE_HISTORY_CAP),
            rx_rate_history: VecDeque::with_capacity(SCOPE_HISTORY_CAP),
            tx_per_ledger_history: VecDeque::with_capacity(SCOPE_HISTORY_CAP),
            best_close_ms: None,
            close_flash_ticks: 0,
            heartbeat_history: VecDeque::with_capacity(HEARTBEAT_HISTORY_CAP),
            prev_validated_seq: None,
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
        if self.close_ms_history.len() >= SCOPE_HISTORY_CAP {
            self.close_ms_history.pop_front();
        }
        self.close_ms_history.push_back(close_ms);
        if close_ms > 0 {
            self.best_close_ms = Some(
                self.best_close_ms
                    .map_or(close_ms, |best| best.min(close_ms)),
            );
        }

        let tx_count = json_get(&snap, &["ledger", "lcl", "tx_leaf_count"])
            .and_then(Value::as_u64)
            .or_else(|| {
                snap.get("ledger")
                    .and_then(|l| l.get("history"))
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|e| e.get("tx_leaf_count"))
                    .and_then(Value::as_u64)
            })
            .unwrap_or_else(|| json_u64(&snap, &["ledger", "open", "candidate_tx_count"]));
        if self.tx_per_ledger_history.len() >= SCOPE_HISTORY_CAP {
            self.tx_per_ledger_history.pop_front();
        }
        self.tx_per_ledger_history.push_back(tx_count);

        let validated_seq = json_u64(&snap, &["ledger", "validated", "ledger_seq"]);
        let ledger_advanced = self
            .prev_validated_seq
            .is_some_and(|prev| validated_seq > prev);
        if ledger_advanced {
            self.close_flash_ticks = 2;
        }
        if self.heartbeat_history.len() >= HEARTBEAT_HISTORY_CAP {
            self.heartbeat_history.pop_front();
        }
        self.heartbeat_history.push_back(u8::from(ledger_advanced));
        if validated_seq > 0 {
            self.prev_validated_seq = Some(validated_seq);
        }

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
                if self.rx_rate_history.len() >= SCOPE_HISTORY_CAP {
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
    let tail_window = if max_lines > 20 {
        64 * 1024u64
    } else {
        16 * 1024u64
    };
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
        cmd.arg("-f")
            .arg("/dev/tty")
            .args(args)
            .stderr(Stdio::null());
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                return Some(out);
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut cmd = Command::new("stty");
        cmd.arg("-F")
            .arg("/dev/tty")
            .args(args)
            .stderr(Stdio::null());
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
    /// Live 35-validator UNL quorum grid (`u`).
    pub show_unl: bool,
    /// High-res Braille telemetry oscilloscope (`s`).
    pub show_scope: bool,
    /// Mesh Relay Fleet performance table (`m`).
    pub show_mesh: bool,
    /// Show hotkey reference card (`h` / `?`).
    pub show_help: bool,
    /// Active live color theme (`t`).
    pub theme: TuiTheme,
    /// Active log severity filter (`f` / `w` / `e` / `a`).
    pub log_filter: LogFilter,
    /// Monotonic render/poll tick counter for spinner & activity animations.
    pub tick_count: usize,
    /// Transient status toast shown in the bottom bar (e.g. `Opened dashboard`).
    pub toast: Option<String>,
    /// Latest Challenger Mesh relay fleet telemetry polled from `/network.json`.
    pub mesh_relays: Vec<RelayNodeTelemetry>,
    /// Freshness (manifest age, TTL, last poll error) of [`Self::mesh_relays`].
    pub mesh_status: MeshFleetStatus,
    /// Background GitHub `main` update status (`Shift+U` to check or upgrade).
    pub update_status: UpdateStatus,
    /// True while waiting for `y` confirmation to run an upgrade after pressing `Shift+U`.
    pub confirm_upgrade: bool,
}

impl TuiViewState {
    fn has_overlay(&self) -> bool {
        self.show_help
            || self.show_unl
            || self.show_scope
            || self.show_mesh
            || self.show_peers
            || self.full_logs
    }

    fn clear_overlays(&mut self) {
        self.show_help = false;
        self.show_unl = false;
        self.show_scope = false;
        self.show_mesh = false;
        self.show_peers = false;
        self.full_logs = false;
    }
}

/// Maps a Pitwall [`ThemePalette`] to an [`ArcadeTheme`] so the Node Arcade
/// inherits the active live TUI color theme seamlessly.
#[must_use]
fn to_arcade_theme(palette: ThemePalette) -> ArcadeTheme {
    ArcadeTheme {
        primary: palette.primary,
        accent: palette.accent,
        warn: palette.warn,
        danger: palette.danger,
        muted: palette.muted,
        border: palette.border,
        bright: palette.bright,
        soft: palette.soft,
    }
}

/// Builds the 1-line pinned [`NodeHud`] displayed at the top of the Node Arcade.
#[must_use]
fn build_arcade_hud(node: Option<&NodeState>, multi_node: bool) -> NodeHud {
    let Some(node) = node else {
        return NodeHud::default();
    };
    let label = if multi_node {
        format!("CHALLENGER · {}", node.label)
    } else {
        "CHALLENGER NODE".to_owned()
    };

    if let Some(snap) = &node.snapshot {
        let validated_seq = json_u64(snap, &["ledger", "validated", "ledger_seq"]);
        let lcl_seq = json_u64(snap, &["ledger", "lcl", "ledger_seq"]);
        let ledger_seq = if validated_seq > 0 {
            Some(validated_seq)
        } else if lcl_seq > 0 {
            Some(lcl_seq)
        } else {
            None
        };

        let lcl_vals = json_u64(snap, &["consensus", "lcl_validations_count"]);
        let unl_size = json_u64(snap, &["consensus", "unl_size"]);
        let state = json_str(snap, &["node", "server_state"]);
        let quorum_text = if unl_size > 0 {
            format!("{lcl_vals}/{unl_size} UNL")
        } else if !state.is_empty() {
            state.to_ascii_uppercase()
        } else {
            "SYNCING".to_owned()
        };

        let peers = json_u64(snap, &["overlay", "peer_count"]) as usize;
        let lag = json_u64(snap, &["runtime", "validated_tip_lag_ledgers"]);
        let close_ms = json_u64(snap, &["runtime", "last_close_ledger_ms"]);
        let extra = if close_ms > 0 {
            format!("lag {lag} | {close_ms}ms")
        } else {
            format!("lag {lag}")
        };

        NodeHud {
            label,
            ledger_seq,
            quorum_text,
            peers,
            extra,
        }
    } else {
        let quorum_text = if node.last_error.is_some() {
            "OFFLINE".to_owned()
        } else {
            "CONNECTING".to_owned()
        };
        let extra = node
            .last_error
            .as_deref()
            .map(|e| truncate_plain(e, 24))
            .unwrap_or_default();
        NodeHud {
            label,
            ledger_seq: None,
            quorum_text,
            peers: 0,
            extra,
        }
    }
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
    let mut arcade: Option<ArcadeState> = None;
    let poll_interval = Duration::from_millis(args.interval_ms.max(50));
    let mut next_poll = Instant::now();
    let mut force_poll = true;
    let mut need_redraw = true;

    // Non-blocking background poller for the Challenger Mesh `/network.json` manifest.
    // Runs every 10s with a 3s timeout and never blocks validator telemetry or keyboard
    // input; poll failures are recorded so the view can mark the kept rows as stale.
    let (mesh_tx, mut mesh_rx) =
        tokio::sync::watch::channel::<MeshFleetState>(MeshFleetState::default());
    let mesh_url = args.mesh_manifest.clone();
    let mesh_task = tokio::spawn(async move {
        let mut state = MeshFleetState::default();
        loop {
            // Failures are published (not swallowed) so the view can mark kept rows stale.
            match fetch_mesh_manifest(&mesh_url).await {
                Ok(manifest) => {
                    state.status.record_ok(&manifest, unix_now_secs());
                    state.relays = std::sync::Arc::from(manifest.relays);
                }
                Err(err) => state.status.record_err(err),
            }
            if mesh_tx.send(state.clone()).is_err() {
                break;
            }
            tokio::time::sleep(MESH_POLL_INTERVAL).await;
        }
    });

    // Non-blocking background update checker polling GitHub `main` every 15 min
    // (plus immediately on startup and whenever the user presses `Shift+U`).
    let (update_tx, mut update_rx) =
        tokio::sync::watch::channel::<UpdateStatus>(UpdateStatus::Unknown);
    let update_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    let update_notify_bg = std::sync::Arc::clone(&update_notify);
    let update_task = tokio::spawn(async move {
        loop {
            let status = match fetch_latest_main_sha(DEFAULT_UPDATE_REPO).await {
                Ok(remote_sha) => evaluate_update_status(LOCAL_GIT_SHA, &remote_sha),
                Err(err) => UpdateStatus::Error(err),
            };
            if update_tx.send(status).is_err() {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(UPDATE_POLL_INTERVAL) => {}
                _ = update_notify_bg.notified() => {}
            }
        }
    });
    let mut last_pinged_sha: Option<String> = None;
    let mut run_upgrade = false;

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(unix)]
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();

    let mut key_buf = [0u8; 32];

    // 0.5s (5 x 100ms frames) sleek animated Challenger Pitwall boot splash,
    // immediately skippable by pressing any key or Ctrl-C.
    {
        const SPLASH_FRAMES: usize = 5;
        let palette = view.theme.palette();
        let mut abort_from_splash = false;
        'splash: for frame_idx in 0..SPLASH_FRAMES {
            let (cols, rows) = query_terminal_size();
            let splash = render_boot_splash_frame(frame_idx, SPLASH_FRAMES, cols, rows, palette);
            {
                let mut stdout = io::stdout().lock();
                let _ = stdout.write_all(b"\x1b[H");
                for (i, line) in splash.lines().enumerate() {
                    if i > 0 {
                        let _ = stdout.write_all(b"\r\n");
                    }
                    let _ = stdout.write_all(line.as_bytes());
                    let _ = stdout.write_all(b"\x1b[K");
                }
                let _ = stdout.write_all(b"\x1b[J");
                let _ = stdout.flush();
            }

            // Sleep 100ms in 20ms slices so keypresses skip the splash instantaneously.
            for _ in 0..5 {
                if let Ok(n) = io::stdin().read(&mut key_buf) {
                    if n > 0 {
                        if key_buf[..n].contains(&0x03) {
                            abort_from_splash = true;
                        }
                        break 'splash;
                    }
                }
                #[cfg(unix)]
                {
                    let got_sig = tokio::select! {
                        biased;
                        _ = async {
                            if let Some(ref mut s) = sigint { s.recv().await; } else { std::future::pending::<()>().await; }
                        } => true,
                        _ = async {
                            if let Some(ref mut s) = sigterm { s.recv().await; } else { std::future::pending::<()>().await; }
                        } => true,
                        _ = tokio::time::sleep(Duration::from_millis(20)) => false,
                    };
                    if got_sig {
                        abort_from_splash = true;
                        break 'splash;
                    }
                }
                #[cfg(not(unix))]
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        if abort_from_splash {
            mesh_task.abort();
            update_task.abort();
            return Ok(());
        }
    }

    loop {
        if mesh_rx.has_changed().unwrap_or(false) {
            let state = mesh_rx.borrow_and_update().clone();
            view.mesh_relays = state.relays.to_vec();
            view.mesh_status = state.status;
            need_redraw = true;
        }
        if update_rx.has_changed().unwrap_or(false) {
            let status = update_rx.borrow_and_update().clone();
            let was_manual_check = matches!(view.update_status, UpdateStatus::Checking);
            match &status {
                UpdateStatus::Available {
                    local_sha,
                    remote_sha,
                } => {
                    if last_pinged_sha.as_deref() != Some(remote_sha.as_str()) {
                        last_pinged_sha = Some(remote_sha.clone());
                        // Ring terminal bell once per new commit (triggers macOS Terminal/iTerm2 notification).
                        let mut stdout = io::stdout().lock();
                        let _ = stdout.write_all(b"\x07");
                        let _ = stdout.flush();
                    }
                    view.toast = Some(format!(
                        "Update available: {local_sha} -> {remote_sha} (press Shift+U to upgrade)"
                    ));
                }
                UpdateStatus::UpToDate { sha } if was_manual_check => {
                    view.toast = Some(format!("Up to date ({sha})"));
                }
                UpdateStatus::Error(err) if was_manual_check => {
                    view.toast = Some(format!("Update check failed: {err}"));
                }
                _ => {}
            }
            view.update_status = status;
            need_redraw = true;
        }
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

        if let Some(ref mut arc) = arcade {
            arc.tick(Instant::now());

            let render_arcade_frame =
                |arc: &ArcadeState, nodes: &[NodeState], active_idx: usize, theme: TuiTheme| {
                    let (cols, rows) = query_terminal_size();
                    let hud = build_arcade_hud(
                        nodes.get(active_idx).or_else(|| nodes.first()),
                        nodes.len() > 1,
                    );
                    let arcade_theme = to_arcade_theme(theme.palette());
                    let frame = arc.render(&hud, &arcade_theme, cols, rows);
                    let mut stdout = io::stdout().lock();
                    let _ = stdout.write_all(frame.as_bytes());
                    let _ = stdout.flush();
                };

            render_arcade_frame(arc, &nodes, active_idx, view.theme);
            need_redraw = false;

            // Read raw stdin bytes in chunks so 3-byte arrow sequences (\x1b[A..\x1b[D)
            // are preserved intact for `xrpl_tui_arcade::parse_key`.
            let mut quit = false;
            let mut close_arcade = false;
            if let Ok(n) = io::stdin().read(&mut key_buf) {
                if n > 0 {
                    let slice = &key_buf[..n];
                    if slice.contains(&0x03) {
                        quit = true;
                    } else if let Some(key) = parse_arcade_key(slice) {
                        if arc.handle_key(key) {
                            close_arcade = true;
                        } else {
                            render_arcade_frame(arc, &nodes, active_idx, view.theme);
                        }
                    }
                }
            }

            if quit {
                break;
            }
            if close_arcade {
                arcade = None;
                need_redraw = true;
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

            continue;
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
            if let Some(node) = nodes.get_mut(active_idx) {
                node.close_flash_ticks = node.close_flash_ticks.saturating_sub(1);
            }
            need_redraw = false;
        }

        // Poll keyboard input (non-blocking due to `stty min 0 time 0`).
        let mut quit = false;
        if let Ok(n) = io::stdin().read(&mut key_buf) {
            let slice = &key_buf[..n];
            // Treat a lone ESC byte as back / close active overlay (ignore multi-byte CSI sequences).
            if slice == [0x1b] {
                if view.has_overlay() {
                    view.clear_overlays();
                    view.toast = None;
                    need_redraw = true;
                }
            } else {
                for &b in slice {
                    if view.confirm_upgrade {
                        view.confirm_upgrade = false;
                        if matches!(b, b'y' | b'Y') {
                            run_upgrade = true;
                            quit = true;
                            break;
                        }
                        view.toast = Some("Upgrade cancelled".to_owned());
                        need_redraw = true;
                        continue;
                    }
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
                        b't' | b'T' => {
                            view.theme = view.theme.cycle();
                            view.toast = Some(format!("Theme: {}", view.theme.name()));
                            need_redraw = true;
                        }
                        b'u' => {
                            view.show_unl = !view.show_unl;
                            view.show_scope = false;
                            view.show_mesh = false;
                            view.show_peers = false;
                            view.full_logs = false;
                            view.show_help = false;
                            view.toast = None;
                            need_redraw = true;
                        }
                        b'U' => {
                            if let UpdateStatus::Available {
                                local_sha,
                                remote_sha,
                            } = &view.update_status
                            {
                                view.confirm_upgrade = true;
                                view.toast = Some(format!(
                                    "Upgrade {local_sha} -> {remote_sha}? Press y to run, any key to cancel"
                                ));
                            } else {
                                view.update_status = UpdateStatus::Checking;
                                view.toast = Some("Checking GitHub main for updates...".to_owned());
                                update_notify.notify_one();
                            }
                            need_redraw = true;
                        }
                        b's' | b'S' => {
                            view.show_scope = !view.show_scope;
                            view.show_unl = false;
                            view.show_mesh = false;
                            view.show_peers = false;
                            view.full_logs = false;
                            view.show_help = false;
                            view.toast = None;
                            need_redraw = true;
                        }
                        b'm' | b'M' => {
                            view.show_mesh = !view.show_mesh;
                            view.show_unl = false;
                            view.show_scope = false;
                            view.show_peers = false;
                            view.full_logs = false;
                            view.show_help = false;
                            view.toast = None;
                            need_redraw = true;
                        }
                        b'g' | b'G' => {
                            arcade = Some(ArcadeState::new());
                            view.toast = None;
                            need_redraw = true;
                            break;
                        }
                        b'l' | b'L' => {
                            view.full_logs = !view.full_logs;
                            view.show_peers = false;
                            view.show_unl = false;
                            view.show_scope = false;
                            view.show_mesh = false;
                            view.show_help = false;
                            view.toast = None;
                            force_poll = true;
                            need_redraw = true;
                        }
                        b'n' | b'N' => {
                            view.show_peers = !view.show_peers;
                            view.full_logs = false;
                            view.show_unl = false;
                            view.show_scope = false;
                            view.show_mesh = false;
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
                            view.show_unl = false;
                            view.show_scope = false;
                            view.show_mesh = false;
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

    mesh_task.abort();
    update_task.abort();
    drop(_guard);

    if run_upgrade {
        let rpc_url = nodes
            .get(active_idx)
            .or_else(|| nodes.first())
            .map(|n| n.rpc_url.as_str())
            .unwrap_or(DEFAULT_RPC_URL);
        execute_boundary_upgrade(rpc_url, args.upgrade_cmd.as_deref()).await?;
    }
    Ok(())
}

async fn poll_all_nodes(nodes: &mut [NodeState], max_log_lines: usize) {
    let urls: Vec<String> = nodes.iter().map(|n| n.rpc_url.clone()).collect();
    let mut handles = Vec::with_capacity(urls.len());
    for url in urls {
        handles.push(tokio::spawn(
            async move { fetch_telemetry_json(&url).await },
        ));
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
/// (`paused`, `full_logs`, `show_peers`, `show_unl`, `show_scope`, `show_help`, `theme`, and `toast`).
#[must_use]
pub fn render_frame_with_state(
    nodes: &[NodeState],
    active_idx: usize,
    cols: usize,
    rows: usize,
    view: &TuiViewState,
) -> String {
    let width = cols.clamp(76, 180);
    let palette = view.theme.palette();
    let active = nodes.get(active_idx).or_else(|| nodes.first());
    let mut out_lines: Vec<String> = Vec::with_capacity(rows.max(32));

    let Some(node) = active else {
        return format!(
            "{}No validator RPC endpoints configured.{RESET}",
            palette.danger
        );
    };

    // 1. Top Banner
    out_lines.extend(render_banner(nodes, active_idx, view, width, palette));

    if view.show_help {
        out_lines.extend(render_help_card(nodes.len() > 1, width, palette));
    } else if view.show_unl {
        out_lines.extend(render_unl_grid_card(node, width, palette));
    } else if view.show_scope {
        out_lines.extend(render_scope_card(node, width, palette));
    } else if view.show_mesh {
        let max_relay_rows = rows.saturating_sub(out_lines.len() + 7).clamp(6, 40);
        out_lines.extend(render_mesh_fleet_card(
            &view.mesh_relays,
            &view.mesh_status,
            node_validated_seq(node),
            unix_now_secs(),
            width,
            max_relay_rows,
            palette,
        ));
    } else if view.show_peers {
        let max_peer_rows = rows.saturating_sub(out_lines.len() + 6).clamp(6, 40);
        out_lines.extend(render_peers_card(node, width, max_peer_rows, palette));
    } else if view.full_logs {
        let max_log_lines = rows.saturating_sub(out_lines.len() + 4).clamp(6, 40);
        out_lines.extend(render_log_card(
            node,
            view.log_filter,
            width,
            max_log_lines,
            palette,
        ));
    } else {
        // Side-by-side column geometry (2-col gap between cards)
        let gap = 2usize;
        let left_w = (width - gap) / 2;
        let right_w = width - gap - left_w;

        // 2. Row 1: LEDGER & CONSENSUS | PERFORMANCE & ENGINE
        let ledger_border = if node.close_flash_ticks > 0 {
            palette.primary
        } else {
            palette.border
        };
        let ledger_card = render_ledger_consensus_card(node, left_w, palette, ledger_border);
        let perf_card = render_performance_card(node, right_w, palette);
        out_lines.extend(join_side_by_side(
            ledger_card,
            perf_card,
            left_w,
            right_w,
            gap,
            ledger_border,
            palette.border,
        ));

        // 3. Row 2: OVERLAY & NETWORK | SYNC & RECENT LEDGERS
        let overlay_card = render_overlay_card(node, left_w, palette);
        let sync_card = render_sync_recent_card(node, view, right_w, palette);
        out_lines.extend(join_side_by_side(
            overlay_card,
            sync_card,
            left_w,
            right_w,
            gap,
            palette.border,
            palette.border,
        ));

        // 4. Optional Log Tail card when `--log` is provided and terminal is tall enough
        if node.log_path.is_some() && rows >= out_lines.len() + 6 {
            let max_log_lines = (rows.saturating_sub(out_lines.len() + 4)).clamp(2, 5);
            out_lines.extend(render_log_card(
                node,
                view.log_filter,
                width,
                max_log_lines,
                palette,
            ));
        }

        // 4b. Compact 1-line Challenger Mesh Relay Fleet summary when live data or poll error is present
        if !view.mesh_relays.is_empty() || view.mesh_status.last_error.is_some() {
            out_lines.push(render_mesh_fleet_summary_line(
                &view.mesh_relays,
                &view.mesh_status,
                unix_now_secs(),
                width,
                palette,
            ));
        }
    }

    // 5. Bottom Control Bar
    out_lines.push(render_bottom_bar(
        node,
        nodes.len() > 1,
        view,
        width,
        palette,
    ));

    out_lines.join("\n")
}

/// Renders a single animation frame of the 0.5s Challenger Pitwall ASCII boot splash.
#[must_use]
pub fn render_boot_splash_frame(
    frame_idx: usize,
    total_frames: usize,
    cols: usize,
    rows: usize,
    palette: ThemePalette,
) -> String {
    let width = cols.clamp(76, 180);
    let pct = (((frame_idx + 1) * 100) / total_frames.max(1)).min(100) as u64;
    let bar_w = (width / 3).clamp(16, 40);
    let bar = render_progress_bar(pct, bar_w, palette.primary, palette);
    let spin = SPINNER_FRAMES[frame_idx % SPINNER_FRAMES.len()];

    let art = [
        format!(
            "{BOLD}{}╲    ╱{RESET}   {BOLD}{}C H A L L E N G E R{RESET}",
            palette.primary, palette.bright
        ),
        format!(
            "{BOLD}{} ╲  ╱ {RESET}   {}XRPL RUST VALIDATOR · PITWALL TELEMETRY{RESET}",
            palette.primary, palette.soft
        ),
        format!(
            "{BOLD}{} ╱  ╲ {RESET}   {bar} {BOLD}{}{pct:>3}%{RESET}",
            palette.accent, palette.bright
        ),
        format!(
            "{BOLD}{}╱    ╲{RESET}   {}{spin} Initializing live telemetry link... (press any key to skip){RESET}",
            palette.accent, palette.muted
        ),
    ];

    let inner = width.saturating_sub(4);
    let mut centered_rows = Vec::with_capacity(art.len() + 2);
    centered_rows.push(String::new());
    for line in art {
        let vis = visible_width(&line);
        let left_pad = inner.saturating_sub(vis) / 2;
        centered_rows.push(format!("{}{line}", " ".repeat(left_pad)));
    }
    centered_rows.push(String::new());

    let card = render_card_plain(&centered_rows, width, palette.primary);
    let top_pad = rows.saturating_sub(card.len()) / 2;
    let mut out = Vec::with_capacity(top_pad + card.len());
    for _ in 0..top_pad {
        out.push(String::new());
    }
    out.extend(card);
    out.join("\n")
}

fn render_banner(
    nodes: &[NodeState],
    active_idx: usize,
    view: &TuiViewState,
    width: usize,
    palette: ThemePalette,
) -> Vec<String> {
    let node = &nodes[active_idx];
    let inner = width.saturating_sub(4);
    let wide_emblem = width >= 106;

    let (badge_color, badge_text) = match (&node.snapshot, &node.last_error) {
        (Some(snap), None) => {
            let state = json_str(snap, &["node", "server_state"]).to_ascii_lowercase();
            match state.as_str() {
                "validating" => (palette.primary, "● VALIDATING".to_owned()),
                "proposing" => (palette.accent, "● PROPOSING".to_owned()),
                "full" => (palette.primary, "● FULL".to_owned()),
                "connected" => (palette.warn, "● SYNCING".to_owned()),
                other if !other.is_empty() => {
                    (palette.warn, format!("● {}", other.to_ascii_uppercase()))
                }
                _ => (palette.warn, "● SYNCING".to_owned()),
            }
        }
        (Some(_), Some(_)) => (palette.warn, "● STALE".to_owned()),
        (None, _) => (palette.danger, "● CONNECTING".to_owned()),
    };

    let title_core = format!(
        "{BOLD}{}CHALLENGER{RESET} {}·{RESET} {}XRPL RUST VALIDATOR{RESET}",
        palette.bright, palette.accent, palette.soft
    );
    let title_left = if wide_emblem {
        format!("{BOLD}{}╲╱{RESET}  {title_core}", palette.primary)
    } else {
        title_core
    };
    let update_badge = match &view.update_status {
        UpdateStatus::Available { remote_sha, .. } => {
            format!("{BOLD}{}⬆ {remote_sha} [U]{RESET}  ", palette.warn)
        }
        _ => String::new(),
    };
    let title_right = if let Some(snap) = &node.snapshot {
        let (net_color, net_label) = network_badge(snap, palette);
        format!("{update_badge}{BOLD}{net_color}[{net_label}]{RESET}  {BOLD}{badge_color}{badge_text}{RESET}")
    } else {
        format!("{update_badge}{BOLD}{badge_color}{badge_text}{RESET}")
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
            format!("{}TLS{RESET}", palette.primary)
        } else {
            format!("{}{tls}{RESET}", palette.warn)
        };
        let sep = if inner >= 92 { "  ·  " } else { " · " };
        let meta_core = format!(
            "{}Key{RESET} {}{pubkey}{RESET}{}{sep}Up{RESET} {}{uptime}{RESET}{}{sep}Peer{RESET} {tls_badge}",
            palette.muted, palette.soft, palette.muted, palette.bright, palette.muted
        );
        let meta_left = if wide_emblem {
            format!("{BOLD}{}╱╲{RESET}  {meta_core}", palette.accent)
        } else {
            meta_core
        };
        let meta_right = format!("{}{}{RESET}", palette.accent, node.dashboard_url);
        split_left_right(&meta_left, &meta_right, inner)
    } else {
        let msg = node
            .last_error
            .as_deref()
            .unwrap_or("Waiting for telemetry...");
        let prefix = if wide_emblem {
            format!("{BOLD}{}╱╲{RESET}  ", palette.accent)
        } else {
            String::new()
        };
        format!(
            "{prefix}{}Connecting to {}{RESET}  {}({}){RESET}",
            palette.warn,
            node.rpc_url,
            palette.muted,
            truncate_plain(msg, inner.saturating_sub(40))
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
                (Some(_), None) => format!("{}●{RESET}", palette.primary),
                (Some(_), Some(_)) => format!("{}●{RESET}", palette.warn),
                (None, _) => format!("{}●{RESET}", palette.danger),
            };
            if i == active_idx {
                let _ = write!(
                    tabs,
                    "{BOLD}{}[{}]{RESET} {dot} {BOLD}{}{}{RESET}",
                    palette.accent,
                    i + 1,
                    palette.bright,
                    n.label
                );
            } else {
                let _ = write!(
                    tabs,
                    "{}[{}]{RESET} {dot} {}{}{RESET}",
                    palette.muted,
                    i + 1,
                    palette.muted,
                    n.label
                );
            }
        }
        body.push(tabs);
    }

    render_card_plain(&body, width, palette.border)
}

fn render_ledger_consensus_card(
    node: &NodeState,
    width: usize,
    palette: ThemePalette,
    border_color: &str,
) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card_with_border(
            "LEDGER & CONSENSUS",
            palette.accent,
            border_color,
            &[
                format!("{}Awaiting telemetry snapshot...{RESET}", palette.muted),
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

    let complete_summary =
        format_complete_ledgers(complete_raw, gaps, inner.saturating_sub(18), palette);

    let phase = json_str(snap, &["consensus", "phase"]);
    let mode = json_str(snap, &["consensus", "mode"]);
    let phase_color = match phase.to_ascii_lowercase().as_str() {
        "open" => palette.accent,
        "establish" => palette.warn,
        "processing" | "accepted" => palette.primary,
        _ => palette.soft,
    };
    let mode_color = match mode.to_ascii_lowercase().as_str() {
        "proposing" => palette.primary,
        "observing" => palette.accent,
        "wrongledger" | "switchedledger" => palette.danger,
        _ => palette.soft,
    };

    let round_elapsed = json_u64(snap, &["consensus", "round_elapsed_ms"]);
    let prev_round = json_u64(snap, &["consensus", "prev_round_ms"]).max(1);
    let converge_pct = json_i64(snap, &["consensus", "converge_percent"]);
    let pct = if converge_pct > 0 {
        (converge_pct as u64).min(100)
    } else {
        ((round_elapsed.saturating_mul(100)) / prev_round).min(100)
    };
    let bar_w = if inner >= 46 { 10 } else { 7 };
    let bar = render_progress_bar(pct, bar_w, phase_color, palette);
    let ekg_w = if inner >= 48 { 12 } else { 6 };
    let ekg = render_heartbeat_ekg(&node.heartbeat_history, ekg_w, palette);

    let lcl_vals = json_u64(snap, &["consensus", "lcl_validations_count"]);
    let unl_quorum = json_u64(snap, &["consensus", "unl_quorum"]);
    let unl_size = json_u64(snap, &["consensus", "unl_size"]);
    let quorum_color = if lcl_vals >= unl_quorum && unl_quorum > 0 {
        palette.primary
    } else {
        palette.warn
    };

    let proposers = json_u64(snap, &["consensus", "peer_proposals_count"]);
    let disputes = json_u64(snap, &["consensus", "disputed_txs_count"]);
    let dispute_color = if disputes == 0 {
        palette.primary
    } else {
        palette.warn
    };

    let am_enabled = json_u64(snap, &["amendments", "summary", "enabled"]);
    let am_total = json_u64(snap, &["amendments", "summary", "total"]);
    let next_flag = json_u64(snap, &["amendments", "flag_ledger", "next_flag_seq"]);
    let until_flag = json_u64(snap, &["amendments", "flag_ledger", "ledgers_until_flag"]);

    let pulse_dot = if node.close_flash_ticks > 0 {
        format!("{}●{RESET} ", palette.primary)
    } else {
        String::new()
    };

    let rows = vec![
        kv_row(
            "Validated",
            &format!(
                "{pulse_dot}{BOLD}{}#{val_seq}{RESET} {}{val_hash}{RESET}",
                palette.bright, palette.muted
            ),
            inner,
            palette,
        ),
        kv_row(
            "LCL / Range",
            &format!(
                "{}#{lcl_seq}{RESET} {}·{RESET} {complete_summary}",
                palette.bright, palette.muted
            ),
            inner,
            palette,
        ),
        kv_row(
            "RCPA Phase",
            &format!(
                "{BOLD}{phase_color}{phase}{RESET} {}/{RESET} {mode_color}{mode}{RESET}",
                palette.muted
            ),
            inner,
            palette,
        ),
        kv_row(
            "Round Timer",
            &format!("{bar} {}{round_elapsed}ms{RESET} {ekg}", palette.bright),
            inner,
            palette,
        ),
        kv_row(
            "UNL Quorum",
            &format!(
                "{BOLD}{quorum_color}{lcl_vals} / {unl_quorum}{RESET} {}(UNL {unl_size}){RESET}",
                palette.muted
            ),
            inner,
            palette,
        ),
        kv_row(
            "Proposers",
            &format!(
                "{}{proposers}{RESET} active {}·{RESET} {dispute_color}{disputes}{RESET} disputes",
                palette.bright, palette.muted
            ),
            inner,
            palette,
        ),
        kv_row(
            "Amendments",
            &if inner >= 40 {
                format!(
                    "{}{am_enabled}{RESET}{}/{am_total} · Flag #{next_flag} (-{until_flag}){RESET}",
                    palette.primary, palette.muted
                )
            } else {
                format!(
                    "{}{am_enabled}{RESET}{}/{am_total} · #{next_flag} (-{until_flag}){RESET}",
                    palette.primary, palette.muted
                )
            },
            inner,
            palette,
        ),
    ];

    render_titled_card_with_border(
        "LEDGER & CONSENSUS",
        palette.accent,
        border_color,
        &rows,
        width,
    )
}

fn render_performance_card(node: &NodeState, width: usize, palette: ThemePalette) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card(
            "PERFORMANCE & ENGINE",
            palette.primary,
            &[
                format!("{}Awaiting runtime metrics...{RESET}", palette.muted),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            width,
            palette,
        );
    };

    let close_ms = json_u64(snap, &["runtime", "last_close_ledger_ms"]);
    let close_color = if close_ms < 100 {
        palette.primary
    } else if close_ms < 300 {
        palette.warn
    } else {
        palette.danger
    };
    let wave_w = if inner >= 46 { 18 } else { 11 };
    let close_wave = render_compact_braille_wave(&node.close_ms_history, wave_w, close_color);

    let avg_close_ms = if node.close_ms_history.is_empty() {
        close_ms
    } else {
        let sum: u64 = node.close_ms_history.iter().copied().sum();
        sum / (node.close_ms_history.len() as u64)
    };
    let pb_str = match node.best_close_ms {
        Some(pb) => format!("{BOLD}{}{pb}ms{RESET}", palette.primary),
        None => format!("{}-{RESET}", palette.muted),
    };

    let persist_ms = json_u64(snap, &["runtime", "last_store_persist_ms"]);
    let bonneville_ms = json_u64(snap, &["nodestore", "bonneville_last_apply_ms"]);
    let sector_str = render_sector_bar(close_ms, persist_ms, bonneville_ms, inner, palette);

    let stall_ms = json_u64(snap, &["runtime", "event_loop_max_stall_ms"]);
    let stall_color = if stall_ms < 50 {
        palette.primary
    } else if stall_ms < 200 {
        palette.warn
    } else {
        palette.danger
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
            &format!("{BOLD}{}{close_ms}ms{RESET} {close_wave}", palette.bright),
            inner,
            palette,
        ),
        kv_row(
            "Lap Timer",
            &format!(
                "{}PB{RESET} {pb_str} {}· Avg{RESET} {}{avg_close_ms}ms{RESET} {}· Last{RESET} {}{close_ms}ms{RESET}",
                palette.muted, palette.muted, palette.soft, palette.muted, palette.bright
            ),
            inner,
            palette,
        ),
        kv_row("Sector Bar", &sector_str, inner, palette),
        kv_row(
            "Loop Max Stall",
            &format!("{BOLD}{stall_color}{stall_ms} ms{RESET}"),
            inner,
            palette,
        ),
        kv_row(
            "Open Ledger",
            &format!(
                "{}{open_txs} txs{RESET} {}· fee {base_fee} drops{RESET}",
                palette.bright, palette.muted
            ),
            inner,
            palette,
        ),
        kv_row(
            "Ledger Acquire",
            &format!(
                "{}{acquire_ms} ms{RESET} {}· lag {tip_lag}{RESET}",
                palette.bright, palette.muted
            ),
            inner,
            palette,
        ),
        kv_row(
            "RSS / Store",
            &format!(
                "{}{rss_str}{RESET} {}·{RESET} {}{backend}{RESET} {}({disk_str}){RESET}",
                palette.bright, palette.muted, palette.soft, palette.muted
            ),
            inner,
            palette,
        ),
    ];

    render_titled_card(
        "PERFORMANCE & ENGINE",
        palette.primary,
        &rows,
        width,
        palette,
    )
}

fn render_overlay_card(node: &NodeState, width: usize, palette: ThemePalette) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card(
            "OVERLAY & NETWORK",
            palette.accent,
            &[
                format!("{}Awaiting overlay telemetry...{RESET}", palette.muted),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            width,
            palette,
        );
    };

    let peers = json_u64(snap, &["overlay", "peer_count"]);
    let tls_peers = json_u64(snap, &["overlay", "tls_peer_count"]);
    let peer_color = if peers > 0 {
        palette.primary
    } else {
        palette.muted
    };

    let rx_total = json_u64(snap, &["overlay", "message_counters", "rx_total"]);
    let tx_total = json_u64(snap, &["overlay", "message_counters", "tx_total"]);

    let propose = msg_counter_sum(snap, "mtPROPOSE_LEDGER");
    let validation = msg_counter_sum(snap, "mtVALIDATION");
    let tx_msg = msg_counter_sum(snap, "mtTRANSACTION");
    let ledger_data = msg_counter_sum(snap, "mtLEDGER_DATA");

    let bulk_drops = json_u64(snap, &["runtime", "overlay_bulk_dropped_total"]);
    let drop_color = if bulk_drops == 0 {
        palette.primary
    } else {
        palette.warn
    };

    let rpc_total = json_u64(snap, &["runtime", "rpc_requests_total"]);
    let http_active = json_u64(snap, &["runtime", "http_connections_active"]);

    let rx_spark_w = if inner >= 44 { 8 } else { 6 };
    let rx_spark = render_sparkline(&node.rx_rate_history, rx_spark_w);
    let rx_rate_s = format_rate(node.rx_rate_per_s);
    let tx_rate_s = format_rate(node.tx_rate_per_s);

    let rows = vec![
        kv_row(
            "Peers",
            &format!(
                "{BOLD}{peer_color}{peers}{RESET} {}({tls_peers} TLS){RESET}",
                palette.muted
            ),
            inner,
            palette,
        ),
        kv_row(
            "Msg Rate",
            &format!(
                "{}RX {rx_rate_s}/s {rx_spark}{RESET} {}·{RESET} {}TX {tx_rate_s}/s{RESET}",
                palette.accent, palette.muted, palette.primary
            ),
            inner,
            palette,
        ),
        kv_row(
            "Totals",
            &format!(
                "{}RX {}{RESET} {}·{RESET} {}TX {}{RESET}",
                palette.soft,
                format_count(rx_total),
                palette.muted,
                palette.soft,
                format_count(tx_total)
            ),
            inner,
            palette,
        ),
        kv_row(
            "PROPOSE / VAL",
            &format!(
                "{}{}{RESET} {}/{RESET} {}{}{RESET}",
                palette.bright,
                format_count(propose),
                palette.muted,
                palette.bright,
                format_count(validation)
            ),
            inner,
            palette,
        ),
        kv_row(
            "TX / LGR_DATA",
            &format!(
                "{}{}{RESET} {}/{RESET} {}{}{RESET}",
                palette.bright,
                format_count(tx_msg),
                palette.muted,
                palette.bright,
                format_count(ledger_data)
            ),
            inner,
            palette,
        ),
        kv_row(
            "Bulk Drops",
            &format!("{BOLD}{drop_color}{bulk_drops}{RESET}"),
            inner,
            palette,
        ),
        kv_row(
            "HTTP / RPC",
            &format!(
                "{}{} reqs{RESET} {}· {http_active} active{RESET}",
                palette.bright,
                format_count(rpc_total),
                palette.muted
            ),
            inner,
            palette,
        ),
    ];

    render_titled_card("OVERLAY & NETWORK", palette.accent, &rows, width, palette)
}

fn render_sync_recent_card(
    node: &NodeState,
    view: &TuiViewState,
    width: usize,
    palette: ThemePalette,
) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card(
            "SYNC & RECENT LEDGERS",
            palette.warn,
            &[
                format!("{}Awaiting ledger history...{RESET}", palette.muted),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            width,
            palette,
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
                "{}pend {pending}{RESET} {}· hdr {hdr_only} · res {resident}{RESET}",
                palette.bright, palette.muted
            ),
            inner,
            palette,
        ),
        kv_row(
            "Pipeline",
            &format!(
                "{}q {q_depth}{RESET} {}· slots {slots_sent}/{slots_app} · hits {}{RESET}",
                palette.bright,
                palette.muted,
                format_count(local_hits)
            ),
            inner,
            palette,
        ),
        format!("{}{}{RESET}", palette.border, "─".repeat(inner)),
    ];

    let history = snap
        .get("ledger")
        .and_then(|l| l.get("history"))
        .and_then(Value::as_array);
    let has_history = history.is_some_and(|e| !e.is_empty());

    if pending > 0 {
        let spin = SPINNER_FRAMES[view.tick_count % SPINNER_FRAMES.len()];
        let rate_str = if node.nodes_applied_rate >= 1.0 {
            format!(
                " (+{}/s)",
                format_count(node.nodes_applied_rate.round() as u64)
            )
        } else {
            String::new()
        };
        rows.push(format!(
            "{}{spin}{RESET} {BOLD}{}Syncing ledger{RESET} {}nodes {}{rate_str}{RESET} {}· slots {slots_sent}/{slots_app}{RESET}",
            palette.accent,
            palette.bright,
            palette.soft,
            format_count(nodes_applied),
            palette.muted,
        ));
        if !has_history {
            let bar_w = inner.clamp(12, 32);
            rows.push(format!(
                "  {}",
                render_activity_bar(view.tick_count, bar_w, palette.accent, palette)
            ));
        }
    }

    if has_history {
        let hash_chars = if inner >= 46 { 10 } else { 8 };
        rows.push(format!(
            "{}{:<10} {:>4}  {:^8}  {}{RESET}",
            palette.muted, "LEDGER", "TXS", "CLOSE", "HASH"
        ));
        let max_entries = if pending > 0 { 4 } else { 5 };
        if let Some(entries) = history {
            for entry in entries.iter().take(max_entries) {
                let seq = entry.get("ledger_seq").and_then(Value::as_u64).unwrap_or(0);
                let txs = entry
                    .get("tx_leaf_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let close_time =
                    entry.get("close_time").and_then(Value::as_u64).unwrap_or(0) as u32;
                let hash = entry
                    .get("ledger_hash")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let validated = entry
                    .get("validated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let mark = if validated {
                    format!("{}✓{RESET}", palette.primary)
                } else {
                    format!("{}·{RESET}", palette.muted)
                };
                let seq_str = format!("#{seq}");
                rows.push(format!(
                    "{mark} {BOLD}{}{:<8}{RESET} {}{:>4}{RESET}  {}{}{RESET}  {}{}{RESET}",
                    palette.bright,
                    seq_str,
                    palette.accent,
                    txs,
                    palette.soft,
                    format_ripple_hms(close_time),
                    palette.muted,
                    short_hash(hash, hash_chars)
                ));
            }
        }
    } else if pending == 0 {
        rows.push(format!(
            "{}{:<10} {:>4}  {:^8}  {}{RESET}",
            palette.muted, "LEDGER", "TXS", "CLOSE", "HASH"
        ));
        rows.push(format!("{}No closed ledgers yet{RESET}", palette.muted));
    }

    render_titled_card("SYNC & RECENT LEDGERS", palette.warn, &rows, width, palette)
}

/// Renders the live 5-column UNL Quorum Grid view (`u` hotkey).
fn render_unl_grid_card(node: &NodeState, width: usize, palette: ThemePalette) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card(
            "UNL QUORUM GRID",
            palette.primary,
            &[format!(
                "{}Awaiting consensus telemetry...{RESET}",
                palette.muted
            )],
            width,
            palette,
        );
    };

    let lcl_seq = json_u64(snap, &["ledger", "lcl", "ledger_seq"]);
    let unl_size_cfg = json_u64(snap, &["consensus", "unl_size"]);
    let unl_quorum_cfg = json_u64(snap, &["consensus", "unl_quorum"]);
    let lcl_vals_cfg = json_u64(snap, &["consensus", "lcl_validations_count"]);
    let disputes = json_u64(snap, &["consensus", "disputed_txs_count"]);

    // Collect active proposers (node_id and public_key)
    let mut proposers: HashSet<String> = HashSet::new();
    if let Some(props) = json_get(snap, &["consensus", "proposals"]).and_then(Value::as_array) {
        for p in props {
            let is_bow_out = p
                .get("is_bow_out")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if is_bow_out {
                continue;
            }
            if let Some(nid) = p.get("node_id").and_then(Value::as_str) {
                proposers.insert(nid.to_owned());
            }
            if let Some(pk) = p.get("public_key").and_then(Value::as_str) {
                proposers.insert(pk.to_owned());
            }
        }
    }

    // Collect LCL validators from `validations_received` (or `validations` alias)
    let mut lcl_validators: HashSet<String> = HashSet::new();
    for key in ["validations_received", "validations"] {
        if let Some(vals) = json_get(snap, &["consensus", key]).and_then(Value::as_array) {
            for v in vals {
                let seq = v.get("ledger_seq").and_then(Value::as_u64).unwrap_or(0);
                if lcl_seq == 0 || seq >= lcl_seq {
                    if let Some(nid) = v.get("node_id").and_then(Value::as_str) {
                        lcl_validators.insert(nid.to_owned());
                    }
                    if let Some(pk) = v.get("signer_pub_key").and_then(Value::as_str) {
                        lcl_validators.insert(pk.to_owned());
                    }
                }
            }
        }
    }

    let trusted = json_get(snap, &["consensus", "trusted_validators"])
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let total_unl = if !trusted.is_empty() {
        trusted.len() as u64
    } else {
        unl_size_cfg
    };
    let required = if unl_quorum_cfg > 0 {
        unl_quorum_cfg
    } else {
        (total_unl.saturating_mul(4)).div_ceil(5)
    };

    let mut online_count = 0u64;
    let mut validated_count = 0u64;
    let mut tiles: Vec<(char, &'static str, String)> = Vec::with_capacity(trusted.len());

    for tv in trusted {
        let node_id = tv.get("node_id").and_then(Value::as_str).unwrap_or("");
        let pubkey = tv
            .get("public_key")
            .and_then(Value::as_str)
            .unwrap_or(node_id);
        let online = tv.get("online").and_then(Value::as_bool).unwrap_or(false);
        let latest_seq = tv.get("latest_seq").and_then(Value::as_u64);
        let on_nunl = tv
            .get("negative_unl")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if online {
            online_count += 1;
        }

        let validated_lcl = (online && latest_seq.is_some_and(|s| lcl_seq > 0 && s >= lcl_seq))
            || (!node_id.is_empty() && lcl_validators.contains(node_id))
            || (!pubkey.is_empty() && lcl_validators.contains(pubkey));
        let proposed = (!node_id.is_empty() && proposers.contains(node_id))
            || (!pubkey.is_empty() && proposers.contains(pubkey));
        let lagging =
            on_nunl || (online && latest_seq.is_some_and(|s| lcl_seq > 1 && s + 1 < lcl_seq));

        let (glyph, color) = if validated_lcl {
            validated_count += 1;
            ('●', palette.primary)
        } else if lagging {
            ('✕', palette.warn)
        } else if proposed {
            ('◉', palette.accent)
        } else {
            ('○', palette.muted)
        };
        tiles.push((glyph, color, pubkey.to_owned()));
    }

    let lcl_vals = if lcl_vals_cfg > 0 {
        lcl_vals_cfg
    } else {
        validated_count
    };
    let quorum_pct = lcl_vals
        .saturating_mul(100)
        .checked_div(total_unl)
        .map_or(0, |p| p.min(100));
    let quorum_color = if lcl_vals >= required && required > 0 {
        palette.primary
    } else {
        palette.warn
    };

    let mut rows = Vec::new();
    let bar_w = if inner >= 96 { 28 } else { 16 };
    let quorum_bar = render_progress_bar(quorum_pct, bar_w, quorum_color, palette);
    let dispute_color = if disputes == 0 {
        palette.primary
    } else {
        palette.warn
    };
    rows.push(format!(
        "{quorum_bar}  {BOLD}{quorum_color}{lcl_vals} / {required}{RESET} {}required ·{RESET} {}{online_count}{RESET} {}online ·{RESET} {dispute_color}{disputes}{RESET} {}disputes{RESET}",
        palette.muted, palette.bright, palette.muted, palette.muted
    ));
    rows.push(format!(
        "{}●{RESET} {}validated{RESET}   {}◉{RESET} {}proposing{RESET}   {}○{RESET} {}waiting{RESET}   {}✕{RESET} {}lagging/nUNL{RESET}",
        palette.primary,
        palette.soft,
        palette.accent,
        palette.soft,
        palette.muted,
        palette.soft,
        palette.warn,
        palette.soft
    ));
    rows.push(format!("{}{}{RESET}", palette.border, "─".repeat(inner)));

    if tiles.is_empty() {
        rows.push(format!(
            "{}No trusted UNL validators reported in telemetry snapshot.{RESET}",
            palette.muted
        ));
    } else {
        let grid_cols = 5usize;
        let gap = if inner >= 92 { 2 } else { 1 };
        let tile_w = inner
            .saturating_sub(gap * (grid_cols - 1))
            .checked_div(grid_cols)
            .unwrap_or(12);
        let (head, tail) = if tile_w >= 16 { (6, 3) } else { (4, 2) };
        let gap_str = " ".repeat(gap);

        for chunk in tiles.chunks(grid_cols) {
            let mut line = String::new();
            for (idx, (glyph, color, pk)) in chunk.iter().enumerate() {
                if idx > 0 {
                    line.push_str(&gap_str);
                }
                let short_pk = short_middle(pk, head, tail);
                let text_color = if *glyph == '○' {
                    palette.muted
                } else {
                    palette.soft
                };
                let tile = format!("{color}{glyph}{RESET} {text_color}{short_pk}{RESET}");
                line.push_str(&pad_visible(&tile, tile_w));
            }
            rows.push(line);
        }
    }

    let title = format!("UNL QUORUM GRID ({total_unl} VALIDATORS)");
    render_titled_card(&title, palette.primary, &rows, width, palette)
}

/// Renders the full-width Braille sub-pixel Telemetry Oscilloscope view (`s` hotkey).
fn render_scope_card(node: &NodeState, width: usize, palette: ThemePalette) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let chart_w = inner.max(16);
    let mut rows = Vec::with_capacity(20);

    // 1. Close Latency (ms)
    let close_last = node.close_ms_history.back().copied().unwrap_or(0);
    let close_max = node.close_ms_history.iter().copied().max().unwrap_or(0);
    let close_avg = if node.close_ms_history.is_empty() {
        0
    } else {
        node.close_ms_history.iter().copied().sum::<u64>() / (node.close_ms_history.len() as u64)
    };
    let pb_label = node
        .best_close_ms
        .map_or_else(|| "-".to_owned(), |v| format!("{v}ms"));
    rows.push(split_left_right(
        &format!("{BOLD}{}1. CLOSE LATENCY (ms){RESET}", palette.primary),
        &format!(
            "{}PB{RESET} {BOLD}{}{pb_label}{RESET} {}· AVG{RESET} {}{close_avg}ms{RESET} {}· MAX{RESET} {}{close_max}ms{RESET} {}· LAST{RESET} {}{close_last}ms{RESET}",
            palette.muted,
            palette.primary,
            palette.muted,
            palette.soft,
            palette.muted,
            palette.warn,
            palette.muted,
            palette.bright
        ),
        inner,
    ));
    let mut c_close = BrailleCanvas::new(chart_w, 4);
    c_close.plot_series(&node.close_ms_history);
    rows.extend(c_close.render_rows(palette.primary));
    rows.push(format!("{}{}{RESET}", palette.border, "─".repeat(inner)));

    // 2. Network RX Rate (msg/s)
    let rx_peak = node.rx_rate_history.iter().copied().max().unwrap_or(0);
    let rx_now = format_rate(node.rx_rate_per_s);
    rows.push(split_left_right(
        &format!("{BOLD}{}2. NETWORK RX RATE (msg/s){RESET}", palette.accent),
        &format!(
            "{}PEAK{RESET} {BOLD}{}{rx_peak}/s{RESET} {}· NOW{RESET} {}{rx_now}/s{RESET}",
            palette.muted, palette.accent, palette.muted, palette.bright
        ),
        inner,
    ));
    let mut c_rx = BrailleCanvas::new(chart_w, 4);
    c_rx.plot_series(&node.rx_rate_history);
    rows.extend(c_rx.render_rows(palette.accent));
    rows.push(format!("{}{}{RESET}", palette.border, "─".repeat(inner)));

    // 3. Transactions / Ledger
    let tx_peak = node
        .tx_per_ledger_history
        .iter()
        .copied()
        .max()
        .unwrap_or(0);
    let tx_last = node.tx_per_ledger_history.back().copied().unwrap_or(0);
    rows.push(split_left_right(
        &format!("{BOLD}{}3. TRANSACTIONS / LEDGER{RESET}", palette.warn),
        &format!(
            "{}PEAK{RESET} {BOLD}{}{tx_peak}{RESET} {}· LAST{RESET} {}{tx_last}{RESET}",
            palette.muted, palette.warn, palette.muted, palette.bright
        ),
        inner,
    ));
    let mut c_tx = BrailleCanvas::new(chart_w, 4);
    c_tx.plot_series(&node.tx_per_ledger_history);
    rows.extend(c_tx.render_rows(palette.warn));

    render_titled_card(
        "TELEMETRY OSCILLOSCOPE",
        palette.accent,
        &rows,
        width,
        palette,
    )
}

fn render_peers_card(
    node: &NodeState,
    width: usize,
    max_rows: usize,
    palette: ThemePalette,
) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let Some(snap) = &node.snapshot else {
        return render_titled_card(
            "CONNECTED PEERS",
            palette.accent,
            &[format!(
                "{}Awaiting overlay telemetry...{RESET}",
                palette.muted
            )],
            width,
            palette,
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
            palette.accent,
            &[format!("{}No peer table available{RESET}", palette.muted)],
            width,
            palette,
        );
    };
    if entries.is_empty() {
        return render_titled_card(
            &title,
            palette.accent,
            &[format!("{}No connected peers{RESET}", palette.muted)],
            width,
            palette,
        );
    }

    let addr_w = if inner >= 92 { 24 } else { 20 };
    let mut rows = Vec::with_capacity(max_rows.min(entries.len()) + 2);
    rows.push(format!(
        "{}{:<addr_w$}  {:<3}  {:<7}  {:>6}  {:<11}  {}{RESET}",
        palette.muted, "PEER ADDRESS", "DIR", "TLS", "RTT", "LEDGER SEQ", "STATUS"
    ));
    rows.push(format!("{}{}{RESET}", palette.border, "─".repeat(inner)));

    for peer in entries.iter().take(max_rows) {
        let addr = truncate_plain(
            peer.get("addr").and_then(Value::as_str).unwrap_or("-"),
            addr_w,
        );
        let dir_raw = peer.get("direction").and_then(Value::as_str).unwrap_or("");
        let (dir_color, dir_label) = if dir_raw.eq_ignore_ascii_case("inbound") {
            (palette.accent, "IN")
        } else if dir_raw.eq_ignore_ascii_case("outbound") {
            (palette.primary, "OUT")
        } else {
            (palette.muted, "-")
        };

        let is_tls = peer.get("tls").and_then(Value::as_bool).unwrap_or(false);
        let tls_ver = peer
            .get("tls_version")
            .and_then(Value::as_str)
            .unwrap_or(if is_tls { "TLS" } else { "plain" });
        let tls_color = if is_tls {
            palette.primary
        } else {
            palette.warn
        };

        let rtt_ms = peer.get("latency_ms").and_then(Value::as_u64);
        let (rtt_color, rtt_str) = match rtt_ms {
            Some(ms) if ms < 100 => (palette.primary, format!("{ms}ms")),
            Some(ms) if ms < 250 => (palette.warn, format!("{ms}ms")),
            Some(ms) => (palette.danger, format!("{ms}ms")),
            None => (palette.muted, "-".to_owned()),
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
            "converged" | "active" | "proposing" | "validating" => palette.primary,
            "diverged" => palette.danger,
            _ => palette.soft,
        };

        rows.push(format!(
            "{}{:<addr_w$}{RESET}  {dir_color}{:<3}{RESET}  {tls_color}{:<7}{RESET}  {rtt_color}{:>6}{RESET}  {}{:<11}{RESET}  {status_color}{}{RESET}",
            palette.bright, addr, dir_label, tls_ver, rtt_str, palette.accent, seq_str, status
        ));
    }

    render_titled_card(&title, palette.accent, &rows, width, palette)
}

/// The node's quorum-validated ledger sequence, if known.
fn node_validated_seq(node: &NodeState) -> Option<u64> {
    node.snapshot
        .as_ref()
        .map(|snap| json_u64(snap, &["ledger", "validated", "ledger_seq"]))
        .filter(|seq| *seq > 0)
}

/// Aggregate cache hit percentage over relays that report cache hits, or `None`.
fn mesh_aggregate_cache_pct(relays: &[RelayNodeTelemetry]) -> Option<u64> {
    let mut hits = 0u128;
    let mut served = 0u128;
    for r in relays {
        if let Some(h) = r.proof_cache_hits {
            hits = hits.saturating_add(u128::from(h.min(r.proofs_served)));
            served = served.saturating_add(u128::from(r.proofs_served));
        }
    }
    hits.saturating_mul(100)
        .checked_div(served)
        .map(|pct| pct as u64)
}

fn render_mesh_fleet_summary_line(
    relays: &[RelayNodeTelemetry],
    status: &MeshFleetStatus,
    now: u64,
    width: usize,
    palette: ThemePalette,
) -> String {
    let stale = mesh_staleness(status, now);
    if relays.is_empty() {
        let label = if stale.is_some() {
            format!("{}⚠ OFFLINE{RESET}", palette.danger)
        } else {
            format!("{}awaiting telemetry{RESET}", palette.muted)
        };
        let line = format!(
            " {BOLD}{}MESH FLEET{RESET} {}│{RESET} {label} {BOLD}{}[m]{RESET}",
            palette.accent, palette.border, palette.bright,
        );
        return truncate_visible(&line, width);
    }

    let total = relays.len();
    let live = relays.iter().filter(|r| r.healthy).count();
    let total_clients: u64 = relays
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.clients));
    let total_hedged: u64 = relays
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.proof_hedged));

    let cache_str = mesh_aggregate_cache_pct(relays)
        .map_or_else(|| "n/a cache".to_owned(), |pct| format!("{pct}% cache"));
    let health_color = if stale.is_some() {
        palette.warn
    } else if live == total && total > 0 {
        palette.primary
    } else if live > 0 {
        palette.warn
    } else {
        palette.danger
    };
    let stale_badge = if stale.is_some() {
        format!(
            " {}·{RESET} {BOLD}{}⚠ STALE{RESET}",
            palette.muted, palette.warn
        )
    } else {
        String::new()
    };

    let line = format!(
        " {BOLD}{}MESH FLEET{RESET} {}│{RESET} {health_color}{live}/{total} relays{RESET}{stale_badge} {}·{RESET} {}{} clients{RESET} {}·{RESET} {}{cache_str}{RESET} {}·{RESET} {}{} hedged{RESET} {BOLD}{}[m]{RESET}",
        palette.accent,
        palette.border,
        palette.muted,
        palette.bright,
        format_commas(total_clients),
        palette.muted,
        palette.primary,
        palette.muted,
        palette.accent,
        format_commas(total_hedged),
        palette.bright,
    );
    truncate_visible(&line, width)
}

fn render_mesh_fleet_card(
    relays: &[RelayNodeTelemetry],
    status: &MeshFleetStatus,
    node_validated: Option<u64>,
    now: u64,
    width: usize,
    max_rows: usize,
    palette: ThemePalette,
) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let stale = mesh_staleness(status, now);
    let age = mesh_manifest_age_secs(status, now);
    if relays.is_empty() {
        let msg = match &stale {
            Some(s @ MeshStaleness::PollFailed(_)) => format!(
                "{}{}{RESET}",
                palette.danger,
                mesh_stale_warning(s, age, false)
            ),
            _ => format!(
                "{}Awaiting Challenger Mesh relay fleet telemetry (/network.json)...{RESET}",
                palette.muted
            ),
        };
        return render_titled_card("MESH RELAY FLEET", palette.accent, &[msg], width, palette);
    }

    let total = relays.len();
    let live = relays.iter().filter(|r| r.healthy).count();
    let total_clients: u64 = relays
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.clients));
    let total_proofs: u64 = relays
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.proofs_served));
    let total_hedged: u64 = relays
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.proof_hedged));
    let agg_cache_str =
        mesh_aggregate_cache_pct(relays).map_or_else(|| "n/a".to_owned(), |pct| format!("{pct}%"));
    let age_str = age.map_or_else(|| "n/a".to_owned(), format_mesh_duration);
    let age_color = if stale.is_some() {
        palette.warn
    } else {
        palette.bright
    };
    let lagging = relays
        .iter()
        .filter(|r| mesh_tip_lag(r.latest_ledger_seq, node_validated).is_some())
        .count();

    let health_color = if live == total {
        palette.primary
    } else if live > 0 {
        palette.warn
    } else {
        palette.danger
    };

    let title = if stale.is_some() {
        format!("MESH RELAY FLEET ({live}/{total} LIVE) · STALE")
    } else {
        format!("MESH RELAY FLEET ({live}/{total} LIVE)")
    };
    let mut rows = Vec::with_capacity(max_rows.min(relays.len()) + 6);
    if let Some(s) = &stale {
        rows.push(format!(
            "{BOLD}{}{}{RESET}",
            palette.warn,
            mesh_stale_warning(s, age, true)
        ));
    }

    // Summary header bar. AGE comes first so it stays visible on narrow terminals, where the
    // row is clipped at the right edge; narrow cards also use tighter separators.
    let hsep = if inner < 90 { " " } else { "  " };
    rows.push(format!(
        "{}AGE {RESET}{BOLD}{age_color}{age_str}{RESET}{hsep}{}·{RESET}{hsep}{}LIVE {RESET}{BOLD}{health_color}{live}/{total}{RESET}{hsep}{}·{RESET}{hsep}{}CLIENTS {RESET}{BOLD}{}{}{RESET}{hsep}{}·{RESET}{hsep}{}PROOFS {RESET}{BOLD}{}{}{RESET}{hsep}{}·{RESET}{hsep}{}CACHE {RESET}{BOLD}{}{agg_cache_str}{RESET}{hsep}{}·{RESET}{hsep}{}HEDGED {RESET}{BOLD}{}{}{RESET}",
        palette.muted,
        palette.border,
        palette.muted,
        palette.border,
        palette.muted,
        palette.bright,
        format_commas(total_clients),
        palette.border,
        palette.muted,
        palette.bright,
        format_commas(total_proofs),
        palette.border,
        palette.muted,
        palette.primary,
        palette.border,
        palette.muted,
        palette.accent,
        format_commas(total_hedged),
    ));
    if lagging > 0 {
        let subject = if lagging == 1 {
            "1 relay trails".to_owned()
        } else {
            format!("{lagging} relays trail")
        };
        rows.push(format!(
            "{0}⚠ {subject} node validated ledger by >{MESH_TIP_LAG_LEDGERS} ledgers{RESET}",
            palette.warn
        ));
    }
    rows.push(format!("{}{}{RESET}", palette.border, "─".repeat(inner)));

    let sep = if inner >= 112 { "  " } else { " " };
    let id_w = if inner >= 112 { 16 } else { 15 };
    let reg_w = 10;
    // Wide terminals get identity/uptime columns; narrower ones fold a short identity tag
    // into the RELAY column.
    let wide = inner >= 132;
    let ident_hdr = if wide {
        format!("{sep}{:<6}{sep}{:>5}", "KIND", "UP")
    } else {
        String::new()
    };

    rows.push(format!(
        "{}{:<id_w$}{ident_hdr}{sep}{:<reg_w$}{sep}{:<2}{sep}{:>7}{sep}{:>7}{sep}{:>6}{sep}{:>6}{sep}{:>4}{sep}{:>10}{sep}{:>11}{sep}{:>10}{RESET}",
        palette.muted,
        "RELAY",
        "REGION",
        "ST",
        "CLIENTS",
        "PROOFS",
        "CACHE%",
        "HEDGED",
        "TMO",
        "PREFLT/HUB",
        "RPC p50/p95",
        "TIP"
    ));
    rows.push(format!("{}{}{RESET}", palette.border, "─".repeat(inner)));

    let names = mesh_display_names(relays);
    for (relay, name) in relays.iter().zip(&names).take(max_rows) {
        let identity = format_mesh_identity(relay);
        let name = name.as_str();
        let id = if wide || identity.is_empty() {
            truncate_mesh_name(name, id_w)
        } else {
            // Fold the identity tag into the RELAY column, keeping a short tag visible.
            // The tag is capped so a long published `kind` cannot push the name out or
            // shift the following columns.
            let tag = truncate_plain(
                &identity,
                MESH_FOLDED_TAG_MAX_CHARS.min(id_w.saturating_sub(2)),
            );
            let tag_w = tag.chars().count() + 1;
            format!(
                "{} {tag}",
                truncate_mesh_name(name, id_w.saturating_sub(tag_w).max(1))
            )
        };
        let ident_cell = if wide {
            let kind_color = if relay.identity_verified == Some(false) {
                palette.warn
            } else {
                palette.soft
            };
            format!(
                "{sep}{kind_color}{:<6}{RESET}{sep}{}{:>5}{RESET}",
                truncate_plain(&identity, 6),
                palette.soft,
                format_mesh_uptime(relay.uptime_secs),
            )
        } else {
            String::new()
        };
        let region = truncate_plain(&relay.region, reg_w);
        let (st_color, st_icon) = if relay.healthy {
            (palette.primary, "● ")
        } else {
            (palette.danger, "○ ")
        };
        let clients_str = format_count(relay.clients);
        let proofs_str = format_count(relay.proofs_served);
        let cache_str = format_mesh_cache(relay);
        let cache_color = match relay.cache_hit_pct() {
            Some(pct) if pct >= 80 => palette.primary,
            Some(pct) if pct >= 50 => palette.warn,
            Some(_) => palette.soft,
            None => palette.muted,
        };
        let hedged_color = if relay.proof_hedged > 0 {
            palette.accent
        } else {
            palette.muted
        };
        let hedged_str = format_count(relay.proof_hedged);
        let tmo_color = if relay.proof_peer_timeouts > 0 {
            palette.warn
        } else {
            palette.muted
        };
        let tmo_str = format_count(relay.proof_peer_timeouts);
        let preflt_hub_str = format!(
            "{}/{}",
            format_count(relay.submit_preflight_rejected),
            format_count(relay.submit_hub_forwarded)
        );
        let rpc_lat_str = format_mesh_rpc_latency(relay);
        let rpc_lat_color = match mesh_rpc_latency(relay) {
            MeshRpcLatency::Missing | MeshRpcLatency::LowSamples => palette.muted,
            MeshRpcLatency::Values { p95: Some(p95), .. } if p95 < 100 => palette.primary,
            MeshRpcLatency::Values { p95: Some(p95), .. } if p95 < 300 => palette.warn,
            MeshRpcLatency::Values { p95: Some(_), .. } => palette.danger,
            MeshRpcLatency::Values { .. } => palette.soft,
        };
        let tip_lag = mesh_tip_lag(relay.latest_ledger_seq, node_validated);
        let (tip_color, tip_str) = if tip_lag.is_some() {
            // Lagging relays keep their absolute tip and get a red ▼ marker (the lag amount
            // is in the warning row above the table).
            (palette.danger, format!("{}▼", relay.latest_ledger_seq))
        } else if relay.latest_ledger_seq > 0 {
            (palette.accent, format!("#{}", relay.latest_ledger_seq))
        } else {
            (palette.muted, "-".to_owned())
        };

        rows.push(format!(
            "{}{:<id_w$}{RESET}{ident_cell}{sep}{}{:<reg_w$}{RESET}{sep}{st_color}{st_icon}{RESET}{sep}{}{:>7}{RESET}{sep}{}{:>7}{RESET}{sep}{cache_color}{:>6}{RESET}{sep}{hedged_color}{:>6}{RESET}{sep}{tmo_color}{:>4}{RESET}{sep}{}{:>10}{RESET}{sep}{rpc_lat_color}{:>11}{RESET}{sep}{tip_color}{:>10}{RESET}",
            palette.bright,
            id,
            palette.soft,
            region,
            palette.bright,
            clients_str,
            palette.soft,
            proofs_str,
            cache_str,
            hedged_str,
            tmo_str,
            palette.soft,
            preflt_hub_str,
            rpc_lat_str,
            tip_str,
        ));
    }

    render_titled_card(&title, palette.accent, &rows, width, palette)
}

fn render_log_card(
    node: &NodeState,
    filter: LogFilter,
    width: usize,
    max_lines: usize,
    palette: ThemePalette,
) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let title = match filter.badge_label() {
        Some(badge) => format!("RECENT LOGS · {badge}"),
        None => "RECENT LOGS".to_owned(),
    };
    let accent = match filter {
        LogFilter::ErrorOnly => palette.danger,
        LogFilter::WarnPlus => palette.warn,
        LogFilter::InfoPlus => palette.accent,
        LogFilter::All => palette.muted,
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
        rows.push(format!("{}{msg}{RESET}", palette.muted));
    } else {
        let start = filtered.len().saturating_sub(max_lines);
        for line in &filtered[start..] {
            rows.push(format_log_line_themed(line, inner, palette));
        }
    }
    render_titled_card(&title, accent, &rows, width, palette)
}

fn render_help_card(multi_node: bool, width: usize, palette: ThemePalette) -> Vec<String> {
    let mut rows = vec![
        format!(
            "{BOLD}{}u{RESET}                  {}Toggle live 35-validator UNL quorum grid{RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}U (Shift+U){RESET}        {}Check for updates / upgrade Challenger to latest main{RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}s{RESET}                  {}Toggle Braille sub-pixel telemetry oscilloscope (Scope){RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}m{RESET}                  {}Toggle Mesh Relay Fleet performance table{RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}g{RESET}                  {}Toggle Node Arcade (Snake / Tetris / Breakout / Invaders){RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}t{RESET}                  {}Cycle color theme (Emerald / Amber CRT / Synthwave / Paper Pro){RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}n{RESET}                  {}Toggle connected peers inspector table{RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}l{RESET}                  {}Toggle full-screen live log view{RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}f / w / e / a{RESET}      {}Filter logs: cycle / WARN+ / ERROR / ALL{RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}o{RESET}                  {}Open web dashboard in default browser{RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}p{RESET}                  {}Pause / resume live telemetry polling{RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}r{RESET}                  {}Force immediate telemetry refresh{RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}Esc{RESET}                {}Back / close active overlay{RESET}",
            palette.bright, palette.soft
        ),
        format!(
            "{BOLD}{}q / Ctrl-C{RESET}         {}Quit TUI cleanly{RESET}",
            palette.bright, palette.soft
        ),
    ];
    if multi_node {
        rows.push(format!(
            "{BOLD}{}1-9 / Tab{RESET}          {}Switch active node in cluster mode{RESET}",
            palette.bright, palette.soft
        ));
    }
    rows.push(format!(
        "{BOLD}{}h / ?{RESET}              {}Toggle this hotkey reference{RESET}",
        palette.bright, palette.soft
    ));
    render_titled_card("KEYBOARD SHORTCUTS", palette.accent, &rows, width, palette)
}

fn render_bottom_bar(
    node: &NodeState,
    multi_node: bool,
    view: &TuiViewState,
    width: usize,
    palette: ThemePalette,
) -> String {
    let unl_label = if view.show_unl { "dash" } else { "unl" };
    let scope_label = if view.show_scope { "dash" } else { "scope" };
    let mesh_label = if view.show_mesh { "dash" } else { "relays" };
    let peers_label = if view.show_peers { "dash" } else { "peers" };
    let log_label = if view.full_logs { "dash" } else { "logs" };
    let pause_label = if view.paused { "resume" } else { "pause" };
    let compact = width < 130;

    let b = palette.bright;
    let m = palette.muted;
    let mut nav = if view.full_logs {
        format!("{BOLD}{b}f{RESET}{m} filter · {RESET}")
    } else {
        String::new()
    };
    let upgrade_hint_compact = match &view.update_status {
        UpdateStatus::Available { remote_sha, .. } => {
            format!(
                "{BOLD}{}U{RESET}{} update {remote_sha} · {RESET}",
                palette.warn, palette.warn
            )
        }
        _ => String::new(),
    };
    let upgrade_hint_wide = match &view.update_status {
        UpdateStatus::Available { remote_sha, .. } => {
            format!(
                "{BOLD}{}U{RESET}{} update {remote_sha} · {RESET}",
                palette.warn, palette.warn
            )
        }
        _ => format!("{BOLD}{b}U{RESET}{m} upgrade · {RESET}"),
    };
    if compact {
        nav.push_str(&format!(
            "{BOLD}{b}u{RESET}{m} {unl_label} · {RESET}{upgrade_hint_compact}{BOLD}{b}s{RESET}{m} {scope_label} · {RESET}{BOLD}{b}m{RESET}{m} {mesh_label} · {RESET}{BOLD}{b}g{RESET}{m} arcade · {RESET}{BOLD}{b}n{RESET}{m} {peers_label} · {RESET}{BOLD}{b}l{RESET}{m} {log_label} · {RESET}{BOLD}{b}t{RESET}{m} theme · {RESET}{BOLD}{b}?{RESET}{m} help · {RESET}{BOLD}{b}q{RESET}{m} quit{RESET}"
        ));
    } else {
        nav.push_str(&format!(
            "{BOLD}{b}u{RESET}{m} {unl_label} · {RESET}{upgrade_hint_wide}{BOLD}{b}s{RESET}{m} {scope_label} · {RESET}{BOLD}{b}m{RESET}{m} {mesh_label} · {RESET}{BOLD}{b}g{RESET}{m} arcade · {RESET}{BOLD}{b}n{RESET}{m} {peers_label} · {RESET}{BOLD}{b}l{RESET}{m} {log_label} · {RESET}{BOLD}{b}t{RESET}{m} theme · {RESET}{BOLD}{b}o{RESET}{m} web · {RESET}{BOLD}{b}p{RESET}{m} {pause_label} · {RESET}{BOLD}{b}r{RESET}{m} refresh · {RESET}{BOLD}{b}?{RESET}{m} help · {RESET}{BOLD}{b}q{RESET}{m} quit{RESET}"
        ));
    }
    if multi_node && !compact {
        nav.push_str(&format!(
            "{m} · {RESET}{BOLD}{b}1-9/Tab{RESET}{m} node{RESET}"
        ));
    }

    let right = if let Some(toast) = &view.toast {
        format!(
            "{}{}{RESET}",
            palette.warn,
            truncate_plain(toast, width / 3)
        )
    } else if view.paused {
        format!("{}PAUSED{RESET}", palette.warn)
    } else if let Some(err) = &node.last_error {
        format!(
            "{}{}{RESET}",
            palette.danger,
            truncate_plain(err, width / 2)
        )
    } else if compact {
        format!("{}{}{RESET}", palette.accent, node.dashboard_url)
    } else {
        format!(
            "{m}Dashboard: {RESET}{}{}{RESET}",
            palette.accent, node.dashboard_url
        )
    };

    let inner = width.saturating_sub(2);
    format!(" {} ", split_bar_with_divider(&nav, &right, inner, palette))
}

fn split_bar_with_divider(left: &str, right: &str, width: usize, palette: ThemePalette) -> String {
    let sep = format!(" {}│{RESET} ", palette.border);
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

fn render_card_plain(rows: &[String], width: usize, border_color: &str) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let mut out = Vec::with_capacity(rows.len() + 2);
    out.push(format!(
        "{border_color}╭{}╮{RESET}",
        "─".repeat(width.saturating_sub(2))
    ));
    for row in rows {
        let content = pad_visible(row, inner);
        out.push(format!(
            "{border_color}│{RESET} {content} {border_color}│{RESET}"
        ));
    }
    out.push(format!(
        "{border_color}╰{}╯{RESET}",
        "─".repeat(width.saturating_sub(2))
    ));
    out
}

fn render_titled_card(
    title: &str,
    accent: &str,
    rows: &[String],
    width: usize,
    palette: ThemePalette,
) -> Vec<String> {
    render_titled_card_with_border(title, accent, palette.border, rows, width)
}

fn render_titled_card_with_border(
    title: &str,
    accent: &str,
    border_color: &str,
    rows: &[String],
    width: usize,
) -> Vec<String> {
    let inner = width.saturating_sub(4);
    let title_vis = title.chars().count();
    // ╭─ TITLE ────╮  -> 1 + 1 + 1 + title + 1 + dashes + 1 = width
    let dashes = width.saturating_sub(title_vis + 5);
    let mut out = Vec::with_capacity(rows.len() + 2);
    out.push(format!(
        "{border_color}╭─{RESET} {BOLD}{accent}{title}{RESET} {border_color}{}╮{RESET}",
        "─".repeat(dashes)
    ));
    for row in rows {
        let content = pad_visible(row, inner);
        out.push(format!(
            "{border_color}│{RESET} {content} {border_color}│{RESET}"
        ));
    }
    out.push(format!(
        "{border_color}╰{}╯{RESET}",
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
    left_border: &str,
    right_border: &str,
) -> Vec<String> {
    // Pad the shorter card by inserting blank interior rows right before its bottom border.
    let target_h = left.len().max(right.len());
    pad_card_height(&mut left, left_w, target_h, left_border);
    pad_card_height(&mut right, right_w, target_h, right_border);

    let spacer = " ".repeat(gap);
    left.into_iter()
        .zip(right)
        .map(|(l, r)| format!("{l}{spacer}{r}"))
        .collect()
}

fn pad_card_height(card: &mut Vec<String>, width: usize, target_h: usize, border_color: &str) {
    if card.len() >= target_h || card.len() < 2 {
        return;
    }
    let bottom = card.pop().expect("card has bottom border");
    let blank = format!(
        "{border_color}│{RESET} {} {border_color}│{RESET}",
        " ".repeat(width.saturating_sub(4))
    );
    while card.len() + 1 < target_h {
        card.push(blank.clone());
    }
    card.push(bottom);
}

fn kv_row(label: &str, value: &str, inner_width: usize, palette: ThemePalette) -> String {
    let left = format!("{}{label}{RESET}", palette.muted);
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
        samples
            .iter()
            .skip(samples.len() - width)
            .copied()
            .collect()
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

fn render_progress_bar(pct: u64, width: usize, color: &str, palette: ThemePalette) -> String {
    let clamped = pct.min(100);
    let filled = ((clamped as usize) * width + 50) / 100;
    let filled = filled.min(width);
    let empty = width.saturating_sub(filled);
    format!(
        "{color}{}{RESET}{}{}{RESET}",
        "━".repeat(filled),
        palette.border,
        "─".repeat(empty)
    )
}

/// Renders a compact single-row Unicode Braille waveform for inline card metrics.
fn render_compact_braille_wave(samples: &VecDeque<u64>, width: usize, color: &str) -> String {
    if width == 0 {
        return String::new();
    }
    if samples.is_empty() {
        return format!("{color}{}{RESET}", "·".repeat(width));
    }
    let slice: VecDeque<u64> = if samples.len() > width * 2 {
        samples
            .iter()
            .skip(samples.len() - width * 2)
            .copied()
            .collect()
    } else {
        samples.clone()
    };
    let mut canvas = BrailleCanvas::new(width, 1);
    canvas.plot_series(&slice);
    canvas
        .render_rows(color)
        .into_iter()
        .next()
        .unwrap_or_default()
}

/// Renders a compact Heartbeat EKG (`──╱╲───╱╲──`) from `heartbeat_history` (`1` = pulse, `0` = flat).
fn render_heartbeat_ekg(history: &VecDeque<u8>, width: usize, palette: ThemePalette) -> String {
    if width < 2 {
        return String::new();
    }
    // Select newest beats from the right that fit in `width` (pulse = 2 cols, flat = 1 col).
    let mut selected: Vec<u8> = Vec::with_capacity(width);
    let mut used = 0usize;
    for &beat in history.iter().rev() {
        let cost = if beat > 0 { 2 } else { 1 };
        if used + cost > width {
            break;
        }
        selected.push(beat);
        used += cost;
    }
    selected.reverse();

    let mut out = String::with_capacity(width * 6);
    let lead = width.saturating_sub(used);
    if lead > 0 {
        let _ = write!(out, "{}{}{RESET}", palette.border, "─".repeat(lead));
    }
    for beat in selected {
        if beat > 0 {
            let _ = write!(out, "{BOLD}{}╱╲{RESET}", palette.primary);
        } else {
            let _ = write!(out, "{}─{RESET}", palette.muted);
        }
    }
    out
}

/// Renders an F1 Pitwall stacked Sector Bar breaking `last_close_ledger_ms` into
/// `Exec` + `Persist` (+ `Bonneville` when `bonneville_ms > 0`).
fn render_sector_bar(
    close_ms: u64,
    persist_ms: u64,
    bonneville_ms: u64,
    inner_width: usize,
    palette: ThemePalette,
) -> String {
    let exec_ms = close_ms.saturating_sub(persist_ms);
    let total = exec_ms
        .saturating_add(persist_ms)
        .saturating_add(bonneville_ms)
        .max(1);

    let bar_w: usize = if inner_width >= 48 { 10 } else { 6 };
    let mut exec_w = ((exec_ms as usize) * bar_w + (total as usize) / 2) / (total as usize);
    let mut pers_w = ((persist_ms as usize) * bar_w + (total as usize) / 2) / (total as usize);
    let mut bonn_w = if bonneville_ms > 0 {
        ((bonneville_ms as usize) * bar_w + (total as usize) / 2) / (total as usize)
    } else {
        0
    };

    if exec_ms > 0 && exec_w == 0 {
        exec_w = 1;
    }
    if persist_ms > 0 && pers_w == 0 {
        pers_w = 1;
    }
    if bonneville_ms > 0 && bonn_w == 0 {
        bonn_w = 1;
    }

    // Clamp total segment width to bar_w
    while exec_w + pers_w + bonn_w > bar_w {
        if exec_w >= pers_w && exec_w >= bonn_w && exec_w > 0 {
            exec_w -= 1;
        } else if pers_w >= bonn_w && pers_w > 0 {
            pers_w -= 1;
        } else if bonn_w > 0 {
            bonn_w -= 1;
        } else {
            break;
        }
    }
    let rem = bar_w.saturating_sub(exec_w + pers_w + bonn_w);

    let mut bar = String::new();
    if exec_w > 0 {
        let _ = write!(bar, "{}{}{RESET}", palette.primary, "━".repeat(exec_w));
    }
    if pers_w > 0 {
        let _ = write!(bar, "{}{}{RESET}", palette.accent, "━".repeat(pers_w));
    }
    if bonn_w > 0 {
        let _ = write!(bar, "{}{}{RESET}", palette.warn, "━".repeat(bonn_w));
    }
    if rem > 0 {
        let _ = write!(bar, "{}{}{RESET}", palette.border, "─".repeat(rem));
    }

    let legend = if inner_width >= 48 {
        if bonneville_ms > 0 {
            format!(
                "{}Exec {exec_ms}ms{RESET} {}·{RESET} {}Pers {persist_ms}ms{RESET} {}·{RESET} {}Bonn {bonneville_ms}ms{RESET}",
                palette.primary, palette.muted, palette.accent, palette.muted, palette.warn
            )
        } else {
            format!(
                "{}Exec {exec_ms}ms{RESET} {}·{RESET} {}Pers {persist_ms}ms{RESET}",
                palette.primary, palette.muted, palette.accent
            )
        }
    } else if bonneville_ms > 0 {
        format!(
            "{}E:{exec_ms}{RESET} {}P:{persist_ms}{RESET} {}B:{bonneville_ms}{RESET}",
            palette.primary, palette.accent, palette.warn
        )
    } else {
        format!(
            "{}E:{exec_ms}ms{RESET} {}P:{persist_ms}ms{RESET}",
            palette.primary, palette.accent
        )
    };

    format!("{bar} {legend}")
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

fn format_commas(n: u64) -> String {
    let s = n.to_string();
    let len = s.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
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

fn format_complete_ledgers(
    raw: &str,
    gaps: u64,
    max_chars: usize,
    palette: ThemePalette,
) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "empty" {
        return format!("{}empty{RESET}", palette.muted);
    }
    if gaps == 0 {
        let compact = truncate_plain(trimmed, max_chars.max(8));
        format!("{}{compact}{RESET}", palette.primary)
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
        format!("{}{compact}{suffix}{RESET}", palette.warn)
    }
}

fn format_rate(rate: f64) -> String {
    if rate >= 10.0 {
        format!("{:.0}", rate)
    } else {
        format!("{:.1}", rate)
    }
}

fn network_badge(snap: &Value, palette: ThemePalette) -> (&'static str, &'static str) {
    let unl_size = json_u64(snap, &["consensus", "unl_size"]);
    let network_id = json_get(snap, &["node", "network_id"]).and_then(Value::as_u64);
    let standalone = json_get(snap, &["node", "standalone"])
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if unl_size >= 20 {
        (palette.primary, "MAINNET")
    } else if network_id == Some(1) {
        (palette.accent, "TESTNET")
    } else if network_id == Some(2) {
        (palette.warn, "DEVNET")
    } else if standalone || unl_size <= 5 {
        (palette.muted, "LOCAL")
    } else if network_id == Some(0) {
        (palette.primary, "MAINNET")
    } else {
        (palette.accent, "CUSTOM")
    }
}

fn render_activity_bar(tick: usize, width: usize, color: &str, palette: ThemePalette) -> String {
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
        "{}{}{RESET}{color}{}{RESET}{}{}{RESET}",
        palette.border,
        "─".repeat(left_empty),
        "━".repeat(pulse_w),
        palette.border,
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
    format_log_line_themed(line, max_width, TuiTheme::PitwallEmerald.palette())
}

fn format_log_line_themed(line: &str, max_width: usize, palette: ThemePalette) -> String {
    let Some(parsed) = parse_tracing_log_line(line) else {
        return format!(
            "{}{}{RESET}",
            palette.soft,
            truncate_plain(line.trim(), max_width)
        );
    };

    let (level_color, msg_color) = match parsed.level {
        "ERROR" => (format!("{BOLD}{}", palette.danger), palette.bright),
        "WARN" => (palette.warn.to_owned(), palette.bright),
        "INFO" => (palette.accent.to_owned(), palette.soft),
        _ => (palette.muted.to_owned(), palette.muted),
    };

    let mut formatted = String::with_capacity(line.len() + 48);
    if let Some(hms) = parsed.timestamp_hms {
        let _ = write!(formatted, "{}{hms}{RESET} ", palette.muted);
    }
    let _ = write!(formatted, "{level_color}{}{RESET}", parsed.level);
    if let Some(module) = parsed.module {
        let short = shorten_log_module(module);
        let _ = write!(formatted, " {}{short}:{RESET}", palette.muted);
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

        let warn_line = "2026-12-02T01:44:22.100000Z  WARN xrpl_consensus::engine: peer stalled";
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

    #[test]
    fn braille_canvas_dot_bit_mapping_and_rendering() {
        // Verify exact Unicode Braille bit mapping for all 8 sub-pixels in a 1x1 cell:
        // col0: (0x01, 0x02, 0x04, 0x40), col1: (0x08, 0x10, 0x20, 0x80)
        let expected_bits: [(usize, usize, u8); 8] = [
            (0, 0, 0x01),
            (0, 1, 0x02),
            (0, 2, 0x04),
            (0, 3, 0x40),
            (1, 0, 0x08),
            (1, 1, 0x10),
            (1, 2, 0x20),
            (1, 3, 0x80),
        ];
        for (px, py, bit) in expected_bits {
            let mut canvas = BrailleCanvas::new(1, 1);
            canvas.set(px, py);
            let rows = canvas.render_rows(EMERALD);
            assert_eq!(rows.len(), 1);
            let expected_char = char::from_u32(0x2800 + u32::from(bit)).unwrap();
            assert_eq!(rows[0], format!("{EMERALD}{expected_char}{RESET}"));
        }

        // All 8 dots set -> U+28FF ('⣿')
        let mut full = BrailleCanvas::new(1, 1);
        for px in 0..2 {
            for py in 0..4 {
                full.set(px, py);
            }
        }
        assert_eq!(full.render_rows(CYAN), vec![format!("{CYAN}⣿{RESET}")]);

        // Series plotting produces exact row/col dimensions and non-empty Braille glyphs
        let mut wave = BrailleCanvas::new(16, 4);
        let series = VecDeque::from([10, 45, 22, 80, 15, 60, 95, 30]);
        wave.plot_series(&series);
        let rows = wave.render_rows(EMERALD);
        assert_eq!(rows.len(), 4);
        for row in &rows {
            assert_eq!(visible_width(row), 16);
        }
        assert!(rows
            .iter()
            .any(|r| r.chars().any(|c| ('\u{2801}'..='\u{28FF}').contains(&c))));
    }

    #[test]
    fn all_four_tui_themes_cycle_and_apply_palettes() {
        assert_eq!(TuiTheme::PitwallEmerald.cycle(), TuiTheme::AmberCrt);
        assert_eq!(TuiTheme::AmberCrt.cycle(), TuiTheme::SynthwaveNeon);
        assert_eq!(TuiTheme::SynthwaveNeon.cycle(), TuiTheme::PaperProMono);
        assert_eq!(TuiTheme::PaperProMono.cycle(), TuiTheme::PitwallEmerald);

        assert_eq!(TuiTheme::AmberCrt.palette().primary, "\x1b[38;5;214m");
        assert_eq!(TuiTheme::AmberCrt.palette().accent, "\x1b[38;5;220m");
        assert_eq!(TuiTheme::SynthwaveNeon.palette().primary, "\x1b[38;5;201m");
        assert_eq!(TuiTheme::SynthwaveNeon.palette().accent, "\x1b[38;5;51m");

        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        node.apply_snapshot(mock_telemetry(), Instant::now());

        for theme in TuiTheme::ALL {
            let pal = theme.palette();
            let view = TuiViewState {
                theme,
                toast: Some(format!("Theme: {}", theme.name())),
                ..TuiViewState::default()
            };
            let frame = render_frame_with_state(&[node.clone()], 0, 120, 32, &view);
            assert!(
                frame.contains(pal.primary),
                "missing primary for {:?}",
                theme
            );
            assert!(frame.contains(pal.border), "missing border for {:?}", theme);
            assert!(
                frame.contains(theme.name()),
                "missing toast for {:?}",
                theme
            );
            for line in frame.lines() {
                assert!(visible_width(line) <= 120);
            }
        }
    }

    #[test]
    fn show_unl_35_validator_grid_renders_cleanly_at_all_widths() {
        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        let mut snap = mock_telemetry();
        snap["consensus"]["unl_size"] = json!(35);
        snap["consensus"]["unl_quorum"] = json!(28);
        snap["consensus"]["lcl_validations_count"] = json!(30);
        snap["consensus"]["disputed_txs_count"] = json!(0);

        let mut trusted = Vec::with_capacity(35);
        let mut proposals = Vec::new();
        for i in 0..35usize {
            let pk = format!("nH9a{:02X}ValidatorKeyDemo{:04}f{i:X}", i, i * 17);
            let nid = format!("{i:040X}");
            let (online, latest_seq, neg_unl) = if i < 30 {
                (true, Some(128u64), false)
            } else if i < 32 {
                // Proposing this round, not yet validated LCL
                proposals.push(json!({
                    "node_id": nid,
                    "public_key": pk,
                    "is_bow_out": false
                }));
                (true, Some(127u64), false)
            } else if i == 32 {
                // Lagging / negative UNL
                (true, Some(120u64), true)
            } else {
                // Idle / offline
                (false, None, false)
            };
            trusted.push(json!({
                "node_id": nid,
                "public_key": pk,
                "online": online,
                "latest_seq": latest_seq,
                "negative_unl": neg_unl
            }));
        }
        snap["consensus"]["trusted_validators"] = Value::Array(trusted);
        snap["consensus"]["proposals"] = Value::Array(proposals);
        node.apply_snapshot(snap, Instant::now());

        let view = TuiViewState {
            show_unl: true,
            ..TuiViewState::default()
        };
        for width in [80usize, 100usize, 120usize, 140usize] {
            let frame = render_frame_with_state(&[node.clone()], 0, width, 32, &view);
            assert!(frame.contains("UNL QUORUM GRID (35 VALIDATORS)"));
            assert!(frame.contains("30 / 28"));
            assert!(frame.contains("33")); // 33 online
            assert!(frame.contains("0")); // 0 disputes
            assert!(frame.contains('●'));
            assert!(frame.contains('◉'));
            assert!(frame.contains('○'));
            assert!(frame.contains('✕'));
            for line in frame.lines() {
                let vis = visible_width(line);
                assert!(
                    vis <= width,
                    "UNL grid exceeded width {width} (got {vis}): {line}"
                );
            }
        }
    }

    #[test]
    fn show_scope_braille_oscilloscope_renders_three_waveforms_within_bounds() {
        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        let t0 = Instant::now();
        for i in 0..15u64 {
            let mut snap = mock_telemetry();
            snap["runtime"]["last_close_ledger_ms"] = json!(8 + (i % 7) * 5);
            snap["overlay"]["message_counters"]["rx_total"] = json!(1_000 + i * 250);
            snap["overlay"]["message_counters"]["tx_total"] = json!(500 + i * 80);
            snap["ledger"]["lcl"]["tx_leaf_count"] = json!(5 + i * 3);
            node.apply_snapshot(snap, t0 + Duration::from_millis(i * 500));
        }

        let view = TuiViewState {
            show_scope: true,
            ..TuiViewState::default()
        };
        for width in [80usize, 100usize, 120usize, 140usize] {
            let frame = render_frame_with_state(&[node.clone()], 0, width, 36, &view);
            assert!(frame.contains("TELEMETRY OSCILLOSCOPE"));
            assert!(frame.contains("1. CLOSE LATENCY (ms)"));
            assert!(frame.contains("2. NETWORK RX RATE (msg/s)"));
            assert!(frame.contains("3. TRANSACTIONS / LEDGER"));
            assert!(frame.contains("PB"));
            assert!(frame.contains("AVG"));
            assert!(frame.contains("PEAK"));
            assert!(
                frame
                    .chars()
                    .any(|c| ('\u{2800}'..='\u{28FF}').contains(&c)),
                "expected Braille glyphs in oscilloscope"
            );
            for line in frame.lines() {
                let vis = visible_width(line);
                assert!(
                    vis <= width,
                    "scope view exceeded width {width} (got {vis}): {line}"
                );
            }
        }
    }

    #[test]
    fn f1_lap_timer_sector_bar_border_pulse_ekg_wide_emblem_and_boot_splash() {
        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        let t0 = Instant::now();

        let mut snap1 = mock_telemetry();
        snap1["ledger"]["validated"]["ledger_seq"] = json!(128);
        snap1["runtime"]["last_close_ledger_ms"] = json!(14);
        snap1["runtime"]["last_store_persist_ms"] = json!(5);
        snap1["nodestore"]["bonneville_last_apply_ms"] = json!(3);
        node.apply_snapshot(snap1, t0);
        assert_eq!(node.best_close_ms, Some(14));
        assert_eq!(node.close_flash_ticks, 0);

        // Advance validated_seq -> triggers close_flash_ticks = 2, PB = 9ms, EKG heartbeat pulse
        let mut snap2 = mock_telemetry();
        snap2["ledger"]["validated"]["ledger_seq"] = json!(129);
        snap2["runtime"]["last_close_ledger_ms"] = json!(9);
        snap2["runtime"]["last_store_persist_ms"] = json!(4);
        snap2["nodestore"]["bonneville_last_apply_ms"] = json!(2);
        node.apply_snapshot(snap2, t0 + Duration::from_secs(1));
        assert_eq!(node.best_close_ms, Some(9));
        assert_eq!(node.close_flash_ticks, 2);
        assert_eq!(node.heartbeat_history.back(), Some(&1));

        let view = TuiViewState::default();
        let pal = view.theme.palette();

        for width in [80usize, 100usize, 120usize, 140usize] {
            let frame = render_frame_with_state(&[node.clone()], 0, width, 34, &view);
            // F1 Lap Timer & Sector Bar
            assert!(frame.contains("Lap Timer"));
            assert!(frame.contains("9ms"));
            assert!(frame.contains("Sector Bar"));
            // Heartbeat EKG spike
            assert!(frame.contains("╱╲"), "expected EKG spike at {width} cols");
            // Border pulse uses primary theme color on LEDGER & CONSENSUS top border
            assert!(
                frame.contains(&format!(
                    "{}╭─{RESET} {BOLD}{}LEDGER & CONSENSUS",
                    pal.primary, pal.accent
                )),
                "expected pulsed primary border on LEDGER & CONSENSUS"
            );

            // Geometric XRP X emblem appears on wide banners (width >= 106)
            if width >= 106 {
                assert!(
                    frame.contains("╲╱"),
                    "expected top X emblem at {width} cols"
                );
            } else {
                assert!(
                    !frame.contains("╲╱"),
                    "did not expect wide X emblem at {width} cols"
                );
            }

            for line in frame.lines() {
                let vis = visible_width(line);
                assert!(
                    vis <= width,
                    "dashboard exceeded width {width} (got {vis}): {line}"
                );
            }

            // Boot splash width bounds
            let splash = render_boot_splash_frame(2, 5, width, 32, pal);
            assert!(splash.contains("C H A L L E N G E R"));
            for line in splash.lines() {
                let vis = visible_width(line);
                assert!(
                    vis <= width,
                    "boot splash exceeded width {width} (got {vis}): {line}"
                );
            }
        }
    }

    #[test]
    fn arcade_theme_mapping_hud_and_unified_hotkeys() {
        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        node.apply_snapshot(mock_telemetry(), Instant::now());

        // Single-node HUD
        let hud = build_arcade_hud(Some(&node), false);
        assert_eq!(hud.label, "CHALLENGER NODE");
        assert_eq!(hud.ledger_seq, Some(128));
        assert_eq!(hud.quorum_text, "5/5 UNL");
        assert_eq!(hud.peers, 4);
        assert_eq!(hud.extra, "lag 0 | 11ms");

        // Multi-node HUD includes node label
        let multi_hud = build_arcade_hud(Some(&node), true);
        assert_eq!(multi_hud.label, "CHALLENGER · node0:5005");

        // Offline node HUD
        let mut offline = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        offline.last_error = Some("connection refused".to_owned());
        let offline_hud = build_arcade_hud(Some(&offline), false);
        assert_eq!(offline_hud.ledger_seq, None);
        assert_eq!(offline_hud.quorum_text, "OFFLINE");
        assert_eq!(offline_hud.peers, 0);
        assert_eq!(offline_hud.extra, "connection refused");

        // Theme mapping preserves all 8 palette slots for every TuiTheme
        let arcade = ArcadeState::with_scores(xrpl_tui_arcade::HighScores::default(), false);
        for theme in TuiTheme::ALL {
            let pal = theme.palette();
            let at = to_arcade_theme(pal);
            assert_eq!(at.primary, pal.primary);
            assert_eq!(at.accent, pal.accent);
            assert_eq!(at.warn, pal.warn);
            assert_eq!(at.danger, pal.danger);
            assert_eq!(at.muted, pal.muted);
            assert_eq!(at.border, pal.border);
            assert_eq!(at.bright, pal.bright);
            assert_eq!(at.soft, pal.soft);

            let frame = arcade.render(&hud, &at, 100, 30);
            assert!(frame.contains("CHALLENGER NODE"));
            assert!(frame.contains("#128"));
            assert!(frame.contains("5/5 UNL"));
            assert!(frame.contains("CHALLENGER PITWALL ARCADE"));
            assert!(frame.contains(at.primary));
        }

        // Unified hotkeys documented in help card and footer bar
        let help_view = TuiViewState {
            show_help: true,
            ..TuiViewState::default()
        };
        let help_frame = render_frame_with_state(&[node.clone()], 0, 120, 32, &help_view);
        assert!(help_frame.contains("Toggle Braille sub-pixel telemetry oscilloscope (Scope)"));
        assert!(help_frame.contains("Toggle Node Arcade"));
        assert!(help_frame.contains("Back / close active overlay"));
        assert!(help_frame.contains("Quit TUI cleanly"));

        let dash_frame = render_frame(&[node], 0, 120, 32);
        let bottom = dash_frame.lines().last().expect("bottom bar");
        assert!(bottom.contains("scope"));
        assert!(bottom.contains("arcade"));

        // Overlay helper clears all active overlays for Esc handling
        let mut view = TuiViewState {
            show_scope: true,
            show_mesh: true,
            show_help: true,
            ..TuiViewState::default()
        };
        assert!(view.has_overlay());
        view.clear_overlays();
        assert!(!view.has_overlay());
    }

    #[test]
    fn parse_mesh_manifest_flag_and_network_json() {
        // CLI flag default & overrides
        let def = TuiArgs::parse_from(Vec::<String>::new()).unwrap();
        assert_eq!(def.mesh_manifest, DEFAULT_MESH_MANIFEST_URL);

        let custom =
            TuiArgs::parse_from(["--mesh-manifest", "https://mesh.example.org/network.json"])
                .unwrap();
        assert_eq!(
            custom.mesh_manifest,
            "https://mesh.example.org/network.json"
        );

        let eq_flag =
            TuiArgs::parse_from(["--mesh-manifest=http://127.0.0.1:8090/network.json"]).unwrap();
        assert_eq!(eq_flag.mesh_manifest, "http://127.0.0.1:8090/network.json");

        assert!(TuiArgs::parse_from(["--mesh-manifest"]).is_err());
        assert!(TuiArgs::parse_from(["--mesh-manifest", "not-a-url"]).is_err());
        assert!(TuiArgs::help_text().contains("--mesh-manifest"));

        // Parse /network.json with both flat fields and nested rpc_telemetry
        let manifest = json!({
            "schema": "challenger-network-v1",
            "nodes": [
                {
                    "id": "eu-relayer",
                    "region": "eu-central",
                    "healthy": true,
                    "peers": 18,
                    "clients": 84,
                    "latest_ledger_seq": 95_432_100,
                    "proofs_served": 1000,
                    "proof_cache_hits": 920,
                    "proof_coalesced": 45,
                    "proof_hedged": 312,
                    "proof_peer_timeouts": 2,
                    "submit_preflight_rejected": 14,
                    "submit_hub_forwarded": 480,
                    "rpc_total": 12_500,
                    "rpc_errors": 7,
                    "p50_ms": 11,
                    "p95_ms": 42,
                    "p99_ms": 88
                },
                {
                    "id": "us-east-relayer",
                    "region": "us-east",
                    "healthy": true,
                    "peers": 15,
                    "clients": 62,
                    "latest_ledger_seq": 95_432_100,
                    "proofs_served": 500,
                    "proof_cache_hits": 445,
                    "proof_coalesced": 18,
                    "proof_hedged": 190,
                    "proof_peer_timeouts": 0,
                    "submit_preflight_rejected": 3,
                    "submit_hub_forwarded": 210,
                    "rpc_telemetry": {
                        "total": 8_200,
                        "errors": 2,
                        "p50_ms": 15,
                        "p95_ms": 54,
                        "p99_ms": 112
                    }
                }
            ]
        })
        .to_string();

        let relays = parse_mesh_manifest(&manifest).expect("valid manifest");
        assert_eq!(relays.len(), 2);

        assert_eq!(relays[0].id, "eu-relayer");
        assert_eq!(relays[0].region, "eu-central");
        assert!(relays[0].healthy);
        assert_eq!(relays[0].peers, 18);
        assert_eq!(relays[0].clients, 84);
        assert_eq!(relays[0].latest_ledger_seq, 95_432_100);
        assert_eq!(relays[0].proofs_served, 1000);
        assert_eq!(relays[0].proof_cache_hits, Some(920));
        assert_eq!(relays[0].cache_hit_pct(), Some(92));
        assert_eq!(relays[0].proof_coalesced, 45);
        assert_eq!(relays[0].proof_hedged, 312);
        assert_eq!(relays[0].proof_peer_timeouts, 2);
        assert_eq!(relays[0].submit_preflight_rejected, 14);
        assert_eq!(relays[0].submit_hub_forwarded, 480);
        assert_eq!(relays[0].rpc_total, 12_500);
        assert_eq!(relays[0].rpc_errors, 7);
        assert_eq!(relays[0].p50_ms, Some(11));
        assert_eq!(relays[0].p95_ms, Some(42));
        assert_eq!(relays[0].p99_ms, Some(88));

        // Nested rpc_telemetry fallback
        assert_eq!(relays[1].id, "us-east-relayer");
        assert_eq!(relays[1].rpc_total, 8_200);
        assert_eq!(relays[1].rpc_errors, 2);
        assert_eq!(relays[1].p50_ms, Some(15));
        assert_eq!(relays[1].p95_ms, Some(54));
        assert_eq!(relays[1].p99_ms, Some(112));
        assert_eq!(relays[1].cache_hit_pct(), Some(89));

        assert!(parse_mesh_manifest("not json").is_err());
        assert!(parse_mesh_manifest("{}").is_err());
    }

    #[test]
    fn render_mesh_relay_fleet_overlay_and_compact_summary_line() {
        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        node.apply_snapshot(mock_telemetry(), Instant::now());

        let sample_relays = vec![
            RelayNodeTelemetry {
                id: "eu-relayer".to_owned(),
                region: "eu-central".to_owned(),
                healthy: true,
                peers: 18,
                clients: 80,
                latest_ledger_seq: 95_432_100,
                proofs_served: 1000,
                proof_cache_hits: Some(920),
                proof_coalesced: 40,
                proof_hedged: 402,
                proof_peer_timeouts: 1,
                submit_preflight_rejected: 12,
                submit_hub_forwarded: 340,
                rpc_total: 10_000,
                rpc_errors: 4,
                p50_ms: Some(12),
                p95_ms: Some(45),
                p99_ms: Some(90),
                ..RelayNodeTelemetry::default()
            },
            RelayNodeTelemetry {
                id: "us-east-relayer".to_owned(),
                region: "us-east".to_owned(),
                healthy: true,
                peers: 16,
                clients: 61,
                latest_ledger_seq: 95_432_100,
                proofs_served: 1000,
                proof_cache_hits: Some(900),
                proof_coalesced: 30,
                proof_hedged: 500,
                proof_peer_timeouts: 0,
                submit_preflight_rejected: 5,
                submit_hub_forwarded: 220,
                rpc_total: 8_000,
                rpc_errors: 1,
                p50_ms: Some(18),
                p95_ms: Some(62),
                p99_ms: Some(110),
                ..RelayNodeTelemetry::default()
            },
            RelayNodeTelemetry {
                id: "us-west-relayer".to_owned(),
                region: "us-west".to_owned(),
                healthy: true,
                peers: 14,
                clients: 45,
                latest_ledger_seq: 95_432_100,
                proofs_served: 500,
                proof_cache_hits: Some(455),
                proof_coalesced: 12,
                proof_hedged: 250,
                proof_peer_timeouts: 0,
                submit_preflight_rejected: 2,
                submit_hub_forwarded: 110,
                rpc_total: 4_500,
                rpc_errors: 0,
                p50_ms: Some(21),
                p95_ms: Some(74),
                p99_ms: Some(130),
                ..RelayNodeTelemetry::default()
            },
            RelayNodeTelemetry {
                id: "apac-relayer".to_owned(),
                region: "ap-south".to_owned(),
                healthy: true,
                peers: 15,
                clients: 35,
                latest_ledger_seq: 95_432_100,
                proofs_served: 500,
                proof_cache_hits: Some(455),
                proof_coalesced: 10,
                proof_hedged: 150,
                proof_peer_timeouts: 3,
                submit_preflight_rejected: 1,
                submit_hub_forwarded: 95,
                rpc_total: 3_200,
                rpc_errors: 2,
                p50_ms: Some(28),
                p95_ms: Some(95),
                p99_ms: Some(180),
                ..RelayNodeTelemetry::default()
            },
            RelayNodeTelemetry {
                id: "gcc-relayer".to_owned(),
                region: "me-central".to_owned(),
                healthy: true,
                peers: 12,
                clients: 20,
                latest_ledger_seq: 95_432_100,
                proofs_served: 0,
                proof_cache_hits: Some(0),
                proof_coalesced: 0,
                proof_hedged: 100,
                proof_peer_timeouts: 0,
                submit_preflight_rejected: 0,
                submit_hub_forwarded: 40,
                rpc_total: 1_000,
                rpc_errors: 0,
                p50_ms: Some(30),
                p95_ms: Some(88),
                p99_ms: Some(140),
                ..RelayNodeTelemetry::default()
            },
            RelayNodeTelemetry {
                id: "community-jp-1".to_owned(),
                region: "ap-east".to_owned(),
                healthy: false,
                peers: 0,
                clients: 0,
                latest_ledger_seq: 0,
                proofs_served: 0,
                proof_cache_hits: Some(0),
                proof_coalesced: 0,
                proof_hedged: 0,
                proof_peer_timeouts: 4,
                submit_preflight_rejected: 0,
                submit_hub_forwarded: 0,
                rpc_total: 0,
                rpc_errors: 0,
                p50_ms: None,
                p95_ms: None,
                p99_ms: None,
                ..RelayNodeTelemetry::default()
            },
        ];

        // 1. Main dashboard without mesh data hides MESH FLEET line, shows `m relays` in bottom bar
        let empty_dash = render_frame(&[node.clone()], 0, 120, 32);
        assert!(!empty_dash.contains("MESH FLEET"));
        assert!(empty_dash.lines().last().unwrap().contains("relays"));

        // 2. Main dashboard with mesh data renders compact 1-line MESH FLEET summary
        let dash_with_mesh_view = TuiViewState {
            mesh_relays: sample_relays.clone(),
            ..TuiViewState::default()
        };
        for width in [80usize, 120usize] {
            let dash = render_frame_with_state(&[node.clone()], 0, width, 34, &dash_with_mesh_view);
            assert!(dash.contains("MESH FLEET"));
            assert!(dash.contains("5/6 relays"));
            assert!(dash.contains("241 clients"));
            assert!(dash.contains("91% cache"));
            assert!(dash.contains("1,402 hedged"));
            for line in dash.lines() {
                let vis = visible_width(line);
                assert!(
                    vis <= width,
                    "dashboard with mesh summary exceeded width {width} (got {vis}): {line}"
                );
            }
        }

        // 3. `m` overlay renders full Mesh Relay Fleet table + summary header bar
        let mesh_view = TuiViewState {
            show_mesh: true,
            mesh_relays: sample_relays,
            ..TuiViewState::default()
        };
        for width in [80usize, 120usize] {
            let frame = render_frame_with_state(&[node.clone()], 0, width, 34, &mesh_view);
            assert!(frame.contains("MESH RELAY FLEET (5/6 LIVE)"));
            assert!(frame.contains("LIVE"));
            assert!(frame.contains("241"));
            assert!(frame.contains("3,000"));
            assert!(frame.contains("91%"));
            assert!(frame.contains("1,402"));
            assert!(frame.contains("RELAY"));
            assert!(frame.contains("REGION"));
            assert!(frame.contains("CLIENTS"));
            assert!(frame.contains("PROOFS"));
            assert!(frame.contains("CACHE%"));
            assert!(frame.contains("HEDGED"));
            assert!(frame.contains("eu-relayer"));
            assert!(frame.contains("us-east-relayer"));
            assert!(frame.contains("us-west-relayer"));
            assert!(frame.contains("apac-relayer"));
            assert!(frame.contains("gcc-relayer"));
            assert!(frame.contains("community-jp-1"));
            assert!(frame.contains("●"));
            assert!(frame.contains("○"));
            if width >= 120 {
                assert!(frame.contains("PREFLT/HUB"));
                assert!(frame.contains("RPC p50/p95"));
                assert!(frame.contains("TIP"));
                assert!(frame.contains("12/340"));
                assert!(frame.contains("12/45ms"));
                assert!(frame.contains("#95432100"));
            }
            for line in frame.lines() {
                let vis = visible_width(line);
                assert!(
                    vis <= width,
                    "mesh overlay exceeded width {width} (got {vis}): {line}"
                );
            }
        }

        // 4. Empty `m` overlay renders awaiting placeholder cleanly
        let empty_mesh_view = TuiViewState {
            show_mesh: true,
            ..TuiViewState::default()
        };
        let empty_mesh = render_frame_with_state(&[node.clone()], 0, 100, 30, &empty_mesh_view);
        assert!(empty_mesh.contains("MESH RELAY FLEET"));
        assert!(empty_mesh.contains("Awaiting Challenger Mesh relay fleet telemetry"));

        // 5. Help card documents `m` hotkey
        let help_view = TuiViewState {
            show_help: true,
            ..TuiViewState::default()
        };
        let help_frame = render_frame_with_state(&[node.clone()], 0, 120, 32, &help_view);
        assert!(help_frame.contains("Toggle Mesh Relay Fleet performance table"));
        assert!(help_frame.contains("Check for updates / upgrade Challenger to latest main"));
    }

    fn strip_for_test(s: &str) -> String {
        let mut out = String::new();
        let mut esc = false;
        for c in s.chars() {
            if esc {
                if c.is_ascii_alphabetic() {
                    esc = false;
                }
            } else if c == '\x1b' {
                esc = true;
            } else {
                out.push(c);
            }
        }
        out
    }

    fn live_mesh_manifest() -> MeshManifest {
        // Shape captured from https://challenger.lukejudges.com/network.json (trimmed to 3 nodes).
        let body = json!({
            "ok": true,
            "schema": "challenger-network-v1",
            "generated_at": 1_797_505_793u64,
            "ttl_secs": 300,
            "nodes": [
                {
                    "id": "eu-relayer", "kind": "relay", "region": "eu-central", "healthy": true,
                    "clients": 74, "latest_ledger_seq": 109_048_650u64, "proofs_served": 74_617,
                    "proof_cache_hits": 7_019, "uptime_secs": 151_016,
                    "rpc_telemetry": { "total": 200_829, "samples": 466, "p50_ms": 4, "p95_ms": 1_775 }
                },
                {
                    "id": "us-east-relayer", "kind": "relay", "region": "us-east", "healthy": true,
                    "clients": 50, "latest_ledger_seq": 109_048_600u64, "proofs_served": 41_593,
                    "proof_cache_hits": 2_442, "uptime_secs": 3_700,
                    "rpc_telemetry": { "total": 2_446, "samples": 5, "p50_ms": 0, "p95_ms": 0 }
                },
                {
                    "id": "comm-4a072b648f", "label": "max-afs1", "kind": "community-relay",
                    "identity_verified": false, "region": "af-south", "healthy": true,
                    "clients": 0, "latest_ledger_seq": 109_048_650u64, "proofs_served": 6_038,
                    "rpc_telemetry": { "total": 6_337, "errors": 0 }
                }
            ]
        })
        .to_string();
        parse_mesh_manifest_full(&body).expect("valid manifest")
    }

    #[test]
    fn mesh_manifest_parses_freshness_identity_and_optional_telemetry() {
        let m = live_mesh_manifest();
        assert_eq!(m.generated_at, Some(1_797_505_793));
        assert_eq!(m.ttl_secs, Some(300));
        assert_eq!(m.relays.len(), 3);

        let core = &m.relays[0];
        assert_eq!(core.kind.as_deref(), Some("relay"));
        assert_eq!(core.label, None);
        assert_eq!(core.identity_verified, None);
        assert_eq!(core.uptime_secs, Some(151_016));
        assert_eq!(core.proof_cache_hits, Some(7_019));
        assert_eq!(core.rpc_samples, Some(466));

        let comm = &m.relays[2];
        assert_eq!(comm.label.as_deref(), Some("max-afs1"));
        assert_eq!(comm.kind.as_deref(), Some("community-relay"));
        assert_eq!(comm.identity_verified, Some(false));
        assert_eq!(comm.uptime_secs, None);
        // Community relays omit proof_cache_hits: stays None instead of defaulting to 0.
        assert_eq!(comm.proof_cache_hits, None);
        assert_eq!(comm.cache_hit_pct(), None);
        assert_eq!(comm.p50_ms, None);
        assert_eq!(comm.rpc_samples, None);

        let bare = parse_mesh_manifest_full(r#"{"nodes": []}"#).unwrap();
        assert_eq!(bare.generated_at, None);
        assert_eq!(bare.ttl_secs, None);
    }

    #[test]
    fn mesh_manifest_age_and_staleness() {
        let m = live_mesh_manifest();
        let mut st = MeshFleetStatus::default();
        assert_eq!(st, MeshFleetStatus::default());
        assert_eq!(mesh_manifest_age_secs(&st, 1_000), None);
        assert_eq!(mesh_staleness(&st, 1_000), None);

        st.record_ok(&m, 1_797_505_800);
        assert_eq!(st.fetched_at, Some(1_797_505_800));
        assert_eq!(mesh_manifest_age_secs(&st, 1_797_505_805), Some(12));
        assert_eq!(mesh_staleness(&st, 1_797_505_805), None);
        // Exactly at TTL is still fresh; past TTL is stale.
        assert_eq!(mesh_staleness(&st, 1_797_505_793 + 300), None);
        assert_eq!(
            mesh_staleness(&st, 1_797_505_793 + 301),
            Some(MeshStaleness::Expired {
                age_secs: 301,
                ttl_secs: 300
            })
        );

        // Failed poll marks stale even when the manifest is young; rows/metadata are kept.
        st.record_err("mesh manifest HTTP 503".to_owned());
        assert_eq!(st.generated_at, Some(1_797_505_793));
        assert_eq!(
            mesh_staleness(&st, 1_797_505_805),
            Some(MeshStaleness::PollFailed(
                "mesh manifest HTTP 503".to_owned()
            ))
        );
        assert_eq!(
            mesh_stale_warning(&mesh_staleness(&st, 1_797_505_805).unwrap(), Some(12), true),
            "⚠ STALE · manifest poll failed: mesh manifest HTTP 503 · showing data 12s old"
        );
        assert_eq!(
            mesh_stale_warning(&mesh_staleness(&st, 1_797_505_805).unwrap(), None, false),
            "⚠ OFFLINE · manifest poll failed: mesh manifest HTTP 503"
        );

        // Recovery clears the error.
        st.record_ok(&m, 1_797_505_810);
        assert_eq!(st.last_error, None);

        // No generated_at: fall back to local fetch time and default TTL.
        let no_meta = MeshManifest::default();
        let mut st2 = MeshFleetStatus::default();
        st2.record_ok(&no_meta, 5_000);
        assert_eq!(mesh_manifest_age_secs(&st2, 5_100), Some(100));
        assert_eq!(mesh_staleness(&st2, 5_300), None);
        assert_eq!(
            mesh_staleness(&st2, 5_301),
            Some(MeshStaleness::Expired {
                age_secs: 301,
                ttl_secs: MESH_DEFAULT_TTL_SECS
            })
        );

        assert_eq!(format_mesh_duration(42), "42s");
        assert_eq!(format_mesh_duration(300), "5m");
        assert_eq!(format_mesh_duration(7_200), "2h");
        assert_eq!(format_mesh_duration(151_016), "1d");
    }

    #[test]
    fn mesh_tip_lag_flag_threshold() {
        let node = Some(109_048_650);
        assert_eq!(mesh_tip_lag(109_048_650, node), None);
        assert_eq!(mesh_tip_lag(109_048_640, node), None); // exactly 10 behind: not flagged
        assert_eq!(mesh_tip_lag(109_048_639, node), Some(11));
        assert_eq!(mesh_tip_lag(109_048_000, node), Some(650));
        assert_eq!(mesh_tip_lag(109_048_700, node), None); // ahead of node
        assert_eq!(mesh_tip_lag(0, node), None); // unknown relay tip
        assert_eq!(mesh_tip_lag(109_048_000, None), None); // unknown node ledger
        assert_eq!(mesh_tip_lag(109_048_000, Some(0)), None);
    }

    #[test]
    fn mesh_telemetry_formatting_distinguishes_missing_zero_and_low_samples() {
        let base = RelayNodeTelemetry {
            proofs_served: 1_000,
            ..RelayNodeTelemetry::default()
        };
        // Missing cache hits -> n/a; reported zero -> 0%.
        let missing = RelayNodeTelemetry {
            proof_cache_hits: None,
            ..base.clone()
        };
        assert_eq!(format_mesh_cache(&missing), "n/a");
        let zero = RelayNodeTelemetry {
            proof_cache_hits: Some(0),
            ..base.clone()
        };
        assert_eq!(format_mesh_cache(&zero), "0%");
        let some = RelayNodeTelemetry {
            proof_cache_hits: Some(900),
            ..base.clone()
        };
        assert_eq!(format_mesh_cache(&some), "90%");
        let no_proofs = RelayNodeTelemetry {
            proofs_served: 0,
            proof_cache_hits: Some(0),
            ..base.clone()
        };
        assert_eq!(format_mesh_cache(&no_proofs), "n/a");

        // Aggregate ignores relays that do not report cache hits.
        assert_eq!(
            mesh_aggregate_cache_pct(&[some.clone(), missing.clone()]),
            Some(90)
        );
        assert_eq!(
            mesh_aggregate_cache_pct(std::slice::from_ref(&missing)),
            None
        );

        // Latency missing -> n/a.
        assert_eq!(format_mesh_rpc_latency(&base), "n/a");
        // 0/0ms with few samples -> low-sample marker.
        let low = RelayNodeTelemetry {
            p50_ms: Some(0),
            p95_ms: Some(0),
            rpc_samples: Some(5),
            ..base.clone()
        };
        assert_eq!(format_mesh_rpc_latency(&low), "low");
        let zero_samples = RelayNodeTelemetry {
            p50_ms: Some(0),
            p95_ms: Some(0),
            rpc_samples: Some(0),
            ..base.clone()
        };
        assert_eq!(format_mesh_rpc_latency(&zero_samples), "low");
        // Enough samples: real values, including a genuine 0 ms.
        let ok = RelayNodeTelemetry {
            p50_ms: Some(0),
            p95_ms: Some(1),
            rpc_samples: Some(512),
            ..base.clone()
        };
        assert_eq!(format_mesh_rpc_latency(&ok), "0/1ms");
        let edge = RelayNodeTelemetry {
            p50_ms: Some(4),
            p95_ms: Some(9),
            rpc_samples: Some(MESH_MIN_RPC_SAMPLES),
            ..base.clone()
        };
        assert_eq!(format_mesh_rpc_latency(&edge), "4/9ms");
        // Samples not published but latency present: show latency.
        let no_samples = RelayNodeTelemetry {
            p50_ms: Some(12),
            p95_ms: Some(45),
            rpc_samples: None,
            ..base.clone()
        };
        assert_eq!(format_mesh_rpc_latency(&no_samples), "12/45ms");
    }

    #[test]
    fn mesh_identity_label_kind_verified_and_uptime_display() {
        let m = live_mesh_manifest();
        let core = &m.relays[0];
        let comm = &m.relays[2];
        assert_eq!(core.display_name(), "eu-relayer");
        assert_eq!(comm.display_name(), "max-afs1");
        let blank_label = RelayNodeTelemetry {
            id: "comm-x".to_owned(),
            label: Some("  ".to_owned()),
            ..Default::default()
        };
        assert_eq!(blank_label.display_name(), "comm-x");

        assert_eq!(format_mesh_identity(core), "core");
        assert_eq!(format_mesh_identity(comm), "comm✗");
        let verified = RelayNodeTelemetry {
            kind: Some("community-relay".to_owned()),
            identity_verified: Some(true),
            ..Default::default()
        };
        assert_eq!(format_mesh_identity(&verified), "comm✓");
        let unknown = RelayNodeTelemetry::default();
        assert_eq!(format_mesh_identity(&unknown), "");
        let other = RelayNodeTelemetry {
            kind: Some("archive".to_owned()),
            ..Default::default()
        };
        assert_eq!(format_mesh_identity(&other), "archive");

        assert_eq!(format_mesh_uptime(core.uptime_secs), "1d");
        assert_eq!(format_mesh_uptime(m.relays[1].uptime_secs), "1h");
        assert_eq!(format_mesh_uptime(comm.uptime_secs), "n/a");
        assert_eq!(format_mesh_uptime(Some(0)), "0s");
    }

    #[test]
    fn mesh_fleet_card_renders_stale_warning_identity_and_tip_lag() {
        let m = live_mesh_manifest();
        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        node.apply_snapshot(mock_telemetry(), Instant::now());
        // Explicit clock so the test does not depend on wall-clock ticks.
        let now = 1_797_505_805;
        let fresh = MeshFleetStatus {
            generated_at: Some(now - 12),
            ttl_secs: m.ttl_secs,
            fetched_at: Some(now),
            last_error: None,
        };

        for width in [100usize, 120, 140] {
            let view = TuiViewState {
                show_mesh: true,
                mesh_relays: m.relays.clone(),
                mesh_status: fresh.clone(),
                ..TuiViewState::default()
            };
            let frame = strip_for_test(
                &render_mesh_fleet_card(
                    &view.mesh_relays,
                    &view.mesh_status,
                    node_validated_seq(&node),
                    now,
                    width,
                    20,
                    view.theme.palette(),
                )
                .join("\n"),
            );
            assert!(frame.contains("AGE 12s"), "{frame}");
            assert!(!frame.contains("STALE"), "{frame}");
            assert!(frame.contains("max-afs1"), "{frame}");
            assert!(!frame.contains("comm-4a072b648f"), "{frame}");
            assert!(frame.contains("comm✗"), "{frame}");
            assert!(frame.contains("core"), "{frame}");
            assert!(frame.contains("n/a"), "{frame}");
            assert!(frame.contains("low"), "{frame}");
            if width == 140 {
                assert!(frame.contains("KIND"), "{frame}");
                assert!(frame.contains("UP"), "{frame}");
                assert!(frame.contains("1d"), "{frame}");
            }
            for line in frame.lines() {
                let vis = visible_width(line);
                assert!(
                    vis <= width,
                    "mesh overlay exceeded width {width} (got {vis}): {line}"
                );
            }

            // Failed poll: rows kept, clearly marked stale with the error.
            let failed = MeshFleetStatus {
                last_error: Some("mesh manifest HTTP 503".to_owned()),
                ..fresh.clone()
            };
            let view = TuiViewState {
                show_mesh: true,
                mesh_relays: m.relays.clone(),
                mesh_status: failed.clone(),
                ..TuiViewState::default()
            };
            let frame = strip_for_test(
                &render_mesh_fleet_card(
                    &view.mesh_relays,
                    &view.mesh_status,
                    node_validated_seq(&node),
                    now,
                    width,
                    20,
                    view.theme.palette(),
                )
                .join("\n"),
            );
            assert!(frame.contains("· STALE"), "{frame}");
            assert!(
                frame.contains("⚠ STALE · manifest poll failed: mesh manifest HTTP 503"),
                "{frame}"
            );
            assert!(frame.contains("eu-relayer"), "{frame}");

            // Expired manifest.
            let expired = MeshFleetStatus {
                generated_at: Some(now - 900),
                ..fresh.clone()
            };
            let view = TuiViewState {
                show_mesh: true,
                mesh_relays: m.relays.clone(),
                mesh_status: expired,
                ..TuiViewState::default()
            };
            let frame = strip_for_test(
                &render_mesh_fleet_card(
                    &view.mesh_relays,
                    &view.mesh_status,
                    node_validated_seq(&node),
                    now,
                    width,
                    20,
                    view.theme.palette(),
                )
                .join("\n"),
            );
            assert!(
                frame.contains("⚠ STALE · manifest 15m old exceeds ttl 300s"),
                "{frame}"
            );

            let _ = failed;
        }

        // Never fetched and poll failing: offline placeholder instead of "Awaiting...".
        let view = TuiViewState {
            show_mesh: true,
            mesh_status: MeshFleetStatus {
                last_error: Some("connection refused".to_owned()),
                ..MeshFleetStatus::default()
            },
            ..TuiViewState::default()
        };
        let frame = strip_for_test(
            &render_mesh_fleet_card(
                &view.mesh_relays,
                &view.mesh_status,
                node_validated_seq(&node),
                now,
                120,
                20,
                view.theme.palette(),
            )
            .join("\n"),
        );
        assert!(
            frame.contains("⚠ OFFLINE · manifest poll failed: connection refused"),
            "{frame}"
        );

        // Tip lag: node validated far ahead of relay tips flags every relay.
        let mut relays = m.relays.clone();
        relays[1].latest_ledger_seq = 109_048_000;
        let card = strip_for_test(
            &render_mesh_fleet_card(
                &relays,
                &fresh,
                Some(109_048_650),
                now,
                160,
                20,
                TuiTheme::default().palette(),
            )
            .join("\n"),
        );
        assert!(
            card.contains("⚠ 1 relay trails node validated ledger by >10 ledgers"),
            "{card}"
        );
        // Lagging relay keeps its absolute tip and gets the ▼ marker.
        assert!(card.contains("109048000▼"), "{card}");
        assert_eq!(card.matches('▼').count(), 1, "{card}");
        assert!(!card.contains("▼-"), "{card}");

        // Plural grammar.
        relays[2].latest_ledger_seq = 109_048_000;
        let card = strip_for_test(
            &render_mesh_fleet_card(
                &relays,
                &fresh,
                Some(109_048_650),
                now,
                160,
                20,
                TuiTheme::default().palette(),
            )
            .join("\n"),
        );
        assert!(
            card.contains("⚠ 2 relays trail node validated ledger by >10 ledgers"),
            "{card}"
        );
        assert_eq!(card.matches('▼').count(), 2, "{card}");
    }

    #[test]
    fn mesh_directory_strings_are_sanitized_and_capped() {
        let long = "x".repeat(100);
        let body = json!({
            "generated_at": 1_797_505_793_000u64,
            "nodes": [
                { "id": "comm-a\nb", "region": "us\teast", "label": "line1\nline2\ttab", "kind": "community-relay" },
                { "id": "comm-esc", "region": "eu", "label": "\u{1b}[31mred\u{1b}[0m", "kind": "comm\u{9b}unity" },
                { "id": "comm-long", "region": "eu", "label": long, "kind": "community-relay" },
                { "id": "\u{7}", "region": "\n", "label": "\n\t" }
            ]
        })
        .to_string();
        let m = parse_mesh_manifest_full(&body).unwrap();
        // Millisecond generated_at is normalized to seconds.
        assert_eq!(m.generated_at, Some(1_797_505_793));
        assert_eq!(m.relays[0].label.as_deref(), Some("line1line2tab"));
        assert_eq!(m.relays[0].id, "comm-ab");
        assert_eq!(m.relays[0].region, "useast");
        assert_eq!(m.relays[1].label.as_deref(), Some("[31mred[0m"));
        assert_eq!(m.relays[1].kind.as_deref(), Some("community"));
        let capped = m.relays[2].label.as_deref().unwrap();
        assert_eq!(capped.chars().count(), MESH_TEXT_MAX_CHARS);
        assert!(capped.ends_with('…'));
        // Control-only strings fall back to defaults / id.
        assert_eq!(m.relays[3].id, "-");
        assert_eq!(m.relays[3].region, "-");
        assert_eq!(m.relays[3].label, None);
        for relay in &m.relays {
            for text in [
                Some(&relay.id),
                Some(&relay.region),
                relay.label.as_ref(),
                relay.kind.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                assert!(!text.chars().any(char::is_control), "{text:?}");
            }
        }
        assert_eq!(normalize_mesh_timestamp(1_797_505_793), 1_797_505_793);
    }

    #[test]
    fn mesh_age_falls_back_to_fetch_time_on_clock_skew() {
        let mut st = MeshFleetStatus::default();
        let future = MeshManifest {
            generated_at: Some(10_000),
            ttl_secs: Some(300),
            ..MeshManifest::default()
        };
        st.record_ok(&future, 9_000);
        // generated_at is ahead of the local clock: use time since local fetch.
        assert_eq!(mesh_manifest_age_secs(&st, 9_050), Some(50));
        assert_eq!(mesh_staleness(&st, 9_050), None);
        assert_eq!(
            mesh_staleness(&st, 9_301),
            Some(MeshStaleness::Expired {
                age_secs: 301,
                ttl_secs: 300
            })
        );
    }

    #[test]
    fn mesh_duplicate_labels_get_short_id_suffix() {
        let mk = |id: &str, label: Option<&str>| RelayNodeTelemetry {
            id: id.to_owned(),
            label: label.map(ToOwned::to_owned),
            ..RelayNodeTelemetry::default()
        };
        let relays = vec![
            mk("eu-relayer", None),
            mk("comm-af21c1cd3b", Some("Alaska2")),
            mk("comm-ef9a075ddc", Some("Alaska2")),
            mk("comm-01ff0c9e3c", Some("Alaska")),
        ];
        assert_eq!(
            mesh_display_names(&relays),
            vec!["eu-relayer", "Alaska2·cd3b", "Alaska2·5ddc", "Alaska"]
        );
        let card = strip_for_test(
            &render_mesh_fleet_card(
                &relays,
                &MeshFleetStatus::default(),
                None,
                0,
                160,
                20,
                TuiTheme::default().palette(),
            )
            .join("\n"),
        );
        assert!(card.contains("Alaska2·cd3b"), "{card}");
        assert!(card.contains("Alaska2·5ddc"), "{card}");
        // Truncated names keep the disambiguating suffix.
        assert_eq!(truncate_mesh_name("Alaska2·cd3b", 9), "Ala…·cd3b");
        assert_eq!(truncate_mesh_name("Alaska2·cd3b", 12), "Alaska2·cd3b");
        assert_eq!(truncate_mesh_name("us-east-relayer", 8), "us-east…");
        for width in [80usize, 120] {
            let narrow = strip_for_test(
                &render_mesh_fleet_card(
                    &relays,
                    &MeshFleetStatus::default(),
                    None,
                    0,
                    width,
                    20,
                    TuiTheme::default().palette(),
                )
                .join("\n"),
            );
            assert!(narrow.contains("·cd3b"), "w={width}\n{narrow}");
            assert!(narrow.contains("·5ddc"), "w={width}\n{narrow}");
        }
    }

    #[test]
    fn mesh_long_kind_does_not_shift_folded_columns() {
        let mk = |id: &str, kind: &str| RelayNodeTelemetry {
            id: id.to_owned(),
            kind: Some(kind.to_owned()),
            region: "us-east".to_owned(),
            healthy: true,
            latest_ledger_seq: 109_048_650,
            ..RelayNodeTelemetry::default()
        };
        let normal = vec![mk("comm-aaaa1111", "community-relay")];
        let long = vec![mk("comm-aaaa1111", "community-relay-with-a-very-long-kind")];
        for width in [80usize, 100, 120] {
            let render = |relays: &[RelayNodeTelemetry]| {
                strip_for_test(
                    &render_mesh_fleet_card(
                        relays,
                        &MeshFleetStatus::default(),
                        None,
                        0,
                        width,
                        20,
                        TuiTheme::default().palette(),
                    )
                    .join("\n"),
                )
            };
            let a = render(&normal);
            let b = render(&long);
            let row = |card: &str| {
                card.lines()
                    .find(|l| l.contains("us-east"))
                    .unwrap()
                    .to_owned()
            };
            let (ra, rb) = (row(&a), row(&b));
            // REGION column starts at the same visible offset in both renders.
            let off = |r: &str| visible_width(&r[..r.find("us-east").unwrap()]);
            assert_eq!(off(&ra), off(&rb), "w={width}\n{ra}\n{rb}");
            assert_eq!(visible_width(&ra), visible_width(&rb), "w={width}");
            assert!(rb.contains("comm-aaaa1111") || rb.contains("comm-"), "{rb}");
        }
    }

    #[test]
    fn mesh_fleet_card_keeps_age_visible_at_width_80() {
        let m = live_mesh_manifest();
        let now = 1_797_505_805;
        let fresh = MeshFleetStatus {
            generated_at: Some(now - 12),
            ttl_secs: Some(300),
            fetched_at: Some(now),
            last_error: None,
        };
        let card = strip_for_test(
            &render_mesh_fleet_card(
                &m.relays,
                &fresh,
                None,
                now,
                80,
                20,
                TuiTheme::default().palette(),
            )
            .join("\n"),
        );
        assert!(card.contains("AGE 12s"), "{card}");
        for line in card.lines() {
            assert!(visible_width(line) <= 80, "{line}");
        }
    }

    #[test]
    fn mesh_poll_errors_are_sanitized_and_capped() {
        let mut st = MeshFleetStatus::default();
        st.record_err(
            "\u{1b}[31mHTTP 502\u{1b}[0m\n\r\u{061C}\u{200E}\u{200F}\u{202E}\u{2066}spoof"
                .to_owned(),
        );
        let saved = st.last_error.as_deref().unwrap();
        for forbidden in [
            '\u{1b}', '\n', '\r', '\u{061C}', '\u{200E}', '\u{200F}', '\u{202E}', '\u{2066}',
        ] {
            assert!(!saved.contains(forbidden), "{saved:?}");
        }
        assert!(saved.contains("HTTP 502"), "{saved}");

        // Direct construction with control chars is also sanitized by mesh_staleness.
        let raw_st = MeshFleetStatus {
            last_error: Some("bad\x1b[2Jstatus\n".to_owned()),
            ..MeshFleetStatus::default()
        };
        let Some(MeshStaleness::PollFailed(clean)) = mesh_staleness(&raw_st, 1_000) else {
            panic!("expected PollFailed");
        };
        assert!(
            !clean.contains('\x1b') && !clean.contains('\n'),
            "{clean:?}"
        );

        // Overlong error strings are capped.
        st.record_err("e".repeat(MESH_ERROR_MAX_CHARS + 50));
        assert_eq!(
            st.last_error.as_deref().unwrap().chars().count(),
            MESH_ERROR_MAX_CHARS
        );
    }

    #[test]
    fn mesh_repeated_future_manifest_still_expires_after_ttl() {
        let mut st = MeshFleetStatus::default();
        let future = MeshManifest {
            generated_at: Some(11_000),
            ttl_secs: Some(300),
            ..MeshManifest::default()
        };
        st.record_ok(&future, 10_000);
        // Repeatedly polling the same future-dated manifest must not reset fetched_at.
        st.record_ok(&future, 10_200);
        assert_eq!(st.fetched_at, Some(10_000));
        st.record_ok(&future, 10_301);
        assert_eq!(
            mesh_staleness(&st, 10_301),
            Some(MeshStaleness::Expired {
                age_secs: 301,
                ttl_secs: 300,
            })
        );
        // Even once local clock crosses generated_at (11_000), the same manifest stays expired.
        st.record_ok(&future, 11_000);
        assert_eq!(
            mesh_staleness(&st, 11_000),
            Some(MeshStaleness::Expired {
                age_secs: 1_000,
                ttl_secs: 300,
            })
        );
        // A genuinely newer manifest resets freshness.
        let newer = MeshManifest {
            generated_at: Some(11_005),
            ttl_secs: Some(300),
            ..MeshManifest::default()
        };
        st.record_ok(&newer, 11_010);
        assert_eq!(mesh_manifest_age_secs(&st, 11_010), Some(5));
        assert_eq!(mesh_staleness(&st, 11_010), None);
    }

    #[test]
    fn mesh_manifest_caps_relay_count_and_handles_u64_max_cache() {
        let nodes: Vec<Value> = (0..(MAX_MESH_MANIFEST_RELAYS + 10))
            .map(|i| json!({ "id": format!("r-{i}"), "region": "eu" }))
            .collect();
        let body = json!({ "nodes": nodes }).to_string();
        let parsed = parse_mesh_manifest_full(&body).unwrap();
        assert_eq!(parsed.relays.len(), MAX_MESH_MANIFEST_RELAYS);

        let maxed = RelayNodeTelemetry {
            proofs_served: u64::MAX,
            proof_cache_hits: Some(u64::MAX),
            ..RelayNodeTelemetry::default()
        };
        assert_eq!(maxed.cache_hit_pct(), Some(100));
        assert_eq!(mesh_aggregate_cache_pct(&[maxed.clone(), maxed]), Some(100));
    }

    #[test]
    fn mesh_compact_summary_shows_stale_and_offline() {
        let m = live_mesh_manifest();
        let now = 1_797_505_805;
        let stale_st = MeshFleetStatus {
            generated_at: Some(now - 900),
            ttl_secs: Some(300),
            fetched_at: Some(now),
            last_error: None,
        };
        let line = strip_for_test(&render_mesh_fleet_summary_line(
            &m.relays,
            &stale_st,
            now,
            120,
            TuiTheme::default().palette(),
        ));
        assert!(line.contains("STALE"), "{line}");

        let offline_st = MeshFleetStatus {
            last_error: Some("connection refused".to_owned()),
            ..MeshFleetStatus::default()
        };
        let offline = strip_for_test(&render_mesh_fleet_summary_line(
            &[],
            &offline_st,
            now,
            120,
            TuiTheme::default().palette(),
        ));
        assert!(offline.contains("OFFLINE"), "{offline}");
    }

    #[test]
    fn tui_update_checker_parses_sha_and_renders_banner_badge() {
        assert_eq!(
            parse_github_sha_response("f4569ba1234567890abcdef1234567890abcdef1\n"),
            Some("f4569ba".to_owned())
        );
        assert_eq!(parse_github_sha_response("not-a-sha"), None);
        assert_eq!(parse_github_sha_response("12345"), None);

        assert_eq!(
            evaluate_update_status("abc1234", "f4569ba"),
            UpdateStatus::Available {
                local_sha: "abc1234".to_owned(),
                remote_sha: "f4569ba".to_owned(),
            }
        );
        assert_eq!(
            evaluate_update_status("f4569ba", "F4569BA"),
            UpdateStatus::UpToDate {
                sha: "f4569ba".to_owned(),
            }
        );
        assert_eq!(
            evaluate_update_status("unknown", "f4569ba"),
            UpdateStatus::UpToDate {
                sha: "f4569ba".to_owned(),
            }
        );

        let args = TuiArgs::parse_from(["--upgrade-cmd", "git pull && cargo build"]).unwrap();
        assert_eq!(args.upgrade_cmd.as_deref(), Some("git pull && cargo build"));
        assert!(TuiArgs::parse_from(["--upgrade-cmd="]).is_err());

        let mut node = NodeState::new(0, "http://127.0.0.1:5005".to_owned(), None);
        node.apply_snapshot(mock_telemetry(), Instant::now());
        let view = TuiViewState {
            update_status: UpdateStatus::Available {
                local_sha: "abc1234".to_owned(),
                remote_sha: "f4569ba".to_owned(),
            },
            ..TuiViewState::default()
        };
        let frame = render_frame_with_state(&[node], 0, 140, 32, &view);
        assert!(frame.contains("⬆ f4569ba [U]"));
        assert!(frame.contains("update f4569ba"));
    }
}
