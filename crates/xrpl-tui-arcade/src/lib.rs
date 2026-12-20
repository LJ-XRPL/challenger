//! Zero-dependency, pure-Rust 24-bit ANSI truecolor TUI mini-game library
//! for Challenger XRPL nodes (`xrpl-validator` and `xrpl-light-client`).
//!
//! Includes four XRPL-themed arcade classics rendered strictly with 1-column-width
//! ASCII and Unicode box/block symbols:
//! 1. **Chain Runner** ([`snake`]) — Snake
//! 2. **Mempool Drop** ([`tetris`]) — Tetris
//! 3. **Quorum Breaker** ([`breakout`]) — Breakout
//! 4. **Sybil Invaders** ([`invaders`]) — Space Invaders

pub mod breakout;
pub mod invaders;
pub mod snake;
pub mod tetris;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub use breakout::BreakoutGame;
pub use invaders::InvadersGame;
pub use snake::SnakeGame;
pub use tetris::TetrisGame;

// ---------------------------------------------------------------------------
// ANSI Constants & Helpers
// ---------------------------------------------------------------------------

pub(crate) const RESET: &str = "\x1b[0m";
pub(crate) const BOLD: &str = "\x1b[1m";
pub(crate) const DIM: &str = "\x1b[2m";

const EMERALD: &str = "\x1b[38;2;34;197;94m"; // #22c55e
const CYAN: &str = "\x1b[38;2;56;189;248m"; // #38bdf8
const AMBER: &str = "\x1b[38;2;245;158;11m"; // #f59e0b
const RED: &str = "\x1b[38;2;239;68;68m"; // #ef4444
const SLATE: &str = "\x1b[38;2;100;116;139m"; // #64748b
const BORDER: &str = "\x1b[38;2;51;65;85m"; // #334155
const WHITE: &str = "\x1b[38;2;248;250;252m"; // #f8fafc
const SOFT: &str = "\x1b[38;2;203;213;225m"; // #cbd5e1

/// Computes the visible terminal column width of a string containing ANSI CSI
/// escape sequences (assuming all printable characters are 1-column wide).
pub(crate) fn visible_len(s: &str) -> usize {
    let mut len = 0usize;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(next) = chars.next() {
                if next == '[' {
                    for esc_c in chars.by_ref() {
                        if ('@'..='~').contains(&esc_c) {
                            break;
                        }
                    }
                }
            }
        } else {
            len += 1;
        }
    }
    len
}

/// Formats a `u64` with comma thousands separators (e.g. `95,123,456`).
pub(crate) fn format_commas(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

/// Truncates a plain (non-ANSI) string to at most `max_chars` characters,
/// adding `…` if truncated.
pub(crate) fn truncate_plain(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Centers a plain text string within `width` columns.
pub(crate) fn center_plain(s: &str, width: usize) -> String {
    let len = s.chars().count();
    if len >= width {
        return s.chars().take(width).collect();
    }
    let left = (width - len) / 2;
    let right = width - len - left;
    format!("{}{}{}", " ".repeat(left), s, " ".repeat(right))
}

// ---------------------------------------------------------------------------
// Zero-dependency xorshift64 PRNG
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct Rng {
    state: u64,
}

impl Rng {
    pub(crate) fn from_time() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        // Mix address entropy so rapid constructions get distinct seeds.
        let stack_addr = (&nanos as *const u64) as u64;
        Self::with_seed(nanos ^ stack_addr.rotate_left(17) ^ 0xA076_1D64_78BD_642F)
    }

    pub(crate) fn with_seed(seed: u64) -> Self {
        let s = if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        };
        Self { state: s }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    pub(crate) fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }
}

// ---------------------------------------------------------------------------
// Public Theme & Node HUD Types
// ---------------------------------------------------------------------------

/// 24-bit ANSI truecolor palette passed into the Arcade renderer.
///
/// Mirrors the Pitwall `ThemePalette` in `xrpl-validator` and `xrpl-light-client`
/// so live theme switching applies seamlessly inside the Arcade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArcadeTheme {
    /// Primary healthy / highlight color (default: emerald).
    pub primary: &'static str,
    /// Secondary accent color (default: cyan).
    pub accent: &'static str,
    /// Warning / bonus color (default: amber).
    pub warn: &'static str,
    /// Danger / game-over color (default: red).
    pub danger: &'static str,
    /// Muted label / metadata color (default: slate).
    pub muted: &'static str,
    /// Box border / divider color.
    pub border: &'static str,
    /// High-contrast foreground text.
    pub bright: &'static str,
    /// Secondary readable foreground text.
    pub soft: &'static str,
}

impl Default for ArcadeTheme {
    /// Default **Pitwall Emerald** 24-bit ANSI truecolor palette.
    fn default() -> Self {
        Self {
            primary: EMERALD,
            accent: CYAN,
            warn: AMBER,
            danger: RED,
            muted: SLATE,
            border: BORDER,
            bright: WHITE,
            soft: SOFT,
        }
    }
}

/// Compact 1-line live node telemetry pinned at the top of the Arcade screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeHud {
    /// Node title (e.g. `"CHALLENGER NODE"` or `"CHALLENGER LIGHT"`).
    pub label: String,
    /// Current validated ledger sequence, if known.
    pub ledger_seq: Option<u64>,
    /// Quorum / consensus summary (e.g. `"35/35 UNL"` or `"VALIDATING"`).
    pub quorum_text: String,
    /// Connected peer count.
    pub peers: usize,
    /// Extra compact status (e.g. `"lag 0 | 24ms"` or `"rank #12"`).
    pub extra: String,
}

impl Default for NodeHud {
    fn default() -> Self {
        Self {
            label: "CHALLENGER NODE".to_string(),
            ledger_seq: None,
            quorum_text: "SYNCING".to_string(),
            peers: 0,
            extra: String::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Input Keys & Parser
// ---------------------------------------------------------------------------

/// Normalized key events understood by the Arcade menu and all four games.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcadeKey {
    Up,
    Down,
    Left,
    Right,
    /// Primary action (`Space`, `Enter`).
    Action,
    /// Direct game selector (`1`..=`4`).
    Digit(u8),
    /// Restart current game (`r`).
    Restart,
    /// Pause / resume current game (`p`).
    Pause,
    /// Return to menu (or exit Arcade when already in menu) (`Esc`, `q`, `g`).
    Back,
}

/// Parses raw terminal input bytes into an [`ArcadeKey`].
///
/// Supports ASCII navigation (`w/a/s/d`, `h/j/k/l`), Space/Enter, digits `1`-`4`,
/// `r`, `p`, `q`, `g`, bare `Esc` (`\x1b`), and ANSI arrow escape sequences
/// (`\x1b[A`..`\x1b[D` and SS3 `\x1bOA`..`\x1bOD`).
#[must_use]
pub fn parse_key(bytes: &[u8]) -> Option<ArcadeKey> {
    if bytes.is_empty() {
        return None;
    }

    // ANSI escape sequences (CSI \x1b[X and SS3 \x1bOX)
    if bytes[0] == 0x1b {
        if bytes.len() == 1 {
            return Some(ArcadeKey::Back);
        }
        if bytes.len() >= 3 && (bytes[1] == b'[' || bytes[1] == b'O') {
            return match bytes[2] {
                b'A' => Some(ArcadeKey::Up),
                b'B' => Some(ArcadeKey::Down),
                b'C' => Some(ArcadeKey::Right),
                b'D' => Some(ArcadeKey::Left),
                _ => None,
            };
        }
        return None;
    }

    match bytes[0] {
        b'w' | b'W' | b'k' | b'K' => Some(ArcadeKey::Up),
        b's' | b'S' | b'j' | b'J' => Some(ArcadeKey::Down),
        b'a' | b'A' | b'h' | b'H' => Some(ArcadeKey::Left),
        b'd' | b'D' | b'l' | b'L' => Some(ArcadeKey::Right),
        b' ' | b'\r' | b'\n' => Some(ArcadeKey::Action),
        b'1' => Some(ArcadeKey::Digit(1)),
        b'2' => Some(ArcadeKey::Digit(2)),
        b'3' => Some(ArcadeKey::Digit(3)),
        b'4' => Some(ArcadeKey::Digit(4)),
        b'r' | b'R' => Some(ArcadeKey::Restart),
        b'p' | b'P' => Some(ArcadeKey::Pause),
        b'q' | b'Q' | b'g' | b'G' => Some(ArcadeKey::Back),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// High Scores Persistence (zero-dependency JSON)
// ---------------------------------------------------------------------------

/// Persisted personal-best scores for all four Arcade games.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HighScores {
    pub snake: u32,
    pub tetris: u32,
    pub breakout: u32,
    pub invaders: u32,
}

impl HighScores {
    /// Returns the default persistence path (`$HOME/.challenger/arcade_scores.json`).
    #[must_use]
    pub fn default_path() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        if home.is_empty() {
            return None;
        }
        Some(
            PathBuf::from(home)
                .join(".challenger")
                .join("arcade_scores.json"),
        )
    }

    /// Loads high scores from `$HOME/.challenger/arcade_scores.json`.
    /// Silently falls back to all-zero defaults if missing, unreadable, or invalid.
    #[must_use]
    pub fn load() -> Self {
        Self::default_path()
            .map(|p| Self::load_from(&p))
            .unwrap_or_default()
    }

    /// Loads high scores from a specific path, falling back to defaults on any error.
    #[must_use]
    pub fn load_from(path: &Path) -> Self {
        match fs::read_to_string(path) {
            Ok(contents) => Self::from_json(&contents),
            Err(_) => Self::default(),
        }
    }

    /// Saves high scores to `$HOME/.challenger/arcade_scores.json`.
    /// Silently ignores I/O errors so gameplay is never interrupted.
    pub fn save(&self) {
        if let Some(path) = Self::default_path() {
            let _ = self.save_to(&path);
        }
    }

    /// Saves high scores to a specific path, creating parent directories if needed.
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, self.to_json())
    }

    /// Serializes high scores to a clean JSON object.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\n  \"snake\": {},\n  \"tetris\": {},\n  \"breakout\": {},\n  \"invaders\": {}\n}}\n",
            self.snake, self.tetris, self.breakout, self.invaders
        )
    }

    /// Parses high scores from a JSON string. Missing or malformed fields default to `0`.
    #[must_use]
    pub fn from_json(input: &str) -> Self {
        Self {
            snake: extract_json_u32(input, "snake").unwrap_or(0),
            tetris: extract_json_u32(input, "tetris").unwrap_or(0),
            breakout: extract_json_u32(input, "breakout").unwrap_or(0),
            invaders: extract_json_u32(input, "invaders").unwrap_or(0),
        }
    }
}

fn extract_json_u32(input: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{key}\"");
    let pos = input.find(&needle)?;
    let rest = &input[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let digits: String = after_colon
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

// ---------------------------------------------------------------------------
// Active Game & Arcade State Machine
// ---------------------------------------------------------------------------

/// The currently running mini-game.
#[derive(Debug, Clone)]
pub enum ActiveGame {
    Snake(SnakeGame),
    Tetris(TetrisGame),
    Breakout(BreakoutGame),
    Invaders(InvadersGame),
}

impl ActiveGame {
    /// Returns the active game's current score.
    #[must_use]
    pub fn score(&self) -> u32 {
        match self {
            Self::Snake(g) => g.score(),
            Self::Tetris(g) => g.score(),
            Self::Breakout(g) => g.score(),
            Self::Invaders(g) => g.score(),
        }
    }

    /// Returns the menu index (`0..=3`) for this game.
    #[must_use]
    pub fn menu_index(&self) -> usize {
        match self {
            Self::Snake(_) => 0,
            Self::Tetris(_) => 1,
            Self::Breakout(_) => 2,
            Self::Invaders(_) => 3,
        }
    }
}

/// Top-level Arcade screen: either the game launcher menu or an active game.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum ArcadeScreen {
    Menu,
    Playing(ActiveGame),
}

/// Full interactive state for the Challenger TUI Arcade.
#[derive(Debug, Clone)]
pub struct ArcadeState {
    screen: ArcadeScreen,
    selected: usize,
    high_scores: HighScores,
    persist_scores: bool,
}

impl Default for ArcadeState {
    fn default() -> Self {
        Self::new()
    }
}

impl ArcadeState {
    /// Creates a new Arcade state at the launcher menu and loads persisted high scores.
    #[must_use]
    pub fn new() -> Self {
        Self {
            screen: ArcadeScreen::Menu,
            selected: 0,
            high_scores: HighScores::load(),
            persist_scores: true,
        }
    }

    /// Creates an Arcade state with provided high scores and optional disk persistence
    /// (useful for deterministic testing).
    #[must_use]
    pub fn with_scores(high_scores: HighScores, persist_scores: bool) -> Self {
        Self {
            screen: ArcadeScreen::Menu,
            selected: 0,
            high_scores,
            persist_scores,
        }
    }

    /// Returns `true` when the Arcade is currently showing the launcher menu.
    #[must_use]
    pub fn is_in_menu(&self) -> bool {
        matches!(self.screen, ArcadeScreen::Menu)
    }

    /// Returns the current screen.
    #[must_use]
    pub fn screen(&self) -> &ArcadeScreen {
        &self.screen
    }

    /// Returns the current personal-best high scores.
    #[must_use]
    pub fn high_scores(&self) -> &HighScores {
        &self.high_scores
    }

    /// Launches a game by 0-based index (`0` = Snake, `1` = Tetris, `2` = Breakout, `3` = Invaders).
    pub fn launch(&mut self, index: usize) {
        let idx = index % 4;
        self.selected = idx;
        let game = match idx {
            0 => ActiveGame::Snake(SnakeGame::new()),
            1 => ActiveGame::Tetris(TetrisGame::new()),
            2 => ActiveGame::Breakout(BreakoutGame::new()),
            _ => ActiveGame::Invaders(InvadersGame::new()),
        };
        self.screen = ArcadeScreen::Playing(game);
    }

    /// Handles an [`ArcadeKey`] input.
    ///
    /// Returns `true` when the user requests to **exit the Arcade completely**
    /// back to the node dashboard (pressing `Back` from the Menu).
    /// Pressing `Back` while playing a game returns to the Menu and returns `false`.
    pub fn handle_key(&mut self, key: ArcadeKey) -> bool {
        match &mut self.screen {
            ArcadeScreen::Menu => match key {
                ArcadeKey::Up | ArcadeKey::Left => {
                    self.selected = (self.selected + 3) % 4;
                    false
                }
                ArcadeKey::Down | ArcadeKey::Right => {
                    self.selected = (self.selected + 1) % 4;
                    false
                }
                ArcadeKey::Action => {
                    self.launch(self.selected);
                    false
                }
                ArcadeKey::Digit(d) if (1..=4).contains(&d) => {
                    self.launch((d - 1) as usize);
                    false
                }
                ArcadeKey::Back => true,
                _ => false,
            },
            ArcadeScreen::Playing(game) => {
                if key == ArcadeKey::Back {
                    let idx = game.menu_index();
                    self.sync_high_score();
                    self.selected = idx;
                    self.screen = ArcadeScreen::Menu;
                    return false;
                }
                match game {
                    ActiveGame::Snake(g) => g.handle_key(key),
                    ActiveGame::Tetris(g) => g.handle_key(key),
                    ActiveGame::Breakout(g) => g.handle_key(key),
                    ActiveGame::Invaders(g) => g.handle_key(key),
                }
                self.sync_high_score();
                false
            }
        }
    }

    /// Advances the active game according to its own cadence and automatically
    /// updates and saves high scores when beaten.
    pub fn tick(&mut self, now: Instant) {
        if let ArcadeScreen::Playing(game) = &mut self.screen {
            match game {
                ActiveGame::Snake(g) => g.tick(now),
                ActiveGame::Tetris(g) => g.tick(now),
                ActiveGame::Breakout(g) => g.tick(now),
                ActiveGame::Invaders(g) => g.tick(now),
            }
            self.sync_high_score();
        }
    }

    fn sync_high_score(&mut self) {
        let updated = match &self.screen {
            ArcadeScreen::Playing(ActiveGame::Snake(g)) if g.score() > self.high_scores.snake => {
                self.high_scores.snake = g.score();
                true
            }
            ArcadeScreen::Playing(ActiveGame::Tetris(g)) if g.score() > self.high_scores.tetris => {
                self.high_scores.tetris = g.score();
                true
            }
            ArcadeScreen::Playing(ActiveGame::Breakout(g))
                if g.score() > self.high_scores.breakout =>
            {
                self.high_scores.breakout = g.score();
                true
            }
            ArcadeScreen::Playing(ActiveGame::Invaders(g))
                if g.score() > self.high_scores.invaders =>
            {
                self.high_scores.invaders = g.score();
                true
            }
            _ => false,
        };
        if updated && self.persist_scores {
            self.high_scores.save();
        }
    }

    /// Renders a complete 24-bit ANSI truecolor frame for a terminal of `(cols, rows)`.
    #[must_use]
    pub fn render(&self, hud: &NodeHud, theme: &ArcadeTheme, cols: usize, rows: usize) -> String {
        let cols = cols.max(40);
        let rows = rows.max(12);

        let hud_line = render_hud_line(hud, theme, cols);
        let (body_lines, footer_line) = match &self.screen {
            ArcadeScreen::Menu => (
                render_menu_lines(self.selected, &self.high_scores, theme),
                format!(
                    "{}[Up/Down]{} Select  {}[Enter/1-4]{} Play  {}[Esc/q/g]{} Return to Node Dashboard{}",
                    theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, RESET
                ),
            ),
            ArcadeScreen::Playing(game) => {
                let lines = match game {
                    ActiveGame::Snake(g) => g.render_lines(self.high_scores.snake, theme),
                    ActiveGame::Tetris(g) => g.render_lines(self.high_scores.tetris, theme),
                    ActiveGame::Breakout(g) => g.render_lines(self.high_scores.breakout, theme),
                    ActiveGame::Invaders(g) => g.render_lines(self.high_scores.invaders, theme),
                };
                let footer = match game {
                    ActiveGame::Snake(_) => format!(
                        "{}[Arrows/WASD]{} Steer  {}[p]{} Pause  {}[r]{} Restart  {}[Esc/q]{} Arcade Menu{}",
                        theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, RESET
                    ),
                    ActiveGame::Tetris(_) => format!(
                        "{}[Left/Right]{} Move  {}[Up/w]{} Rotate  {}[Down]{} Soft  {}[Space]{} Drop  {}[p]{} Pause  {}[r]{} Restart  {}[Esc]{} Menu{}",
                        theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, RESET
                    ),
                    ActiveGame::Breakout(_) => format!(
                        "{}[Left/Right/A/D]{} Paddle  {}[p]{} Pause  {}[r]{} Restart  {}[Esc/q]{} Arcade Menu{}",
                        theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, RESET
                    ),
                    ActiveGame::Invaders(_) => format!(
                        "{}[Left/Right]{} Move  {}[Space/Up]{} Fire  {}[p]{} Pause  {}[r]{} Restart  {}[Esc/q]{} Arcade Menu{}",
                        theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, theme.accent, theme.muted, RESET
                    ),
                };
                (lines, footer)
            }
        };

        // Determine horizontal centering based on widest body line.
        let body_width = body_lines.iter().map(|l| visible_len(l)).max().unwrap_or(0);
        let left_pad = cols.saturating_sub(body_width) / 2;
        let pad_str = " ".repeat(left_pad);

        // Compute vertical layout: HUD (1) + top_pad + body + bottom_pad + footer (1)
        let reserved = 2 + body_lines.len();
        let top_pad = if rows > reserved {
            ((rows - reserved) / 2).min(4)
        } else {
            0
        };

        let mut out = String::with_capacity(cols * rows * 2);
        // Move cursor to home (1,1)
        out.push_str("\x1b[H");
        // Line 1: Pinned Node HUD
        let _ = write!(out, "{hud_line}\x1b[K\r\n");

        let mut lines_written = 1usize;

        for _ in 0..top_pad {
            if lines_written + 1 >= rows {
                break;
            }
            out.push_str("\x1b[K\r\n");
            lines_written += 1;
        }

        for line in &body_lines {
            if lines_written + 1 >= rows {
                break;
            }
            let _ = write!(out, "{pad_str}{line}{RESET}\x1b[K\r\n");
            lines_written += 1;
        }

        // Fill gap before footer if terminal has extra height (keep compact at bottom)
        if lines_written + 2 <= rows {
            out.push_str("\x1b[K\r\n");
            lines_written += 1;
        }

        let footer_vis = visible_len(&footer_line);
        let footer_pad = " ".repeat(cols.saturating_sub(footer_vis) / 2);
        if lines_written < rows {
            let _ = write!(out, "{footer_pad}{footer_line}{RESET}\x1b[K");
        }

        // Clear any leftover lines below our frame
        out.push_str("\x1b[J");
        out
    }
}

fn render_hud_line(hud: &NodeHud, theme: &ArcadeTheme, cols: usize) -> String {
    let ledger_str = match hud.ledger_seq {
        Some(seq) => format!("#{}", format_commas(seq)),
        None => "#---".to_string(),
    };

    let mut plain_parts = vec![
        format!("● {}", hud.label),
        ledger_str.clone(),
        hud.quorum_text.clone(),
        format!("{} peers", hud.peers),
    ];
    if !hud.extra.is_empty() {
        plain_parts.push(hud.extra.clone());
    }
    let plain_full = plain_parts.join(" │ ");

    if plain_full.chars().count() + 4 > cols {
        let truncated = truncate_plain(&plain_full, cols.saturating_sub(2));
        return format!("{}{BOLD} {truncated}{RESET}", theme.primary);
    }

    let mut line = format!(
        " {}{BOLD}● {}{} {}│{} {}{}{} {}│{} {}{}{} {}│{} {}{} peers{}",
        theme.primary,
        hud.label,
        RESET,
        theme.border,
        RESET,
        theme.bright,
        ledger_str,
        RESET,
        theme.border,
        RESET,
        theme.accent,
        hud.quorum_text,
        RESET,
        theme.border,
        RESET,
        theme.soft,
        hud.peers,
        RESET,
    );
    if !hud.extra.is_empty() {
        let _ = write!(
            line,
            " {}│{} {}{}{}",
            theme.border, RESET, theme.muted, hud.extra, RESET
        );
    }
    line
}

fn render_menu_lines(selected: usize, scores: &HighScores, theme: &ArcadeTheme) -> Vec<String> {
    const INNER: usize = 62;
    let mut lines = Vec::with_capacity(20);

    let top_border = format!("{}┌{}┐{}", theme.border, "─".repeat(INNER), RESET);
    let mid_border = format!("{}├{}┤{}", theme.border, "─".repeat(INNER), RESET);
    let bot_border = format!("{}└{}┘{}", theme.border, "─".repeat(INNER), RESET);
    let empty_row = format!(
        "{}│{}{}│{}",
        theme.border,
        " ".repeat(INNER),
        theme.border,
        RESET
    );

    lines.push(top_border);
    lines.push(format!(
        "{}│{}{BOLD}{}{}{}│{}",
        theme.border,
        theme.primary,
        center_plain("CHALLENGER PITWALL ARCADE", INNER),
        RESET,
        theme.border,
        RESET
    ));
    lines.push(format!(
        "{}│{}{}{}{}│{}",
        theme.border,
        theme.muted,
        center_plain(
            "Pure-Rust Truecolor Mini-Games While Your Node Validates",
            INNER
        ),
        RESET,
        theme.border,
        RESET
    ));
    lines.push(mid_border.clone());
    lines.push(empty_row.clone());

    let entries: [(&str, &str, &str, u32); 4] = [
        (
            "1",
            "CHAIN RUNNER",
            "Snake — collect ◆ txs & ★ UNL bonuses",
            scores.snake,
        ),
        (
            "2",
            "MEMPOOL DROP",
            "Tetris — stack & clear XRPL blocks",
            scores.tetris,
        ),
        (
            "3",
            "QUORUM BREAKER",
            "Breakout — shatter unverified rows",
            scores.breakout,
        ),
        (
            "4",
            "SYBIL INVADERS",
            "Space Invaders — defend quorum shields",
            scores.invaders,
        ),
    ];

    for (idx, (num, title, desc, best)) in entries.iter().enumerate() {
        let is_sel = idx == selected;
        let pointer = if is_sel { "▸" } else { " " };
        let title_col = if is_sel { theme.primary } else { theme.bright };
        let num_col = if is_sel { theme.warn } else { theme.accent };
        let best_str = format!("BEST {:>6}", best);
        // Layout inside INNER (62):
        // "  ▸ [1] CHAIN RUNNER                              BEST      0  "
        let left_plain = format!("  {pointer} [{num}] {title}");
        let right_plain = format!("{best_str}  ");
        let gap = INNER.saturating_sub(left_plain.chars().count() + right_plain.chars().count());

        lines.push(format!(
            "{}│{}  {}{} {}{}[{}]{} {}{BOLD}{}{}{}{}{}{}{}│{}",
            theme.border,
            RESET,
            theme.primary,
            pointer,
            RESET,
            num_col,
            num,
            RESET,
            title_col,
            title,
            RESET,
            " ".repeat(gap),
            theme.warn,
            right_plain,
            RESET,
            theme.border,
            RESET,
        ));

        let desc_line = format!("        {desc}");
        let desc_pad = INNER.saturating_sub(desc_line.chars().count());
        let desc_col = if is_sel { theme.soft } else { theme.muted };
        lines.push(format!(
            "{}│{}{}{}{}│{}",
            theme.border,
            desc_col,
            desc_line,
            " ".repeat(desc_pad),
            theme.border,
            RESET,
        ));

        if idx < 3 {
            lines.push(empty_row.clone());
        }
    }

    lines.push(empty_row);
    lines.push(mid_border);
    lines.push(format!(
        "{}│{}{}{}{}│{}",
        theme.border,
        theme.muted,
        center_plain(
            "High scores saved to ~/.challenger/arcade_scores.json",
            INNER
        ),
        RESET,
        theme.border,
        RESET
    ));
    lines.push(bot_border);

    lines
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn parse_key_ascii_and_arrows() {
        assert_eq!(parse_key(b"\x1b[A"), Some(ArcadeKey::Up));
        assert_eq!(parse_key(b"\x1b[B"), Some(ArcadeKey::Down));
        assert_eq!(parse_key(b"\x1b[C"), Some(ArcadeKey::Right));
        assert_eq!(parse_key(b"\x1b[D"), Some(ArcadeKey::Left));
        assert_eq!(parse_key(b"\x1bOA"), Some(ArcadeKey::Up));
        assert_eq!(parse_key(b"\x1bOB"), Some(ArcadeKey::Down));
        assert_eq!(parse_key(b"\x1bOC"), Some(ArcadeKey::Right));
        assert_eq!(parse_key(b"\x1bOD"), Some(ArcadeKey::Left));
        assert_eq!(parse_key(b"\x1b"), Some(ArcadeKey::Back));

        assert_eq!(parse_key(b"w"), Some(ArcadeKey::Up));
        assert_eq!(parse_key(b"k"), Some(ArcadeKey::Up));
        assert_eq!(parse_key(b"s"), Some(ArcadeKey::Down));
        assert_eq!(parse_key(b"j"), Some(ArcadeKey::Down));
        assert_eq!(parse_key(b"a"), Some(ArcadeKey::Left));
        assert_eq!(parse_key(b"h"), Some(ArcadeKey::Left));
        assert_eq!(parse_key(b"d"), Some(ArcadeKey::Right));
        assert_eq!(parse_key(b"l"), Some(ArcadeKey::Right));

        assert_eq!(parse_key(b" "), Some(ArcadeKey::Action));
        assert_eq!(parse_key(b"\r"), Some(ArcadeKey::Action));
        assert_eq!(parse_key(b"\n"), Some(ArcadeKey::Action));
        assert_eq!(parse_key(b"1"), Some(ArcadeKey::Digit(1)));
        assert_eq!(parse_key(b"2"), Some(ArcadeKey::Digit(2)));
        assert_eq!(parse_key(b"3"), Some(ArcadeKey::Digit(3)));
        assert_eq!(parse_key(b"4"), Some(ArcadeKey::Digit(4)));
        assert_eq!(parse_key(b"r"), Some(ArcadeKey::Restart));
        assert_eq!(parse_key(b"p"), Some(ArcadeKey::Pause));
        assert_eq!(parse_key(b"q"), Some(ArcadeKey::Back));
        assert_eq!(parse_key(b"g"), Some(ArcadeKey::Back));
        assert_eq!(parse_key(b""), None);
        assert_eq!(parse_key(b"z"), None);
    }

    #[test]
    fn high_scores_json_roundtrip_and_fallback() {
        let scores = HighScores {
            snake: 420,
            tetris: 1337,
            breakout: 890,
            invaders: 2500,
        };
        let json = scores.to_json();
        let parsed = HighScores::from_json(&json);
        assert_eq!(parsed, scores);

        // Partial / corrupted JSON falls back cleanly without panicking.
        let partial = HighScores::from_json("{ \"tetris\": 900, \"bad\": \"nope\" }");
        assert_eq!(partial.tetris, 900);
        assert_eq!(partial.snake, 0);
        assert_eq!(partial.breakout, 0);
        assert_eq!(partial.invaders, 0);

        let empty = HighScores::from_json("not valid json at all");
        assert_eq!(empty, HighScores::default());

        // Disk save/load roundtrip in temp dir
        let tmp = std::env::temp_dir().join(format!(
            "xrpl_arcade_scores_test_{}.json",
            std::process::id()
        ));
        scores.save_to(&tmp).expect("save_to should succeed");
        let loaded = HighScores::load_from(&tmp);
        assert_eq!(loaded, scores);
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn arcade_state_navigation_and_exit() {
        let mut state = ArcadeState::with_scores(HighScores::default(), false);
        assert!(state.is_in_menu());

        // Navigate down twice -> index 2 (Breakout), launch via Action
        assert!(!state.handle_key(ArcadeKey::Down));
        assert!(!state.handle_key(ArcadeKey::Down));
        assert!(!state.handle_key(ArcadeKey::Action));
        assert!(!state.is_in_menu());
        assert!(matches!(
            state.screen(),
            ArcadeScreen::Playing(ActiveGame::Breakout(_))
        ));

        // Back while playing returns to Menu (returns false)
        assert!(!state.handle_key(ArcadeKey::Back));
        assert!(state.is_in_menu());

        // Digit(4) launches Invaders directly
        assert!(!state.handle_key(ArcadeKey::Digit(4)));
        assert!(matches!(
            state.screen(),
            ArcadeScreen::Playing(ActiveGame::Invaders(_))
        ));

        // Back -> Menu, then Back again -> exits Arcade (returns true)
        assert!(!state.handle_key(ArcadeKey::Back));
        assert!(state.is_in_menu());
        assert!(state.handle_key(ArcadeKey::Back));
    }

    #[test]
    fn render_smoke_all_screens() {
        let mut state = ArcadeState::with_scores(
            HighScores {
                snake: 120,
                tetris: 600,
                breakout: 340,
                invaders: 980,
            },
            false,
        );
        let hud = NodeHud {
            label: "CHALLENGER NODE".to_string(),
            ledger_seq: Some(95_123_456),
            quorum_text: "35/35 UNL".to_string(),
            peers: 42,
            extra: "lag 0 | 24ms".to_string(),
        };
        let theme = ArcadeTheme::default();

        // Render menu
        let menu_frame = state.render(&hud, &theme, 80, 24);
        assert!(menu_frame.starts_with("\x1b[H"));
        assert!(menu_frame.contains("CHALLENGER NODE"));
        assert!(menu_frame.contains("95,123,456"));
        assert!(menu_frame.contains("CHAIN RUNNER"));
        assert!(menu_frame.contains("SYBIL INVADERS"));

        // Render each game at 80x24 and 120x40 after ticking
        let t0 = Instant::now();
        for idx in 0..4 {
            state.launch(idx);
            state.tick(t0);
            state.tick(t0 + Duration::from_millis(600));
            let frame80 = state.render(&hud, &theme, 80, 24);
            let frame120 = state.render(&hud, &theme, 120, 40);
            assert!(frame80.starts_with("\x1b[H"));
            assert!(frame80.ends_with("\x1b[J"));
            assert!(frame120.contains("CHALLENGER NODE"));
        }
    }

    #[test]
    fn visible_len_strips_ansi() {
        let s = format!("{}hello{} {}world{}", EMERALD, RESET, CYAN, RESET);
        assert_eq!(visible_len(&s), 11);
    }
}
