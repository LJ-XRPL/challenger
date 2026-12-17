//! **Mempool Drop** — XRPL-themed Tetris mini-game.
//!
//! Classic 10×18 well rendered 2 characters wide per cell (`██`) with distinct
//! 24-bit ANSI truecolor per tetromino, ghost piece preview (`░░`), clockwise
//! rotation with wall kicks, hard drop, next-piece sidebar, and classic
//! 100 / 300 / 500 / 800 × level line-clear scoring.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use crate::{center_plain, ArcadeKey, ArcadeTheme, Rng, BOLD, DIM, RESET};

/// Well width in cells (each cell renders as 2 terminal columns).
pub const WELL_W: usize = 10;
/// Well height in cells.
pub const WELL_H: usize = 18;

// Distinct 24-bit ANSI truecolor per tetromino
const COL_I: &str = "\x1b[38;2;56;189;248m"; // cyan   (Stream)
const COL_O: &str = "\x1b[38;2;250;204;21m"; // yellow (Block)
const COL_T: &str = "\x1b[38;2;192;132;252m"; // purple (Ledger)
const COL_S: &str = "\x1b[38;2;34;197;94m"; // emerald (Shard)
const COL_Z: &str = "\x1b[38;2;239;68;68m"; // red    (Fork)
const COL_J: &str = "\x1b[38;2;96;165;250m"; // blue   (Relay)
const COL_L: &str = "\x1b[38;2;251;146;60m"; // orange (Vault)

/// The seven standard XRPL-themed tetrominoes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PieceKind {
    I,
    O,
    T,
    S,
    Z,
    J,
    L,
}

impl PieceKind {
    const ALL: [Self; 7] = [
        Self::I,
        Self::O,
        Self::T,
        Self::S,
        Self::Z,
        Self::J,
        Self::L,
    ];

    /// Truecolor ANSI escape for this piece.
    #[must_use]
    pub const fn color(self) -> &'static str {
        match self {
            Self::I => COL_I,
            Self::O => COL_O,
            Self::T => COL_T,
            Self::S => COL_S,
            Self::Z => COL_Z,
            Self::J => COL_J,
            Self::L => COL_L,
        }
    }

    /// XRPL-themed display name shown in the sidebar.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::I => "I-STREAM",
            Self::O => "O-BLOCK",
            Self::T => "T-LEDGER",
            Self::S => "S-SHARD",
            Self::Z => "Z-FORK",
            Self::J => "J-RELAY",
            Self::L => "L-VAULT",
        }
    }

    /// Returns the 4 `(x, y)` cell offsets for rotation `rot % 4`.
    #[must_use]
    pub const fn cells(self, rot: u8) -> [(i32, i32); 4] {
        match (self, rot % 4) {
            // I
            (Self::I, 0) => [(0, 1), (1, 1), (2, 1), (3, 1)],
            (Self::I, 1) => [(2, 0), (2, 1), (2, 2), (2, 3)],
            (Self::I, 2) => [(0, 2), (1, 2), (2, 2), (3, 2)],
            (Self::I, _) => [(1, 0), (1, 1), (1, 2), (1, 3)],
            // O
            (Self::O, _) => [(1, 0), (2, 0), (1, 1), (2, 1)],
            // T
            (Self::T, 0) => [(1, 0), (0, 1), (1, 1), (2, 1)],
            (Self::T, 1) => [(1, 0), (1, 1), (2, 1), (1, 2)],
            (Self::T, 2) => [(0, 1), (1, 1), (2, 1), (1, 2)],
            (Self::T, _) => [(1, 0), (0, 1), (1, 1), (1, 2)],
            // S
            (Self::S, 0) => [(1, 0), (2, 0), (0, 1), (1, 1)],
            (Self::S, 1) => [(1, 0), (1, 1), (2, 1), (2, 2)],
            (Self::S, 2) => [(1, 1), (2, 1), (0, 2), (1, 2)],
            (Self::S, _) => [(0, 0), (0, 1), (1, 1), (1, 2)],
            // Z
            (Self::Z, 0) => [(0, 0), (1, 0), (1, 1), (2, 1)],
            (Self::Z, 1) => [(2, 0), (1, 1), (2, 1), (1, 2)],
            (Self::Z, 2) => [(0, 1), (1, 1), (1, 2), (2, 2)],
            (Self::Z, _) => [(1, 0), (0, 1), (1, 1), (0, 2)],
            // J
            (Self::J, 0) => [(0, 0), (0, 1), (1, 1), (2, 1)],
            (Self::J, 1) => [(1, 0), (2, 0), (1, 1), (1, 2)],
            (Self::J, 2) => [(0, 1), (1, 1), (2, 1), (2, 2)],
            (Self::J, _) => [(1, 0), (1, 1), (0, 2), (1, 2)],
            // L
            (Self::L, 0) => [(2, 0), (0, 1), (1, 1), (2, 1)],
            (Self::L, 1) => [(1, 0), (1, 1), (1, 2), (2, 2)],
            (Self::L, 2) => [(0, 1), (1, 1), (2, 1), (0, 2)],
            (Self::L, _) => [(0, 0), (1, 0), (1, 1), (1, 2)],
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ActivePiece {
    kind: PieceKind,
    rot: u8,
    x: i32,
    y: i32,
}

impl ActivePiece {
    fn new(kind: PieceKind) -> Self {
        Self {
            kind,
            rot: 0,
            x: 3,
            y: 0,
        }
    }

    fn world_cells(self) -> [(i32, i32); 4] {
        let mut out = [(0, 0); 4];
        for (i, (cx, cy)) in self.kind.cells(self.rot).into_iter().enumerate() {
            out[i] = (self.x + cx, self.y + cy);
        }
        out
    }
}

/// Active state for **Mempool Drop** (Tetris).
#[derive(Debug, Clone)]
pub struct TetrisGame {
    board: [[Option<PieceKind>; WELL_W]; WELL_H],
    active: ActivePiece,
    next: PieceKind,
    bag: Vec<PieceKind>,
    score: u32,
    lines: u32,
    level: u32,
    paused: bool,
    game_over: bool,
    rng: Rng,
    last_tick: Option<Instant>,
}

impl Default for TetrisGame {
    fn default() -> Self {
        Self::new()
    }
}

impl TetrisGame {
    /// Creates a fresh Mempool Drop game.
    #[must_use]
    pub fn new() -> Self {
        Self::with_seed_internal(Rng::from_time())
    }

    /// Creates a deterministic Mempool Drop game with a fixed PRNG seed (for tests).
    #[must_use]
    pub fn with_seed(seed: u64) -> Self {
        Self::with_seed_internal(Rng::with_seed(seed))
    }

    fn with_seed_internal(rng: Rng) -> Self {
        let mut game = Self {
            board: [[None; WELL_W]; WELL_H],
            active: ActivePiece::new(PieceKind::T),
            next: PieceKind::I,
            bag: Vec::new(),
            score: 0,
            lines: 0,
            level: 1,
            paused: false,
            game_over: false,
            rng,
            last_tick: None,
        };
        game.reset_board();
        game
    }

    fn reset_board(&mut self) {
        self.board = [[None; WELL_W]; WELL_H];
        self.bag.clear();
        self.score = 0;
        self.lines = 0;
        self.level = 1;
        self.paused = false;
        self.game_over = false;
        self.last_tick = None;
        let first = self.draw_piece();
        self.next = self.draw_piece();
        self.active = ActivePiece::new(first);
    }

    fn draw_piece(&mut self) -> PieceKind {
        if self.bag.is_empty() {
            self.bag = PieceKind::ALL.to_vec();
            // Fisher-Yates shuffle
            for i in (1..self.bag.len()).rev() {
                let j = self.rng.gen_range(i + 1);
                self.bag.swap(i, j);
            }
        }
        self.bag.pop().unwrap_or(PieceKind::T)
    }

    /// Current score.
    #[must_use]
    pub fn score(&self) -> u32 {
        self.score
    }

    /// Total cleared lines.
    #[must_use]
    pub fn lines(&self) -> u32 {
        self.lines
    }

    /// Current speed level (starts at 1).
    #[must_use]
    pub fn level(&self) -> u32 {
        self.level
    }

    /// Returns `true` if the game has ended.
    #[must_use]
    pub fn is_game_over(&self) -> bool {
        self.game_over
    }

    /// Returns `true` if paused.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// Gravity drop interval for the current level (480ms down to 80ms).
    #[must_use]
    pub fn drop_interval(&self) -> Duration {
        let reduction = u64::from(self.level.saturating_sub(1)) * 45;
        Duration::from_millis(480u64.saturating_sub(reduction).max(80))
    }

    /// Handles an [`ArcadeKey`] input.
    pub fn handle_key(&mut self, key: ArcadeKey) {
        match key {
            ArcadeKey::Restart => {
                self.reset_board();
                return;
            }
            ArcadeKey::Pause => {
                if !self.game_over {
                    self.paused = !self.paused;
                }
                return;
            }
            _ => {}
        }

        if self.paused || self.game_over {
            return;
        }

        match key {
            ArcadeKey::Left => {
                self.try_move(-1, 0);
            }
            ArcadeKey::Right => {
                self.try_move(1, 0);
            }
            ArcadeKey::Down => {
                if self.try_move(0, 1) {
                    self.score = self.score.saturating_add(1);
                } else {
                    self.lock_and_spawn();
                }
            }
            ArcadeKey::Up => {
                self.try_rotate_cw();
            }
            ArcadeKey::Action => {
                self.hard_drop();
            }
            _ => {}
        }
    }

    /// Advances gravity if enough time has elapsed.
    pub fn tick(&mut self, now: Instant) {
        if self.paused || self.game_over {
            self.last_tick = Some(now);
            return;
        }
        match self.last_tick {
            None => {
                self.last_tick = Some(now);
            }
            Some(prev) => {
                if now.saturating_duration_since(prev) >= self.drop_interval() {
                    self.last_tick = Some(now);
                    self.step_gravity();
                }
            }
        }
    }

    /// Drops the active piece by one row, locking and spawning if blocked.
    pub fn step_gravity(&mut self) {
        if self.paused || self.game_over {
            return;
        }
        if !self.try_move(0, 1) {
            self.lock_and_spawn();
        }
    }

    fn fits(&self, piece: ActivePiece) -> bool {
        for (x, y) in piece.world_cells() {
            if x < 0 || x >= WELL_W as i32 || y >= WELL_H as i32 {
                return false;
            }
            if y >= 0 && self.board[y as usize][x as usize].is_some() {
                return false;
            }
        }
        true
    }

    fn try_move(&mut self, dx: i32, dy: i32) -> bool {
        let mut candidate = self.active;
        candidate.x += dx;
        candidate.y += dy;
        if self.fits(candidate) {
            self.active = candidate;
            true
        } else {
            false
        }
    }

    /// Attempts clockwise rotation using wall-kick offsets.
    pub fn try_rotate_cw(&mut self) -> bool {
        let mut candidate = self.active;
        candidate.rot = (candidate.rot + 1) % 4;

        // Standard horizontal wall kicks plus a single upward floor kick.
        const KICKS: [(i32, i32); 6] = [(0, 0), (-1, 0), (1, 0), (-2, 0), (2, 0), (0, -1)];
        for (kx, ky) in KICKS {
            let mut kicked = candidate;
            kicked.x += kx;
            kicked.y += ky;
            if self.fits(kicked) {
                self.active = kicked;
                return true;
            }
        }
        false
    }

    /// Drops the active piece straight down to its ghost position and locks it.
    pub fn hard_drop(&mut self) {
        let mut dropped = 0u32;
        while self.try_move(0, 1) {
            dropped += 1;
        }
        self.score = self.score.saturating_add(dropped * 2);
        self.lock_and_spawn();
    }

    fn ghost_piece(&self) -> ActivePiece {
        let mut ghost = self.active;
        while self.fits(ActivePiece {
            y: ghost.y + 1,
            ..ghost
        }) {
            ghost.y += 1;
        }
        ghost
    }

    fn lock_and_spawn(&mut self) {
        for (x, y) in self.active.world_cells() {
            if (0..WELL_H as i32).contains(&y) && (0..WELL_W as i32).contains(&x) {
                self.board[y as usize][x as usize] = Some(self.active.kind);
            }
        }
        self.clear_full_lines();

        let next_kind = self.next;
        self.next = self.draw_piece();
        let spawned = ActivePiece::new(next_kind);
        if self.fits(spawned) {
            self.active = spawned;
        } else {
            self.active = spawned;
            self.game_over = true;
        }
    }

    fn clear_full_lines(&mut self) {
        let mut cleared = 0u32;
        let mut write_row = WELL_H;
        for read_row in (0..WELL_H).rev() {
            if self.board[read_row].iter().all(Option::is_some) {
                cleared += 1;
            } else {
                write_row -= 1;
                self.board[write_row] = self.board[read_row];
            }
        }
        for row in self.board.iter_mut().take(write_row) {
            *row = [None; WELL_W];
        }

        if cleared > 0 {
            let base = match cleared {
                1 => 100,
                2 => 300,
                3 => 500,
                _ => 800,
            };
            self.score = self.score.saturating_add(base * self.level);
            self.lines = self.lines.saturating_add(cleared);
            self.level = 1 + (self.lines / 10);
        }
    }

    /// Renders the Mempool Drop well and sidebar as ANSI-styled lines.
    #[must_use]
    pub fn render_lines(&self, best_score: u32, theme: &ArcadeTheme) -> Vec<String> {
        let well_cols = WELL_W * 2; // 20 visible columns inside well
        const SIDE_W: usize = 16;

        let active_cells = self.active.world_cells();
        let ghost_cells = self.ghost_piece().world_cells();
        let next_cells = self.next.cells(0);

        let mut lines = Vec::with_capacity(WELL_H + 3);

        // Header
        lines.push(format!(
            "{}{BOLD}MEMPOOL DROP{}  {}LVL{} {}{:<2}{}  {}LINES{} {}{:<3}{}",
            theme.primary,
            RESET,
            theme.muted,
            RESET,
            theme.accent,
            self.level,
            RESET,
            theme.muted,
            RESET,
            theme.bright,
            self.lines,
            RESET
        ));

        // Top border of well + sidebar
        lines.push(format!(
            "{}┌{}┐  ┌{}┐{}",
            theme.border,
            "─".repeat(well_cols),
            "─".repeat(SIDE_W),
            RESET
        ));

        for y in 0..WELL_H {
            let yi = y as i32;

            // Well row
            let well_inner = if self.game_over
                && (y == WELL_H / 2 - 1 || y == WELL_H / 2 || y == WELL_H / 2 + 1)
            {
                let txt = if y == WELL_H / 2 - 1 {
                    center_plain("MEMPOOL FULL", well_cols)
                } else if y == WELL_H / 2 {
                    center_plain(&format!("SCORE: {}", self.score), well_cols)
                } else {
                    center_plain("[r] to restart", well_cols)
                };
                let col = if y == WELL_H / 2 - 1 {
                    theme.danger
                } else if y == WELL_H / 2 {
                    theme.bright
                } else {
                    theme.warn
                };
                format!("{col}{BOLD}{txt}{RESET}")
            } else if self.paused && (y == WELL_H / 2 - 1 || y == WELL_H / 2) {
                let txt = if y == WELL_H / 2 - 1 {
                    center_plain("PAUSED", well_cols)
                } else {
                    center_plain("[p] to resume", well_cols)
                };
                format!("{}{BOLD}{txt}{RESET}", theme.warn)
            } else {
                let mut buf = String::with_capacity(well_cols * 12);
                for x in 0..WELL_W {
                    let xi = x as i32;
                    if !self.game_over && active_cells.contains(&(xi, yi)) {
                        let _ = write!(buf, "{}{BOLD}██{}", self.active.kind.color(), RESET);
                    } else if let Some(kind) = self.board[y][x] {
                        let _ = write!(buf, "{}██{}", kind.color(), RESET);
                    } else if !self.game_over && ghost_cells.contains(&(xi, yi)) {
                        let _ = write!(buf, "{}{DIM}░░{}", self.active.kind.color(), RESET);
                    } else {
                        let _ = write!(buf, "{}· {}", theme.border, RESET);
                    }
                }
                buf
            };

            // Sidebar row (16 visible columns inside box)
            let side_inner = match y {
                0 => format!(
                    "{}{BOLD}{}{}",
                    theme.accent,
                    center_plain("NEXT PIECE", SIDE_W),
                    RESET
                ),
                1 => format!(
                    "{}{}{}",
                    self.next.color(),
                    center_plain(self.next.label(), SIDE_W),
                    RESET
                ),
                2..=5 => {
                    let py = (y - 2) as i32;
                    let mut preview = String::with_capacity(64);
                    preview.push_str("    "); // 4 left + 8 piece + 4 right = 16
                    for px in 0..4 {
                        if next_cells.contains(&(px, py)) {
                            let _ = write!(preview, "{}{BOLD}██{}", self.next.color(), RESET);
                        } else {
                            preview.push_str("  ");
                        }
                    }
                    preview.push_str("    ");
                    preview
                }
                6 => format!("{}{}{}", theme.border, "─".repeat(SIDE_W), RESET),
                7 => format!("{}  SCORE         {}", theme.muted, RESET),
                8 => format!("{}{BOLD}  {:>12}  {}", theme.bright, self.score, RESET),
                9 => format!("{}  BEST          {}", theme.muted, RESET),
                10 => format!(
                    "{}{BOLD}  {:>12}  {}",
                    theme.warn,
                    best_score.max(self.score),
                    RESET
                ),
                11 => format!("{}{}{}", theme.border, "─".repeat(SIDE_W), RESET),
                12 => format!("{}  LEVEL   {:>4}  {}", theme.soft, self.level, RESET),
                13 => format!("{}  LINES   {:>4}  {}", theme.soft, self.lines, RESET),
                14 => format!("{}{}{}", theme.border, "─".repeat(SIDE_W), RESET),
                15 => {
                    let (st, col) = if self.game_over {
                        ("GAME OVER", theme.danger)
                    } else if self.paused {
                        ("PAUSED", theme.warn)
                    } else {
                        ("VALIDATING", theme.primary)
                    };
                    format!("{col}{BOLD}{}{RESET}", center_plain(st, SIDE_W))
                }
                16 => format!(
                    "{}{}{}",
                    theme.muted,
                    center_plain("Space: HardDrop", SIDE_W),
                    RESET
                ),
                _ => format!(
                    "{}{}{}",
                    theme.muted,
                    center_plain("Up/W:  Rotate", SIDE_W),
                    RESET
                ),
            };

            lines.push(format!(
                "{}│{}{}│  │{}{}│{}",
                theme.border, well_inner, theme.border, side_inner, theme.border, RESET
            ));
        }

        // Bottom border
        lines.push(format!(
            "{}└{}┘  └{}┘{}",
            theme.border,
            "─".repeat(well_cols),
            "─".repeat(SIDE_W),
            RESET
        ));

        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wall_kick_rotation_near_left_wall() {
        let mut g = TetrisGame::with_seed(1);
        g.active = ActivePiece {
            kind: PieceKind::I,
            rot: 1, // vertical bar at col x+2
            x: -2,  // flush against left wall (x+2 == 0)
            y: 4,
        };
        assert!(g.fits(g.active));
        assert!(g.try_rotate_cw());
        // All cells must stay within [0, WELL_W)
        for (x, y) in g.active.world_cells() {
            assert!((0..WELL_W as i32).contains(&x));
            assert!((0..WELL_H as i32).contains(&y));
        }
    }

    #[test]
    fn hard_drop_locks_piece_and_awards_points() {
        let mut g = TetrisGame::with_seed(2);
        assert_eq!(g.score(), 0);
        g.handle_key(ArcadeKey::Action);
        assert!(g.score() > 0);
        // At least 4 locked cells should now exist on the board
        let locked: usize = g.board.iter().flatten().filter(|c| c.is_some()).count();
        assert_eq!(locked, 4);
    }

    #[test]
    fn line_clear_scoring_and_level_up() {
        let mut g = TetrisGame::with_seed(3);
        // Fill bottom 4 rows completely
        for row in &mut g.board[(WELL_H - 4)..WELL_H] {
            *row = [Some(PieceKind::I); WELL_W];
        }
        g.clear_full_lines();
        assert_eq!(g.lines(), 4);
        assert_eq!(g.score(), 800);
        assert_eq!(g.level(), 1);

        // Clear 6 more lines (2 + 4) to reach 10 lines -> level 2
        for row in &mut g.board[(WELL_H - 2)..WELL_H] {
            *row = [Some(PieceKind::O); WELL_W];
        }
        g.clear_full_lines();
        assert_eq!(g.lines(), 6);
        assert_eq!(g.score(), 800 + 300);

        for row in &mut g.board[(WELL_H - 4)..WELL_H] {
            *row = [Some(PieceKind::T); WELL_W];
        }
        g.clear_full_lines();
        assert_eq!(g.lines(), 10);
        assert_eq!(g.level(), 2);
    }

    #[test]
    fn render_smoke_test() {
        let g = TetrisGame::with_seed(9);
        let lines = g.render_lines(500, &ArcadeTheme::default());
        assert_eq!(lines.len(), WELL_H + 3);
    }
}
