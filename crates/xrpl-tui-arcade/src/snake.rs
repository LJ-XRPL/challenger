//! **Chain Runner** — XRPL-themed Snake mini-game.
//!
//! 36×16 playfield with `◆` verified transactions (+10 pts, grows chain),
//! timed `★` UNL validation bonuses (+50 pts), smooth speed ramping, and
//! 180-degree self-reversal protection.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use crate::{center_plain, ArcadeKey, ArcadeTheme, Rng, BOLD, RESET};

/// Playfield width in terminal columns.
pub const WIDTH: i32 = 36;
/// Playfield height in terminal rows.
pub const HEIGHT: i32 = 16;

const BONUS_LIFETIME_TICKS: u16 = 45;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Up,
    Down,
    Left,
    Right,
}

impl Dir {
    fn delta(self) -> (i32, i32) {
        match self {
            Self::Up => (0, -1),
            Self::Down => (0, 1),
            Self::Left => (-1, 0),
            Self::Right => (1, 0),
        }
    }

    fn is_opposite(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::Up, Self::Down)
                | (Self::Down, Self::Up)
                | (Self::Left, Self::Right)
                | (Self::Right, Self::Left)
        )
    }
}

/// Active state for **Chain Runner** (Snake).
#[derive(Debug, Clone)]
pub struct SnakeGame {
    body: VecDeque<(i32, i32)>,
    dir: Dir,
    pending_dir: Dir,
    food: (i32, i32),
    bonus: Option<((i32, i32), u16)>,
    score: u32,
    tx_eaten: u32,
    paused: bool,
    game_over: bool,
    rng: Rng,
    last_tick: Option<Instant>,
}

impl Default for SnakeGame {
    fn default() -> Self {
        Self::new()
    }
}

impl SnakeGame {
    /// Creates a fresh Chain Runner game.
    #[must_use]
    pub fn new() -> Self {
        Self::with_seed_internal(Rng::from_time())
    }

    /// Creates a deterministic Chain Runner game with a fixed PRNG seed (for tests).
    #[must_use]
    pub fn with_seed(seed: u64) -> Self {
        Self::with_seed_internal(Rng::with_seed(seed))
    }

    fn with_seed_internal(rng: Rng) -> Self {
        let mut game = Self {
            body: VecDeque::new(),
            dir: Dir::Right,
            pending_dir: Dir::Right,
            food: (WIDTH / 2 + 6, HEIGHT / 2),
            bonus: None,
            score: 0,
            tx_eaten: 0,
            paused: false,
            game_over: false,
            rng,
            last_tick: None,
        };
        game.reset_board();
        game
    }

    fn reset_board(&mut self) {
        self.body.clear();
        let cy = HEIGHT / 2;
        let cx = WIDTH / 2 - 2;
        // Head at front, tail at back
        for i in 0..4 {
            self.body.push_back((cx - i, cy));
        }
        self.dir = Dir::Right;
        self.pending_dir = Dir::Right;
        self.score = 0;
        self.tx_eaten = 0;
        self.bonus = None;
        self.paused = false;
        self.game_over = false;
        self.last_tick = None;
        self.food = self.spawn_empty_cell().unwrap_or((cx + 6, cy));
    }

    /// Current score.
    #[must_use]
    pub fn score(&self) -> u32 {
        self.score
    }

    /// Current chain length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.body.len()
    }

    /// Returns `true` if the snake body is empty (never true in normal play).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.body.is_empty()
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

    /// Current step interval — ramps smoothly from 115ms down to 55ms with score.
    #[must_use]
    pub fn step_interval(&self) -> Duration {
        let reduction = u64::from(self.score / 25) * 4;
        Duration::from_millis(115u64.saturating_sub(reduction).max(55))
    }

    /// Handles an [`ArcadeKey`] input.
    pub fn handle_key(&mut self, key: ArcadeKey) {
        match key {
            ArcadeKey::Restart => {
                self.reset_board();
            }
            ArcadeKey::Pause => {
                if !self.game_over {
                    self.paused = !self.paused;
                }
            }
            ArcadeKey::Up => self.queue_dir(Dir::Up),
            ArcadeKey::Down => self.queue_dir(Dir::Down),
            ArcadeKey::Left => self.queue_dir(Dir::Left),
            ArcadeKey::Right => self.queue_dir(Dir::Right),
            _ => {}
        }
    }

    fn queue_dir(&mut self, next: Dir) {
        if self.paused || self.game_over {
            return;
        }
        // Prevent 180-degree self-reversal against the currently active direction.
        if !self.dir.is_opposite(next) {
            self.pending_dir = next;
        }
    }

    /// Advances the game if enough time has elapsed since the previous step.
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
                if now.saturating_duration_since(prev) >= self.step_interval() {
                    self.last_tick = Some(now);
                    self.step();
                }
            }
        }
    }

    /// Executes a single deterministic simulation step.
    pub fn step(&mut self) {
        if self.paused || self.game_over {
            return;
        }

        // Tick down active UNL bonus timer.
        if let Some((pos, ttl)) = self.bonus {
            if ttl <= 1 {
                self.bonus = None;
            } else {
                self.bonus = Some((pos, ttl - 1));
            }
        }

        self.dir = self.pending_dir;
        let Some(&(hx, hy)) = self.body.front() else {
            self.game_over = true;
            return;
        };
        let (dx, dy) = self.dir.delta();
        let next_head = (hx + dx, hy + dy);

        // Wall collision check.
        if next_head.0 < 0 || next_head.0 >= WIDTH || next_head.1 < 0 || next_head.1 >= HEIGHT {
            self.game_over = true;
            return;
        }

        let eats_food = next_head == self.food;
        let eats_bonus = self.bonus.is_some_and(|(bp, _)| bp == next_head);

        // Self-collision check (tail vacates unless growing).
        let check_len = if eats_food {
            self.body.len()
        } else {
            self.body.len().saturating_sub(1)
        };
        if self
            .body
            .iter()
            .take(check_len)
            .any(|&seg| seg == next_head)
        {
            self.game_over = true;
            return;
        }

        self.body.push_front(next_head);
        if !eats_food {
            self.body.pop_back();
        }

        if eats_food {
            self.score = self.score.saturating_add(10);
            self.tx_eaten = self.tx_eaten.saturating_add(1);
            if let Some(cell) = self.spawn_empty_cell() {
                self.food = cell;
            } else {
                // Entire board filled!
                self.game_over = true;
            }
            // Occasionally spawn a timed ★ UNL validation bonus.
            if self.bonus.is_none()
                && (self.tx_eaten.is_multiple_of(4) || self.rng.gen_range(5) == 0)
            {
                if let Some(bcell) = self.spawn_empty_cell() {
                    self.bonus = Some((bcell, BONUS_LIFETIME_TICKS));
                }
            }
        }

        if eats_bonus {
            self.score = self.score.saturating_add(50);
            self.bonus = None;
        }
    }

    fn spawn_empty_cell(&mut self) -> Option<(i32, i32)> {
        let total = (WIDTH * HEIGHT) as usize;
        if self.body.len() >= total {
            return None;
        }
        // Fast random probes first
        for _ in 0..48 {
            let x = self.rng.gen_range(WIDTH as usize) as i32;
            let y = self.rng.gen_range(HEIGHT as usize) as i32;
            let pos = (x, y);
            if !self.is_occupied(pos) {
                return Some(pos);
            }
        }
        // Deterministic linear scan fallback
        let start = self.rng.gen_range(total);
        for offset in 0..total {
            let idx = (start + offset) % total;
            let x = (idx as i32) % WIDTH;
            let y = (idx as i32) / WIDTH;
            let pos = (x, y);
            if !self.is_occupied(pos) {
                return Some(pos);
            }
        }
        None
    }

    fn is_occupied(&self, pos: (i32, i32)) -> bool {
        if pos == self.food {
            return true;
        }
        if let Some((bp, _)) = self.bonus {
            if pos == bp {
                return true;
            }
        }
        self.body.iter().any(|&seg| seg == pos)
    }

    /// Renders the Chain Runner playfield and header as ANSI-styled lines.
    #[must_use]
    pub fn render_lines(&self, best_score: u32, theme: &ArcadeTheme) -> Vec<String> {
        let w = WIDTH as usize;
        let h = HEIGHT as usize;
        let mut lines = Vec::with_capacity(h + 4);

        // Title & telemetry bar aligned to playfield outer width (WIDTH + 2 = 38)
        let speed_pct = ((115 - self.step_interval().as_millis() as u32) * 100) / 60;
        let header = format!(
            "{}{BOLD}CHAIN RUNNER{}  {}SCORE{} {}{:>4}{}  {}BEST{} {}{:>4}{}  {}LEN{} {}{:>2}{}",
            theme.primary,
            RESET,
            theme.muted,
            RESET,
            theme.bright,
            self.score,
            RESET,
            theme.muted,
            RESET,
            theme.warn,
            best_score.max(self.score),
            RESET,
            theme.muted,
            RESET,
            theme.accent,
            self.body.len(),
            RESET,
        );
        lines.push(header);

        // Top border
        lines.push(format!("{}┌{}┐{}", theme.border, "─".repeat(w), RESET));

        let head = self.body.front().copied();
        let tail = self.body.back().copied();

        for y in 0..h {
            let yi = y as i32;

            // Centered overlay rows for Pause or Game Over
            if self.game_over && (y == h / 2 - 1 || y == h / 2 || y == h / 2 + 1) {
                let text = if y == h / 2 - 1 {
                    center_plain("CHAIN HALTED", w)
                } else if y == h / 2 {
                    center_plain(&format!("FINAL SCORE: {}", self.score), w)
                } else {
                    center_plain("Press [r] to restart", w)
                };
                let col = if y == h / 2 - 1 {
                    theme.danger
                } else if y == h / 2 {
                    theme.bright
                } else {
                    theme.warn
                };
                lines.push(format!(
                    "{}│{}{BOLD}{}{}{}│{}",
                    theme.border, col, text, RESET, theme.border, RESET
                ));
                continue;
            }
            if self.paused && (y == h / 2 - 1 || y == h / 2) {
                let text = if y == h / 2 - 1 {
                    center_plain("PAUSED", w)
                } else {
                    center_plain("Press [p] to resume", w)
                };
                let col = if y == h / 2 - 1 {
                    theme.warn
                } else {
                    theme.soft
                };
                lines.push(format!(
                    "{}│{}{BOLD}{}{}{}│{}",
                    theme.border, col, text, RESET, theme.border, RESET
                ));
                continue;
            }

            let mut row = String::with_capacity(w * 12);
            let _ = write!(row, "{}│{}", theme.border, RESET);
            for x in 0..w {
                let pos = (x as i32, yi);
                if Some(pos) == head {
                    let _ = write!(row, "{}{BOLD}█{}", theme.bright, RESET);
                } else if Some(pos) == tail && self.body.len() > 1 {
                    let _ = write!(row, "{}▒{}", theme.accent, RESET);
                } else if self.body.iter().any(|&seg| seg == pos) {
                    let _ = write!(row, "{}▓{}", theme.primary, RESET);
                } else if pos == self.food {
                    let _ = write!(row, "{}{BOLD}◆{}", theme.accent, RESET);
                } else if self.bonus.is_some_and(|(bp, _)| bp == pos) {
                    let _ = write!(row, "{}{BOLD}★{}", theme.warn, RESET);
                } else {
                    row.push(' ');
                }
            }
            let _ = write!(row, "{}│{}", theme.border, RESET);
            lines.push(row);
        }

        // Bottom border
        lines.push(format!("{}└{}┘{}", theme.border, "─".repeat(w), RESET));

        // Compact legend
        let bonus_note = if let Some((_, ttl)) = self.bonus {
            format!("  {}★ UNL +50 ({:>2}){}", theme.warn, ttl, RESET)
        } else {
            format!("  {}SPD +{}%{}", theme.muted, speed_pct, RESET)
        };
        lines.push(format!(
            "{}◆{} {}tx +10{}  {}★{} {}UNL +50{}{}",
            theme.accent,
            RESET,
            theme.muted,
            RESET,
            theme.warn,
            RESET,
            theme.muted,
            RESET,
            bonus_note
        ));

        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prevents_180_degree_reversal() {
        let mut g = SnakeGame::with_seed(42);
        assert_eq!(g.dir, Dir::Right);
        g.handle_key(ArcadeKey::Left);
        assert_eq!(g.pending_dir, Dir::Right);
        g.handle_key(ArcadeKey::Up);
        assert_eq!(g.pending_dir, Dir::Up);
        g.step();
        assert_eq!(g.dir, Dir::Up);
    }

    #[test]
    fn eats_food_grows_and_scores() {
        let mut g = SnakeGame::with_seed(7);
        let head = *g.body.front().unwrap();
        let initial_len = g.len();
        g.food = (head.0 + 1, head.1);
        g.step();
        assert_eq!(g.score(), 10);
        assert_eq!(g.len(), initial_len + 1);
        assert_ne!(g.food, (head.0 + 1, head.1));
    }

    #[test]
    fn bonus_pickup_and_despawn() {
        let mut g = SnakeGame::with_seed(99);
        let head = *g.body.front().unwrap();
        g.bonus = Some(((head.0 + 1, head.1), 5));
        g.step();
        assert_eq!(g.score(), 50);
        assert!(g.bonus.is_none());

        // Bonus despawns when TTL reaches 0
        g.bonus = Some(((0, 0), 1));
        g.step();
        assert!(g.bonus.is_none());
    }

    #[test]
    fn wall_collision_and_restart() {
        let mut g = SnakeGame::with_seed(11);
        for _ in 0..WIDTH {
            g.step();
            if g.is_game_over() {
                break;
            }
        }
        assert!(g.is_game_over());
        g.handle_key(ArcadeKey::Restart);
        assert!(!g.is_game_over());
        assert_eq!(g.score(), 0);
        assert_eq!(g.len(), 4);
    }

    #[test]
    fn speed_ramps_with_score() {
        let mut g = SnakeGame::with_seed(1);
        let slow = g.step_interval();
        g.score = 300;
        let fast = g.step_interval();
        assert!(fast < slow);
        assert!(fast >= Duration::from_millis(55));
    }

    #[test]
    fn render_smoke_test() {
        let g = SnakeGame::with_seed(5);
        let lines = g.render_lines(100, &ArcadeTheme::default());
        assert_eq!(lines.len(), (HEIGHT as usize) + 4);
    }
}
