//! **Quorum Breaker** — XRPL-themed Breakout mini-game.
//!
//! 40×17 playfield with 5 colored rows of unverified blocks (`▓▓▓`), responsive
//! paddle with angled bounce physics, 3 lives, and wave progression.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use crate::{center_plain, ArcadeKey, ArcadeTheme, BOLD, RESET};

/// Playfield width in terminal columns.
pub const WIDTH: usize = 40;
/// Playfield height in terminal rows.
pub const HEIGHT: usize = 17;

const BRICK_ROWS: usize = 5;
const BRICK_COLS: usize = 9;
const BRICK_W: usize = 3;
const BRICK_STRIDE: usize = 4; // 3 block chars + 1 space gap
const BRICK_LEFT: usize = 2; // 2 + 9*4 - 1 = 37, leaving balanced margins inside 40 cols
const BRICK_TOP: usize = 1;

const PADDLE_W: usize = 7;
const PADDLE_Y: usize = HEIGHT - 2;

/// Active state for **Quorum Breaker** (Breakout).
#[derive(Debug, Clone)]
pub struct BreakoutGame {
    bricks: [[bool; BRICK_COLS]; BRICK_ROWS],
    paddle_x: i32,
    ball_x: f32,
    ball_y: f32,
    vel_x: f32,
    vel_y: f32,
    score: u32,
    lives: u8,
    wave: u32,
    paused: bool,
    game_over: bool,
    last_tick: Option<Instant>,
}

impl Default for BreakoutGame {
    fn default() -> Self {
        Self::new()
    }
}

impl BreakoutGame {
    /// Creates a fresh Quorum Breaker game.
    #[must_use]
    pub fn new() -> Self {
        let mut game = Self {
            bricks: [[true; BRICK_COLS]; BRICK_ROWS],
            paddle_x: ((WIDTH - PADDLE_W) / 2) as i32,
            ball_x: (WIDTH as f32) / 2.0,
            ball_y: (PADDLE_Y as f32) - 1.5,
            vel_x: 0.65,
            vel_y: -0.75,
            score: 0,
            lives: 3,
            wave: 1,
            paused: false,
            game_over: false,
            last_tick: None,
        };
        game.reset_game();
        game
    }

    fn reset_game(&mut self) {
        self.bricks = [[true; BRICK_COLS]; BRICK_ROWS];
        self.score = 0;
        self.lives = 3;
        self.wave = 1;
        self.paused = false;
        self.game_over = false;
        self.last_tick = None;
        self.reset_ball_and_paddle();
    }

    fn reset_ball_and_paddle(&mut self) {
        self.paddle_x = ((WIDTH - PADDLE_W) / 2) as i32;
        self.ball_x = (self.paddle_x as f32) + (PADDLE_W as f32) / 2.0;
        self.ball_y = (PADDLE_Y as f32) - 1.2;
        let dir = if self.wave % 2 == 1 { 1.0 } else { -1.0 };
        self.vel_x = 0.65 * dir;
        self.vel_y = -0.75;
    }

    /// Current score.
    #[must_use]
    pub fn score(&self) -> u32 {
        self.score
    }

    /// Remaining lives.
    #[must_use]
    pub fn lives(&self) -> u8 {
        self.lives
    }

    /// Current wave / level number (starts at 1).
    #[must_use]
    pub fn wave(&self) -> u32 {
        self.wave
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

    /// Number of remaining intact bricks in the current wave.
    #[must_use]
    pub fn remaining_bricks(&self) -> usize {
        self.bricks.iter().flatten().filter(|&&b| b).count()
    }

    /// Step cadence (72ms at wave 1, ramps down to 44ms at higher waves).
    #[must_use]
    pub fn step_interval(&self) -> Duration {
        let reduction = u64::from(self.wave.saturating_sub(1)) * 5;
        Duration::from_millis(72u64.saturating_sub(reduction).max(44))
    }

    /// Handles an [`ArcadeKey`] input.
    pub fn handle_key(&mut self, key: ArcadeKey) {
        match key {
            ArcadeKey::Restart => {
                self.reset_game();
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

        let max_x = (WIDTH - PADDLE_W) as i32;
        match key {
            ArcadeKey::Left => {
                self.paddle_x = (self.paddle_x - 3).max(0);
            }
            ArcadeKey::Right => {
                self.paddle_x = (self.paddle_x + 3).min(max_x);
            }
            _ => {}
        }
    }

    /// Advances the simulation if enough time has elapsed.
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

    /// Executes a single deterministic physics step.
    pub fn step(&mut self) {
        if self.paused || self.game_over {
            return;
        }

        let prev_x = self.ball_x;
        let prev_y = self.ball_y;
        let mut next_x = prev_x + self.vel_x;
        let mut next_y = prev_y + self.vel_y;

        // Left / right wall bounce
        if next_x < 0.0 {
            next_x = -next_x;
            self.vel_x = self.vel_x.abs();
        } else if next_x >= (WIDTH as f32) - 0.5 {
            next_x = (WIDTH as f32) - 0.6;
            self.vel_x = -self.vel_x.abs();
        }

        // Top ceiling bounce
        if next_y < 0.0 {
            next_y = -next_y;
            self.vel_y = self.vel_y.abs();
        }

        // Brick collision check
        let bx = next_x.floor() as i32;
        let by = next_y.floor() as i32;
        if let Some((row, col)) = Self::brick_at(bx, by) {
            if self.bricks[row][col] {
                self.bricks[row][col] = false;
                let pts = ((BRICK_ROWS - row) as u32) * 10;
                self.score = self.score.saturating_add(pts);

                // Reflect along the axis that entered the brick cell
                let prev_by = prev_y.floor() as i32;
                if prev_by != by {
                    self.vel_y = -self.vel_y;
                } else {
                    self.vel_x = -self.vel_x;
                }
                next_x = prev_x + self.vel_x * 0.5;
                next_y = prev_y + self.vel_y * 0.5;

                // Wave clear check!
                if self.remaining_bricks() == 0 {
                    self.wave = self.wave.saturating_add(1);
                    self.score = self.score.saturating_add(200);
                    self.bricks = [[true; BRICK_COLS]; BRICK_ROWS];
                    self.reset_ball_and_paddle();
                    return;
                }
            }
        }

        // Paddle bounce (angled reflection based on impact offset from paddle center)
        if self.vel_y > 0.0
            && prev_y <= (PADDLE_Y as f32)
            && next_y >= (PADDLE_Y as f32) - 0.4
            && next_y <= (PADDLE_Y as f32) + 0.9
        {
            let p_left = (self.paddle_x as f32) - 0.6;
            let p_right = (self.paddle_x as f32) + (PADDLE_W as f32) + 0.6;
            if next_x >= p_left && next_x <= p_right {
                let center = (self.paddle_x as f32) + (PADDLE_W as f32) / 2.0;
                let offset = ((next_x - center) / ((PADDLE_W as f32) / 2.0)).clamp(-1.0, 1.0);
                // Angle: sharper horizontal velocity near edges, minimum vertical speed preserved
                self.vel_x = (offset * 1.15).clamp(-1.15, 1.15);
                if self.vel_x.abs() < 0.2 {
                    self.vel_x = if offset < 0.0 { -0.25 } else { 0.25 };
                }
                self.vel_y = -(1.05 - 0.3 * offset.abs()).max(0.65);
                next_y = (PADDLE_Y as f32) - 0.6;
            }
        }

        // Bottom miss -> lose a life
        if next_y >= (HEIGHT as f32) {
            self.lives = self.lives.saturating_sub(1);
            if self.lives == 0 {
                self.game_over = true;
            } else {
                self.reset_ball_and_paddle();
            }
            return;
        }

        self.ball_x = next_x.clamp(0.0, (WIDTH as f32) - 0.1);
        self.ball_y = next_y.clamp(0.0, (HEIGHT as f32) - 0.1);
    }

    fn brick_at(x: i32, y: i32) -> Option<(usize, usize)> {
        if x < BRICK_LEFT as i32 || y < BRICK_TOP as i32 {
            return None;
        }
        let row = (y as usize) - BRICK_TOP;
        if row >= BRICK_ROWS {
            return None;
        }
        let rel_x = (x as usize) - BRICK_LEFT;
        let col = rel_x / BRICK_STRIDE;
        let offset_in_slot = rel_x % BRICK_STRIDE;
        if col < BRICK_COLS && offset_in_slot < BRICK_W {
            Some((row, col))
        } else {
            None
        }
    }

    fn row_color(row: usize, theme: &ArcadeTheme) -> &'static str {
        match row {
            0 => theme.danger,
            1 => theme.warn,
            2 => theme.accent,
            3 => theme.primary,
            _ => theme.soft,
        }
    }

    /// Renders the Quorum Breaker playfield and status bar as ANSI-styled lines.
    #[must_use]
    pub fn render_lines(&self, best_score: u32, theme: &ArcadeTheme) -> Vec<String> {
        let mut lines = Vec::with_capacity(HEIGHT + 4);

        let lives_str = "●".repeat(self.lives as usize);
        lines.push(format!(
            "{}{BOLD}QUORUM BREAKER{}  {}SCORE{} {}{:>4}{}  {}BEST{} {}{:>4}{}  {}W{}{}  {}{:<3}{}",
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
            theme.accent,
            self.wave,
            RESET,
            theme.danger,
            lives_str,
            RESET
        ));

        lines.push(format!("{}┌{}┐{}", theme.border, "─".repeat(WIDTH), RESET));

        let ball_col = (self.ball_x.floor() as usize).min(WIDTH - 1);
        let ball_row = (self.ball_y.floor() as usize).min(HEIGHT - 1);

        for y in 0..HEIGHT {
            if self.game_over && (y == HEIGHT / 2 - 1 || y == HEIGHT / 2 || y == HEIGHT / 2 + 1) {
                let text = if y == HEIGHT / 2 - 1 {
                    center_plain("QUORUM LOST", WIDTH)
                } else if y == HEIGHT / 2 {
                    center_plain(
                        &format!("FINAL SCORE: {} (WAVE {})", self.score, self.wave),
                        WIDTH,
                    )
                } else {
                    center_plain("Press [r] to restart", WIDTH)
                };
                let col = if y == HEIGHT / 2 - 1 {
                    theme.danger
                } else if y == HEIGHT / 2 {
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
            if self.paused && (y == HEIGHT / 2 - 1 || y == HEIGHT / 2) {
                let text = if y == HEIGHT / 2 - 1 {
                    center_plain("PAUSED", WIDTH)
                } else {
                    center_plain("Press [p] to resume", WIDTH)
                };
                lines.push(format!(
                    "{}│{}{BOLD}{}{}{}│{}",
                    theme.border, theme.warn, text, RESET, theme.border, RESET
                ));
                continue;
            }

            let mut row = String::with_capacity(WIDTH * 12);
            let _ = write!(row, "{}│{}", theme.border, RESET);
            for x in 0..WIDTH {
                if !self.game_over && x == ball_col && y == ball_row {
                    let _ = write!(row, "{}{BOLD}●{}", theme.bright, RESET);
                } else if y == PADDLE_Y
                    && x >= self.paddle_x as usize
                    && x < (self.paddle_x as usize) + PADDLE_W
                {
                    let _ = write!(row, "{}{BOLD}▀{}", theme.primary, RESET);
                } else if let Some((br, bc)) = Self::brick_at(x as i32, y as i32) {
                    if self.bricks[br][bc] {
                        let _ = write!(row, "{}▓{}", Self::row_color(br, theme), RESET);
                    } else {
                        row.push(' ');
                    }
                } else {
                    row.push(' ');
                }
            }
            let _ = write!(row, "{}│{}", theme.border, RESET);
            lines.push(row);
        }

        lines.push(format!("{}└{}┘{}", theme.border, "─".repeat(WIDTH), RESET));
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paddle_moves_and_clamps() {
        let mut g = BreakoutGame::new();
        for _ in 0..30 {
            g.handle_key(ArcadeKey::Left);
        }
        assert_eq!(g.paddle_x, 0);
        for _ in 0..30 {
            g.handle_key(ArcadeKey::Right);
        }
        assert_eq!(g.paddle_x, (WIDTH - PADDLE_W) as i32);
    }

    #[test]
    fn angled_paddle_bounce() {
        let mut g = BreakoutGame::new();
        g.paddle_x = 16;
        // Strike left edge of paddle -> bounces upward and left
        g.ball_x = 16.5;
        g.ball_y = (PADDLE_Y as f32) - 0.5;
        g.vel_x = 0.0;
        g.vel_y = 0.8;
        g.step();
        assert!(g.vel_y < 0.0);
        assert!(g.vel_x < 0.0);

        // Strike right edge of paddle -> bounces upward and right
        g.ball_x = 22.5;
        g.ball_y = (PADDLE_Y as f32) - 0.5;
        g.vel_x = 0.0;
        g.vel_y = 0.8;
        g.step();
        assert!(g.vel_y < 0.0);
        assert!(g.vel_x > 0.0);
    }

    #[test]
    fn brick_hit_scores_and_clears_wave() {
        let mut g = BreakoutGame::new();
        // Leave only 1 brick intact at row 0, col 0 (x=2..5, y=1)
        g.bricks = [[false; BRICK_COLS]; BRICK_ROWS];
        g.bricks[0][0] = true;
        g.ball_x = 3.0;
        g.ball_y = 2.1;
        g.vel_x = 0.0;
        g.vel_y = -0.8;
        g.step();
        // Hit top row (+50) + wave clear (+200) -> wave 2 & full bricks restored
        assert_eq!(g.score(), 250);
        assert_eq!(g.wave(), 2);
        assert_eq!(g.remaining_bricks(), BRICK_ROWS * BRICK_COLS);
    }

    #[test]
    fn life_loss_and_game_over() {
        let mut g = BreakoutGame::new();
        g.lives = 1;
        g.paddle_x = 0;
        g.ball_x = 35.0;
        g.ball_y = (HEIGHT as f32) - 0.2;
        g.vel_x = 0.0;
        g.vel_y = 1.0;
        g.step();
        assert!(g.is_game_over());
        assert_eq!(g.lives(), 0);

        g.handle_key(ArcadeKey::Restart);
        assert!(!g.is_game_over());
        assert_eq!(g.lives(), 3);
    }

    #[test]
    fn render_smoke_test() {
        let g = BreakoutGame::new();
        let lines = g.render_lines(400, &ArcadeTheme::default());
        assert_eq!(lines.len(), HEIGHT + 3);
    }
}
