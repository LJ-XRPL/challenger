//! **Sybil Invaders** — XRPL-themed Space Invaders mini-game.
//!
//! 44×18 playfield with a 4×9 alien formation using 2-frame 1-column-width
//! ASCII sprites, dynamic march acceleration, 3 destructible Quorum Shields,
//! player verification laser (`│`), alien return fire (`⇣`), bonus UFO (`<=O=>`),
//! 3 lives, and wave progression.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use crate::{center_plain, ArcadeKey, ArcadeTheme, Rng, BOLD, RESET};

/// Playfield width in terminal columns.
pub const WIDTH: i32 = 44;
/// Playfield height in terminal rows.
pub const HEIGHT: i32 = 18;

const ALIEN_ROWS: usize = 4;
const ALIEN_COLS: usize = 9;
const ALIEN_W: i32 = 3;
const ALIEN_STEP_X: i32 = 4;
const ALIEN_STEP_Y: i32 = 2;

const SHIELD_Y: i32 = HEIGHT - 4; // rows 14 and 15
const SHIELD_H: usize = 2;
const SHIELD_W: usize = 5;
const SHIELD_XS: [i32; 3] = [6, 19, 32];

const PLAYER_Y: i32 = HEIGHT - 1;
const PLAYER_W: i32 = 3;
const UFO_W: i32 = 5;

#[derive(Debug, Clone, Copy)]
struct Alien {
    alive: bool,
    row: usize,
    x: i32,
    y: i32,
}

#[derive(Debug, Clone, Copy)]
struct Ufo {
    x: i32,
    dir: i32, // +1 right, -1 left
}

/// Active state for **Sybil Invaders** (Space Invaders).
#[derive(Debug, Clone)]
pub struct InvadersGame {
    aliens: Vec<Alien>,
    alien_dir: i32,
    anim_frame: bool,
    march_counter: u32,
    /// 3 destructible shields, each `SHIELD_H` rows × `SHIELD_W` cols, health `0..=3`.
    shields: [[[u8; SHIELD_W]; SHIELD_H]; 3],
    player_x: i32,
    player_lasers: Vec<(i32, i32)>,
    alien_bolts: Vec<(i32, i32)>,
    fire_cooldown: u8,
    ufo: Option<Ufo>,
    ufo_timer: u32,
    tick_count: u32,
    score: u32,
    lives: u8,
    wave: u32,
    paused: bool,
    game_over: bool,
    rng: Rng,
    last_tick: Option<Instant>,
}

impl Default for InvadersGame {
    fn default() -> Self {
        Self::new()
    }
}

impl InvadersGame {
    /// Creates a fresh Sybil Invaders game.
    #[must_use]
    pub fn new() -> Self {
        Self::with_seed_internal(Rng::from_time())
    }

    /// Creates a deterministic Sybil Invaders game with a fixed PRNG seed (for tests).
    #[must_use]
    pub fn with_seed(seed: u64) -> Self {
        Self::with_seed_internal(Rng::with_seed(seed))
    }

    fn with_seed_internal(rng: Rng) -> Self {
        let mut game = Self {
            aliens: Vec::with_capacity(ALIEN_ROWS * ALIEN_COLS),
            alien_dir: 1,
            anim_frame: false,
            march_counter: 0,
            shields: [[[3; SHIELD_W]; SHIELD_H]; 3],
            player_x: (WIDTH - PLAYER_W) / 2,
            player_lasers: Vec::new(),
            alien_bolts: Vec::new(),
            fire_cooldown: 0,
            ufo: None,
            ufo_timer: 140,
            tick_count: 0,
            score: 0,
            lives: 3,
            wave: 1,
            paused: false,
            game_over: false,
            rng,
            last_tick: None,
        };
        game.reset_game();
        game
    }

    fn reset_game(&mut self) {
        self.score = 0;
        self.lives = 3;
        self.wave = 1;
        self.paused = false;
        self.game_over = false;
        self.last_tick = None;
        self.setup_wave(true);
    }

    fn setup_wave(&mut self, reset_shields: bool) {
        self.aliens.clear();
        let start_x = 4;
        let start_y = 2;
        for row in 0..ALIEN_ROWS {
            for col in 0..ALIEN_COLS {
                self.aliens.push(Alien {
                    alive: true,
                    row,
                    x: start_x + (col as i32) * ALIEN_STEP_X,
                    y: start_y + (row as i32) * ALIEN_STEP_Y,
                });
            }
        }
        self.alien_dir = 1;
        self.anim_frame = false;
        self.march_counter = 0;
        self.player_x = (WIDTH - PLAYER_W) / 2;
        self.player_lasers.clear();
        self.alien_bolts.clear();
        self.fire_cooldown = 0;
        self.ufo = None;
        self.ufo_timer = 110 + (self.rng.gen_range(90) as u32);
        if reset_shields {
            self.shields = [[[3; SHIELD_W]; SHIELD_H]; 3];
        }
    }

    /// Current score.
    #[must_use]
    pub fn score(&self) -> u32 {
        self.score
    }

    /// Remaining player lives.
    #[must_use]
    pub fn lives(&self) -> u8 {
        self.lives
    }

    /// Current wave number (starts at 1).
    #[must_use]
    pub fn wave(&self) -> u32 {
        self.wave
    }

    /// Number of surviving aliens in the current wave.
    #[must_use]
    pub fn alive_aliens(&self) -> usize {
        self.aliens.iter().filter(|a| a.alive).count()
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

    /// Fixed simulation tick cadence (65ms).
    #[must_use]
    pub const fn step_interval(&self) -> Duration {
        Duration::from_millis(65)
    }

    /// Number of ticks between alien formation marches (speeds up as aliens fall & waves rise).
    #[must_use]
    pub fn march_interval_ticks(&self) -> u32 {
        let alive = self.alive_aliens() as u32;
        let base = 2 + (alive / 5); // 9 ticks at 36 aliens down to 2 ticks at <5 aliens
        let wave_speedup = self.wave.saturating_sub(1).min(3);
        base.saturating_sub(wave_speedup).max(1)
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

        match key {
            ArcadeKey::Left => {
                self.player_x = (self.player_x - 2).max(0);
            }
            ArcadeKey::Right => {
                self.player_x = (self.player_x + 2).min(WIDTH - PLAYER_W);
            }
            ArcadeKey::Action | ArcadeKey::Up => {
                self.fire_player_laser();
            }
            _ => {}
        }
    }

    /// Fires a verification laser (`│`) from the player cannon if ready.
    pub fn fire_player_laser(&mut self) {
        if self.paused || self.game_over {
            return;
        }
        if self.fire_cooldown == 0 && self.player_lasers.len() < 2 {
            self.player_lasers.push((self.player_x + 1, PLAYER_Y - 1));
            self.fire_cooldown = 4;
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

    /// Executes one deterministic simulation tick.
    pub fn step(&mut self) {
        if self.paused || self.game_over {
            return;
        }

        self.tick_count = self.tick_count.wrapping_add(1);
        if self.fire_cooldown > 0 {
            self.fire_cooldown -= 1;
        }

        // 1. Advance player lasers upward
        self.step_player_lasers();

        // 2. Check wave clear
        if self.alive_aliens() == 0 {
            self.wave = self.wave.saturating_add(1);
            self.score = self.score.saturating_add(150);
            self.setup_wave(true);
            return;
        }

        // 3. Advance UFO across top row (moves every 2 ticks)
        self.step_ufo();

        // 4. Advance alien bolts downward (moves every 2 ticks)
        if self.tick_count.is_multiple_of(2) {
            self.step_alien_bolts();
        }
        if self.game_over {
            return;
        }

        // 5. Periodic alien return fire
        let fire_period = 14u32.saturating_sub(self.wave.min(7)).max(6);
        if self.tick_count.is_multiple_of(fire_period) {
            self.spawn_alien_bolt();
        }

        // 6. March alien formation
        self.march_counter += 1;
        if self.march_counter >= self.march_interval_ticks() {
            self.march_counter = 0;
            self.march_aliens();
        }
    }

    fn step_player_lasers(&mut self) {
        let lasers = std::mem::take(&mut self.player_lasers);
        let mut remaining = Vec::with_capacity(lasers.len());
        for (lx, ly) in lasers {
            // Check current cell before moving up, then move up 1 row
            if self.damage_shield(lx, ly) {
                continue;
            }
            if self.hit_ufo(lx, ly) || self.hit_alien(lx, ly) {
                continue;
            }

            let ny = ly - 1;
            if ny < 0 {
                continue;
            }
            if self.damage_shield(lx, ny) {
                continue;
            }
            if self.hit_ufo(lx, ny) || self.hit_alien(lx, ny) {
                continue;
            }
            remaining.push((lx, ny));
        }
        self.player_lasers = remaining;
    }

    fn step_alien_bolts(&mut self) {
        let bolts = std::mem::take(&mut self.alien_bolts);
        let mut remaining = Vec::with_capacity(bolts.len());
        for (bx, by) in bolts {
            let ny = by + 1;
            if ny >= HEIGHT {
                continue;
            }
            if self.damage_shield(bx, ny) {
                continue;
            }
            if ny == PLAYER_Y && bx >= self.player_x && bx < self.player_x + PLAYER_W {
                self.lives = self.lives.saturating_sub(1);
                if self.lives == 0 {
                    self.game_over = true;
                } else {
                    self.player_x = (WIDTH - PLAYER_W) / 2;
                    self.player_lasers.clear();
                }
                continue;
            }
            remaining.push((bx, ny));
        }
        self.alien_bolts = remaining;
    }

    fn step_ufo(&mut self) {
        if let Some(mut ufo) = self.ufo {
            if self.tick_count.is_multiple_of(2) {
                ufo.x += ufo.dir;
                if ufo.x + UFO_W <= 0 || ufo.x >= WIDTH {
                    self.ufo = None;
                    self.ufo_timer = 140 + (self.rng.gen_range(100) as u32);
                } else {
                    self.ufo = Some(ufo);
                }
            }
        } else if self.ufo_timer > 0 {
            self.ufo_timer -= 1;
        } else {
            let from_left = self.rng.gen_range(2) == 0;
            self.ufo = Some(Ufo {
                x: if from_left { 0 } else { WIDTH - UFO_W },
                dir: if from_left { 1 } else { -1 },
            });
        }
    }

    fn spawn_alien_bolt(&mut self) {
        if self.alien_bolts.len() >= 4 {
            return;
        }
        // Collect lowest alive alien in each column
        let mut shooters = Vec::with_capacity(ALIEN_COLS);
        for col in 0..ALIEN_COLS {
            let mut lowest: Option<&Alien> = None;
            for row in 0..ALIEN_ROWS {
                let a = &self.aliens[row * ALIEN_COLS + col];
                if a.alive {
                    lowest = Some(a);
                }
            }
            if let Some(a) = lowest {
                shooters.push((a.x + 1, a.y + 1));
            }
        }
        if !shooters.is_empty() {
            let idx = self.rng.gen_range(shooters.len());
            self.alien_bolts.push(shooters[idx]);
        }
    }

    fn march_aliens(&mut self) {
        let mut hit_edge = false;
        for a in &self.aliens {
            if !a.alive {
                continue;
            }
            let nx = a.x + self.alien_dir;
            if nx < 0 || nx + ALIEN_W > WIDTH {
                hit_edge = true;
                break;
            }
        }

        if hit_edge {
            self.alien_dir = -self.alien_dir;
            for a in &mut self.aliens {
                if a.alive {
                    a.y += 1;
                }
            }
        } else {
            for a in &mut self.aliens {
                if a.alive {
                    a.x += self.alien_dir;
                }
            }
        }
        self.anim_frame = !self.anim_frame;

        // Invaders breach shields -> immediate game over
        if self.aliens.iter().any(|a| a.alive && a.y >= SHIELD_Y) {
            self.game_over = true;
        }
    }

    fn hit_alien(&mut self, x: i32, y: i32) -> bool {
        for a in &mut self.aliens {
            if a.alive && y == a.y && x >= a.x && x < a.x + ALIEN_W {
                a.alive = false;
                let pts = ((ALIEN_ROWS - a.row) as u32) * 10;
                self.score = self.score.saturating_add(pts);
                return true;
            }
        }
        false
    }

    fn hit_ufo(&mut self, x: i32, y: i32) -> bool {
        if y == 0 {
            if let Some(ufo) = self.ufo {
                if x >= ufo.x && x < ufo.x + UFO_W {
                    self.ufo = None;
                    self.ufo_timer = 160 + (self.rng.gen_range(80) as u32);
                    self.score = self.score.saturating_add(100);
                    return true;
                }
            }
        }
        false
    }

    fn damage_shield(&mut self, x: i32, y: i32) -> bool {
        if y < SHIELD_Y || y >= SHIELD_Y + (SHIELD_H as i32) {
            return false;
        }
        let sy = (y - SHIELD_Y) as usize;
        for (idx, &sx0) in SHIELD_XS.iter().enumerate() {
            if x >= sx0 && x < sx0 + (SHIELD_W as i32) {
                let sx = (x - sx0) as usize;
                if self.shields[idx][sy][sx] > 0 {
                    self.shields[idx][sy][sx] -= 1;
                    return true;
                }
            }
        }
        false
    }

    fn alien_sprite(row: usize, frame: bool) -> &'static str {
        match (row, frame) {
            (0, false) => "/^\\",
            (0, true) => "\\v/",
            (1, false) => "{o}",
            (1, true) => "{0}",
            (2, false) => "<#>",
            (2, true) => ">#<",
            (_, false) => "=v=",
            (_, true) => "=^=",
        }
    }

    fn alien_color(row: usize, theme: &ArcadeTheme) -> &'static str {
        match row {
            0 => theme.danger,
            1 => theme.warn,
            2 => theme.accent,
            _ => theme.soft,
        }
    }

    /// Renders the Sybil Invaders playfield and status bar as ANSI-styled lines.
    #[must_use]
    pub fn render_lines(&self, best_score: u32, theme: &ArcadeTheme) -> Vec<String> {
        let w = WIDTH as usize;
        let h = HEIGHT as usize;
        let mut lines = Vec::with_capacity(h + 4);

        let lives_str = "▲".repeat(self.lives as usize);
        lines.push(format!(
            "{}{BOLD}SYBIL INVADERS{}  {}SCORE{} {}{:>4}{}  {}BEST{} {}{:>4}{}  {}W{}{}  {}{:<3}{}",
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
            theme.primary,
            lives_str,
            RESET
        ));

        lines.push(format!("{}┌{}┐{}", theme.border, "─".repeat(w), RESET));

        // Build character + color grid for clean 1-column rendering
        let mut grid: Vec<Vec<(char, &'static str, bool)>> = vec![vec![(' ', "", false); w]; h];

        // 1. Shields
        for (idx, &sx0) in SHIELD_XS.iter().enumerate() {
            for (sy, shield_row) in self.shields[idx].iter().enumerate() {
                for (sx, &hp) in shield_row.iter().enumerate() {
                    if hp > 0 {
                        let ch = match hp {
                            3 => '▓',
                            2 => '▒',
                            _ => '░',
                        };
                        let gx = (sx0 as usize) + sx;
                        let gy = (SHIELD_Y as usize) + sy;
                        if gx < w && gy < h {
                            grid[gy][gx] = (ch, theme.primary, false);
                        }
                    }
                }
            }
        }

        // 2. Bonus UFO
        if let Some(ufo) = self.ufo {
            for (i, ch) in "<=O=>".chars().enumerate() {
                let gx = ufo.x + (i as i32);
                if (0..WIDTH).contains(&gx) {
                    grid[0][gx as usize] = (ch, theme.warn, true);
                }
            }
        }

        // 3. Aliens
        for a in &self.aliens {
            if !a.alive || a.y < 0 || a.y >= HEIGHT {
                continue;
            }
            let sprite = Self::alien_sprite(a.row, self.anim_frame);
            let col = Self::alien_color(a.row, theme);
            for (i, ch) in sprite.chars().enumerate() {
                let gx = a.x + (i as i32);
                if (0..WIDTH).contains(&gx) {
                    grid[a.y as usize][gx as usize] = (ch, col, false);
                }
            }
        }

        // 4. Projectiles
        for &(lx, ly) in &self.player_lasers {
            if (0..WIDTH).contains(&lx) && (0..HEIGHT).contains(&ly) {
                grid[ly as usize][lx as usize] = ('│', theme.bright, true);
            }
        }
        for &(bx, by) in &self.alien_bolts {
            if (0..WIDTH).contains(&bx) && (0..HEIGHT).contains(&by) {
                grid[by as usize][bx as usize] = ('⇣', theme.danger, true);
            }
        }

        // 5. Player cannon
        if !self.game_over {
            for (i, ch) in "_^_".chars().enumerate() {
                let gx = self.player_x + (i as i32);
                if (0..WIDTH).contains(&gx) {
                    grid[PLAYER_Y as usize][gx as usize] = (ch, theme.primary, true);
                }
            }
        }

        for (y, grid_row) in grid.iter().enumerate() {
            if self.game_over && (y == h / 2 - 1 || y == h / 2 || y == h / 2 + 1) {
                let text = if y == h / 2 - 1 {
                    center_plain("SYBIL BREACH", w)
                } else if y == h / 2 {
                    center_plain(
                        &format!("FINAL SCORE: {} (WAVE {})", self.score, self.wave),
                        w,
                    )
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
                lines.push(format!(
                    "{}│{}{BOLD}{}{}{}│{}",
                    theme.border, theme.warn, text, RESET, theme.border, RESET
                ));
                continue;
            }

            let mut row = String::with_capacity(w * 12);
            let _ = write!(row, "{}│{}", theme.border, RESET);
            for &(ch, col, bold) in grid_row {
                if ch == ' ' {
                    row.push(' ');
                } else if bold {
                    let _ = write!(row, "{col}{BOLD}{ch}{RESET}");
                } else {
                    let _ = write!(row, "{col}{ch}{RESET}");
                }
            }
            let _ = write!(row, "{}│{}", theme.border, RESET);
            lines.push(row);
        }

        lines.push(format!("{}└{}┘{}", theme.border, "─".repeat(w), RESET));
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn laser_hits_alien_and_scores() {
        let mut g = InvadersGame::with_seed(1);
        let target = g.aliens[3 * ALIEN_COLS]; // bottom-left alien (row 3 -> 10 pts)
        g.player_lasers.push((target.x + 1, target.y + 1));
        g.step();
        assert!(!g.aliens[3 * ALIEN_COLS].alive);
        assert_eq!(g.score(), 10);
        assert_eq!(g.alive_aliens(), ALIEN_ROWS * ALIEN_COLS - 1);
    }

    #[test]
    fn bunker_erodes_from_both_laser_and_bolt() {
        let mut g = InvadersGame::with_seed(2);
        let sx = SHIELD_XS[0];
        assert_eq!(g.shields[0][1][0], 3);

        // Player laser hits bottom of shield 0
        g.player_lasers.push((sx, SHIELD_Y + 1));
        g.step();
        assert_eq!(g.shields[0][1][0], 2);

        // Alien bolt hits top of shield 0
        assert_eq!(g.shields[0][0][0], 3);
        g.alien_bolts.push((sx, SHIELD_Y - 1));
        g.tick_count = 1; // so next step makes tick_count = 2 (even -> bolts move)
        g.step();
        assert_eq!(g.shields[0][0][0], 2);
    }

    #[test]
    fn ufo_hit_awards_100_points() {
        let mut g = InvadersGame::with_seed(3);
        g.ufo = Some(Ufo { x: 10, dir: 1 });
        g.player_lasers.push((12, 1));
        g.step();
        assert!(g.ufo.is_none());
        assert_eq!(g.score(), 100);
    }

    #[test]
    fn alien_wave_progression_and_speedup() {
        let mut g = InvadersGame::with_seed(4);
        let full_interval = g.march_interval_ticks();
        // Kill all but 1 alien
        for a in g.aliens.iter_mut().skip(1) {
            a.alive = false;
        }
        let fast_interval = g.march_interval_ticks();
        assert!(fast_interval < full_interval);

        // Kill the last alien -> triggers Wave 2!
        let last = g.aliens[0];
        g.player_lasers.push((last.x + 1, last.y + 1));
        g.step();
        assert_eq!(g.wave(), 2);
        assert_eq!(g.alive_aliens(), ALIEN_ROWS * ALIEN_COLS);
        // Row 0 alien (+40) + wave clear bonus (+150)
        assert_eq!(g.score(), 190);
    }

    #[test]
    fn shield_breach_triggers_game_over() {
        let mut g = InvadersGame::with_seed(5);
        g.aliens[0].y = SHIELD_Y;
        g.march_aliens();
        assert!(g.is_game_over());
    }

    #[test]
    fn render_smoke_test() {
        let g = InvadersGame::with_seed(6);
        let lines = g.render_lines(750, &ArcadeTheme::default());
        assert_eq!(lines.len(), (HEIGHT as usize) + 3);
    }
}
