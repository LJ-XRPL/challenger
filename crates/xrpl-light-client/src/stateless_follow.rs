//! Cursor over quorum ledgers for the stateless tx-set fetch.
//!
//! One worker owns `in_flight`. Before it clears that flag it looks again, and
//! it only clears the flag if it still owns it. A ledger that arrives during a
//! fetch is therefore handled by the same worker, or by the worker that won
//! the flag, instead of being dropped.
//!
//! The cursor latches the first observed tip and does not walk back to
//! sequence 1. After that it takes every ledger in order. A ledger whose header
//! is not ready yet stays put while it is still the tip. Once the tip has moved
//! past it, the gap is counted and the cursor advances.
//!
//! If the cursor falls more than [`DEFAULT_MAX_LAG`] ledgers behind the tip
//! (for example after several fetches ran into their deadline), it jumps to
//! the tip and counts the ledgers it passed over, so the backlog stays bounded.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use tracing::warn;

/// Ledgers the cursor may trail the tip by before it jumps to the tip.
///
/// The verifier in `xrpl-light-core` keeps the last 256 quorum-validated headers and
/// quorum hashes, dropping the oldest first. A cursor 256 behind would find its ledger
/// already gone and count it as `skipped_missing` instead of jumping. 64 (about four
/// minutes of ledgers) keeps the cursor well inside that window, so the jump fires first,
/// the counters name the real cause, and results are at most a few minutes stale.
pub(crate) const DEFAULT_MAX_LAG: u32 = 64;

/// Highest lag still reported as [`FollowHealth::Live`]: the ledger being verified plus
/// the one that closed during it.
pub(crate) const LIVE_MAX_LAG: u32 = 2;

/// Highest lag reported as [`FollowHealth::CatchingUp`], about one minute of ledgers.
/// Beyond it the verifier is not keeping up and the state is [`FollowHealth::Lagging`].
pub(crate) const CATCHING_UP_MAX_LAG: u32 = 16;

/// How far the cursor trails the tip, as shown in status JSON and the TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FollowHealth {
    /// Stateless verification is disabled.
    Off,
    /// Enabled, but no quorum tip has been seen yet.
    Starting,
    /// At most [`LIVE_MAX_LAG`] ledgers behind the tip.
    Live,
    /// At most [`CATCHING_UP_MAX_LAG`] ledgers behind the tip.
    CatchingUp,
    /// More than [`CATCHING_UP_MAX_LAG`] ledgers behind the tip.
    Lagging,
}

impl FollowHealth {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Starting => "starting",
            Self::Live => "live",
            Self::CatchingUp => "catching_up",
            Self::Lagging => "lagging",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FollowStep {
    Verify(u32),
    SkipMissing(u32),
    Idle,
}

#[derive(Debug)]
pub(crate) struct FollowState {
    next_seq: u32,
    /// Ledger a worker is verifying right now. It is not counted as skipped by a lag jump.
    in_progress: Option<u32>,
    max_lag: u32,
    skipped_missing: u64,
    skipped_lag: u64,
}

impl FollowState {
    pub(crate) fn new() -> Self {
        Self::with_max_lag(DEFAULT_MAX_LAG)
    }

    pub(crate) fn with_max_lag(max_lag: u32) -> Self {
        Self {
            next_seq: 0,
            in_progress: None,
            max_lag,
            skipped_missing: 0,
            skipped_lag: 0,
        }
    }

    pub(crate) fn skipped_missing(&self) -> u64 {
        self.skipped_missing
    }

    pub(crate) fn skipped_lag(&self) -> u64 {
        self.skipped_lag
    }

    /// Ledgers from the last one the cursor finished with (verified, failed or skipped)
    /// up to `tip`. `0` means caught up. `None` before the first tip is latched.
    pub(crate) fn lag(&self, tip: u32) -> Option<u32> {
        if self.next_seq == 0 || tip == 0 {
            return None;
        }
        Some(tip.saturating_add(1).saturating_sub(self.next_seq))
    }

    pub(crate) fn health(&self, enabled: bool, tip: u32) -> FollowHealth {
        if !enabled {
            return FollowHealth::Off;
        }
        match self.lag(tip) {
            None => FollowHealth::Starting,
            Some(lag) if lag <= LIVE_MAX_LAG => FollowHealth::Live,
            Some(lag) if lag <= CATCHING_UP_MAX_LAG => FollowHealth::CatchingUp,
            Some(_) => FollowHealth::Lagging,
        }
    }

    /// Latches `tip` on the first observation, and jumps to `tip` when the cursor
    /// trails it by more than `max_lag`. `None` means there is nothing to do.
    pub(crate) fn begin_turn(&mut self, tip: u32) -> Option<u32> {
        if tip == 0 {
            return None;
        }
        if self.next_seq == 0 {
            self.next_seq = tip;
        }
        let lag = tip.saturating_sub(self.next_seq);
        if lag > self.max_lag {
            let in_progress = u32::from(self.in_progress == Some(self.next_seq));
            let skipped = lag - in_progress;
            self.skipped_lag = self.skipped_lag.saturating_add(u64::from(skipped));
            warn!(
                from = self.next_seq,
                to = tip,
                skipped,
                total = self.skipped_lag,
                "stateless-verify: cursor fell behind, jumping to the tip"
            );
            self.next_seq = tip;
        }
        if self.next_seq > tip {
            None
        } else {
            Some(self.next_seq)
        }
    }

    pub(crate) fn classify(seq: u32, ready: bool, tip: u32) -> FollowStep {
        if ready {
            FollowStep::Verify(seq)
        } else if seq < tip {
            FollowStep::SkipMissing(seq)
        } else {
            FollowStep::Idle
        }
    }

    pub(crate) fn begin_verify(&mut self, seq: u32) {
        self.in_progress = Some(seq);
    }

    pub(crate) fn advance(&mut self, seq: u32) {
        self.in_progress = None;
        let next = seq.saturating_add(1);
        if next > self.next_seq {
            self.next_seq = next;
        }
    }

    pub(crate) fn note_skip(&mut self, seq: u32) {
        self.in_progress = None;
        self.skipped_missing = self.skipped_missing.saturating_add(1);
        self.advance(seq);
    }
}

pub(crate) fn try_claim(flag: &AtomicBool) -> bool {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

struct FlightOwner<'a> {
    flag: &'a AtomicBool,
    owned: bool,
}

impl<'a> FlightOwner<'a> {
    fn assume(flag: &'a AtomicBool) -> Self {
        Self { flag, owned: true }
    }

    #[cfg(test)]
    fn try_begin(flag: &'a AtomicBool) -> Option<Self> {
        try_claim(flag).then(|| Self { flag, owned: true })
    }

    fn release(&mut self) {
        if self.owned {
            self.flag.store(false, Ordering::Release);
            self.owned = false;
        }
    }

    fn reclaim(&mut self) -> bool {
        if self.owned {
            return true;
        }
        if try_claim(self.flag) {
            self.owned = true;
            true
        } else {
            false
        }
    }
}

impl Drop for FlightOwner<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

fn lock(follow: &Mutex<FollowState>) -> std::sync::MutexGuard<'_, FollowState> {
    follow
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) async fn drive<Tip, TipFut, Ready, ReadyFut, Verify, VerifyFut>(
    follow: &Mutex<FollowState>,
    in_flight: &AtomicBool,
    mut tip: Tip,
    mut ready: Ready,
    mut verify: Verify,
) where
    Tip: FnMut() -> TipFut,
    TipFut: Future<Output = u32>,
    Ready: FnMut(u32) -> ReadyFut,
    ReadyFut: Future<Output = bool>,
    Verify: FnMut(u32) -> VerifyFut,
    VerifyFut: Future<Output = bool>,
{
    let mut owner = FlightOwner::assume(in_flight);
    loop {
        let step = classify(follow, &mut tip, &mut ready).await;
        if matches!(step, FollowStep::Idle) {
            owner.release();
            let step = classify(follow, &mut tip, &mut ready).await;
            if matches!(step, FollowStep::Idle) || !owner.reclaim() {
                break;
            }
            apply(follow, step, &mut verify).await;
        } else {
            apply(follow, step, &mut verify).await;
        }
    }
}

async fn classify<Tip, TipFut, Ready, ReadyFut>(
    follow: &Mutex<FollowState>,
    tip: &mut Tip,
    ready: &mut Ready,
) -> FollowStep
where
    Tip: FnMut() -> TipFut,
    TipFut: Future<Output = u32>,
    Ready: FnMut(u32) -> ReadyFut,
    ReadyFut: Future<Output = bool>,
{
    let tip_now = tip().await;
    let seq = { lock(follow).begin_turn(tip_now) };
    let Some(seq) = seq else {
        return FollowStep::Idle;
    };
    let is_ready = ready(seq).await;
    let tip_now = tip().await;
    FollowState::classify(seq, is_ready, tip_now)
}

async fn apply<Verify, VerifyFut>(
    follow: &Mutex<FollowState>,
    step: FollowStep,
    verify: &mut Verify,
) where
    Verify: FnMut(u32) -> VerifyFut,
    VerifyFut: Future<Output = bool>,
{
    match step {
        FollowStep::Idle => {}
        FollowStep::Verify(seq) => {
            lock(follow).begin_verify(seq);
            let attempted = verify(seq).await;
            if attempted {
                lock(follow).advance(seq);
            } else {
                let skipped = {
                    let mut state = lock(follow);
                    state.note_skip(seq);
                    state.skipped_missing()
                };
                warn!(
                    seq,
                    skipped, "stateless-verify: header not cached, ledger skipped"
                );
            }
        }
        FollowStep::SkipMissing(seq) => {
            let skipped = {
                let mut state = lock(follow);
                state.note_skip(seq);
                state.skipped_missing()
            };
            warn!(
                seq,
                skipped, "stateless-verify: header not cached, ledger skipped"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn first_observation_latches_the_live_tip_and_does_not_jump_ahead() {
        let mut follow = FollowState::new();
        assert_eq!(follow.begin_turn(0), None);
        assert_eq!(follow.begin_turn(10), Some(10));
        assert_eq!(follow.begin_turn(12), Some(10));
        assert_eq!(FollowState::classify(10, false, 10), FollowStep::Idle);
        assert_eq!(
            FollowState::classify(10, false, 12),
            FollowStep::SkipMissing(10)
        );
        follow.note_skip(10);
        assert_eq!(follow.skipped_missing(), 1);
        assert_eq!(follow.begin_turn(12), Some(11));
        assert_eq!(FollowState::classify(11, true, 12), FollowStep::Verify(11));
        follow.advance(11);
        follow.advance(12);
        assert_eq!(follow.begin_turn(12), None);
        assert_eq!(follow.next_seq, 13);
    }

    #[test]
    fn cursor_jumps_to_the_tip_when_it_falls_more_than_max_lag_behind() {
        let mut follow = FollowState::with_max_lag(4);
        assert_eq!(follow.begin_turn(10), Some(10));
        follow.advance(10);
        // Lag of exactly max_lag is still walked in order.
        assert_eq!(follow.begin_turn(15), Some(11));
        assert_eq!(follow.skipped_lag(), 0);
        // Lag of max_lag + 1 jumps and counts every ledger passed over.
        assert_eq!(follow.begin_turn(16), Some(16));
        assert_eq!(follow.skipped_lag(), 5);
        assert_eq!(follow.skipped_missing(), 0);
        assert_eq!(FollowState::new().max_lag, DEFAULT_MAX_LAG);
    }

    #[test]
    fn lag_and_health_follow_the_cursor() {
        let mut follow = FollowState::new();
        assert_eq!(follow.health(false, 100), FollowHealth::Off);
        assert_eq!(follow.lag(100), None);
        assert_eq!(follow.health(true, 100), FollowHealth::Starting);

        // Latched on tip 100, not yet done: one ledger outstanding.
        assert_eq!(follow.begin_turn(100), Some(100));
        assert_eq!(follow.lag(100), Some(1));
        follow.advance(100);
        assert_eq!(follow.lag(100), Some(0));
        assert_eq!(follow.health(true, 100), FollowHealth::Live);

        assert_eq!(follow.health(true, 100 + LIVE_MAX_LAG), FollowHealth::Live);
        assert_eq!(
            follow.health(true, 100 + LIVE_MAX_LAG + 1),
            FollowHealth::CatchingUp
        );
        assert_eq!(
            follow.health(true, 100 + CATCHING_UP_MAX_LAG),
            FollowHealth::CatchingUp
        );
        assert_eq!(
            follow.health(true, 100 + CATCHING_UP_MAX_LAG + 1),
            FollowHealth::Lagging
        );
        assert_eq!(FollowHealth::CatchingUp.as_str(), "catching_up");
    }

    #[test]
    fn lag_jump_during_a_verify_does_not_count_the_ledger_being_verified() {
        let mut follow = FollowState::with_max_lag(4);
        assert_eq!(follow.begin_turn(10), Some(10));
        follow.begin_verify(10);
        // A trigger arrives while ledger 10 is being verified and the tip is 6 ahead.
        assert_eq!(follow.begin_turn(16), Some(16));
        // 11..=15 were passed over; 10 is being verified.
        assert_eq!(follow.skipped_lag(), 5);
        follow.advance(10);
        assert_eq!(follow.begin_turn(16), Some(16));
        assert_eq!(follow.skipped_lag(), 5);
    }

    #[tokio::test]
    async fn slow_fetch_does_not_build_an_unbounded_backlog() {
        let tip = AtomicU32::new(1);
        let verified = Mutex::new(Vec::new());
        let follow = Mutex::new(FollowState::new());
        let flag = AtomicBool::new(false);
        assert!(try_claim(&flag));
        drive(
            &follow,
            &flag,
            || {
                let tip = &tip;
                async move { tip.load(Ordering::SeqCst) }
            },
            |_| async move { true },
            |seq| {
                let tip = &tip;
                let verified = &verified;
                async move {
                    if seq == 1 {
                        // One slow fetch: ~1000 ledgers close meanwhile.
                        tip.store(1001, Ordering::SeqCst);
                    }
                    verified.lock().expect("verified").push(seq);
                    true
                }
            },
        )
        .await;
        assert_eq!(*verified.lock().expect("verified"), vec![1, 1001]);
        let state = follow.lock().expect("follow");
        assert_eq!(state.skipped_lag(), 999);
        assert_eq!(state.next_seq, 1002);
    }

    #[test]
    fn releasing_the_flag_does_not_clear_the_worker_that_won_it() {
        let flag = AtomicBool::new(false);
        let mut owner = FlightOwner::try_begin(&flag).expect("first owner");
        assert!(FlightOwner::try_begin(&flag).is_none());
        owner.release();
        assert!(!flag.load(Ordering::SeqCst));
        let winner = FlightOwner::try_begin(&flag).expect("winner");
        assert!(!owner.reclaim());
        drop(owner);
        assert!(flag.load(Ordering::SeqCst));
        drop(winner);
        assert!(!flag.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn ledger_arriving_during_verify_is_drained_by_the_same_worker() {
        let tip = AtomicU32::new(1);
        let verified = Mutex::new(Vec::new());
        let follow = Mutex::new(FollowState::new());
        let flag = AtomicBool::new(false);
        assert!(try_claim(&flag));
        drive(
            &follow,
            &flag,
            || {
                let tip = &tip;
                async move { tip.load(Ordering::SeqCst) }
            },
            |_| async move { true },
            |seq| {
                let tip = &tip;
                let flag = &flag;
                let verified = &verified;
                async move {
                    if seq == 1 {
                        assert!(!try_claim(flag), "a second fetch must not start");
                        tip.store(3, Ordering::SeqCst);
                    }
                    verified.lock().expect("verified").push(seq);
                    true
                }
            },
        )
        .await;
        assert_eq!(*verified.lock().expect("verified"), vec![1, 2, 3]);
        assert_eq!(follow.lock().expect("follow").skipped_missing(), 0);
        assert!(!flag.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn ledger_that_appears_after_the_worker_goes_idle_is_not_dropped() {
        // classify reads the tip twice per non-idle step. Calls 0 and 1 still
        // report ledger 1 (the in-flight fetch). Call 2 is the check after that
        // fetch, while the tip is still 1, so the worker goes idle. Call 3 is
        // the recheck after the flag is released, and ledger 2 is visible.
        let calls = AtomicU32::new(0);
        let verified = Mutex::new(Vec::new());
        let follow = Mutex::new(FollowState::new());
        let flag = AtomicBool::new(false);
        assert!(try_claim(&flag));
        drive(
            &follow,
            &flag,
            || {
                let calls = &calls;
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    if n < 3 {
                        1
                    } else {
                        2
                    }
                }
            },
            |_| async move { true },
            |seq| {
                let verified = &verified;
                async move {
                    verified.lock().expect("verified").push(seq);
                    true
                }
            },
        )
        .await;
        assert_eq!(*verified.lock().expect("verified"), vec![1, 2]);
        assert!(!flag.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn tip_waiting_on_its_parent_is_not_skipped() {
        let follow = Mutex::new(FollowState::new());
        let flag = AtomicBool::new(false);
        let verified = AtomicU32::new(0);
        assert!(try_claim(&flag));
        drive(
            &follow,
            &flag,
            || async { 8 },
            |_| async { false },
            |_| {
                let verified = &verified;
                async move {
                    verified.fetch_add(1, Ordering::SeqCst);
                    true
                }
            },
        )
        .await;
        assert_eq!(verified.load(Ordering::SeqCst), 0);
        let state = follow.lock().expect("follow");
        assert_eq!(state.skipped_missing(), 0);
        assert_eq!(state.next_seq, 8);
        assert!(!flag.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn missing_header_behind_the_tip_is_counted_and_the_rest_still_run() {
        let tip = AtomicU32::new(1);
        let verified = Mutex::new(Vec::new());
        let follow = Mutex::new(FollowState::new());
        let flag = AtomicBool::new(false);
        assert!(try_claim(&flag));
        drive(
            &follow,
            &flag,
            || {
                let tip = &tip;
                async move { tip.load(Ordering::SeqCst) }
            },
            |seq| async move { seq != 2 },
            |seq| {
                let tip = &tip;
                let verified = &verified;
                async move {
                    if seq == 1 {
                        tip.store(3, Ordering::SeqCst);
                    }
                    verified.lock().expect("verified").push(seq);
                    true
                }
            },
        )
        .await;
        assert_eq!(*verified.lock().expect("verified"), vec![1, 3]);
        assert_eq!(follow.lock().expect("follow").skipped_missing(), 1);
        assert_eq!(follow.lock().expect("follow").next_seq, 4);
    }

    #[tokio::test]
    async fn vanished_header_is_counted_and_the_following_ledger_still_runs() {
        let verified = Mutex::new(Vec::new());
        let follow = Mutex::new(FollowState::new());
        follow.lock().expect("follow").begin_turn(1);
        let flag = AtomicBool::new(false);
        assert!(try_claim(&flag));
        drive(
            &follow,
            &flag,
            || async { 2 },
            |_| async { true },
            |seq| {
                let verified = &verified;
                async move {
                    if seq == 1 {
                        return false;
                    }
                    verified.lock().expect("verified").push(seq);
                    true
                }
            },
        )
        .await;
        assert_eq!(*verified.lock().expect("verified"), vec![2]);
        let state = follow.lock().expect("follow");
        assert_eq!(state.skipped_missing(), 1);
        assert_eq!(state.next_seq, 3);
    }
}
