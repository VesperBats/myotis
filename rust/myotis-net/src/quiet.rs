//! Quiet mode, an experiment of the measuring build (docs/how-it-works/p2p-overhead.md, "Quiet
//! mode"): while Swarm has answered every read for some time, the engine stops looking for
//! peers and keeps only a few of them; a read Swarm does not answer brings them back.
//!
//! No release host turns it on. Without [`enable`], which only the recorder calls
//! (`myotis-engine/src/measure.rs`, feature `measure`), every function here is one atomic load
//! and [`active`] is always false. Like [`crate::observe`] it is process-wide: one network at
//! a time while measuring.
//!
//! It changes how many peers are asked, never how an answer is checked.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// The misses counted together ([`Config::misses`]) are those of the last minute.
const MISS_WINDOW: Duration = Duration::from_secs(60);

/// Misses this soon after one another are one: a call reads many slots at the same time.
const SAME_MISS: Duration = Duration::from_secs(2);

/// Finality rounds in a row that brought nothing verified before the peers are wanted back.
const CL_FAILED_ROUNDS: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Whether the engine acts on it. If not, it only reports when it would have been quiet.
    pub enforce: bool,
    /// How long Swarm must have answered every read.
    pub after: Duration,
    /// Execution peers kept.
    pub el_peers: usize,
    /// Consensus peers asked for finality each slot.
    pub cl_peers: usize,
    /// Misses within [`MISS_WINDOW`] that end it. The kept peers serve what is missed, so a
    /// single one is no reason to bring the others back.
    pub misses: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config { enforce: false, after: Duration::from_secs(120), el_peers: 2, cl_peers: 3, misses: 2 }
    }
}

/// What the observer is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Changed(Change),
    Missed(Miss),
}

/// A read that went past Swarm to the peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Miss {
    /// What was read.
    pub what: &'static str,
    pub why: &'static str,
    /// How long Swarm was waited for.
    pub took: Duration,
}

/// Quiet mode began or ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub on: bool,
    pub why: &'static str,
}

/// Reads Swarm was asked for first, since [`enable`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub on: bool,
    pub hits: u64,
    /// Without those of a block newer than what Swarm held ([`Counts::ahead`]).
    pub misses: u64,
    pub ahead: u64,
}

struct Machine {
    cfg: Config,
    counts: Counts,
    /// When the first answer came after the last interruption.
    clean_since: Option<Instant>,
    /// When the misses of the last minute were, those counted as one by their first.
    missed: VecDeque<Instant>,
    cl_failed: u32,
}

impl Machine {
    fn new(cfg: Config) -> Self {
        Machine { cfg, counts: Counts::default(), clean_since: None, missed: VecDeque::new(), cl_failed: 0 }
    }

    /// Begins only on an answer, so never on a host that merely reads nothing.
    fn hit(&mut self, now: Instant) -> Option<Change> {
        self.counts.hits += 1;
        let since = *self.clean_since.get_or_insert(now);
        if self.counts.on || now.saturating_duration_since(since) < self.cfg.after {
            return None;
        }
        self.counts.on = true;
        self.cl_failed = 0;
        Some(Change { on: true, why: "answered" })
    }

    fn miss(&mut self, now: Instant) -> Option<Change> {
        self.counts.misses += 1;
        self.missed.retain(|&at| now.saturating_duration_since(at) < MISS_WINDOW);
        // From the first of them: misses that keep coming are not one for ever.
        if self.missed.back().is_some_and(|&first| now.saturating_duration_since(first) < SAME_MISS) {
            return None;
        }
        self.missed.push_back(now);
        if self.missed.len() < self.cfg.misses as usize { None } else { self.leave("miss") }
    }

    fn leave(&mut self, why: &'static str) -> Option<Change> {
        self.clean_since = None;
        self.missed.clear();
        std::mem::take(&mut self.counts.on).then_some(Change { on: false, why })
    }

    fn cl_round(&mut self, verified: bool) -> Option<Change> {
        self.cl_failed = if verified { 0 } else { self.cl_failed + 1 };
        if self.counts.on && self.cl_failed >= CL_FAILED_ROUNDS { self.leave("no CL answer") } else { None }
    }
}

struct Quiet {
    cfg: Config,
    machine: Mutex<Machine>,
    observer: fn(Event),
}

static QUIET: OnceLock<Quiet> = OnceLock::new();
/// Quiet now, and enforced.
static ACTIVE: AtomicBool = AtomicBool::new(false);
static CHANGED: Notify = Notify::const_new();

/// Starts following the reads; `observer` is told of every change and miss. False if it runs already.
pub fn enable(cfg: Config, observer: fn(Event)) -> bool {
    QUIET.set(Quiet { cfg, machine: Mutex::new(Machine::new(cfg)), observer }).is_ok()
}

fn step(f: impl FnOnce(&mut Machine) -> Option<Change>) {
    let Some(quiet) = QUIET.get() else { return };
    let change = {
        let mut machine = quiet.machine.lock().unwrap_or_else(|e| e.into_inner());
        let change = f(&mut machine);
        if let Some(change) = change {
            // Under the lock, so that two changes cannot be stored in the wrong order.
            ACTIVE.store(change.on && quiet.cfg.enforce, Ordering::Relaxed);
        }
        change
    };
    if let Some(change) = change {
        tracing::info!(on = change.on, why = change.why, enforced = quiet.cfg.enforce, "quiet mode");
        CHANGED.notify_waiters();
        (quiet.observer)(Event::Changed(change));
    }
}

/// Swarm answered a read.
pub(crate) fn hit() {
    step(|m| m.hit(Instant::now()));
}

/// The `why` of a miss that only says the block is newer than what Swarm holds so far. It
/// counts for nothing: every new block is, for some seconds.
pub(crate) const AHEAD: &str = "ahead";

/// A read of `what` that Swarm is meant to answer goes to the peers.
pub(crate) fn miss(what: &'static str, why: &'static str, took: Duration) {
    if let Some(quiet) = QUIET.get() {
        (quiet.observer)(Event::Missed(Miss { what, why, took }));
    }
    if why == AHEAD {
        step(|m| {
            m.counts.ahead += 1;
            None
        });
    } else {
        step(|m| m.miss(Instant::now()));
    }
}

/// The peers are wanted back for a reason other than a miss.
pub fn wake(why: &'static str) {
    step(|m| m.leave(why));
}

/// A finality round of the peers ended.
pub(crate) fn cl_round(verified: bool) {
    step(|m| m.cl_round(verified));
}

pub fn counts() -> Option<Counts> {
    QUIET.get().map(|q| q.machine.lock().unwrap_or_else(|e| e.into_inner()).counts)
}

/// Whether the engine is to hold back now.
#[inline]
pub(crate) fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// `normal` execution peers, or the few kept while quiet.
pub(crate) fn el_target(normal: usize) -> usize {
    limit(normal, |cfg| cfg.el_peers)
}

/// `normal` consensus peers asked at once, or the few while quiet.
pub(crate) fn cl_fanout(normal: usize) -> usize {
    limit(normal, |cfg| cfg.cl_peers)
}

fn limit(normal: usize, kept: fn(&Config) -> usize) -> usize {
    match QUIET.get() {
        Some(quiet) if active() => normal.min(kept(&quiet.cfg)),
        _ => normal,
    }
}

/// Resolves once [`active`] is no longer `was`: at once if it changed meanwhile.
pub(crate) async fn changed_from(was: bool) {
    loop {
        let mut changed = std::pin::pin!(CHANGED.notified());
        // Registered before the look, so that a change in between is not lost.
        changed.as_mut().enable();
        if active() != was {
            return;
        }
        changed.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: Option<Change> = Some(Change { on: true, why: "answered" });

    fn machine(misses: u32) -> (Machine, Instant) {
        (Machine::new(Config { enforce: true, misses, ..Config::default() }), Instant::now())
    }

    fn s(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    #[test]
    fn it_begins_on_an_answer_once_every_read_was_answered_for_long_enough() {
        let (mut m, t) = machine(1);
        assert_eq!(m.hit(t), None);
        assert_eq!(m.hit(t + s(119)), None);
        assert_eq!(m.hit(t + s(120)), ON);
        assert_eq!(m.hit(t + s(121)), None, "said once");
        assert!(m.counts.on);
    }

    #[test]
    fn a_miss_ends_it_and_starts_the_wait_over() {
        let (mut m, t) = machine(1);
        m.hit(t);
        assert_eq!(m.miss(t + s(100)), None);
        assert_eq!(m.hit(t + s(121)), None, "the miss interrupted it");
        assert_eq!(m.hit(t + s(241)), ON);
        assert_eq!(m.miss(t + s(242)), Some(Change { on: false, why: "miss" }));
        assert_eq!(m.miss(t + s(243)), None);
        assert_eq!(m.counts, Counts { on: false, hits: 3, misses: 3, ahead: 0 });
    }

    #[test]
    fn only_misses_close_together_count_when_several_are_allowed() {
        let (mut m, t) = machine(2);
        m.hit(t);
        assert_eq!(m.miss(t + s(10)), None);
        assert_eq!(m.hit(t + s(120)), ON, "one miss alone does not interrupt");
        assert_eq!(m.miss(t + s(130)), None, "the first one is too long ago");
        assert_eq!(m.miss(t + s(150)), Some(Change { on: false, why: "miss" }));
    }

    #[test]
    fn the_last_minute_moves_along_with_the_misses() {
        let (mut m, t) = machine(3);
        m.hit(t);
        assert_eq!(m.hit(t + s(120)), ON);
        assert_eq!(m.miss(t + s(121)), None);
        assert_eq!(m.miss(t + s(180)), None);
        assert_eq!(m.miss(t + s(182)), None, "the first is more than a minute ago");
        assert_eq!(m.miss(t + s(185)), Some(Change { on: false, why: "miss" }));
    }

    #[test]
    fn misses_at_the_same_time_are_one() {
        let (mut m, t) = machine(2);
        m.hit(t);
        assert_eq!(m.hit(t + s(120)), ON);
        for ms in [0, 10, 1_500] {
            assert_eq!(m.miss(t + s(121) + Duration::from_millis(ms)), None);
        }
        assert_eq!(m.miss(t + s(151)), Some(Change { on: false, why: "miss" }));
        assert_eq!(m.miss(t + s(151)), None, "already over");
        assert_eq!(m.counts.misses, 5);
    }

    #[test]
    fn misses_that_keep_coming_end_it() {
        let (mut m, t) = machine(2);
        m.hit(t);
        assert_eq!(m.hit(t + s(120)), ON);
        assert_eq!(m.miss(t + s(121)), None);
        assert_eq!(m.miss(t + s(122)), None);
        assert_eq!(m.miss(t + s(123)), Some(Change { on: false, why: "miss" }));
    }

    #[test]
    fn two_rounds_without_a_consensus_answer_end_it() {
        let (mut m, t) = machine(1);
        m.cl_round(false);
        m.cl_round(false);
        m.hit(t);
        assert_eq!(m.hit(t + s(120)), ON);
        assert_eq!(m.cl_round(false), None, "rounds from before do not count");
        assert_eq!(m.cl_round(true), None);
        assert_eq!(m.cl_round(false), None);
        assert_eq!(m.cl_round(false), Some(Change { on: false, why: "no CL answer" }));
    }

    #[test]
    fn nothing_is_held_back_unless_enabled() {
        hit();
        miss("account", "nothing", Duration::ZERO);
        assert!(!active());
        assert_eq!((el_target(8), cl_fanout(16)), (8, 16));
        assert_eq!(counts(), None);
    }
}
