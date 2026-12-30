//! When a source besides the peers is asked (`docs/ideas/swarm-client-part9.md`): not on
//! every read while it does not deliver.
//!
//! Each kind of data (state, blocks, transactions) has a [`Gate`] of its own. Open, every
//! read asks the source first. [`SLOW_MISSES`] reads in a row that cost the caller time
//! and brought nothing close it: the reads then go to the peers at once. After a wait,
//! which doubles from [`FIRST_WAIT`] to [`LONGEST_WAIT`] with every failure, the next
//! read is tried on the source beside the caller, who does not wait for it; the first
//! answer opens the gate again.
//!
//! A miss that came back at once costs nothing and says little (the block is not in the
//! dataset, the node has no peers yet): it neither closes the gate nor opens it. Whether
//! an answer is stale is not decided here but by the block asked for (`ElReader`'s
//! source point, `ExecAnchor::serve_latest_at`).

use super::blocksource::{self, BlockSource};
use super::statesource::{self, AccountValues, StateSource};
use super::txsource::{self, TxSource};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// A read that brought nothing after this long cost its caller time.
const SLOW: Duration = Duration::from_millis(500);

/// Slow misses in a row that close an open gate.
const SLOW_MISSES: u32 = 3;

/// How long a gate that just closed stays closed, and the longest it ever does.
pub const FIRST_WAIT: Duration = Duration::from_secs(5);
pub const LONGEST_WAIT: Duration = Duration::from_secs(300);

/// What a read tried on the source beside its caller may take.
const TRIAL: Duration = Duration::from_secs(15);

/// A wait that doubles with every failure and starts over with a success.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backoff {
    until: Option<Instant>,
    failures: u32,
}

impl Backoff {
    /// Whether nothing is to be tried now.
    pub fn waits(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now < until)
    }

    pub fn failed(&mut self, now: Instant) {
        let wait = FIRST_WAIT.saturating_mul(1 << self.failures.min(16)).min(LONGEST_WAIT);
        self.failures = self.failures.saturating_add(1);
        self.until = Some(now + wait);
    }

    pub fn succeeded(&mut self) {
        *self = Self::default();
    }
}

#[derive(Default)]
struct State {
    /// Slow misses in a row while open.
    slow: u32,
    closed: bool,
    backoff: Backoff,
    /// A read is being tried on the source beside its caller.
    trying: bool,
}

/// What a read does with the source.
#[derive(Debug, PartialEq, Eq)]
enum Turn {
    /// Asks it first.
    Ask,
    /// Goes to the peers, and is tried on the source beside.
    Try,
    /// Goes to the peers.
    Skip,
}

/// Whether one kind of data (`kind`, for the log) is asked of its source now.
struct Gate {
    kind: &'static str,
    state: Mutex<State>,
}

impl Gate {
    fn turn(&self) -> Turn {
        let Ok(mut state) = self.state.lock() else { return Turn::Skip };
        if !state.closed {
            return Turn::Ask;
        }
        if state.trying || state.backoff.waits(Instant::now()) {
            return Turn::Skip;
        }
        state.trying = true;
        Turn::Try
    }

    /// A read asked first ended after `took`, with an answer or without.
    fn asked(&self, answered: bool, took: Duration) {
        tracing::trace!(kind = self.kind, answered, ms = took.as_millis() as u64, "read from the source first");
        let Ok(mut state) = self.state.lock() else { return };
        if answered {
            // Also one that was on its way when the gate closed. A trial still on its
            // way keeps its mark.
            *state = State { trying: state.trying, ..State::default() };
        } else if took >= SLOW && !state.closed {
            state.slow += 1;
            if state.slow >= SLOW_MISSES {
                state.closed = true;
                state.backoff.failed(Instant::now());
                tracing::debug!(kind = self.kind, "the source brought nothing, slowly, several times in a row: the peers are asked for a while");
            }
        }
    }

    /// The read tried beside its caller ended.
    fn tried(&self, answered: bool) {
        tracing::debug!(kind = self.kind, answered, "the source was tried again");
        let Ok(mut state) = self.state.lock() else { return };
        if answered {
            *state = State::default();
        } else {
            state.trying = false;
            state.backoff.failed(Instant::now());
        }
    }
}

type Answer<T> = Pin<Box<dyn Future<Output = Option<T>> + Send>>;

/// Tells the gate how a read asked first ended, also one whose caller stopped waiting (its
/// budget ran out, and it dropped the read).
struct Asked {
    gate: Arc<Gate>,
    since: Instant,
    answered: bool,
}

impl Drop for Asked {
    fn drop(&mut self) {
        self.gate.asked(self.answered, self.since.elapsed());
    }
}

/// Tells the gate that a trial ended, also one that was cut off with its runtime.
struct Tried {
    gate: Arc<Gate>,
    answered: bool,
}

impl Drop for Tried {
    fn drop(&mut self) {
        self.gate.tried(self.answered);
    }
}

fn through<T: Send + 'static>(gate: &Arc<Gate>, read: impl FnOnce() -> Answer<T>) -> Answer<T> {
    match gate.turn() {
        Turn::Ask => {
            let (gate, read) = (Arc::clone(gate), read());
            Box::pin(async move {
                let mut asked = Asked { gate, since: Instant::now(), answered: false };
                let answer = read.await;
                asked.answered = answer.is_some();
                answer
            })
        }
        Turn::Try => {
            let tried = Tried { gate: Arc::clone(gate), answered: false };
            // Outside a runtime there is nothing to try it on: `tried` says so.
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let read = read();
                runtime.spawn(async move {
                    // The whole of it: by its field alone, only the flag would move in here,
                    // and the trial would be over as it starts.
                    let mut tried = tried;
                    tried.answered = tokio::time::timeout(TRIAL, read).await.is_ok_and(|answer| answer.is_some());
                });
            }
            Box::pin(std::future::ready(None))
        }
        Turn::Skip => Box::pin(std::future::ready(None)),
    }
}

/// A source asked through a gate of its own.
pub struct Gated<S: ?Sized> {
    source: Arc<S>,
    gate: Arc<Gate>,
}

impl<S: ?Sized> Gated<S> {
    pub fn new(kind: &'static str, source: Arc<S>) -> Self {
        Gated { source, gate: Arc::new(Gate { kind, state: Mutex::default() }) }
    }
}

impl StateSource for Gated<dyn StateSource> {
    fn on(&self) -> bool {
        self.source.on()
    }

    fn latest_max_age_secs(&self) -> u64 {
        self.source.latest_max_age_secs()
    }

    fn account(&self, state_root: [u8; 32], block: u64, address: [u8; 20]) -> statesource::Answer<AccountValues> {
        through(&self.gate, || self.source.account(state_root, block, address))
    }

    fn storage(&self, state_root: [u8; 32], block: u64, address: [u8; 20], position: [u8; 32]) -> statesource::Answer<(AccountValues, Vec<u8>)> {
        through(&self.gate, || self.source.storage(state_root, block, address, position))
    }

    fn code(&self, state_root: [u8; 32], block: u64, address: [u8; 20]) -> statesource::Answer<Vec<u8>> {
        through(&self.gate, || self.source.code(state_root, block, address))
    }
}

impl BlockSource for Gated<dyn BlockSource> {
    fn on(&self) -> bool {
        self.source.on()
    }

    fn body(&self, number: u64, hash: [u8; 32]) -> blocksource::Answer {
        through(&self.gate, || self.source.body(number, hash))
    }

    fn receipts(&self, number: u64, hash: [u8; 32]) -> blocksource::Answer {
        through(&self.gate, || self.source.receipts(number, hash))
    }
}

impl TxSource for Gated<dyn TxSource> {
    fn on(&self) -> bool {
        self.source.on()
    }

    fn candidates(&self, hash: [u8; 32]) -> txsource::Answer {
        through(&self.gate, || self.source.candidates(hash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    /// Takes `takes` for every read, and answers while `up`.
    struct Source {
        asked: AtomicU32,
        up: AtomicBool,
        takes: Duration,
    }

    impl BlockSource for Source {
        fn body(&self, _: u64, _: [u8; 32]) -> blocksource::Answer {
            self.asked.fetch_add(1, Ordering::Relaxed);
            let (up, takes) = (self.up.load(Ordering::Relaxed), self.takes);
            Box::pin(async move {
                tokio::time::sleep(takes).await;
                up.then(|| vec![1])
            })
        }

        fn receipts(&self, number: u64, hash: [u8; 32]) -> blocksource::Answer {
            self.body(number, hash)
        }
    }

    fn source(up: bool, takes: Duration) -> (Arc<Source>, Gated<dyn BlockSource>) {
        let source = Arc::new(Source { asked: AtomicU32::new(0), up: AtomicBool::new(up), takes });
        (Arc::clone(&source), Gated::new("test", source as Arc<dyn BlockSource>))
    }

    /// A read as the reader makes it: at most three seconds.
    async fn read(gated: &Gated<dyn BlockSource>) -> (Option<Vec<u8>>, Duration) {
        let since = Instant::now();
        let got = tokio::time::timeout(Duration::from_secs(3), gated.body(1, [0; 32])).await.ok().flatten();
        (got, since.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_source_that_does_not_deliver_is_left_alone_for_longer_and_longer() {
        // Every read runs out its caller's budget: the caller drops it.
        let (src, gated) = source(false, Duration::from_secs(60));
        for _ in 0..SLOW_MISSES {
            assert_eq!(read(&gated).await.1, Duration::from_secs(3));
        }
        let mut asked = SLOW_MISSES;
        assert_eq!(src.asked.load(Ordering::Relaxed), asked);
        for wait in [5, 10, 20, 40, 80, 160, 300, 300] {
            // Nothing is asked, and nothing waited for, until the wait is over.
            tokio::time::sleep(Duration::from_secs(wait - 1)).await;
            assert_eq!(read(&gated).await, (None, Duration::ZERO));
            assert_eq!(src.asked.load(Ordering::Relaxed), asked, "asked within {wait} s");
            tokio::time::sleep(Duration::from_secs(2)).await;
            // One read is tried beside its caller; the next ones meanwhile are not.
            for _ in 0..3 {
                assert_eq!(read(&gated).await, (None, Duration::ZERO));
            }
            asked += 1;
            tokio::time::sleep(TRIAL).await;
            assert_eq!(src.asked.load(Ordering::Relaxed), asked, "one trial after {wait} s");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_answer_opens_the_gate_and_starts_the_waits_over() {
        let (src, gated) = source(false, Duration::from_secs(1));
        for _ in 0..SLOW_MISSES {
            assert_eq!(read(&gated).await, (None, Duration::from_secs(1)));
        }
        // Two waits long, then the source is back.
        tokio::time::sleep(FIRST_WAIT).await;
        read(&gated).await;
        tokio::time::sleep(Duration::from_secs(12)).await;
        src.up.store(true, Ordering::Relaxed);
        assert_eq!(read(&gated).await, (None, Duration::ZERO), "tried beside this read");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(read(&gated).await, (Some(vec![1]), Duration::from_secs(1)));
        // Down again: the misses are counted from none, the wait is the first one.
        src.up.store(false, Ordering::Relaxed);
        for _ in 0..SLOW_MISSES {
            assert_eq!(read(&gated).await, (None, Duration::from_secs(1)));
        }
        let asked = src.asked.load(Ordering::Relaxed);
        assert_eq!(read(&gated).await, (None, Duration::ZERO));
        tokio::time::sleep(FIRST_WAIT).await;
        read(&gated).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(src.asked.load(Ordering::Relaxed), asked + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn quick_misses_and_misses_between_answers_do_not_close_it() {
        let (src, gated) = source(false, Duration::from_millis(5));
        for n in 1..=20 {
            assert_eq!(read(&gated).await.0, None);
            assert_eq!(src.asked.load(Ordering::Relaxed), n, "asked every time");
        }
        let (src, gated) = source(false, Duration::from_secs(1));
        for n in 1..=20u32 {
            src.up.store(n % SLOW_MISSES == 0, Ordering::Relaxed);
            read(&gated).await;
            assert_eq!(src.asked.load(Ordering::Relaxed), n, "an answer now and then keeps it open");
        }
    }
}
