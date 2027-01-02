//! When a source besides the peers is asked (`docs/ideas/swarm-client-part9.md`): not on
//! every read while it does not deliver.
//!
//! State has a [`Gate`], and blocks have two, one for the newest blocks and one for all
//! others: the newest are often asked for before their publisher has written them, which
//! says nothing about the older ones. Open, every read asks the source first.
//! [`SLOW_MISSES`] reads one after the other that cost the caller time and brought nothing
//! close it: the reads then go to the peers at once. After a wait, which doubles from
//! [`FIRST_WAIT`] to [`LONGEST_WAIT`] with every failure, the next read is tried on the
//! source beside the caller, who does not wait for it; an answer as fast as a caller would
//! wait for opens the gate again. For state it is not a read that is tried but the source
//! itself, at the newest block it holds ([`StateSource::try_at`]): while its gate is closed
//! `latest` is the light client's head, which it does not hold yet.
//!
//! What does not count: a miss that came back at once (the block is not in the dataset, the
//! node has no peers yet: it cost nothing), a read whose caller left before its time was up,
//! and all but one of the misses of reads that ran at the same time (one call may read many
//! slots). Whether an answer is stale is not decided here but by the block asked for
//! (`ElReader`'s source point, `ExecAnchor::serve_latest_at`).
//!
//! The transaction index has no gate: it is asked for a hash the peers' scan did not find,
//! so there is nobody to go to in its place, and once in a while for each hash.

use super::blocksource::{self, BlockSource};
use super::statesource::{self, AccountValues, StateSource};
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

/// How long the callers wait for a read of state (the source's own bound) and of a block's
/// file (`reader`'s budget): what a trial has too, so that a source slower than its callers
/// wait does not open the gate for them.
const STATE_BUDGET: Duration = Duration::from_secs(2);
const BLOCK_BUDGET: Duration = Duration::from_secs(3);
/// A read dropped this close to the end of its budget ran out of it.
const NEARLY: Duration = Duration::from_millis(100);

/// A block younger than this is one of the newest.
const NEWEST: Duration = Duration::from_secs(180);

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
    /// Slow misses in a row while open, and when the last one ended.
    slow: u32,
    missed: Option<Instant>,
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
    /// How long a caller waits for one read.
    budget: Duration,
    state: Mutex<State>,
}

impl Gate {
    fn new(kind: &'static str, budget: Duration) -> Arc<Self> {
        Arc::new(Gate { kind, budget, state: Mutex::default() })
    }

    fn open(&self) -> bool {
        self.state.lock().is_ok_and(|state| !state.closed)
    }

    fn start_over(&self) {
        if let Ok(mut state) = self.state.lock() {
            *state = State { trying: state.trying, ..State::default() };
        }
    }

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

    /// A read asked first at `since` gave an answer.
    fn answered(&self, since: Instant) {
        tracing::trace!(kind = self.kind, ms = since.elapsed().as_millis() as u64, "read from the source first: answered");
        crate::quiet::hit();
        // Also one that was on its way when the gate closed. A trial still on its way
        // keeps its mark.
        if let Ok(mut state) = self.state.lock() {
            *state = State { trying: state.trying, ..State::default() };
        }
    }

    /// A read asked first at `since` gave none.
    fn missed(&self, since: Instant, (what, why): (&'static str, &'static str)) {
        let (now, took) = (Instant::now(), since.elapsed());
        tracing::trace!(kind = self.kind, ms = took.as_millis() as u64, "read from the source first: nothing");
        crate::quiet::miss(what, why, took);
        let Ok(mut state) = self.state.lock() else { return };
        // Of the reads that ran at the same time, the first miss stands for all.
        if took < SLOW || state.closed || state.missed.is_some_and(|last| since < last) {
            return;
        }
        state.missed = Some(now);
        state.slow += 1;
        if state.slow >= SLOW_MISSES {
            state.closed = true;
            state.backoff.failed(now);
            tracing::debug!(kind = self.kind, "the source brought nothing, slowly, several times in a row: the peers are asked for a while");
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
            // Unless a read that was still on its way opened the gate meanwhile.
            if state.closed {
                state.backoff.failed(Instant::now());
            }
        }
    }
}

type Answer<T> = Pin<Box<dyn Future<Output = Option<T>> + Send>>;

/// Tells the gate of a read whose caller stopped waiting because its budget ran out: it
/// drops the read. One dropped earlier was given up for a reason of the caller's own.
struct Asked {
    gate: Arc<Gate>,
    /// What is read, and what a miss says ([`crate::quiet::Miss`]).
    what: (&'static str, &'static str),
    since: Instant,
    ended: bool,
}

impl Drop for Asked {
    fn drop(&mut self) {
        if !self.ended && self.since.elapsed() + NEARLY >= self.gate.budget {
            self.gate.missed(self.since, self.what);
        }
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

/// Tries `read` on the source with nobody waiting for it: the turn [`Turn::Try`].
fn try_beside<T: Send + 'static, U: Send + 'static>(
    gate: &Arc<Gate>,
    read: impl FnOnce() -> Answer<T>,
    good: impl FnOnce(T) -> Option<U> + Send + 'static,
) {
    let tried = Tried { gate: Arc::clone(gate), answered: false };
    // Outside a runtime there is nothing to try it on: `tried` says so.
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        let read = read();
        runtime.spawn(async move {
            // The whole of it: by its field alone, only the flag would move in here, and
            // the trial would be over as it starts.
            let mut tried = tried;
            let answer = tokio::time::timeout(tried.gate.budget, read).await.ok().flatten();
            tried.answered = answer.and_then(good).is_some();
        });
    }
}

/// `read` of `what` through `gate`; `good`: whether what it brought is what was asked for. An answer
/// that is not (a file that does not verify against the block) is a miss, and no answer.
fn through<T: Send + 'static, U: Send + 'static>(
    gate: &Arc<Gate>,
    what: (&'static str, &'static str),
    read: impl FnOnce() -> Answer<T>,
    good: impl FnOnce(T) -> Option<U> + Send + 'static,
) -> Answer<U> {
    match gate.turn() {
        Turn::Ask => {
            let (gate, read) = (Arc::clone(gate), read());
            Box::pin(async move {
                let mut asked = Asked { gate, what, since: Instant::now(), ended: false };
                let answer = read.await;
                let rejected = answer.is_some();
                let answer = answer.and_then(good);
                asked.ended = true;
                match &answer {
                    Some(_) => asked.gate.answered(asked.since),
                    None => {
                        if rejected {
                            tracing::debug!(kind = asked.gate.kind, "the source's answer does not verify");
                        }
                        asked.gate.missed(asked.since, asked.what);
                    }
                }
                answer
            })
        }
        Turn::Try => {
            crate::quiet::miss(what.0, "closed", Duration::ZERO);
            try_beside(gate, read, good);
            Box::pin(std::future::ready(None))
        }
        Turn::Skip => {
            crate::quiet::miss(what.0, "closed", Duration::ZERO);
            Box::pin(std::future::ready(None))
        }
    }
}

/// A read of state, as a try repeats it.
#[derive(Clone, Copy)]
enum StateRead {
    Account([u8; 20]),
    Storage([u8; 20], [u8; 32]),
    Code([u8; 20]),
}

impl StateRead {
    fn name(self) -> &'static str {
        match self {
            StateRead::Account(_) => "account",
            StateRead::Storage(..) => "storage",
            StateRead::Code(_) => "code",
        }
    }
}

/// A source of state asked through its gate.
pub struct GatedState {
    source: Arc<dyn StateSource>,
    gate: Arc<Gate>,
    /// The read asked for last, which is one of those that closed the gate: what a try
    /// repeats.
    last: Mutex<Option<StateRead>>,
}

impl GatedState {
    pub fn new(source: Arc<dyn StateSource>) -> Self {
        GatedState { source, gate: Gate::new("state", STATE_BUDGET), last: Mutex::default() }
    }

    /// The read `what` at `block`, asked first while the gate is open. A closed one is opened by
    /// [`StateSource::try_at`] alone.
    fn read<T: Send + 'static>(&self, what: StateRead, block: u64, read: impl FnOnce() -> Answer<T>) -> Answer<T> {
        if !self.gate.open() {
            crate::quiet::miss(what.name(), "closed", Duration::ZERO);
            return Box::pin(std::future::ready(None));
        }
        if let Ok(mut last) = self.last.lock() {
            *last = Some(what);
        }
        let why = if self.source.ahead(block) { crate::quiet::AHEAD } else { "nothing" };
        through(&self.gate, (what.name(), why), read, Some)
    }
}

impl StateSource for GatedState {
    fn on(&self) -> bool {
        self.source.on()
    }

    fn open(&self) -> bool {
        self.source.on() && self.gate.open()
    }

    fn try_at(&self, state_root: [u8; 32], block: u64) {
        if self.gate.open() || !self.source.on() {
            return;
        }
        let Some(last) = self.last.lock().ok().and_then(|last| *last) else { return };
        if self.gate.turn() == Turn::Try {
            match last {
                StateRead::Account(address) => try_beside(&self.gate, || self.source.account(state_root, block, address), Some),
                StateRead::Storage(address, position) => try_beside(&self.gate, || self.source.storage(state_root, block, address, position), Some),
                StateRead::Code(address) => try_beside(&self.gate, || self.source.code(state_root, block, address), Some),
            }
        }
    }

    fn start_over(&self) {
        self.gate.start_over();
    }

    fn latest_max_age_secs(&self) -> u64 {
        self.source.latest_max_age_secs()
    }

    fn account(&self, state_root: [u8; 32], block: u64, address: [u8; 20]) -> statesource::Answer<AccountValues> {
        self.read(StateRead::Account(address), block, || self.source.account(state_root, block, address))
    }

    fn storage(&self, state_root: [u8; 32], block: u64, address: [u8; 20], position: [u8; 32]) -> statesource::Answer<(AccountValues, Vec<u8>)> {
        self.read(StateRead::Storage(address, position), block, || self.source.storage(state_root, block, address, position))
    }

    fn code(&self, state_root: [u8; 32], block: u64, address: [u8; 20]) -> statesource::Answer<Vec<u8>> {
        self.read(StateRead::Code(address), block, || self.source.code(state_root, block, address))
    }
}

/// Which file of a block.
#[derive(Clone, Copy)]
pub enum File {
    Body,
    Receipts,
}

impl File {
    fn name(self) -> &'static str {
        match self {
            File::Body => "body",
            File::Receipts => "receipts",
        }
    }
}

/// A source of blocks asked through its gates, or, as the last resort, past them.
pub struct GatedBlocks {
    source: Arc<dyn BlockSource>,
    newest: Arc<Gate>,
    older: Arc<Gate>,
}

impl GatedBlocks {
    pub fn new(source: Arc<dyn BlockSource>) -> Self {
        GatedBlocks { source, newest: Gate::new("newest blocks", BLOCK_BUDGET), older: Gate::new("blocks", BLOCK_BUDGET) }
    }

    pub fn on(&self) -> bool {
        self.source.on()
    }

    /// As [`StateSource::start_over`].
    pub fn start_over(&self) {
        self.newest.start_over();
        self.older.start_over();
    }

    fn ask(&self, file: File, number: u64, hash: [u8; 32]) -> blocksource::Answer {
        match file {
            File::Body => self.source.body(number, hash),
            File::Receipts => self.source.receipts(number, hash),
        }
    }

    /// The file of the block `number` with `hash` and `timestamp`, as `check` makes it out
    /// of the source's bytes, if the source is to be asked first now and the bytes pass.
    pub fn first<U: Send + 'static>(
        &self,
        file: File,
        (number, hash, timestamp): (u64, [u8; 32], u64),
        check: impl FnOnce(Arc<Vec<u8>>) -> Option<U> + Send + 'static,
    ) -> Answer<U> {
        through(self.gate_of(timestamp), (file.name(), "nothing"), || self.ask(file, number, hash), check)
    }

    /// The receipts' bytes for a caller that asks for the body of the same block with
    /// [`Self::first`] at the same time, unless that goes to the peers. Their check needs
    /// the body, so they say nothing to the gate: the body's read alone decides.
    pub fn receipts_beside(&self, (number, hash, timestamp): (u64, [u8; 32], u64)) -> blocksource::Answer {
        if !self.gate_of(timestamp).open() {
            return Box::pin(std::future::ready(None));
        }
        self.ask(File::Receipts, number, hash)
    }

    /// The gate of a block with `timestamp`.
    fn gate_of(&self, timestamp: u64) -> &Arc<Gate> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        if now.saturating_sub(timestamp) < NEWEST.as_secs() { &self.newest } else { &self.older }
    }

    /// The file from the source whatever its gates say: no peer served it.
    pub fn at_last(&self, file: File, number: u64, hash: [u8; 32]) -> blocksource::Answer {
        self.ask(file, number, hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

    /// Takes `takes` milliseconds for every read, and answers while `up`.
    struct Source {
        asked: AtomicU32,
        up: AtomicBool,
        takes: AtomicU64,
    }

    impl Source {
        fn asked(&self) -> u32 {
            self.asked.load(Ordering::Relaxed)
        }
        fn set(&self, up: bool, takes: u64) {
            self.up.store(up, Ordering::Relaxed);
            self.takes.store(takes, Ordering::Relaxed);
        }
    }

    impl BlockSource for Source {
        fn body(&self, _: u64, _: [u8; 32]) -> blocksource::Answer {
            self.asked.fetch_add(1, Ordering::Relaxed);
            let (up, takes) = (self.up.load(Ordering::Relaxed), self.takes.load(Ordering::Relaxed));
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(takes)).await;
                up.then(|| Arc::new(vec![1]))
            })
        }

        fn receipts(&self, number: u64, hash: [u8; 32]) -> blocksource::Answer {
            self.body(number, hash)
        }
    }

    fn source(up: bool, takes: u64) -> (Arc<Source>, GatedBlocks) {
        let source = Arc::new(Source { asked: AtomicU32::new(0), up: AtomicBool::new(up), takes: AtomicU64::new(takes) });
        (Arc::clone(&source), GatedBlocks::new(source))
    }

    const OLD: u64 = 1_600_000_000;

    /// A read as the reader makes it, of a block of `timestamp`: whether it got the file,
    /// and how long that took.
    async fn read_at(blocks: &GatedBlocks, timestamp: u64) -> (bool, Duration) {
        let since = Instant::now();
        let read = blocks.first(File::Body, (1, [0; 32], timestamp), Some);
        let got = tokio::time::timeout(BLOCK_BUDGET, read).await.ok().flatten();
        (got.is_some(), since.elapsed())
    }

    async fn read(blocks: &GatedBlocks) -> (bool, Duration) {
        read_at(blocks, OLD).await
    }

    const AT_ONCE: (bool, Duration) = (false, Duration::ZERO);

    async fn secs(s: u64) {
        tokio::time::sleep(Duration::from_secs(s)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_source_that_does_not_deliver_is_left_alone_for_longer_and_longer() {
        // Every read runs out its caller's budget: the caller drops it.
        let (src, blocks) = source(false, 60_000);
        for _ in 0..SLOW_MISSES {
            assert_eq!(read(&blocks).await, (false, BLOCK_BUDGET));
        }
        let mut asked = SLOW_MISSES;
        for wait in [5, 10, 20, 40, 80, 160, 300, 300] {
            // Nothing is asked, and nothing waited for, until the wait is over.
            secs(wait - 1).await;
            assert_eq!(read(&blocks).await, AT_ONCE);
            assert_eq!(src.asked(), asked, "asked within {wait} s");
            secs(2).await;
            // One read is tried beside its caller; the next ones meanwhile are not.
            for _ in 0..3 {
                assert_eq!(read(&blocks).await, AT_ONCE);
            }
            asked += 1;
            tokio::time::sleep(BLOCK_BUDGET).await;
            assert_eq!(src.asked(), asked, "one trial after {wait} s");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_in_time_opens_the_gate_and_starts_the_waits_over() {
        let (src, blocks) = source(false, 1_000);
        for _ in 0..SLOW_MISSES {
            assert_eq!(read(&blocks).await, (false, Duration::from_secs(1)));
        }
        // One failed trial, then the source is back.
        secs(5).await;
        read(&blocks).await;
        secs(12).await;
        src.set(true, 1_000);
        assert_eq!(read(&blocks).await, AT_ONCE, "tried beside this read");
        secs(2).await;
        assert_eq!(read(&blocks).await, (true, Duration::from_secs(1)));
        // Down again: the misses are counted from none, the wait is the first one.
        src.set(false, 1_000);
        for _ in 0..SLOW_MISSES {
            assert_eq!(read(&blocks).await, (false, Duration::from_secs(1)));
        }
        let asked = src.asked();
        assert_eq!(read(&blocks).await, AT_ONCE);
        secs(5).await;
        read(&blocks).await;
        secs(1).await;
        assert_eq!(src.asked(), asked + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_source_slower_than_its_callers_wait_does_not_open_the_gate() {
        // It delivers, after five seconds: every read asked first loses its three.
        let (src, blocks) = source(true, 5_000);
        for _ in 0..SLOW_MISSES {
            assert_eq!(read(&blocks).await, (false, BLOCK_BUDGET));
        }
        for wait in [5, 10, 20] {
            secs(wait).await;
            assert_eq!(read(&blocks).await, AT_ONCE);
            secs(4).await;
            assert_eq!(read(&blocks).await, AT_ONCE, "still closed after a trial that took five seconds");
        }
        assert_eq!(src.asked(), SLOW_MISSES + 3);
    }

    #[tokio::test(start_paused = true)]
    async fn what_does_not_count_does_not_close_it() {
        // Quick misses.
        let (src, blocks) = source(false, 5);
        for _ in 0..20 {
            read(&blocks).await;
        }
        assert_eq!(src.asked(), 20);
        // Slow ones between answers.
        for n in 1..=20 {
            src.set(n % SLOW_MISSES == 0, 1_000);
            read(&blocks).await;
        }
        assert_eq!(src.asked(), 40);
        // Reads that ran at the same time: one miss, however many.
        src.set(true, 5);
        read(&blocks).await;
        src.set(false, 1_000);
        for _ in 0..SLOW_MISSES - 1 {
            futures::future::join_all((0..10).map(|_| read(&blocks))).await;
        }
        assert_eq!(read(&blocks).await.1, Duration::from_secs(1), "still asked first");
        // Reads whose caller left before the budget was up.
        let (src, blocks) = source(false, 60_000);
        for _ in 0..20 {
            let _ = tokio::time::timeout(Duration::from_millis(700), read(&blocks)).await;
        }
        assert_eq!(src.asked(), 20);
    }

    #[tokio::test(start_paused = true)]
    async fn files_that_do_not_verify_close_it_and_do_not_open_it() {
        let (src, blocks) = source(true, 1_000);
        let bad = || blocks.first(File::Body, (1, [0; 32], OLD), |_| None::<Vec<u8>>);
        for _ in 0..SLOW_MISSES {
            assert_eq!(bad().await, None);
        }
        assert_eq!(read(&blocks).await, AT_ONCE);
        secs(5).await;
        assert_eq!(bad().await, None);
        secs(2).await;
        assert_eq!(read(&blocks).await, AT_ONCE, "a trial whose file does not verify");
        assert_eq!(src.asked(), SLOW_MISSES + 1);
        // Nor do receipts asked for beside such a body, which nobody has checked yet.
        let (src, blocks) = source(true, 1_000);
        let bad = || blocks.first(File::Body, (1, [0; 32], OLD), |_| None::<Vec<u8>>);
        for _ in 0..SLOW_MISSES {
            let (receipts, body) = futures::future::join(blocks.receipts_beside((1, [0; 32], OLD)), bad()).await;
            assert_eq!((receipts, body), (Some(Arc::new(vec![1])), None));
        }
        assert_eq!(src.asked(), 2 * SLOW_MISSES);
        assert_eq!(blocks.receipts_beside((1, [0; 32], OLD)).await, None);
        assert_eq!(read(&blocks).await, AT_ONCE);
        assert_eq!(src.asked(), 2 * SLOW_MISSES, "neither is asked for while it is closed");
    }

    /// State at block 7 only, which `up` decides; asked at any other, nothing at once.
    struct AtSeven(Source);

    impl StateSource for AtSeven {
        fn account(&self, _: [u8; 32], block: u64, _: [u8; 20]) -> statesource::Answer<AccountValues> {
            let read = self.0.body(0, [0; 32]);
            Box::pin(async move {
                let values = AccountValues { exists: false, nonce: 0, balance: vec![], storage_root: [0; 32], code_hash: [0; 32] };
                if block != 7 {
                    return None;
                }
                read.await.map(|_| values)
            })
        }
        /// No slot is ever delivered.
        fn storage(&self, _: [u8; 32], _: u64, _: [u8; 20], _: [u8; 32]) -> statesource::Answer<(AccountValues, Vec<u8>)> {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                None
            })
        }
        fn code(&self, _: [u8; 32], _: u64, _: [u8; 20]) -> statesource::Answer<Vec<u8>> {
            Box::pin(std::future::ready(None))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_state_source_is_tried_at_its_own_block_and_not_by_reads_of_the_head() {
        let src = Arc::new(AtSeven(Source { asked: 0.into(), up: false.into(), takes: 1_000.into() }));
        let gated = GatedState::new(src.clone());
        for _ in 0..SLOW_MISSES {
            assert!(gated.open());
            assert!(gated.account([0; 32], 7, [1; 20]).await.is_none());
        }
        assert!(!gated.open(), "`latest` is not served at its block now");
        src.0.set(true, 1_000);
        // Reads at the head, a block it does not hold, neither try it nor wait.
        secs(60).await;
        let asked = src.0.asked();
        for _ in 0..10 {
            assert!(gated.account([0; 32], 9, [1; 20]).await.is_none());
        }
        assert_eq!(src.0.asked(), asked);
        assert!(!gated.open());
        // At its own block it is, once a wait, with nobody waiting.
        gated.try_at([0; 32], 7);
        gated.try_at([0; 32], 7);
        secs(2).await;
        assert_eq!(src.0.asked(), asked + 1);
        assert!(gated.open());
        assert!(gated.account([0; 32], 7, [1; 20]).await.is_some());
        // Starting over opens a closed gate at once.
        src.0.set(false, 1_000);
        for _ in 0..SLOW_MISSES {
            gated.account([0; 32], 7, [1; 20]).await;
        }
        assert!(!gated.open());
        gated.start_over();
        assert!(gated.open());
        // A gate that slot reads closed is not opened by an account that comes out.
        src.0.set(true, 100);
        for _ in 0..SLOW_MISSES {
            assert!(gated.storage([0; 32], 7, [1; 20], [2; 32]).await.is_none());
        }
        for wait in [5, 10, 20] {
            secs(wait).await;
            gated.try_at([0; 32], 7);
            secs(2).await;
            assert!(!gated.open());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_newest_blocks_close_their_own_gate_only_and_the_last_resort_passes_any() {
        let (src, blocks) = source(false, 1_000);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        for _ in 0..SLOW_MISSES {
            read_at(&blocks, now).await;
        }
        assert_eq!(read_at(&blocks, now).await, AT_ONCE);
        src.set(true, 1_000);
        assert!(read(&blocks).await.0, "an older block is asked for as before");
        assert_eq!(read_at(&blocks, now).await, AT_ONCE);
        assert!(blocks.at_last(File::Receipts, 1, [0; 32]).await.is_some());
    }
}
