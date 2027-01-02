//! Accounts, storage slots and code from the state1 dataset on Swarm
//! (`docs/ideas/swarm-client-part3.md`): the engine's [`StateSource`], asked by the reader
//! before it fetches a proof from a peer.
//!
//! **What it answers is verified here, against the state root it is given.** The reader
//! crate's [`VersionRead`] rebuilds that root from the records read, or ends: an account's
//! values come out only when the trie under the attested root holds them. A slot
//! ([`SlotRead`]) is proved against the storage root of the account so proved, a code
//! ([`CodeRead`]) against its code hash. The catalog and
//! the dataset's `ready` record say where to look and how far the dataset reaches; neither
//! is proof of anything, and a wrong one costs a read its Swarm answer, never its
//! correctness.
//!
//! **It never chooses the block.** It answers for the block and root it is asked for, when
//! the dataset holds that block and the read ends within its budget; otherwise it answers
//! `None`, and the reader asks the peers for the same block. So `latest` is the same block
//! whoever answers.
//!
//! **It never makes a read wait for Swarm beyond its budget**, and not at all where the
//! answer is known to be `None`: switched off, no catalog entry for the block, a block
//! above the newest `ready` record known (a probe for a newer one then runs in the
//! background), a node that is not ready, or no fetch permit free in time.
//!
//! The node cannot cancel a lookup, so a read that gives up at its deadline leaves its
//! lookups running. They are bounded by [`PERMITS`] (the probe for the `ready` record runs
//! beside them, nine lookups, one probe at a time), and what they bring still lands in the
//! record cache: base records and slices never change, so the next read finds them.

use crate::swarmfetch::{FetchError, Fetcher, RawChunks};
use myotis_net::el::statesource::{AccountValues, Answer, StateSource};
use myotis_swarm_reader::alloy_primitives::{keccak256, Address, B256, U256};
use myotis_swarm_reader::catalog::{Catalogs, Coverage, Part, View};
use myotis_swarm_reader::state1::account::Account;
use myotis_swarm_reader::state1::sproof::{code_needed, has_storage};
use myotis_swarm_reader::state1::sread::{check_code_chunks, Code};
use myotis_swarm_reader::state1::step::{read_over, CodeRead, Need, SlotRead, VersionRead};
use myotis_swarm_reader::state1::storage;
use myotis_swarm_reader::state1::versions::{self, Ready};
use myotis_swarm_reader::state1::vread::OpenVersion;
use myotis_net::el::sourcegate::Backoff;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tokio::time::Instant;

/// What one read may take before the peers are asked: below their hedge delay (3 s), so a
/// read Swarm does not answer costs less than one silent peer.
pub const BUDGET: Duration = Duration::from_secs(2);

/// Lookups in the node at once, the abandoned ones of reads that gave up included. A
/// reader's node keeps 24 peers; measured on mainnet (2026-12-28), a cold read's whole wave
/// of about 60 lookups at once had many of them fail ("all peers failed", streams closed).
const PERMITS: usize = 32;

/// Records kept. A cold account read is 55 to 105 of them, most shared with every other
/// read at the same block and many with reads at later blocks.
const CACHED: usize = 4096;

/// Accounts proved and kept, with the version each was proved at: a slot or code read
/// right after an account read (`eth_getCode`, a call's storage) does not prove it again.
const PROVED: usize = 256;

/// How long a record that was not delivered is not asked for again.
const MISS_KEPT: Duration = Duration::from_secs(20);

/// The same for a lookup that failed (every peer asked failed or closed its stream): that
/// says nothing about the record, and the next peers may have it.
const FAILURE_KEPT: Duration = Duration::from_secs(1);

/// The `ready` record is looked for at the current slot and this many before it.
const READY_BACK: u64 = 8;

/// How long the `ready` record of a slot that was not found is not asked for again: the
/// slot of the clock and the one before it, whose record may still be written (some
/// seconds into its slot, or a little late); and an older one, which is found only when
/// its publisher catches up.
const READY_MISS_NEW: Duration = Duration::from_secs(4);
const READY_MISS_OLD: Duration = Duration::from_secs(30);

/// Lookups in a row that find no `ready` record before they are made less and less often
/// ([`Backoff`]): two or three are ordinary, since a slot's record is written some
/// seconds into the slot, and so are a few more over slots without a block.
const READY_DRY: u32 = 12;

/// What one lookup of a `ready` record may take: a miss can take the node half a minute,
/// and its own bound is a minute.
const READY_LOOKUP: Duration = Duration::from_secs(40);

/// Clock and chain: what the `ready` probe needs to name the current slot.
#[derive(Debug, Clone, Copy)]
pub struct Slots {
    pub chain: u64,
    pub genesis_time: u64,
    pub seconds_per_slot: u64,
}

impl Slots {
    /// Ethereum mainnet's beacon chain.
    pub const MAINNET: Slots = Slots { chain: 1, genesis_time: 1_606_824_023, seconds_per_slot: 12 };

    pub(crate) fn at(&self, now: u64) -> u64 {
        now.saturating_sub(self.genesis_time) / self.seconds_per_slot.max(1)
    }
}

#[derive(Default)]
struct Records {
    held: HashMap<B256, Vec<u8>>,
    /// Being fetched now.
    flying: HashSet<B256>,
    /// Not delivered or failed, and until when it is not asked for again.
    missed: HashMap<B256, (Instant, Miss)>,
}

/// Why a record was not read.
#[derive(Clone, Copy, PartialEq)]
enum Miss {
    /// The network does not hold it, as far as the node could tell.
    NotDelivered,
    /// The lookup failed, which says nothing about the record.
    Failed,
}

#[derive(Default)]
struct Reach {
    /// The newest `ready` record found.
    ready: Option<Ready>,
    /// The newest slot a `ready` record was found at: no older slot is asked for.
    at: Option<u64>,
    /// The slots whose record is being looked for now. Each lookup is its own: one
    /// that takes long holds back no other slot.
    flying: HashSet<u64>,
    /// The slots whose record was not found, and until when each is not asked for again.
    missed: HashMap<u64, Instant>,
    /// Lookups in a row that found no record, and, from [`READY_DRY`] on, how long none
    /// is made: a publisher that stopped, or a node that finds nothing.
    dry: u32,
    quiet: Backoff,
}

struct Inner<S: RawChunks> {
    fetch: Fetcher<S>,
    slots: Slots,
    now: Box<dyn Fn() -> u64 + Send + Sync>,
    on: AtomicBool,
    catalogs: Mutex<Catalogs>,
    /// When the catalog feed was last tried, unix seconds: the try itself is the reader
    /// crate's to count, on the copy a refresh runs on, and is not merged back.
    catalog_tried: Mutex<Option<u64>>,
    /// Counts the installs: only the keeper of the newest one says the node is no longer
    /// wanted.
    installs: std::sync::atomic::AtomicU64,
    records: Mutex<Records>,
    /// The chunks of long codes, by their address.
    chunks: Mutex<Records>,
    /// Accounts proved, by state root and key hash.
    proved: Mutex<HashMap<(B256, B256), (OpenVersion, Option<Account>)>>,
    /// Signalled when a fetch ends, either way.
    landed: Notify,
    permits: Arc<Semaphore>,
    reach: Mutex<Reach>,
}

/// The state reader. Cheap to clone: the clones share everything.
pub struct SwarmState<S: RawChunks>(Arc<Inner<S>>);

impl<S: RawChunks> Clone for SwarmState<S> {
    fn clone(&self) -> Self {
        SwarmState(Arc::clone(&self.0))
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl<S: RawChunks> SwarmState<S> {
    /// A reader over `fetch`, with these catalogs, switched off.
    pub fn new(fetch: Fetcher<S>, slots: Slots, catalogs: Catalogs) -> Self {
        Self::with_clock(fetch, slots, catalogs, Box::new(unix_now))
    }

    pub(crate) fn with_clock(fetch: Fetcher<S>, slots: Slots, catalogs: Catalogs, now: Box<dyn Fn() -> u64 + Send + Sync>) -> Self {
        SwarmState(Arc::new(Inner {
            fetch,
            slots,
            now,
            on: AtomicBool::new(false),
            catalogs: Mutex::new(catalogs),
            catalog_tried: Mutex::new(None),
            installs: std::sync::atomic::AtomicU64::new(0),
            records: Mutex::default(),
            chunks: Mutex::default(),
            proved: Mutex::default(),
            landed: Notify::new(),
            permits: Arc::new(Semaphore::new(PERMITS)),
            reach: Mutex::default(),
        }))
    }

    /// Switches the reader on or off. Off, every read is `None` at once.
    pub fn set_on(&self, on: bool) {
        self.0.on.store(on, Ordering::Relaxed);
    }

    /// The catalogs.
    #[cfg(test)]
    pub fn catalogs(&self) -> &Mutex<Catalogs> {
        &self.0.catalogs
    }

    /// The checked reads this reader goes through, for the engine's other readers of
    /// the datasets.
    pub(crate) fn fetcher(&self) -> &Fetcher<S> {
        &self.0.fetch
    }

    /// The chain whose datasets this reader reads.
    pub(crate) fn chain(&self) -> u64 {
        self.0.slots.chain
    }

    /// The owner of the live head dataset, if it holds optimistic updates.
    pub(crate) fn optimistic_owner(&self) -> Option<Address> {
        let catalogs = self.0.catalogs.lock().ok()?;
        let current = catalogs.current()?;
        let entry = View::new(current.catalog, self.0.slots.chain, (self.0.now)()).head()?;
        entry.kinds.contains(&(myotis_swarm_reader::lc1::record::Kind::Optimistic as u64)).then_some(entry.owner)
    }

    /// The owner of the light-client dataset (lc1) for sync-committee period `period`,
    /// if the catalog in use names one that has records of `kind`.
    pub(crate) fn lc_owner(&self, period: u64, kind: u8) -> Option<Address> {
        let catalogs = self.0.catalogs.lock().ok()?;
        let current = catalogs.current()?;
        let entry = View::new(current.catalog, self.0.slots.chain, (self.0.now)()).light_client(period)?;
        entry.kinds.contains(&u64::from(kind)).then_some(entry.owner)
    }

    /// The owner of the block dataset (blocks1) entry that holds block `n`, if the
    /// catalog in use names one.
    pub(crate) fn blocks_owner(&self, n: u64) -> Option<Address> {
        let catalogs = self.0.catalogs.lock().ok()?;
        let current = catalogs.current()?;
        let entry = View::new(current.catalog, self.0.slots.chain, (self.0.now)()).block(n)?;
        // Header records, plain or with packed files.
        entry.kinds.iter().any(|k| *k == 11 || *k == 28).then_some(entry.owner)
    }

    /// The owner of the live head dataset, which holds the newest blocks' tip records.
    pub(crate) fn head_owner(&self) -> Option<Address> {
        let catalogs = self.0.catalogs.lock().ok()?;
        let current = catalogs.current()?;
        let entry = View::new(current.catalog, self.0.slots.chain, (self.0.now)()).head()?;
        // Tip records, plain or with packed files.
        entry.kinds.iter().any(|k| *k == 27 || *k == 29).then_some(entry.owner)
    }

    /// The owners of the transaction index (tx1) the catalog in use names, each with
    /// slice and bucket records, the one whose index starts last first; and whether
    /// the catalog names more of the index than this reader can read (an entry with a
    /// record kind it does not know), so that a miss in what it read says nothing.
    pub(crate) fn tx_owners(&self) -> (Vec<Address>, bool) {
        let Ok(catalogs) = self.0.catalogs.lock() else { return (vec![], true) };
        let Some(current) = catalogs.current() else { return (vec![], true) };
        let view = View::new(current.catalog, self.0.slots.chain, (self.0.now)());
        let dataset = myotis_swarm_reader::catalog::Dataset::Tx1;
        let entries = view.entries(dataset);
        let listed = entries.len();
        let mut owners: Vec<(u64, Address)> = entries
            .into_iter()
            .filter(|e| [6, 9, 10].iter().all(|kind| e.kinds.contains(kind)))
            .filter_map(|e| match e.coverage {
                Coverage::Blocks { first, .. } => Some((first, e.owner)),
                _ => None,
            })
            .collect();
        let unread = view.unread(dataset) || owners.len() < listed;
        owners.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        let mut seen = HashSet::new();
        (owners.into_iter().filter_map(|(_, owner)| seen.insert(owner).then_some(owner)).collect(), unread)
    }

    /// The reader's clock, unix seconds.
    pub(crate) fn now(&self) -> u64 {
        (self.0.now)()
    }

    /// Where the catalog in use says `part` of the state at block `n` is: the dataset's
    /// owner, if `n` is above its base (the base's own block is read differently, and is
    /// left to the peers).
    fn place(&self, n: u64, part: Part) -> Option<Address> {
        let catalogs = self.0.catalogs.lock().ok()?;
        let current = catalogs.current()?;
        let entry = View::new(current.catalog, self.0.slots.chain, (self.0.now)()).state(n, part)?;
        match entry.coverage {
            Coverage::State { base, .. } if n > base => Some(entry.owner),
            _ => None,
        }
    }

    /// Whether the dataset is known to hold the version of block `n` with state root
    /// `root`. When it is not known to, the newer `ready` records are looked for beside
    /// this call ([`Self::look`]), and the answer is no: the read does not wait for them.
    fn reaches(&self, owner: Address, n: u64, root: &B256) -> bool {
        {
            let Ok(reach) = self.0.reach.lock() else { return false };
            match &reach.ready {
                Some(ready) if n < ready.block => return true,
                Some(ready) if n == ready.block => return ready.state_root == *root,
                _ => {}
            }
        }
        self.look(owner);
        false
    }

    /// The newest block the dataset is known to hold, by its `ready` records, as far as
    /// it is known now; the newer records are looked for beside this call
    /// ([`Self::look`]): nothing waits for them. `None` while the catalog names no
    /// dataset for block `head` or no record was found yet.
    ///
    /// This is what `latest` may be served at (`follow_latest`): the publisher's word for
    /// where the dataset is, which the reader's anchor takes only for a block it attests
    /// itself.
    pub(crate) fn newest(&self, head: u64) -> Option<Ready> {
        let owner = self.place(head, Part::Accounts)?;
        self.look(owner);
        self.0.reach.lock().ok()?.ready.clone()
    }

    /// Starts a lookup of the `ready` record of every slot that may hold a newer one
    /// than is known: from the slot after the newest one found (at most [`READY_BACK`]
    /// before the clock's) up to the clock's, leaving out a slot that is being looked
    /// for or was missed a moment ago; none at all while lookup after lookup has found
    /// nothing, for longer and longer ([`READY_DRY`]). Each lookup is a task of its own and notes what
    /// it finds when it ends: a record that is not written yet, whose miss can take the
    /// node half a minute, holds back neither the slots after it nor an older record
    /// that appears late.
    /// The record is its publisher's word for how far the dataset reaches, which only
    /// decides whether a read is tried: what a read answers is proved by the read.
    fn look(&self, owner: Address) {
        // A node with too few peers yet is asked too (what it finds is there when it is
        // ready), but that it finds nothing says nothing.
        let ready = !self.0.fetch.peers().is_some_and(|peers| peers < crate::swarmsettings::READY_PEERS);
        let slot = self.0.slots.at((self.0.now)());
        let now = Instant::now();
        let due: Vec<u64> = {
            let Ok(mut reach) = self.0.reach.lock() else { return };
            if reach.quiet.waits(now) {
                return;
            }
            let from = reach.at.map_or(0, |at| at.saturating_add(1)).max(slot.saturating_sub(READY_BACK));
            reach.missed.retain(|s, until| *s >= from && now < *until);
            let due: Vec<u64> = (from..=slot).filter(|s| !reach.flying.contains(s) && !reach.missed.contains_key(s)).collect();
            reach.flying.extend(due.iter().copied());
            due
        };
        for s in due {
            let this = self.clone();
            tokio::spawn(async move {
                let id = versions::id::ready(this.0.slots.chain, s);
                let read = tokio::time::timeout(READY_LOOKUP, this.0.fetch.soc(&owner, &id, true)).await;
                // A lookup that failed says nothing about the record: asked again soon.
                let failed = matches!(read, Ok(Err(FetchError::Failed(_))));
                // Nor does one the node did not make. (A node with peers that says it is
                // not ready is out of free credit with all of them: that counts.)
                let made = ready && !matches!(read, Ok(Err(FetchError::Stopped)));
                let found = match read {
                    Ok(Ok(payload)) => Ready::decode(&payload).ok(),
                    _ => None,
                };
                let Ok(mut reach) = this.0.reach.lock() else { return };
                reach.flying.remove(&s);
                match found {
                    Some(found) => {
                        reach.at = Some(reach.at.map_or(s, |at| at.max(s)));
                        reach.dry = 0;
                        reach.quiet.succeeded();
                        if reach.ready.as_ref().is_none_or(|r| found.block > r.block) {
                            reach.ready = Some(found);
                        }
                    }
                    None => {
                        let newest = this.0.slots.at((this.0.now)());
                        let kept = match () {
                            () if failed => FAILURE_KEPT,
                            () if s.saturating_add(1) >= newest => READY_MISS_NEW,
                            () => READY_MISS_OLD,
                        };
                        reach.missed.insert(s, Instant::now() + kept);
                        if made {
                            reach.dry = reach.dry.saturating_add(1);
                        }
                        // One step a wait: what else ends during it was on its way. (A
                        // miss can take longer than a slot, so some lookup always is.)
                        let now = Instant::now();
                        if made && reach.dry >= READY_DRY && !reach.quiet.waits(now) {
                            reach.quiet.failed(now);
                        }
                    }
                }
            });
        }
    }

    /// Starts fetching the `what` of `ids` that are neither held, nor being fetched, nor
    /// missed a moment ago, as far as permits are free. Each fetch runs to its end whoever
    /// waits for it.
    fn start(&self, what: What, ids: &[B256]) {
        let Ok(mut records) = self.shelf(what).lock() else { return };
        let now = Instant::now();
        records.missed.retain(|_, (until, _)| now < *until);
        for id in ids {
            if records.held.contains_key(id) || records.flying.contains(id) || records.missed.contains_key(id) {
                continue;
            }
            let Ok(permit) = Arc::clone(&self.0.permits).try_acquire_owned() else { return };
            records.flying.insert(*id);
            let (this, id) = (self.clone(), *id);
            tokio::spawn(async move {
                let fetched = match what {
                    What::Record(owner) => this.0.fetch.soc(&owner, &id, false).await,
                    What::Chunk => this.0.fetch.chunk(&id, None).await.map(|(_, data)| data),
                };
                drop(permit);
                if let Ok(mut records) = this.shelf(what).lock() {
                    records.flying.remove(&id);
                    match fetched {
                        Ok(payload) => {
                            if records.held.len() >= CACHED {
                                // Simple and rare: start over, the next reads fill it again.
                                records.held.clear();
                            }
                            records.held.insert(id, payload);
                        }
                        Err(e) => {
                            if !matches!(e, FetchError::NotDelivered) {
                                tracing::debug!(error = %e, "state1: a record could not be read");
                            }
                            let (kept, miss) = if matches!(e, FetchError::NotDelivered) { (MISS_KEPT, Miss::NotDelivered) } else { (FAILURE_KEPT, Miss::Failed) };
                            records.missed.insert(id, (Instant::now() + kept, miss));
                        }
                    }
                }
                this.0.landed.notify_waiters();
            });
        }
    }

    /// Where what was fetched is kept: the dataset's records by their identifier, a code's
    /// chunks by their address. Two shelves, so that an address a code record names never
    /// stands in for a record.
    fn shelf(&self, what: What) -> &Mutex<Records> {
        match what {
            What::Record(_) => &self.0.records,
            What::Chunk => &self.0.chunks,
        }
    }

    /// The record or chunk `id`, from the cache or a fetch, by `deadline`. `None`: not
    /// delivered, or not in time, the wait for a free permit included: one call reads many
    /// slots at once, which take all of them for a moment.
    async fn record(&self, what: What, id: B256, deadline: Instant) -> Option<Vec<u8>> {
        loop {
            // Registered before the state is looked at, so that a fetch landing in between
            // is not missed.
            let landed = self.0.landed.notified();
            tokio::pin!(landed);
            landed.as_mut().enable();
            {
                let records = self.shelf(what).lock().ok()?;
                if let Some(payload) = records.held.get(&id) {
                    return Some(payload.clone());
                }
                if records.missed.get(&id).is_some_and(|(until, _)| Instant::now() < *until) {
                    return None;
                }
            }
            self.start(what, &[id]);
            {
                let records = self.shelf(what).lock().ok()?;
                // It ended already. (Else it is on its way, or waits for a permit: a fetch
                // that ends frees one before it notifies.)
                if let Some(payload) = records.held.get(&id) {
                    return Some(payload.clone());
                }
                if records.missed.contains_key(&id) {
                    return None;
                }
            }
            tokio::time::timeout_at(deadline, landed).await.ok()?;
        }
    }

    /// Forgets a record a read refused: the next read fetches it again.
    fn forget(&self, what: What, id: &B256) {
        if let Ok(mut records) = self.shelf(what).lock() {
            records.held.remove(id);
        }
    }

    /// Whether record `id` was asked for a moment ago and the network did not deliver it.
    fn not_delivered(&self, id: &B256) -> bool {
        self.0.records.lock().is_ok_and(|records| records.missed.get(id).is_some_and(|(until, miss)| *miss == Miss::NotDelivered && Instant::now() < *until))
    }

    /// Runs one of the reader crate's steps to its end over the records of `owner`, by
    /// `deadline`: what the step says it will ask for is fetched at once, and handed over
    /// as it arrives. [`Gone::Late`]: a record was not read in time. [`Gone::Refused`]: the
    /// step refused what it was given, and none of that is kept for the next read to trip
    /// over.
    async fn drive<R: Step>(&self, owner: Address, read: &mut R, deadline: Instant) -> Result<R::Out, Gone> {
        let what = What::Record(owner);
        // Every record handed to the step: offered ahead, or fed.
        let mut offered: HashSet<B256> = HashSet::new();
        let mut fed: Vec<B256> = Vec::new();
        loop {
            // A run of the step is work: it gives way to other tasks, and ends at its
            // deadline like a read that waits.
            tokio::task::yield_now().await;
            if Instant::now() >= deadline {
                return Err(Gone::Late);
            }
            // Everything the step is known to ask for: fetched at once, and what is held
            // of it handed over before the step runs, so that it runs once for what is
            // there and not once for each record. What was handed over may name more
            // (the version record names the account's wave, a large contract's first
            // records the next): again, until nothing new is held.
            loop {
                let wave = read.wave();
                self.start(what, &wave);
                let mut more = false;
                if let Ok(records) = self.0.records.lock() {
                    for id in &wave {
                        if offered.contains(id) || fed.contains(id) {
                            continue;
                        }
                        if let Some(payload) = records.held.get(id) {
                            read.offer(*id, payload.clone());
                            offered.insert(*id);
                            more = true;
                        }
                    }
                }
                if !more {
                    break;
                }
            }
            let refused = |e: &myotis_swarm_reader::anyhow::Error, alone: Option<&B256>, offered: &HashSet<B256>, fed: &[B256]| {
                tracing::debug!(error = %format!("{e:#}"), "state1: a read was refused");
                match alone {
                    // The record fed was refused for itself, and nothing was handed over
                    // unchecked: the others stay.
                    Some(id) if offered.is_empty() && !read_over(e) => self.forget(what, id),
                    // What the step rebuilt did not come out, or a run refused a record
                    // offered ahead: one of those given is wrong, and nothing says which.
                    _ => offered.iter().chain(fed).for_each(|id| self.forget(what, id)),
                }
                Gone::Refused
            };
            let id = match read.next() {
                Ok(Need::Done(out)) => return Ok(out),
                Ok(Need::Record(id)) => id,
                // The dataset does not have what this read is of: no record is at fault.
                Err(e) if R::lacking(&e) => return Err(Gone::Late),
                Err(e) => return Err(refused(&e, None, &offered, &fed)),
            };
            let Some(payload) = self.record(what, id, deadline).await else {
                // Only a record the network does not hold is given up for another way to
                // the answer; one that found no permit in time or came too late may well exist.
                if self.not_delivered(&id) && read.skip(id) {
                    continue;
                }
                tracing::debug!(%id, "state1: a record was not read in time");
                return Err(Gone::Late);
            };
            fed.push(id);
            if let Err(e) = read.feed(id, payload) {
                return Err(refused(&e, Some(&id), &offered, &fed));
            }
        }
    }

    /// Forgets the accounts proved under `root`, and the version record they were proved
    /// with: a slot or code read from that version was refused, and what such
    /// a read uses of the version record (its chunk counts, where its small codes start)
    /// no account read checks. The next read starts from the version record anew.
    fn disprove(&self, accounts: Address, root: &B256) {
        if let Ok(mut proved) = self.0.proved.lock() {
            // Every account proved with that version record, not this one alone.
            proved.retain(|(r, _), _| r != root);
        }
        self.forget(What::Record(accounts), &versions::id::version(self.0.slots.chain, root));
    }

    /// The account with key hash `key` under `root`, the state root of block `n`, proved,
    /// with the version it was proved at (what a slot or code read of it starts from).
    /// `None` when this reader cannot say by `deadline`.
    async fn proved(&self, root: B256, n: u64, key: B256, deadline: Instant) -> Option<(OpenVersion, Option<Account>)> {
        if !self.0.on.load(Ordering::Relaxed) {
            return None;
        }
        let owner = self.place(n, Part::Accounts)?;
        if !self.reaches(owner, n, &root) {
            return None;
        }
        // A node in its first seconds, or with a peer or two, misses records that exist:
        // not asked. (The probe above runs all the same: its miss costs nothing.)
        if self.0.fetch.peers().is_some_and(|peers| peers < crate::swarmsettings::READY_PEERS) {
            return None;
        }
        // A read that came out is the same for good: the root names the state.
        if let Some(done) = self.0.proved.lock().ok()?.get(&(root, key)) {
            return Some(done.clone());
        }
        let mut read = VersionRead::new(self.0.slots.chain, root, key);
        let account = self.drive(owner, &mut read, deadline).await.ok()?;
        let version = read.version()?;
        if let Ok(mut proved) = self.0.proved.lock() {
            if proved.len() >= PROVED {
                proved.clear();
            }
            proved.insert((root, key), (version.clone(), account.clone()));
        }
        Some((version, account))
    }

    /// The account with key hash `key` in the state under `root`, the state root of block
    /// `n`, or `None` when this reader cannot say within its budget.
    pub async fn account_at(&self, root: B256, n: u64, key: B256) -> Option<Option<Account>> {
        Some(self.proved(root, n, key, Instant::now() + BUDGET).await?.1)
    }

    /// The value at the raw `position` of the account with key hash `key` in that state
    /// (zero: the slot holds none, or there is no such account), with the account, or
    /// `None` when this reader cannot say within its budget: one budget for the account
    /// and the slot. The slot is proved against the storage root of the account proved.
    pub async fn slot_at(&self, root: B256, n: u64, key: B256, position: B256) -> Option<(Option<Account>, U256)> {
        self.slot_by(root, n, key, position, Instant::now() + BUDGET).await
    }

    /// [`Self::slot_at`] by `deadline`.
    async fn slot_by(&self, root: B256, n: u64, key: B256, position: B256, deadline: Instant) -> Option<(Option<Account>, U256)> {
        let (version, account) = self.proved(root, n, key, deadline).await?;
        let Some(held) = account.clone() else { return Some((None, U256::ZERO)) };
        if !has_storage(&held) {
            return Some((account, U256::ZERO));
        }
        let owner = self.place(n, Part::Storage)?;
        // A catalog that names another dataset for this part than for the accounts: the
        // version proved is the accounts' dataset's, and names no record of this one.
        if Some(owner) != self.place(n, Part::Accounts) {
            return None;
        }
        let mut read = SlotRead::at_version(version, key, held, position);
        match self.drive(owner, &mut read, deadline).await {
            Ok(value) => Some((account, value)),
            Err(gone) => {
                if gone == Gone::Refused {
                    self.disprove(self.place(n, Part::Accounts)?, &root);
                }
                None
            }
        }
    }

    /// The code of the account with key hash `key` in that state (empty: none, or no such
    /// account), checked against the code hash of the account proved, or `None` when this
    /// reader cannot say within its budget.
    pub async fn code_at(&self, root: B256, n: u64, key: B256) -> Option<Vec<u8>> {
        let deadline = Instant::now() + BUDGET;
        let (version, account) = self.proved(root, n, key, deadline).await?;
        let Some(account) = account else { return Some(Vec::new()) };
        let Some(code_hash) = code_needed(&account) else { return Some(Vec::new()) };
        let owner = self.place(n, Part::Code)?;
        // A catalog that names another dataset for this part than for the accounts: the
        // version proved is the accounts' dataset's, and names no record of this one.
        if Some(owner) != self.place(n, Part::Accounts) {
            return None;
        }
        let mut read = CodeRead::at_version(version, account);
        let code = match self.drive(owner, &mut read, deadline).await {
            Ok(code) => code,
            Err(gone) => {
                if gone == Gone::Refused {
                    self.disprove(self.place(n, Part::Accounts)?, &root);
                }
                return None;
            }
        };
        match code {
            Code::Empty => Some(Vec::new()),
            Code::Inline(code) => Some(code),
            Code::Chunks { length, chunks } => {
                // Content-addressed, a handful at most (the record's decoder bounds them).
                self.start(What::Chunk, &chunks);
                let mut data = Vec::with_capacity(chunks.len());
                for address in &chunks {
                    data.push(self.record(What::Chunk, *address, deadline).await?);
                }
                match check_code_chunks(code_hash, length, &chunks, &data) {
                    Ok(code) => Some(code),
                    Err(e) => {
                        // The code record or a chunk is wrong, and nothing says which.
                        self.forget(What::Record(owner), &storage::id::code(self.0.slots.chain, &code_hash));
                        for address in &chunks {
                            self.forget(What::Chunk, address);
                        }
                        tracing::debug!(error = %format!("{e:#}"), "state1: a code's chunks were refused");
                        None
                    }
                }
            }
        }
    }
}

/// How a read ended without its answer.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Gone {
    /// Not in time, or the dataset does not have it.
    Late,
    /// The step refused what it was given.
    Refused,
}

/// What a fetch is of: a record of the dataset, a single-owner chunk of its owner found by
/// its identifier, or a content-addressed chunk found by its address.
#[derive(Clone, Copy)]
enum What {
    Record(Address),
    Chunk,
}

/// A read of the reader crate, step by step: an account, a slot, a code.
trait Step {
    type Out;
    fn next(&self) -> myotis_swarm_reader::anyhow::Result<Need<Self::Out>>;
    fn feed(&mut self, id: B256, payload: Vec<u8>) -> myotis_swarm_reader::anyhow::Result<()>;
    /// The records the read is known to ask for, which are fetched at once.
    fn wave(&self) -> Vec<B256>;
    /// Hands over a record of the wave ahead of the read, unchecked until a run reaches it.
    fn offer(&mut self, id: B256, payload: Vec<u8>);
    /// Gives up record `id`, which the read asked for and did not get: whether it goes on
    /// without it.
    fn skip(&mut self, _id: B256) -> bool {
        false
    }
    /// Whether `e` says the dataset lacks what the read is of, with no record at fault.
    fn lacking(_e: &myotis_swarm_reader::anyhow::Error) -> bool {
        false
    }
}

impl Step for VersionRead {
    type Out = Option<Account>;
    fn next(&self) -> myotis_swarm_reader::anyhow::Result<Need<Self::Out>> {
        VersionRead::next(self)
    }
    fn feed(&mut self, id: B256, payload: Vec<u8>) -> myotis_swarm_reader::anyhow::Result<()> {
        VersionRead::feed(self, id, payload)
    }
    fn wave(&self) -> Vec<B256> {
        VersionRead::wave(self)
    }
    fn offer(&mut self, id: B256, payload: Vec<u8>) {
        VersionRead::offer(self, id, payload)
    }
}

impl Step for SlotRead {
    type Out = U256;
    fn next(&self) -> myotis_swarm_reader::anyhow::Result<Need<Self::Out>> {
        SlotRead::next(self)
    }
    fn feed(&mut self, id: B256, payload: Vec<u8>) -> myotis_swarm_reader::anyhow::Result<()> {
        SlotRead::feed(self, id, payload)
    }
    fn wave(&self) -> Vec<B256> {
        SlotRead::wave(self)
    }
    fn offer(&mut self, id: B256, payload: Vec<u8>) {
        SlotRead::offer(self, id, payload)
    }
    /// A version that publishes no storage.
    fn lacking(e: &myotis_swarm_reader::anyhow::Error) -> bool {
        e.is::<myotis_swarm_reader::state1::svread::NoStorage>()
    }
}

impl Step for CodeRead {
    type Out = Code;
    fn next(&self) -> myotis_swarm_reader::anyhow::Result<Need<Self::Out>> {
        CodeRead::next(self)
    }
    fn feed(&mut self, id: B256, payload: Vec<u8>) -> myotis_swarm_reader::anyhow::Result<()> {
        CodeRead::feed(self, id, payload)
    }
    fn wave(&self) -> Vec<B256> {
        CodeRead::wave(self)
    }
    fn offer(&mut self, id: B256, payload: Vec<u8>) {
        CodeRead::offer(self, id, payload)
    }
    /// A slice of small codes whose record is not to be had is given up: the code may be
    /// in another, or have a record of its own.
    fn skip(&mut self, id: B256) -> bool {
        CodeRead::skip(self, id).unwrap_or(false)
    }
}

/// What the engine's seam says of an account, proved present or absent.
fn values(account: Option<Account>) -> AccountValues {
    match account {
        Some(a) => AccountValues {
            exists: true,
            nonce: a.nonce,
            balance: a.balance.to_be_bytes_trimmed_vec(),
            storage_root: a.storage_root.0,
            code_hash: a.code_hash.0,
        },
        None => AccountValues {
            exists: false,
            nonce: 0,
            balance: Vec::new(),
            storage_root: myotis_swarm_reader::state1::account::EMPTY_ROOT.0,
            code_hash: myotis_swarm_reader::state1::account::EMPTY_CODE.0,
        },
    }
}

impl<S: RawChunks> StateSource for SwarmState<S> {
    fn on(&self) -> bool {
        self.0.on.load(Ordering::Relaxed)
    }

    fn latest_max_age_secs(&self) -> u64 {
        crate::swarmsettings::get().latest_max_age_secs
    }

    fn account(&self, state_root: [u8; 32], block: u64, address: [u8; 20]) -> Answer<AccountValues> {
        let this = self.clone();
        Box::pin(async move { Some(values(this.account_at(B256::from(state_root), block, keccak256(address)).await?)) })
    }

    fn storage(&self, state_root: [u8; 32], block: u64, address: [u8; 20], position: [u8; 32]) -> Answer<(AccountValues, Vec<u8>)> {
        let this = self.clone();
        Box::pin(async move {
            let (account, value) = this.slot_at(B256::from(state_root), block, keccak256(address), B256::from(position)).await?;
            Some((values(account), value.to_be_bytes_trimmed_vec()))
        })
    }

    fn code(&self, state_root: [u8; 32], block: u64, address: [u8; 20]) -> Answer<Vec<u8>> {
        let this = self.clone();
        Box::pin(async move { this.code_at(B256::from(state_root), block, keccak256(address)).await })
    }
}

/// The engine's Swarm node, whichever runs at the moment of a read: the node stops and
/// starts with the chains and with Tor routing (`crate::swarmnode`), so no reader holds one.
/// A read never starts it (that is the keeper's, off the read path): without a running
/// node on Swarm mainnet the read is `NotReady`, which the reads here answer `None` to at
/// once.
pub struct EngineNode;

impl RawChunks for EngineNode {
    fn raw(&self, address: [u8; 32], expect_missing: bool) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, myotis_swarm::SwarmError>> + Send {
        let node = crate::swarmnode::mainnet();
        async move {
            match node {
                Some(node) => node.chunk(address, expect_missing).await,
                None => Err(myotis_swarm::SwarmError::NotReady("no Swarm node runs".to_string())),
            }
        }
    }

    fn peers(&self) -> Option<u32> {
        Some(crate::swarmnode::mainnet().map_or(0, |node| node.connected_peers()))
    }
}

/// The engine's one state reader: its catalogs and its records outlive a chain's pause.
static STATE: std::sync::OnceLock<SwarmState<EngineNode>> = std::sync::OnceLock::new();

/// The engine's one reader of the transaction index: the heads and descriptors it
/// found outlive a chain's pause, as the state reader's records do.
static TX: std::sync::OnceLock<crate::swarmtx::SwarmTx<EngineNode>> = std::sync::OnceLock::new();

/// How often the keeper looks after the node and the catalog.
const KEEPER_TICK: Duration = Duration::from_secs(30);
/// What one read of the catalog feed may take: a miss can take the node 30 s, is asked for
/// twice, and every read ends on one.
const CATALOG_READ: Duration = Duration::from_secs(150);

/// How often the newest block of the state dataset is looked for, for `latest`: a few
/// times a slot, since the publisher writes a slot's record some seconds into it.
const LATEST_TICK: Duration = Duration::from_secs(3);

/// The readers of the chains that run, for what a settings change must reach at once
/// (`settings_changed`). Dead ones are dropped as it is walked.
static READERS: Mutex<Vec<std::sync::Weak<myotis_net::el::reader::ElReader>>> = Mutex::new(Vec::new());

/// Whether `latest` may be served at the state dataset's newest block under `settings`:
/// the dataset is on, the host's limit is not 0, and Tor routing is off.
fn latest_from_swarm(settings: crate::swarmsettings::Settings) -> bool {
    settings.state && settings.latest_max_age_secs > 0 && !crate::swarmnode::tor_on()
}

/// Tells `reader` where `latest` may be served: at the newest block the state dataset
/// holds, while the settings allow it, the node can be asked and state reads are asked
/// of it first (its gate is open: with the peers answering, `latest` would only be older);
/// else at the light client's head. While that gate is closed, the source is tried at its
/// own newest block. The reader's anchor takes that block only if it attests it, it is an
/// ancestor of its head and no older than the limit, and never takes `latest` back
/// (`ExecAnchor::serve_latest_at`).
fn follow_latest<S: RawChunks>(state: &SwarmState<S>, reader: &myotis_net::el::reader::ElReader) {
    let settings = crate::swarmsettings::get();
    let asked = settings.state && !crate::swarmnode::tor_on() && !state.0.fetch.peers().is_some_and(|peers| peers < crate::swarmsettings::READY_PEERS);
    let open = reader.state_source_open();
    // Looked for only where it is used: to serve `latest` at, or for a try.
    let asked = asked && (latest_from_swarm(settings) || !open);
    let newest = match (asked, reader.light_client_head_number()) {
        (true, Some(head)) => state.newest(head),
        _ => None,
    };
    if let (false, Some(ready)) = (open, &newest) {
        reader.try_state_source_at(ready.state_root.0, ready.block);
    }
    // Under the settings' lock, so that a change by the host is not written over with
    // what was read before it.
    crate::swarmsettings::with(|now| {
        let allowed = latest_from_swarm(now);
        reader.set_latest_max_age(if allowed { now.latest_max_age_secs } else { 0 });
        reader.serve_latest_at(newest.filter(|_| allowed && open).map(|ready| (ready.block, ready.block_hash.0, ready.state_root.0)));
    });
}

/// The catalog the readers use now, for the status: the feed it is from (its owner and
/// the update's index; `None` for the copy shipped with the build) and when that feed
/// was last read (unix seconds). `None` before a mainnet chain was started.
pub fn catalog_in_use() -> Option<(Option<(String, u64)>, Option<u64>)> {
    let state = STATE.get()?;
    let catalogs = state.0.catalogs.lock().ok()?;
    let current = catalogs.current()?;
    Some((current.feed.map(|(owner, index)| (format!("{owner:#x}"), index)), current.at))
}

/// The host set the settings, to others than before if `changed` (called while they cannot
/// change again): the state
/// reader's own switch follows at once, so does the block `latest` is served at, and
/// with every dataset off the node is no longer wanted. The other readers ask the settings
/// when they are asked; a node that is wanted again is the keeper's to start.
pub fn settings_changed(settings: crate::swarmsettings::Settings, changed: bool) {
    if let Some(state) = STATE.get() {
        state.set_on(settings.state);
        // What is on now is asked at once, however it did before.
        if changed {
            state.start_over();
        }
    }
    // `latest` follows from this call: the limit in force, and the light client's head
    // again where Swarm's block may no longer be served.
    if let Ok(mut readers) = READERS.lock() {
        readers.retain(|reader| match reader.upgrade() {
            Some(reader) => {
                let allowed = latest_from_swarm(settings);
                reader.set_latest_max_age(if allowed { settings.latest_max_age_secs } else { 0 });
                if !allowed {
                    reader.serve_latest_at(None);
                }
                true
            }
            None => false,
        });
    }
    if !settings.any() {
        crate::swarmnode::set_wanted(crate::swarmnode::Reader::State, false);
    }
}

/// Installs the readers of the Swarm datasets on a chain that starts, if it is
/// Ethereum mainnet; nothing otherwise. The state, block and transaction readers on the
/// chain's `reader`, the light-client reader in `lc`, the slot of the chain's config that
/// its sync loop reads. Each asks the host's settings (`swarmsettings`) whenever it is
/// asked, and reads nothing while its dataset is off; all are on until a host sets
/// them, in a build with the reader (`swarmsettings::Settings::INITIAL`). `dir`: the
/// engine's data directory, where the catalogs read are kept.
///
/// With them runs a keeper, for as long as that `reader` lives (a chain that pauses or stops
/// drops its reader, and the keeper ends with it; a resume installs anew): while a
/// dataset is on it starts the node when none runs, so that no read ever does, and brings
/// the catalog up to date when it is due. Under Tor routing it does neither: the node
/// does not route through Tor. While every dataset is off it wants no node.
pub fn install(
    reader: &Arc<myotis_net::el::reader::ElReader>,
    rt: &tokio::runtime::Handle,
    chain_id: u64,
    dir: Option<&std::path::Path>,
    lc: &myotis_net::lcsource::Slot,
) {
    if chain_id != Slots::MAINNET.chain {
        return;
    }
    let state = STATE.get_or_init(|| {
        let saved = dir.map(crate::swarmcatalog::load).unwrap_or_default();
        let catalogs = Catalogs::new(myotis_swarm_reader::catalog::Source::default(), saved);
        SwarmState::new(Fetcher::new(Arc::new(EngineNode)), Slots::MAINNET, catalogs)
    });
    let install = state.0.installs.fetch_add(1, Ordering::SeqCst) + 1;
    crate::swarmsettings::with(|settings| state.set_on(settings.state));
    let settings = crate::swarmsettings::get();
    reader.set_state_source(Arc::new(state.clone()));
    reader.set_block_source(Arc::new(crate::swarmblocks::SwarmBlocks::new(state.clone())));
    let tx = TX.get_or_init(|| crate::swarmtx::SwarmTx::new(state.clone()));
    reader.set_tx_source(Arc::new(tx.share()));
    lc.set(Arc::new(crate::swarmlc::SwarmLc(state.clone())));
    if settings.any() {
        tracing::info!(?settings, "Swarm datasets are read before the peers");
    }
    // What `latest` is served at follows the state dataset's newest block, for as long
    // as the reader lives.
    if let Ok(mut readers) = READERS.lock() {
        readers.retain(|reader| reader.strong_count() > 0);
        readers.push(Arc::downgrade(reader));
    }
    let (follower, followed) = (state.clone(), Arc::downgrade(reader));
    rt.spawn(async move {
        loop {
            match followed.upgrade() {
                Some(reader) if !reader.is_stopping() => follow_latest(&follower, &reader),
                _ => break,
            }
            tokio::time::sleep(LATEST_TICK).await;
        }
    });
    let (state, alive, dir) = (state.clone(), Arc::downgrade(reader), dir.map(std::path::Path::to_path_buf));
    rt.spawn(async move {
        // Until the reader is torn down or gone. A pause or stop stops the node right
        // after it tells the reader (`host.rs`), and others may hold the reader a little
        // longer: the keeper must not start a node for them.
        let running = || alive.upgrade().is_some_and(|reader| !reader.is_stopping());
        while running() {
            // The settings as they are now: a host may change them while the chain runs.
            // Under the settings' lock, as `set_json` writes it: of a change by the
            // host and this tick, the later one's answer stands.
            let mut wanted = false;
            crate::swarmsettings::with(|settings| {
                wanted = settings.any();
                crate::swarmnode::set_wanted(crate::swarmnode::Reader::State, wanted);
            });
            if wanted && !crate::swarmnode::tor_on() {
                state.keep(dir.as_deref(), install, &running).await;
            }
            tokio::time::sleep(KEEPER_TICK).await;
        }
        // The readers no longer want the node, which stops if the history does not
        // either. Unless a newer install came meanwhile (a resume within this keeper's
        // sleep): its node is not this keeper's to stop, and it still wants one.
        if state.0.installs.load(Ordering::SeqCst) == install {
            crate::swarmnode::set_wanted(crate::swarmnode::Reader::State, false);
        }
    });
}

impl<S: RawChunks> SwarmState<S> {
    /// Whether the catalog feed is to be read at `now`: when the reader crate says so
    /// ([`Catalogs::due`]), and never within an hour of the last try, also one that failed
    /// (a read that ends without a catalog moves nothing the crate's own rule looks at
    /// here, since the try is counted on the copy the read ran on).
    fn catalog_due(&self, now: u64) -> bool {
        let tried = self.0.catalog_tried.lock().ok().and_then(|t| *t);
        if tried.is_some_and(|t| t <= now && now - t < myotis_swarm_reader::catalog::HOURLY) {
            return false;
        }
        self.0.catalogs.lock().is_ok_and(|c| c.due(now, false))
    }
}

impl SwarmState<EngineNode> {
    /// Forgets what the reads through an earlier node came to: the readers' gates and the
    /// waits between lookups of the newest block.
    fn start_over(&self) {
        if let Ok(mut reach) = self.0.reach.lock() {
            reach.dry = 0;
            reach.quiet.succeeded();
        }
        if let Ok(readers) = READERS.lock() {
            for reader in readers.iter().filter_map(std::sync::Weak::upgrade) {
                reader.sources_start_over();
            }
        }
    }

    /// One round of the keeper: a node that runs, and a catalog that is up to date.
    /// `install`: the install this keeper came with.
    async fn keep(&self, dir: Option<&std::path::Path>, install: u64, running: &(dyn Fn() -> bool + Sync)) {
        // A local Swarm network holds none of the datasets: no node is started for it.
        if crate::swarmnode::network() != crate::swarmnode::Network::Mainnet {
            return;
        }
        // One of another network, or whose task has ended, is none for the datasets.
        if crate::swarmnode::mainnet().is_none() {
            // Starting a node builds its runtime: not on an async worker.
            let started = tokio::task::spawn_blocking(|| crate::swarmnode::node().map(|_| ())).await;
            if let Ok(Err(e)) = started {
                tracing::debug!(error = ?e, "state1: the Swarm node did not start");
            }
            // What the reads of an earlier node came to says nothing about this one.
            self.start_over();
            if !running() {
                // The chain was paused while the node started. No node outlives the
                // chains; but a resume has a keeper of its own, whose node this is now,
                // and another chain that runs may be reading its history through it.
                if self.0.installs.load(Ordering::SeqCst) == install {
                    crate::swarmnode::set_wanted(crate::swarmnode::Reader::State, false);
                    crate::host::stop_swarm_if_idle();
                }
            } else {
                // The host turned every dataset off while it started: the readers no
                // longer want it (under the settings' lock, as the keeper's tick).
                crate::swarmsettings::with(|settings| {
                    if !settings.any() {
                        crate::swarmnode::set_wanted(crate::swarmnode::Reader::State, false);
                    }
                });
            }
            return;
        }
        let now = (self.0.now)();
        if !self.catalog_due(now) {
            return;
        }
        // The read runs on a copy: no lock is held across it, and reads go on meanwhile.
        let Some(mut catalogs) = self.0.catalogs.lock().ok().map(|c| c.clone()) else { return };
        let did = crate::swarmcatalog::refresh(&mut catalogs, &self.0.fetch, now, CATALOG_READ).await;
        // A read cut short by a pause, by Tor or with its node was no try: the next one
        // is not to wait an hour for it.
        if did != crate::swarmcatalog::Refreshed::Asked || !running() || crate::swarmnode::tor_on() || crate::swarmnode::mainnet().is_none() {
            return;
        }
        if let Ok(mut tried) = self.0.catalog_tried.lock() {
            *tried = Some(now);
        }
        if let Some(dir) = dir {
            if let Err(e) = crate::swarmcatalog::save(dir, &catalogs) {
                tracing::warn!(error = %e, "state1: the catalogs read could not be saved");
            }
        }
        // Merged, never swapped in: another keeper's read may have gone further meanwhile,
        // and the engine never goes back behind the newest update it has seen.
        if let Ok(mut held) = self.0.catalogs.lock() {
            let both: Vec<_> = held.kept().chain(catalogs.kept()).map(|(owner, kept)| (*owner, kept.clone())).collect();
            *held = Catalogs::new(held.source().clone(), both);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::swarmfetch::tests::{rt, Store};
    use myotis_core::nodekey::NodeKey;
    use myotis_swarm_reader::catalog::Source;
    use myotis_swarm_reader::state1::account::Account;
    use myotis_swarm_reader::state1::history::{account, block_hash, History, State, CHAIN, S};
    use myotis_swarm_reader::state1::records::Cut;
    use myotis_swarm_reader::state1::shistory;
    use myotis_swarm_reader::state1::sproof::slot_key;
    use myotis_swarm_reader::state1::sslice::Form;

    /// A clock the test sets: slot 1,000 of mainnet's beacon chain.
    const NOW: u64 = Slots::MAINNET.genesis_time + 12_000;

    /// The address of the history's account `i`, and its key.
    fn address_of(i: u64) -> [u8; 20] {
        [i as u8; 20]
    }

    fn key_of(i: u64) -> B256 {
        keccak256(address_of(i))
    }

    /// A key no account has, in the bucket of account 0. (The synthetic history writes only
    /// the buckets its accounts fall into; on mainnet every bucket exists.)
    fn neighbour() -> B256 {
        let mut key = key_of(0);
        key.0[31] ^= 1;
        key
    }

    /// Three blocks after the base: one account changes at each, one appears, one goes.
    fn states() -> Vec<State> {
        let base: State = (0..40).map(|i| (key_of(i), account(i))).collect();
        let mut states = vec![base];
        for n in 1..=3u64 {
            let mut next = states.last().unwrap().clone();
            next.insert(key_of(n), account(100 + n));
            next.insert(key_of(50 + n), account(200 + n));
            next.remove(&key_of(30 + n));
            states.push(next);
        }
        states
    }

    struct World {
        store: Arc<Store>,
        owner: Address,
        key: NodeKey,
        history: History,
        /// The state root of each block from the base on.
        roots: Vec<B256>,
    }

    /// A history written as its publisher would, every record a single-owner chunk of one
    /// key, with versions up to `versions` blocks after the base and a `ready` record that
    /// names the last of them at the clock's slot.
    fn world(versions: u64) -> World {
        world_of(states(), versions)
    }

    /// The same of these states.
    fn world_of(states: Vec<State>, versions: u64) -> World {
        let mut history = History::new(Cut::Mainnet, states);
        let mut roots = vec![history.version(S, &[])];
        for n in S + 1..=S + versions {
            // Every block a slice of its own, newest first.
            let cover: Vec<(u8, u64)> = (S + 1..=n).rev().map(|b| (0, b)).collect();
            roots.push(history.version(n, &cover));
        }
        published(history, roots)
    }

    /// Every record of `history` as a single-owner chunk of one key, and a `ready` record
    /// that names the last of `roots` at the clock's slot.
    fn published(history: History, roots: Vec<B256>) -> World {
        let versions = roots.len() as u64 - 1;
        let key = NodeKey::from_secret_bytes(&[11; 32]).unwrap();
        let store = Arc::new(Store::default());
        let mut owner = Address::ZERO;
        for (id, payload) in &history.records {
            owner = store.add_soc(&key, id, payload);
        }
        let ready = Ready { block: S + versions, block_hash: block_hash(S + versions), state_root: roots[versions as usize] };
        store.add_soc(&key, &versions::id::ready(CHAIN, Slots::MAINNET.at(NOW)), &ready.encode().unwrap());
        World { store, owner, key, history, roots }
    }

    /// The slots of the two contracts of [`storage_world`] at block 1, by slot key.
    struct Contracts {
        small: shistory::Slots,
        large: shistory::Slots,
    }

    /// One block after the base, with two contracts that have storage, a small one (key 3)
    /// and a large one (key 6), whose slots change at that block: the account history and
    /// the storage history of the reader crate, joined as a publisher that follows storage
    /// writes them.
    fn storage_world() -> (World, Contracts) {
        use shistory::{set, slots, with};
        let small0 = slots(0, 4, 3);
        let small1 = with(small0.clone(), |s| set(s, 2, 77));
        let large0 = slots(0, 400, 5);
        let large1 = with(large0.clone(), |s| (0..40).for_each(|p| set(s, p, p + 1000)));
        let contracts = |small: &shistory::Slots, large: &shistory::Slots| {
            shistory::State::from([(key_of(3), (Form::Small, small.clone())), (key_of(6), (Form::Large(3), large.clone()))])
        };
        let mut storage = shistory::History::new(Cut::Mainnet, vec![contracts(&small0, &large0), contracts(&small1, &large1)]);
        let mut all = states();
        all.truncate(2);
        for (state, (small, large)) in all.iter_mut().zip([(&small0, &large0), (&small1, &large1)]) {
            state.insert(key_of(3), shistory::account(small));
            state.insert(key_of(6), shistory::account(large));
        }
        let mut history = History::new(Cut::Mainnet, all);
        let roots = vec![history.version(S, &[]), storage.join(&mut history, S + 1, &[0])];
        (published(history, roots), Contracts { small: small1, large: large1 })
    }

    fn reader(w: &World) -> SwarmState<Store> {
        reader_with(w, false)
    }

    /// A reader whose catalog says the dataset's versions have storage and code, or the
    /// accounts only.
    fn reader_with(w: &World, storage: bool) -> SwarmState<Store> {
        let more = if storage { format!(", {}, {}", storage::KIND_COMPANION, storage::KIND_CODE) } else { String::new() };
        let catalog = format!(
            r#"{{"catalog": {{"schema": 1, "updated": "2026-12-28T00:00:00Z", "movedTo": null, "datasets": [
                {{"dataset": "state1", "chain": 1, "owner": "{:#x}", "status": "live", "base": {S}, "last": null,
                  "versions": {{"accounts": true, "storage": {storage}}},
                  "kinds": [21, 22, 23, 24, 25, 26, 30, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 47{more}],
                  "paidUntil": "2027-02-07", "batches": []}}]}}}}"#,
            w.owner
        );
        let source = Source::parse(&catalog).expect("the test's catalog");
        let state = SwarmState::with_clock(Fetcher::new(Arc::clone(&w.store)), Slots::MAINNET, Catalogs::new(source, []), Box::new(|| NOW));
        state.set_on(true);
        state
    }

    /// A store whose lookups of some addresses never return, and a clock a test moves.
    struct Stuck {
        store: Store,
        never: Mutex<HashSet<[u8; 32]>>,
        /// Seconds a miss takes: up to half a minute on the real network.
        miss: std::sync::atomic::AtomicU64,
        /// The peers the node says it has.
        peers: std::sync::atomic::AtomicU32,
        /// What every read fails with instead, if set.
        refuses: Mutex<Option<fn() -> myotis_swarm::SwarmError>>,
    }

    impl RawChunks for Stuck {
        fn peers(&self) -> Option<u32> {
            Some(self.peers.load(Ordering::Relaxed))
        }

        fn raw(&self, address: [u8; 32], expect_missing: bool) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, myotis_swarm::SwarmError>> + Send {
            let stuck = self.never.lock().unwrap().contains(&address);
            let read = self.store.raw(address, expect_missing);
            let (miss, refuses) = (self.miss.load(Ordering::Relaxed), *self.refuses.lock().unwrap());
            async move {
                if stuck {
                    std::future::pending::<()>().await;
                }
                if let Some(e) = refuses {
                    return Err(e());
                }
                let read = read.await;
                if matches!(read, Ok(None)) {
                    tokio::time::sleep(Duration::from_secs(miss)).await;
                }
                read
            }
        }
    }

    /// A reader of `w`'s dataset over a store that can get stuck, with a clock in `now`.
    fn stuck_reader(w: &World, now: &Arc<std::sync::atomic::AtomicU64>) -> (SwarmState<Stuck>, Arc<Stuck>) {
        let stuck = Arc::new(Stuck { store: Store::default(), never: Mutex::default(), miss: Default::default(), peers: 24.into(), refuses: Mutex::default() });
        *stuck.store.chunks.lock().unwrap() = w.store.chunks.lock().unwrap().clone();
        let source = reader(w).catalogs().lock().unwrap().clone();
        let clock = Arc::clone(now);
        let state = SwarmState::with_clock(Fetcher::new(Arc::clone(&stuck)), Slots::MAINNET, source, Box::new(move || clock.load(Ordering::Relaxed)));
        state.set_on(true);
        (state, stuck)
    }

    fn ready_at(w: &World, block: u64) -> Ready {
        Ready { block, block_hash: block_hash(block), state_root: w.roots[(block - S) as usize] }
    }

    fn paused() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap()
    }

    #[test]
    fn a_ready_lookup_that_never_returns_holds_back_no_later_slot() {
        let w = world(3);
        let slot = Slots::MAINNET.at(NOW);
        let now = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
        let (state, stuck) = stuck_reader(&w, &now);
        // The world's record names block S + 3 at the clock's slot. The next slot's is
        // not written yet and its lookup never returns; the one after names S + 3 again
        // (an empty block is no new version), and a later one S + 2: never taken.
        let next = myotis_swarm_reader::soc::soc_address(&versions::id::ready(CHAIN, slot + 1), &w.owner).0;
        stuck.never.lock().unwrap().insert(next);
        paused().block_on(async {
            assert_eq!(state.newest(S + 3), None, "nothing waits for the lookups");
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(state.newest(S + 3), Some(ready_at(&w, S + 3)));
            // One slot on: its lookup hangs.
            now.store(NOW + 12, Ordering::Relaxed);
            assert_eq!(state.newest(S + 3), Some(ready_at(&w, S + 3)));
            // Two slots on, a record is there: found although the lookup before it
            // still runs.
            let mut later = ready_at(&w, S + 3);
            later.block = S + 4;
            stuck.store.add_soc(&w.key, &versions::id::ready(CHAIN, slot + 2), &later.encode().unwrap());
            now.store(NOW + 24, Ordering::Relaxed);
            state.newest(S + 3);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(state.newest(S + 3).map(|r| r.block), Some(S + 4));
            assert!(state.0.reach.lock().unwrap().flying.contains(&(slot + 1)), "the stuck lookup is still its own");
            // It is given up at its bound, and the slot is behind the newest found: not
            // asked for again.
            tokio::time::sleep(READY_LOOKUP).await;
            state.newest(S + 3);
            let reach = state.0.reach.lock().unwrap();
            assert!(reach.flying.is_empty() || reach.flying.iter().all(|s| *s > slot + 2));
            assert_eq!(reach.at, Some(slot + 2));
        });
    }

    /// As the follower does: `newest` every three seconds, with the clock.
    async fn follow(state: &SwarmState<Stuck>, now: &std::sync::atomic::AtomicU64, minutes: u64) {
        for _ in 0..minutes * 20 {
            state.newest(S + 2);
            tokio::time::sleep(Duration::from_secs(3)).await;
            now.fetch_add(3, Ordering::Relaxed);
        }
    }

    #[test]
    fn a_publisher_that_stopped_is_looked_for_less_and_less_and_found_when_it_is_back() {
        for miss in [0, 30] {
            let w = world(2);
            let now = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
            let (state, stuck) = stuck_reader(&w, &now);
            stuck.miss.store(miss, Ordering::Relaxed);
            let asked = || stuck.store.asked.lock().unwrap().len();
            paused().block_on(async {
                follow(&state, &now, 1).await;
                assert_eq!(state.newest(S + 2).map(|r| r.block), Some(S + 2));
                // Nothing new for an hour. In the first minutes many lookups, later one
                // round (nine slots at most) every five minutes.
                follow(&state, &now, 30).await;
                let before = asked();
                follow(&state, &now, 30).await;
                let half_an_hour = asked() - before;
                assert!((9..=70).contains(&half_an_hour), "{half_an_hour} lookups in half an hour, a miss taking {miss} s");
                // The publisher is back: found within the longest wait, and from then on
                // every slot is looked for again.
                let first = Slots::MAINNET.at(now.load(Ordering::Relaxed));
                let mut back = ready_at(&w, S + 2);
                for n in 0..100u64 {
                    back.block = S + 3 + n;
                    stuck.store.add_soc(&w.key, &versions::id::ready(CHAIN, first + n), &back.encode().unwrap());
                }
                follow(&state, &now, 7).await;
                let head = Slots::MAINNET.at(now.load(Ordering::Relaxed)) - first;
                let found = state.newest(S + 2).unwrap().block;
                assert!(found + 1 >= S + 3 + head, "one slot behind the clock at most: {found}, a miss taking {miss} s");
            });
        }
    }

    #[test]
    fn a_node_that_is_not_ready_puts_no_lookup_off() {
        let w = world(2);
        let now = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
        let (state, stuck) = stuck_reader(&w, &now);
        let not_ready: fn() -> myotis_swarm::SwarmError = || myotis_swarm::SwarmError::NotReady("no peers".into());
        let stopped: fn() -> myotis_swarm::SwarmError = || myotis_swarm::SwarmError::Stopped;
        let dry = || state.0.reach.lock().unwrap().dry;
        for (refuses, peers) in [(not_ready, 0), (stopped, 24)] {
            *stuck.refuses.lock().unwrap() = Some(refuses);
            stuck.peers.store(peers, Ordering::Relaxed);
            paused().block_on(follow(&state, &now, 1));
            assert_eq!(dry(), 0);
        }
        stuck.peers.store(24, Ordering::Relaxed);
        *stuck.refuses.lock().unwrap() = None;
        now.store(NOW, Ordering::Relaxed);
        paused().block_on(async {
            tokio::time::sleep(READY_MISS_OLD).await;
            state.newest(S + 2);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(state.newest(S + 2).map(|r| r.block), Some(S + 2), "found as soon as the node is ready");
        });
    }

    #[test]
    fn a_missed_ready_record_is_asked_for_again_and_a_late_one_is_found() {
        let w = world(2);
        let slot = Slots::MAINNET.at(NOW);
        let now = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
        let (state, stuck) = stuck_reader(&w, &now);
        let asked = |s: u64| {
            let address = myotis_swarm_reader::soc::soc_address(&versions::id::ready(CHAIN, s), &w.owner).0;
            stuck.store.asked.lock().unwrap().iter().filter(|a| **a == address).count()
        };
        paused().block_on(async {
            state.newest(S + 2);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(state.newest(S + 2).map(|r| r.block), Some(S + 2));
            // Three slots on, nothing new is written: the two newest slots are asked for
            // every few seconds, the older one not again for half a minute.
            now.store(NOW + 36, Ordering::Relaxed);
            for _ in 0..4 {
                state.newest(S + 2);
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            assert_eq!(asked(slot + 1), 1, "an older slot is not asked for at every tick");
            assert!((2..=4).contains(&asked(slot + 3)), "the clock's slot is asked for again: {}", asked(slot + 3));
            assert_eq!(asked(slot), 1, "no slot at or below the newest record found is asked for again");
            // The publisher catches up: the older slot's record appears late, and is found.
            let mut late = ready_at(&w, S + 2);
            late.block = S + 3;
            stuck.store.add_soc(&w.key, &versions::id::ready(CHAIN, slot + 1), &late.encode().unwrap());
            tokio::time::sleep(READY_MISS_OLD).await;
            state.newest(S + 2);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(state.newest(S + 2).map(|r| r.block), Some(S + 3));
        });
    }

    /// Reads until the background probe has found the `ready` record (the first read never
    /// waits for it).
    async fn read(state: &SwarmState<Store>, root: B256, n: u64, key: B256) -> Option<Option<Account>> {
        for _ in 0..200 {
            if let Some(answer) = state.account_at(root, n, key).await {
                return Some(answer);
            }
            if state.0.reach.lock().unwrap().ready.is_some() {
                return state.account_at(root, n, key).await;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        None
    }

    #[test]
    fn accounts_are_read_at_every_version_and_only_there() {
        let w = world(3);
        let state = reader(&w);
        rt().block_on(async {
            // The first read finds no `ready` record known: `None` at once, and a probe.
            assert_eq!(state.account_at(w.roots[3], S + 3, key_of(0)).await, None);
            for n in 1..=3u64 {
                let (root, at) = (w.roots[n as usize], &w.history.states[n as usize]);
                // Present, changed at this block, appeared, removed, never there.
                for key in [key_of(0), key_of(n), key_of(50 + n), key_of(30 + n), neighbour()] {
                    let got = read(&state, root, S + n, key).await.unwrap_or_else(|| panic!("no answer at block {}", S + n));
                    assert_eq!(got.as_ref(), at.get(&key), "key {key} at block {}", S + n);
                }
            }
            // The base's own block is left to the peers, and so is a block the catalog's
            // entry does not hold.
            assert_eq!(state.account_at(w.roots[0], S, key_of(0)).await, None);
            assert_eq!(state.account_at(w.roots[0], S - 1, key_of(0)).await, None);
            // A block above the newest ready record: no read is tried.
            let asked = w.store.asked.lock().unwrap().len();
            assert_eq!(state.account_at(w.roots[3], S + 4, key_of(0)).await, None);
            assert_eq!(w.store.asked.lock().unwrap().len(), asked);
            // The ready record's block under another root than it names (a fork): the same.
            assert_eq!(state.account_at(w.roots[2], S + 3, key_of(0)).await, None);
            // Switched off: nothing at all.
            state.set_on(false);
            assert_eq!(state.account_at(w.roots[1], S + 1, key_of(0)).await, None);
        });
    }

    #[test]
    fn the_answer_is_the_one_the_reader_hands_the_engine() {
        let w = world(1);
        let state = reader(&w);
        rt().block_on(async {
            read(&state, w.roots[1], S + 1, key_of(0)).await.expect("the probe found the ready record");
            // By address: the engine's seam hashes it.
            let held = state.account(w.roots[1].0, S + 1, address_of(0)).await.expect("answered");
            let want = &w.history.states[1][&key_of(0)];
            assert!(held.exists);
            assert_eq!((held.nonce, held.storage_root, held.code_hash), (want.nonce, want.storage_root.0, want.code_hash.0));
            assert_eq!(held.balance, want.balance.to_be_bytes_trimmed_vec());
            // The account block 1 removed: absent, with the values of an empty account.
            let absent = state.account(w.roots[1].0, S + 1, address_of(31)).await.expect("answered");
            assert!(!absent.exists && absent.balance.is_empty() && absent.nonce == 0);
            assert_eq!(absent.storage_root, myotis_swarm_reader::state1::account::EMPTY_ROOT.0);
            assert_eq!(absent.code_hash, myotis_swarm_reader::state1::account::EMPTY_CODE.0);
        });
    }

    #[test]
    fn a_slot_of_an_account_without_storage_is_zero_and_any_other_needs_the_versions_storage() {
        let w = world(1);
        let root = w.roots[1];
        for storage in [false, true] {
            let state = reader_with(&w, storage);
            rt().block_on(async {
                read(&state, root, S + 1, key_of(1)).await.expect("the probe found the ready record");
                // Block 1 made account 1 one without storage: every slot is zero, proved
                // by the account alone.
                let (held, value) = state.slot_at(root, S + 1, key_of(1), B256::ZERO).await.expect("answered");
                assert_eq!(held.as_ref(), w.history.states[1].get(&key_of(1)));
                assert!(!has_storage(held.as_ref().unwrap()));
                assert_eq!(value, U256::ZERO);
                // The account block 1 removed: no account, no slot.
                assert_eq!(state.slot_at(root, S + 1, key_of(31), B256::ZERO).await, Some((None, U256::ZERO)));
                // A contract: the history's versions publish no storage, whatever the
                // catalog says, so the peers are asked. Never a zero for want of records.
                assert!(has_storage(&w.history.states[1][&key_of(0)]));
                assert_eq!(state.slot_at(root, S + 1, key_of(0), B256::ZERO).await, None);
                // Through the seam: by address, the value without leading zeros.
                let (account, value) = state.storage(root.0, S + 1, address_of(1), [0; 32]).await.expect("answered");
                assert!(account.exists && value.is_empty());
                assert_eq!(state.storage(root.0, S + 1, address_of(0), [0; 32]).await, None);
                // An account proved is not proved again by the next read of it.
                let asked = w.store.asked.lock().unwrap().len();
                assert!(state.account_at(root, S + 1, key_of(1)).await.is_some());
                assert_eq!(w.store.asked.lock().unwrap().len(), asked);
            });
        }
    }

    #[test]
    fn the_slots_of_a_small_and_of_a_large_contract_are_read_and_zero_where_they_hold_none() {
        let (w, contracts) = storage_world();
        let root = w.roots[1];
        let state = reader_with(&w, true);
        rt().block_on(async {
            read(&state, root, S + 1, key_of(3)).await.expect("the probe found the ready record");
            for (key, slots) in [(key_of(3), &contracts.small), (key_of(6), &contracts.large)] {
                // Changed at this block, left alone, and never written.
                for p in [0u64, 2, 39, 399, 5000] {
                    let position = shistory::pos(p);
                    let (account, value) = state.slot_at(root, S + 1, key, position).await.unwrap_or_else(|| panic!("slot {p} of {key} was not read"));
                    assert_eq!(account.as_ref(), w.history.states[1].get(&key));
                    assert_eq!(value, slots.get(&slot_key(&position)).copied().unwrap_or_default(), "slot {p} of {key}");
                }
            }
            // Through the seam: the value without leading zeros.
            let (_, value) = state.storage(root.0, S + 1, address_of(3), shistory::pos(2).0).await.expect("answered");
            assert_eq!(value, vec![77]);
        });
    }

    #[test]
    fn a_refused_slot_read_keeps_nothing_it_was_given_nor_the_version_it_started_from() {
        let (w, contracts) = storage_world();
        let root = w.roots[1];
        let key = key_of(3);
        let state = reader_with(&w, true);
        rt().block_on(async {
            read(&state, root, S + 1, key).await.expect("the probe found the ready record");
            let version = state.0.proved.lock().unwrap()[&(root, key)].0.clone();
            let wave = version.storage_wave(&key);
            let (companion, version_record) = (wave[0], versions::id::version(CHAIN, &root));
            // The publisher's key signs a companion that says something else of the
            // contract: the slots no longer come out at the account's storage root.
            let honest = w.history.records[&companion].clone();
            let mut wrong = honest.clone();
            *wrong.last_mut().unwrap() ^= 1;
            w.store.add_soc(&w.key, &companion, &wrong);
            assert_eq!(state.slot_at(root, S + 1, key, shistory::pos(2)).await, None);
            let held = |id: &B256| state.0.records.lock().unwrap().held.contains_key(id);
            assert!(wave.iter().all(|id| !held(id)), "a record handed to the refused read was kept");
            assert!(!held(&version_record), "the version record the refused read started from was kept");
            assert!(state.0.proved.lock().unwrap().keys().all(|(r, _)| *r != root), "an account proved with that version record was kept");
            // Wrong again on the next read, which starts from the version record anew.
            assert_eq!(state.slot_at(root, S + 1, key, shistory::pos(2)).await, None);
            // Put right: answered.
            w.store.add_soc(&w.key, &companion, &honest);
            let (_, value) = state.slot_at(root, S + 1, key, shistory::pos(2)).await.expect("answered once the record is right");
            assert_eq!(value, contracts.small[&slot_key(&shistory::pos(2))]);
        });
    }

    /// An account whose code is `code`.
    fn with_code(code: &[u8]) -> Account {
        Account { code_hash: keccak256(code), ..account(1) }
    }

    /// Stores `code`'s record as its publisher would: inline, or its chunks and their list.
    fn add_code(w: &World, code: &[u8]) -> B256 {
        let rec = if code.len() <= storage::MAX_INLINE_CODE {
            storage::CodeRec::Inline(code.to_vec())
        } else {
            let chunks = code.chunks(storage::CODE_CHUNK).map(|part| w.store.add_file(part)).collect();
            storage::CodeRec::Chunks { length: code.len() as u32, chunks }
        };
        let id = storage::id::code(CHAIN, &keccak256(code));
        w.store.add_soc(&w.key, &id, &rec.encode().unwrap());
        id
    }

    #[test]
    fn code_is_read_inline_and_in_chunks_and_only_as_the_accounts_hash_names_it() {
        let short = vec![0x60u8; 300];
        let long: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let other: Vec<u8> = (0..10_000u32).map(|i| (i % 241) as u8).collect();
        let mut all = states();
        all.truncate(2);
        all[1].insert(key_of(3), with_code(&short));
        all[1].insert(key_of(6), with_code(&long));
        all[1].insert(key_of(9), with_code(&other));
        let w = world_of(all, 1);
        let root = w.roots[1];
        add_code(&w, &short);
        add_code(&w, &long);
        // The record of `other` names the chunks of `long`: same length, another code.
        let wrong = storage::id::code(CHAIN, &keccak256(&other));
        let chunks: Vec<B256> = long.chunks(storage::CODE_CHUNK).map(|part| w.store.add_file(part)).collect();
        w.store.add_soc(&w.key, &wrong, &storage::CodeRec::Chunks { length: other.len() as u32, chunks }.encode().unwrap());
        let state = reader_with(&w, true);
        rt().block_on(async {
            read(&state, root, S + 1, key_of(3)).await.expect("the probe found the ready record");
            assert_eq!(state.code_at(root, S + 1, key_of(3)).await, Some(short.clone()));
            assert_eq!(state.code_at(root, S + 1, key_of(6)).await, Some(long.clone()));
            // No code, and no account: empty, without a record.
            assert_eq!(state.code_at(root, S + 1, key_of(1)).await, Some(Vec::new()));
            assert_eq!(state.code_at(root, S + 1, key_of(31)).await, Some(Vec::new()));
            // A code hash the dataset has no record of: the peers are asked.
            assert_eq!(state.code_at(root, S + 1, key_of(0)).await, None);
            // Chunks that are not the code: no answer, and the record is not kept.
            assert_eq!(state.code_at(root, S + 1, key_of(9)).await, None);
            assert!(!state.0.records.lock().unwrap().held.contains_key(&wrong), "the refused code record was kept");
            // Put right: read again, and answered.
            assert_eq!(add_code(&w, &other), wrong);
            assert_eq!(state.code_at(root, S + 1, key_of(9)).await, Some(other.clone()));
            // Through the seam, by address.
            assert_eq!(state.code(root.0, S + 1, address_of(6)).await, Some(long.clone()));
        });
        // A catalog whose entry has no code records: not asked at all.
        let bare = reader_with(&w, false);
        rt().block_on(async {
            read(&bare, root, S + 1, key_of(3)).await.expect("the probe found the ready record");
            assert_eq!(bare.code_at(root, S + 1, key_of(3)).await, None);
            assert_eq!(bare.code_at(root, S + 1, key_of(1)).await, Some(Vec::new()), "no code needs no record");
        });
    }

    #[test]
    fn a_wrong_record_of_the_publisher_gives_no_answer_and_is_not_kept() {
        let w = world(2);
        let state = reader(&w);
        rt().block_on(async {
            let good = read(&state, w.roots[2], S + 2, key_of(2)).await.expect("answered");
            assert_eq!(good.as_ref(), w.history.states[2].get(&key_of(2)));
            // The publisher's key signs another version record for block 1's root: the one
            // of block 2, whose cover also holds block 2's slice. Account 2 changed at
            // block 2, so its bucket comes out as block 2 has it, and not under the root
            // asked for. (An account block 2 left alone still reads, and rightly: its
            // bucket is the same at both blocks, and proves against block 1's root.)
            let id = versions::id::version(CHAIN, &w.roots[1]);
            let other = w.history.records[&versions::id::version(CHAIN, &w.roots[2])].clone();
            w.store.add_soc(&w.key, &id, &other);
            assert_eq!(state.account_at(w.roots[1], S + 1, key_of(2)).await, None);
            assert!(!state.0.records.lock().unwrap().held.contains_key(&id), "the refused record was kept");
            // Put right: the next read fetches it again and answers.
            w.store.add_soc(&w.key, &id, &w.history.records[&id]);
            tokio::time::sleep(Duration::from_millis(10)).await;
            let again = state.account_at(w.roots[1], S + 1, key_of(2)).await.expect("answered once the record is right");
            assert_eq!(again.as_ref(), w.history.states[1].get(&key_of(2)));
            assert_ne!(again.as_ref(), w.history.states[2].get(&key_of(2)), "the test's account does not change at block 2");
        });
    }

    #[test]
    fn a_read_gives_up_at_its_budget_and_what_arrives_later_is_kept() {
        /// Answers every chunk after a delay.
        struct Slow(Store, Duration);
        impl RawChunks for Slow {
            fn raw(&self, address: [u8; 32], m: bool) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, myotis_swarm::SwarmError>> + Send {
                let (read, delay) = (self.0.raw(address, m), self.1);
                async move {
                    tokio::time::sleep(delay).await;
                    read.await
                }
            }
        }
        let w = world(1);
        // Each record takes 1.5 s: the version record arrives within the budget, the wave
        // after it does not.
        let slow = Arc::new(Slow(Store::default(), Duration::from_millis(1500)));
        *slow.0.chunks.lock().unwrap() = w.store.chunks.lock().unwrap().clone();
        let source = Source::parse(&format!(
            r#"{{"catalog": {{"schema": 1, "updated": "2026-12-28T00:00:00Z", "movedTo": null, "datasets": [
                {{"dataset": "state1", "chain": 1, "owner": "{:#x}", "status": "live", "base": {S}, "last": null,
                  "versions": {{"accounts": true, "storage": false}},
                  "kinds": [21, 22, 23, 24, 25, 26, 30, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 47],
                  "paidUntil": "2027-02-07", "batches": []}}]}}}}"#,
            w.owner
        ))
        .unwrap();
        let state = SwarmState::with_clock(Fetcher::new(Arc::clone(&slow)), Slots::MAINNET, Catalogs::new(source, []), Box::new(|| NOW));
        state.set_on(true);
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
        rt.block_on(async {
            assert_eq!(state.account_at(w.roots[1], S + 1, key_of(0)).await, None, "no ready record yet");
            tokio::time::sleep(Duration::from_secs(5)).await;
            let started = Instant::now();
            assert_eq!(state.account_at(w.roots[1], S + 1, key_of(0)).await, None);
            assert_eq!(started.elapsed(), BUDGET, "the read did not end at its budget");
            // The lookups the read left behind end, and their records stay.
            tokio::time::sleep(Duration::from_secs(5)).await;
            let started = Instant::now();
            let got = state.account_at(w.roots[1], S + 1, key_of(0)).await.expect("answered from what arrived");
            assert_eq!(got.as_ref(), w.history.states[1].get(&key_of(0)));
            assert!(started.elapsed() < BUDGET);
        });
    }

    #[test]
    fn a_node_with_too_few_peers_or_no_permit_is_not_asked() {
        struct Peers(Store, u32);
        impl RawChunks for Peers {
            fn raw(&self, address: [u8; 32], m: bool) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, myotis_swarm::SwarmError>> + Send {
                self.0.raw(address, m)
            }
            fn peers(&self) -> Option<u32> {
                Some(self.1)
            }
        }
        let w = world(1);
        let few = Arc::new(Peers(Store::default(), 2));
        *few.0.chunks.lock().unwrap() = w.store.chunks.lock().unwrap().clone();
        let good = reader(&w);
        let state = SwarmState::with_clock(Fetcher::new(Arc::clone(&few)), Slots::MAINNET, good.catalogs().lock().unwrap().clone(), Box::new(|| NOW));
        state.set_on(true);
        rt().block_on(async {
            // The ready record is known (the probe may run with few peers: its miss costs
            // nothing), the read is not tried.
            for _ in 0..50 {
                assert_eq!(state.account_at(w.roots[1], S + 1, key_of(0)).await, None);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(state.0.reach.lock().unwrap().ready.is_some());
            let version = versions::id::version(CHAIN, &w.roots[1]);
            let address = myotis_swarm_reader::soc::soc_address(&version, &w.owner);
            assert!(!few.0.asked.lock().unwrap().contains(&address.0), "a read was tried through two peers");

            // No permit free within the budget: `None`, nothing asked.
            read(&good, w.roots[1], S + 1, key_of(0)).await.expect("answered");
            let held = Arc::clone(&good.0.permits).acquire_many_owned(PERMITS as u32).await.unwrap();
            good.0.records.lock().unwrap().held.clear();
            let asked = w.store.asked.lock().unwrap().len();
            // (Another account than the one just read, which is kept as proved.)
            assert_eq!(good.account_at(w.roots[1], S + 1, key_of(1)).await, None);
            assert_eq!(w.store.asked.lock().unwrap().len(), asked);
            // One that frees in time is waited for.
            let (waited, _) = tokio::join!(good.account_at(w.roots[1], S + 1, key_of(1)), async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                drop(held);
                good.0.landed.notify_waiters();
            });
            assert!(waited.is_some());
        });
    }

    #[test]
    fn a_catalog_read_that_failed_is_not_tried_again_within_the_hour() {
        let w = world(1);
        // The default feed, which this store does not hold: every read of it ends absent.
        let state = SwarmState::with_clock(Fetcher::new(Arc::clone(&w.store)), Slots::MAINNET, Catalogs::new(Source::default(), []), Box::new(|| NOW));
        assert!(state.catalog_due(NOW), "a feed never read is due");
        rt().block_on(async {
            let mut copy = state.0.catalogs.lock().unwrap().clone();
            let did = crate::swarmcatalog::refresh(&mut copy, &state.0.fetch, NOW, Duration::from_secs(5)).await;
            assert_eq!(did, crate::swarmcatalog::Refreshed::Asked);
        });
        // As the keeper does after a read that asked the feed.
        *state.0.catalog_tried.lock().unwrap() = Some(NOW);
        assert!(!state.catalog_due(NOW + 30), "tried again at the next keeper tick");
        assert!(!state.catalog_due(NOW + 3599));
        assert!(state.catalog_due(NOW + 3600));
    }

    /// Live, on Swarm mainnet: accounts read from state1 at the newest block its `ready`
    /// record names, under the state root that record gives (the publisher's word, which is
    /// enough here: the read still has to come out at that root). Prints how long reads
    /// take, cold and warm; asserts only that one comes out.
    #[test]
    #[ignore]
    fn accounts_live() {
        let node = Arc::new(myotis_swarm::SwarmNode::start(myotis_swarm::SwarmConfig::mainnet()).expect("the node starts"));
        let fetch = Fetcher::new(Arc::clone(&node));
        let state = SwarmState::new(fetch.clone(), Slots::MAINNET, Catalogs::new(Source::default(), []));
        state.set_on(true);
        let addresses: [(&str, [u8; 20]); 3] = [
            ("vitalik.eth", [0xd8, 0xda, 0x6b, 0xf2, 0x69, 0x64, 0xaf, 0x9d, 0x7e, 0xed, 0x9e, 0x03, 0xe5, 0x34, 0x15, 0xd3, 0x7a, 0xa9, 0x60, 0x45]),
            ("WETH", [0xc0, 0x2a, 0xaa, 0x39, 0xb2, 0x23, 0xfe, 0x8d, 0x0a, 0x0e, 0x5c, 0x4f, 0x27, 0xea, 0xd9, 0x08, 0x3c, 0x75, 0x6c, 0xc2]),
            ("an empty address", [0x42; 20]),
        ];
        rt().block_on(async {
            let started = std::time::Instant::now();
            assert!(crate::swarmcatalog::ready(&fetch, Instant::now() + Duration::from_secs(60)).await);
            // The ready record: probed in the background by the first read of a block
            // above what is known.
            let owner = state.place(u64::MAX / 2, Part::Accounts).expect("the shipped catalog names a live state1");
            let mut ready = None;
            for _ in 0..120 {
                state.reaches(owner, u64::MAX / 2, &B256::ZERO);
                tokio::time::sleep(Duration::from_secs(1)).await;
                ready = state.0.reach.lock().unwrap().ready.clone();
                if ready.is_some() {
                    break;
                }
            }
            let ready = ready.expect("a ready record within two minutes");
            println!("ready record: block {} after {:?}", ready.block, started.elapsed());
            for (name, address) in addresses {
                let mut tries = 0;
                let cold = std::time::Instant::now();
                let answer = loop {
                    tries += 1;
                    if let Some(a) = state.account(ready.state_root.0, ready.block, address).await {
                        break Some(a);
                    }
                    if tries == 60 {
                        break None;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                };
                println!("{name}: {} after {tries} tries of at most {BUDGET:?}, {:?} in all; {} records held", match &answer {
                    Some(a) if a.exists => format!("nonce {}, balance 0x{}", a.nonce, a.balance.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                    Some(_) => "absent".to_string(),
                    None => "NO ANSWER".to_string(),
                }, cold.elapsed(), state.0.records.lock().unwrap().held.len());
                let warm = std::time::Instant::now();
                let again = state.account(ready.state_root.0, ready.block, address).await;
                println!("  again: {} in {:?}", if again.is_some() { "answered" } else { "no answer" }, warm.elapsed());
                assert!(answer.is_some(), "{name} was not read");
            }
        });
    }
    /// Live, on Swarm mainnet: a slot of a small and of a large contract and a code, at the
    /// newest block the dataset's `ready` record names. Prints how long reads take; asserts
    /// what the contracts are known to hold (WETH's `decimals`, a non-zero USDT supply, a
    /// code that hashes to its account's code hash, which the read itself checks).
    #[test]
    #[ignore]
    fn slots_and_code_live() {
        let node = Arc::new(myotis_swarm::SwarmNode::start(myotis_swarm::SwarmConfig::mainnet()).expect("the node starts"));
        let fetch = Fetcher::new(Arc::clone(&node));
        let state = SwarmState::new(fetch.clone(), Slots::MAINNET, Catalogs::new(Source::default(), []));
        state.set_on(true);
        let weth = [0xc0, 0x2a, 0xaa, 0x39, 0xb2, 0x23, 0xfe, 0x8d, 0x0a, 0x0e, 0x5c, 0x4f, 0x27, 0xea, 0xd9, 0x08, 0x3c, 0x75, 0x6c, 0xc2];
        let usdt = [0xda, 0xc1, 0x7f, 0x95, 0x8d, 0x2e, 0xe5, 0x23, 0xa2, 0x20, 0x62, 0x06, 0x99, 0x45, 0x97, 0xc1, 0x3d, 0x83, 0x1e, 0xc7];
        let position = |n: u8| {
            let mut p = [0u8; 32];
            p[31] = n;
            p
        };
        rt().block_on(async {
            let started = std::time::Instant::now();
            assert!(crate::swarmcatalog::ready(&fetch, Instant::now() + Duration::from_secs(60)).await);
            let owner = state.place(u64::MAX / 2, Part::Storage).expect("the shipped catalog names a live state1 with storage");
            let mut ready = None;
            for _ in 0..120 {
                state.reaches(owner, u64::MAX / 2, &B256::ZERO);
                tokio::time::sleep(Duration::from_secs(1)).await;
                ready = state.0.reach.lock().unwrap().ready.clone();
                if ready.is_some() {
                    break;
                }
            }
            let ready = ready.expect("a ready record within two minutes");
            println!("ready record: block {} after {:?}", ready.block, started.elapsed());
            let (root, n) = (ready.state_root.0, ready.block);
            // How long a read takes when it is given the time: the account, then the slot.
            let t = std::time::Instant::now();
            let long = Instant::now() + Duration::from_secs(90);
            let account = state.proved(B256::from(root), n, keccak256(weth), long).await;
            println!("WETH account with 90 s: {} in {:?}; {} records held", account.is_some(), t.elapsed(), state.0.records.lock().unwrap().held.len());
            let t = std::time::Instant::now();
            let slot = state.slot_by(B256::from(root), n, keccak256(weth), B256::from(position(2)), Instant::now() + Duration::from_secs(90)).await;
            println!("WETH slot 2 with 90 s: {:?} in {:?}; {} records held", slot.map(|(_, v)| v), t.elapsed(), state.0.records.lock().unwrap().held.len());
            for (name, address, slot) in [("WETH decimals (slot 2)", weth, 2u8), ("USDT total supply (slot 1)", usdt, 1)] {
                let (cold, mut tries, mut answer) = (std::time::Instant::now(), 0, None);
                while answer.is_none() && tries < 60 {
                    tries += 1;
                    answer = state.storage(root, n, address, position(slot)).await;
                    if answer.is_none() {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
                let value = answer.as_ref().map(|(_, v)| v.iter().map(|b| format!("{b:02x}")).collect::<String>());
                println!("{name}: {value:?} after {tries} tries, {:?} in all; {} records held", cold.elapsed(), state.0.records.lock().unwrap().held.len());
                let warm = std::time::Instant::now();
                let again = state.storage(root, n, address, position(slot)).await;
                println!("  again: {} in {:?}", if again.is_some() { "answered" } else { "no answer" }, warm.elapsed());
                let (account, value) = answer.unwrap_or_else(|| panic!("{name} was not read"));
                assert!(account.exists);
                if slot == 2 {
                    assert_eq!(value, vec![18]);
                } else {
                    assert!(!value.is_empty());
                }
            }
            for (name, address) in [("WETH", weth), ("USDT", usdt)] {
                let (cold, mut tries, mut code) = (std::time::Instant::now(), 0, None);
                while code.is_none() && tries < 60 {
                    tries += 1;
                    code = state.code(root, n, address).await;
                    if code.is_none() {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
                println!("{name} code: {:?} bytes after {tries} tries, {:?} in all", code.as_ref().map(Vec::len), cold.elapsed());
                let warm = std::time::Instant::now();
                let again = state.code(root, n, address).await;
                println!("  again: {} in {:?}", if again.is_some() { "answered" } else { "no answer" }, warm.elapsed());
                let code = code.unwrap_or_else(|| panic!("the code of {name} was not read"));
                let account = state.account(root, n, address).await.expect("the account is kept as proved");
                assert_eq!(keccak256(&code).0, account.code_hash);
            }
        });
    }
}
