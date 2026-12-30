//! Where a transaction was mined, from the transaction index (tx1) on Swarm
//! (`docs/ideas/swarm-client-part5.md`): the engine's [`TxSource`], asked by the reader
//! for a hash its scan of the newest blocks did not find.
//!
//! **What is read here are candidates, by the index's publisher's word.** The index
//! keeps, per slice of blocks, buckets of `(fingerprint, block, position)`; a lookup
//! reads the newest head record, the descriptor of every slice the head's cover names
//! and, in each, the one bucket the hash falls into. Each record is checked to be the
//! one asked for (its owner's signature, the slice and the bucket it says it is, a pages
//! file against its reference). Whether a candidate is true is the reader's to check,
//! against a block it verified. A publisher that leaves a transaction out makes it read
//! as not seen, as it reads without the index.
//!
//! What a lookup shows the Swarm network: the addresses of the buckets read, one per
//! slice. They say that the hash is one of the few hundred of each bucket, not which.
//!
//! A read ends at its deadline. What was read of the head (every record found there or
//! found missing) and of the descriptors is kept, so a read that ran out of time gets
//! further the next time.

use crate::swarmfetch::{FetchError, RawChunks};
use crate::swarmstate::SwarmState;
use myotis_net::el::txsource::{Answer, TxSource};
use myotis_swarm_reader::addr::cover::SliceId;
use myotis_swarm_reader::addr::layout::{HeadRecord, PAGE_SIZE};
use myotis_swarm_reader::alloy_primitives::{Address, B256};
use myotis_swarm_reader::tx1::layout::{bucket_id, head_id, origin_id, slice_id, TxSliceRecord};
use myotis_swarm_reader::tx1::lookup::{bucket, bucket_candidates, paged_candidates, slices, BucketHit};
use myotis_swarm_reader::tx1::read;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// What one lookup may take. It is asked only for a hash the scan did not find, which
/// would otherwise read as not seen; the reader waits a second longer.
const BUDGET: Duration = Duration::from_secs(7);

/// How long a head record found is used before a newer one is looked for: the index
/// gets one every unit of 64 blocks, about 13 minutes.
const HEAD_FRESH: Duration = Duration::from_secs(300);

/// Seconds a unit of 64 blocks takes, for the guess of the newest head record.
const UNIT_SECS: u64 = 64 * 12;

/// Units the guess stays behind the clock: a unit is written once it is finalized.
const HEAD_LAG_UNITS: u64 = 2;

/// The most candidates one slice may give for a hash. The reader tries four
/// (`TX_SOURCE_CANDIDATES`); a slice that names more than this for one fingerprint is
/// not an index worth reading.
const SLICE_CANDIDATES: usize = 64;

/// The longest pages file read for one bucket: 256 pages, tens of thousands of
/// records, where an honest bucket that does not fit a chunk has a few pages. The
/// publisher's word names the size, and a file of one repeated chunk costs it nothing.
const MAX_PAGES: u64 = 1 << 20;

/// Slice descriptors remembered. They never change.
const REMEMBERED: usize = 1024;

/// One owner's index as far as it was read: its origin, and the newest head record
/// found with its number.
#[derive(Clone)]
struct Index {
    origin: HeadRecord,
    head: (u64, HeadRecord),
    /// Whether the clock's guess was asked for: once it was, the search goes on from
    /// `head` and `missing` alone.
    started: bool,
    /// The lowest head record found not to be there, in the search that is running or
    /// was cut: the newest is below it. Forgotten when a new search starts, since
    /// records are added.
    missing: Option<u64>,
    /// When the search for the newest head last ran to its end; `None` if none has.
    searched: Option<Instant>,
}

/// What a search for a newer head may take when it runs beside the lookups, for a head
/// that is no longer fresh: a record that is not there can take the node half a minute.
const REFRESH: Duration = Duration::from_secs(60);

/// The most slices of one head's cover that are read: each is a read of its own.
const MAX_SLICES: usize = 64;

/// Lookups that run at once; one more is not started, and reads as not available.
const AT_ONCE: usize = 4;

/// The reader: the engine's catalogs and its node, through the state reader that holds
/// them.
pub struct SwarmTx<S: RawChunks> {
    state: SwarmState<S>,
    indexes: Arc<Mutex<HashMap<Address, Index>>>,
    descriptors: Arc<Mutex<HashMap<(Address, SliceId), TxSliceRecord>>>,
    permits: Arc<tokio::sync::Semaphore>,
    /// The owners whose index a search beside the lookups is running for.
    refreshing: Arc<Mutex<std::collections::HashSet<Address>>>,
    /// What lets one pages file be read at a time.
    paged: Arc<Mutex<HashMap<Address, Arc<tokio::sync::Semaphore>>>>,
}

impl<S: RawChunks> SwarmTx<S> {
    /// A handle on the same reader: its heads and descriptors are kept in one place.
    pub(crate) fn share(&self) -> Self {
        self.handle()
    }

    pub(crate) fn new(state: SwarmState<S>) -> Self {
        SwarmTx { state, indexes: Arc::default(), descriptors: Arc::default(), permits: Arc::new(tokio::sync::Semaphore::new(AT_ONCE)), refreshing: Arc::default(), paged: Arc::default() }
    }

    fn handle(&self) -> Self {
        SwarmTx { state: self.state.clone(), indexes: Arc::clone(&self.indexes), descriptors: Arc::clone(&self.descriptors), permits: Arc::clone(&self.permits), refreshing: Arc::clone(&self.refreshing), paged: Arc::clone(&self.paged) }
    }

    /// Head record `n` of `owner`'s index, checked against its origin. `Ok(None)`: no
    /// peer delivered it, which is how a number above the newest reads (and a record
    /// that is not this index's counts the same). `Err`: the node could not say by
    /// `deadline` (not ready, stopped, failing), which decides nothing.
    async fn update(&self, owner: Address, origin: &HeadRecord, n: u64, deadline: Instant) -> Result<Option<HeadRecord>, ()> {
        let id = head_id(self.state.chain(), n);
        loop {
            match tokio::time::timeout_at(deadline, self.state.fetcher().soc(&owner, &id, true)).await.map_err(|_| ())? {
                Ok(payload) => return Ok(read::head(origin, n, &payload).ok()),
                Err(FetchError::NotDelivered | FetchError::Invalid(_)) => return Ok(None),
                Err(FetchError::Failed(_)) => tokio::time::sleep_until((Instant::now() + Duration::from_millis(500)).min(deadline)).await,
                Err(_) => return Err(()),
            }
            if Instant::now() >= deadline {
                return Err(());
            }
        }
    }

    /// Moves `index` towards the newest head record until `deadline`: first the clock's
    /// guess, then up in doubling steps while nothing is known to be missing, then
    /// between the newest found and the lowest missing (from the top down in doubling
    /// steps until one is there, since the newest is near the guess; then by halves).
    /// Every clean answer is kept in `index`, so a search that is cut goes on from
    /// there. Whether it ran to its end: the record after the head is missing.
    async fn search(&self, owner: Address, index: &mut Index, deadline: Instant) -> bool {
        let (mut step, mut back, mut hit) = (1u64, 1u64, false);
        loop {
            let n = match index.missing {
                Some(missing) if missing <= index.head.0.saturating_add(1) => return true,
                Some(missing) if hit => index.head.0.saturating_add(missing.saturating_sub(index.head.0) / 2),
                Some(missing) => missing.saturating_sub(back).max(index.head.0.saturating_add(1)),
                None if !index.started => {
                    let guess = (self.state.now().saturating_sub(index.origin.last_block_timestamp) / UNIT_SECS).saturating_sub(HEAD_LAG_UNITS);
                    if guess <= index.head.0 {
                        index.started = true;
                        continue;
                    }
                    guess
                }
                None => index.head.0.saturating_add(step),
            };
            let Ok(answer) = self.update(owner, &index.origin, n, deadline).await else { return false };
            let guessed = !index.started;
            index.started = true;
            match answer {
                Some(head) => {
                    index.head = (n, head);
                    // Bisect once something below a known miss is there; a hit at the
                    // guess itself says nothing of how far above the newest is.
                    hit = index.missing.is_some();
                    if !guessed {
                        step = step.saturating_mul(2);
                    }
                }
                None => {
                    index.missing = Some(n);
                    if !guessed {
                        back = back.saturating_mul(2);
                    }
                }
            }
        }
    }

    /// Keeps what a search found of `owner`'s index, unless another got further
    /// meanwhile: the newer head stays.
    fn keep(&self, owner: Address, index: Index) -> Option<HeadRecord> {
        let mut indexes = self.indexes.lock().ok()?;
        let entry = indexes.entry(owner).or_insert_with(|| index.clone());
        if index.head.0 >= entry.head.0 {
            *entry = index;
        }
        Some(entry.head.1.clone())
    }

    /// The newest head record of `owner`'s index that is known by `deadline`. A cold
    /// index is searched here, with half the time that is left (the slices need the
    /// rest). A head that was found and is no longer fresh is used as it is, and a
    /// newer one looked for beside the lookups, one search an owner at a time. A record
    /// that is withheld, or a search cut short, makes the head older than the newest,
    /// never wrong: every record is checked against the origin, and an older head names
    /// an older cover of the same index.
    async fn head(&self, owner: Address, deadline: Instant) -> Option<HeadRecord> {
        let kept = self.indexes.lock().ok()?.get(&owner).cloned();
        let mut index = match kept {
            Some(index) => match index.searched {
                Some(at) if at.elapsed() < HEAD_FRESH => return Some(index.head.1),
                Some(_) => {
                    self.refresh(owner, index.clone());
                    return Some(index.head.1);
                }
                None => index,
            },
            None => {
                let id = origin_id(self.state.chain());
                let payload = self.state.fetcher().soc_until(&owner, &id, true, deadline).await?;
                let origin = HeadRecord::decode(&payload).ok()?;
                // The origin is head record 0.
                Index { head: (0, origin.clone()), origin, started: false, missing: None, searched: None }
            }
        };
        let now = Instant::now();
        if self.search(owner, &mut index, now + deadline.saturating_duration_since(now) / 2).await {
            index.searched = Some(Instant::now());
        }
        self.keep(owner, index)
    }

    /// Starts a search for a head newer than `index`'s beside the lookups, unless one
    /// runs for `owner`. When it is cut, the head stays stale and the next lookup
    /// starts it again.
    fn refresh(&self, owner: Address, mut index: Index) {
        let Ok(mut refreshing) = self.refreshing.lock() else { return };
        if !refreshing.insert(owner) {
            return;
        }
        drop(refreshing);
        let this = self.handle();
        tokio::spawn(async move {
            // Records were added since: what was missing may be there.
            index.missing = None;
            if this.search(owner, &mut index, Instant::now() + REFRESH).await {
                index.searched = Some(Instant::now());
            }
            this.keep(owner, index);
            if let Ok(mut refreshing) = this.refreshing.lock() {
                refreshing.remove(&owner);
            }
        });
    }

    /// The descriptor of slice `s` of `owner`'s index, which starts at unit `first_unit`.
    async fn descriptor(&self, owner: Address, s: SliceId, first_unit: u64, deadline: Instant) -> Option<TxSliceRecord> {
        if let Some(known) = self.descriptors.lock().ok()?.get(&(owner, s)) {
            return Some(known.clone());
        }
        let id = slice_id(self.state.chain(), s.0, s.1);
        let payload = self.state.fetcher().soc_until(&owner, &id, true, deadline).await?;
        let record = read::slice(s, first_unit, &payload).ok()?;
        if let Ok(mut descriptors) = self.descriptors.lock() {
            if descriptors.len() >= REMEMBERED {
                descriptors.clear();
            }
            descriptors.insert((owner, s), record.clone());
        }
        Some(record)
    }

    /// The candidates slice `s` gives for `hash`; `None` if it could not be read.
    async fn in_slice(&self, owner: Address, s: SliceId, first_unit: u64, hash: B256, deadline: Instant) -> Option<Vec<(u64, u32)>> {
        let slice = self.descriptor(owner, s, first_unit, deadline).await?;
        let id = bucket_id(self.state.chain(), slice.level, slice.index, bucket(&slice, &hash));
        let payload = self.state.fetcher().soc_until(&owner, &id, true, deadline).await?;
        let found = match bucket_candidates(&slice, &payload, &hash).ok()? {
            BucketHit::Candidates(found) => found,
            BucketHit::Paged { count, pages, pages_ref } => {
                let max = u64::from(pages).saturating_mul(PAGE_SIZE as u64);
                if max > MAX_PAGES {
                    return None;
                }
                // One pages file of an owner at a time, whatever lookups and slices
                // run: each is held whole, and checked whole, before a candidate comes
                // of it. Per owner, so that a pages file one publisher does not
                // deliver holds up no other publisher's index.
                let one = self.paged_permit(owner)?;
                let _one = tokio::time::timeout_at(deadline, one.acquire()).await.ok()?.ok()?;
                let file = self.state.fetcher().file(&pages_ref, max, deadline).await.ok()?;
                paged_candidates(&slice, count, pages, &pages_ref, &file, &hash).ok()?
            }
        };
        // What a slice gives for one hash is a publisher's word too: a fingerprint is 8
        // bytes of the hash, so honest candidates are one or two. More than the bound
        // reads as a slice that could not be read, and the peers are asked.
        (found.len() <= SLICE_CANDIDATES).then_some(found)
    }

    /// The semaphore that lets one pages file of `owner` be read at a time.
    fn paged_permit(&self, owner: Address) -> Option<Arc<tokio::sync::Semaphore>> {
        let mut paged = self.paged.lock().ok()?;
        if paged.len() >= REMEMBERED && !paged.contains_key(&owner) {
            // Owners come from the catalog, a handful: this is a bound, not a policy.
            paged.retain(|_, one| Arc::strong_count(one) > 1);
        }
        Some(Arc::clone(paged.entry(owner).or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(1)))))
    }

    /// The candidates `owner`'s index gives for `hash`, and whether every slice of its
    /// cover was read.
    async fn in_index(&self, owner: Address, hash: B256, deadline: Instant) -> (Vec<(u64, u32)>, bool) {
        let Some(head) = self.head(owner, deadline).await else { return (vec![], false) };
        // The cover is the head's word: an index from genesis has a few dozen slices.
        let cover = slices(&head);
        if cover.len() > MAX_SLICES {
            return (vec![], false);
        }
        let mut reads = tokio::task::JoinSet::new();
        for s in cover {
            let (this, first_unit) = (self.handle(), head.first_unit);
            reads.spawn(async move { this.in_slice(owner, s, first_unit, hash, deadline).await });
        }
        let (mut found, mut whole) = (vec![], true);
        while let Some(read) = reads.join_next().await {
            match read {
                Ok(Some(candidates)) => found.extend(candidates),
                _ => whole = false,
            }
        }
        (found, whole)
    }

    /// The candidates of every index the catalog names, newest first; `None` if there
    /// are none and not everything could be read, which says nothing of the hash.
    async fn lookup(&self, hash: [u8; 32], deadline: Instant) -> Option<Vec<(u64, u32)>> {
        // A node in its first seconds misses records that exist: not asked.
        if self.state.fetcher().peers().is_some_and(|peers| peers < crate::swarmsettings::READY_PEERS) {
            return None;
        }
        let (owners, unread) = self.state.tx_owners();
        if owners.is_empty() {
            return None;
        }
        let _permit = self.permits.try_acquire().ok()?;
        let mut reads = tokio::task::JoinSet::new();
        for owner in owners {
            let this = self.handle();
            reads.spawn(async move { this.in_index(owner, B256::from(hash), deadline).await });
        }
        let (mut found, mut whole) = (vec![], !unread);
        while let Some(read) = reads.join_next().await {
            let (candidates, read_whole) = read.unwrap_or((vec![], false));
            found.extend(candidates);
            whole &= read_whole;
        }
        found.sort_unstable_by(|a, b| b.cmp(a));
        found.dedup();
        (!found.is_empty() || whole).then_some(found)
    }
}

impl<S: RawChunks> TxSource for SwarmTx<S> {
    fn on(&self) -> bool {
        crate::swarmsettings::get().transactions
    }

    fn candidates(&self, hash: [u8; 32]) -> Answer {
        let this = self.handle();
        Box::pin(async move { this.lookup(hash, Instant::now() + BUDGET).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::swarmfetch::tests::{rt, soon, Store};
    use crate::swarmfetch::Fetcher;
    use crate::swarmstate::Slots;
    use myotis_core::nodekey::NodeKey;
    use myotis_swarm_reader::addr::cover::cover;
    use myotis_swarm_reader::addr::layout::held_first_block;
    use myotis_swarm_reader::catalog::{Catalogs, Source};
    use myotis_swarm_reader::tx1::layout::{fingerprint, pages_file, TxBucketBody, TxBucketRecord, TxRecord};

    const NOW: u64 = Slots::MAINNET.genesis_time + 1_000_000;

    /// A reader over `store`, whose catalog names `key`'s owner for tx1.
    fn reader(store: &Arc<Store>, key: &NodeKey) -> SwarmTx<Store> {
        let owner = store.add_soc(key, &Default::default(), b"x");
        let catalog = format!(
            r#"{{"catalog": {{"schema": 1, "updated": "2026-12-28T00:00:00Z", "movedTo": null, "datasets": [
                {{"dataset": "tx1", "chain": 1, "owner": "{owner:#x}", "status": "live", "first": 0, "last": null,
                  "kinds": [6, 9, 10], "paidUntil": "2027-02-07", "batches": []}}]}}}}"#
        );
        let source = Source::parse(&catalog).expect("the test's catalog");
        SwarmTx::new(SwarmState::with_clock(Fetcher::new(Arc::clone(store)), Slots::MAINNET, Catalogs::new(source, []), Box::new(|| NOW)))
    }

    fn hash(i: u8) -> B256 {
        B256::from([i; 32])
    }

    fn head_record(units: u64, behind: u64) -> HeadRecord {
        HeadRecord { first_unit: 0, units, last_block_hash: B256::ZERO, last_block_timestamp: NOW - behind * UNIT_SECS, pending: vec![] }
    }

    /// Publishes an index of `units` units whose origin has one: its head records, and
    /// for every slice of the newest cover a descriptor and one bucket with `records`
    /// of that slice's blocks (inline, or as a pages file).
    fn publish(store: &Store, key: &NodeKey, units: u64, behind: u64, records: &[TxRecord], paged: bool) {
        store.add_soc(key, &origin_id(1), &head_record(1, behind + units - 1).encode());
        for n in 0..units {
            store.add_soc(key, &head_id(1, n), &head_record(1 + n, behind + units - 1 - n).encode());
        }
        for (level, index) in cover(units) {
            let first_block = held_first_block(level, index, 0);
            let slice = TxSliceRecord {
                level,
                index,
                first_block,
                last_block_hash: B256::ZERO,
                bucket_count: 1,
                transactions: 0,
                buckets_root: B256::ZERO,
            };
            let mut held: Vec<TxRecord> = records.iter().filter(|r| (first_block..=slice.last_block()).contains(&r.block)).cloned().collect();
            held.sort();
            let body = if paged && !held.is_empty() {
                let file = pages_file(&held, first_block);
                TxBucketBody::Paged { count: held.len() as u32, pages: file.len().div_ceil(PAGE_SIZE) as u32, pages_ref: store.add_file(&file) }
            } else {
                TxBucketBody::Inline(held)
            };
            store.add_soc(key, &slice_id(1, level, index), &slice.encode());
            let record = TxBucketRecord { level, index, bucket: 0, base: first_block, body };
            store.add_soc(key, &bucket_id(1, level, index, 0), &record.encode());
        }
    }

    #[test]
    fn a_hash_s_candidates_come_from_every_slice_of_the_newest_head_s_cover() {
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[17; 32]).unwrap());
        let tx = reader(&store, &key);
        // Seven units (slices (2, 0), (1, 2), (0, 6)), the newest eight units behind the
        // clock: the guess is above it. One hash in the oldest slice and, by its
        // fingerprint, in the newest; another hash in the middle one.
        let records = [
            TxRecord { fp: fingerprint(&hash(1)), block: 10, position: 3 },
            TxRecord { fp: fingerprint(&hash(1)), block: 6 * 64 + 1, position: 0 },
            TxRecord { fp: fingerprint(&hash(2)), block: 4 * 64, position: 7 },
        ];
        publish(&store, &key, 7, 8, &records, false);
        rt().block_on(async {
            assert_eq!(tx.candidates(hash(1).0).await, Some(vec![(6 * 64 + 1, 0), (10, 3)]), "newest first");
            assert_eq!(tx.candidates(hash(2).0).await, Some(vec![(4 * 64, 7)]));
            assert_eq!(tx.candidates(hash(3).0).await, Some(vec![]), "read whole, and not in it");
            // The head and the descriptors are read once: a lookup then is one bucket a slice.
            let asked = store.asked.lock().unwrap().len();
            assert_eq!(tx.candidates(hash(2).0).await, Some(vec![(4 * 64, 7)]));
            assert_eq!(store.asked.lock().unwrap().len(), asked + 3);
        });
    }

    #[test]
    fn a_paged_bucket_is_read_through_its_pages_file() {
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[18; 32]).unwrap());
        let tx = reader(&store, &key);
        // One unit whose bucket does not fit a page.
        let mut records: Vec<TxRecord> = (0..600u32).map(|i| TxRecord { fp: [(i % 200) as u8 + 20; 8], block: 1 + u64::from(i % 60), position: i }).collect();
        records.push(TxRecord { fp: fingerprint(&hash(9)), block: 33, position: 2 });
        publish(&store, &key, 1, 2, &records, true);
        rt().block_on(async {
            assert_eq!(tx.candidates(hash(9).0).await, Some(vec![(33, 2)]));
        });
    }

    #[test]
    fn a_slice_that_names_too_many_candidates_for_one_hash_is_not_read() {
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[23; 32]).unwrap());
        let tx = reader(&store, &key);
        // One unit whose pages file carries one fingerprint in every record: a
        // publisher that knows which hash will be asked for.
        // (With 600 records of other hashes: a bucket that does not fit a page.)
        let flood = |n: u32| -> Vec<TxRecord> {
            let others = (0..600u32).map(|i| TxRecord { fp: [(i % 200) as u8 + 20; 8], block: 1 + u64::from(i % 60), position: i });
            let same = (0..n).map(|i| TxRecord { fp: fingerprint(&hash(9)), block: 1 + u64::from(i % 60), position: 1_000 + i });
            others.chain(same).collect()
        };
        publish(&store, &key, 1, 2, &flood(SLICE_CANDIDATES as u32 + 1), true);
        rt().block_on(async {
            assert_eq!(tx.candidates(hash(9).0).await, None, "not whole, and no candidate of the flood");
        });
        // At the bound it is still an index.
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[24; 32]).unwrap());
        let tx = reader(&store, &key);
        publish(&store, &key, 1, 2, &flood(SLICE_CANDIDATES as u32), true);
        rt().block_on(async {
            assert_eq!(tx.candidates(hash(9).0).await.map(|found| found.len()), Some(SLICE_CANDIDATES));
        });
    }

    #[test]
    fn one_owners_pages_file_holds_up_no_other_owners() {
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[25; 32]).unwrap());
        let tx = reader(&store, &key);
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let (one_a, again_a, one_b) = (tx.paged_permit(a).unwrap(), tx.paged_permit(a).unwrap(), tx.paged_permit(b).unwrap());
        assert!(Arc::ptr_eq(&one_a, &again_a), "one semaphore an owner");
        let _held = one_a.try_acquire().expect("free");
        assert!(again_a.try_acquire().is_err(), "one pages file of an owner at a time");
        assert!(one_b.try_acquire().is_ok(), "another owner's is not held up");
    }

    #[test]
    fn a_slice_that_cannot_be_read_says_nothing_unless_another_names_a_candidate() {
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[19; 32]).unwrap());
        let tx = reader(&store, &key);
        let records = [TxRecord { fp: fingerprint(&hash(1)), block: 2 * 64 + 5, position: 1 }];
        publish(&store, &key, 3, 2, &records, false);
        // The bucket of slice (1, 0) is gone.
        let owner = store.add_soc(&key, &Default::default(), b"x");
        let gone = myotis_swarm_reader::soc::soc_address(&bucket_id(1, 1, 0, 0), &owner);
        store.chunks.lock().unwrap().remove(&gone.0);
        rt().block_on(async {
            assert_eq!(tx.candidates(hash(1).0).await, Some(vec![(2 * 64 + 5, 1)]));
            assert_eq!(tx.candidates(hash(2).0).await, None, "not everything was read");
        });
    }

    /// The numbers of the head records asked for since `from` in `store.asked`.
    fn probed(store: &Store, owner: Address, from: usize, upto: u64) -> Vec<u64> {
        let by_address: HashMap<[u8; 32], u64> = (0..=upto).map(|n| (myotis_swarm_reader::soc::soc_address(&head_id(1, n), &owner).0, n)).collect();
        store.asked.lock().unwrap()[from..].iter().filter_map(|a| by_address.get(a).copied()).collect()
    }

    #[test]
    fn the_head_search_starts_at_the_clock_s_guess_and_keeps_what_it_found_missing() {
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[20; 32]).unwrap());
        let tx = reader(&store, &key);
        let owner = store.add_soc(&key, &Default::default(), b"x");
        // 40 head records, the newest 12 units behind the clock: the guess is 49.
        publish(&store, &key, 40, 12, &[], false);
        rt().block_on(async {
            let origin = HeadRecord::decode(&head_record(1, 12 + 39).encode()).unwrap();
            let mut index = Index { head: (0, origin.clone()), origin, started: false, missing: None, searched: None };
            assert!(tx.search(owner, &mut index, soon()).await);
            assert_eq!((index.head.0, index.missing), (39, Some(40)));
            // Down from the guess in doubling steps to one that is there, then by halves.
            assert_eq!(probed(&store, owner, 0, 60), vec![49, 48, 46, 42, 34, 38, 40, 39]);
            // A search that is cut after its misses goes on below them.
            let asked = store.asked.lock().unwrap().len();
            let mut cut = Index { head: index.head.clone(), origin: index.origin.clone(), started: true, missing: Some(46), searched: None };
            cut.head = (0, cut.origin.clone());
            assert!(tx.search(owner, &mut cut, soon()).await);
            assert_eq!(cut.head.0, 39);
            assert_eq!(probed(&store, owner, asked, 60)[..2], [45, 43]);
            // A node that cannot say decides nothing: no record counts as missing.
            *store.fail.lock().unwrap() = Some(myotis_swarm::SwarmError::Stopped);
            let mut failed = Index { head: (0, cut.origin.clone()), origin: cut.origin.clone(), started: false, missing: None, searched: None };
            assert!(!tx.search(owner, &mut failed, soon()).await);
            assert_eq!((failed.head.0, failed.missing, failed.started), (0, None, false));
        });
    }

    #[test]
    fn a_head_that_is_no_longer_fresh_serves_the_lookup_while_a_newer_one_is_looked_for() {
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[21; 32]).unwrap());
        let tx = reader(&store, &key);
        let owner = store.add_soc(&key, &Default::default(), b"x");
        let records = [TxRecord { fp: fingerprint(&hash(1)), block: 2 * 64 + 5, position: 1 }, TxRecord { fp: fingerprint(&hash(2)), block: 3 * 64 + 1, position: 0 }];
        publish(&store, &key, 3, 2, &records[..1], false);
        rt().block_on(async {
            assert_eq!(tx.candidates(hash(1).0).await, Some(vec![(2 * 64 + 5, 1)]));
            // The index grows by a unit, and the head found is old.
            publish(&store, &key, 4, 2, &records, false);
            tx.indexes.lock().unwrap().get_mut(&owner).unwrap().searched = Some(Instant::now() - HEAD_FRESH - Duration::from_secs(1));
            // This lookup reads the cover it knows, and does not wait for the search.
            assert_eq!(tx.candidates(hash(2).0).await, Some(vec![]));
            for _ in 0..200 {
                if tx.indexes.lock().unwrap()[&owner].head.0 == 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(tx.indexes.lock().unwrap()[&owner].head.0, 3, "the search beside it found the new head");
            assert_eq!(tx.candidates(hash(2).0).await, Some(vec![(3 * 64 + 1, 0)]));
        });
    }

    /// Live, on Swarm mainnet: transactions of a real finalized block (the body file in
    /// `rust/testdata/swarm/blocks1`), looked up by their hashes through the shipped
    /// catalog. Each must come back as a candidate at its own position. Prints how long
    /// the lookups take, the first with the head and the descriptors still to read.
    #[test]
    #[ignore]
    fn candidates_live() {
        use myotis_swarm_reader::alloy_eips::eip2718::Encodable2718;
        use myotis_swarm_reader::alloy_primitives::keccak256;
        const BLOCK: u64 = 26_700_027;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/swarm/blocks1");
        let body = std::fs::read(dir.join(format!("{BLOCK}-body.bin"))).expect("the fixture");
        let decoded = myotis_swarm_reader::blocks1::body::decode_body(&body, 10_000).expect("the body decodes");
        let hashes: Vec<B256> = decoded.transactions.iter().map(|tx| keccak256(tx.encoded_2718())).collect();
        let node = Arc::new(myotis_swarm::SwarmNode::start(myotis_swarm::SwarmConfig::mainnet()).expect("the node starts"));
        let fetch = Fetcher::new(Arc::clone(&node));
        let tx = SwarmTx::new(SwarmState::new(fetch.clone(), Slots::MAINNET, Catalogs::new(Source::default(), [])));
        rt().block_on(async {
            assert!(crate::swarmcatalog::ready(&fetch, Instant::now() + Duration::from_secs(60)).await);
            for position in [0, hashes.len() / 2, hashes.len() - 1] {
                let (mut tries, started) = (0, std::time::Instant::now());
                let found = loop {
                    tries += 1;
                    match tx.candidates(hashes[position].0).await {
                        Some(found) => break found,
                        None if tries < 30 => tokio::time::sleep(Duration::from_millis(500)).await,
                        None => panic!("no answer for transaction {position}"),
                    }
                };
                println!("transaction {position} of {}: {found:?}, try {tries}, {:?}", hashes.len(), started.elapsed());
                assert!(found.contains(&(BLOCK, position as u32)), "the index names the block and the position");
            }
            // A hash no block holds: read whole, and not in it.
            let started = std::time::Instant::now();
            println!("an unknown hash: {:?}, {:?}", tx.candidates([0x5a; 32]).await, started.elapsed());
            let heads: Vec<(u64, u64)> = tx.indexes.lock().unwrap().values().map(|i| (i.head.0, i.head.1.units)).collect();
            println!("head records (number, units): {heads:?}, {} descriptors", tx.descriptors.lock().unwrap().len());
        });
    }

    #[test]
    fn without_an_index_in_the_catalog_nothing_is_asked() {
        let store = Arc::new(Store::default());
        let source = Source::parse(r#"{"catalog": {"schema": 1, "updated": "2026-12-28T00:00:00Z", "movedTo": null, "datasets": []}}"#).unwrap();
        let tx = SwarmTx::new(SwarmState::with_clock(Fetcher::new(Arc::clone(&store)), Slots::MAINNET, Catalogs::new(source, []), Box::new(|| NOW)));
        rt().block_on(async {
            assert_eq!(tx.candidates(hash(1).0).await, None);
            assert!(store.asked.lock().unwrap().is_empty());
        });
    }
}
