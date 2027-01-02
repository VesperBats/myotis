//! Block bodies and receipts from the blocks1 dataset on Swarm
//! (`docs/ideas/swarm-client-part5.md`): the engine's [`BlockSource`], asked by the
//! reader for the body or the receipts of a block whose header it has verified, before
//! it asks the peers (the rule: Swarm first, then p2p).
//!
//! **What is checked here is only that a record is the block's.** A header record
//! (`hdr:<n>`, for a block the dataset has under its number) or a tip record
//! (`tip:<hash>`, for the newest blocks) is taken only if the header in it hashes to the
//! hash the reader asks for, which is the hash of a header the reader verified. The
//! record names the body's and the receipts' files; whether a file's bytes are that
//! block's body or receipts is the reader's to check, against the roots of its own
//! header, as it checks a peer's. The dataset's publisher is a transport.
//!
//! A read ends at its deadline; a record that is not there, a node that is not ready and
//! a catalog without the dataset are `None`, and the peers are asked. A read runs to its
//! own end whoever stops waiting for it, and what it gave is kept for a short while: the
//! reader asks with little patience first, and again where the peers fail.

use crate::swarmfetch::RawChunks;
use crate::swarmstate::SwarmState;
use myotis_net::el::blocksource::{Answer, BlockSource};
use myotis_swarm_reader::alloy_primitives::B256;
use myotis_swarm_reader::blocks1::codec::{Codec, FileRef};
use myotis_swarm_reader::blocks1::layout::{header_id, tip_id, HeaderRecord, TipRecord};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// What one read may take at most, the record and the file: measured on mainnet, a
/// full block's file takes a young node up to several seconds. The reader gives a read
/// it makes before the peers less (its own budget), and this much where the peers have
/// failed already.
const BUDGET: Duration = Duration::from_secs(8);

/// The longest file read, stored or decoded: a body of a full block is a few megabytes.
const MAX_FILE: u64 = 16 << 20;

/// Blocks whose files are remembered: a body read is followed by the receipts' of the
/// same block, and a block read twice needs its record once.
const REMEMBERED: usize = 256;

/// How long a block the dataset did not have is not asked for again, from when its
/// read ended: a block asked for before the peers is often one the publisher has not
/// written yet, and a wallet polls it every few seconds.
const MISS_KEPT: Duration = Duration::from_secs(10);

/// Reads kept after they ended, for the readers that come while or after one is read:
/// the reader gives a read before the peers less time than a large file needs, and
/// asks again.
const KEPT: usize = 8;

/// The most bytes of files that are kept after their reads ended, whatever their number:
/// a file is its publisher's until the reader has checked it, and may be as large as
/// [`MAX_FILE`]. Held where a read ends and where one starts ([`trim_bytes`]); the one
/// file a read just gave is kept even when it alone is larger. Reads that still run
/// hold up to [`AT_ONCE`] files more, which are counted when they end.
const KEPT_BYTES: usize = 32 << 20;

/// Reads that run at once. A read goes on when its reader stops waiting (after 3
/// seconds, for the peers), and takes up to 16 of the node's lookups at a time
/// (`swarmfetch`): unbounded, the abandoned ones of a slow node pile up beside the new
/// ones, and its 24 peers fail them. One more than this is not started, and its block
/// reads as not available, which is not kept as a miss.
const AT_ONCE: usize = 2;

/// Which file of a block.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Which {
    Body,
    Receipts,
}

/// What a read gave, and when it ended.
type Ended = (Option<Arc<Vec<u8>>>, Instant);

/// One read of a block's file, running or ended: `None` while it runs. It runs to its
/// own end, whoever waits.
#[derive(Clone)]
struct Read(tokio::sync::watch::Receiver<Option<Ended>>);

impl Read {
    fn ended(&self) -> Option<Ended> {
        self.0.borrow().clone()
    }
}

/// The reads of the last files asked for, by block hash and file.
type Reads = Arc<Mutex<HashMap<([u8; 32], Which), Read>>>;

/// Drops kept files until no more than [`KEPT_BYTES`] are kept: the file whose read
/// ended longest ago goes first, and `keep` (the read that just ended) last of all, so
/// that one file larger than the bound is still handed to its readers.
fn trim_bytes(reads: &mut HashMap<([u8; 32], Which), Read>, keep: Option<&([u8; 32], Which)>) {
    loop {
        let ended: Vec<_> = reads
            .iter()
            .filter_map(|(key, read)| read.ended().and_then(|(file, at)| file.map(|f| (at, f.len(), *key))))
            .collect();
        if ended.iter().map(|(_, len, _)| *len).sum::<usize>() <= KEPT_BYTES {
            return;
        }
        match ended.iter().filter(|(_, _, key)| Some(key) != keep).min_by_key(|(at, _, _)| *at) {
            Some((_, _, oldest)) => reads.remove(oldest),
            None => return,
        };
    }
}

/// The reader: the engine's catalogs and its node, through the state reader that holds
/// them.
pub struct SwarmBlocks<S: RawChunks> {
    state: SwarmState<S>,
    /// The body's and the receipts' file of a block, by its hash.
    files: Arc<Mutex<HashMap<[u8; 32], (FileRef, FileRef)>>>,
    /// The reads of the last files asked for, by block hash and file.
    reads: Reads,
    /// What bounds the reads that run at once.
    permits: Arc<tokio::sync::Semaphore>,
}

impl<S: RawChunks> SwarmBlocks<S> {
    pub(crate) fn new(state: SwarmState<S>) -> Self {
        SwarmBlocks { state, files: Arc::default(), reads: Arc::default(), permits: Arc::new(tokio::sync::Semaphore::new(AT_ONCE)) }
    }

    fn handle(&self) -> Self {
        SwarmBlocks { state: self.state.clone(), files: Arc::clone(&self.files), reads: Arc::clone(&self.reads), permits: Arc::clone(&self.permits) }
    }

    /// The read of `which` file of block `number` with hash `hash`: the one that runs
    /// or is kept, or a new one, started here and left to run to its end whoever
    /// stops waiting. A read that gave nothing is kept for [`MISS_KEPT`] after it
    /// ended; of those that gave a file, the [`KEPT`] that ended last, and a miss goes
    /// before a file does.
    fn read(&self, number: u64, hash: [u8; 32], which: Which) -> Answer {
        let key = (hash, which);
        let mut result = {
            let Ok(mut reads) = self.reads.lock() else { return Box::pin(async { None }) };
            reads.retain(|_, read| !matches!(read.ended(), Some((None, at)) if at.elapsed() >= MISS_KEPT));
            match reads.get(&key) {
                Some(read) => read.0.clone(),
                None => {
                    let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else { return Box::pin(async { None }) };
                    // Room for one more: of the reads that ended, a miss goes first,
                    // then the file whose read ended longest ago.
                    while reads.len() >= KEPT {
                        let oldest = reads
                            .iter()
                            .filter_map(|(key, read)| read.ended().map(|(file, at)| (file.is_some(), at, *key)))
                            .min_by_key(|(is_file, at, _)| (*is_file, *at))
                            .map(|(_, _, key)| key);
                        match oldest {
                            Some(oldest) => reads.remove(&oldest),
                            None => break,
                        };
                    }
                    trim_bytes(&mut reads, None);
                    let (done, result) = tokio::sync::watch::channel(None);
                    reads.insert(key, Read(result.clone()));
                    let this = self.handle();
                    tokio::spawn(async move {
                        let deadline = Instant::now() + BUDGET;
                        let file = async {
                            let (body, receipts) = this.files(number, hash, deadline).await?;
                            this.file(if which == Which::Body { body } else { receipts }, deadline).await
                        }
                        .await;
                        // The bound holds at rest: trimmed where a read ends, with this
                        // read's own file kept (its readers may still be on their way).
                        // All under the lock a new read takes before it asks for a
                        // permit: it finds the permit free and this file counted.
                        let mut reads = this.reads.lock().ok();
                        drop(permit);
                        let _ = done.send(Some((file.map(Arc::new), Instant::now())));
                        if let Some(reads) = reads.as_mut() {
                            trim_bytes(reads, Some(&key));
                        }
                    });
                    result
                }
            }
        };
        Box::pin(async move {
            let ended = result.wait_for(Option::is_some).await.ok()?.clone();
            ended.and_then(|(file, _)| file)
        })
    }

    /// The files of block `number` with hash `hash`: from its header record where the
    /// dataset has the block under its number, and from its tip record, both asked for
    /// at once; whichever holds a header that hashes to `hash`.
    async fn files(&self, number: u64, hash: [u8; 32], deadline: Instant) -> Option<(FileRef, FileRef)> {
        if let Some(known) = self.files.lock().ok()?.get(&hash) {
            return Some(*known);
        }
        let fetch = self.state.fetcher();
        // A node in its first seconds misses records that exist: not asked.
        if fetch.peers().is_some_and(|peers| peers < crate::swarmsettings::READY_PEERS) {
            return None;
        }
        let chain = self.state.chain();
        let wanted = B256::from(hash);
        let by_number = async {
            let owner = self.state.blocks_owner(number)?;
            let payload = fetch.soc_until(&owner, &header_id(chain, number), true, deadline).await?;
            let record = HeaderRecord::decode(&payload, number).ok()?;
            (record.hash() == wanted).then_some((record.body, record.receipts))
        };
        let by_hash = async {
            let owner = self.state.head_owner()?;
            let payload = fetch.soc_until(&owner, &tip_id(chain, &wanted), true, deadline).await?;
            let record = TipRecord::decode(&payload, &wanted).ok()?;
            Some((record.body, record.receipts))
        };
        tokio::pin!(by_number, by_hash);
        // The first that answers; if it has nothing, the other.
        let found = tokio::select! {
            found = &mut by_number => match found {
                Some(found) => Some(found),
                None => by_hash.await,
            },
            found = &mut by_hash => match found {
                Some(found) => Some(found),
                None => by_number.await,
            },
        }?;
        if let Ok(mut files) = self.files.lock() {
            if files.len() >= REMEMBERED {
                files.clear();
            }
            files.insert(hash, found);
        }
        Some(found)
    }

    /// The file a record names, decoded as the record says it is stored.
    async fn file(&self, file: FileRef, deadline: Instant) -> Option<Vec<u8>> {
        if let Codec::Zstd { length } = file.codec {
            if u64::from(length) > MAX_FILE {
                return None;
            }
        }
        let stored = self.state.fetcher().file(&file.reference, MAX_FILE, deadline).await.ok()?;
        file.codec.decode(stored).ok()
    }
}

impl<S: RawChunks> BlockSource for SwarmBlocks<S> {
    fn on(&self) -> bool {
        crate::swarmsettings::get().blocks
    }

    fn body(&self, number: u64, hash: [u8; 32]) -> Answer {
        self.read(number, hash, Which::Body)
    }

    fn receipts(&self, number: u64, hash: [u8; 32]) -> Answer {
        self.read(number, hash, Which::Receipts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::swarmfetch::tests::{rt, Store};
    use crate::swarmfetch::Fetcher;
    use crate::swarmstate::Slots;
    use myotis_core::nodekey::NodeKey;
    use myotis_swarm_reader::alloy_consensus::Header;
    use myotis_swarm_reader::blocks1::layout::Anchor;
    use myotis_swarm_reader::catalog::{Catalogs, Source};

    const NOW: u64 = Slots::MAINNET.genesis_time + 12_000;

    /// A reader over `store`, whose catalog names `key`'s owner for blocks1 from block
    /// 1,000 on and for the head.
    fn reader(store: &Arc<Store>, key: &NodeKey) -> SwarmBlocks<Store> {
        let owner = store.add_soc(key, &Default::default(), b"x");
        let catalog = format!(
            r#"{{"catalog": {{"schema": 1, "updated": "2026-12-28T00:00:00Z", "movedTo": null, "datasets": [
                {{"dataset": "blocks1", "chain": 1, "owner": "{owner:#x}", "status": "live", "first": 1000, "last": null,
                  "kinds": [11, 12, 13, 14, 15, 28], "paidUntil": "2027-02-07", "batches": []}},
                {{"dataset": "head", "chain": 1, "owner": "{owner:#x}", "status": "live", "kinds": [18, 27, 29]}}]}}}}"#
        );
        let source = Source::parse(&catalog).expect("the test's catalog");
        SwarmBlocks::new(SwarmState::with_clock(Fetcher::new(Arc::clone(store)), Slots::MAINNET, Catalogs::new(source, []), Box::new(|| NOW)))
    }

    fn header(number: u64) -> Header {
        Header { number, gas_used: 21_000, ..Default::default() }
    }

    #[test]
    fn kept_files_are_bounded_by_bytes_where_a_read_ends() {
        // A read that ended `age` seconds ago with a file of `mib` MiB.
        let ended = |mib: usize, age: u64| {
            let at = Instant::now() - Duration::from_secs(age);
            Read(tokio::sync::watch::channel(Some((Some(Arc::new(vec![0u8; mib << 20])), at))).1)
        };
        let key = |n: u8| ([n; 32], Which::Body);
        let kept = |reads: &HashMap<([u8; 32], Which), Read>| {
            let mut keys: Vec<u8> = reads.keys().map(|k| k.0[0]).collect();
            keys.sort_unstable();
            keys
        };
        rt().block_on(async {
            // Three files of 12 MiB: 36 MiB, over the bound. The oldest goes.
            let mut reads: HashMap<_, _> = [(key(1), ended(12, 30)), (key(2), ended(12, 20)), (key(3), ended(12, 10))].into();
            trim_bytes(&mut reads, Some(&key(3)));
            assert_eq!(kept(&reads), [2, 3]);
            // The file a read just gave stays, even when it is the oldest by its clock
            // and even when it alone is over the bound.
            let mut reads: HashMap<_, _> = [(key(1), ended(12, 30)), (key(2), ended(12, 20)), (key(3), ended(12, 10))].into();
            trim_bytes(&mut reads, Some(&key(1)));
            assert_eq!(kept(&reads), [1, 3]);
            let mut reads: HashMap<_, _> = [(key(1), ended(40, 5)), (key(2), ended(1, 1))].into();
            trim_bytes(&mut reads, Some(&key(1)));
            assert_eq!(kept(&reads), [1]);
            // A read that still runs, and a miss, count as nothing and are not dropped.
            let running = Read(tokio::sync::watch::channel(None).1);
            let miss = Read(tokio::sync::watch::channel(Some((None, Instant::now()))).1);
            let mut reads: HashMap<_, _> = [(key(1), ended(20, 30)), (key(2), ended(20, 20)), (key(4), running), (key(5), miss)].into();
            trim_bytes(&mut reads, None);
            assert_eq!(kept(&reads), [2, 4, 5]);
        });
    }

    #[test]
    fn a_blocks_files_are_read_through_its_header_record_or_its_tip_record_and_only_by_its_hash() {
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[13; 32]).unwrap());
        let blocks = reader(&store, &key);
        let body: Vec<u8> = (0..9_000u32).map(|i| (i % 251) as u8).collect();
        let receipts = vec![0xc0u8];
        let files = (FileRef::plain(store.add_file(&body)), FileRef::plain(store.add_file(&receipts)));
        // Block 2,000 under its number, block 3,000 as a tip only.
        let (old, new) = (header(2_000), header(3_000));
        let record = HeaderRecord { anchor: Anchor::HistoricalSummaries, header: old.clone(), body: files.0, receipts: files.1 };
        store.add_soc(&key, &header_id(1, 2_000), &record.encode().unwrap());
        let tip = TipRecord { header: new.clone(), body: files.0, receipts: files.1 };
        store.add_soc(&key, &tip_id(1, &new.hash_slow()), &tip.encode().unwrap());
        rt().block_on(async {
            assert_eq!(blocks.body(2_000, old.hash_slow().0).await, Some(Arc::new(body.clone())));
            // Whoever asks gets the kept file itself, not a copy of its own.
            let (one, two) = (blocks.body(2_000, old.hash_slow().0).await, blocks.body(2_000, old.hash_slow().0).await);
            assert!(Arc::ptr_eq(&one.unwrap(), &two.unwrap()));
            assert_eq!(blocks.receipts(2_000, old.hash_slow().0).await, Some(Arc::new(receipts.clone())));
            assert_eq!(blocks.body(3_000, new.hash_slow().0).await, Some(Arc::new(body.clone())));
            // The record of a block is asked for once.
            let asked = store.asked.lock().unwrap().len();
            assert_eq!(blocks.receipts(3_000, new.hash_slow().0).await, Some(Arc::new(receipts.clone())));
            assert_eq!(store.asked.lock().unwrap().len(), asked + 1, "the file's one chunk, not the record again");
            // Another block of that number (a fork, or a publisher's other chain): the
            // header record is not this hash's, and no tip record is.
            let other = Header { gas_used: 42_000, ..header(2_000) };
            assert_eq!(blocks.body(2_000, other.hash_slow().0).await, None);
            // A block the dataset has no record of.
            assert_eq!(blocks.body(2_001, header(2_001).hash_slow().0).await, None);
            // Neither a file just read nor a block just missed is asked for again.
            let asked = store.asked.lock().unwrap().len();
            assert_eq!(blocks.body(2_001, header(2_001).hash_slow().0).await, None);
            assert_eq!(blocks.body(3_000, new.hash_slow().0).await, Some(Arc::new(body.clone())));
            assert_eq!(store.asked.lock().unwrap().len(), asked);
            // A read goes on when the one who asked stops waiting, and serves the next.
            let late = header(2_500);
            let record = HeaderRecord { anchor: Anchor::HistoricalSummaries, header: late.clone(), body: files.0, receipts: files.1 };
            store.add_soc(&key, &header_id(1, 2_500), &record.encode().unwrap());
            drop(blocks.receipts(2_500, late.hash_slow().0));
            for _ in 0..200 {
                if blocks.reads.lock().unwrap().values().all(|read| read.ended().is_some()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let asked = store.asked.lock().unwrap().len();
            assert_eq!(blocks.receipts(2_500, late.hash_slow().0).await, Some(Arc::new(receipts.clone())));
            assert_eq!(store.asked.lock().unwrap().len(), asked);
            // Misses do not push a file out: after more blocks the dataset lacks than
            // reads are kept, the file read first is still there.
            for n in 0..KEPT as u64 + 2 {
                assert_eq!(blocks.body(4_000 + n, header(4_000 + n).hash_slow().0).await, None);
            }
            let asked = store.asked.lock().unwrap().len();
            assert_eq!(blocks.receipts(2_500, late.hash_slow().0).await, Some(Arc::new(receipts.clone())));
            assert_eq!(store.asked.lock().unwrap().len(), asked);
            // No more reads at once than the bound: one more is not started, and is no miss.
            let held: Vec<_> = (0..AT_ONCE).map(|_| Arc::clone(&blocks.permits).try_acquire_owned().unwrap()).collect();
            let fresh = header(5_000);
            assert_eq!(blocks.body(5_000, fresh.hash_slow().0).await, None);
            assert!(!blocks.reads.lock().unwrap().contains_key(&(fresh.hash_slow().0, Which::Body)));
            drop(held);
        });
    }

    /// A block of mainnet's first Gloas slot: its header has the two Amsterdam fields (the
    /// block access list's hash and the slot), and its records are the block's only if they
    /// are in the hash.
    #[test]
    fn a_gloas_blocks_files_are_read_as_any_other_blocks() {
        let (store, key) = (Arc::new(Store::default()), NodeKey::from_secret_bytes(&[14; 32]).unwrap());
        let blocks = reader(&store, &key);
        let files = (FileRef::plain(store.add_file(&[1; 5_000])), FileRef::plain(store.add_file(&[0xc0])));
        let slot = 505_600 * 32;
        let gloas = |number: u64, slot: u64| Header {
            number,
            timestamp: Slots::MAINNET.genesis_time + 12 * slot,
            base_fee_per_gas: Some(7),
            withdrawals_root: Some(B256::repeat_byte(1)),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::repeat_byte(2)),
            requests_hash: Some(B256::repeat_byte(3)),
            block_access_list_hash: Some(B256::repeat_byte(4)),
            slot_number: Some(slot),
            ..Default::default()
        };
        let (old, new) = (gloas(2_000, slot), gloas(3_000, slot + 1));
        let record = HeaderRecord { anchor: Anchor::HistoricalSummaries, header: old.clone(), body: files.0, receipts: files.1 };
        store.add_soc(&key, &header_id(1, 2_000), &record.encode().unwrap());
        let tip = TipRecord { header: new.clone(), body: files.0, receipts: files.1 };
        store.add_soc(&key, &tip_id(1, &new.hash_slow()), &tip.encode().unwrap());
        rt().block_on(async {
            assert_eq!(blocks.body(2_000, old.hash_slow().0).await, Some(Arc::new(vec![1; 5_000])));
            assert_eq!(blocks.receipts(3_000, new.hash_slow().0).await, Some(Arc::new(vec![0xc0])));
            // The same block at another slot is another block.
            assert_eq!(blocks.body(2_000, gloas(2_000, slot + 1).hash_slow().0).await, None);
        });
    }

    /// Live, on Swarm mainnet: the body and the receipts of a finalized block, read
    /// through the shipped catalog and checked against the block's own header as the
    /// format crate checks them. Prints how long the reads take.
    #[test]
    #[ignore]
    fn a_body_and_its_receipts_live() {
        use myotis_swarm_reader::blocks1::{body, max_transactions, receipts};
        let node = Arc::new(myotis_swarm::SwarmNode::start(myotis_swarm::SwarmConfig::mainnet()).expect("the node starts"));
        let fetch = Fetcher::new(Arc::clone(&node));
        let state = SwarmState::new(fetch.clone(), Slots::MAINNET, Catalogs::new(Source::default(), []));
        let blocks = SwarmBlocks::new(state.clone());
        rt().block_on(async {
            assert!(crate::swarmcatalog::ready(&fetch, Instant::now() + Duration::from_secs(60)).await);
            let wanted: Vec<u64> = match std::env::var("MYOTIS_LIVE_BLOCKS") {
                Ok(list) => list.split(',').map(|n| n.trim().parse().expect("a block number")).collect(),
                Err(_) => vec![26_700_000, 26_700_001, 26_650_123],
            };
            for number in wanted {
                // The block's header, as the reader would hold it verified: here from
                // the dataset's own record, which is enough to check the files by.
                let owner = state.blocks_owner(number).expect("the shipped catalog holds the block");
                let started = std::time::Instant::now();
                let mut record = None;
                for _ in 0..30 {
                    let payload = fetch.soc_until(&owner, &header_id(1, number), true, Instant::now() + Duration::from_secs(5)).await;
                    record = payload.and_then(|p| HeaderRecord::decode(&p, number).ok());
                    if record.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                let record = record.unwrap_or_else(|| panic!("no header record of block {number}"));
                let hash = record.hash().0;
                println!("block {number}: header record after {:?}, {} gas used", started.elapsed(), record.header.gas_used);
                let (mut tries, started) = (0, std::time::Instant::now());
                let body_file = loop {
                    tries += 1;
                    match blocks.body(number, hash).await {
                        Some(file) => break file,
                        // A miss is kept for a while: not asked again at once.
                        None if tries < 8 => tokio::time::sleep(MISS_KEPT / 2).await,
                        None => panic!("no body of block {number}"),
                    }
                };
                let decoded = body::decode_body(&body_file, max_transactions(&record.header)).expect("the body decodes");
                body::check_body(&record.header, &decoded).expect("the body is the block's");
                println!("  body: {} bytes, {} transactions, try {tries}, {:?}", body_file.len(), decoded.transactions.len(), started.elapsed());
                let (mut tries, started) = (0, std::time::Instant::now());
                let receipts_file = loop {
                    tries += 1;
                    match blocks.receipts(number, hash).await {
                        Some(file) => break file,
                        None if tries < 8 => tokio::time::sleep(MISS_KEPT / 2).await,
                        None => panic!("no receipts of block {number}"),
                    }
                };
                let list = receipts::decode(&receipts_file, decoded.transactions.len()).expect("the receipts decode");
                receipts::check(&record.header, &list).expect("the receipts are the block's");
                // And by the reader's own decoders and checks, which is what production runs.
                let header_rlp = myotis_swarm_reader::alloy_rlp::encode(&record.header);
                let count = myotis_net::el::reader::source_items_verify(&header_rlp, &body_file, &receipts_file).expect("the reader takes both files");
                assert_eq!(count, decoded.transactions.len());
                if let Ok(dir) = std::env::var("MYOTIS_WRITE_BLOCK_FIXTURE") {
                    for (name, bytes) in [("header.rlp", &header_rlp), ("body.bin", &body_file), ("receipts.bin", &receipts_file)] {
                        std::fs::write(format!("{dir}/{number}-{name}"), bytes).expect("the fixture is written");
                    }
                }
                println!("  receipts: {} bytes, {} receipts, try {tries}, {:?}", receipts_file.len(), list.len(), started.elapsed());
            }
        });
    }

    /// A real mainnet block as blocks1 holds it (its header's RLP, its body file and its
    /// receipts file, decoded, as read from Swarm on 2026-12-28 by the live test above),
    /// through the decoders and checks the reader applies to a source's bytes: the
    /// dataset's files are one item of a peer's response, typed transactions,
    /// withdrawals and bloomless receipts included.
    #[test]
    fn a_blocks1_file_is_one_item_of_a_peers_response() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/swarm/blocks1");
        let read = |name: &str| std::fs::read(dir.join(format!("{FIXTURE_BLOCK}-{name}"))).expect("the fixture");
        let (header, body, receipts) = (read("header.rlp"), read("body.bin"), read("receipts.bin"));
        let count = myotis_net::el::reader::source_items_verify(&header, &body, &receipts).expect("both files verify against the header");
        assert!(count > 0, "the fixture block has transactions");
        // Typed transactions among them: a byte string per transaction in the body.
        let decoded = myotis_swarm_reader::blocks1::body::decode_body(&body, count).expect("the body decodes");
        assert!(decoded.transactions.iter().any(|tx| !tx.is_legacy()), "the fixture has no typed transaction");
        assert!(decoded.withdrawals.as_ref().is_some_and(|w| !w.is_empty()), "the fixture has no withdrawals");
        // One byte off, in either file: not the block's.
        let flip = |bytes: &[u8]| {
            let mut out = bytes.to_vec();
            let at = out.len() / 2;
            out[at] ^= 1;
            out
        };
        assert!(myotis_net::el::reader::source_items_verify(&header, &flip(&body), &receipts).is_err());
        assert!(myotis_net::el::reader::source_items_verify(&header, &body, &flip(&receipts)).is_err());
    }

    /// The block of the fixture in `rust/testdata/swarm/blocks1`.
    const FIXTURE_BLOCK: u64 = 26_700_027;
}
