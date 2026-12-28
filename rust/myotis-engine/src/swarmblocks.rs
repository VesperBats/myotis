//! Block bodies and receipts from the blocks1 dataset on Swarm
//! (`docs/ideas/swarm-client-part5.md`): the engine's [`BlockSource`], asked by the
//! reader together with a peer, for a block whose header it has verified.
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
//! a catalog without the dataset are `None`, and the reader asks a peer.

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

/// What one read may take, the record and the file. The reader asks a peer at the same
/// time, so this bounds only how long a read whose peer failed still waits for Swarm.
const BUDGET: Duration = Duration::from_secs(2);

/// The longest file read, stored or decoded: a body of a full block is a few megabytes.
const MAX_FILE: u64 = 16 << 20;

/// Blocks whose files are remembered: a body read is followed by the receipts' of the
/// same block, and a block read twice needs its record once.
const REMEMBERED: usize = 256;

/// How long a read's outcome is kept, a file or the lack of one: the reader asks once
/// for every peer it tries, and a block just read is often read again (its receipts
/// after its body, a wallet's poll).
const KEPT: Duration = Duration::from_secs(30);
/// Reads kept at once: full blocks' files are hundreds of kilobytes each.
const KEPT_READS: usize = 16;

/// Which of a block's two files.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Which {
    Body,
    Receipts,
}

/// One read's outcome, set once by the task that reads.
type Outcome = tokio::sync::watch::Receiver<Option<Option<Arc<Vec<u8>>>>>;

/// The reader: the engine's catalogs and its node, through the state reader that holds
/// them.
pub struct SwarmBlocks<S: RawChunks> {
    state: SwarmState<S>,
    /// The body's and the receipts' file of a block, by its hash.
    files: Arc<Mutex<HashMap<[u8; 32], (FileRef, FileRef)>>>,
    /// The reads that run or ended a moment ago, by block hash and file: every caller
    /// of the same read waits for the one task, which runs to its end whoever waits.
    reads: Arc<Mutex<HashMap<([u8; 32], Which), (Instant, Outcome)>>>,
}

impl<S: RawChunks> SwarmBlocks<S> {
    pub(crate) fn new(state: SwarmState<S>) -> Self {
        SwarmBlocks { state, files: Arc::default(), reads: Arc::default() }
    }

    fn handle(&self) -> Self {
        SwarmBlocks { state: self.state.clone(), files: Arc::clone(&self.files), reads: Arc::clone(&self.reads) }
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
        if fetch.peers().is_some_and(|peers| peers < 4) {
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

impl<S: RawChunks> SwarmBlocks<S> {
    /// One of a block's files, read once however many ask: the reader asks for every
    /// peer it tries and drops the question when the peer answers, so the read is a
    /// task of its own, joined by whoever asks while it runs or within [`KEPT`] after.
    async fn read(&self, number: u64, hash: [u8; 32], which: Which) -> Option<Vec<u8>> {
        let mut outcome = {
            let mut reads = self.reads.lock().ok()?;
            let now = Instant::now();
            reads.retain(|_, (at, _)| now.duration_since(*at) < KEPT);
            match reads.get(&(hash, which)) {
                Some((_, outcome)) => outcome.clone(),
                None => {
                    if reads.len() >= KEPT_READS {
                        reads.clear();
                    }
                    let (done, outcome) = tokio::sync::watch::channel(None);
                    reads.insert((hash, which), (now, outcome.clone()));
                    let this = self.handle();
                    tokio::spawn(async move {
                        let deadline = Instant::now() + BUDGET;
                        let file = async {
                            let (body, receipts) = this.files(number, hash, deadline).await?;
                            this.file(if which == Which::Body { body } else { receipts }, deadline).await
                        }
                        .await;
                        let _ = done.send(Some(file.map(Arc::new)));
                    });
                    outcome
                }
            }
        };
        let done = outcome.wait_for(Option::is_some).await.ok()?;
        done.as_ref()?.as_ref().map(|file| file.as_ref().clone())
    }
}

impl<S: RawChunks> BlockSource for SwarmBlocks<S> {
    fn body(&self, number: u64, hash: [u8; 32]) -> Answer {
        let this = self.handle();
        Box::pin(async move { this.read(number, hash, Which::Body).await })
    }

    fn receipts(&self, number: u64, hash: [u8; 32]) -> Answer {
        let this = self.handle();
        Box::pin(async move { this.read(number, hash, Which::Receipts).await })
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
            assert_eq!(blocks.body(2_000, old.hash_slow().0).await, Some(body.clone()));
            assert_eq!(blocks.receipts(2_000, old.hash_slow().0).await, Some(receipts.clone()));
            assert_eq!(blocks.body(3_000, new.hash_slow().0).await, Some(body.clone()));
            // The record of a block is asked for once.
            let asked = store.asked.lock().unwrap().len();
            assert_eq!(blocks.receipts(3_000, new.hash_slow().0).await, Some(receipts.clone()));
            assert_eq!(store.asked.lock().unwrap().len(), asked + 1, "the file's one chunk, not the record again");
            // And a file once, however many ask for it: at once, and a moment later.
            let asked = store.asked.lock().unwrap().len();
            let (a, b) = tokio::join!(blocks.body(2_000, old.hash_slow().0), blocks.body(2_000, old.hash_slow().0));
            assert_eq!((a, b), (Some(body.clone()), Some(body.clone())));
            assert_eq!(store.asked.lock().unwrap().len(), asked, "a read that ended a moment ago was made again");
            // A caller that goes away does not end the read for the next one.
            let hash = header(4_000).hash_slow();
            store.add_soc(&key, &tip_id(1, &hash), &TipRecord { header: header(4_000), body: files.0, receipts: files.1 }.encode().unwrap());
            drop(blocks.body(4_000, hash.0));
            let gone = tokio::time::timeout(Duration::ZERO, blocks.body(4_000, hash.0)).await;
            assert!(gone.is_err(), "the read ended before it was polled");
            assert_eq!(blocks.body(4_000, hash.0).await, Some(body.clone()));
            // Another block of that number (a fork, or a publisher's other chain): the
            // header record is not this hash's, and no tip record is.
            let other = Header { gas_used: 42_000, ..header(2_000) };
            assert_eq!(blocks.body(2_000, other.hash_slow().0).await, None);
            // A block the dataset has no record of.
            assert_eq!(blocks.body(2_001, header(2_001).hash_slow().0).await, None);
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
            for number in [26_700_000u64, 26_700_001, 26_650_123] {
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
                        None if tries < 20 => tokio::time::sleep(Duration::from_millis(500)).await,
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
                        None if tries < 20 => tokio::time::sleep(Duration::from_millis(500)).await,
                        None => panic!("no receipts of block {number}"),
                    }
                };
                let list = receipts::decode(&receipts_file, decoded.transactions.len()).expect("the receipts decode");
                receipts::check(&record.header, &list).expect("the receipts are the block's");
                println!("  receipts: {} bytes, {} receipts, try {tries}, {:?}", receipts_file.len(), list.len(), started.elapsed());
            }
        });
    }
}
