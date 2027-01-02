//! blocks1's reader over a made-up chain, with its records in memory: walks by groups and by
//! header records, what a walk refuses, periods, and an ended dataset. Every record goes
//! through its codec, as a reader gets it from Swarm.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use myotis_swarm_reader::alloy_consensus::Header;
use myotis_swarm_reader::alloy_primitives::{B256, keccak256};
use myotis_swarm_reader::alloy_rlp;
use myotis_swarm_reader::blocks1::beacon::{
    BeaconEras, Entry, Fork, SLOTS_PER_PERIOD, VectorTree, branch_root,
};
use myotis_swarm_reader::blocks1::codec::FileRef;
use myotis_swarm_reader::blocks1::layout::{
    Anchor, EndRecord, GROUP_BLOCKS, GroupRecord, HeaderRecord, PeriodRecord,
};
use myotis_swarm_reader::blocks1::read::{
    Need, Route, Trusted, check_child_entry, check_end, check_entry, entry_leaf, header_record,
};
use myotis_swarm_reader::bmt::CHUNK_SIZE;

const FIRST: u64 = 24_000_030;
const COUNT: u64 = 200;
const TOP: u64 = FIRST + COUNT - 1;
/// A Fulu period.
const PERIOD: u64 = 1_700;
const SLOT0: u64 = PERIOD * SLOTS_PER_PERIOD;

fn header(n: u64, slot: u64, parent: B256) -> Header {
    let eras = BeaconEras::mainnet();
    Header {
        number: n,
        timestamp: eras.genesis_time + slot * eras.seconds_per_slot,
        parent_hash: parent,
        ..Default::default()
    }
}

fn record(header: &Header) -> Vec<u8> {
    let rec = HeaderRecord {
        anchor: Anchor::HistoricalSummaries,
        header: header.clone(),
        body: FileRef::plain(B256::repeat_byte(1)),
        receipts: FileRef::plain(B256::repeat_byte(2)),
    };
    rec.encode().unwrap()
}

/// What a publisher put: header records by block, group records with their files by group.
struct Store {
    headers: BTreeMap<u64, Vec<u8>>,
    groups: BTreeMap<u64, (Vec<u8>, Vec<u8>)>,
    hashes: Vec<B256>,
}

impl Store {
    /// `COUNT` blocks from `FIRST`, one per slot from `SLOT0`; the first group is short.
    fn new() -> Self {
        let mut parent = B256::repeat_byte(0xaa);
        let mut store = Self {
            headers: BTreeMap::new(),
            groups: BTreeMap::new(),
            hashes: Vec::new(),
        };
        let mut group = Vec::new();
        let mut group_first = FIRST;
        for i in 0..COUNT {
            let h = header(FIRST + i, SLOT0 + i, parent);
            parent = h.hash_slow();
            store.hashes.push(parent);
            store.headers.insert(h.number, record(&h));
            group.extend(alloy_rlp::encode(&h));
            if (h.number + 1).is_multiple_of(GROUP_BLOCKS) {
                let file = std::mem::take(&mut group);
                let rec = GroupRecord {
                    first_block: group_first,
                    count: (h.number + 1 - group_first) as u8,
                    headers_ref: keccak256(&file),
                };
                let g = h.number / GROUP_BLOCKS;
                store.groups.insert(g, (rec.encode().unwrap(), file));
                group_first = h.number + 1;
            }
        }
        store
    }

    fn hash(&self, n: u64) -> B256 {
        self.hashes[(n - FIRST) as usize]
    }

    fn trusted(&self, n: u64, ended: bool) -> Trusted {
        let eras = BeaconEras::mainnet();
        Trusted::new(eras, (n, self.hash(n)), &self.headers[&n], ended, FIRST).unwrap()
    }

    /// Walks to block `n` as a caller does; its hash and what was read on the way.
    fn walk(&self, trusted: &mut Trusted, n: u64) -> Result<(B256, Vec<Need>)> {
        let (rec, hash) = header_record(trusted.eras(), n, &self.headers[&n])?;
        assert_eq!(trusted.route(n, &rec)?, Route::Walk);
        let mut reads = Vec::new();
        loop {
            let need = trusted.walk(&rec)?;
            match need {
                Need::Done => return Ok((hash, reads)),
                Need::Group(g) => {
                    let (rec, file) = self.groups.get(&g).context("no such group")?;
                    trusted.feed_group(g, &GroupRecord::decode(rec, g)?, file)?;
                }
                Need::Header(m) => trusted.feed_header(m, &self.headers[&m])?,
            }
            reads.push(need);
            assert!(reads.len() <= COUNT as usize, "a walk that does not end");
        }
    }

    /// The period's proofs from a made-up beacon chain: the leaves of its proofs file for the
    /// blocks held, and the period's `block_summary_root`.
    fn proofs(&self) -> (Vec<u8>, B256) {
        let fork = Fork::Fulu;
        let branch: Vec<B256> = (0..12u64).map(|i| keccak256(i.to_be_bytes())).collect();
        let mut roots: Vec<B256> = (0..SLOTS_PER_PERIOD)
            .map(|i| keccak256((i + 7).to_be_bytes()))
            .collect();
        for (root, hash) in roots.iter_mut().zip(&self.hashes) {
            *root = branch_root(hash, &branch, fork.execution_gindex()).unwrap();
        }
        let tree = VectorTree::new(&roots);
        let mut file = Vec::new();
        for (i, root) in roots.iter().enumerate().take(self.hashes.len()) {
            let entry = Entry {
                beacon_block_root: *root,
                roots_branch: tree.branch(i),
                execution_branch: branch.clone(),
            };
            file.extend(entry.encode(Anchor::HistoricalSummaries, fork).unwrap());
        }
        (file, tree.root())
    }
}

/// The `block_summary_root`s from Capella's period to `PERIOD`, whose root is `root`.
fn summaries(root: B256) -> Vec<B256> {
    let capella = BeaconEras::mainnet().capella_period;
    let mut roots = vec![B256::ZERO; (PERIOD - capella) as usize];
    roots.push(root);
    roots
}

fn period_record() -> PeriodRecord {
    let rec = PeriodRecord {
        anchor: Anchor::HistoricalSummaries,
        period: PERIOD,
        first_block: FIRST,
        last_block: TOP,
        proofs_ref: B256::repeat_byte(4),
    };
    PeriodRecord::decode(&rec.encode().unwrap(), PERIOD).unwrap()
}

fn leaf(file: &[u8], leaf: u64) -> &[u8] {
    file.chunks(CHUNK_SIZE).nth(leaf as usize).unwrap()
}

fn error<T>(r: Result<T>) -> String {
    format!("{:#}", r.err().expect("an error"))
}

#[test]
fn a_walk_goes_by_headers_then_by_groups_and_keeps_them() {
    let mut store = Store::new();
    let mut trusted = store.trusted(TOP, false);
    let (hash, reads) = store.walk(&mut trusted, FIRST + 40).unwrap();
    assert_eq!(hash, store.hash(FIRST + 40));
    // Down to the group boundary by header records, then whole groups.
    let boundary = TOP - TOP % GROUP_BLOCKS;
    let mut expected: Vec<Need> = (boundary..TOP).rev().map(Need::Header).collect();
    let group = (FIRST + 40) / GROUP_BLOCKS;
    expected.extend((group..TOP / GROUP_BLOCKS).rev().map(Need::Group));
    assert_eq!(reads, expected);
    // The first group is short, and every header passed is kept: nothing is read twice.
    store.walk(&mut trusted, FIRST).unwrap();
    store.groups.clear();
    for n in FIRST..=TOP {
        let (hash, reads) = store.walk(&mut trusted, n).unwrap();
        assert_eq!((hash, reads.len()), (store.hash(n), 0), "block {n}");
    }
}

#[test]
fn a_walk_ends_with_a_full_cache() {
    let store = Store::new();
    // Below 66 (a group, the trusted block and one more) a limit is raised to 66.
    for limit in [0, 66, 70, 200] {
        let mut trusted = store.trusted(TOP, false);
        trusted.set_limit(limit);
        for i in [150, 40, 0, 190, 150, 60] {
            let (hash, _) = store.walk(&mut trusted, FIRST + i).unwrap();
            assert_eq!(hash, store.hash(FIRST + i), "limit {limit}, block {i}");
        }
    }
}

#[test]
fn a_block_outside_the_window_is_not_read() {
    let store = Store::new();
    let trusted = store.trusted(FIRST + 100, false);
    for (n, slot) in [(FIRST - 1, SLOT0), (FIRST + 101, SLOT0 + 101)] {
        let bytes = record(&header(n, slot, B256::ZERO));
        let (rec, _) = header_record(trusted.eras(), n, &bytes).unwrap();
        assert_eq!(trusted.route(n, &rec).unwrap(), Route::OutOfWindow);
    }
}

#[test]
fn a_block_from_before_capella_under_the_summaries_anchor_is_refused() {
    let eras = BeaconEras::mainnet();
    let (n, slot) = (eras.merge_block + 10, 700 * SLOTS_PER_PERIOD);
    let store = Store::new();
    let top = &store.headers[&TOP];
    let trusted = Trusted::new(eras, (TOP, store.hash(TOP)), top, false, n - 5).unwrap();
    let rec = HeaderRecord::decode(&record(&header(n, slot, B256::ZERO)), n).unwrap();
    assert!(error(trusted.route(n, &rec)).contains("before Capella"));
}

#[test]
fn the_trusted_block_s_record_must_have_its_hash() {
    let store = Store::new();
    let eras = BeaconEras::mainnet();
    let r = Trusted::new(eras, (TOP, B256::ZERO), &store.headers[&TOP], false, FIRST);
    assert!(error(r).contains("the trusted hash is"));
}

#[test]
fn a_record_the_owner_signed_for_another_chain_is_refused() {
    // The block asked for: its record is sound on its own, only the walk refuses it.
    let mut store = Store::new();
    let forged = record(&header(FIRST + 10, SLOT0 + 10, B256::repeat_byte(1)));
    store.headers.insert(FIRST + 10, forged);
    let e = error(store.walk(&mut store.trusted(TOP, false), FIRST + 10));
    assert!(e.contains("the chain from the finalized block"), "{e}");

    // A header on the way down.
    let forged = record(&header(TOP - 1, SLOT0 + COUNT - 2, B256::repeat_byte(1)));
    store.headers.insert(TOP - 1, forged);
    let e = error(store.walk(&mut store.trusted(TOP, false), FIRST + 100));
    assert!(e.contains("its child names"), "{e}");
}

#[test]
fn a_group_file_must_be_the_chain_below_the_walk() {
    let good = Store::new();
    let g = TOP / GROUP_BLOCKS - 1;
    let first = g * GROUP_BLOCKS;
    let refused = |file: Vec<u8>, why: &str| {
        let mut store = Store::new();
        store.groups.get_mut(&g).unwrap().1 = file;
        let e = error(store.walk(&mut store.trusted(TOP, false), first + 3));
        assert!(e.contains(why), "{why}: {e}");
    };
    // Another chain, sound in itself.
    let mut parent = B256::repeat_byte(1);
    let mut other = Vec::new();
    for n in first..first + GROUP_BLOCKS {
        let h = header(n, SLOT0 + n - FIRST, parent);
        parent = h.hash_slow();
        other.extend(alloy_rlp::encode(&h));
    }
    refused(other.clone(), "its child names");
    // The chain's first header, then the other chain's.
    let real = &good.groups[&g].1;
    let one = alloy_rlp::encode(header(first, SLOT0 + first - FIRST, good.hash(first - 1))).len();
    refused([&real[..one], &other[one..]].concat(), "does not follow");
    // One header short, and one out of its place.
    refused(real[..real.len() - one].to_vec(), "its record says 64");
    refused(real[one..].to_vec(), "belongs");
}

#[test]
fn a_group_nobody_asked_for_is_refused() {
    let store = Store::new();
    let mut trusted = store.trusted(TOP, false);
    let g = TOP / GROUP_BLOCKS - 1;
    let (rec, file) = &store.groups[&g];
    let rec = GroupRecord::decode(rec, g).unwrap();
    let e = error(trusted.feed_group(g - 1, &rec, file));
    assert!(e.contains("ends at block"), "{e}");
    // The right group, cut short of its boundary (`GroupRecord::decode` refuses it too).
    let one = file.len() / GROUP_BLOCKS as usize;
    let cut = GroupRecord {
        count: rec.count - 1,
        ..rec
    };
    let e = error(trusted.feed_group(g, &cut, &file[..file.len() - one]));
    assert!(e.contains("ends at block"), "{e}");
}

#[test]
fn a_record_with_too_few_slots_above_it_is_refused() {
    // The trusted block is COUNT - 1 slots into its period.
    let store = Store::new();
    let trusted = store.trusted(TOP, false);
    let route = |n: u64, slot: u64| {
        let rec = HeaderRecord::decode(&record(&header(n, slot, B256::ZERO)), n).unwrap();
        trusted.route(n, &rec)
    };
    assert_eq!(route(FIRST + 10, SLOT0 + 10).unwrap(), Route::Walk);
    // Skipped slots leave more slots than blocks, never fewer.
    assert_eq!(route(FIRST + 10, SLOT0 + 3).unwrap(), Route::Walk);
    // One slot too few, and a slot after the trusted block's.
    for slot in [SLOT0 + 11, SLOT0 + COUNT] {
        assert!(error(route(FIRST + 10, slot)).contains("the trusted block"));
    }
}

#[test]
fn a_closed_period_proves_its_blocks_without_a_walk() {
    let store = Store::new();
    let (file, root) = store.proofs();
    let period = period_record();
    // The trusted block is in the period: its record is not known to be out, so it walks.
    let mut open = store.trusted(TOP, false);
    open.set_summaries(summaries(root));
    store.walk(&mut open, FIRST + 77).unwrap();

    let mut trusted = store.trusted(TOP, true);
    let n = FIRST + 77;
    let (rec, _) = header_record(trusted.eras(), n, &store.headers[&n]).unwrap();
    // The record is out, but these summaries do not list the period yet.
    let stale = Route::StaleSummaries { period: PERIOD };
    assert_eq!(trusted.route(n, &rec).unwrap(), stale);
    assert!(trusted.check_period(&rec, &period, &file).is_err());
    assert!(error(trusted.walk(&rec)).contains("not verified by a walk"));

    trusted.set_summaries(summaries(root));
    let route = trusted.route(n, &rec).unwrap();
    let Route::Period { slot, leaf: at, .. } = route else {
        panic!("{route:?}");
    };
    assert_eq!((slot, at), (SLOT0 + 77, 19));
    let ok = trusted.check_period(&rec, &period, leaf(&file, at));
    ok.unwrap();

    // Another block's leaf, a cut leaf, another header and another summary root are refused.
    for bad in [leaf(&file, 18), &leaf(&file, at)[..1024]] {
        assert!(trusted.check_period(&rec, &period, bad).is_err());
    }
    let wrong = B256::repeat_byte(9);
    let forged = record(&header(n, SLOT0 + 77, wrong));
    let forged = HeaderRecord::decode(&forged, n).unwrap();
    let r = trusted.check_period(&forged, &period, leaf(&file, at));
    assert!(r.is_err());
    trusted.set_summaries(summaries(wrong));
    let r = trusted.check_period(&rec, &period, leaf(&file, at));
    assert!(r.is_err());
}

#[test]
fn an_ended_dataset_is_checked_through_its_last_period() {
    let store = Store::new();
    let eras = BeaconEras::mainnet();
    let (file, root) = store.proofs();
    let leaf = leaf(&file, (COUNT - 1) / 4);
    let header = &store.headers[&TOP];
    let period = period_record();
    let end = EndRecord {
        last_block: TOP,
        last_block_hash: store.hash(TOP),
        last_period: PERIOD,
    };
    let end = EndRecord::decode(&end.encode().unwrap()).unwrap();
    let roots = summaries(root);
    let check =
        |end: &EndRecord, roots: &[B256]| check_end(&eras, end, header, &period, leaf, roots);
    assert_eq!(check(&end, &roots).unwrap(), Some((TOP, store.hash(TOP))));
    // The light client does not list the period yet: try again later, no verdict.
    assert_eq!(check(&end, &roots[..roots.len() - 1]).unwrap(), None);
    // The hash comes from the proof, never from the end record.
    let wrong_hash = EndRecord {
        last_block_hash: B256::ZERO,
        ..end.clone()
    };
    assert!(error(check(&wrong_hash, &roots)).contains("the anchor proves"));
    let wrong_period = EndRecord {
        last_period: PERIOD + 1,
        ..end.clone()
    };
    assert!(error(check(&wrong_period, &roots)).contains("the end record names period"));
    assert!(check(&end, &summaries(B256::ZERO)).is_err());
}

/// Mainnet's first Gloas period and its first slot.
const GLOAS: u64 = 1_975;
const GLOAS0: u64 = GLOAS * SLOTS_PER_PERIOD;

/// Sixty blocks at the end of period 1,975 (Gloas), from block `FIRST` at offset 8,100 on,
/// the slot of offset 8,110 without one (a withheld payload, or a missed slot) and none
/// after offset 8,160, then three blocks in period 1,976. Period 1,975's record is out,
/// 1,976's is not.
struct GloasChain {
    headers: Vec<Header>,
    period: PeriodRecord,
    /// The entry of each block's slot in period 1,975: it proves the block before.
    entries: Vec<Vec<u8>>,
    root: B256,
}

impl GloasChain {
    fn new() -> Self {
        let before = B256::repeat_byte(0xaa);
        let offsets: Vec<u64> = (8_100..=8_160).filter(|s| *s != 8_110).collect();
        let slots = offsets.iter().copied();
        let (mut parent, mut headers) = (before, Vec::new());
        for (i, s) in slots
            .chain((0..3).map(|i| SLOTS_PER_PERIOD + i))
            .enumerate()
        {
            let h = header(FIRST + i as u64, GLOAS0 + s, parent);
            parent = h.hash_slow();
            headers.push(h);
        }
        let fork = Fork::Gloas;
        let branch: Vec<B256> = (0..14u64).map(|i| keccak256(i.to_be_bytes())).collect();
        let mut roots: Vec<B256> = (0..SLOTS_PER_PERIOD)
            .map(|i| keccak256((i + 7).to_be_bytes()))
            .collect();
        for (h, at) in headers.iter().zip(&offsets) {
            // The bid of the slot builds on the block before.
            roots[*at as usize] =
                branch_root(&h.parent_hash, &branch, fork.execution_gindex()).unwrap();
        }
        let tree = VectorTree::new(&roots);
        let entry = |at: &u64| Entry {
            beacon_block_root: roots[*at as usize],
            roots_branch: tree.branch(*at as usize),
            execution_branch: branch.clone(),
        };
        let encode = |e: Entry| {
            e.encode(Anchor::HistoricalSummaries, fork)
                .unwrap()
                .to_vec()
        };
        let rec = PeriodRecord {
            anchor: Anchor::HistoricalSummaries,
            period: GLOAS,
            first_block: FIRST,
            last_block: FIRST + 59,
            proofs_ref: B256::repeat_byte(4),
        };
        Self {
            period: PeriodRecord::decode(&rec.encode().unwrap(), GLOAS).unwrap(),
            entries: offsets.iter().map(entry).map(encode).collect(),
            root: tree.root(),
            headers,
        }
    }

    fn record(&self, i: usize) -> (HeaderRecord, Vec<u8>) {
        let payload = record(&self.headers[i]);
        let rec = HeaderRecord::decode(&payload, FIRST + i as u64).unwrap();
        (rec, payload)
    }

    /// The proofs-file leaf that holds the entry of block `i`'s slot, and nothing else.
    fn leaf(&self, i: usize) -> Vec<u8> {
        let eras = BeaconEras::mainnet();
        let (_, at) = entry_leaf(eras.slot_of(self.headers[i].timestamp).unwrap());
        let mut leaf = vec![0; CHUNK_SIZE];
        leaf[at..at + self.entries[i].len()].copy_from_slice(&self.entries[i]);
        leaf
    }

    /// Trusts block `i`, with the summaries up to period 1,975.
    fn trusted(&self, i: usize) -> Trusted {
        let eras = BeaconEras::mainnet();
        let mut roots = vec![B256::ZERO; (GLOAS - eras.capella_period) as usize];
        roots.push(self.root);
        let top = (FIRST + i as u64, self.headers[i].hash_slow());
        let mut t = Trusted::new(eras, top, &record(&self.headers[i]), false, FIRST).unwrap();
        t.set_summaries(roots);
        t
    }
}

#[test]
fn a_gloas_block_is_proven_by_the_entry_of_the_next_blocks_slot() {
    let c = GloasChain::new();
    let t = c.trusted(62);
    // Also block 9, before the slot without a block, and 58, the last but one of the period.
    for i in [0, 9, 10, 58] {
        let n = FIRST + i as u64;
        let ((rec, _), (_, child)) = (c.record(i), c.record(i + 1));
        assert_eq!(t.route(n, &rec).unwrap(), Route::Child { number: n + 1 });
        let route = t.route_child(n, &rec, &child).unwrap();
        let Route::Period { period, slot, leaf } = route else {
            panic!("{route:?}");
        };
        let eras = BeaconEras::mainnet();
        let at = eras.slot_of(c.headers[i + 1].timestamp).unwrap();
        assert_eq!((period, slot, leaf), (GLOAS, at, entry_leaf(at).0));
        t.check_period_child(&rec, &child, &c.period, &c.leaf(i + 1))
            .unwrap();
        // The entry of its own slot proves the block before it, never the block itself.
        assert!(t.check_period(&rec, &c.period, &c.leaf(i)).is_err());
        let own = t.check_period_child(&rec, &child, &c.period, &c.leaf(i));
        assert!(own.is_err());
    }
}

#[test]
fn what_is_not_a_gloas_blocks_proof_is_refused() {
    let c = GloasChain::new();
    let (eras, mut t) = (BeaconEras::mainnet(), c.trusted(62));
    let ((rec9, _), (rec10, p10), (_, p11)) = (c.record(9), c.record(10), c.record(11));
    let n = FIRST + 9;
    let leaf = c.leaf(10);
    // A header record that is not the next block's, or not one that builds on this block.
    assert!(error(t.route_child(n, &rec9, &p11)).contains("holds the header of block"));
    let other = record(&header(n + 1, GLOAS0 + 8_111, B256::repeat_byte(1)));
    assert!(error(t.route_child(n, &rec9, &other)).contains("names parent"));
    // One that builds on it, in no later slot, or in a slot that leaves too few up to the
    // trusted block: no reason to walk.
    let next = |slot| record(&header(n + 1, slot, rec9.hash()));
    assert!(error(t.route_child(n, &rec9, &next(GLOAS0 + 8_109))).contains("not after block"));
    for slot in [0, 2, SLOTS_PER_PERIOD] {
        let late = next(GLOAS0 + SLOTS_PER_PERIOD + slot);
        assert!(error(t.route_child(n, &rec9, &late)).contains("the trusted block"));
        assert!(t.walk_child(&rec9, &late).is_err());
    }
    // One in another slot of the period names an entry that is not there.
    let empty = next(GLOAS0 + 8_110);
    let r = t.check_period_child(&rec9, &empty, &c.period, &vec![0; CHUNK_SIZE]);
    assert!(error(r).contains("no entry for slot"));
    // Proven by its period, it is not walked to.
    assert!(error(t.walk(&rec9)).contains("not verified by a walk"));
    assert!(error(t.walk_child(&rec9, &p10)).contains("not verified by a walk"));

    // The checks by themselves: the slots must be the block's and the next one's.
    let slot = |rec: &HeaderRecord| eras.slot_of(rec.header.timestamp).unwrap();
    let (s9, s10) = (slot(&rec9), slot(&rec10));
    let check = |n, hash: B256, own, at| {
        check_child_entry(&eras, &c.period, &leaf, n, &hash, own, at, &c.root)
    };
    check(n, rec9.hash(), s9, s10).unwrap();
    assert!(check(n + 1, rec10.hash(), s10, s10).is_err());
    assert!(check(n + 1, rec10.hash(), s9, s10).is_err());
    let before = check(n, rec9.hash(), GLOAS0 - 1, s10);
    assert!(error(before).contains("before Gloas"));
    let own = check_entry(&eras, &c.period, &leaf, n + 1, &rec10.hash(), s10, &c.root);
    assert!(error(own).contains("Gloas block"));

    // Another summary root is refused; a list without the period is stale.
    let roots = |last: &[B256]| {
        let mut roots = vec![B256::ZERO; (GLOAS - eras.capella_period) as usize];
        roots.extend(last);
        roots
    };
    t.set_summaries(roots(&[B256::repeat_byte(3)]));
    let r = t.check_period_child(&rec9, &p10, &c.period, &leaf);
    assert!(r.is_err());
    t.set_summaries(roots(&[]));
    let stale = Route::StaleSummaries { period: GLOAS };
    assert_eq!(t.route_child(n, &rec9, &p10).unwrap(), stale);
}

#[test]
fn the_last_block_of_a_gloas_period_is_walked_to_while_the_next_period_is_open() {
    let c = GloasChain::new();
    let mut t = c.trusted(62);
    let ((rec, _), (_, child)) = (c.record(59), c.record(60));
    let n = FIRST + 59;
    assert_eq!(t.route(n, &rec).unwrap(), Route::Child { number: n + 1 });
    assert_eq!(t.route_child(n, &rec, &child).unwrap(), Route::Walk);
    // Not without the next block's record, which shows that it is the period's last.
    assert!(error(t.walk(&rec)).contains("not verified by a walk"));
    let mut read = Vec::new();
    loop {
        match t.walk_child(&rec, &child).unwrap() {
            Need::Done => break,
            Need::Header(m) => {
                t.feed_header(m, &c.record((m - FIRST) as usize).1).unwrap();
                read.push(m);
            }
            Need::Group(g) => panic!("group {g}"),
        }
    }
    assert_eq!(read, [FIRST + 61, FIRST + 60]);
    // The blocks of the open period walk as before, the trusted block at once.
    for i in [60, 62] {
        let (rec, _) = c.record(i);
        assert_eq!(t.route(FIRST + i as u64, &rec).unwrap(), Route::Walk);
        assert_eq!(t.walk(&rec).unwrap(), Need::Done);
    }
    // Trusting a block of the next period but one's start, the period's last block has its
    // proof in period 1,976, which these summaries do not list.
    let eras = BeaconEras::mainnet();
    let later = header(
        FIRST + 63,
        GLOAS0 + 2 * SLOTS_PER_PERIOD,
        c.headers[62].hash_slow(),
    );
    let top = (FIRST + 63, later.hash_slow());
    let t = Trusted::new(eras, top, &record(&later), false, FIRST).unwrap();
    let stale = Route::StaleSummaries { period: GLOAS + 1 };
    assert_eq!(t.route_child(n, &rec, &child).unwrap(), stale);
}

/// The next block is the first of a group: the walk ends on it and asks for no group, whose
/// record a dataset that starts at that block does not have.
#[test]
fn a_walk_to_a_periods_last_block_needs_no_group_below_the_next_one() {
    let n = 24_000_063;
    let last = header(n, GLOAS0 + SLOTS_PER_PERIOD - 1, B256::ZERO);
    let next = header(n + 1, GLOAS0 + SLOTS_PER_PERIOD, last.hash_slow());
    let top = header(n + 2, GLOAS0 + SLOTS_PER_PERIOD + 1, next.hash_slow());
    let trusted = (n + 2, top.hash_slow());
    let eras = BeaconEras::mainnet();
    let mut t = Trusted::new(eras, trusted, &record(&top), false, FIRST).unwrap();
    let rec = |h: &Header| HeaderRecord::decode(&record(h), h.number).unwrap();
    let (last, child) = (rec(&last), record(&next));
    assert_eq!(t.route_child(n, &last, &child).unwrap(), Route::Walk);
    assert_eq!(t.walk_child(&last, &child).unwrap(), Need::Header(n + 1));
    t.feed_header(n + 1, &child).unwrap();
    assert_eq!(t.walk_child(&last, &child).unwrap(), Need::Done);
}

/// The fork is at a period's first slot: the last block before it keeps its own slot's entry.
#[test]
fn the_last_block_before_gloas_is_proven_by_its_own_slot() {
    let eras = BeaconEras::mainnet();
    let old = header(FIRST, GLOAS0 - 1, B256::ZERO);
    let new = header(FIRST + 1, GLOAS0, old.hash_slow());
    let top = (FIRST + 1, new.hash_slow());
    let mut t = Trusted::new(eras.clone(), top, &record(&new), false, FIRST).unwrap();
    t.set_summaries(vec![B256::ZERO; (GLOAS - eras.capella_period) as usize]);
    let rec = HeaderRecord::decode(&record(&old), FIRST).unwrap();
    let own = Route::Period {
        period: GLOAS - 1,
        slot: GLOAS0 - 1,
        leaf: entry_leaf(GLOAS0 - 1).0,
    };
    assert_eq!(t.route(FIRST, &rec).unwrap(), own);
    assert_eq!(t.route_child(FIRST, &rec, &record(&new)).unwrap(), own);
}

/// No dataset ends after a Gloas block: its last period's record cannot prove it.
#[test]
fn an_end_record_that_names_a_gloas_block_is_refused() {
    let c = GloasChain::new();
    let (rec, payload) = c.record(59);
    let end = EndRecord {
        last_block: FIRST + 59,
        last_block_hash: rec.hash(),
        last_period: GLOAS,
    };
    let eras = BeaconEras::mainnet();
    let mut roots = vec![B256::ZERO; (GLOAS - eras.capella_period) as usize];
    roots.push(c.root);
    let r = check_end(&eras, &end, &payload, &c.period, &c.leaf(59), &roots);
    assert!(error(r).contains("a Gloas block"));
}
