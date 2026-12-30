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
use myotis_swarm_reader::blocks1::read::{Need, Route, Trusted, check_end, header_record};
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
