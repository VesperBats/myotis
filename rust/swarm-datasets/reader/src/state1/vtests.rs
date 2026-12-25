//! The version reader against synthetic histories: a synthetic base (testkit), states at the
//! blocks after it, slices built from pairs of those states, and version records with
//! several covers each. Every key of every state is read at every version and must give the
//! state's account, or its absence.

use super::account::{Account, EMPTY_CODE, EMPTY_ROOT};
use super::build::{Entry, bucket, ref_bytes};
use super::records::{self, Body, Bucket, Crown, Cut, crown_nibbles};
use super::slice::{self, BucketChange, Built, HashChange, Rules};
use super::step::{Need, VersionRead, read_over};
use super::testkit::{self, Synthetic, Upper, keys_under, upper};
use super::versions::{self, CoverEntry, Version};
use super::vread::OpenVersion;
use crate::alloy_primitives::{B256, U256, keccak256};
use anyhow::{Result, anyhow};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const CHAIN: u64 = 1;
/// The base block: a multiple of 32, so slices up to level 5 start right after it.
const S: u64 = 96;

fn block_hash(n: u64) -> B256 {
    keccak256(format!("block {n}"))
}

fn account(i: u64) -> Account {
    let contract = i.is_multiple_of(3);
    Account {
        nonce: i % 11,
        balance: U256::from(i) * U256::from(10u64).pow(U256::from(16u64)),
        storage_root: if contract {
            keccak256(i.to_be_bytes())
        } else {
            EMPTY_ROOT
        },
        code_hash: if contract {
            keccak256((i + 7).to_be_bytes())
        } else {
            EMPTY_CODE
        },
    }
}

fn prefix_of(k: &B256) -> u32 {
    u32::from_be_bytes(k[..4].try_into().unwrap()) >> 9
}

type State = BTreeMap<B256, Account>;

/// A base and the states after it, with every record written so far.
struct History {
    cut: Cut,
    /// The base block.
    s: u64,
    /// `states[i]` is the state at block `s + i`.
    states: Vec<State>,
    /// Every bucket any state has (the flat cut: just 0), so that fillers agree.
    prefixes: BTreeSet<u32>,
    base: Synthetic,
    records: HashMap<B256, Vec<u8>>,
    slices: BTreeMap<(u8, u64), Built>,
    /// The trie above the buckets of each state, computed once.
    uppers: Vec<Upper>,
    /// The first block whose slices are written by the rule of issue 228.
    reuse_from: Option<u64>,
}

impl History {
    fn new(cut: Cut, states: Vec<State>) -> Self {
        Self::at(cut, S, states)
    }

    fn at(cut: Cut, s: u64, states: Vec<State>) -> Self {
        let prefixes: BTreeSet<u32> = match cut {
            Cut::Flat => [0].into(),
            Cut::Mainnet => states
                .iter()
                .flat_map(|s| s.keys().map(prefix_of))
                .collect(),
        };
        let base_accounts: Vec<Entry> = states[0].clone().into_iter().collect();
        let base = match cut {
            Cut::Mainnet => {
                let empty: Vec<u32> = prefixes
                    .iter()
                    .copied()
                    .filter(|p| !states[0].keys().any(|k| prefix_of(k) == *p))
                    .collect();
                testkit::mainnet(CHAIN, s, block_hash(s), &base_accounts, &empty, &[])
            }
            Cut::Flat => testkit::flat(CHAIN, s, block_hash(s), &base_accounts),
        };
        let records = base.records.clone();
        let mut h = Self {
            cut,
            s,
            states,
            prefixes,
            base,
            records,
            slices: BTreeMap::new(),
            uppers: vec![],
            reuse_from: Some(0),
        };
        h.uppers = (0..h.states.len()).map(|n| h.compute_upper(n)).collect();
        assert_eq!(h.upper(0).root, h.base.root, "the base's root");
        h
    }

    fn buckets(&self, n: usize) -> BTreeMap<u32, Vec<Entry>> {
        let mut out: BTreeMap<u32, Vec<Entry>> =
            self.prefixes.iter().map(|p| (*p, vec![])).collect();
        for (k, a) in &self.states[n] {
            let p = match self.cut {
                Cut::Mainnet => prefix_of(k),
                Cut::Flat => 0,
            };
            out.get_mut(&p).unwrap().push((*k, a.clone()));
        }
        out
    }

    fn upper(&self, n: usize) -> &Upper {
        &self.uppers[n]
    }

    fn compute_upper(&self, n: usize) -> Upper {
        let tops: BTreeMap<u32, [B256; 2]> = self
            .buckets(n)
            .into_iter()
            .map(|(p, a)| {
                let b = bucket(CHAIN, S, self.cut, p, &a).unwrap();
                let t0 = ref_bytes(&b.tops[0]).unwrap();
                let t1 = b.tops.get(1).map_or(B256::ZERO, |t| ref_bytes(t).unwrap());
                (p, [t0, t1])
            })
            .collect();
        match self.cut {
            Cut::Mainnet => upper(&tops, &[]),
            Cut::Flat => Upper {
                groups: BTreeMap::new(),
                crown: vec![],
                root: match tops[&0][0] {
                    h if h == B256::ZERO => EMPTY_ROOT,
                    h => h,
                },
            },
        }
    }

    /// The level-`level` slice ending at block `last`.
    fn slice(&mut self, level: u8, last: u64) -> CoverEntry {
        let (first, end) = (
            (last + 1 - (1 << level) - 1 - self.s) as usize,
            (last - self.s) as usize,
        );
        if !self.slices.contains_key(&(level, last)) {
            let (a, b) = (self.buckets(first), self.buckets(end));
            let changes: Vec<BucketChange> = a
                .into_iter()
                .zip(b)
                .filter(|((_, x), (_, y))| x != y)
                .map(|((p, start), (_, end))| BucketChange {
                    prefix: p,
                    start,
                    end,
                })
                .collect();
            let (ua, ub) = (self.upper(first).clone(), self.upper(end).clone());
            let mut hashes = Vec::new();
            for (p, gb) in &ub.groups {
                let ga = &ua.groups[p];
                let parent = p.iter().fold(0u32, |acc, n| (acc << 4) | *n as u32);
                for i in 0..16 {
                    if ga[i] != gb[i] {
                        hashes.push(HashChange {
                            depth: p.len() as u8 + 1,
                            parent,
                            nibble: i as u8,
                            reference: gb[i],
                        });
                    }
                }
            }
            let built = slice::build(
                CHAIN,
                self.cut,
                level,
                &block_hash(last),
                Rules::at(last, Some(0), self.reuse_from),
                &changes,
                &hashes,
            )
            .unwrap();
            for (id, rec) in &built.records {
                assert!(rec.len() <= 4096);
                // Slices of one range from one start are the same bytes, whoever built them.
                if let Some(old) = self.records.insert(*id, rec.clone()) {
                    assert_eq!(&old, rec, "a record built twice differs");
                }
            }
            self.slices.insert((level, last), built);
        }
        CoverEntry {
            level,
            last,
            hash: block_hash(last),
            m: self.slices[&(level, last)].m,
        }
    }

    /// Writes the version of block `n` with this cover (`(level, last)`, newest first) and
    /// its crown, and returns its state root.
    fn version(&mut self, n: u64, cover: &[(u8, u64)]) -> B256 {
        let entries: Vec<CoverEntry> = cover
            .iter()
            .map(|(l, last)| self.slice(*l, *last))
            .collect();
        let up = self.upper((n - self.s) as usize).clone();
        let v = Version {
            generation_start: self.s,
            generation_bits: 18,
            cut: self.cut,
            cover: entries,
        };
        assert_eq!(v.reaches(), n);
        let root = up.root;
        self.records
            .insert(versions::id::version(CHAIN, &root), v.encode().unwrap());
        if self.cut == Cut::Mainnet {
            for part in 0..3u8 {
                let r = crown_nibbles(part);
                self.records.insert(
                    versions::id::crown(CHAIN, &root, part),
                    Crown {
                        part,
                        refs: up.crown[16 * r.start..16 * r.end].to_vec(),
                    }
                    .encode()
                    .unwrap(),
                );
            }
        }
        root
    }

    fn read(&self, root: B256, key: &B256) -> Result<Option<Account>> {
        let direct = read_in(&self.records, root, key);
        // The same read as steps, fed the wave first-come: same answer, and every record
        // of the wave one the read asks for.
        let mut step = VersionRead::new(CHAIN, root, *key);
        let mut asked = Vec::new();
        let mut wave = None;
        let stepped = loop {
            match step.next() {
                Ok(Need::Done(a)) => break Ok(a),
                Ok(Need::Record(id)) => {
                    asked.push(id);
                    let Some(p) = self.records.get(&id) else {
                        break Err(anyhow!("no record {id}"));
                    };
                    if let Err(e) = step.feed(id, p.clone()) {
                        break Err(e);
                    }
                    if wave.is_none() {
                        wave = Some(step.wave());
                    }
                }
                Err(e) => break Err(e),
            }
        };
        assert_eq!(
            stepped.as_ref().map_err(|_| ()),
            direct.as_ref().map_err(|_| ()),
            "the step and the read disagree on {key}"
        );
        if stepped.is_ok() {
            for id in wave.unwrap_or_default() {
                assert!(
                    asked.contains(&id),
                    "wave record {id} that the read never asks for"
                );
            }
        }
        direct
    }

    /// The keys a check reads: every key that changes somewhere in the history, and one in
    /// eight of the others (a debug build reads a 200-account bucket slowly).
    fn keys(&self) -> Vec<B256> {
        let all: BTreeSet<B256> = self.states.iter().flat_map(|s| s.keys().copied()).collect();
        all.into_iter()
            .enumerate()
            .filter(|(i, k)| {
                i % 8 == 0 || self.states.windows(2).any(|w| w[0].get(k) != w[1].get(k))
            })
            .map(|(_, k)| k)
            .collect()
    }

    /// The keys of [`Self::keys`] (every `stride`-th), and a neighbour of every fourth, read at
    /// the version of block `n`.
    fn check(&self, n: u64, root: B256, cover: &[(u8, u64)], stride: usize) {
        let state = &self.states[(n - self.s) as usize];
        for (i, k) in self.keys().into_iter().enumerate().step_by(stride) {
            assert_eq!(
                self.read(root, &k)
                    .unwrap_or_else(|e| panic!("key {k} at block {n}, cover {cover:?}: {e:#}"))
                    .as_ref(),
                state.get(&k),
                "key {k} at block {n}, cover {cover:?}"
            );
            let mut other = k;
            other.0[31] ^= 0x01;
            if i % 4 == 0 && !state.contains_key(&other) {
                assert_eq!(
                    self.read(root, &other).unwrap_or_else(|e| panic!(
                        "neighbour {other} at block {n}, cover {cover:?}: {e:#}"
                    )),
                    None
                );
            }
        }
    }
}

fn read_in(records: &HashMap<B256, Vec<u8>>, root: B256, key: &B256) -> Result<Option<Account>> {
    let mut fetch = |id: B256| {
        records
            .get(&id)
            .cloned()
            .ok_or_else(|| anyhow!("no record {id}"))
    };
    let v = OpenVersion::open(CHAIN, root, &mut fetch)?;
    v.account(key, &mut fetch)
}

/// Every tiling of `(S, n]` this test reads at: the greedy one (largest aligned slice first,
/// as a publisher with every merge stored), every block a slice of its own (every merge
/// pending), and the greedy one with its newest slice of level 1 or more split in two.
fn tilings(s: u64, n: u64) -> Vec<Vec<(u8, u64)>> {
    let mut greedy = Vec::new();
    let mut at = s;
    while at < n {
        let mut level = 0u8;
        while at.is_multiple_of(1 << (level + 1)) && at + (1 << (level + 1)) <= n {
            level += 1;
        }
        at += 1 << level;
        greedy.push((level, at));
    }
    greedy.reverse();
    let ones: Vec<(u8, u64)> = (s + 1..=n).rev().map(|b| (0, b)).collect();
    let mut out = vec![greedy.clone(), ones];
    if let Some(i) = greedy.iter().position(|(l, _)| *l > 0) {
        let (l, last) = greedy[i];
        let mut split = greedy.clone();
        split.splice(i..=i, [(l - 1, last), (l - 1, last - (1 << (l - 1)))]);
        out.push(split);
    }
    out
}

/// Runs the history: every block's version under every tiling, each read in full.
fn run(cut: Cut, states: Vec<State>) -> History {
    run_at(cut, S, states)
}

fn run_at(cut: Cut, s: u64, states: Vec<State>) -> History {
    run_on(History::at(cut, s, states))
}

fn run_on(mut h: History) -> History {
    let s = h.s;
    let n_max = s + h.states.len() as u64 - 1;
    // The base block's own version: an empty cover.
    let root = h.version(s, &[]);
    h.check(s, root, &[], 1);
    for n in s + 1..=n_max {
        // Every key under the first tiling, a quarter of them under the others.
        for (j, t) in tilings(s, n).into_iter().enumerate() {
            let root = h.version(n, &t);
            h.check(n, root, &t, if j == 0 { 1 } else { 4 });
        }
    }
    h
}

fn with(state: &State, changes: &[(B256, Option<Account>)]) -> State {
    let mut s = state.clone();
    for (k, a) in changes {
        match a {
            Some(a) => s.insert(*k, a.clone()),
            None => s.remove(k),
        };
    }
    s
}

#[test]
fn small_buckets_follow_diffs_through_every_tiling() {
    let a = keccak256(b"a");
    let b = keccak256(b"b");
    let ka = keys_under(&a, 23, 10, 1);
    let kb = keys_under(&b, 23, 4, 2);
    let s0: State = ka
        .iter()
        .chain(&kb)
        .enumerate()
        .map(|(i, k)| (*k, account(i as u64)))
        .collect();
    let mut states = vec![s0];
    let new_in_a = keys_under(&a, 23, 3, 9);
    // 101 blocks? No: 8 blocks after the base, touching a, b, both or neither.
    let steps: Vec<Vec<(B256, Option<Account>)>> = vec![
        vec![(ka[0], Some(account(1000)))],
        vec![(kb[1], None), (new_in_a[0], Some(account(1001)))],
        vec![],
        vec![(ka[3], Some(account(1002))), (kb[2], Some(account(1003)))],
        vec![(new_in_a[0], None), (new_in_a[1], Some(account(1004)))],
        vec![
            (kb[0], None),
            (kb[2], None),
            (kb[3], None),
            (kb[1], Some(account(1005))),
        ],
        vec![(ka[0], Some(account(0)))], // back to its base value
        vec![(new_in_a[2], Some(account(1006))), (kb[1], None)], // b empty
    ];
    for c in &steps {
        let next = with(states.last().unwrap(), c);
        states.push(next);
    }
    run(Cut::Mainnet, states);
}

#[test]
fn buckets_cross_the_cut_both_ways() {
    let a = keccak256(b"grows");
    let b = keccak256(b"shrinks");
    let c = keccak256(b"ground");
    let ka = keys_under(&a, 23, 45, 1);
    let more_a = keys_under(&a, 23, 45, 11);
    let kb = keys_under(&b, 23, 110, 2);
    // A ground prefix: 100 keys sharing 48 bits, a split whose top is an extension.
    let kc = keys_under(&c, 48, 100, 3);
    let deep = keys_under(&c, 40, 20, 13);
    let s0: State = ka
        .iter()
        .chain(&kb)
        .chain(&kc)
        .enumerate()
        .map(|(i, k)| (*k, account(i as u64)))
        .collect();
    let mut states = vec![s0];
    let steps: Vec<Vec<(B256, Option<Account>)>> = vec![
        // a over the cut: a full snapshot below it.
        more_a.iter().map(|k| (*k, Some(account(2000)))).collect(),
        // a below the cut changes one account; b (split in the base) changes one.
        vec![
            (more_a[5], Some(account(2001))),
            (kb[7], Some(account(2002))),
        ],
        // c's extension breaks: a key leaves it at nibble 10.
        deep.iter()
            .take(1)
            .map(|k| (*k, Some(account(2003))))
            .collect(),
        // b back over the cut: 70 removed, a complete list.
        kb.iter().skip(40).map(|k| (*k, None)).collect(),
        // a back over the cut too, and c's new key leaves again: the extension returns.
        more_a
            .iter()
            .map(|k| (*k, None))
            .chain(deep.iter().take(1).map(|k| (*k, None)))
            .collect(),
        // c: more keys below the extension's end, new branches deep down.
        deep.iter()
            .skip(1)
            .map(|k| (*k, Some(account(2004))))
            .collect(),
        // b grows again past the cut; c loses most of its ground keys.
        kb.iter()
            .skip(40)
            .map(|k| (*k, Some(account(2005))))
            .chain(kc.iter().skip(20).map(|k| (*k, None)))
            .collect(),
        vec![(kb[60], Some(account(2006)))],
    ];
    for c in &steps {
        let next = with(states.last().unwrap(), c);
        states.push(next);
    }
    run(Cut::Mainnet, states);
}

#[test]
fn the_flat_cut_follows_too() {
    let keys: Vec<B256> = (0..30u64).map(|i| keccak256(i.to_be_bytes())).collect();
    let many: Vec<B256> = (100..200u64).map(|i| keccak256(i.to_be_bytes())).collect();
    let s0: State = keys
        .iter()
        .enumerate()
        .map(|(i, k)| (*k, account(i as u64)))
        .collect();
    let mut states = vec![s0];
    let steps: Vec<Vec<(B256, Option<Account>)>> = vec![
        vec![(keys[0], Some(account(77)))],
        many.iter().map(|k| (*k, Some(account(5)))).collect(), // split
        vec![(many[3], None)],
        many.iter().map(|k| (*k, None)).collect(), // a list again
        keys.iter().map(|k| (*k, None)).collect(), // the empty trie
        vec![(keys[1], Some(account(1)))],
    ];
    for c in &steps {
        let next = with(states.last().unwrap(), c);
        states.push(next);
    }
    run(Cut::Flat, states);
}

#[test]
fn an_off_grid_base_reads_through_aligned_covers() {
    // A base at 99 (as the mainnet base at 26,573,507 is off the 2^18 grid): the covers start
    // with slices of 1 and 4 blocks (100, 101..=104) before the grid's larger ones.
    let a = keccak256(b"off grid");
    let ka = keys_under(&a, 23, 12, 7);
    let kb = keys_under(&keccak256(b"off grid big"), 23, 110, 8);
    let s0: State = ka
        .iter()
        .chain(&kb)
        .enumerate()
        .map(|(i, k)| (*k, account(i as u64)))
        .collect();
    let mut states = vec![s0];
    for i in 0..7u64 {
        let last = states.last().unwrap();
        states.push(with(
            last,
            &[
                (ka[i as usize], Some(account(700 + i))),
                (kb[(3 * i) as usize], Some(account(800 + i))),
                (kb[(3 * i + 1) as usize], None),
            ],
        ));
    }
    assert_eq!(tilings(99, 106)[0], vec![(1, 106), (2, 104), (0, 100)]);
    run_at(Cut::Mainnet, 99, states);
}

#[test]
fn a_changed_record_fails_the_read() {
    let a = keccak256(b"a");
    let ka = keys_under(&a, 23, 8, 1);
    let kb = keys_under(&keccak256(b"big"), 23, 200, 2);
    let s0: State = ka
        .iter()
        .chain(&kb)
        .enumerate()
        .map(|(i, k)| (*k, account(i as u64)))
        .collect();
    let s1 = with(
        &s0,
        &[(ka[2], Some(account(500))), (kb[4], Some(account(501)))],
    );
    let s2 = with(&s1, &[(ka[3], None), (kb[9], Some(account(502)))]);
    let mut h = History::new(Cut::Mainnet, vec![s0, s1, s2.clone()]);
    let root = h.version(S + 2, &[(0, S + 2), (0, S + 1)]);
    // Change one byte of the account balance in every record a read of ka[2] and kb[4]
    // takes from the slices and the version's crown: the read fails or gives another answer
    // than the state, never the same answer from changed bytes without noticing.
    for key in [ka[2], kb[4], kb[9]] {
        let mut asked = Vec::new();
        {
            let mut fetch = |id: B256| {
                asked.push(id);
                h.records
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| anyhow!("no record {id}"))
            };
            let v = OpenVersion::open(CHAIN, root, &mut fetch).unwrap();
            assert_eq!(v.account(&key, &mut fetch).unwrap().as_ref(), s2.get(&key));
        }
        // The version record too: a changed `m`, level or base takes other records.
        for id in &asked {
            let orig = h.records[id].clone();
            // Every byte past the header, one at a time, in records small enough to try all.
            let step = (orig.len() / 64).max(1);
            for pos in (5..orig.len()).step_by(step) {
                let mut changed = orig.clone();
                changed[pos] ^= 0x40;
                h.records.insert(*id, changed);
                if let Ok(got) = h.read(root, &key) {
                    assert_eq!(got.as_ref(), s2.get(&key), "record {id} byte {pos}");
                }
            }
            h.records.insert(*id, orig);
        }
    }
}

#[test]
fn an_empty_half_of_a_split_bucket_fills_up() {
    // A bucket split in the base whose second top node is empty, which later slices fill
    // past the cut: an older source then holds an empty top on the read's path.
    let d = keccak256(b"one half");
    let mut other = d;
    other.0[2] ^= 0x01; // bit 23: the sixth nibble's lowest bit, the bucket's other half
    let first = keys_under(&d, 24, 100, 5);
    let second = keys_under(&other, 24, 90, 6);
    let s0: State = first
        .iter()
        .enumerate()
        .map(|(i, k)| (*k, account(i as u64)))
        .collect();
    let s1 = with(
        &s0,
        &second
            .iter()
            .map(|k| (*k, Some(account(3000))))
            .collect::<Vec<_>>(),
    );
    let s2 = with(&s1, &[(second[4], Some(account(3001))), (first[8], None)]);
    run(Cut::Mainnet, vec![s0, s1, s2]);
}

/// Issue 228: a key that comes and goes above a large subtree splits and joins the extension
/// over it. The subtree is the same node at the same path, so a slice writes the nodes on
/// the key's path and nothing below them.
#[test]
fn a_split_extension_does_not_rewrite_what_lies_below_it() {
    // 300 accounts below one extension of 4 nibbles (depth 6 to 10) under a top node, and a
    // key that parts from them at nibble 8.
    let at = keccak256(b"below an extension");
    let ground = keys_under(&at, 40, 300, 1);
    let mut near = at;
    near.0[4] ^= 0x80;
    let toggled = keys_under(&near, 40, 1, 2)[0];
    let s0: State = ground
        .iter()
        .enumerate()
        .map(|(i, k)| (*k, account(i as u64)))
        .collect();
    let on = with(&s0, &[(toggled, Some(account(4000)))]);
    // Below the split while it lasts: the new parents' nodes are written, the rest is not.
    let on_changed = with(&on, &[(ground[7], Some(account(4001)))]);
    let off_changed = with(&s0, &[(ground[7], Some(account(4001)))]);
    let states = vec![
        s0.clone(),
        on.clone(),
        s0.clone(),
        on,
        on_changed,
        off_changed,
        s0,
    ];
    let h = run(Cut::Mainnet, states);
    let below = |h: &History, last: u64| {
        h.slices[&(0, last)]
            .records
            .iter()
            .filter(|(_, r)| r[4] == versions::KIND_SLICE_NODE)
            .count()
    };
    let base = h
        .base
        .records
        .values()
        .filter(|r| r[4] == super::records::KIND_NODE)
        .count();
    assert!(base > 16, "{base} records below the top");
    let counts: Vec<usize> = (S + 1..=S + 6).map(|n| below(&h, n)).collect();
    assert_eq!(counts, [3, 0, 3, 4, 0, 2], "of {base} in the base");

    // The rule before wrote the subtree each time.
    let mut old = History::new(Cut::Mainnet, h.states.clone());
    old.reuse_from = None;
    let counts: Vec<usize> = (S + 1..=S + 6)
        .map(|n| {
            old.slice(0, n);
            below(&old, n)
        })
        .collect();
    assert_eq!(counts, [20, 17, 20, 4, 17, 2]);
}

/// Random changes to a split bucket of clustered keys, whose extensions split and join at
/// every depth: every state reads through every tiling, also where the older slices of a
/// cover are written by the rule before issue 228.
#[test]
fn a_bucket_of_clustered_keys_reads_through_every_tiling() {
    for seed in 0..3u64 {
        let pool = testkit::clustered_keys(seed, 130);
        let mut states: Vec<State> = vec![
            pool[..110]
                .iter()
                .enumerate()
                .map(|(i, k)| (*k, account(i as u64)))
                .collect(),
        ];
        for n in 0..6u64 {
            let mut s = states.last().unwrap().clone();
            for j in 0..1 + n % 3 {
                let r = keccak256([seed, n, j].map(u64::to_be_bytes).concat());
                let k = pool[r[0] as usize % pool.len()];
                if r[2] % 4 == 0 || s.remove(&k).is_none() {
                    s.insert(k, account(500 + n));
                }
            }
            states.push(s);
        }
        let mut h = History::new(Cut::Flat, states);
        h.reuse_from = Some(S + 3 * seed + 1);
        run_on(h);
    }
}

#[test]
fn a_kind_43_version_reads_accounts_as_kind_35_does() {
    // docs/state1-storage.md: the account reader accepts kind 43 before any follower writes
    // one, and ignores section 7's counts.
    let keys = keys_under(&keccak256(b"v43"), 23, 8, 1);
    let s0: State = keys
        .iter()
        .enumerate()
        .map(|(i, k)| (*k, account(i as u64)))
        .collect();
    let s1 = with(&s0, &[(keys[1], Some(account(900))), (keys[2], None)]);
    let mut h = History::new(Cut::Mainnet, vec![s0, s1.clone()]);
    let cover = [(0, S + 1)];
    let root = h.version(S + 1, &cover);
    let id = versions::id::version(CHAIN, &root);
    let v35 = Version::decode(&h.records[&id]).unwrap();
    let v43 = crate::state1::storage::StorageVersion {
        version: v35,
        m7: vec![3],
        codes_from: None,
    }
    .encode()
    .unwrap();
    h.records.insert(id, v43);
    // Both the read and the step read take it, and the step's wave goes past the version
    // record (a decode failure there would leave the wave at the version record alone).
    h.check(S + 1, root, &cover, 1);
    let mut step = VersionRead::new(CHAIN, root, keys[1]);
    step.feed(id, h.records[&id].clone()).unwrap();
    assert!(step.wave().len() > 1, "the wave of a kind-43 version");
    for k in &keys {
        assert_eq!(h.read(root, k).unwrap().as_ref(), s1.get(k));
    }
}

/// Two adjacent buckets whose groups do not fit one record together (claude-review of PR
/// 174): section 0's chunk count stays near its lower bound, the chunk holding both
/// continues in parts, and every account reads through them.
#[test]
fn a_dense_spot_reads_through_chunk_parts() {
    let a = keccak256(b"dense");
    let pa = prefix_of(&a);
    let mut b = a;
    b.0[..4].copy_from_slice(&((pa + 1) << 9).to_be_bytes());
    assert_eq!(prefix_of(&b), pa + 1);
    // As many accounts as still fit one bucket record, in each of the two buckets.
    let n = (1..400u64)
        .take_while(|n| {
            let ks = keys_under(&a, 23, *n, 1);
            let mut e: Vec<Entry> = ks.iter().map(|k| (*k, account(0))).collect();
            e.sort_by_key(|(k, _)| *k);
            slice::bucket_fits(&e)
        })
        .last()
        .unwrap();
    let ka = keys_under(&a, 23, n, 1);
    let kb = keys_under(&b, 23, n, 2);
    let s0: State = ka
        .iter()
        .chain(&kb)
        .enumerate()
        .map(|(i, k)| (*k, account(i as u64)))
        .collect();
    // Every account of both changes: two big groups side by side.
    let s1 = with(
        &s0,
        &ka.iter()
            .chain(&kb)
            .enumerate()
            .map(|(i, k)| (*k, Some(account(5000 + i as u64))))
            .collect::<Vec<_>>(),
    );
    let h = run(Cut::Mainnet, vec![s0, s1]);
    // Parts were written, and no section of 2^23 chunks.
    assert!(
        h.records
            .values()
            .any(|r| r[4] == versions::KIND_SLICE_MORE),
        "no chunk in parts"
    );
    assert!(h.records.len() < 10_000, "{} records", h.records.len());
}

/// A base bucket that leaves out an account makes the honest slice that removes it fail: the
/// read ends, instead of asking for the honest slice again and again.
#[test]
fn an_honest_record_refused_after_a_forged_one_ends_the_read() {
    let keys = keys_under(&keccak256(b"forged"), 23, 8, 1);
    let s0: State = keys
        .iter()
        .enumerate()
        .map(|(i, k)| (*k, account(i as u64)))
        .collect();
    let s1 = with(&s0, &[(keys[2], None)]);
    let mut h = History::new(Cut::Flat, vec![s0.clone(), s1]);
    let root = h.version(S + 1, &[(0, S + 1)]);
    assert_eq!(
        h.read(root, &keys[1]).unwrap().as_ref(),
        s0.get(&keys[1]),
        "the honest records"
    );
    let bucket = records::id::bucket(CHAIN, S, 0);
    let forged = Bucket {
        prefix: 0,
        body: Body::Leaves(s0.into_iter().filter(|(k, _)| *k != keys[2]).collect()),
    };
    h.records.insert(bucket, forged.encode(Cut::Flat).unwrap());
    let mut step = VersionRead::new(CHAIN, root, keys[1]);
    let e = loop {
        let Need::Record(id) = step.next().unwrap() else {
            panic!("answered from a forged bucket");
        };
        if let Err(e) = step.feed(id, h.records[&id].clone()) {
            assert_ne!(id, bucket, "the forged bucket passes its own checks");
            break e;
        }
    };
    assert!(read_over(&e), "{e:#}");
    assert!(format!("{e:#}").contains("which is not there"), "{e:#}");
    assert!(read_over(&step.next().unwrap_err()));

    // A version record refused for itself does not end the read.
    let mut step = VersionRead::new(CHAIN, root, keys[1]);
    let id = versions::id::version(CHAIN, &root);
    assert!(!read_over(&step.feed(id, vec![0; 40]).unwrap_err()));
    step.feed(id, h.records[&id].clone()).unwrap();
}
