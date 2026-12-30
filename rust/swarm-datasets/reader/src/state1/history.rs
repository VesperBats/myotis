//! A synthetic history for tests, this crate's and a dependent's (feature `testkit`): a
//! synthetic base, the states at the blocks after it, slices built from pairs of those
//! states, and version records with their covers, every record as a publisher writes it.
//! Not for anything but tests: it asserts where a publisher would return an error.

use super::account::{Account, EMPTY_CODE, EMPTY_ROOT};
use super::build::{Entry, bucket, ref_bytes};
use super::records::{Crown, Cut, crown_nibbles};
use super::slice::{self, BucketChange, Built, HashChange, Rules};
use super::step::{Need, VersionRead};
use super::testkit::{self, Synthetic, Upper, upper};
use super::versions::{self, CoverEntry, Version};
use super::vread::OpenVersion;
use crate::alloy_primitives::{B256, U256, keccak256};
use anyhow::{Result, anyhow};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const CHAIN: u64 = 1;
/// The base block: a multiple of 32, so slices up to level 5 start right after it.
pub const S: u64 = 96;

pub fn block_hash(n: u64) -> B256 {
    keccak256(format!("block {n}"))
}

pub fn account(i: u64) -> Account {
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

pub fn prefix_of(k: &B256) -> u32 {
    u32::from_be_bytes(k[..4].try_into().unwrap()) >> 9
}

pub type State = BTreeMap<B256, Account>;

/// A base and the states after it, with every record written so far.
pub struct History {
    pub cut: Cut,
    /// The base block.
    pub s: u64,
    /// `states[i]` is the state at block `s + i`.
    pub states: Vec<State>,
    /// Every bucket any state has (the flat cut: just 0), so that fillers agree.
    pub prefixes: BTreeSet<u32>,
    pub base: Synthetic,
    pub records: HashMap<B256, Vec<u8>>,
    pub slices: BTreeMap<(u8, u64), Built>,
    /// The trie above the buckets of each state, computed once.
    pub uppers: Vec<Upper>,
    /// The first block whose slices are written by the rule of issue 228.
    pub reuse_from: Option<u64>,
}

impl History {
    pub fn new(cut: Cut, states: Vec<State>) -> Self {
        Self::at(cut, S, states)
    }

    pub fn at(cut: Cut, s: u64, states: Vec<State>) -> Self {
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

    pub fn buckets(&self, n: usize) -> BTreeMap<u32, Vec<Entry>> {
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

    pub fn upper(&self, n: usize) -> &Upper {
        &self.uppers[n]
    }

    pub fn compute_upper(&self, n: usize) -> Upper {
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
    pub fn slice(&mut self, level: u8, last: u64) -> CoverEntry {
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
    pub fn version(&mut self, n: u64, cover: &[(u8, u64)]) -> B256 {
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

    pub fn read(&self, root: B256, key: &B256) -> Result<Option<Account>> {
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
    pub fn keys(&self) -> Vec<B256> {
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
    pub fn check(&self, n: u64, root: B256, cover: &[(u8, u64)], stride: usize) {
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

pub fn read_in(
    records: &HashMap<B256, Vec<u8>>,
    root: B256,
    key: &B256,
) -> Result<Option<Account>> {
    let mut fetch = |id: B256| {
        records
            .get(&id)
            .cloned()
            .ok_or_else(|| anyhow!("no record {id}"))
    };
    let v = OpenVersion::open(CHAIN, root, &mut fetch)?;
    v.account(key, &mut fetch)
}

/// The record `rec` with the first nibble of every key of `keys` in it changed, or `None`
/// when it holds none. All of them change alike, so they stay in order.
#[cfg(test)]
pub(crate) fn relabelled(rec: &[u8], keys: &[B256]) -> Option<Vec<u8>> {
    let mut out = rec.to_vec();
    let mut found = false;
    for at in 0..rec.len().saturating_sub(31) {
        if keys.iter().any(|k| rec[at..at + 32] == k[..]) {
            out[at] ^= 0x10;
            found = true;
        }
    }
    found.then_some(out)
}
