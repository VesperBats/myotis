//! A synthetic storage history for tests, this crate's and a dependent's (feature
//! `testkit`): contracts whose slots change block by block, a base, storage slices built
//! from pairs of states, and version records with their covers, every record as a
//! publisher writes it. Its versions are found by a stand-in root ([`root`]);
//! [`History::join`] puts its records under the versions of an account history
//! ([`super::history`]), whose accounts then carry these contracts' storage roots.
//! Not for anything but tests: it asserts where a publisher would return an error.

use super::account::{Account, EMPTY_CODE, EMPTY_ROOT};
use super::records::Cut;
use super::slice::{Reuse, Rules, Search};
use super::sproof::slot_key;
use super::sslice::{
    self, ContractDelta, EndState, Form, SliceOf, SlotDelta, contract_change, node_reference,
    section7,
};
use super::storage::{
    Companion, Contract, Place, SBody, Slot, StorageBucket, StorageBucketEntry, StorageNode,
    StoragePath, StorageSliceNodeBody, StorageVersion, id, key_prefix, top_depth,
};
use super::trie::streamed_root;
use super::versions::{self, CoverEntry, Version};
use super::vread::OpenVersion;
use crate::alloy_primitives::{B256, U256, keccak256};
use anyhow::{Result, anyhow};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const CHAIN: u64 = 1;
/// The base block: a multiple of 32, so slices up to level 5 start right after it.
pub const S: u64 = 96;

pub type Slots = BTreeMap<B256, U256>;
/// Contracts with their form and slots, by account key.
pub type State = BTreeMap<B256, (Form, Slots)>;

pub fn hash(n: u64) -> B256 {
    keccak256(format!("block {n}"))
}

/// A storage root's stand-in for a state root: versions are found by it.
pub fn root(n: u64) -> B256 {
    keccak256(format!("root {n}"))
}

/// A slot of the raw position `i`, and its key.
pub fn pos(i: u64) -> B256 {
    B256::from(U256::from(i))
}

pub fn list(slots: &Slots) -> Vec<Slot> {
    slots.iter().map(|(k, v)| (*k, *v)).collect()
}

pub fn storage_root(slots: &Slots) -> B256 {
    streamed_root(
        slots
            .iter()
            .map(|(k, v)| Ok((*k, super::sproof::slot_leaf(*v).unwrap()))),
    )
    .unwrap()
}

pub fn account(slots: &Slots) -> Account {
    Account {
        nonce: 1,
        balance: U256::ZERO,
        storage_root: if slots.is_empty() {
            EMPTY_ROOT
        } else {
            storage_root(slots)
        },
        code_hash: EMPTY_CODE,
    }
}

pub struct At<'a>(pub &'a State);

impl EndState for At<'_> {
    fn slots(&self, account: &B256, bits: u32, prefix: u32) -> Result<Vec<Slot>> {
        Ok(self
            .0
            .get(account)
            .into_iter()
            .flat_map(|(_, s)| s)
            .filter(|(k, _)| key_prefix(k, bits).unwrap() == prefix)
            .map(|(k, v)| (*k, *v))
            .collect())
    }

    fn child(&self, account: &B256, depth: u8, position: u32) -> Result<B256> {
        node_reference(
            &self.slots(account, 4 * depth as u32, position)?,
            depth as usize,
        )
    }
}

pub struct History {
    pub cut: Cut,
    pub states: Vec<State>,
    pub records: HashMap<B256, Vec<u8>>,
    /// Each built slice's section 7: its `m` and entries.
    pub slices: BTreeMap<(u8, u64), (u32, Vec<sslice::Entry>)>,
    pub reuse: Reuse,
}

impl History {
    pub fn new(cut: Cut, states: Vec<State>) -> Self {
        let mut h = Self {
            cut,
            states,
            records: HashMap::new(),
            slices: BTreeMap::new(),
            reuse: Reuse::SamePath,
        };
        h.base();
        h
    }

    pub fn put(&mut self, id: B256, rec: Vec<u8>) {
        assert!(rec.len() <= 4096);
        if let Some(old) = self.records.insert(id, rec.clone()) {
            assert_eq!(old, rec, "one identifier, two records");
        }
    }

    /// The base's companions and the large contracts' records, from the complete sections
    /// of a slice: the same buckets, nodes and references under the base's identifiers.
    pub fn base(&mut self) {
        let state = self.states[0].clone();
        let bits = versions::section7_bits(self.cut);
        let mut companions: BTreeMap<u32, Vec<(B256, Contract)>> = self
            .states
            .iter()
            .flat_map(|s| s.keys())
            .map(|a| (key_prefix(a, bits).unwrap(), vec![]))
            .collect();
        for (a, (form, slots)) in &state {
            let c = match form {
                Form::Small if slots.is_empty() => continue,
                Form::Small => Contract::Small(list(slots)),
                Form::Large(b) => {
                    self.base_large(a, *b, &list(slots));
                    Contract::Large(*b)
                }
            };
            companions
                .get_mut(&key_prefix(a, bits).unwrap())
                .unwrap()
                .push((*a, c));
        }
        for (prefix, list) in companions {
            let cut = self.cut;
            let rec = Companion::List(list)
                .encode(Place::Bucket { cut, prefix })
                .unwrap();
            self.put(id::companion(CHAIN, S, prefix), rec);
        }
    }

    pub fn base_large(&mut self, a: &B256, b: u8, slots: &[Slot]) {
        let all = sslice::complete_for_tests(slots, b).unwrap();
        let mut buckets: BTreeMap<u32, SBody> =
            (0..1u32 << b).map(|q| (q, SBody::Slots(vec![]))).collect();
        for (q, entry, below) in all.0 {
            let body = match entry {
                StorageBucketEntry::Complete(s) => SBody::Slots(s),
                StorageBucketEntry::Nodes(n) => {
                    SBody::Nodes(n.into_iter().map(|(n, _)| n).collect())
                }
                StorageBucketEntry::Diff(_) => panic!("a diff in a complete contract"),
            };
            buckets.insert(q, body);
            for n in below {
                let body = match n.body {
                    StorageSliceNodeBody::Slots(s) => SBody::Slots(s),
                    StorageSliceNodeBody::Node(n, _) => SBody::Nodes(vec![n]),
                };
                let rec = StorageNode {
                    path: n.path.clone(),
                    body,
                };
                self.put(
                    id::node(CHAIN, S, a, &n.path).unwrap(),
                    rec.encode().unwrap(),
                );
            }
        }
        for (prefix, body) in buckets {
            let rec = StorageBucket { prefix, body }.encode(b).unwrap();
            self.put(id::bucket(CHAIN, S, a, prefix), rec);
        }
        let d = top_depth(b);
        if d == 0 {
            return;
        }
        for q in 0..1u32 << (4 * (d - 1)) {
            let mut groups = vec![[B256::ZERO; 16]; d];
            for (l, g) in groups.iter_mut().enumerate() {
                let at = q >> (4 * (d - 1 - l));
                if let Some(x) = all.1[l].iter().find(|x| x.parent == at) {
                    for (n, h) in &x.children {
                        g[*n as usize] = *h;
                    }
                }
            }
            let rec = StoragePath { prefix: q, groups }.encode(b).unwrap();
            self.put(id::path(CHAIN, S, a, q), rec);
        }
    }

    /// The level-`level` slice ending at block `last`: its section-7 `m`.
    pub fn slice(&mut self, level: u8, last: u64) -> u32 {
        if let Some((m, _)) = self.slices.get(&(level, last)) {
            return *m;
        }
        let start = self.states[(last - (1 << level) - S) as usize].clone();
        let end = self.states[(last - S) as usize].clone();
        let h = hash(last);
        let of = SliceOf {
            chain: CHAIN,
            cut: self.cut,
            level,
            hash: &h,
            rules: Rules {
                search: Search::Cheapest,
                reuse: self.reuse,
            },
        };
        let out = RefCell::new(Vec::new());
        let mut sink = |id, rec| {
            out.borrow_mut().push((id, rec));
            Ok(())
        };
        let accounts: BTreeSet<B256> = start.keys().chain(end.keys()).copied().collect();
        let mut entries = Vec::new();
        for a in accounts {
            let none = (Form::Small, Slots::new());
            let (x, y) = (start.get(&a).unwrap_or(&none), end.get(&a).unwrap_or(&none));
            // Every slot of either state, unchanged ones too: they are no change.
            let keys: BTreeSet<B256> = x.1.keys().chain(y.1.keys()).copied().collect();
            let slots = keys
                .into_iter()
                .map(|key| SlotDelta {
                    key,
                    start: x.1.get(&key).copied().unwrap_or_default(),
                    end: y.1.get(&key).copied().unwrap_or_default(),
                })
                .collect();
            let delta = ContractDelta {
                account: a,
                start: x.0,
                end: y.0,
                gone: !end.contains_key(&a),
                slots,
            };
            if let Some(c) = contract_change(of, &delta, &At(&end), &mut sink).unwrap() {
                entries.push((a, c));
            }
        }
        let m = section7(
            of,
            &mut || Ok(Box::new(entries.clone().into_iter().map(Ok))),
            &mut sink,
        )
        .unwrap();
        for (id, rec) in out.into_inner() {
            self.put(id, rec);
        }
        self.slices.insert((level, last), (m, entries));
        m
    }

    /// Writes the version of block `n` over this cover (levels, newest first), and opens it.
    pub fn version(&mut self, n: u64, levels: &[u8]) -> OpenVersion {
        let mut cover = Vec::new();
        let mut m7 = Vec::new();
        let mut last = n;
        for level in levels {
            m7.push(self.slice(*level, last));
            cover.push(CoverEntry {
                level: *level,
                last,
                hash: hash(last),
                m: match self.cut {
                    Cut::Mainnet => [1; 5],
                    Cut::Flat => [1, 0, 0, 0, 0],
                },
            });
            last -= 1 << level;
        }
        assert_eq!(last, S, "the cover reaches the base");
        let version = Version {
            generation_start: S,
            generation_bits: 18,
            cut: self.cut,
            cover,
        };
        let rec = StorageVersion {
            version,
            m7,
            codes_from: None,
        }
        .encode()
        .unwrap();
        self.records
            .insert(versions::id::version(CHAIN, &root(n)), rec);
        OpenVersion::open(CHAIN, root(n), &mut |id| self.fetch(id)).unwrap()
    }

    /// Writes the version of block `n` over this cover into the account history
    /// `accounts`, as a publisher that follows storage writes it: the account history's
    /// own version record, with this history's chunk counts of section 7, and beside it
    /// every record of this history. Returns the state root. For a read to come out,
    /// `accounts` must hold each contract of this history under its key with the storage
    /// root of its slots ([`account`]), at the base `S` and with this cut.
    pub fn join(&mut self, accounts: &mut super::history::History, n: u64, levels: &[u8]) -> B256 {
        let m7 = self.version(n, levels).m7.expect("a storage version");
        let mut cover = Vec::new();
        let mut last = n;
        for level in levels {
            cover.push((*level, last));
            last -= 1 << level;
        }
        let state_root = accounts.version(n, &cover);
        let at = versions::id::version(CHAIN, &state_root);
        let version = Version::decode(&accounts.records[&at]).unwrap();
        let joined = StorageVersion {
            version,
            m7,
            codes_from: None,
        };
        accounts.records.insert(at, joined.encode().unwrap());
        for (id, rec) in &self.records {
            accounts.records.entry(*id).or_insert_with(|| rec.clone());
        }
        state_root
    }

    pub fn fetch(&self, id: B256) -> Result<Vec<u8>> {
        self.records
            .get(&id)
            .cloned()
            .ok_or_else(|| anyhow!("no record {id}"))
    }

    /// Reads every position of `positions` of every contract of any state at block `n`.
    pub fn check(&mut self, n: u64, levels: &[u8], positions: &[u64]) {
        let v = self.version(n, levels);
        let state = self.states[(n - S) as usize].clone();
        for (a, (_, slots)) in &state {
            let acc = account(slots);
            for p in positions {
                let got = v
                    .slot(a, &acc, &pos(*p), &mut |id| self.fetch(id))
                    .unwrap_or_else(|e| panic!("block {n}, cover {levels:?}, slot {p}: {e:#}"));
                let want = slots.get(&slot_key(&pos(*p))).copied().unwrap_or_default();
                assert_eq!(got, want, "block {n}, cover {levels:?}, slot {p}");
            }
            if !slots.is_empty() {
                // The wave names only records that exist.
                for id in v.storage_wave(a) {
                    self.fetch(id).unwrap();
                }
            }
        }
    }
}

/// Slots at positions `from..to`, with values of about `len` bytes.
pub fn slots(from: u64, to: u64, len: usize) -> Slots {
    (from..to)
        .map(|i| {
            let v = (U256::from(i + 1) << (8 * (len - 1))) | U256::from(i + 1);
            (slot_key(&pos(i)), v)
        })
        .collect()
}

pub fn with(mut s: Slots, change: impl FnOnce(&mut Slots)) -> Slots {
    change(&mut s);
    s
}

pub fn set(s: &mut Slots, p: u64, v: u64) {
    let k = slot_key(&pos(p));
    if v == 0 {
        s.remove(&k);
    } else {
        s.insert(k, U256::from(v));
    }
}
