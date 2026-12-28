//! The storage slice builder and the slot reader at a version against synthetic histories:
//! contracts whose slots change block by block, a base, slices of several levels built from
//! pairs of states, and version records with several covers. Every slot of every state is
//! read at every version and must give the state's value, or zero.

use super::super::account::{Account, EMPTY_CODE, EMPTY_ROOT};
use super::super::records::Cut;
use super::super::slice::{Reuse, Rules, Search};
use super::super::sslice::{
    self, ContractDelta, EndState, Form, SMALL_BYTES, SliceOf, SlotDelta, contract_change,
    node_reference, section7,
};
use super::super::step::{Need, SlotRead, read_over};
use super::super::storage::{
    Companion, Contract, ContractChange, KIND_STORAGE_NODE, KIND_STORAGE_SLICE_NODE, Place, SBody,
    Section7Body, Slot, StorageBucket, StorageBucketEntry, StorageChunk, StorageNode, StoragePath,
    StorageSliceNodeBody, StorageVersion, id, key_prefix, slot_entries_len,
    storage_bucket_group_bytes, storage_chunk_record, top_depth,
};
use super::super::testkit::{self, keys_under, small_storage};
use super::super::trie::streamed_root;
use super::super::versions::{self, CoverEntry, Version};
use super::super::vread::OpenVersion;
use super::*;
use std::cell::RefCell;
use std::collections::BTreeSet;

const CHAIN: u64 = 1;
/// The base block: a multiple of 32, so slices up to level 5 start right after it.
const S: u64 = 96;

type Slots = BTreeMap<B256, U256>;
/// Contracts with their form and slots, by account key.
type State = BTreeMap<B256, (Form, Slots)>;

fn hash(n: u64) -> B256 {
    keccak256(format!("block {n}"))
}

/// A storage root's stand-in for a state root: versions are found by it.
fn root(n: u64) -> B256 {
    keccak256(format!("root {n}"))
}

/// A slot of the raw position `i`, and its key.
fn pos(i: u64) -> B256 {
    B256::from(U256::from(i))
}

fn list(slots: &Slots) -> Vec<Slot> {
    slots.iter().map(|(k, v)| (*k, *v)).collect()
}

fn storage_root(slots: &Slots) -> B256 {
    streamed_root(
        slots
            .iter()
            .map(|(k, v)| Ok((*k, super::super::sproof::slot_leaf(*v).unwrap()))),
    )
    .unwrap()
}

fn account(slots: &Slots) -> Account {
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

struct At<'a>(&'a State);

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

struct History {
    cut: Cut,
    states: Vec<State>,
    records: HashMap<B256, Vec<u8>>,
    /// Each built slice's section 7: its `m` and entries.
    slices: BTreeMap<(u8, u64), (u32, Vec<sslice::Entry>)>,
    reuse: Reuse,
}

impl History {
    fn new(cut: Cut, states: Vec<State>) -> Self {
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

    fn put(&mut self, id: B256, rec: Vec<u8>) {
        assert!(rec.len() <= 4096);
        if let Some(old) = self.records.insert(id, rec.clone()) {
            assert_eq!(old, rec, "one identifier, two records");
        }
    }

    /// The base's companions and the large contracts' records, from the complete sections
    /// of a slice: the same buckets, nodes and references under the base's identifiers.
    fn base(&mut self) {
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

    fn base_large(&mut self, a: &B256, b: u8, slots: &[Slot]) {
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
    fn slice(&mut self, level: u8, last: u64) -> u32 {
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
    fn version(&mut self, n: u64, levels: &[u8]) -> OpenVersion {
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

    fn fetch(&self, id: B256) -> Result<Vec<u8>> {
        self.records
            .get(&id)
            .cloned()
            .ok_or_else(|| anyhow!("no record {id}"))
    }

    /// Reads every position of `positions` of every contract of any state at block `n`.
    fn check(&mut self, n: u64, levels: &[u8], positions: &[u64]) {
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
fn slots(from: u64, to: u64, len: usize) -> Slots {
    (from..to)
        .map(|i| {
            let v = (U256::from(i + 1) << (8 * (len - 1))) | U256::from(i + 1);
            (slot_key(&pos(i)), v)
        })
        .collect()
}

fn with(mut s: Slots, change: impl FnOnce(&mut Slots)) -> Slots {
    change(&mut s);
    s
}

fn set(s: &mut Slots, p: u64, v: u64) {
    let k = slot_key(&pos(p));
    if v == 0 {
        s.remove(&k);
    } else {
        s.insert(k, U256::from(v));
    }
}

const A: B256 = B256::repeat_byte(0xa1);
const B: B256 = B256::repeat_byte(0xb2);

fn one(a: B256, states: Vec<(Form, Slots)>) -> Vec<State> {
    states.into_iter().map(|s| State::from([(a, s)])).collect()
}

/// The entry of contract `a` in a built slice.
fn entry(h: &History, level: u8, last: u64, a: B256) -> Option<ContractChange> {
    h.slices[&(level, last)]
        .1
        .iter()
        .find(|(k, _)| *k == a)
        .map(|(_, c)| c.clone())
}

#[test]
fn a_small_contract_follows_its_changes_and_grows_into_a_large_one() {
    for cut in [Cut::Mainnet, Cut::Flat] {
        let s0 = slots(0, 10, 2);
        let s1 = with(s0.clone(), |s| {
            set(s, 3, 0);
            set(s, 4, 77);
            set(s, 11, 5);
        });
        // Changed and changed back at block 2: no change over both blocks.
        let s2 = s0.clone();
        let s3 = slots(0, 600, 8);
        assert!(slot_entries_len(&list(&s3)) > SMALL_BYTES);
        let s4 = with(s3.clone(), |s| set(s, 5, 9));
        let mut h = History::new(
            cut,
            one(
                A,
                vec![
                    (Form::Small, s0),
                    (Form::Small, s1),
                    (Form::Small, s2),
                    (Form::Large(4), s3),
                    (Form::Large(4), s4),
                ],
            ),
        );
        let ps = [0, 3, 4, 5, 11, 300, 599, 600];
        h.check(S, &[], &ps);
        h.check(S + 1, &[0], &ps);
        h.check(S + 2, &[0, 0], &ps);
        h.check(S + 2, &[1], &ps);
        h.check(S + 3, &[0, 1], &ps);
        h.check(S + 4, &[0, 0, 1], &ps);
        h.check(S + 4, &[1, 1], &ps);
        h.check(S + 4, &[2], &ps);
        assert!(matches!(
            entry(&h, 0, S + 1, A),
            Some(ContractChange::SmallDiff(_))
        ));
        assert_eq!(entry(&h, 1, S + 2, A), None, "changed back");
        for (level, last) in [(0, S + 3), (1, S + 4), (2, S + 4)] {
            assert!(
                matches!(
                    entry(&h, level, last, A),
                    Some(ContractChange::Large { complete: true, .. })
                ),
                "a re-cut is complete in every slice that holds it"
            );
        }
        assert!(matches!(
            entry(&h, 0, S + 4, A),
            Some(ContractChange::LargeInline { b: 4, .. })
        ));
    }
}

#[test]
fn every_kind_of_bits_reads_at_every_cover() {
    for b in [0u8, 2, 3, 4, 6, 7, 8] {
        let n = 40u64 << b.min(5);
        let s0 = slots(0, n, 6);
        let s1 = with(s0.clone(), |s| set(s, 1, 42));
        // Many changes: past what an entry holds inline.
        let s2 = with(s1.clone(), |s| {
            for p in 0..80 {
                set(s, 2 * p, if p % 3 == 0 { 0 } else { p + 1000 });
            }
        });
        let s3 = with(s2.clone(), |s| set(s, n + 1, 7));
        let s4 = with(s3.clone(), |s| set(s, n + 1, 0));
        let mut h = History::new(
            Cut::Mainnet,
            one(
                A,
                [s0, s1, s2, s3, s4].map(|s| (Form::Large(b), s)).to_vec(),
            ),
        );
        let ps = [0, 1, 2, 4, 6, 31, 58, n - 1, n, n + 1];
        for (at, levels) in [
            (1, &[0u8][..]),
            (2, &[0, 0]),
            (2, &[1]),
            (3, &[0, 1]),
            (4, &[0, 0, 0, 0]),
            (4, &[1, 1]),
            (4, &[2]),
        ] {
            h.check(S + at, levels, &ps);
        }
        assert!(matches!(
            entry(&h, 0, S + 2, A),
            Some(ContractChange::Large {
                complete: false,
                ..
            })
        ));
        assert_eq!(entry(&h, 1, S + 4, A), None, "set and zeroed again");
    }
}

/// Slot keys ground into one bucket overflow it: it is split into nodes below the cut, in
/// the base or by a slice, and grows and shrinks back over the slices.
#[test]
fn an_overfull_bucket_is_split_and_joined_again() {
    let at = B256::repeat_byte(0x5c);
    let mut keys = keys_under(&at, 14, 200, 9);
    // Leaves deep enough to be embedded in their parent: keys that part at nibble 11, and a
    // branch embedded with its leaves, at the last nibble.
    keys.extend(keys_under(&B256::repeat_byte(0x5c), 44, 3, 10));
    keys.extend((0..2u8).map(|i| {
        let mut k = B256::repeat_byte(0x5c);
        (k.0[2], k.0[31]) = (0x11, i);
        k
    }));
    let value = |i: usize| U256::from(i as u64 % 100 + 1);
    let mut s0 = slots(0, 200, 4);
    let mut full = s0.clone();
    for (i, k) in keys.iter().enumerate() {
        full.insert(*k, value(i));
    }
    let deep: Vec<Slot> = list(&full)
        .into_iter()
        .filter(|(k, _)| k[2] == 0x11 && k[3] == 0x5c)
        .collect();
    assert_eq!(deep.len(), 2);
    let leaf = |d: usize| subtree_rlp(&leaves(&deep).unwrap(), d).unwrap().unwrap();
    assert!(leaf(63).len() < 32, "an embedded branch");
    let changed = with(full.clone(), |s| {
        s.insert(keys[3], U256::from(999u64));
        s.remove(&keys[100]);
    });
    let again = with(changed.clone(), |s| {
        s.insert(keys[204], U256::MAX);
        s.insert(keys[201], U256::from(8u64));
    });
    let joined = s0.clone();
    s0.insert(keys[0], value(0));
    let states = [s0, full, changed, again, joined];
    let mut h = History::new(
        Cut::Mainnet,
        one(
            A,
            states.iter().map(|s| (Form::Large(4), s.clone())).collect(),
        ),
    );
    let read = |h: &mut History, n: u64, levels: &[u8]| {
        let v = h.version(n, levels);
        let slots = h.states[(n - S) as usize][&A].1.clone();
        let acc = account(&slots);
        // The ground keys have no known position: read through the walk by key.
        for k in keys
            .iter()
            .step_by(9)
            .chain(&keys[196..])
            .chain(slots.keys().take(5))
        {
            let got = v
                .slot_by_key(&A, &acc, k, &mut |id| h.fetch(id))
                .unwrap_or_else(|e| panic!("block {n}, cover {levels:?}: {e:#}"));
            assert_eq!(got, slots.get(k).copied().unwrap_or_default());
        }
    };
    for (n, levels) in [
        (1, &[0u8][..]),
        (2, &[0, 0]),
        (2, &[1]),
        (3, &[0, 0, 0]),
        (3, &[0, 1]),
        (4, &[0, 0, 0, 0]),
        (4, &[1, 1]),
        (4, &[2]),
    ] {
        read(&mut h, S + n, levels);
    }
    // The second change over a split bucket writes only the nodes on its path.
    let nodes = |h: &History, last: u64| {
        let Some(ContractChange::Large { m, .. }) = entry(h, 0, last, A) else {
            panic!("sections")
        };
        let i = chunk_of(5, m[0], 4);
        let of = ChunkOf::Contract {
            b: 4,
            t: 0,
            i,
            m: m[0],
        };
        let rec = h
            .fetch(id::contract_section(CHAIN, 0, &hash(last), &A, 0, i))
            .unwrap();
        let StorageChunk::Buckets(gs) = StorageChunk::decode(&rec, of).unwrap() else {
            panic!("buckets")
        };
        match &gs.iter().find(|g| g.prefix == 5).unwrap().entry {
            StorageBucketEntry::Nodes(t) => t.iter().map(|(_, m)| m.count_ones()).sum::<u32>(),
            _ => panic!("nodes"),
        }
    };
    assert!(nodes(&h, S + 3) <= nodes(&h, S + 1));

    // The base holds the split bucket.
    let mut h = History::new(
        Cut::Mainnet,
        one(
            A,
            [1, 2, 3, 4, 1]
                .map(|i: usize| (Form::Large(4), states[i].clone()))
                .to_vec(),
        ),
    );
    for (n, levels) in [
        (0, &[][..]),
        (1, &[0]),
        (2, &[0, 0]),
        (2, &[1]),
        (3, &[0, 1]),
        (4, &[0, 0, 0, 0]),
        (4, &[1, 1]),
    ] {
        read(&mut h, S + n, levels);
    }

    // A slice whose masks leave its node records out: the base's older record, honest, is
    // not the node any more, and must not be blamed alone.
    let v = h.version(S + 1, &[0]);
    let Some(ContractChange::Large { m, .. }) = entry(&h, 0, S + 1, A) else {
        panic!("sections")
    };
    let of = ChunkOf::Contract {
        b: 4,
        t: 0,
        i: chunk_of(5, m[0], 4),
        m: m[0],
    };
    let at = id::contract_section(CHAIN, 0, &hash(S + 1), &A, 0, chunk_of(5, m[0], 4));
    let StorageChunk::Buckets(mut gs) = StorageChunk::decode(&h.fetch(at).unwrap(), of).unwrap()
    else {
        panic!("buckets")
    };
    for g in &mut gs {
        if let StorageBucketEntry::Nodes(t) = &mut g.entry {
            t.iter_mut().for_each(|(_, mask)| *mask = 0);
        }
    }
    let groups: Vec<Vec<u8>> = gs
        .iter()
        .map(|g| storage_bucket_group_bytes(g).unwrap())
        .collect();
    let lie = storage_chunk_record(of, &groups).unwrap();
    let acc = account(&h.states[1][&A].1);
    let mut said = BTreeSet::new();
    for k in &keys {
        let got = v.slot_by_key(&A, &acc, k, &mut |id| match id == at {
            true => Ok(lie.clone()),
            false => h.fetch(id),
        });
        match got {
            // The base's record is still the node.
            Ok(got) => assert_eq!(got, h.states[1][&A].1.get(k).copied().unwrap_or_default()),
            Err(e) => {
                assert!(e.is::<StorageMismatch>(), "{e:#}");
                said.insert(format!("{e:#}"));
            }
        }
    }
    // Refused by the stale node itself, not for want of a record.
    let what = "is not the node its parent names";
    assert!(said.iter().any(|e| e.contains(what)), "{said:?}");
}

/// Issue 228, as `vtests` has it for accounts: one slot that comes and goes above a large
/// subtree splits and joins the extension over it. The contract picks its slots, and with
/// all of them below two nibbles its trie has no branch near the root, so it is cut at 0
/// bits whatever its size.
#[test]
fn a_split_extension_does_not_rewrite_the_slots_below_it() {
    let ground = keys_under(&B256::ZERO, 8, 800, 1);
    let toggled = keys_under(&B256::repeat_byte(0x10), 8, 1, 2)[0];
    let off: Slots = ground
        .iter()
        .enumerate()
        .map(|(i, k)| (*k, U256::from(i + 1)))
        .collect();
    let on = with(off.clone(), |s| {
        s.insert(toggled, U256::from(1u64));
    });
    let edit = |s: &Slots| {
        with(s.clone(), |s| {
            s.insert(ground[7], U256::from(77_777u64));
        })
    };
    let states = [
        off.clone(),
        on.clone(),
        off.clone(),
        on.clone(),
        edit(&on),
        edit(&off),
        off,
    ];
    let mut h = History::new(
        Cut::Mainnet,
        one(A, states.map(|s| (Form::Large(0), s)).to_vec()),
    );
    for (n, levels) in [
        (1, &[0u8][..]),
        (2, &[0, 0]),
        (3, &[0, 1]),
        (4, &[0, 0, 0, 0]),
        (4, &[2]),
        (5, &[0, 1, 1]),
        (6, &[0, 0, 0, 0, 0, 0]),
        (6, &[1, 2]),
    ] {
        let v = h.version(S + n, levels);
        let slots = h.states[n as usize][&A].1.clone();
        let acc = account(&slots);
        for k in ground.iter().step_by(37).chain([&ground[7], &toggled]) {
            let got = v
                .slot_by_key(&A, &acc, k, &mut |id| h.fetch(id))
                .unwrap_or_else(|e| panic!("block {n}, cover {levels:?}: {e:#}"));
            assert_eq!(got, slots.get(k).copied().unwrap_or_default());
        }
    }
    let base = h
        .records
        .values()
        .filter(|r| r[4] == KIND_STORAGE_NODE)
        .count();
    assert!(base > 16, "{base} records below the root");
    let counts: Vec<usize> = (1..=6).map(|n| nodes_in_slice(&mut h, n)).collect();
    assert_eq!(counts, [2, 0, 2, 3, 0, 2], "of {base} in the base");
    // The rule before wrote the subtree each time.
    h.reuse = Reuse::SameParent;
    let counts: Vec<usize> = (1..=6).map(|n| nodes_in_slice(&mut h, n)).collect();
    assert_eq!(counts, [19, 17, 19, 3, 17, 2]);
}

/// Random changes to a split bucket of clustered keys, as `vtests` has it for accounts.
#[test]
fn a_bucket_of_clustered_slots_reads_at_every_cover() {
    for seed in 0..4u64 {
        let pool = testkit::clustered_keys(seed, 500);
        let mut states: Vec<Slots> = vec![
            pool[..420]
                .iter()
                .enumerate()
                .map(|(i, k)| (*k, U256::from(i % 200 + 1)))
                .collect(),
        ];
        for n in 0..4u64 {
            let mut s = states.last().unwrap().clone();
            for j in 0..1 + n % 3 {
                let r = keccak256([seed, n, j].map(u64::to_be_bytes).concat());
                let k = pool[u16::from_be_bytes([r[0], r[1]]) as usize % pool.len()];
                if r[2] % 4 == 0 || s.remove(&k).is_none() {
                    s.insert(k, U256::from(1000 + n));
                }
            }
            states.push(s);
        }
        let mut h = History::new(
            Cut::Mainnet,
            one(
                A,
                states.iter().map(|s| (Form::Large(0), s.clone())).collect(),
            ),
        );
        for (n, levels) in [
            (1, &[0u8][..]),
            (2, &[0, 0]),
            (2, &[1]),
            (3, &[0, 1]),
            (4, &[0, 0, 0, 0]),
            (4, &[1, 1]),
            (4, &[2]),
        ] {
            let v = h.version(S + n, levels);
            let slots = &h.states[n as usize][&A].1;
            let acc = account(slots);
            for (i, k) in pool.iter().enumerate() {
                let changes = states.windows(2).any(|w| w[0].get(k) != w[1].get(k));
                if i % 16 != 0 && !changes {
                    continue;
                }
                let got = v
                    .slot_by_key(&A, &acc, k, &mut |id| h.fetch(id))
                    .unwrap_or_else(|e| {
                        panic!("seed {seed}, block {n}, cover {levels:?}, {k}: {e:#}")
                    });
                assert_eq!(got, slots.get(k).copied().unwrap_or_default());
            }
        }
    }
}

/// The records below the cut that block `S + n`'s own slice writes.
fn nodes_in_slice(h: &mut History, n: u64) -> usize {
    let before = std::mem::take(&mut h.records);
    h.slices.remove(&(0, S + n));
    h.slice(0, S + n);
    let mine = std::mem::replace(&mut h.records, before);
    mine.values()
        .filter(|r| r[4] == KIND_STORAGE_SLICE_NODE)
        .count()
}

#[test]
fn a_recut_replaces_what_older_records_hold() {
    let s = slots(0, 900, 5);
    let edit = |n: u64| with(s.clone(), |s| set(s, 7, n));
    // Cut again at other bits and back: over the whole range the form is the same.
    let states = vec![
        (Form::Large(4), s.clone()),
        (Form::Large(8), edit(1)),
        (Form::Large(8), edit(2)),
        (Form::Large(4), edit(3)),
        (Form::Small, slots(0, 3, 1)),
        (Form::Small, Slots::new()),
        (Form::Small, slots(5, 9, 1)),
        (Form::Large(0), slots(0, 80, 5)),
        (Form::Large(0), slots(0, 81, 5)),
    ];
    let mut h = History::new(Cut::Mainnet, one(A, states));
    let ps = [0, 2, 5, 7, 80, 81, 899];
    for (n, levels) in [
        (1, &[0u8][..]),
        (2, &[0, 0]),
        (2, &[1]),
        (3, &[0, 1]),
        (4, &[1, 1]),
        (4, &[2]),
        (6, &[0, 0, 2]),
        (6, &[1, 2]),
        (7, &[0, 1, 2]),
        (8, &[0, 0, 0, 0, 0, 0, 0, 0]),
        (8, &[2, 2]),
        (8, &[3]),
    ] {
        h.check(S + n, levels, &ps);
    }
    assert_eq!(
        entry(&h, 0, S + 5, A),
        Some(ContractChange::SmallDiff(
            slots(0, 3, 1)
                .into_keys()
                .map(|k| (k, U256::ZERO))
                .collect()
        ))
    );
    assert!(matches!(
        entry(&h, 0, S + 6, A),
        Some(ContractChange::SmallComplete(_))
    ));
}

/// Contracts ground into one account bucket: its section-7 group is split along the account
/// key, and a chunk whose groups do not fit one record continues in parts.
#[test]
fn a_dense_account_bucket_is_split_and_a_dense_chunk_continues_in_parts() {
    for (cut, bits) in [(Cut::Mainnet, 23), (Cut::Flat, 0)] {
        let accounts = keys_under(&B256::repeat_byte(0x77), bits, 12, 3);
        // The base's companions stay small: the contracts are created after it.
        let grown = |n: u64| -> State {
            accounts
                .iter()
                .enumerate()
                .map(|(i, a)| (*a, (Form::Small, slots(i as u64, i as u64 + 20 + n, 6))))
                .collect()
        };
        let mut h = History::new(cut, vec![State::new(), grown(0), grown(1), grown(0)]);
        let ps = [0, 5, 20, 31, 32];
        h.check(S + 1, &[0], &ps);
        h.check(S + 2, &[1], &ps);
        h.check(S + 2, &[0, 0], &ps);
        h.check(S + 3, &[0, 1], &ps);
    }
    // Two heavy groups in adjacent account buckets.
    let mut near = B256::repeat_byte(0x77);
    let mut accounts = keys_under(&near, 23, 4, 1);
    near[2] ^= 0x02;
    accounts.extend(keys_under(&near, 23, 4, 2));
    let state: State = accounts
        .iter()
        .map(|a| (*a, (Form::Small, slots(0, 20, 6))))
        .collect();
    let mut h = History::new(Cut::Mainnet, vec![State::new(), state]);
    h.check(S + 1, &[0], &[0, 19, 20]);
    let parts = h
        .records
        .values()
        .filter(|r| r[4] == versions::KIND_SLICE_MORE)
        .count();
    assert_eq!(parts, 1, "one chunk in parts");
}

#[test]
fn a_gone_account_drops_its_storage() {
    let mut h = History::new(
        Cut::Mainnet,
        vec![
            State::from([(A, (Form::Small, slots(0, 4, 1)))]),
            State::new(),
            State::from([(A, (Form::Small, slots(2, 6, 1)))]),
        ],
    );
    h.check(S + 2, &[0, 0], &[0, 2, 5]);
    h.check(S + 2, &[1], &[0, 2, 5]);
    assert_eq!(entry(&h, 0, S + 1, A), Some(ContractChange::Gone));
    let v = h.version(S + 1, &[0]);
    let lie = account(&slots(0, 4, 1));
    let e = v
        .slot(&A, &lie, &pos(0), &mut |id| h.fetch(id))
        .unwrap_err();
    assert!(e.is::<StorageMismatch>(), "{e:#}");
}

/// Any byte of any record a read uses, changed: refused, or the same value.
#[test]
fn a_changed_record_never_gives_another_value() {
    let s0 = slots(0, 400, 5);
    let s1 = with(s0.clone(), |s| set(s, 1, 42));
    let s2 = with(s1.clone(), |s| {
        for p in 0..40 {
            set(s, p, p + 1000);
        }
    });
    let mut h = History::new(
        Cut::Mainnet,
        one(
            A,
            [s0, s1, s2.clone()].map(|s| (Form::Large(3), s)).to_vec(),
        ),
    );
    let v = h.version(S + 2, &[0, 0]);
    let acc = account(&s2);
    let used = RefCell::new(BTreeSet::new());
    let want = v
        .slot(&A, &acc, &pos(1), &mut |id| {
            used.borrow_mut().insert(id);
            h.fetch(id)
        })
        .unwrap();
    assert_eq!(want, U256::from(1001u64));
    for bad in used.into_inner() {
        let len = h.records[&bad].len();
        for at in (0..len).step_by(7) {
            let got = v.slot(&A, &acc, &pos(1), &mut |id| {
                let mut r = h.fetch(id)?;
                if id == bad {
                    r[at] ^= 1;
                }
                Ok(r)
            });
            if let Ok(got) = got {
                assert_eq!(got, want);
            }
        }
    }
}

#[test]
fn a_version_without_storage_says_so() {
    let mut h = History::new(Cut::Mainnet, one(A, vec![(Form::Small, slots(0, 4, 1))]));
    let mut v = h.version(S, &[]);
    v.m7 = None;
    let (list, root) = small_storage(&[(pos(0), U256::from(1u64))]);
    let mut acc = account(&list.into_iter().collect());
    assert_eq!(acc.storage_root, root);
    let e = v
        .slot(&A, &acc, &pos(0), &mut |id| h.fetch(id))
        .unwrap_err();
    assert!(e.is::<NoStorage>());
    assert!(v.storage_wave(&A).is_empty());
    acc.storage_root = EMPTY_ROOT;
    let zero = v.slot(&A, &acc, &pos(0), &mut |id| h.fetch(id)).unwrap();
    assert_eq!(zero, U256::ZERO, "no storage: no record asked for");
}

/// A split section-7 group names its records by the account path.
#[test]
fn section7_splits_like_a_companion() {
    let accounts = keys_under(&B256::repeat_byte(0x33), 23, 9, 5);
    let mut list: Vec<sslice::Entry> = accounts
        .iter()
        .map(|a| {
            (
                *a,
                ContractChange::SmallComplete(slots(0, 20, 6).into_iter().collect()),
            )
        })
        .collect();
    list.sort_by_key(|(a, _)| *a);
    let h = hash(1);
    let mut records = HashMap::new();
    let of = SliceOf {
        chain: CHAIN,
        cut: Cut::Mainnet,
        level: 0,
        hash: &h,
        rules: Rules {
            search: Search::Cheapest,
            reuse: Reuse::SamePath,
        },
    };
    let m = section7(
        of,
        &mut || Ok(Box::new(list.clone().into_iter().map(Ok))),
        &mut |id, rec| {
            records.insert(id, rec);
            Ok(())
        },
    )
    .unwrap();
    let prefix = key_prefix(&accounts[0], 23).unwrap();
    let i = chunk_of(prefix, m, 23);
    let of = ChunkOf::Section7 {
        cut: Cut::Mainnet,
        i,
        m,
    };
    let StorageChunk::Section7(groups) =
        StorageChunk::decode(&records[&id::section7(CHAIN, 0, &h, i)], of).unwrap()
    else {
        panic!("section 7")
    };
    assert!(matches!(groups[0].body, Section7Body::Split(_)));
    assert!(records.len() > m as usize, "records below the group");
}

/// A node record below a split bucket that was a list at the start and overflows by the
/// end: its children had no record before, so every one is written, the unchanged too.
#[test]
fn a_list_below_the_cut_that_overflows_is_written_with_all_its_children() {
    let at = B256::repeat_byte(0x5c);
    let mut s0: Slots = keys_under(&at, 4, 80, 1)
        .into_iter()
        .chain(keys_under(&at, 8, 80, 2))
        .map(|k| (k, U256::from(7u64)))
        .collect();
    s0.extend(slots(0, 200, 4));
    let more = keys_under(&at, 12, 40, 3);
    let s1 = with(s0.clone(), |s| {
        s.extend(more.iter().map(|k| (*k, U256::from(9u64))));
    });
    let mut h = History::new(
        Cut::Mainnet,
        one(A, vec![(Form::Large(4), s0), (Form::Large(4), s1.clone())]),
    );
    let v = h.version(S + 1, &[0]);
    let acc = account(&s1);
    for (k, want) in s1.range(at..).take(130) {
        let got = v.slot_by_key(&A, &acc, k, &mut |id| h.fetch(id)).unwrap();
        assert_eq!(got, *want);
    }
    for (k, want) in s1.range(..at).rev().take(130) {
        let got = v.slot_by_key(&A, &acc, k, &mut |id| h.fetch(id)).unwrap();
        assert_eq!(got, *want);
    }
}

/// The storage sections' `m` search counts one byte less a chunk than the account
/// sections': the number is part of the format.
#[test]
fn the_storage_chunk_count_is_pinned() {
    use super::super::slice::{choose_m, choose_m_in};
    use super::super::storage::STORAGE_CHUNK_ROOM;
    let groups: Vec<(u32, usize)> = (0..2).map(|i| (i << 22, 4091)).collect();
    assert_eq!(STORAGE_CHUNK_ROOM, 4090);
    assert_eq!(choose_m(&groups, 23), 2);
    // 4,091 bytes are one record there, a byte too many here.
    let one = [(0u32, 2045usize), (1 << 22, 2046)];
    assert_eq!(choose_m(&one, 23), 1);
    for search in [Search::FirstFit, Search::Cheapest] {
        assert_eq!(choose_m_in(&one, 23, STORAGE_CHUNK_ROOM, search), 2);
    }
}

/// A section-7 entry that names another chunk count: the contract's honest chunk does not
/// decode by it, which must not be laid on that chunk. A record that is not there stays the
/// fetch's own error.
#[test]
fn a_wrong_chunk_count_is_a_joint_refusal() {
    let s = slots(0, 900, 5);
    let end = with(s.clone(), |s| (0..60).for_each(|p| set(s, p, 9)));
    let mut h = History::new(
        Cut::Mainnet,
        one(A, vec![(Form::Large(4), s), (Form::Large(4), end.clone())]),
    );
    let v = h.version(S + 1, &[0]);
    let Some(ContractChange::Large { b, complete, m }) = entry(&h, 0, S + 1, A) else {
        panic!("sections")
    };
    assert_eq!(m[0], 1);
    let acc = account(&end);
    let first = *end.first_key_value().unwrap().0;
    let chunk = id::contract_section_part(CHAIN, 0, &hash(S + 1), &A, 0, 0, 0);
    let e = v
        .slot_by_key(&A, &acc, &first, &mut |id| {
            ensure!(id != chunk, "not there");
            h.fetch(id)
        })
        .unwrap_err();
    assert!(!e.is::<StorageMismatch>(), "{e:#}");

    let mut wrong = m.clone();
    wrong[0] = 2;
    let change = ContractChange::Large {
        b,
        complete,
        m: wrong,
    };
    let of = SliceOf {
        chain: CHAIN,
        cut: Cut::Mainnet,
        level: 0,
        hash: &hash(S + 1),
        rules: Rules {
            search: Search::Cheapest,
            reuse: Reuse::SamePath,
        },
    };
    let mut lies = HashMap::new();
    section7(
        of,
        &mut || Ok(Box::new(std::iter::once(Ok((A, change.clone()))))),
        &mut |id, rec| {
            lies.insert(id, rec);
            Ok(())
        },
    )
    .unwrap();
    let e = v
        .slot_by_key(&A, &acc, &first, &mut |id| match lies.get(&id) {
            Some(r) => Ok(r.clone()),
            None => h.fetch(id),
        })
        .unwrap_err();
    assert!(e.is::<StorageMismatch>(), "{e:#}");
}

/// A top node of an older slice that is no node at all: the root proves the newest source's
/// tops only, so the refusal is not laid on the record fed last.
#[test]
fn a_bad_top_of_an_older_slice_is_a_joint_refusal() {
    let s0 = slots(0, 2000, 5);
    let s1 = with(s0.clone(), |s| (0..300).for_each(|p| set(s, p, 9)));
    let s2 = with(s1.clone(), |s| (300..600).for_each(|p| set(s, p, 9)));
    let states = [s0, s1, s2.clone()].map(|s| (Form::Large(4), s)).to_vec();
    let mut h = History::new(Cut::Mainnet, one(A, states));
    let v = h.version(S + 2, &[0, 0]);
    let Some(ContractChange::Large { m, .. }) = entry(&h, 0, S + 1, A) else {
        panic!("sections")
    };
    let mut bad = HashMap::new();
    let id = |i, p| id::contract_section_part(CHAIN, 0, &hash(S + 1), &A, 0, i, p);
    // Every record of the section but part 0 of a chunk in parts, whose count is after the
    // header and the part byte.
    let chunks = (0..m[0]).flat_map(|i| {
        let first = h.fetch(id(i, 0)).unwrap();
        let parts = match first[4] {
            versions::KIND_SLICE_MORE => 1..u16::from_be_bytes([first[6], first[7]]) as u32,
            _ => 0..1,
        };
        parts.map(move |p| (i, p))
    });
    for (i, p) in chunks {
        let chunk = id(i, p);
        let rec = h.fetch(chunk).unwrap();
        let of = ChunkOf::Contract {
            b: 4,
            t: 0,
            i,
            m: m[0],
        };
        let StorageChunk::Buckets(mut groups) = StorageChunk::decode(&rec, of).unwrap() else {
            panic!("buckets")
        };
        for g in &mut groups {
            if let StorageBucketEntry::Nodes(tops) = &mut g.entry {
                tops.iter_mut().for_each(|(n, _)| *n = vec![0xff]);
            }
        }
        bad.insert(chunk, StorageChunk::Buckets(groups).encode(of).unwrap());
    }
    let acc = account(&s2);
    let mut refused = 0;
    for (k, want) in s2.iter().step_by(7) {
        match v.slot_by_key(&A, &acc, k, &mut |id| match bad.get(&id) {
            Some(r) => Ok(r.clone()),
            None => h.fetch(id),
        }) {
            Ok(got) => assert_eq!(got, *want),
            Err(e) => {
                assert!(e.is::<StorageMismatch>(), "{e:#}");
                refused += 1;
            }
        }
    }
    assert!(refused > 0);
}

/// A contract whose node above the cut stops being a branch must be cut again: a slice that
/// is told it keeps its cut is refused, not written.
#[test]
fn a_missed_recut_is_refused() {
    let s = slots(0, 900, 5);
    let first = nibbles(s.first_key_value().unwrap().0)[0];
    let one_child: Slots = s
        .iter()
        .filter(|(k, _)| nibbles(k)[0] == first)
        .map(|(k, v)| (*k, *v))
        .collect();
    // Also one that lost its last slot: it is small.
    for end in [one_child, Slots::new()] {
        let e = missed_recut(&s, end, 4);
        assert!(e.contains("is no branch"), "{e}");
    }
    let e = missed_recut(&s, Slots::new(), 0);
    assert!(e.contains("with no slot"), "{e}");
}

/// The refusal of a slice that keeps a contract cut at `b` bits from `s` to `end`.
fn missed_recut(s: &Slots, end: Slots, b: u8) -> String {
    let deltas = s
        .iter()
        .map(|(k, v)| SlotDelta {
            key: *k,
            start: *v,
            end: end.get(k).copied().unwrap_or_default(),
        })
        .collect();
    let delta = ContractDelta {
        account: A,
        start: Form::Large(b),
        end: Form::Large(b),
        gone: false,
        slots: deltas,
    };
    let of = SliceOf {
        chain: CHAIN,
        cut: Cut::Mainnet,
        level: 0,
        hash: &hash(S + 1),
        rules: Rules {
            search: Search::Cheapest,
            reuse: Reuse::SamePath,
        },
    };
    let state = State::from([(A, (Form::Large(b), end))]);
    format!(
        "{:#}",
        contract_change(of, &delta, &At(&state), &mut |_, _| Ok(())).unwrap_err()
    )
}

/// More contracts ground into one account bucket than a list's count can hold: split, by
/// their sizes, and every record fits.
#[test]
fn section7_splits_a_list_longer_than_its_count() {
    let mut accounts: Vec<B256> = (0..u16::MAX as u64 + 2)
        .map(|i| {
            let mut k = keccak256(i.to_be_bytes());
            k.0[..2].copy_from_slice(&[0x77, 0x77]);
            k.0[2] = 0x76 | (k.0[2] & 1);
            k
        })
        .collect();
    accounts.sort();
    for cut in [Cut::Mainnet, Cut::Flat] {
        let h = hash(S + 1);
        let of = SliceOf {
            chain: CHAIN,
            cut,
            level: 0,
            hash: &h,
            rules: Rules {
                search: Search::Cheapest,
                reuse: Reuse::SamePath,
            },
        };
        let mut n = 0;
        section7(
            of,
            &mut || {
                Ok(Box::new(
                    accounts.iter().map(|a| Ok((*a, ContractChange::Gone))),
                ))
            },
            &mut |_, rec| {
                assert!(rec.len() <= 4096);
                n += 1;
                Ok(())
            },
        )
        .unwrap();
        assert!(n > accounts.len() / 123, "{n} records");
    }
}

/// Storage buckets ground full next to each other: the contract's own section does not fit
/// one record a chunk, continues in parts, and every slot reads through them.
#[test]
fn a_contracts_section_continues_in_parts() {
    // Dense enough that every node above a cut at 12 bits is a branch.
    let s0 = slots(0, 6000, 3);
    let mut keys = Vec::new();
    for low in 0..4u8 {
        let mut near = B256::repeat_byte(0x5c);
        near.0[1] = low << 4 | 0x0c;
        keys.extend(keys_under(&near, 12, 40, low as u64 + 1));
    }
    let s1 = with(s0.clone(), |s| {
        for (i, k) in keys.iter().enumerate() {
            s.insert(*k, U256::MAX - U256::from(i as u64));
        }
    });
    let mut h = History::new(
        Cut::Mainnet,
        one(
            A,
            vec![(Form::Large(12), s0), (Form::Large(12), s1.clone())],
        ),
    );
    let v = h.version(S + 1, &[0]);
    let Some(ContractChange::Large { m, .. }) = entry(&h, 0, S + 1, A) else {
        panic!("sections")
    };
    let parts = (0..m[0])
        .filter(|i| {
            let id = id::contract_section_part(CHAIN, 0, &hash(S + 1), &A, 0, *i, 1);
            h.records.contains_key(&id)
        })
        .count();
    assert!(parts > 0, "no chunk of section 0 in parts, m {}", m[0]);
    let acc = account(&s1);
    for k in keys.iter().chain(s1.keys().step_by(97)) {
        let got = v.slot_by_key(&A, &acc, k, &mut |id| h.fetch(id)).unwrap();
        assert_eq!(got, s1[k]);
    }
}

/// Runs a slot read step by step over the records, fetching the wave ahead. Returns the
/// value and the records asked for beyond the wave.
fn by_steps(
    h: &History,
    mut r: SlotRead,
    change: impl Fn(B256, Vec<u8>) -> Vec<u8>,
) -> Result<(U256, usize)> {
    let mut wave = r.wave();
    let mut later = 0;
    loop {
        match r.next()? {
            Need::Done(v) => return Ok((v, later)),
            Need::Record(id) => {
                if !wave.contains(&id) {
                    // The second wave, once the first is fed.
                    wave = r.wave();
                    later += !wave.contains(&id) as usize;
                }
                r.feed(id, change(id, h.fetch(id)?))?;
            }
        }
    }
}

/// The step API reads what the reader reads; records that do not fit together end the step,
/// and a version without storage says so.
#[test]
fn a_slot_is_read_step_by_step_at_a_version() {
    let s0 = slots(0, 400, 5);
    let s1 = with(s0.clone(), |s| (0..40).for_each(|p| set(s, p, p + 1000)));
    let small = slots(0, 4, 3);
    let state = |a: &Slots, b: &Slots| {
        State::from([
            (A, (Form::Large(3), a.clone())),
            (B, (Form::Small, b.clone())),
        ])
    };
    let small1 = with(small.clone(), |s| set(s, 2, 77));
    let mut h = History::new(Cut::Mainnet, vec![state(&s0, &small), state(&s1, &small1)]);
    let v = h.version(S + 1, &[0]);
    for (a, all) in [(A, &s1), (B, &small1)] {
        for p in [0, 2, 39, 399, 5000] {
            let r = SlotRead::at_version(v.clone(), a, account(all), pos(p));
            let (got, later) = by_steps(&h, r, |_, rec| rec).unwrap();
            let want = all.get(&slot_key(&pos(p))).copied().unwrap_or_default();
            assert_eq!(got, want, "slot {p}");
            assert_eq!(later, 0, "the waves name every record here");
        }
    }
    // A companion that says something else of the contract ends the step.
    let companion = v.storage_wave(&B)[0];
    let r = SlotRead::at_version(v.clone(), B, account(&small1), pos(0));
    let e = by_steps(&h, r, |id, mut rec| {
        if id == companion {
            *rec.last_mut().unwrap() ^= 1;
        }
        rec
    })
    .unwrap_err();
    assert!(read_over(&e), "{e:#}");
    // A version record with another chunk count, which no account read notices, is not laid
    // at the honest chunk's door.
    let wrong = OpenVersion {
        m7: v.m7.as_ref().map(|m| m.iter().map(|m| 4096 * m).collect()),
        ..v.clone()
    };
    let honest = v.storage_wave(&B)[1];
    let asked = wrong.storage_wave(&B)[1];
    let mut r = SlotRead::at_version(wrong, B, account(&small1), pos(0));
    let companion = v.storage_wave(&B)[0];
    r.feed(companion, h.fetch(companion).unwrap()).unwrap();
    let e = r.feed(asked, h.fetch(honest).unwrap()).unwrap_err();
    assert!(read_over(&e), "{e:#}");
    // No storage published: refused, but for an account that has none.
    let bare = OpenVersion { m7: None, ..v };
    let r = SlotRead::at_version(bare.clone(), B, account(&small1), pos(0));
    assert!(r.wave().is_empty());
    assert!(r.next().unwrap_err().is::<NoStorage>());
    let r = SlotRead::at_version(bare, B, account(&Slots::new()), pos(0));
    assert_eq!(r.next().unwrap(), Need::Done(U256::ZERO));
}

/// Records of the wave handed over ahead are read without a run for each, and are checked
/// like fed ones when a run reaches them.
#[test]
fn a_wave_offered_ahead_reads_in_one_run_and_is_checked_all_the_same() {
    let small = slots(0, 4, 3);
    let small1 = with(small.clone(), |s| set(s, 2, 77));
    let state = |b: &Slots| State::from([(B, (Form::Small, b.clone()))]);
    let mut h = History::new(Cut::Mainnet, vec![state(&small), state(&small1)]);
    let v = h.version(S + 1, &[0]);
    let want = small1.get(&slot_key(&pos(2))).copied().unwrap();
    let mut r = SlotRead::at_version(v.clone(), B, account(&small1), pos(2));
    let wave = r.wave();
    assert!(!wave.is_empty());
    for id in &wave {
        r.offer(*id, h.fetch(*id).unwrap());
    }
    assert_eq!(
        r.next().unwrap(),
        Need::Done(want),
        "the waves name every record here"
    );
    // An offered record that is wrong: the run that reaches it refuses, as for a fed one.
    let mut r = SlotRead::at_version(v.clone(), B, account(&small1), pos(2));
    for (i, id) in wave.iter().enumerate() {
        let mut rec = h.fetch(*id).unwrap();
        if i == 0 {
            *rec.last_mut().unwrap() ^= 1;
        }
        r.offer(*id, rec);
    }
    assert!(r.next().is_err());
    // Offered after the read asked for it: the next run finds it.
    let mut r = SlotRead::at_version(v, B, account(&small1), pos(2));
    let Need::Record(first) = r.next().unwrap() else {
        panic!("a slot of a contract with storage needs a record")
    };
    r.offer(first, h.fetch(first).unwrap());
    assert_ne!(r.next().unwrap(), Need::Record(first));
}

#[test]
fn a_cover_as_long_as_its_version_allows_and_no_longer() {
    let version = |n: usize| versions::Version {
        generation_start: S,
        generation_bits: 0,
        cut: Cut::Mainnet,
        cover: (1..=n as u64)
            .rev()
            .map(|i| versions::CoverEntry {
                level: 0,
                last: S + i,
                hash: hash(i),
                m: [1; 5],
            })
            .collect(),
    };
    for storage in [false, true] {
        let encode = |n: usize| match storage {
            true => StorageVersion {
                version: version(n),
                m7: vec![1; n],
                codes_from: None,
            }
            .encode(),
            false => version(n).encode(),
        };
        let max = versions::max_cover(storage);
        assert!(encode(max).unwrap().len() <= 4096);
        assert!(encode(max + 1).is_err());
    }
}
