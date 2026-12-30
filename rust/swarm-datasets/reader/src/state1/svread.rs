//! Reading a contract's storage slot at a version (docs/state1-storage.md, *Reading*): the
//! base's records of the contract, brought up to the version by the section-7 entries of the
//! cover's slices, and proven against the `storageRoot` of the account, which the caller
//! has proven at the same version ([`OpenVersion::account`]).
//!
//! The base's companion and one section-7 chunk of each slice give the contract's form
//! and what changed. A small contract is then complete and rebuilds its root. A large one
//! takes the records of the slot's prefix: the base's bucket and path records (unless a
//! slice wrote the contract complete since), and the changes of each slice, inline or in
//! its sections. Below a split bucket the walk goes through node records, each checked
//! against the reference its parent holds.
//!
//! Code is looked for in each slice's section 8, the small codes ([`super::codes`]), if the
//! version is of kind 49, then in its code record, which is found by the code hash alone
//! ([`super::sread::code`]).

use super::account::Account;
use super::read::Fetch;
use super::sproof::{WholeStorage, has_storage, slot_key, slot_value};
use super::sread::{
    Below, StorageMismatch, check_large_root, companion_entry, hashed, leaves, lookup, top_refs,
};
use super::storage::{
    ChunkOf, Contract, ContractChange, Place, SBody, Section7Body, Slot, SlotChange, StorageBucket,
    StorageBucketEntry, StorageChunk, StorageNode, StoragePath, StorageSliceNode,
    StorageSliceNodeBody, contract_group_bits, decode_section7_below, id, key_prefix,
    read_storage_chunk, section7_bits, top_depth,
};
use super::trie::{Node, NodeRef, nibbles, subtree_rlp};
use super::versions::{CoverEntry, chunk_of};
use super::vread::OpenVersion;
use crate::alloy_primitives::{B256, U256, keccak256};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::collections::{BTreeMap, HashMap};

/// The version publishes no storage (kind 35): its accounts can be read, its slots not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoStorage;

impl std::fmt::Display for NoStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "state1: this version publishes accounts only, no storage"
        )
    }
}

impl std::error::Error for NoStorage {}

/// What a slice changes of a large contract.
enum Part {
    /// Inline in its section-7 entry: the slots, and the children by parent depth and
    /// position.
    Inline(Vec<SlotChange>, Vec<super::storage::ChildChange>),
    /// In its own sections, of these chunk counts.
    Sections(Vec<u32>),
}

/// The contract as the cover leaves it.
enum Now {
    None,
    Small(BTreeMap<B256, U256>),
    Large {
        b: u8,
        /// Whether the base's records of it still count: no slice wrote it complete.
        base: bool,
        /// The slices that changed it since, oldest first.
        parts: Vec<(CoverEntry, Part)>,
    },
}

/// Where a node record of a storage trie lives.
enum Src {
    Base,
    /// A slice, and the chunk of the contract's section 0 that names the bucket.
    Slice(u8, B256, u32),
}

#[derive(Clone)]
enum Held {
    /// The node's RLP, and the children this source holds a record of (bit 0 for an
    /// extension's child).
    Node(Vec<u8>, u16),
    Slots(Vec<Slot>),
}

/// A bucket as the cover leaves it.
enum Rep {
    Slots(BTreeMap<B256, U256>),
    /// Each source of its top nodes, newest first.
    Nodes(Vec<(Src, Vec<Held>)>),
}

fn apply(slots: &mut BTreeMap<B256, U256>, changes: &[SlotChange]) -> Result<()> {
    for (k, v) in changes {
        if v.is_zero() {
            ensure!(
                slots.remove(k).is_some(),
                "state1: a slice zeroes slot {k}, which is not there"
            );
        } else {
            slots.insert(*k, *v);
        }
    }
    Ok(())
}

/// [`read_storage_chunk`], where what says how the chunk was cut may be wrong itself: a
/// refusal is a joint one. A record that is not there (or, in a step, not fed yet) stays as
/// `fetch` says it: only the caller can tell the two apart. One that no node has puts the
/// cut in doubt too, since a wrong `m` can name a chunk that was never written.
fn read_joint_chunk(
    fetch: &mut Fetch,
    part: impl Fn(u32) -> B256,
    of: ChunkOf,
    want: u32,
    joint: &dyn Fn(anyhow::Error) -> anyhow::Error,
) -> Result<StorageChunk> {
    let mut unfetched = false;
    read_storage_chunk(
        &mut |id| fetch(id).inspect_err(|_| unfetched = true),
        part,
        of,
        want,
    )
    .map_err(|e| if unfetched { e } else { joint(e) })
}

/// The children of a node that a base's split record holds records of: those referenced by
/// hash.
fn hashed_children(node: &[u8]) -> Result<u16> {
    if node.is_empty() {
        return Ok(0);
    }
    Ok(match Node::decode(node)? {
        Node::Leaf { .. } => 0,
        Node::Extension { child, .. } => matches!(child, NodeRef::Hash(_)) as u16,
        Node::Branch { children } => children
            .iter()
            .enumerate()
            .filter(|(_, c)| matches!(c, NodeRef::Hash(_)))
            .fold(0, |m, (i, _)| m | (1 << i)),
    })
}

impl OpenVersion {
    /// The value of `slot` (zero when it holds none) at this version, of the account whose
    /// key (the keccak256 of the address) is `key`: `account` must be the one
    /// [`OpenVersion::account`] proved for `key` at this version. Fails with [`NoStorage`]
    /// for a version that publishes none, and with [`StorageMismatch`] when the records do
    /// not fit together, which cannot say which of them is wrong. A record that `fetch` does
    /// not find is `fetch`'s own error: if no source has it, a section-7 entry that named a
    /// chunk never written may be the wrong record.
    pub fn slot(
        &self,
        key: &B256,
        account: &Account,
        slot: &B256,
        fetch: &mut Fetch,
    ) -> Result<U256> {
        self.slot_by_key(key, account, &slot_key(slot), fetch)
    }

    /// [`OpenVersion::slot`] for the slot whose key (the keccak256 of its position) is `sk`.
    fn slot_by_key(
        &self,
        key: &B256,
        account: &Account,
        sk: &B256,
        fetch: &mut Fetch,
    ) -> Result<U256> {
        if !has_storage(account) {
            return Ok(U256::ZERO);
        }
        let storage_root = account.storage_root;
        // What section 7 and the companion say is hashed into nothing: from here on a
        // refusal that rests on more than the one record is a joint one.
        let joint = |e: anyhow::Error| {
            if e.is::<StorageMismatch>() {
                e
            } else {
                e.context(StorageMismatch {
                    rebuilt: None,
                    storage_root,
                })
            }
        };
        let now = self.contract_now(key, fetch, &joint)?;
        match now {
            Now::None => Err(joint(anyhow!(
                "state1: no record lists contract {key}, whose storage root is not empty"
            ))),
            Now::Small(slots) => WholeStorage::prove(storage_root, slots.into_iter().collect())
                .map(|all| all.get_key(sk))
                .map_err(joint),
            Now::Large { b, base, parts } => {
                self.large_now(key, storage_root, sk, b, base, parts, fetch, &joint)
            }
        }
    }

    /// The identifiers a slot read of `key` asks for whatever they hold: the base's
    /// companion of the account's bucket, and of every slice the section-7 chunk that holds
    /// it (part 0 of a chunk in parts). Empty for a version without storage.
    pub fn storage_wave(&self, key: &B256) -> Vec<B256> {
        let Some(m7) = &self.m7 else {
            return vec![];
        };
        let bits = section7_bits(self.version.cut);
        let prefix = key_prefix(key, bits).expect("23 bits at most");
        let mut out = vec![id::companion(
            self.chain,
            self.version.generation_start,
            prefix,
        )];
        for (e, m) in self.version.cover.iter().zip(m7).rev() {
            out.push(id::section7(
                self.chain,
                e.level,
                &e.hash,
                chunk_of(prefix, *m, bits),
            ));
        }
        out
    }

    /// How many slices of the cover, from the newest on, have section 8.
    pub fn code_slices(&self) -> usize {
        let Some(from) = self.codes_from else {
            return 0;
        };
        let cover = self.version.cover.iter();
        cover.take_while(|e| e.last >= from).count()
    }

    /// The code `code_hash` in section 8 of slice `i` of the cover, newest first: `None` when
    /// the slice does not have it, or has no section 8 ([`Self::code_slices`]). A code
    /// returned is checked: the leaf's decoder computes each code's hash, and
    /// [`super::codes::find`] matches on it.
    pub fn small_code(
        &self,
        i: usize,
        code_hash: &B256,
        fetch: &mut Fetch,
    ) -> Result<Option<Vec<u8>>> {
        if i >= self.code_slices() {
            return Ok(None);
        }
        let e = &self.version.cover[i];
        super::codes::find(self.chain, e.level, &e.hash, code_hash, fetch)
    }

    /// The code of `account`, which must be one [`OpenVersion::account`] proved at this
    /// version: from the slices' small codes, else from its code record
    /// ([`super::sread::code`]). A code the generation brought has one of the two if the
    /// version publishes storage; one the base's accounts had has a record. A small-code
    /// record `fetch` cannot get fails the read, where [`super::step::CodeRead::skip`] goes
    /// on without its slice.
    pub fn code(&self, account: &Account, fetch: &mut Fetch) -> Result<super::sread::Code> {
        if let Some(h) = super::sproof::code_needed(account) {
            for i in 0..self.code_slices() {
                if let Some(c) = self.small_code(i, &h, fetch)? {
                    return Ok(super::sread::Code::Inline(c));
                }
            }
        }
        super::sread::code(self.chain, account, fetch)
    }

    /// The root of each section 8 of the cover, newest first: what a read of a code at this
    /// version starts with, whatever the code. Empty for a version that is not of kind 49.
    pub fn code_wave(&self) -> Vec<B256> {
        let cover = &self.version.cover[..self.code_slices()];
        cover
            .iter()
            .map(|e| super::codes::id::root(self.chain, e.level, &e.hash))
            .collect()
    }

    /// The identifiers a read of the slot with key `sk` of a contract that is large at the
    /// version asks for next, once `fetch` has every record of [`Self::storage_wave`]: the
    /// base's bucket and path, if they still count, and from each slice that changed it in
    /// sections of its own a chunk of each (part 0 of one in parts). Empty for a small
    /// contract.
    pub fn large_wave(&self, key: &B256, sk: &B256, fetch: &mut Fetch) -> Result<Vec<B256>> {
        let Now::Large { b, base, parts } = self.contract_now(key, fetch, &|e| e)? else {
            return Ok(vec![]);
        };
        let (chain, s, d) = (self.chain, self.version.generation_start, top_depth(b));
        let q = key_prefix(sk, b.into())?;
        let parent = |t: usize| key_prefix(sk, 4 * (t as u32 - 1));
        let mut out = vec![];
        if base {
            out.push(id::bucket(chain, s, key, q));
            if d > 0 {
                out.push(id::path(chain, s, key, parent(d)?));
            }
        }
        for (e, part) in &parts {
            let Part::Sections(m) = part else { continue };
            for (t, m) in m.iter().enumerate().take(d + 1) {
                let want = if t == 0 { q } else { parent(t)? };
                let i = chunk_of(want, *m, contract_group_bits(b, t as u8)?);
                out.push(id::contract_section_part(
                    chain, e.level, &e.hash, key, t as u8, i, 0,
                ));
            }
        }
        Ok(out)
    }

    /// The contract's form and changes, from the companion and every slice's section 7.
    fn contract_now(
        &self,
        key: &B256,
        fetch: &mut Fetch,
        joint: &dyn Fn(anyhow::Error) -> anyhow::Error,
    ) -> Result<Now> {
        let m7 = self.m7.as_ref().ok_or(NoStorage)?;
        let (chain, s, cut) = (self.chain, self.version.generation_start, self.version.cut);
        let mut now = match companion_entry(chain, s, cut, key, fetch)? {
            None => Now::None,
            Some(Contract::Small(slots)) => Now::Small(slots.into_iter().collect()),
            Some(Contract::Large(b)) => Now::Large {
                b,
                base: true,
                parts: vec![],
            },
        };
        for (e, m) in self.version.cover.iter().zip(m7).rev() {
            let Some(change) = self.section7_entry(e, *m, key, fetch, joint)? else {
                continue;
            };
            now = match (change, now) {
                (ContractChange::SmallComplete(slots), _) => {
                    Now::Small(slots.into_iter().collect())
                }
                (ContractChange::Gone, _) => Now::None,
                (ContractChange::SmallDiff(changes), Now::Small(mut slots)) => {
                    apply(&mut slots, &changes).map_err(joint)?;
                    Now::Small(slots)
                }
                (
                    ContractChange::Large {
                        b,
                        complete: true,
                        m,
                    },
                    _,
                ) => Now::Large {
                    b,
                    base: false,
                    parts: vec![(e.clone(), Part::Sections(m))],
                },
                (
                    change,
                    Now::Large {
                        b: was,
                        base,
                        mut parts,
                    },
                ) => {
                    let (b, part) = match change {
                        ContractChange::Large { b, m, .. } => (b, Part::Sections(m)),
                        ContractChange::LargeInline { b, slots, children } => {
                            (b, Part::Inline(slots, children))
                        }
                        _ => {
                            return Err(joint(anyhow!(
                                "state1: a small contract's changes over large contract {key}"
                            )));
                        }
                    };
                    if b != was {
                        return Err(joint(anyhow!(
                            "state1: contract {key} cut at {b} bits over one cut at {was}"
                        )));
                    }
                    parts.push((e.clone(), part));
                    Now::Large { b, base, parts }
                }
                _ => {
                    return Err(joint(anyhow!(
                        "state1: changes over a contract {key} of another form"
                    )));
                }
            };
        }
        Ok(now)
    }

    /// The entry of contract `key` in section 7 of slice `e`, cut into `m` chunks. `m` is the
    /// version record's word, which nothing proves: a chunk that does not decode by it is a
    /// joint refusal.
    fn section7_entry(
        &self,
        e: &CoverEntry,
        m: u32,
        key: &B256,
        fetch: &mut Fetch,
        joint: &dyn Fn(anyhow::Error) -> anyhow::Error,
    ) -> Result<Option<ContractChange>> {
        let (chain, cut) = (self.chain, self.version.cut);
        let bits = section7_bits(cut);
        let prefix = key_prefix(key, bits)?;
        let i = chunk_of(prefix, m, bits);
        let StorageChunk::Section7(groups) = read_joint_chunk(
            fetch,
            |p| id::section7_part(chain, e.level, &e.hash, i, p),
            ChunkOf::Section7 { cut, i, m },
            prefix,
            joint,
        )?
        else {
            bail!("state1: section 7 without contracts")
        };
        let Some(group) = groups.into_iter().find(|g| g.prefix == prefix) else {
            return Ok(None);
        };
        let k = nibbles(key);
        let mut body = group.body;
        let mut at = Below::bucket(cut);
        loop {
            let mask = match body {
                Section7Body::List(list) => {
                    return Ok(list.into_iter().find(|(a, _)| a == key).map(|(_, c)| c));
                }
                Section7Body::Split(mask) => mask,
            };
            let Some(depth) = at.next(&k, mask) else {
                return Ok(None);
            };
            let path = &k[..depth];
            body = decode_section7_below(
                &fetch(id::section7_at(chain, e.level, &e.hash, i, path)?)?,
                Place::Below { cut, prefix, path },
            )?;
        }
    }

    /// A slot of a contract that is large at the version, cut at `b` bits.
    #[allow(clippy::too_many_arguments)]
    fn large_now(
        &self,
        account: &B256,
        storage_root: B256,
        sk: &B256,
        b: u8,
        base: bool,
        parts: Vec<(CoverEntry, Part)>,
        fetch: &mut Fetch,
        joint: &dyn Fn(anyhow::Error) -> anyhow::Error,
    ) -> Result<U256> {
        let (chain, s) = (self.chain, self.version.generation_start);
        let k = nibbles(sk);
        let d = top_depth(b);
        let q = key_prefix(sk, b.into())?;
        // The parent of the path's child at depth t: the key's first t - 1 nibbles.
        let parent = |t: usize| key_prefix(sk, 4 * (t as u32 - 1));
        let mut rep = Rep::Slots(BTreeMap::new());
        let mut groups = vec![[B256::ZERO; 16]; d];
        if base {
            let rec = fetch(id::bucket(chain, s, account, q))?;
            let bucket = StorageBucket::decode(&rec, b).map_err(joint)?;
            ensure!(
                bucket.prefix == q,
                "state1: storage bucket record {} for {q}",
                bucket.prefix
            );
            rep = match bucket.body {
                SBody::Slots(slots) => Rep::Slots(slots.into_iter().collect()),
                SBody::Nodes(nodes) => Rep::Nodes(vec![(
                    Src::Base,
                    nodes
                        .into_iter()
                        .map(|n| Ok(Held::Node(n.clone(), hashed_children(&n)?)))
                        .collect::<Result<_>>()
                        .map_err(joint)?,
                )]),
            };
            if d > 0 {
                let qp = parent(d)?;
                let rec = fetch(id::path(chain, s, account, qp))?;
                let path = StoragePath::decode(&rec, d).map_err(joint)?;
                ensure!(
                    path.prefix == qp,
                    "state1: storage path record {} for {qp}",
                    path.prefix
                );
                ensure!(
                    path.groups.len() == d,
                    "state1: a storage path record of {} groups at depth {d}",
                    path.groups.len()
                );
                groups = path.groups;
            }
        }
        for (e, part) in &parts {
            match part {
                Part::Inline(slots, children) => {
                    let mine: Vec<SlotChange> = slots
                        .iter()
                        .filter(|(x, _)| key_prefix(x, b.into()).is_ok_and(|p| p == q))
                        .copied()
                        .collect();
                    if !mine.is_empty() {
                        let Rep::Slots(slots) = &mut rep else {
                            return Err(joint(anyhow!(
                                "state1: inline changes over a storage bucket below the cut"
                            )));
                        };
                        apply(slots, &mine).map_err(joint)?;
                    }
                    for c in children {
                        let t = c.depth as usize + 1;
                        // The depth and the nibble are the record's: checked here, not
                        // only by its decoder.
                        ensure!(t <= d, "state1: a child change below the bucket's top");
                        if c.position == parent(t)? {
                            for (n, h) in &c.children {
                                *groups[t - 1]
                                    .get_mut(*n as usize)
                                    .ok_or_else(|| anyhow!("state1: a child nibble past 15"))? = *h;
                            }
                        }
                    }
                }
                Part::Sections(m) => {
                    // One count per section, 0 to `d`: the list is the record's.
                    ensure!(
                        m.len() > d,
                        "state1: a large contract's change without all its sections"
                    );
                    self.merge_sections(e, account, b, m, q, &mut rep, fetch, joint)?;
                    for t in 1..=d {
                        let p = parent(t)?;
                        let StorageChunk::Hashes(gs) =
                            self.contract_chunk(e, account, b, t as u8, m[t], p, fetch, joint)?
                        else {
                            bail!("state1: a storage hash section without hashes")
                        };
                        if let Some(g) = gs.into_iter().find(|g| g.parent == p) {
                            for (n, h) in g.children {
                                *groups[t - 1]
                                    .get_mut(n as usize)
                                    .ok_or_else(|| anyhow!("state1: a child nibble past 15"))? = h;
                            }
                        }
                    }
                }
            }
        }
        // The root, then the slot.
        let body = match &rep {
            Rep::Slots(slots) => SBody::Slots(slots.iter().map(|(k, v)| (*k, *v)).collect()),
            Rep::Nodes(sources) => SBody::Nodes(
                sources[0]
                    .1
                    .iter()
                    .map(|h| match h {
                        Held::Node(n, _) => Ok(n.clone()),
                        Held::Slots(_) => bail!("state1: a top held as slots"),
                    })
                    .collect::<Result<_>>()?,
            ),
        };
        let (mine, top) = if d == 0 {
            match body {
                SBody::Slots(slots) => {
                    return WholeStorage::prove(storage_root, slots)
                        .map(|all| all.get_key(sk))
                        .map_err(joint);
                }
                SBody::Nodes(nodes) => {
                    let root = nodes.first().map(keccak256);
                    if nodes.len() != 1 || root != Some(storage_root) {
                        return Err(StorageMismatch {
                            rebuilt: root,
                            storage_root,
                        }
                        .into());
                    }
                }
            }
            (0, vec![])
        } else {
            let spread = 4 * d - b as usize;
            let first = ((q << spread) & 0xf) as usize;
            let refs = top_refs(&body, d, first, 1 << spread).map_err(joint)?;
            check_large_root(groups, &refs, first, &k, storage_root)?;
            (k[d - 1] as usize - first, k[..d].to_vec())
        };
        match rep {
            Rep::Slots(slots) => {
                let slots: Vec<_> = slots.into_iter().collect();
                lookup(&slots, sk, b as usize)
            }
            Rep::Nodes(sources) => {
                // The decoders read as many top nodes as the bucket spreads over;
                // checked here before one is taken out by its index.
                ensure!(
                    !sources.is_empty() && sources.iter().all(|(_, tops)| mine < tops.len()),
                    "state1: a storage bucket without the top node of its key"
                );
                let cands: Vec<(Src, Held)> = sources
                    .into_iter()
                    .map(|(src, mut tops)| (src, tops.swap_remove(mine)))
                    .collect();
                if matches!(&cands[0].1, Held::Node(n, _) if n.is_empty()) {
                    return Ok(U256::ZERO);
                }
                self.storage_walk_now(account, sk, &top, cands, fetch, joint)
            }
        }
    }

    /// The part of the chunk of section `t` of the contract in slice `e` that holds group
    /// `want`. It is decoded as the section-7 entry says it was cut (`b`, `m`), so a chunk
    /// that does not decode is a joint refusal: the entry may be the wrong one.
    #[allow(clippy::too_many_arguments)]
    fn contract_chunk(
        &self,
        e: &CoverEntry,
        account: &B256,
        b: u8,
        t: u8,
        m: u32,
        want: u32,
        fetch: &mut Fetch,
        joint: &dyn Fn(anyhow::Error) -> anyhow::Error,
    ) -> Result<StorageChunk> {
        let i = chunk_of(want, m, contract_group_bits(b, t)?);
        read_joint_chunk(
            fetch,
            |p| id::contract_section_part(self.chain, e.level, &e.hash, account, t, i, p),
            ChunkOf::Contract { b, t, i, m },
            want,
            joint,
        )
    }

    /// Applies slice `e`'s entry for the contract's bucket `q`, if it has one.
    #[allow(clippy::too_many_arguments)]
    fn merge_sections(
        &self,
        e: &CoverEntry,
        account: &B256,
        b: u8,
        m: &[u32],
        q: u32,
        rep: &mut Rep,
        fetch: &mut Fetch,
        joint: &dyn Fn(anyhow::Error) -> anyhow::Error,
    ) -> Result<()> {
        // Section 0's count: the list is the record's, and a caller may be new.
        let Some(&m0) = m.first() else {
            bail!("state1: a large contract's change without section 0")
        };
        let StorageChunk::Buckets(groups) =
            self.contract_chunk(e, account, b, 0, m0, q, fetch, joint)?
        else {
            bail!("state1: a contract's section 0 without buckets")
        };
        let Some(g) = groups.into_iter().find(|g| g.prefix == q) else {
            return Ok(());
        };
        match g.entry {
            StorageBucketEntry::Diff(changes) => {
                let Rep::Slots(slots) = rep else {
                    return Err(joint(anyhow!(
                        "state1: a storage bucket diff over a bucket below the cut"
                    )));
                };
                apply(slots, &changes).map_err(joint)?;
            }
            StorageBucketEntry::Complete(slots) => *rep = Rep::Slots(slots.into_iter().collect()),
            StorageBucketEntry::Nodes(tops) => {
                let src = Src::Slice(e.level, e.hash, chunk_of(q, m0, b.into()));
                let held = tops.into_iter().map(|(n, m)| Held::Node(n, m)).collect();
                match rep {
                    Rep::Nodes(sources) => sources.insert(0, (src, held)),
                    Rep::Slots(_) => *rep = Rep::Nodes(vec![(src, held)]),
                }
            }
        }
        Ok(())
    }

    /// The node record at `path` as `src` holds it.
    fn storage_node(
        &self,
        account: &B256,
        src: &Src,
        path: &[u8],
        fetch: &mut Fetch,
    ) -> Result<Held> {
        let (at, held) = match src {
            Src::Base => {
                let s = self.version.generation_start;
                let rec = StorageNode::decode(&fetch(id::node(self.chain, s, account, path)?)?)?;
                let held = match rec.body {
                    SBody::Slots(slots) => Held::Slots(slots),
                    SBody::Nodes(mut n) => {
                        let node = n.pop().context("state1: a node record with no node")?;
                        let mask = hashed_children(&node)?;
                        Held::Node(node, mask)
                    }
                };
                (rec.path, held)
            }
            Src::Slice(level, h, i) => {
                let rec = StorageSliceNode::decode(&fetch(id::contract_node(
                    self.chain, *level, h, account, *i, path,
                )?)?)?;
                let held = match rec.body {
                    StorageSliceNodeBody::Slots(slots) => Held::Slots(slots),
                    StorageSliceNodeBody::Node(n, mask) => Held::Node(n, mask),
                };
                (rec.path, held)
            }
        };
        ensure!(at == path, "state1: storage node record for another path");
        Ok(held)
    }

    /// Walks the slot key `key` below the cut from the top node at `top`, as
    /// `OpenVersion::account` walks an account's: each child referenced by hash is taken
    /// from the newest source that holds a record of it. An embedded child is in its
    /// parent, and so is everything below it.
    #[allow(clippy::too_many_arguments)]
    fn storage_walk_now(
        &self,
        account: &B256,
        key: &B256,
        top: &[u8],
        cands: Vec<(Src, Held)>,
        fetch: &mut Fetch,
        joint: &dyn Fn(anyhow::Error) -> anyhow::Error,
    ) -> Result<U256> {
        let k = nibbles(key);
        let mut held: HashMap<(usize, usize), Held> = HashMap::new();
        for (i, (_, h)) in cands.iter().enumerate() {
            held.insert((i, top.len()), h.clone());
        }
        let Held::Node(mut node, _) = cands[0].1.clone() else {
            bail!("state1: a top held as slots")
        };
        let mut d = top.len();
        let mut below_extension = false;
        loop {
            let (child, at, ext) = match Node::decode(&node)? {
                Node::Leaf { path, value } => {
                    ensure!(
                        !below_extension,
                        "state1: an extension to a storage node that is not a branch"
                    );
                    ensure!(
                        path.len() == 64 - d,
                        "state1: storage leaf path of {} nibbles at depth {d}",
                        path.len()
                    );
                    return if k[d..] == path[..] {
                        slot_value(&value)
                    } else {
                        Ok(U256::ZERO)
                    };
                }
                Node::Extension { path, child } => {
                    ensure!(
                        !below_extension && d + path.len() < 64,
                        "state1: a storage extension that is not canonical at depth {d}"
                    );
                    if k[d..d + path.len()] != path[..] {
                        return Ok(U256::ZERO);
                    }
                    (child, d + path.len(), true)
                }
                Node::Branch { children } => {
                    ensure!(d < 64, "state1: storage branch below a full key");
                    (children[k[d] as usize].clone(), d + 1, false)
                }
            };
            let expect = match child {
                NodeRef::Empty => return Ok(U256::ZERO),
                NodeRef::Inline(n) => {
                    (node, d, below_extension) = (n, at, ext);
                    continue;
                }
                NodeRef::Hash(h) => h,
            };
            let mut found = None;
            let mut from = 0;
            for (i, (src, _)) in cands.iter().enumerate() {
                found =
                    self.held_at(account, src, i, &k, top.len(), at, &mut held, fetch, joint)?;
                if found.is_some() {
                    from = i;
                    break;
                }
            }
            // An older source's record that is not the node may be an honest one that a newer
            // source's mask should have replaced.
            let blame = |e: anyhow::Error| if from > 0 { joint(e) } else { e };
            match found {
                // Which masks were wrong, nothing says.
                None => {
                    return Err(joint(anyhow!(
                        "state1: no record holds the storage node at {:?}",
                        &k[..at]
                    )));
                }
                Some(Held::Slots(slots)) => {
                    ensure!(
                        !slots.is_empty(),
                        "state1: storage node record with no slot"
                    );
                    if hashed(subtree_rlp(&leaves(&slots)?, at)?.as_deref())? != expect {
                        return Err(blame(anyhow!(
                            "state1: storage node record's slots do not rebuild the node its \
                             parent names"
                        )));
                    }
                    ensure!(
                        !ext || nibbles(&slots[0].0)[at] != nibbles(&slots[slots.len() - 1].0)[at],
                        "state1: an extension to a storage node that is not a branch"
                    );
                    return lookup(&slots, key, 4 * at);
                }
                Some(Held::Node(n, _)) => {
                    if keccak256(&n) != expect {
                        return Err(blame(anyhow!(
                            "state1: storage node record is not the node its parent names"
                        )));
                    }
                    (node, d, below_extension) = (n, at, ext);
                }
            }
        }
    }

    /// The record source `i` holds at depth `target` of the key's path, or `None`: followed
    /// from its own top node down its own records, as far as its masks name them. `held`
    /// keeps the records fetched, by source and depth.
    #[allow(clippy::too_many_arguments)]
    fn held_at(
        &self,
        account: &B256,
        src: &Src,
        i: usize,
        k: &[u8; 64],
        top: usize,
        target: usize,
        held: &mut HashMap<(usize, usize), Held>,
        fetch: &mut Fetch,
        joint: &dyn Fn(anyhow::Error) -> anyhow::Error,
    ) -> Result<Option<Held>> {
        let mut d = top;
        loop {
            let Some(h) = held.get(&(i, d)) else {
                return Ok(None);
            };
            if d == target {
                return Ok(Some(h.clone()));
            }
            let Held::Node(n, mask) = h else {
                return Ok(None);
            };
            if n.is_empty() || *mask == 0 {
                return Ok(None);
            }
            // An older source's node is not proven by the root on its own.
            let node = Node::decode(n).map_err(|e| if i > 0 { joint(e) } else { e })?;
            let (bit, at) = match node {
                Node::Leaf { .. } => return Ok(None),
                Node::Extension { path, .. } => {
                    if !k[d..].starts_with(&path) {
                        return Ok(None);
                    }
                    (0, d + path.len())
                }
                Node::Branch { .. } => (k[d], d + 1),
            };
            if mask & (1 << bit) == 0 || at > target {
                return Ok(None);
            }
            // Every step goes down: an extension with an empty path, which the decoder
            // refuses, would keep this loop at one node for good.
            ensure!(at > d, "state1: a storage node that does not go down");
            if let std::collections::hash_map::Entry::Vacant(e) = held.entry((i, at)) {
                e.insert(self.storage_node(account, src, &k[..at], fetch)?);
            }
            d = at;
        }
    }
}

#[cfg(test)]
#[path = "svtests.rs"]
mod tests;
