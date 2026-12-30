//! Reading an account at a version (docs/state1-versions.md, *Reading an account at a
//! version*), without I/O: the base's records of the bucket and its path, the version's
//! crown, and from each slice of the cover the one chunk of each section that holds the key's
//! bucket and the groups on its path. The bucket and the groups are merged oldest first,
//! the root is rebuilt and must equal the state root the version is found by, and below a
//! bucket too large for one record the key's path is walked through the newest record of
//! every node.

use super::account::Account;
use super::build::{halves, stored_of};
use super::read::{Fetch, check_root, lookup, pack, rebuilt, root_of, upward};
use super::records::{self, Body, Bucket, Crown, Cut, NodeRec, PathRec};
use super::trie::{Node, NodeRef, nibbles};
use super::versions::{
    self, BucketEntry, Chunk, CoverEntry, SECTIONS, SliceNode, SliceNodeBody, Version, chunk_of,
    group_bits,
};
use crate::alloy_primitives::{B256, keccak256};
use anyhow::{Result, anyhow, bail, ensure};
use std::collections::{BTreeMap, HashMap};

/// Where a record below the cut lives: the base, or a slice of the cover.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Src {
    Base,
    /// A slice (level, last block's hash) and the chunk of section 0 that names the bucket.
    Slice(u8, B256, u32),
}

/// A record of one node, as one source holds it.
#[derive(Debug, Clone)]
enum Held {
    /// The node's RLP and the children that source holds a record of (bit 0 for an
    /// extension's child).
    Node(Vec<u8>, u16),
    /// Every account below the node.
    Leaves(Vec<(B256, Account)>),
}

/// The bucket as the cover leaves it.
enum Rep {
    Leaves(Vec<(B256, Account)>),
    /// Each source of the bucket's top nodes, newest first, with its tops.
    Nodes(Vec<(Src, Vec<Held>)>),
}

/// The children of a node a base's split record holds records of: all of them.
fn all_children(node: &[u8]) -> Result<u16> {
    if node.is_empty() {
        return Ok(0);
    }
    Ok(match Node::decode(node)? {
        Node::Leaf { .. } => 0,
        Node::Extension { .. } => 1,
        Node::Branch { children } => children
            .iter()
            .enumerate()
            .filter(|(_, c)| **c != NodeRef::Empty)
            .fold(0, |m, (i, _)| m | (1 << i)),
    })
}

/// A version a reader has opened: the version record of one state root.
#[derive(Debug, Clone)]
pub struct OpenVersion {
    pub chain: u64,
    pub state_root: B256,
    pub version: Version,
    /// Section 7's chunk count of each cover entry, for a version that publishes storage
    /// (kinds 43 and 49); `None` for kind 35.
    pub m7: Option<Vec<u32>>,
    /// The first block whose small codes are in the slices (kind 49): each slice that ends at
    /// it or later has section 8. A code of an earlier block has a code record, and every code
    /// where this is `None`.
    pub codes_from: Option<u64>,
}

impl OpenVersion {
    /// Fetches the version record of `state_root`, the root of a verified header.
    pub fn open(chain: u64, state_root: B256, fetch: &mut Fetch) -> Result<Self> {
        // Kind 35, or kinds 43 and 49 with storage, whose section-7 counts an account read ignores
        // (docs/state1-storage.md, *`VersionRecord` (kind 43)*).
        let rec = fetch(versions::id::version(chain, &state_root))?;
        let (version, m7, codes_from) = super::versions::decode_any_version(&rec)?;
        Ok(Self {
            chain,
            state_root,
            version,
            m7,
            codes_from,
        })
    }

    /// The account at `address`, or `None` when it is absent, proven against the state root.
    pub fn account_at(&self, address: &[u8; 20], fetch: &mut Fetch) -> Result<Option<Account>> {
        self.account(&keccak256(address), fetch)
    }

    /// The records a read of `key` asks for whatever they hold (docs/state1-versions.md,
    /// *Reading, and never probing*: the wave): the base's path record and bucket, the
    /// version's crown, and of every slice of the cover the chunk of each section that holds
    /// the key's bucket or a group on its path (part 0 of a chunk in parts). Every one
    /// exists; a caller may fetch them at once, ahead of [`Self::account`] asking for them
    /// one by one. What follows them, the records below a split bucket and the one further
    /// part of a chunk in parts, depends on what they hold.
    pub fn wave(&self, key: &B256) -> Vec<B256> {
        let (chain, s, cut) = (self.chain, self.version.generation_start, self.version.cut);
        let k = nibbles(key);
        let word = u32::from_be_bytes(key[..4].try_into().expect("32 bytes"));
        let mut out = Vec::new();
        let b = match cut {
            Cut::Mainnet => {
                out.push(records::id::path(chain, s, word >> 12));
                word >> 9
            }
            Cut::Flat => 0,
        };
        out.push(records::id::bucket(chain, s, b));
        if cut == Cut::Mainnet {
            out.extend((0..3u8).map(|j| versions::id::crown(chain, &self.state_root, j)));
        }
        for e in self.version.cover.iter().rev() {
            let bits = group_bits(cut, 0).expect("section 0");
            out.push(versions::id::slice(
                chain,
                e.level,
                &e.hash,
                0,
                chunk_of(b, e.m[0], bits),
            ));
            if cut == Cut::Mainnet {
                for (si, t) in SECTIONS.iter().enumerate().skip(1) {
                    let bits = group_bits(cut, *t).expect("mainnet");
                    let parent = k[..*t as usize - 1]
                        .iter()
                        .fold(0u32, |acc, n| (acc << 4) | *n as u32);
                    out.push(versions::id::slice(
                        chain,
                        e.level,
                        &e.hash,
                        *t,
                        chunk_of(parent, e.m[si], bits),
                    ));
                }
            }
        }
        out
    }

    pub fn account(&self, key: &B256, fetch: &mut Fetch) -> Result<Option<Account>> {
        let (chain, s, cut) = (self.chain, self.version.generation_start, self.version.cut);
        let k = nibbles(key);
        let word = u32::from_be_bytes(key[..4].try_into()?);
        let b = match cut {
            Cut::Mainnet => word >> 9,
            Cut::Flat => 0,
        };
        // The wave: base path and bucket, the version's crown, one chunk per section and
        // slice. A caller with a parallel fetch can ask for all of them at once.
        let path = match cut {
            Cut::Mainnet => {
                let p = word >> 12;
                let path = PathRec::decode(&fetch(records::id::path(chain, s, p))?)?;
                ensure!(
                    path.prefix == p,
                    "state1: path record {} for {p}",
                    path.prefix
                );
                Some(path)
            }
            Cut::Flat => None,
        };
        let bucket = Bucket::decode(&fetch(records::id::bucket(chain, s, b))?, cut)?;
        ensure!(
            bucket.prefix == b,
            "state1: bucket record {} for {b}",
            bucket.prefix
        );
        let crown = match cut {
            Cut::Mainnet => (0..3u8)
                .map(|j| {
                    let c =
                        Crown::decode(&fetch(versions::id::crown(chain, &self.state_root, j))?)?;
                    ensure!(c.part == j, "state1: crown part {} for {j}", c.part);
                    Ok(c.refs)
                })
                .collect::<Result<Vec<_>>>()?
                .concat(),
            Cut::Flat => vec![],
        };

        let mut rep = match bucket.body {
            Body::Leaves(a) => Rep::Leaves(a),
            Body::Nodes(tops) => Rep::Nodes(vec![(
                Src::Base,
                tops.into_iter()
                    .map(|n| Ok(Held::Node(n.clone(), all_children(&n)?)))
                    .collect::<Result<_>>()?,
            )]),
        };
        let mut groups = path.as_ref().map(|p| p.groups);
        for e in self.version.cover.iter().rev() {
            self.merge_bucket(e, b, &mut rep, fetch)?;
            if let Some(groups) = &mut groups {
                self.merge_groups(e, &k, groups, fetch)?;
            }
        }

        // The decoders read exactly this many top nodes; checked before they are indexed.
        if let Rep::Nodes(sources) = &rep {
            let n = if cut == Cut::Mainnet { 2 } else { 1 };
            ensure!(
                sources.iter().all(|(_, tops)| tops.len() == n),
                "state1: a split bucket without its {n} top nodes"
            );
        }
        // The root.
        let tops: Vec<B256> = match &rep {
            Rep::Leaves(accounts) => halves(cut, b, accounts)
                .into_iter()
                .map(|(_, half)| rebuilt(half, if cut == Cut::Mainnet { 6 } else { 0 }))
                .collect::<Result<_>>()?,
            Rep::Nodes(sources) => sources[0]
                .1
                .iter()
                .map(|h| match h {
                    Held::Node(n, _) => stored_of((!n.is_empty()).then_some(&n[..])),
                    Held::Leaves(_) => bail!("state1: a top held as leaves"),
                })
                .collect::<Result<_>>()?,
        };
        let rebuilt_root = match cut {
            Cut::Mainnet => upward(
                &crown,
                &k,
                (b & 7) as usize,
                groups.expect("mainnet"),
                [tops[0], tops[1]],
            ),
            Cut::Flat => Ok(root_of(tops[0])),
        };
        check_root(rebuilt_root, self.state_root)?;

        match rep {
            Rep::Leaves(accounts) => {
                let bits = if cut == Cut::Mainnet { 23 } else { 0 };
                lookup(&accounts, key, bits)
            }
            Rep::Nodes(sources) => {
                let (mine, top_path) = match cut {
                    Cut::Mainnet => ((k[5] & 1) as usize, k[..6].to_vec()),
                    Cut::Flat => (0, vec![]),
                };
                let cands: Vec<(Src, Held)> = sources
                    .into_iter()
                    .map(|(src, mut tops)| (src, tops.swap_remove(mine)))
                    .collect();
                let Held::Node(node, _) = &cands[0].1 else {
                    bail!("state1: a top held as leaves")
                };
                if node.is_empty() {
                    return Ok(None);
                }
                self.walk(&k, &top_path, cands, fetch)
            }
        }
    }

    /// Applies slice `e`'s entry for bucket `b`, if it has one.
    fn merge_bucket(&self, e: &CoverEntry, b: u32, rep: &mut Rep, fetch: &mut Fetch) -> Result<()> {
        let cut = self.version.cut;
        let bits = group_bits(cut, 0).expect("section 0");
        let i = chunk_of(b, e.m[0], bits);
        let Chunk::Buckets(groups) =
            versions::read_chunk(fetch, self.chain, e.level, &e.hash, cut, 0, i, e.m[0], b)?
        else {
            bail!("state1: section 0 without buckets")
        };
        let Some(g) = groups.into_iter().find(|g| g.prefix == b) else {
            return Ok(());
        };
        let src = Src::Slice(e.level, e.hash, i);
        match g.entry {
            BucketEntry::Diff(changes) => {
                let Rep::Leaves(accounts) = rep else {
                    bail!("state1: a bucket diff over a bucket below the cut")
                };
                let mut m: BTreeMap<B256, Account> = std::mem::take(accounts).into_iter().collect();
                for (key, a) in changes {
                    match a {
                        Some(a) => {
                            m.insert(key, a);
                        }
                        None => ensure!(
                            m.remove(&key).is_some(),
                            "state1: a slice removes account {key}, which is not there"
                        ),
                    }
                }
                *accounts = m.into_iter().collect();
            }
            BucketEntry::Complete(accounts) => *rep = Rep::Leaves(accounts),
            BucketEntry::Nodes(tops) => {
                let held = tops
                    .into_iter()
                    .map(|(n, mask)| Held::Node(n, mask))
                    .collect();
                match rep {
                    Rep::Nodes(sources) => sources.insert(0, (src, held)),
                    Rep::Leaves(_) => *rep = Rep::Nodes(vec![(src, held)]),
                }
            }
        }
        Ok(())
    }

    /// Applies slice `e`'s changed children on the key's path to the path's four groups.
    fn merge_groups(
        &self,
        e: &CoverEntry,
        k: &[u8; 64],
        groups: &mut [[B256; 16]; 4],
        fetch: &mut Fetch,
    ) -> Result<()> {
        let cut = self.version.cut;
        for (si, t) in SECTIONS.iter().enumerate().skip(1) {
            let bits = group_bits(cut, *t).expect("mainnet");
            // The parent's position: the key's first t − 1 nibbles.
            let parent = k[..*t as usize - 1]
                .iter()
                .fold(0u32, |acc, n| (acc << 4) | *n as u32);
            let i = chunk_of(parent, e.m[si], bits);
            let Chunk::Hashes(gs) = versions::read_chunk(
                fetch, self.chain, e.level, &e.hash, cut, *t, i, e.m[si], parent,
            )?
            else {
                bail!("state1: section {t} without hashes")
            };
            if let Some(g) = gs.into_iter().find(|g| g.parent == parent) {
                for (n, h) in g.children {
                    // The section and the nibble are the record's: checked here too.
                    *groups
                        .get_mut((*t as usize).wrapping_sub(3))
                        .and_then(|g| g.get_mut(n as usize))
                        .ok_or_else(|| {
                            anyhow!("state1: a hash group outside the bucket's path")
                        })? = h;
                }
            }
        }
        Ok(())
    }

    /// The record at `path` as `src` holds it.
    fn record(&self, src: &Src, path: &[u8], fetch: &mut Fetch) -> Result<Held> {
        match src {
            Src::Base => {
                let rec = NodeRec::decode(&fetch(records::id::node(
                    self.chain,
                    self.version.generation_start,
                    path,
                )?)?)?;
                ensure!(rec.path == path, "state1: node record for another path");
                Ok(match rec.body {
                    Body::Leaves(a) => Held::Leaves(a),
                    Body::Nodes(mut n) => {
                        ensure!(n.len() == 1, "state1: node record of {} nodes", n.len());
                        let node = n.pop().expect("one");
                        let mask = all_children(&node)?;
                        Held::Node(node, mask)
                    }
                })
            }
            Src::Slice(level, h, i) => {
                let rec = SliceNode::decode(&fetch(versions::id::slice_node(
                    self.chain, *level, h, *i, path,
                )?)?)?;
                ensure!(
                    rec.path == path,
                    "state1: slice node record for another path"
                );
                Ok(match rec.body {
                    SliceNodeBody::Leaves(a) => Held::Leaves(a),
                    SliceNodeBody::Node(n, mask) => Held::Node(n, mask),
                })
            }
        }
    }

    /// Walks `k`'s path below the cut from the bucket's top node at `top`. `cands` are the
    /// sources of the top nodes, newest first, each with its top node on `k`'s path: the
    /// first is the node at the version, proved by the root check. At each node the child
    /// on `k`'s path is taken from the newest source that holds a record of it, which must
    /// be the node its parent names. Older sources are asked only when the newer ones do
    /// not hold the child.
    fn walk(
        &self,
        k: &[u8; 64],
        top: &[u8],
        cands: Vec<(Src, Held)>,
        fetch: &mut Fetch,
    ) -> Result<Option<Account>> {
        let mut held: HashMap<(usize, Vec<u8>), Held> = HashMap::new();
        for (i, (_, h)) in cands.iter().enumerate() {
            held.insert((i, top.to_vec()), h.clone());
        }
        let mut path = top.to_vec();
        let mut below_extension = false;
        // The node at `path` at the version: the newest record of it.
        let mut truth = cands[0].1.clone();
        loop {
            let d = path.len();
            let Held::Node(node, _) = &truth else {
                bail!("state1: walked into leaves")
            };
            let node = Node::decode(node)?;
            ensure!(
                !below_extension || matches!(node, Node::Branch { .. }),
                "state1: an extension to a node that is not a branch"
            );
            let (child, expect, ext) = match node {
                Node::Leaf { path: rest, value } => {
                    ensure!(
                        rest.len() == 64 - d,
                        "state1: leaf path of {} nibbles at depth {d}",
                        rest.len()
                    );
                    return if k[d..] == rest[..] {
                        Ok(Some(Account::from_full(&value)?))
                    } else {
                        Ok(None)
                    };
                }
                Node::Extension { path: e, child } => {
                    ensure!(
                        d + e.len() < 64,
                        "state1: extension past the key at depth {d}"
                    );
                    if k[d..d + e.len()] != e[..] {
                        return Ok(None);
                    }
                    (k[..d + e.len()].to_vec(), child, true)
                }
                Node::Branch { children } => {
                    ensure!(d < 64, "state1: branch below a full key");
                    match &children[k[d] as usize] {
                        NodeRef::Empty => return Ok(None),
                        c => (k[..d + 1].to_vec(), c.clone(), false),
                    }
                }
            };
            let NodeRef::Hash(expect) = expect else {
                bail!("state1: an embedded reference")
            };
            let mut found = None;
            for i in 0..cands.len() {
                if let Some(h) = self.holds(&cands, i, top, &child, &mut held, fetch)? {
                    found = Some(h);
                    break;
                }
            }
            let Some(newest) = found else {
                bail!("state1: no record holds the node at {child:?}")
            };
            match newest {
                Held::Leaves(accounts) => {
                    ensure!(!accounts.is_empty(), "state1: node record with no account");
                    ensure!(
                        !ext || nibbles(&accounts[0].0)[child.len()]
                            != nibbles(&accounts[accounts.len() - 1].0)[child.len()],
                        "state1: an extension to a node that is not a branch"
                    );
                    ensure!(
                        rebuilt(&accounts, child.len())? == expect,
                        "state1: node record's accounts do not rebuild the node its parent names"
                    );
                    return lookup(&accounts, &pack(k), 4 * child.len());
                }
                Held::Node(n, mask) => {
                    ensure!(
                        keccak256(&n) == expect,
                        "state1: node record is not the node its parent names"
                    );
                    truth = Held::Node(n, mask);
                    path = child;
                    below_extension = ext;
                }
            }
        }
    }

    /// The record source `i` of `cands` holds at `target`, a path on the walked key's path
    /// below `top`, or `None` if it holds none: followed from its own top node down its own
    /// records, as far as its masks name them. Records fetched are kept in `held`, by source and path.
    fn holds(
        &self,
        cands: &[(Src, Held)],
        i: usize,
        top: &[u8],
        target: &[u8],
        held: &mut HashMap<(usize, Vec<u8>), Held>,
        fetch: &mut Fetch,
    ) -> Result<Option<Held>> {
        let mut path = top.to_vec();
        loop {
            let Some(h) = held.get(&(i, path.clone())) else {
                return Ok(None);
            };
            if path == target {
                return Ok(Some(h.clone()));
            }
            let Held::Node(n, mask) = h else {
                return Ok(None);
            };
            let mask = *mask;
            if n.is_empty() || mask == 0 {
                return Ok(None);
            }
            let Some(bit) = step_toward(n, &target[path.len()..])? else {
                return Ok(None);
            };
            if mask & (1 << bit.0) == 0 {
                return Ok(None);
            }
            let child = [&path[..], &bit.1[..]].concat();
            if child.len() > target.len() {
                return Ok(None);
            }
            // Every step goes down: an extension with an empty path, which the decoder
            // refuses, would keep this loop at one node for good.
            ensure!(
                child.len() > path.len(),
                "state1: a node that does not go down"
            );
            if let std::collections::hash_map::Entry::Vacant(e) = held.entry((i, child.clone())) {
                e.insert(self.record(&cands[i].0, &child, fetch)?);
            }
            path = child;
        }
    }
}

/// The step from node `n` toward the nibbles `rest` (its child's mask bit, and the nibbles
/// to it), if `n` has a child on that way.
fn step_toward(n: &[u8], rest: &[u8]) -> Result<Option<(u8, Vec<u8>)>> {
    Ok(match Node::decode(n)? {
        Node::Leaf { .. } => None,
        Node::Extension { path, .. } => rest.starts_with(&path).then_some((0, path)),
        Node::Branch { children } => match rest.first() {
            Some(&c) if children[c as usize] != NodeRef::Empty => Some((c, vec![c])),
            _ => None,
        },
    })
}
