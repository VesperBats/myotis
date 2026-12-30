//! Reading a contract's storage slot and its code from a state1 base (docs/state1-storage.md,
//! *Reading*), without I/O, as [`super::read`] reads an account: the caller fetches each
//! record by its identifier, checks the SOC against the dataset's owner, and hands over the
//! payload.
//!
//! Both start from an account the caller has proven at the base's block
//! ([`Base::account`]): a slot is proven against its `storageRoot`, code against its
//! `codeHash`. Only the base is read (kinds 38 to 42), so a slot is the value at the base's
//! block; [`super::svread`] reads one at a version.
//!
//! - **A slot**: the companion of the account's bucket (split companions followed down the
//!   account key) lists the contract. A small contract's slots are all there, and rebuild
//!   its storage root ([`WholeStorage`]). A large one's trie is cut at `b` bits: the path
//!   record of the slot key's first `D - 1` nibbles and the bucket record of its first `b`
//!   bits rebuild the root, then a walk below a split bucket goes through node records,
//!   each checked against the reference its parent holds.
//! - **Code**: the code record of the code hash, inline or the addresses of its data
//!   chunks; [`Code`] says which, and the caller checks the chunks' data with
//!   [`check_code_chunks`].

use super::account::{Account, EMPTY_ROOT};
use super::build::group_ref;
use super::read::{Base, Fetch};
use super::records::Cut;
use super::sproof::{WholeStorage, check_code, code_needed, has_storage, slot_key, slot_value};
use super::storage::{
    CODE_CHUNK, CodeRec, Companion, Contract, Place, SBody, Slot, StorageBucket, StorageNode,
    StoragePath, code_chunks, id, key_prefix, top_depth,
};
use super::trie::{Node, NodeRef, nibbles, subtree_rlp};
use crate::alloy_primitives::{B256, U256, keccak256};
use anyhow::{Context, Result, bail, ensure};

/// A large contract's records do not fit together: its bucket or path record fails a check
/// at the bits the companion gives, or the two do not rebuild its storage root. The
/// companion is hashed into nothing, so any of the three may be wrong, and nothing says
/// which. `rebuilt` is the root they rebuild, `None` when a check fails before one is (a
/// record that does not hold at the companion's bits, or no trie at all).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageMismatch {
    pub rebuilt: Option<B256>,
    pub storage_root: B256,
}

impl std::fmt::Display for StorageMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.rebuilt {
            Some(r) => write!(
                f,
                "state1: the storage records rebuild root {r}, not the storage root {}",
                self.storage_root
            ),
            None => write!(
                f,
                "state1: the companion, bucket and path records of storage root {} do not fit \
                 together",
                self.storage_root
            ),
        }
    }
}

impl std::error::Error for StorageMismatch {}

/// An account's code, from its code record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Code {
    /// The account has no code (the empty code hash): no record was fetched.
    Empty,
    /// The code, checked against the code hash.
    Inline(Vec<u8>),
    /// The code, `length` bytes, is in these content-addressed Swarm chunks, 4,096 bytes
    /// each but the last: the caller fetches them and checks their data with
    /// [`check_code_chunks`].
    Chunks { length: u32, chunks: Vec<B256> },
}

/// Checks the data of a code's chunks, in the record's order, against their addresses, the
/// record's length (every chunk but the last of 4,096 bytes, the last of the rest) and the
/// account's code hash. Returns the code.
pub fn check_code_chunks(
    code_hash: B256,
    length: u32,
    chunks: &[B256],
    data: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let length = length as usize;
    ensure!(
        data.len() == code_chunks(length) && chunks.len() == data.len(),
        "code: {} chunks for {length} bytes",
        data.len()
    );
    for (i, (d, address)) in data.iter().zip(chunks).enumerate() {
        let want = if i + 1 == data.len() {
            length - CODE_CHUNK * i
        } else {
            CODE_CHUNK
        };
        ensure!(
            d.len() == want,
            "code: chunk {i} of {} bytes, expected {want}",
            d.len()
        );
        ensure!(
            crate::bmt::cac_address(d.len() as u64, d) == *address,
            "code: chunk {i} is not the chunk {address}"
        );
    }
    let code = data.concat();
    check_code(code_hash, &code)?;
    Ok(code)
}

/// The reference a storage-trie node at depth 1 to 7 is held by: its hash. Such a node is
/// never shorter than 32 bytes (a leaf's path alone takes 29), so a shorter one is refused.
pub(super) fn hashed(rlp: Option<&[u8]>) -> Result<B256> {
    match rlp {
        None => Ok(B256::ZERO),
        Some(rlp) => {
            ensure!(
                rlp.len() >= 32,
                "state1: a storage node of {} bytes above the cut",
                rlp.len()
            );
            Ok(keccak256(rlp))
        }
    }
}

pub(super) fn leaves(slots: &[Slot]) -> Result<Vec<(B256, Vec<u8>)>> {
    slots
        .iter()
        .map(|(k, v)| {
            super::sproof::slot_leaf(*v)
                .map(|l| (*k, l))
                .ok_or_else(|| anyhow::anyhow!("state1: slot {k} holding zero"))
        })
        .collect()
}

/// The value of slot `key` in a record that covers the slots with `key`'s first `bits` bits:
/// 0 when it holds none, a refusal when it holds one outside that range (`read::lookup`).
pub(super) fn lookup(slots: &[Slot], key: &B256, bits: usize) -> Result<U256> {
    Ok(super::read::lookup(slots, key, bits)?.unwrap_or_default())
}

/// The entry of the contract `key` in the companions of the base at block `s`: `None` when
/// none lists it.
pub(super) fn companion_entry(
    chain: u64,
    s: u64,
    cut: Cut,
    key: &B256,
    fetch: &mut Fetch,
) -> Result<Option<Contract>> {
    let k = nibbles(key);
    let prefix = match cut {
        Cut::Mainnet => key_prefix(key, 23)?,
        Cut::Flat => 0,
    };
    let mut companion = Companion::decode(
        &fetch(id::companion(chain, s, prefix))?,
        Place::Bucket { cut, prefix },
    )?;
    let mut at = Below::bucket(cut);
    loop {
        let mask = match companion {
            Companion::List(contracts) => {
                return Ok(contracts
                    .binary_search_by(|(a, _)| a.cmp(key))
                    .ok()
                    .and_then(|i| contracts.into_iter().nth(i))
                    .map(|(_, c)| c));
            }
            Companion::Split(mask) => mask,
        };
        let Some(depth) = at.next(&k, mask) else {
            return Ok(None);
        };
        let path = &k[..depth];
        companion = Companion::decode(
            &fetch(id::companion_at(chain, s, prefix, path)?)?,
            Place::Below { cut, prefix, path },
        )?;
    }
}

/// The way down the account key below a split companion or section-7 group. The children of
/// the bucket's own record are its two 6-nibble paths in the mainnet cut (mask bits 0 and 1
/// for sixth nibbles 2t and 2t + 1), the 16 first nibbles in the flat cut; below them, the
/// next nibble. `Place` checks each mask.
pub(super) struct Below {
    cut: Cut,
    /// The depth of the next child.
    depth: usize,
    at_bucket: bool,
}

impl Below {
    pub(super) fn bucket(cut: Cut) -> Self {
        Self {
            cut,
            depth: match cut {
                Cut::Mainnet => 6,
                Cut::Flat => 1,
            },
            at_bucket: true,
        }
    }

    /// The depth of the child on the key's way, if the split's mask names it.
    pub(super) fn next(&mut self, k: &[u8; 64], mask: u16) -> Option<usize> {
        let depth = self.depth;
        // A key has 64 nibbles: a split served past them names no child.
        if depth == 0 || depth > k.len() {
            return None;
        }
        let child = if self.at_bucket && self.cut == Cut::Mainnet {
            k[5] & 1
        } else {
            k[depth - 1]
        };
        self.depth += 1;
        self.at_bucket = false;
        (mask & (1 << child) != 0).then_some(depth)
    }
}

/// The references of a storage bucket's `n` top nodes at depth `d`, the first at nibble
/// `first` of its parent.
pub(super) fn top_refs(body: &SBody, d: usize, first: usize, n: usize) -> Result<Vec<B256>> {
    let mut tops = vec![B256::ZERO; n];
    match body {
        SBody::Slots(slots) => {
            let entries = leaves(slots)?;
            let mut start = 0;
            for (i, top) in tops.iter_mut().enumerate() {
                let nib = (first + i) as u8;
                let end = start
                    + entries[start..]
                        .iter()
                        .take_while(|(key, _)| nibbles(key)[d - 1] == nib)
                        .count();
                *top = hashed(subtree_rlp(&entries[start..end], d)?.as_deref())?;
                start = end;
            }
            ensure!(start == entries.len(), "state1: slots outside their bucket");
        }
        SBody::Nodes(nodes) => {
            ensure!(
                nodes.len() == n,
                "state1: a split storage bucket of {} nodes",
                nodes.len()
            );
            for (top, node) in tops.iter_mut().zip(nodes) {
                *top = hashed((!node.is_empty()).then_some(&node[..]))?;
            }
        }
    }
    Ok(tops)
}

/// Checks that the bucket's top references `tops` (from nibble `first` on) and the groups
/// of the branch nodes at depths 0 to `D - 1` on the key's path `k` rebuild `storage_root`.
/// A failure cannot say which record is wrong ([`StorageMismatch`]).
pub(super) fn check_large_root(
    mut groups: Vec<[B256; 16]>,
    tops: &[B256],
    first: usize,
    k: &[u8; 64],
    storage_root: B256,
) -> Result<()> {
    let d = groups.len();
    // The groups are the path record's and the tops the bucket's: their sizes are checked
    // here, not only where they were decoded.
    ensure!(d > 0, "state1: a large contract's path without a group");
    ensure!(
        first.checked_add(tops.len()).is_some_and(|end| end <= 16),
        "state1: a bucket's top nodes past nibble 15"
    );
    groups[d - 1][first..first + tops.len()].copy_from_slice(tops);
    let rebuilt = (|| -> Result<B256> {
        for l in (0..d - 1).rev() {
            groups[l][k[l] as usize] = group_ref(&groups[l + 1])?;
        }
        Ok(match group_ref(&groups[0])? {
            h if h == B256::ZERO => EMPTY_ROOT,
            h => h,
        })
    })();
    match rebuilt {
        Ok(r) if r == storage_root => Ok(()),
        Ok(r) => Err(StorageMismatch {
            rebuilt: Some(r),
            storage_root,
        }
        .into()),
        Err(e) => Err(e.context(StorageMismatch {
            rebuilt: None,
            storage_root,
        })),
    }
}

/// The code of `account` on chain `chain`, proven against its code hash when it is inline.
/// Its record is found by that hash alone, so the block the account was proven at does not
/// matter.
pub fn code(chain: u64, account: &Account, fetch: &mut Fetch) -> Result<Code> {
    let Some(code_hash) = code_needed(account) else {
        return Ok(Code::Empty);
    };
    match CodeRec::decode(&fetch(id::code(chain, &code_hash))?)? {
        CodeRec::Inline(code) => {
            check_code(code_hash, &code)?;
            Ok(Code::Inline(code))
        }
        CodeRec::Chunks { length, chunks } => Ok(Code::Chunks { length, chunks }),
    }
}

impl Base {
    /// The value of `slot` (zero when it holds none) of the account whose key (the
    /// keccak256 of the address) is `key`, proven against `account.storage_root`.
    /// `account` must be the one [`Base::account`] proved for `key` at this base's block.
    pub fn slot(
        &self,
        key: &B256,
        account: &Account,
        slot: &B256,
        fetch: &mut Fetch,
    ) -> Result<U256> {
        if !has_storage(account) {
            return Ok(U256::ZERO);
        }
        match self.contract(key, fetch)? {
            Contract::Small(slots) => {
                // A companion that lies about this contract is refused: it is the only
                // record, and the account is proven.
                WholeStorage::prove(account.storage_root, slots)
                    .map(|all| all.get(slot))
                    .map_err(|e| e.context(format!("state1: the companion's slots of {key}")))
            }
            Contract::Large(b) => self.large(key, account.storage_root, slot, b, fetch),
        }
    }

    /// The code of `account`, proven against its code hash when it is inline.
    pub fn code(&self, account: &Account, fetch: &mut Fetch) -> Result<Code> {
        code(self.chain, account, fetch)
    }

    /// The companion's entry of the contract `key`, which has storage.
    fn contract(&self, key: &B256, fetch: &mut Fetch) -> Result<Contract> {
        companion_entry(self.chain, self.origin.block, self.cut, key, fetch)?.ok_or_else(|| {
            anyhow::anyhow!(
                "state1: the companion does not list contract {key}, whose storage root is not \
                 empty"
            )
        })
    }

    /// A slot of a large contract, cut at `b` bits.
    fn large(
        &self,
        account: &B256,
        storage_root: B256,
        slot: &B256,
        b: u8,
        fetch: &mut Fetch,
    ) -> Result<U256> {
        let (chain, s) = (self.chain, self.origin.block);
        let sk = slot_key(slot);
        let k = nibbles(&sk);
        let d = top_depth(b);
        let q = key_prefix(&sk, b as u32)?;
        // The companion gives `b` and is hashed into nothing, so a bucket or path record
        // that fails at that `b` may be honest under a wrong companion: from here on, a
        // failed check of either ends the step ([`StorageMismatch`]) rather than refuse a
        // record that would only be asked for again. Only a record fetched by its hash
        // (a node below the cut) is still refused alone.
        let joint = |e: anyhow::Error| {
            e.context(StorageMismatch {
                rebuilt: None,
                storage_root,
            })
        };
        let rec = fetch(id::bucket(chain, s, account, q))?;
        let bucket = StorageBucket::decode(&rec, b).map_err(joint)?;
        ensure!(
            bucket.prefix == q,
            "state1: storage bucket record {} for {q}",
            bucket.prefix
        );
        if d == 0 {
            // One bucket: its top node is the root.
            return match bucket.body {
                SBody::Slots(slots) => {
                    let all = WholeStorage::prove(storage_root, slots).map_err(|e| {
                        joint(e.context(format!("state1: the storage bucket of {account}")))
                    })?;
                    Ok(all.get(slot))
                }
                SBody::Nodes(nodes) => {
                    let [root] = &nodes[..] else {
                        bail!("state1: a whole-trie bucket of {} nodes", nodes.len())
                    };
                    if keccak256(root) != storage_root {
                        return Err(joint(anyhow::anyhow!(
                            "state1: the storage bucket of {account} is not the root {storage_root}"
                        )));
                    }
                    self.storage_walk(account, &k, &[], root, fetch, false)
                }
            };
        }
        // Its top nodes at depth D: nibble D - 1 from `first` on, before the path record is
        // fetched.
        let spread = 4 * d - b as usize;
        let first = ((q << spread) & 0xf) as usize;
        let n = 1usize << spread;
        let tops = top_refs(&bucket.body, d, first, n).map_err(joint)?;
        let qp = key_prefix(&sk, 4 * (d as u32 - 1))?;
        let path =
            StoragePath::decode(&fetch(id::path(chain, s, account, qp))?, d).map_err(joint)?;
        ensure!(
            path.prefix == qp,
            "state1: storage path record {} for {qp}",
            path.prefix
        );

        // Path and bucket together: a failure here cannot say which record is wrong.
        check_large_root(path.groups, &tops, first, &k, storage_root)?;
        match bucket.body {
            SBody::Slots(slots) => lookup(&slots, &sk, b as usize),
            SBody::Nodes(nodes) => {
                let node = &nodes[k[d - 1] as usize - first];
                if node.is_empty() {
                    Ok(U256::ZERO)
                } else {
                    self.storage_walk(account, &k, &k[..d], node, fetch, false)
                }
            }
        }
    }

    /// Walks the slot key `k` below a split from the node at `path`, whose RLP is `node`
    /// (already checked against its parent's reference), through node records and
    /// embedded nodes.
    fn storage_walk(
        &self,
        account: &B256,
        k: &[u8; 64],
        path: &[u8],
        node: &[u8],
        fetch: &mut Fetch,
        below_extension: bool,
    ) -> Result<U256> {
        let d = path.len();
        let node = Node::decode(node)?;
        ensure!(
            !below_extension || matches!(node, Node::Branch { .. }),
            "state1: an extension to a storage node that is not a branch"
        );
        let (child, at, below_extension) = match node {
            Node::Leaf { path: rest, value } => {
                ensure!(
                    rest.len() == 64 - d,
                    "state1: storage leaf path of {} nibbles at depth {d}",
                    rest.len()
                );
                return if k[d..] == rest[..] {
                    slot_value(&value)
                } else {
                    Ok(U256::ZERO)
                };
            }
            Node::Extension { path: ext, child } => {
                ensure!(
                    d + ext.len() < 64,
                    "state1: storage extension past the key at depth {d}"
                );
                if k[d..d + ext.len()] != ext[..] {
                    return Ok(U256::ZERO);
                }
                (child, d + ext.len(), true)
            }
            Node::Branch { children } => {
                ensure!(d < 64, "state1: storage branch below a full key");
                (children[k[d] as usize].clone(), d + 1, false)
            }
        };
        match child {
            NodeRef::Empty => Ok(U256::ZERO),
            // An embedded node is in its parent: no record.
            NodeRef::Inline(n) => {
                self.storage_walk(account, k, &k[..at], &n, fetch, below_extension)
            }
            NodeRef::Hash(h) => {
                self.storage_record(account, k, &k[..at], h, fetch, below_extension)
            }
        }
    }

    /// The storage node record at `path`, which its parent names by the hash `expect`.
    fn storage_record(
        &self,
        account: &B256,
        k: &[u8; 64],
        path: &[u8],
        expect: B256,
        fetch: &mut Fetch,
        below_extension: bool,
    ) -> Result<U256> {
        let rec = StorageNode::decode(&fetch(id::node(
            self.chain,
            self.origin.block,
            account,
            path,
        )?)?)?;
        ensure!(
            rec.path == path,
            "state1: storage node record for another path"
        );
        match rec.body {
            SBody::Slots(slots) => {
                ensure!(
                    !slots.is_empty(),
                    "state1: a storage node record without a slot"
                );
                // Below an extension the node is a branch: the keys part at the path.
                ensure!(
                    !below_extension
                        || nibbles(&slots[0].0)[path.len()]
                            != nibbles(&slots[slots.len() - 1].0)[path.len()],
                    "state1: an extension to a storage node that is not a branch"
                );
                let node = subtree_rlp(&leaves(&slots)?, path.len())?;
                let node = node.context("state1: a storage node record's slots build no node")?;
                ensure!(
                    node.len() >= 32 && keccak256(&node) == expect,
                    "state1: storage node record's slots do not rebuild the node its parent \
                     names"
                );
                lookup(&slots, &super::read::pack(k), 4 * path.len())
            }
            SBody::Nodes(nodes) => {
                let [node] = &nodes[..] else {
                    bail!("state1: storage node record of {} nodes", nodes.len())
                };
                ensure!(
                    node.len() >= 32 && keccak256(node) == expect,
                    "state1: storage node record is not the node its parent names"
                );
                self.storage_walk(account, k, path, node, fetch, below_extension)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state1::account::EMPTY_CODE;
    use crate::state1::records::Origin;
    use crate::state1::step::{CodeRead, Need, SlotRead, read_over};
    use crate::state1::trie::{Node, root_hash};
    use std::collections::HashMap;

    #[test]
    fn a_large_root_check_refuses_sizes_it_cannot_index() {
        let k = [0u8; 64];
        // No group at all (a path record of depth 0 handed on by a new caller).
        assert!(check_large_root(vec![], &[B256::ZERO], 0, &k, B256::ZERO).is_err());
        // Top nodes that run past nibble 15.
        let tops = [B256::ZERO; 4];
        assert!(check_large_root(vec![[B256::ZERO; 16]], &tops, 13, &k, B256::ZERO).is_err());
        assert!(
            check_large_root(vec![[B256::ZERO; 16]], &tops, usize::MAX, &k, B256::ZERO).is_err()
        );
    }

    const CHAIN: u64 = 1;
    const S: u64 = 26_573_507;

    type Records = HashMap<B256, Vec<u8>>;

    fn base(cut: Cut) -> Base {
        Base {
            chain: CHAIN,
            origin: Origin {
                block: S,
                block_hash: B256::repeat_byte(0xbb),
            },
            cut,
            crown: vec![],
        }
    }

    fn slot(i: u64) -> B256 {
        B256::from(U256::from(i))
    }

    /// Slots 0 to n-1, slot i holding i + 1 (or a 32-byte value), by key.
    fn slots(n: u64, wide: bool) -> Vec<Slot> {
        let mut out: Vec<Slot> = (0..n)
            .map(|i| {
                let v = if wide {
                    U256::MAX - U256::from(i)
                } else {
                    U256::from(i + 1)
                };
                (slot_key(&slot(i)), v)
            })
            .collect();
        out.sort();
        out
    }

    fn root_of(slots: &[Slot]) -> B256 {
        root_hash(subtree_rlp(&leaves(slots).unwrap(), 0).unwrap().as_deref())
    }

    fn contract(slots: &[Slot]) -> Account {
        Account {
            nonce: 1,
            balance: U256::ZERO,
            storage_root: root_of(slots),
            code_hash: B256::repeat_byte(0xcc),
        }
    }

    fn under(slots: &[Slot], path: &[u8]) -> Vec<Slot> {
        slots
            .iter()
            .filter(|(k, _)| nibbles(k).starts_with(path))
            .cloned()
            .collect()
    }

    /// The node record at `path` (whose node holds `slots`) and those below it: form 0
    /// when it holds at most `max` slots, else form 1 with a record at each hashed child.
    fn node_records(a: &B256, slots: &[Slot], path: &[u8], max: usize, out: &mut Records) {
        let id = id::node(CHAIN, S, a, path).unwrap();
        if slots.len() <= max {
            let rec = StorageNode {
                path: path.to_vec(),
                body: SBody::Slots(slots.to_vec()),
            };
            out.insert(id, rec.encode().unwrap());
            return;
        }
        let node = subtree_rlp(&leaves(slots).unwrap(), path.len())
            .unwrap()
            .unwrap();
        out.insert(
            id,
            StorageNode {
                path: path.to_vec(),
                body: SBody::Nodes(vec![node.clone()]),
            }
            .encode()
            .unwrap(),
        );
        hashed_children(a, slots, path, &node, max, out);
    }

    /// Node records for every child of `node` (at `path`) referenced by hash.
    fn hashed_children(
        a: &B256,
        slots: &[Slot],
        path: &[u8],
        node: &[u8],
        max: usize,
        out: &mut Records,
    ) {
        match Node::decode(node).unwrap() {
            Node::Leaf { .. } => {}
            Node::Extension { path: ext, child } => {
                let p = [path, &ext[..]].concat();
                if let NodeRef::Hash(_) = child {
                    node_records(a, slots, &p, max, out);
                }
            }
            Node::Branch { children } => {
                for (n, c) in children.iter().enumerate() {
                    if let NodeRef::Hash(_) = c {
                        let p = [path, &[n as u8][..]].concat();
                        node_records(a, &under(slots, &p), &p, max, out);
                    }
                }
            }
        }
    }

    /// A large contract's records, cut at `b` bits: every bucket and path record; a bucket
    /// of more than `max` slots split, with node records below.
    fn large(a: &B256, slots: &[Slot], b: u8, max: usize, out: &mut Records) {
        let d = top_depth(b);
        let entries = leaves(slots).unwrap();
        let path_of = |q: u64, nibs: usize| -> Vec<u8> {
            (0..nibs)
                .map(|i| ((q >> (4 * (nibs - 1 - i))) & 0xf) as u8)
                .collect()
        };
        for q in 0..1u64 << b {
            let mine: Vec<Slot> = slots
                .iter()
                .filter(|(k, _)| key_prefix(k, b as u32).unwrap() as u64 == q)
                .cloned()
                .collect();
            let body = if mine.len() <= max {
                SBody::Slots(mine.clone())
            } else if d == 0 {
                let root = subtree_rlp(&entries, 0).unwrap().unwrap();
                hashed_children(a, &mine, &[], &root, max, out);
                SBody::Nodes(vec![root])
            } else {
                // The top nodes at depth D: nibble D - 1 spread over 2^(4D - b) values.
                let spread = 4 * d - b as usize;
                let top = path_of(q << spread, d);
                let mut nodes = Vec::new();
                for i in 0..1usize << spread {
                    let mut p = top.clone();
                    p[d - 1] += i as u8;
                    let below = under(&mine, &p);
                    let node = subtree_rlp(&leaves(&below).unwrap(), d).unwrap();
                    if let Some(n) = &node {
                        hashed_children(a, &below, &p, n, max, out);
                    }
                    nodes.push(node.unwrap_or_default());
                }
                SBody::Nodes(nodes)
            };
            let rec = StorageBucket {
                prefix: q as u32,
                body,
            };
            out.insert(id::bucket(CHAIN, S, a, q as u32), rec.encode(b).unwrap());
        }
        if d == 0 {
            return;
        }
        for qp in 0..1u64 << (4 * (d - 1)) {
            let p = path_of(qp, d - 1);
            let groups = (0..d)
                .map(|l| {
                    std::array::from_fn(|n| {
                        let child = [&p[..l], &[n as u8][..]].concat();
                        let below: Vec<_> = entries
                            .iter()
                            .filter(|(k, _)| nibbles(k).starts_with(&child))
                            .cloned()
                            .collect();
                        hashed(subtree_rlp(&below, l + 1).unwrap().as_deref()).unwrap()
                    })
                })
                .collect();
            let rec = StoragePath {
                prefix: qp as u32,
                groups,
            };
            out.insert(id::path(CHAIN, S, a, qp as u32), rec.encode(b).unwrap());
        }
    }

    fn fetcher(records: &Records) -> impl FnMut(B256) -> Result<Vec<u8>> + '_ {
        |id| {
            records
                .get(&id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no record {id}"))
        }
    }

    /// The slot read directly and as steps: the same answer, or both refuse.
    fn read(
        base: &Base,
        key: &B256,
        account: &Account,
        s: &B256,
        records: &Records,
    ) -> Result<U256> {
        let direct = base.slot(key, account, s, &mut fetcher(records));
        let mut step = SlotRead::new(base.clone(), *key, account.clone(), *s);
        let stepped = loop {
            match step.next() {
                Ok(Need::Done(v)) => break Ok(v),
                Ok(Need::Record(id)) => match records.get(&id) {
                    Some(p) => {
                        if let Err(e) = step.feed(id, p.clone()) {
                            break Err(e);
                        }
                    }
                    None => break Err(anyhow::anyhow!("no record {id}")),
                },
                Err(e) => break Err(e),
            }
        };
        assert_eq!(
            stepped.as_ref().ok(),
            direct.as_ref().ok(),
            "the step and the read disagree on slot {s}"
        );
        direct
    }

    #[test]
    fn a_small_contract_reads_from_its_companion() {
        let base = base(Cut::Flat);
        let small = slots(12, false);
        let a = keccak256(b"small");
        let other = keccak256(b"other");
        let (a, other) = if a < other { (a, other) } else { (other, a) };
        let account = contract(&small);
        let flat = Place::Bucket {
            cut: Cut::Flat,
            prefix: 0,
        };
        let mut records = Records::new();
        let companion = |list: Vec<(B256, Contract)>| Companion::List(list).encode(flat).unwrap();
        records.insert(
            id::companion(CHAIN, S, 0),
            companion(vec![
                (a, Contract::Small(small.clone())),
                (other, Contract::Large(4)),
            ]),
        );
        for i in 0..12 {
            assert_eq!(
                read(&base, &a, &account, &slot(i), &records).unwrap(),
                U256::from(i + 1)
            );
        }
        assert_eq!(
            read(&base, &a, &account, &slot(12), &records).unwrap(),
            U256::ZERO
        );
        // An account with no storage needs no record at all.
        let none = Account {
            storage_root: EMPTY_ROOT,
            ..account.clone()
        };
        assert_eq!(
            base.slot(&a, &none, &slot(0), &mut |_| anyhow::bail!("no fetch"))
                .unwrap(),
            U256::ZERO
        );
        // A companion that changes a value, leaves a slot out, or leaves the contract out.
        let mut changed = small.clone();
        changed[3].1 += U256::from(1u64);
        for list in [
            vec![(a, Contract::Small(changed))],
            vec![(a, Contract::Small(small[1..].to_vec()))],
            vec![(other, Contract::Large(4))],
        ] {
            records.insert(id::companion(CHAIN, S, 0), companion(list));
            assert!(read(&base, &a, &account, &slot(0), &records).is_err());
        }
    }

    #[test]
    fn a_split_mainnet_companion_is_followed_down_the_account_key() {
        let base = base(Cut::Mainnet);
        let prefix: u32 = 0x12345;
        let bucket_key = {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&(prefix << 9).to_be_bytes());
            B256::from(k)
        };
        let keys = crate::state1::testkit::keys_under(&bucket_key, 23, 40, 7);
        let a = keys[17];
        let small = slots(3, true);
        let account = contract(&small);
        let k = nibbles(&a);
        let mut records = Records::new();
        let bucket = Place::Bucket {
            cut: Cut::Mainnet,
            prefix,
        };
        // The bucket splits to its two 6-nibble paths, a's splits once more.
        records.insert(
            id::companion(CHAIN, S, prefix),
            Companion::Split(0b11).encode(bucket).unwrap(),
        );
        let six = &k[..6];
        let seven = &k[..7];
        records.insert(
            id::companion_at(CHAIN, S, prefix, six).unwrap(),
            Companion::Split(1 << k[6])
                .encode(Place::Below {
                    cut: Cut::Mainnet,
                    prefix,
                    path: six,
                })
                .unwrap(),
        );
        let mut list: Vec<(B256, Contract)> = keys
            .iter()
            .filter(|x| nibbles(x).starts_with(seven))
            .map(|x| (*x, Contract::Large(2)))
            .collect();
        list.sort_by_key(|e| e.0);
        for e in &mut list {
            if e.0 == a {
                e.1 = Contract::Small(small.clone());
            }
        }
        records.insert(
            id::companion_at(CHAIN, S, prefix, seven).unwrap(),
            Companion::List(list)
                .encode(Place::Below {
                    cut: Cut::Mainnet,
                    prefix,
                    path: seven,
                })
                .unwrap(),
        );
        assert_eq!(
            read(&base, &a, &account, &slot(2), &records).unwrap(),
            U256::MAX - U256::from(2u64)
        );
        // A mask without a's child: the contract is left out.
        records.insert(
            id::companion_at(CHAIN, S, prefix, six).unwrap(),
            Companion::Split(1 << ((k[6] + 1) % 16))
                .encode(Place::Below {
                    cut: Cut::Mainnet,
                    prefix,
                    path: six,
                })
                .unwrap(),
        );
        assert!(read(&base, &a, &account, &slot(2), &records).is_err());
    }

    /// A base whose companion lists one large contract cut at `b`, buckets split above `max`.
    fn large_base(n: u64, b: u8, max: usize) -> (Base, B256, Account, Vec<Slot>, Records) {
        let base = base(Cut::Flat);
        let all = slots(n, false);
        let a = keccak256(b"large");
        let mut records = Records::new();
        records.insert(
            id::companion(CHAIN, S, 0),
            Companion::List(vec![(a, Contract::Large(b))])
                .encode(Place::Bucket {
                    cut: Cut::Flat,
                    prefix: 0,
                })
                .unwrap(),
        );
        large(&a, &all, b, max, &mut records);
        let account = contract(&all);
        (base, a, account, all, records)
    }

    #[test]
    fn a_large_contract_reads_through_its_path_and_bucket() {
        // b = 0: one bucket, the root its top. A bucket has 2^(4D - b) top nodes, D = ⌈b/4⌉
        // the depth of its tops in nibbles: one at 4 and 8 bits, two at 3 and 7, four at 2
        // and 6.
        for (n, b, max) in [
            (40, 0, 85),
            (40, 0, 4),
            (300, 2, 85),
            (300, 3, 85),
            (600, 7, 85),
            (600, 7, 3),
            (300, 4, 85),
            (600, 6, 85),
            (600, 6, 3),
            (600, 8, 1),
        ] {
            let (base, a, account, _, records) = large_base(n, b, max);
            for i in (0..n).step_by(7) {
                assert_eq!(
                    read(&base, &a, &account, &slot(i), &records)
                        .unwrap_or_else(|e| panic!("b {b} max {max} slot {i}: {e:#}")),
                    U256::from(i + 1),
                    "b {b} max {max} slot {i}"
                );
            }
            for i in [n, n + 3, 1 << 40] {
                assert_eq!(
                    read(&base, &a, &account, &slot(i), &records).unwrap(),
                    U256::ZERO,
                    "b {b} max {max} absent {i}"
                );
            }
        }
    }

    /// Records whose keys all start with another nibble than their place does hash to the
    /// same nodes, and miss the slot asked for: refused, never read as an unset slot.
    #[test]
    fn a_base_record_with_the_keys_of_another_place_is_refused() {
        // Buckets of 7 bits (two whole nibbles after the first is known), leaf form and split.
        let mut changed_records = 0;
        for (n, b, max) in [(600, 7, 85), (600, 7, 3), (600, 8, 1)] {
            let (base, a, account, _, records) = large_base(n, b, max);
            let keys: Vec<B256> = (0..n).map(|i| slot_key(&slot(i))).collect();
            for i in (0..n).step_by(37) {
                let mut asked = Vec::new();
                base.slot(&a, &account, &slot(i), &mut |id| {
                    asked.push(id);
                    fetcher(&records)(id)
                })
                .unwrap();
                for id in asked {
                    let Some(rec) = super::super::history::relabelled(&records[&id], &keys) else {
                        continue;
                    };
                    changed_records += 1;
                    let mut changed = records.clone();
                    changed.insert(id, rec);
                    let got = base.slot(&a, &account, &slot(i), &mut fetcher(&changed));
                    assert!(got.is_err(), "b {b} max {max} slot {i}: {got:?}");
                }
            }
        }
        assert!(changed_records > 20, "{changed_records}");
    }

    #[test]
    fn a_changed_storage_record_fails_the_read() {
        let (base, a, account, all, records) = large_base(600, 6, 3);
        // A slot below a split bucket: the companion, bucket, path and a node record.
        let (target, asked, got) = (0..600)
            .map(|i| {
                let mut asked = Vec::new();
                let got = base
                    .slot(&a, &account, &slot(i), &mut |id| {
                        asked.push(id);
                        fetcher(&records)(id)
                    })
                    .unwrap();
                assert_eq!(got, U256::from(i + 1));
                (slot(i), asked, got)
            })
            .find(|(_, asked, _)| asked.len() >= 4)
            .expect("a slot below a split bucket");
        // Every record the read takes, at about 48 positions past the header each (every
        // byte of a record under 96 bytes): the read refuses or gives the right value, never
        // another one.
        let mut ended = false;
        for id in &asked {
            let orig = &records[id];
            let step = (orig.len() / 48).max(1);
            for pos in (5..orig.len()).step_by(step) {
                let mut changed = records.clone();
                let mut rec = orig.clone();
                rec[pos] ^= 0x10;
                changed.insert(*id, rec);
                if let Ok(v) = base.slot(&a, &account, &target, &mut fetcher(&changed)) {
                    assert_eq!(v, got, "record {id} byte {pos}");
                }
                // As steps: a changed path or bucket record ends the read.
                let mut s = SlotRead::new(base.clone(), a, account.clone(), target);
                while let Ok(Need::Record(want)) = s.next() {
                    // A changed record may name a record that does not exist.
                    let Some(p) = changed.get(&want) else { break };
                    if let Err(e) = s.feed(want, p.clone()) {
                        ended |= read_over(&e);
                        break;
                    }
                }
            }
        }
        assert!(ended, "a storage root that does not rebuild ends the step");
        // A wrong storage root in the account: the records rebuild another one.
        let wrong = Account {
            storage_root: root_of(&all[1..]),
            ..account
        };
        let err = base
            .slot(&a, &wrong, &target, &mut fetcher(&records))
            .unwrap_err();
        assert!(err.is::<StorageMismatch>(), "{err:#}");
    }

    #[test]
    fn a_companion_with_the_wrong_bits_ends_the_read() {
        // Cut at 8 bits; the companion says 4 or 0. The bucket asked for at the wrong prefix
        // is an honest 8-bit bucket (bucket 0 even decodes at 4 and 0 bits): its failure
        // must end the read, not have it asked for again.
        let (base, a, account, all, records) = large_base(600, 8, 85);
        let companion_id = id::companion(CHAIN, S, 0);
        // At 7 bits an honest 8-bit bucket also has the wrong number of top nodes.
        for (wrong, zero) in [(4u8, false), (4, true), (0, true), (7, false)] {
            let mut records = records.clone();
            records.insert(
                companion_id,
                Companion::List(vec![(a, Contract::Large(wrong))])
                    .encode(Place::Bucket {
                        cut: Cut::Flat,
                        prefix: 0,
                    })
                    .unwrap(),
            );
            let slot = (0..600u64)
                .map(slot)
                .find(|s| {
                    let q = key_prefix(&slot_key(s), wrong.into()).unwrap();
                    (q == 0) == zero && records.contains_key(&id::bucket(CHAIN, S, &a, q))
                })
                .expect("a slot whose bucket id at the wrong bits holds an 8-bit bucket");
            assert!(all.iter().any(|(k, _)| *k == slot_key(&slot)));
            let mut step = SlotRead::new(base.clone(), a, account.clone(), slot);
            let err = loop {
                let Need::Record(id) = step.next().unwrap() else {
                    panic!("b = {wrong}: the read ended with a value");
                };
                if let Err(e) = step.feed(id, records[&id].clone()) {
                    break e;
                }
            };
            assert!(read_over(&err), "b = {wrong}, zero {zero}: {err:#}");
        }
    }

    #[test]
    fn a_bad_bucket_is_judged_before_its_path_is_asked_for() {
        // b = 4: one top node at depth 1, below the path record of the root.
        let (base, a, account, _, records) = large_base(300, 4, 85);
        let target = slot(3);
        let q = key_prefix(&slot_key(&target), 4).unwrap();
        let bucket_id = id::bucket(CHAIN, S, &a, q);
        let path_id = id::path(CHAIN, S, &a, 0);
        let companion_id = id::companion(CHAIN, S, 0);
        let start = || {
            let mut s = SlotRead::new(base.clone(), a, account.clone(), target);
            assert_eq!(s.next().unwrap(), Need::Record(companion_id));
            s.feed(companion_id, records[&companion_id].clone())
                .unwrap();
            assert_eq!(s.next().unwrap(), Need::Record(bucket_id));
            s
        };
        // Another bucket's record: the bucket alone is wrong (its id names the prefix), so
        // it is refused and asked for again.
        let mut s = start();
        let other = StorageBucket {
            prefix: q ^ 1,
            body: SBody::Slots(vec![]),
        }
        .encode(4)
        .unwrap();
        let err = s.feed(bucket_id, other).unwrap_err();
        assert!(!read_over(&err), "{err:#}");
        assert_eq!(s.next().unwrap(), Need::Record(bucket_id));
        s.feed(bucket_id, records[&bucket_id].clone()).unwrap();
        assert_eq!(s.next().unwrap(), Need::Record(path_id));
        s.feed(path_id, records[&path_id].clone()).unwrap();
        assert_eq!(s.next().unwrap(), Need::Done(U256::from(4u64)));
        // A top node shorter than 32 bytes fails at the companion's bits: the companion may
        // be the wrong one, so the step ends before the path is asked for.
        let mut s = start();
        let short = StorageBucket {
            prefix: q,
            body: SBody::Nodes(vec![vec![0xc2, 0x80, 0x80]]),
        }
        .encode(4)
        .unwrap();
        let err = s.feed(bucket_id, short).unwrap_err();
        assert!(read_over(&err), "{err:#}");
        // A path record that leaves the root with this one child: no trie, so either record
        // may be wrong, and the step ends.
        let mut s = start();
        s.feed(bucket_id, records[&bucket_id].clone()).unwrap();
        let lone = StoragePath {
            prefix: 0,
            groups: vec![[B256::ZERO; 16]],
        }
        .encode(4)
        .unwrap();
        let err = s.feed(path_id, lone).unwrap_err();
        assert!(read_over(&err), "{err:#}");
    }

    #[test]
    fn embedded_nodes_below_the_cut_are_read_from_their_parent() {
        // Two keys that differ in the last nibble, with one-byte values: an extension of 63
        // nibbles holding the branch and both leaves inline. No record below it is fetched.
        let k0 = B256::repeat_byte(0x5a);
        let mut k1 = k0;
        k1.0[31] ^= 0x01;
        let (k0, k1) = (k0.min(k1), k0.max(k1));
        let entries = vec![(k0, vec![0x07]), (k1, vec![0x09])];
        let root = subtree_rlp(&entries, 0).unwrap().unwrap();
        match Node::decode(&root).unwrap() {
            Node::Extension { child, .. } => assert!(matches!(child, NodeRef::Inline(_))),
            n => panic!("{n:?}"),
        }
        let base = base(Cut::Flat);
        let mut no_fetch = |_| anyhow::bail!("an embedded node has no record");
        for (k, v) in [(k0, 7u64), (k1, 9)] {
            assert_eq!(
                base.storage_walk(&B256::ZERO, &nibbles(&k), &[], &root, &mut no_fetch, false)
                    .unwrap(),
                U256::from(v)
            );
        }
        let mut other = k0;
        other.0[31] ^= 0x02;
        assert_eq!(
            base.storage_walk(
                &B256::ZERO,
                &nibbles(&other),
                &[],
                &root,
                &mut no_fetch,
                false
            )
            .unwrap(),
            U256::ZERO
        );
    }

    /// The mainnet code of WETH (3,124 bytes, inline) and the deposit contract (6,358 bytes,
    /// two chunks), with the code hashes geth proved at block 26,560,378.
    fn mainnet_code() -> Vec<(B256, Vec<u8>)> {
        let code: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/state1/geth-code.json")).unwrap();
        let proofs: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/state1/geth-proofs.json")).unwrap();
        let hex = |v: &serde_json::Value| {
            crate::alloy_primitives::hex::decode(v.as_str().unwrap().trim_start_matches("0x"))
                .unwrap()
        };
        proofs["proofs"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| {
                let c = code["code"].get(p["address"].as_str().unwrap())?;
                Some((B256::from_slice(&hex(&p["codeHash"])), hex(c)))
            })
            .collect()
    }

    #[test]
    fn code_reads_inline_and_in_chunks() {
        let base = base(Cut::Flat);
        let codes = mainnet_code();
        assert_eq!(codes.len(), 2);
        for (hash, code) in codes {
            let account = Account {
                nonce: 1,
                balance: U256::ZERO,
                storage_root: EMPTY_ROOT,
                code_hash: hash,
            };
            let mut records = Records::new();
            let chunks: Vec<Vec<u8>> = code.chunks(CODE_CHUNK).map(<[u8]>::to_vec).collect();
            let rec = if code.len() <= crate::state1::storage::MAX_INLINE_CODE {
                CodeRec::Inline(code.clone())
            } else {
                CodeRec::Chunks {
                    length: code.len() as u32,
                    chunks: chunks
                        .iter()
                        .map(|c| crate::bmt::cac_address(c.len() as u64, c))
                        .collect(),
                }
            };
            records.insert(id::code(CHAIN, &hash), rec.encode().unwrap());
            let mut step = CodeRead::new(base.clone(), account.clone());
            let Need::Record(want) = step.next().unwrap() else {
                panic!("a record first")
            };
            step.feed(want, records[&want].clone()).unwrap();
            let Need::Done(got) = step.next().unwrap() else {
                panic!("done")
            };
            assert_eq!(got, base.code(&account, &mut fetcher(&records)).unwrap());
            match got {
                Code::Inline(c) => assert_eq!(c, code),
                Code::Chunks {
                    length,
                    chunks: addresses,
                } => {
                    assert_eq!(addresses.len(), 2);
                    let check = |d: &[Vec<u8>]| check_code_chunks(hash, length, &addresses, d);
                    assert_eq!(check(&chunks).unwrap(), code);
                    let mut bad = chunks.clone();
                    bad[1][0] ^= 1;
                    assert!(check(&bad).is_err());
                    assert!(check(&chunks[..1]).is_err());
                    let mut short = chunks.clone();
                    let x = short[0].pop().unwrap();
                    short[1].insert(0, x);
                    assert!(check(&short).is_err(), "sizes");
                    // Right data under the wrong addresses (swapped).
                    let swapped = [addresses[1], addresses[0]];
                    assert!(check_code_chunks(hash, length, &swapped, &chunks).is_err());
                }
                Code::Empty => panic!("code expected"),
            }
            // Another code under this hash is refused (inline), and the step keeps asking.
            if let CodeRec::Inline(_) = rec {
                let mut tampered = code.clone();
                tampered[10] ^= 1;
                let mut step = CodeRead::new(base.clone(), account.clone());
                let bad = CodeRec::Inline(tampered).encode().unwrap();
                assert!(step.feed(want, bad).is_err());
                assert_eq!(step.next().unwrap(), Need::Record(want));
            }
        }
        // No code: no record.
        let eoa = Account {
            nonce: 0,
            balance: U256::ZERO,
            storage_root: EMPTY_ROOT,
            code_hash: EMPTY_CODE,
        };
        assert_eq!(
            base.code(&eoa, &mut |_| anyhow::bail!("no fetch")).unwrap(),
            Code::Empty
        );
    }
}
