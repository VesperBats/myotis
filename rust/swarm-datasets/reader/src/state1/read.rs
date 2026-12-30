//! Reading an account from a state1 base (docs/state1.md, *Reading an account*), without
//! I/O: the caller fetches each record by its identifier, checks the SOC against the
//! dataset's owner, and hands over the payload.

use super::account::{Account, EMPTY_ROOT};
use super::build::{group_ref, halves, stored, stored_of};
use super::records::{Body, Bucket, Crown, Cut, Head, NodeRec, Origin, PathRec, id};
use super::trie::{Node, NodeRef, nibbles};
use crate::alloy_primitives::{B256, keccak256};
use anyhow::{Result, bail, ensure};

/// Fetches the payload of the record with this identifier, from the dataset's owner.
///
/// A caller that cannot answer synchronously (the tool's async client, the wasm module whose
/// JavaScript does the I/O) uses the same read through [`super::step`]: it asks for one
/// record at a time, and takes no callback.
pub type Fetch<'a> = dyn FnMut(B256) -> Result<Vec<u8>> + 'a;

/// The records from the bucket up (and the base's crown) do not rebuild the state root:
/// one of them is wrong, and nothing says which. `rebuilt` is `None` when they do not
/// rebuild a trie at all (a branch of one child, or a crown of the wrong size): the cause is
/// the error this one is the context of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootMismatch {
    pub rebuilt: Option<B256>,
    pub state_root: B256,
}

impl std::fmt::Display for RootMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.rebuilt {
            Some(r) => write!(
                f,
                "state1: the records rebuild root {r}, not the state root {}",
                self.state_root
            ),
            None => write!(
                f,
                "state1: the records rebuild no trie, so not the state root {}",
                self.state_root
            ),
        }
    }
}

/// Checks a rebuilt root (or the failure to rebuild one) against the state root.
pub(crate) fn check_root(rebuilt: Result<B256>, state_root: B256) -> Result<()> {
    match rebuilt {
        Ok(r) if r == state_root => Ok(()),
        Ok(r) => Err(RootMismatch {
            rebuilt: Some(r),
            state_root,
        }
        .into()),
        Err(e) => Err(e.context(RootMismatch {
            rebuilt: None,
            state_root,
        })),
    }
}

impl std::error::Error for RootMismatch {}

/// A base a reader has opened: the block it holds state at and how it is cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    pub chain: u64,
    pub origin: Origin,
    pub cut: Cut,
    /// The mainnet cut's 256 depth-2 references from the crown, fetched once and kept for
    /// the base's life (docs/state1.md, *Caching*).
    pub crown: Vec<B256>,
}

impl Base {
    /// Steps 1 and 2: the origin record, then the head record of the origin's block. The
    /// caller must then verify header `origin.block` and check that its hash is
    /// `origin.block_hash`; that header's state root is what [`Base::account`] proves
    /// against.
    pub fn open(chain: u64, fetch: &mut Fetch) -> Result<Self> {
        let origin = Origin::decode(&fetch(id::origin(chain))?)?;
        let head = Head::decode(&fetch(id::head(chain, &origin.block_hash))?)?;
        ensure!(
            head.block == origin.block && head.generation_start == origin.block,
            "state1: head of block {} (start {}) for a base at {}",
            head.block,
            head.generation_start,
            origin.block
        );
        let crown = match head.cut {
            Cut::Flat => vec![],
            Cut::Mainnet => (0..3u8)
                .map(|j| {
                    let c = Crown::decode(&fetch(id::crown(chain, origin.block, j))?)?;
                    ensure!(c.part == j, "state1: crown part {} for {j}", c.part);
                    Ok(c.refs)
                })
                .collect::<Result<Vec<_>>>()?
                .concat(),
        };
        Ok(Self {
            chain,
            origin,
            cut: head.cut,
            crown,
        })
    }

    /// The account at `address`, or `None` when it is absent, proven against `state_root`,
    /// the state root of the verified header of the base block.
    pub fn account_at(
        &self,
        state_root: B256,
        address: &[u8; 20],
        fetch: &mut Fetch,
    ) -> Result<Option<Account>> {
        self.account(state_root, &keccak256(address), fetch)
    }

    /// Steps 3 to 6 for the key `key` (the keccak256 of the address).
    pub fn account(
        &self,
        state_root: B256,
        key: &B256,
        fetch: &mut Fetch,
    ) -> Result<Option<Account>> {
        // The root is checked before any walk below a split: every node record is then
        // compared with a reference that hangs from the proved root, so a record refused there
        // is the wrong one, and a wrong upper record is reported at the bucket.
        let k = nibbles(key);
        match self.cut {
            Cut::Flat => self.flat(state_root, key, &k, fetch),
            Cut::Mainnet => self.mainnet(state_root, key, &k, fetch),
        }
    }

    fn flat(
        &self,
        state_root: B256,
        key: &B256,
        k: &[u8; 64],
        fetch: &mut Fetch,
    ) -> Result<Option<Account>> {
        let bucket = Bucket::decode(
            &fetch(id::bucket(self.chain, self.origin.block, 0))?,
            Cut::Flat,
        )?;
        ensure!(
            bucket.prefix == 0,
            "state1: flat bucket with prefix {}",
            bucket.prefix
        );
        match bucket.body {
            Body::Leaves(accounts) => {
                check_root(Ok(root_of(rebuilt(&accounts, 0)?)), state_root)?;
                lookup(&accounts, key, 0)
            }
            Body::Nodes(nodes) => {
                let [node] = &nodes[..] else {
                    bail!("state1: flat bucket of {} nodes", nodes.len())
                };
                if node.is_empty() {
                    check_root(Ok(EMPTY_ROOT), state_root)?;
                    return Ok(None);
                }
                check_root(Ok(root_of(stored_of(Some(node))?)), state_root)?;
                self.walk(k, &[], node, fetch, false)
            }
        }
    }

    fn mainnet(
        &self,
        state_root: B256,
        key: &B256,
        k: &[u8; 64],
        fetch: &mut Fetch,
    ) -> Result<Option<Account>> {
        let (chain, s) = (self.chain, self.origin.block);
        let p = u32::from_be_bytes(key[..4].try_into()?) >> 12;
        let b = u32::from_be_bytes(key[..4].try_into()?) >> 9;
        let path = PathRec::decode(&fetch(id::path(chain, s, p))?)?;
        ensure!(
            path.prefix == p,
            "state1: path record {} for {p}",
            path.prefix
        );
        let bucket = Bucket::decode(&fetch(id::bucket(chain, s, b))?, Cut::Mainnet)?;
        ensure!(
            bucket.prefix == b,
            "state1: bucket record {} for {b}",
            bucket.prefix
        );

        // The two depth-6 nodes the bucket covers, sixth nibbles 2t and 2t + 1.
        let t = (b & 7) as usize;
        let mine = k[5] as usize - 2 * t;
        let mut tops = [B256::ZERO; 2];
        match &bucket.body {
            Body::Leaves(accounts) => {
                for (top, (_, half)) in tops.iter_mut().zip(halves(Cut::Mainnet, b, accounts)) {
                    *top = rebuilt(half, 6)?;
                }
            }
            Body::Nodes(nodes) => {
                ensure!(
                    nodes.len() == 2,
                    "state1: split bucket of {} nodes",
                    nodes.len()
                );
                for (top, node) in tops.iter_mut().zip(nodes) {
                    *top = stored_of((!node.is_empty()).then_some(&node[..]))?;
                }
            }
        }
        check_root(upward(&self.crown, k, t, path.groups, tops), state_root)?;
        Ok(match bucket.body {
            Body::Leaves(accounts) => lookup(&accounts, key, 23)?,
            Body::Nodes(nodes) => {
                let node = &nodes[mine];
                if node.is_empty() {
                    None
                } else {
                    self.walk(k, &k[..6], node, fetch, false)?
                }
            }
        })
    }

    /// Step 4: walks `k`'s path below a split from the node at `path`, whose RLP is
    /// `node`, comparing every record against the reference its parent holds.
    fn walk(
        &self,
        k: &[u8; 64],
        path: &[u8],
        node: &[u8],
        fetch: &mut Fetch,
        below_extension: bool,
    ) -> Result<Option<Account>> {
        let d = path.len();
        let node = Node::decode(node)?;
        ensure!(
            !below_extension || matches!(node, Node::Branch { .. }),
            "state1: an extension to a node that is not a branch"
        );
        match node {
            Node::Leaf { path: rest, value } => {
                ensure!(
                    rest.len() == 64 - d,
                    "state1: leaf path of {} nibbles at depth {d}",
                    rest.len()
                );
                if k[d..] == rest[..] {
                    Ok(Some(Account::from_full(&value)?))
                } else {
                    Ok(None)
                }
            }
            Node::Extension { path: ext, child } => {
                ensure!(
                    d + ext.len() < 64,
                    "state1: extension past the key at depth {d}"
                );
                if k[d..d + ext.len()] != ext[..] {
                    return Ok(None);
                }
                self.record(k, &k[..d + ext.len()], &child, fetch, true)
            }
            Node::Branch { children } => {
                ensure!(d < 64, "state1: branch below a full key");
                match &children[k[d] as usize] {
                    NodeRef::Empty => Ok(None),
                    child => self.record(k, &k[..d + 1], child, fetch, false),
                }
            }
        }
    }

    /// The node record at `path`, which its parent names by `expect`.
    fn record(
        &self,
        k: &[u8; 64],
        path: &[u8],
        expect: &NodeRef,
        fetch: &mut Fetch,
        below_extension: bool,
    ) -> Result<Option<Account>> {
        let NodeRef::Hash(expect) = *expect else {
            bail!("state1: an embedded reference")
        };
        let rec = NodeRec::decode(&fetch(id::node(self.chain, self.origin.block, path)?)?)?;
        ensure!(rec.path == path, "state1: node record for another path");
        match rec.body {
            Body::Leaves(accounts) => {
                ensure!(!accounts.is_empty(), "state1: node record with no account");
                // Below an extension the node is a branch: its keys part at the record's
                // path, the first and the last at least (they are sorted).
                ensure!(
                    !below_extension
                        || nibbles(&accounts[0].0)[path.len()]
                            != nibbles(&accounts[accounts.len() - 1].0)[path.len()],
                    "state1: an extension to a node that is not a branch"
                );
                ensure!(
                    rebuilt(&accounts, path.len())? == expect,
                    "state1: node record's accounts do not rebuild the node its parent names"
                );
                lookup(&accounts, &pack(k), 4 * path.len())
            }
            Body::Nodes(nodes) => {
                let [node] = &nodes[..] else {
                    bail!("state1: node record of {} nodes", nodes.len())
                };
                ensure!(
                    keccak256(node) == expect,
                    "state1: node record is not the node its parent names"
                );
                self.walk(k, path, node, fetch, below_extension)
            }
        }
    }
}

/// The root rebuilt from a bucket's two top references up through the four groups on its
/// path (`groups[l]` the children of the node at depth `l + 2`) and the crown's 256 depth-2
/// references, substituting at every level.
pub(crate) fn upward(
    crown: &[B256],
    k: &[u8; 64],
    t: usize,
    mut groups: [[B256; 16]; 4],
    tops: [B256; 2],
) -> Result<B256> {
    groups[3][2 * t] = tops[0];
    groups[3][2 * t + 1] = tops[1];
    for level in (0..3).rev() {
        groups[level][k[level + 2] as usize] = group_ref(&groups[level + 1])?;
    }
    let depth2 = group_ref(&groups[0])?;
    ensure!(
        crown.len() == 256,
        "state1: a crown of {} references",
        crown.len()
    );
    let mut refs = crown.to_vec();
    refs[16 * k[0] as usize + k[1] as usize] = depth2;
    let depth1: Vec<B256> = (0..16)
        .map(|n| group_ref(refs[16 * n..16 * n + 16].try_into()?))
        .collect::<Result<_>>()?;
    Ok(match group_ref(depth1.as_slice().try_into()?)? {
        h if h == B256::ZERO => EMPTY_ROOT,
        h => h,
    })
}

/// The stored reference of the node at `depth` that holds `accounts`.
pub(crate) fn rebuilt(accounts: &[(B256, Account)], depth: usize) -> Result<B256> {
    stored(accounts, depth)
}

/// The root a stored reference stands for: zero is the empty trie.
pub(crate) fn root_of(stored: B256) -> B256 {
    if stored == B256::ZERO {
        EMPTY_ROOT
    } else {
        stored
    }
}

/// The key whose nibbles are `k`.
pub(crate) fn pack(k: &[u8; 64]) -> B256 {
    B256::new(std::array::from_fn(|i| (k[2 * i] << 4) | k[2 * i + 1]))
}

/// The entry of `key` among the sorted `entries` of a record that covers the keys with
/// `key`'s first `bits` bits, `None` when it holds none. An entry outside that range is
/// refused: the root check hashes only what of a key is below the record's place, so a
/// record with other keys there rebuilds the same root, and a miss in it proves nothing.
/// (The decoders refuse such a record too.)
pub(crate) fn lookup<T: Clone>(
    entries: &[(B256, T)],
    key: &B256,
    bits: usize,
) -> Result<Option<T>> {
    ensure!(
        entries.iter().all(|(k, _)| same_bits(k, key, bits)),
        "state1: a record's key outside its place"
    );
    Ok(entries
        .binary_search_by(|(k, _)| k.cmp(key))
        .ok()
        .map(|i| entries[i].1.clone()))
}

/// Whether the first `bits` bits of two keys are the same.
fn same_bits(a: &B256, b: &B256, bits: usize) -> bool {
    let (whole, rest) = (bits / 8, bits % 8);
    a[..whole] == b[..whole] && (rest == 0 || (a[whole] ^ b[whole]) >> (8 - rest) == 0)
}

#[cfg(test)]
mod lookup_tests {
    use super::*;

    #[test]
    fn a_key_outside_the_records_place_is_refused() {
        let key = B256::repeat_byte(0x5a);
        // Its bit `i` flipped.
        let flip = |i: usize| {
            let mut k = key;
            k.0[i / 8] ^= 0x80 >> (i % 8);
            k
        };
        for bits in [0, 1, 4, 8, 23, 24, 28, 255, 256] {
            for i in 0..256 {
                let got = lookup(&[(flip(i), 7u8)], &key, bits);
                if i < bits {
                    assert!(got.is_err(), "bit {i} of {bits}");
                } else {
                    assert_eq!(got.unwrap(), None, "bit {i} of {bits}");
                }
            }
            assert_eq!(lookup(&[(key, 7u8)], &key, bits).unwrap(), Some(7));
        }
    }
}
