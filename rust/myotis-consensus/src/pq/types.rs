//! The EIP-8576 containers a light client receives, with SSZ decoding of untrusted
//! bytes and the hash tree roots the checks need. Names and field orders are the
//! specification's; see the module documentation for the exact commit.
//!
//! Decoding is strict: a container's first offset must be the size of its fixed part,
//! offsets must not go backwards, every list is bounded before it is allocated, and
//! no byte may be left over.

use super::xmss::{PUBKEY_SIZE, SIGNATURE_SIZE};
use crate::spec::gindex_depth;
use crate::ssz::{self, Root};
use crate::types::{BeaconBlockHeader, SszError};
#[allow(unused_imports)]
use alloc::{format, vec::Vec};

/// Bound of the core, the orbit, a delta's lists and the participation bits.
pub const ATTESTING_SET_LIMIT: usize = 1 << 14;
/// `AttestationData` groups in one confirmation.
pub const MAX_CONFIRMATION_GROUPS: usize = 4;
/// Headers between the confirmed block and the voted block.
pub const MAX_HEAD_CHAIN: usize = 8;

/// The attesting sets a state holds: previous, current and next epoch.
const ATTESTING_SET_EPOCHS: u64 = 3;
const EPOCHS_PER_HISTORICAL_VECTOR: u64 = 1 << 16;
const MIN_SEED_LOOKAHEAD: u64 = 1;

const ATTESTING_SETS_GINDEX: u64 = 11_892;
const RANDAO_MIXES_GINDEX: u64 = 360;
/// `finalized_checkpoint.root` in the beacon state.
pub const FINALIZED_ROOT_GINDEX: u64 = 735;
/// The bid's `parent_block_hash` in the block body, the same node as in Gloas.
pub const EXECUTION_BLOCK_HASH_GINDEX: u64 = 2_856;

pub const EXECUTION_BRANCH_LEN: usize = gindex_depth(EXECUTION_BLOCK_HASH_GINDEX);
pub const FINALITY_BRANCH_LEN: usize = gindex_depth(FINALIZED_ROOT_GINDEX);
pub const ATTESTING_SET_BRANCH_LEN: usize = gindex_depth(ATTESTING_SETS_GINDEX);
pub const RANDAO_MIX_BRANCH_LEN: usize =
    gindex_depth(RANDAO_MIXES_GINDEX) + gindex_depth(EPOCHS_PER_HISTORICAL_VECTOR);

/// Where a state keeps the attesting set of `epoch`.
pub fn attesting_set_gindex(epoch: u64) -> u64 {
    ATTESTING_SETS_GINDEX + epoch % ATTESTING_SET_EPOCHS
}

/// Where a state keeps the randao mix that seeds the committees of `epoch`.
pub fn randao_mix_gindex(epoch: u64) -> u64 {
    let index = (epoch % EPOCHS_PER_HISTORICAL_VECTOR + EPOCHS_PER_HISTORICAL_VECTOR
        - MIN_SEED_LOOKAHEAD
        - 1)
        % EPOCHS_PER_HISTORICAL_VECTOR;
    RANDAO_MIXES_GINDEX * EPOCHS_PER_HISTORICAL_VECTOR + index
}

fn err<T>(msg: &str) -> Result<T, SszError> {
    Err(SszError(msg.into()))
}

// ---- progressive lists (EIP-7916) ----

/// `merkleize_progressive`: subtrees of 1, 4, 16, … leaves down a right-leaning spine
/// that ends in a zero chunk.
fn merkleize_progressive(chunks: &[Root]) -> Root {
    let mut subtrees = Vec::new();
    let (mut rest, mut size) = (chunks, 1);
    while !rest.is_empty() {
        let (head, tail) = rest.split_at(size.min(rest.len()));
        subtrees.push(ssz::merkleize_with_limit(head, size));
        (rest, size) = (tail, size * 4);
    }
    subtrees
        .iter()
        .rev()
        .fold([0u8; 32], |spine, subtree| ssz::sha256_pair(subtree, &spine))
}

fn index_list_root(indices: &[u64]) -> Root {
    let chunks: Vec<Root> = indices
        .chunks(4)
        .map(|four| {
            let mut chunk = [0u8; 32];
            for (slot, index) in chunk.as_chunks_mut::<8>().0.iter_mut().zip(four) {
                *slot = index.to_le_bytes();
            }
            chunk
        })
        .collect();
    ssz::mix_in_length(&merkleize_progressive(&chunks), indices.len() as u64)
}

pub fn core_members_root(members: &[CoreMember]) -> Root {
    let roots: Vec<Root> = members.iter().map(CoreMember::hash_tree_root).collect();
    ssz::mix_in_length(&merkleize_progressive(&roots), members.len() as u64)
}

// ---- decoding ----

/// Reads one container front to back: fixed fields in order, then the variable parts
/// the offsets among them name.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    fixed: usize,
    last_offset: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], fixed: usize) -> Result<Self, SszError> {
        if data.len() < fixed {
            return err("container shorter than its fixed part");
        }
        Ok(Self { data, at: 0, fixed, last_offset: 0 })
    }

    /// The next `n` bytes of the fixed part. `new` checked that the fixed part is
    /// there, and every decoder below reads exactly it.
    fn bytes(&mut self, n: usize) -> &'a [u8] {
        let out = &self.data[self.at..self.at + n];
        self.at += n;
        out
    }

    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.bytes(8).try_into().unwrap())
    }

    fn root(&mut self) -> Root {
        self.bytes(32).try_into().unwrap()
    }

    fn branch<const LEN: usize>(&mut self) -> [Root; LEN] {
        core::array::from_fn(|_| self.root())
    }

    fn offset(&mut self) -> Result<usize, SszError> {
        let offset = u32::from_le_bytes(self.bytes(4).try_into().unwrap()) as usize;
        let expected_first = self.last_offset == 0 && offset != self.fixed;
        if expected_first || offset < self.last_offset || offset > self.data.len() {
            return err("offset out of order or out of range");
        }
        self.last_offset = offset;
        Ok(offset)
    }
}

/// Splits a list of fixed-size elements, refusing a partial one or too many.
fn elements(data: &[u8], size: usize, limit: usize) -> Result<core::slice::ChunksExact<'_, u8>, SszError> {
    if !data.len().is_multiple_of(size) {
        return err("list is not a whole number of elements");
    }
    if data.len() / size > limit {
        return err("list over its limit");
    }
    Ok(data.chunks_exact(size))
}

fn index_list(data: &[u8]) -> Result<Vec<u64>, SszError> {
    Ok(elements(data, 8, ATTESTING_SET_LIMIT)?
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
        .collect())
}

fn core_members(data: &[u8]) -> Result<Vec<CoreMember>, SszError> {
    Ok(elements(data, CoreMember::ENCODED_SIZE, ATTESTING_SET_LIMIT)?
        .map(|b| CoreMember {
            validator_index: u64::from_le_bytes(b[..8].try_into().unwrap()),
            pubkey: b[8..8 + PUBKEY_SIZE].try_into().unwrap(),
            effective_balance: u64::from_le_bytes(b[8 + PUBKEY_SIZE..].try_into().unwrap()),
        })
        .collect())
}

/// The positions of the set bits of an SSZ bitlist of at most `ATTESTING_SET_LIMIT` bits.
fn bit_positions(data: &[u8]) -> Result<Vec<usize>, SszError> {
    let Some(last) = data.last().filter(|b| **b != 0) else {
        return err("bitlist without its delimiter bit");
    };
    let bits = 8 * (data.len() - 1) + last.ilog2() as usize;
    if bits > ATTESTING_SET_LIMIT {
        return err("bitlist over its limit");
    }
    Ok((0..bits).filter(|i| (data[i / 8] >> (i % 8)) & 1 == 1).collect())
}

// ---- containers ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreMember {
    pub validator_index: u64,
    pub pubkey: [u8; PUBKEY_SIZE],
    /// Gwei, as of the update that fixed the set.
    pub effective_balance: u64,
}

impl CoreMember {
    const ENCODED_SIZE: usize = 16 + PUBKEY_SIZE;

    fn hash_tree_root(&self) -> Root {
        ssz::container_root(&[
            ssz::uint64_root(self.validator_index),
            ssz::byte_vector_root(&self.pubkey),
            ssz::uint64_root(self.effective_balance),
        ])
    }
}

/// An `AttestingSet` with its core list replaced by that list's root: the core members
/// carry the same indices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestingSetSummary {
    pub epoch: u64,
    pub core_list_root: Root,
    pub orbit: Vec<u64>,
    pub orbit_candidate_count: u64,
    /// [`core_members_root`] of the core.
    pub core_root: Root,
}

impl AttestingSetSummary {
    fn decode(data: &[u8]) -> Result<Self, SszError> {
        let mut r = Reader::new(data, 84)?;
        Ok(Self {
            epoch: r.u64(),
            core_list_root: r.root(),
            orbit: index_list(&data[r.offset()?..])?,
            orbit_candidate_count: r.u64(),
            core_root: r.root(),
        })
    }

    /// `compute_attesting_set_root`: the hash tree root of the `AttestingSet` this stands
    /// for, which is the one a state commits to.
    pub fn attesting_set_root(&self) -> Root {
        ssz::container_root(&[
            ssz::uint64_root(self.epoch),
            self.core_list_root,
            index_list_root(&self.orbit),
            ssz::uint64_root(self.orbit_candidate_count),
            self.core_root,
        ])
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LightClientCoreHeader {
    pub beacon: BeaconBlockHeader,
    /// The `parent_block_hash` of the block's payload bid: the newest execution block
    /// the attesters of the slot have verified. The bid's own `block_hash` is not
    /// confirmed by anything here.
    pub execution_block_hash: Root,
    pub execution_branch: [Root; EXECUTION_BRANCH_LEN],
}

impl LightClientCoreHeader {
    pub const ENCODED_SIZE: usize = BeaconBlockHeader::ENCODED_SIZE + 32 + 32 * EXECUTION_BRANCH_LEN;

    fn read(r: &mut Reader<'_>) -> Result<Self, SszError> {
        Ok(Self {
            beacon: BeaconBlockHeader::decode(r.bytes(BeaconBlockHeader::ENCODED_SIZE))?,
            execution_block_hash: r.root(),
            execution_branch: r.branch(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub epoch: u64,
    pub root: Root,
}

impl Checkpoint {
    fn hash_tree_root(&self) -> Root {
        ssz::container_root(&[ssz::uint64_root(self.epoch), self.root])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationData {
    pub slot: u64,
    pub index: u64,
    pub beacon_block_root: Root,
    pub source: Checkpoint,
    pub target: Checkpoint,
}

impl AttestationData {
    const ENCODED_SIZE: usize = 128;

    fn read(r: &mut Reader<'_>) -> Self {
        Self {
            slot: r.u64(),
            index: r.u64(),
            beacon_block_root: r.root(),
            source: Checkpoint { epoch: r.u64(), root: r.root() },
            target: Checkpoint { epoch: r.u64(), root: r.root() },
        }
    }

    pub fn hash_tree_root(&self) -> Root {
        ssz::container_root(&[
            ssz::uint64_root(self.slot),
            ssz::uint64_root(self.index),
            self.beacon_block_root,
            self.source.hash_tree_root(),
            self.target.hash_tree_root(),
        ])
    }
}

/// The votes of core members for one `AttestationData`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactCoreAttestation {
    pub data: AttestationData,
    /// Positions of the signers in the core members, ascending: the set bits of the
    /// wire's `participation`, whose length no rule reads.
    pub signers: Vec<usize>,
    /// One signature per signer, in the same order.
    pub signatures: Vec<[u8; SIGNATURE_SIZE]>,
}

impl CompactCoreAttestation {
    fn decode(data: &[u8]) -> Result<Self, SszError> {
        let mut r = Reader::new(data, AttestationData::ENCODED_SIZE + 8)?;
        let vote = AttestationData::read(&mut r);
        let (participation, signatures) = (r.offset()?, r.offset()?);
        let signers = bit_positions(&data[participation..signatures])?;
        let signatures = elements(&data[signatures..], SIGNATURE_SIZE, signers.len())?;
        if signatures.len() != signers.len() {
            return err("not one signature per participation bit");
        }
        Ok(Self {
            data: vote,
            signers,
            signatures: signatures.map(|s| s.try_into().unwrap()).collect(),
        })
    }
}

/// An attesting set with its members and the randao mix that seeds its committees,
/// proven under the state root of a block whose state holds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreSnapshot {
    pub attesting_set: AttestingSetSummary,
    pub attesting_set_branch: [Root; ATTESTING_SET_BRANCH_LEN],
    pub core_members: Vec<CoreMember>,
    pub randao_mix: Root,
    pub randao_mix_branch: [Root; RANDAO_MIX_BRANCH_LEN],
}

impl CoreSnapshot {
    const FIXED_SIZE: usize = 8 + 32 * (ATTESTING_SET_BRANCH_LEN + 1 + RANDAO_MIX_BRANCH_LEN);

    fn decode(data: &[u8]) -> Result<Self, SszError> {
        let mut r = Reader::new(data, Self::FIXED_SIZE)?;
        let set = r.offset()?;
        let attesting_set_branch = r.branch();
        let members = r.offset()?;
        Ok(Self {
            attesting_set: AttestingSetSummary::decode(&data[set..members])?,
            attesting_set_branch,
            core_members: core_members(&data[members..])?,
            randao_mix: r.root(),
            randao_mix_branch: r.branch(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightClientCoreBootstrap {
    pub header: LightClientCoreHeader,
    pub snapshot: CoreSnapshot,
}

impl LightClientCoreBootstrap {
    pub fn decode(data: &[u8]) -> Result<Self, SszError> {
        let mut r = Reader::new(data, LightClientCoreHeader::ENCODED_SIZE + 4)?;
        let header = LightClientCoreHeader::read(&mut r)?;
        let snapshot = r.offset()?;
        Ok(Self { header, snapshot: CoreSnapshot::decode(&data[snapshot..])? })
    }
}

/// The votes of one slot for `attested_header`, or for a descendant that `head_chain`
/// links to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightClientHeadConfirmation {
    pub attested_header: LightClientCoreHeader,
    /// From the child of `attested_header` to the voted block, oldest first.
    pub head_chain: Vec<BeaconBlockHeader>,
    pub core_root: Root,
    pub attestations: Vec<CompactCoreAttestation>,
}

impl LightClientHeadConfirmation {
    pub fn decode(data: &[u8]) -> Result<Self, SszError> {
        let mut r = Reader::new(data, LightClientCoreHeader::ENCODED_SIZE + 40)?;
        let attested_header = LightClientCoreHeader::read(&mut r)?;
        let chain = r.offset()?;
        let core_root = r.root();
        let votes = r.offset()?;
        let head_chain = elements(&data[chain..votes], BeaconBlockHeader::ENCODED_SIZE, MAX_HEAD_CHAIN)?
            .map(BeaconBlockHeader::decode)
            .collect::<Result<_, _>>()?;
        Ok(Self { attested_header, head_chain, core_root, attestations: attestations(&data[votes..])? })
    }
}

/// The one list here whose elements vary in size: a table of offsets, then the elements.
fn attestations(data: &[u8]) -> Result<Vec<CompactCoreAttestation>, SszError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let table = ssz::read_u32(data, 0).unwrap_or(0) as usize;
    if table == 0 || !table.is_multiple_of(4) || table / 4 > MAX_CONFIRMATION_GROUPS {
        return err("bad attestation list");
    }
    let mut r = Reader::new(data, table)?;
    let mut bounds = Vec::with_capacity(table / 4 + 1);
    for _ in 0..table / 4 {
        bounds.push(r.offset()?);
    }
    bounds.push(data.len());
    bounds
        .windows(2)
        .map(|w| CompactCoreAttestation::decode(&data[w[0]..w[1]]))
        .collect()
}

/// The change from the core members with root `base_root` to the next epoch's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreDelta {
    pub base_root: Root,
    pub removed: Vec<u64>,
    /// Members that join, and members whose key or balance changes.
    pub upserted: Vec<CoreMember>,
}

impl CoreDelta {
    fn decode(data: &[u8]) -> Result<Self, SszError> {
        let mut r = Reader::new(data, 40)?;
        let base_root = r.root();
        let (removed, upserted) = (r.offset()?, r.offset()?);
        Ok(Self {
            base_root,
            removed: index_list(&data[removed..upserted])?,
            upserted: core_members(&data[upserted..])?,
        })
    }
}

/// The attesting set of `e + 1`, proven under the state of `confirmation.attested_header`,
/// a block of epoch `e`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightClientCoreUpdate {
    /// May carry no votes when the store has accepted its header before.
    pub confirmation: LightClientHeadConfirmation,
    pub attesting_set: AttestingSetSummary,
    pub attesting_set_branch: [Root; ATTESTING_SET_BRANCH_LEN],
    pub randao_mix: Root,
    pub randao_mix_branch: [Root; RANDAO_MIX_BRANCH_LEN],
    pub delta: CoreDelta,
    /// The block of the finalized checkpoint the same state records. Empty without
    /// finality, and while the recorded root is the zero root of genesis.
    pub finalized_header: LightClientCoreHeader,
    /// All zero when the update carries no finality.
    pub finality_branch: [Root; FINALITY_BRANCH_LEN],
}

impl LightClientCoreUpdate {
    const FIXED_SIZE: usize = LightClientCoreHeader::ENCODED_SIZE
        + 12
        + 32 * (ATTESTING_SET_BRANCH_LEN + 1 + RANDAO_MIX_BRANCH_LEN + FINALITY_BRANCH_LEN);

    pub fn decode(data: &[u8]) -> Result<Self, SszError> {
        let mut r = Reader::new(data, Self::FIXED_SIZE)?;
        let (confirmation, set) = (r.offset()?, r.offset()?);
        let attesting_set_branch = r.branch();
        let randao_mix = r.root();
        let randao_mix_branch = r.branch();
        let delta = r.offset()?;
        Ok(Self {
            confirmation: LightClientHeadConfirmation::decode(&data[confirmation..set])?,
            attesting_set: AttestingSetSummary::decode(&data[set..delta])?,
            attesting_set_branch,
            randao_mix,
            randao_mix_branch,
            delta: CoreDelta::decode(&data[delta..])?,
            finalized_header: LightClientCoreHeader::read(&mut r)?,
            finality_branch: r.branch(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// EIP-7916's tree written out by hand for 0, 1, 2 and 6 chunks.
    #[test]
    fn progressive_tree_shape() {
        let c: Vec<Root> = (1..=6u8).map(|i| [i; 32]).collect();
        let zero = [0u8; 32];
        let pair = |a: &Root, b: &Root| ssz::sha256_pair(a, b);
        assert_eq!(merkleize_progressive(&[]), zero);
        assert_eq!(merkleize_progressive(&c[..1]), pair(&c[0], &zero));
        let four = pair(&pair(&c[1], &zero), &pair(&zero, &zero));
        assert_eq!(merkleize_progressive(&c[..2]), pair(&c[0], &pair(&four, &zero)));
        let four = pair(&pair(&c[1], &c[2]), &pair(&c[3], &c[4]));
        let sixteen = ssz::merkleize_with_limit(&c[5..], 16);
        let tail = pair(&four, &pair(&sixteen, &zero));
        assert_eq!(merkleize_progressive(&c), pair(&c[0], &tail));
    }

    #[test]
    fn generalized_indices() {
        assert_eq!((EXECUTION_BRANCH_LEN, FINALITY_BRANCH_LEN), (11, 9));
        assert_eq!((ATTESTING_SET_BRANCH_LEN, RANDAO_MIX_BRANCH_LEN), (13, 24));
        assert_eq!(attesting_set_gindex(7), 11_893);
        // The mix that seeds epoch e is that of e - 2, and it wraps.
        let first = 360 << 16;
        assert_eq!(randao_mix_gindex(2), first);
        assert_eq!(randao_mix_gindex(0), first + 65_534);
        assert_eq!(randao_mix_gindex(65_537), first + 65_535);
    }

    #[test]
    fn bitlists() {
        assert_eq!(bit_positions(&[0b1_0101]).unwrap(), [0, 2]);
        assert_eq!(bit_positions(&[0xff, 1]).unwrap().len(), 8);
        assert!(bit_positions(&[]).is_err());
        assert!(bit_positions(&[1, 0]).is_err());
        let mut longest = [0u8; ATTESTING_SET_LIMIT / 8 + 1];
        longest[ATTESTING_SET_LIMIT / 8] = 1;
        assert!(bit_positions(&longest).unwrap().is_empty());
        longest[ATTESTING_SET_LIMIT / 8] = 2;
        assert!(bit_positions(&longest).is_err());
    }
}
