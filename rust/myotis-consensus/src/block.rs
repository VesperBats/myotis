//! A gossiped `SignedBeaconBlock` (Electra / Fulu body) reduced to what the
//! early head needs: its [`BeaconBlockHeader`] — so its block root — and its
//! execution payload as an [`ExecutionPayloadHeader`] (state, receipts and
//! transactions roots, number, hash, timestamp).
//!
//! # Why the whole body is hashed
//!
//! A sync-committee member signs the BLOCK ROOT, `hash_tree_root` of the
//! header, whose `body_root` commits to every field of the body. To bind the
//! payload a gossiped block carries to the root the committee signs, this node
//! must recompute `body_root` from the block's bytes itself — every
//! attestation, deposit and transaction included. A field it skipped would be
//! a field a peer could alter without changing anything this node checks.
//! Nothing in the block is trusted for being gossiped: the proposer's own
//! signature is NOT checked (a light client does not hold the proposer's key),
//! so the block is only a candidate until sync-committee signatures name its
//! root (`crate::headvote`).
//!
//! # How
//!
//! A small SSZ schema interpreter ([`Ty`]) instead of one hand decoder per
//! container: the body has thirteen fields and a dozen nested containers, and
//! the light-client types' hand decoders (`crate::types`) would be the wrong
//! shape for them (fork-sniffed, fixed-size). The schemas below are the spec's
//! containers written out once; the list limits that differ between presets
//! (Gnosis caps withdrawals at 8) come from a [`BodyPreset`]. Every limit
//! changes the hash of the list it bounds — an empty list included — so a
//! wrong one cannot pass the fixture tests, which recompute real blocks' roots.
//!
//! Hashing is sparse ([`merkleize_sparse`]): `transactions` is a list of up to
//! 2^20 entries, which the dense `ssz::merkleize_with_limit` would pad to a
//! million leaves per block.
//!
//! Gloas blocks (EIP-7732) carry a payload BID, not the payload, and are not
//! decoded here: the early head is pre-Gloas only (docs/how-it-works/early-head.md).

#[allow(unused_imports)]
use alloc::{boxed::Box, format, string::{String, ToString}, vec, vec::Vec};

use crate::ssz::{self, Root};
use crate::types::{BeaconBlockHeader, ExecutionPayloadHeader, SszError};

fn err<T>(msg: impl Into<String>) -> Result<T, SszError> {
    Err(SszError(msg.into()))
}

/// An SSZ type, as far as hashing a beacon block needs one.
#[derive(Debug, Clone, Copy)]
pub enum Ty {
    /// `uint64`.
    U64,
    /// A fixed-size byte vector (`Bytes20`, `Bytes32`, `BLSSignature`,
    /// `uint256`, the logs bloom, …): basic bytes, packed into chunks.
    Bytes(usize),
    /// A container of these fields, in order.
    Container(&'static [Ty]),
    /// `Vector[elem, n]` of a COMPOSITE element (a byte vector of its own,
    /// such as `Vector[Bytes32, 33]`). Byte vectors are [`Ty::Bytes`].
    Vector(&'static Ty, usize),
    /// `List[elem, limit]`. A `U64` element is packed; any other is hashed
    /// per element.
    List(&'static Ty, usize),
    /// `ByteList[limit]`.
    ByteList(usize),
    /// `Bitvector[n]`.
    Bitvector(usize),
    /// `Bitlist[limit]`.
    Bitlist(usize),
}

impl Ty {
    /// The encoded size of a fixed-size type, `None` for a variable one.
    pub fn fixed_size(&self) -> Option<usize> {
        match *self {
            Ty::U64 => Some(8),
            Ty::Bytes(n) => Some(n),
            Ty::Bitvector(n) => Some(n.div_ceil(8)),
            Ty::Vector(elem, n) => elem.fixed_size().map(|s| s * n),
            Ty::Container(fields) => {
                let mut total = 0usize;
                for f in fields {
                    total += f.fixed_size()?;
                }
                Some(total)
            }
            Ty::List(..) | Ty::ByteList(_) | Ty::Bitlist(_) => None,
        }
    }

    /// The bytes a field of this type takes in its container's fixed part.
    fn fixed_part_size(&self) -> usize {
        self.fixed_size().unwrap_or(4)
    }
}

// ---- hashing ----------------------------------------------------------------

/// `zero[d]` for `d` in `0..=depth`: the root of a full zero subtree of depth `d`.
fn zero_hashes(depth: usize) -> Vec<Root> {
    let mut z = vec![[0u8; 32]; depth + 1];
    for d in 1..=depth {
        z[d] = ssz::sha256_pair(&z[d - 1], &z[d - 1]);
    }
    z
}

/// `merkleize(chunks, limit)` without materializing the padding: each level
/// pads only its odd last node, with the zero subtree of that level's depth.
/// `limit` is in chunks; 0 means "no limit" (the chunk count's own power of
/// two). Errors when the chunks exceed the limit — a list longer than its type
/// allows is malformed, not something to hash.
pub fn merkleize_sparse(chunks: &[Root], limit: usize) -> Result<Root, SszError> {
    if limit != 0 && chunks.len() > limit {
        return err(format!("{} chunks exceed the limit of {limit}", chunks.len()));
    }
    let width = if limit == 0 { chunks.len() } else { limit }.max(1);
    let depth = width.next_power_of_two().trailing_zeros() as usize;
    let zero = zero_hashes(depth);
    if chunks.is_empty() {
        return Ok(zero[depth]);
    }
    let mut layer: Vec<Root> = chunks.to_vec();
    for z in zero.iter().take(depth) {
        if layer.len() % 2 == 1 {
            layer.push(*z);
        }
        layer = layer.chunks(2).map(|p| ssz::sha256_pair(&p[0], &p[1])).collect();
    }
    Ok(layer[0])
}

/// Bytes packed into 32-byte chunks, the last zero-padded.
fn pack(bytes: &[u8]) -> Vec<Root> {
    bytes
        .chunks(32)
        .map(|c| {
            let mut chunk = [0u8; 32];
            chunk[..c.len()].copy_from_slice(c);
            chunk
        })
        .collect()
}

/// The byte ranges of a container's fields in `data` (the whole container),
/// checked: offsets in order, the first at the end of the fixed part, the
/// last within the data, every fixed field inside it.
pub fn container_fields<'a>(fields: &[Ty], data: &'a [u8]) -> Result<Vec<&'a [u8]>, SszError> {
    let fixed_len: usize = fields.iter().map(Ty::fixed_part_size).sum();
    if data.len() < fixed_len {
        return err(format!("container needs {fixed_len} fixed bytes, got {}", data.len()));
    }
    // (field index, start) of each variable field, from its offset.
    let mut pos = 0usize;
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let mut out: Vec<Option<&[u8]>> = Vec::with_capacity(fields.len());
    for (i, f) in fields.iter().enumerate() {
        match f.fixed_size() {
            Some(n) => {
                out.push(Some(&data[pos..pos + n]));
                pos += n;
            }
            None => {
                let off = ssz::read_u32(data, pos).ok_or_else(|| SszError("offset out of range".into()))? as usize;
                if let Some(&(_, prev)) = starts.last() {
                    if off < prev {
                        return err("offsets out of order");
                    }
                } else if off != fixed_len {
                    return err(format!("first offset {off} is not the fixed size {fixed_len}"));
                }
                if off > data.len() {
                    return err(format!("offset {off} past the end ({})", data.len()));
                }
                starts.push((i, off));
                out.push(None);
                pos += 4;
            }
        }
    }
    if starts.is_empty() && data.len() != fixed_len {
        return err(format!("fixed container of {fixed_len} bytes given {}", data.len()));
    }
    for (k, &(i, start)) in starts.iter().enumerate() {
        let end = starts.get(k + 1).map_or(data.len(), |&(_, s)| s);
        out[i] = Some(&data[start..end]);
    }
    Ok(out.into_iter().map(|s| s.expect("every field placed")).collect())
}

/// The elements of a list (or the vector) of `elem` in `data`.
fn elements<'a>(elem: &Ty, data: &'a [u8]) -> Result<Vec<&'a [u8]>, SszError> {
    match elem.fixed_size() {
        Some(0) => err("zero-size element"),
        Some(n) => {
            if data.len() % n != 0 {
                return err(format!("{} bytes is not a whole number of {n}-byte elements", data.len()));
            }
            Ok(data.chunks(n).collect())
        }
        None => {
            if data.is_empty() {
                return Ok(Vec::new());
            }
            let first = ssz::read_u32(data, 0).ok_or_else(|| SszError("short list".into()))? as usize;
            if first % 4 != 0 || first == 0 || first > data.len() {
                return err(format!("bad first list offset {first}"));
            }
            let count = first / 4;
            let mut offs = Vec::with_capacity(count);
            for k in 0..count {
                let o = ssz::read_u32(data, 4 * k).ok_or_else(|| SszError("short offsets".into()))? as usize;
                if o > data.len() || offs.last().is_some_and(|&p| o < p) {
                    return err("list offsets out of order");
                }
                offs.push(o);
            }
            Ok((0..count)
                .map(|k| &data[offs[k]..offs.get(k + 1).copied().unwrap_or(data.len())])
                .collect())
        }
    }
}

/// `hash_tree_root` of `data` read as `ty`, validating it on the way.
pub fn hash_tree_root(ty: &Ty, data: &[u8]) -> Result<Root, SszError> {
    match *ty {
        Ty::U64 => {
            if data.len() != 8 {
                return err("uint64 needs 8 bytes");
            }
            Ok(ssz::padded_root(data))
        }
        Ty::Bytes(n) => {
            if data.len() != n {
                return err(format!("Bytes{n} given {} bytes", data.len()));
            }
            merkleize_sparse(&pack(data), 0)
        }
        Ty::Container(fields) => {
            let roots = container_fields(fields, data)?
                .into_iter()
                .zip(fields.iter())
                .map(|(d, f)| hash_tree_root(f, d))
                .collect::<Result<Vec<_>, _>>()?;
            merkleize_sparse(&roots, 0)
        }
        Ty::Vector(elem, n) => {
            let items = elements(elem, data)?;
            if items.len() != n {
                return err(format!("vector of {n} given {}", items.len()));
            }
            let roots = items.iter().map(|d| hash_tree_root(elem, d)).collect::<Result<Vec<_>, _>>()?;
            merkleize_sparse(&roots, n)
        }
        Ty::List(elem, limit) => {
            let items = elements(elem, data)?;
            if items.len() > limit {
                return err(format!("list of {} over its limit {limit}", items.len()));
            }
            let root = if matches!(elem, Ty::U64) {
                merkleize_sparse(&pack(data), (limit * 8).div_ceil(32))?
            } else {
                let roots = items.iter().map(|d| hash_tree_root(elem, d)).collect::<Result<Vec<_>, _>>()?;
                merkleize_sparse(&roots, limit)?
            };
            Ok(ssz::mix_in_length(&root, items.len() as u64))
        }
        Ty::ByteList(limit) => {
            if data.len() > limit {
                return err(format!("byte list of {} over its limit {limit}", data.len()));
            }
            let root = merkleize_sparse(&pack(data), limit.div_ceil(32))?;
            Ok(ssz::mix_in_length(&root, data.len() as u64))
        }
        Ty::Bitvector(n) => {
            if data.len() != n.div_ceil(8) {
                return err(format!("Bitvector[{n}] given {} bytes", data.len()));
            }
            // Bits past n must be zero.
            if n % 8 != 0 && data[data.len() - 1] >> (n % 8) != 0 {
                return err("bitvector padding bits set");
            }
            merkleize_sparse(&pack(data), n.div_ceil(256))
        }
        Ty::Bitlist(limit) => {
            // The highest set bit of the last byte is the length delimiter.
            let Some(&last) = data.last() else {
                return err("empty bitlist (no delimiter)");
            };
            if last == 0 {
                return err("bitlist without a delimiter bit");
            }
            let high = 7 - last.leading_zeros() as usize;
            let len = (data.len() - 1) * 8 + high;
            if len > limit {
                return err(format!("bitlist of {len} over its limit {limit}"));
            }
            let mut bits = data.to_vec();
            let n = bits.len();
            bits[n - 1] &= !(1u8 << high);
            if len % 8 == 0 {
                bits.pop();
            }
            let root = merkleize_sparse(&pack(&bits), limit.div_ceil(256))?;
            Ok(ssz::mix_in_length(&root, len as u64))
        }
    }
}

// ---- the Electra / Fulu schemas ------------------------------------------------

/// The list limits that differ between presets, as far as a block body's hash
/// depends on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyPreset {
    /// `MAX_WITHDRAWALS_PER_PAYLOAD`: 16 on mainnet, 8 on Gnosis.
    pub max_withdrawals_per_payload: usize,
    /// `MAX_BLOB_COMMITMENTS_PER_BLOCK`.
    pub max_blob_commitments_per_block: usize,
}

impl BodyPreset {
    /// The mainnet preset (also Sepolia's).
    pub const MAINNET: BodyPreset = BodyPreset {
        max_withdrawals_per_payload: 16,
        max_blob_commitments_per_block: 4096,
    };
    /// The Gnosis preset (also Chiado's).
    pub const GNOSIS: BodyPreset = BodyPreset {
        max_withdrawals_per_payload: 8,
        max_blob_commitments_per_block: 4096,
    };
}

const U64: Ty = Ty::U64;
const B20: Ty = Ty::Bytes(20);
const B32: Ty = Ty::Bytes(32);
const B48: Ty = Ty::Bytes(48);
const B96: Ty = Ty::Bytes(96);

const CHECKPOINT: Ty = Ty::Container(&[U64, B32]);
const ATTESTATION_DATA: Ty = Ty::Container(&[U64, U64, B32, CHECKPOINT, CHECKPOINT]);
const BEACON_BLOCK_HEADER: Ty = Ty::Container(&[U64, U64, B32, B32, B32]);
const SIGNED_BEACON_BLOCK_HEADER: Ty = Ty::Container(&[BEACON_BLOCK_HEADER, B96]);
const PROPOSER_SLASHING: Ty = Ty::Container(&[SIGNED_BEACON_BLOCK_HEADER, SIGNED_BEACON_BLOCK_HEADER]);
/// `MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT` (2048 * 64).
const MAX_ATTESTERS_ELECTRA: usize = 131_072;
const INDEXED_ATTESTATION: Ty = Ty::Container(&[Ty::List(&U64, MAX_ATTESTERS_ELECTRA), ATTESTATION_DATA, B96]);
const ATTESTER_SLASHING: Ty = Ty::Container(&[INDEXED_ATTESTATION, INDEXED_ATTESTATION]);
const ATTESTATION: Ty = Ty::Container(&[Ty::Bitlist(MAX_ATTESTERS_ELECTRA), ATTESTATION_DATA, B96, Ty::Bitvector(64)]);
const DEPOSIT_DATA: Ty = Ty::Container(&[B48, B32, U64, B96]);
const DEPOSIT: Ty = Ty::Container(&[Ty::Vector(&B32, 33), DEPOSIT_DATA]);
const SIGNED_VOLUNTARY_EXIT: Ty = Ty::Container(&[Ty::Container(&[U64, U64]), B96]);
const SYNC_AGGREGATE: Ty = Ty::Container(&[Ty::Bitvector(512), B96]);
const WITHDRAWAL: Ty = Ty::Container(&[U64, U64, B20, U64]);
const SIGNED_BLS_CHANGE: Ty = Ty::Container(&[Ty::Container(&[U64, B48, B20]), B96]);
const DEPOSIT_REQUEST: Ty = Ty::Container(&[B48, B32, U64, B96, U64]);
const WITHDRAWAL_REQUEST: Ty = Ty::Container(&[B20, B48, U64]);
const CONSOLIDATION_REQUEST: Ty = Ty::Container(&[B20, B48, B48]);
const EXECUTION_REQUESTS: Ty = Ty::Container(&[
    Ty::List(&DEPOSIT_REQUEST, 8192),
    Ty::List(&WITHDRAWAL_REQUEST, 16),
    Ty::List(&CONSOLIDATION_REQUEST, 2),
]);
/// `List[Transaction, MAX_TRANSACTIONS_PER_PAYLOAD]`, each a
/// `ByteList[MAX_BYTES_PER_TRANSACTION]`.
const TRANSACTIONS: Ty = Ty::List(&Ty::ByteList(1 << 30), 1 << 20);
const EXTRA_DATA: Ty = Ty::ByteList(32);

/// The Deneb `ExecutionPayload` (unchanged through Fulu), with the preset's
/// withdrawals limit.
fn execution_payload(withdrawals: &'static Ty) -> [Ty; 17] {
    [
        B32,                        // parent_hash
        B20,                        // fee_recipient
        B32,                        // state_root
        B32,                        // receipts_root
        Ty::Bytes(256),             // logs_bloom
        B32,                        // prev_randao
        U64,                        // block_number
        U64,                        // gas_limit
        U64,                        // gas_used
        U64,                        // timestamp
        EXTRA_DATA,                 // extra_data
        Ty::Bytes(32),              // base_fee_per_gas (uint256)
        B32,                        // block_hash
        TRANSACTIONS,               // transactions
        *withdrawals,               // withdrawals
        U64,                        // blob_gas_used
        U64,                        // excess_blob_gas
    ]
}

const WITHDRAWALS_16: Ty = Ty::List(&WITHDRAWAL, 16);
const WITHDRAWALS_8: Ty = Ty::List(&WITHDRAWAL, 8);

/// The Electra `BeaconBlockBody` fields (Fulu's is the same) but the payload,
/// which [`decode_signed_block`] reads field by field.
fn body_fields(blob_commitments: usize) -> [Ty; 13] {
    // A `&'static` is needed for the list element only, and every preset's
    // commitments are the same Bytes48.
    [
        B96,                                 // randao_reveal
        Ty::Container(&[B32, U64, B32]),     // eth1_data
        B32,                                 // graffiti
        Ty::List(&PROPOSER_SLASHING, 16),    // proposer_slashings
        Ty::List(&ATTESTER_SLASHING, 1),     // attester_slashings (Electra)
        Ty::List(&ATTESTATION, 8),           // attestations (Electra)
        Ty::List(&DEPOSIT, 16),              // deposits
        Ty::List(&SIGNED_VOLUNTARY_EXIT, 16), // voluntary_exits
        SYNC_AGGREGATE,                      // sync_aggregate
        Ty::ByteList(0),                     // execution_payload: placeholder, see below
        Ty::List(&SIGNED_BLS_CHANGE, 16),    // bls_to_execution_changes
        Ty::List(&B48, blob_commitments),    // blob_kzg_commitments
        EXECUTION_REQUESTS,                  // execution_requests
    ]
}

/// Index of `execution_payload` in the body.
const PAYLOAD_FIELD: usize = 9;

/// A gossiped block, reduced: its header (so its root) and its payload's header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadBlock {
    pub header: BeaconBlockHeader,
    pub execution: ExecutionPayloadHeader,
}

impl HeadBlock {
    /// The block root — what a sync-committee member signs.
    pub fn root(&self) -> Root {
        self.header.hash_tree_root()
    }
}

/// Decode an SSZ `SignedBeaconBlock` with an Electra or Fulu body under
/// `preset`, recomputing its body root from every byte. The proposer's
/// signature is read past, not checked (see the module doc).
pub fn decode_signed_block(data: &[u8], preset: BodyPreset) -> Result<HeadBlock, SszError> {
    // SignedBeaconBlock { message: BeaconBlock (variable), signature: Bytes96 }
    let outer = container_fields(&[Ty::ByteList(usize::MAX), B96], data)?;
    let block = outer[0];
    // BeaconBlock { slot, proposer_index, parent_root, state_root, body }
    let block_fields = container_fields(&[U64, U64, B32, B32, Ty::ByteList(usize::MAX)], block)?;
    let body = block_fields[4];

    let fields = body_fields(preset.max_blob_commitments_per_block);
    let parts = container_fields(&fields, body)?;
    let mut roots = Vec::with_capacity(fields.len());
    for (i, (f, d)) in fields.iter().zip(parts.iter()).enumerate() {
        if i == PAYLOAD_FIELD {
            roots.push([0u8; 32]); // filled below
        } else {
            roots.push(hash_tree_root(f, d)?);
        }
    }

    let withdrawals: &'static Ty = match preset.max_withdrawals_per_payload {
        16 => &WITHDRAWALS_16,
        8 => &WITHDRAWALS_8,
        n => return err(format!("no withdrawals schema for a limit of {n}")),
    };
    let payload_ty = execution_payload(withdrawals);
    let p = container_fields(&payload_ty, parts[PAYLOAD_FIELD])?;
    let r = |d: &[u8]| -> Root { d.try_into().expect("Bytes32 field") };
    let u = |d: &[u8]| -> u64 { u64::from_le_bytes(d.try_into().expect("uint64 field")) };
    if p[10].len() > 32 {
        return err("extra_data over 32 bytes");
    }
    let execution = ExecutionPayloadHeader {
        parent_hash: r(p[0]),
        fee_recipient: p[1].try_into().expect("Bytes20 field"),
        state_root: r(p[2]),
        receipts_root: r(p[3]),
        logs_bloom: p[4].to_vec(),
        prev_randao: r(p[5]),
        block_number: u(p[6]),
        gas_limit: u(p[7]),
        gas_used: u(p[8]),
        timestamp: u(p[9]),
        extra_data: p[10].to_vec(),
        base_fee_per_gas: r(p[11]),
        block_hash: r(p[12]),
        transactions_root: hash_tree_root(&payload_ty[13], p[13])?,
        withdrawals_root: hash_tree_root(&payload_ty[14], p[14])?,
        blob_gas_used: u(p[15]),
        excess_blob_gas: u(p[16]),
        deposit_requests_root: None,
        withdrawal_requests_root: None,
        consolidation_requests_root: None,
    };
    // The payload header's root IS the payload's (the same seventeen field
    // roots, two of them precomputed): one definition, the light client's.
    roots[PAYLOAD_FIELD] = execution.hash_tree_root();
    let body_root = merkleize_sparse(&roots, 0)?;

    let header = BeaconBlockHeader {
        slot: u(block_fields[0]),
        proposer_index: u(block_fields[1]),
        parent_root: r(block_fields[2]),
        state_root: r(block_fields[3]),
        body_root,
    };
    Ok(HeadBlock { header, execution })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_merkleize_matches_the_dense_one() {
        let chunks: Vec<Root> = (0u8..5).map(|i| [i; 32]).collect();
        for limit in [0usize, 5, 8, 16, 1024] {
            assert_eq!(
                merkleize_sparse(&chunks, limit).unwrap(),
                ssz::merkleize_with_limit(&chunks, limit),
                "limit {limit}"
            );
        }
        assert_eq!(merkleize_sparse(&[], 4).unwrap(), ssz::merkleize_with_limit(&[], 4));
        assert!(merkleize_sparse(&chunks, 4).is_err());
    }

    #[test]
    fn byte_list_matches_the_light_client_helper() {
        for data in [&b""[..], b"abc", &[7u8; 32], &[9u8; 33]] {
            let ours = hash_tree_root(&Ty::ByteList(64), data).unwrap();
            assert_eq!(ours, ssz::byte_list_root(data, 2));
        }
    }

    #[test]
    fn bitlist_strips_its_delimiter() {
        // Bitlist[16] of length 3, bits 1,0,1: byte 0b0000_1101 (delimiter at bit 3).
        let root = hash_tree_root(&Ty::Bitlist(16), &[0b0000_1101]).unwrap();
        let expected = ssz::mix_in_length(&ssz::merkleize(&[ssz::padded_root(&[0b101])]), 3);
        assert_eq!(root, expected);
        // A whole byte of bits: the delimiter sits alone in a byte of its own.
        let root = hash_tree_root(&Ty::Bitlist(16), &[0xff, 0x01]).unwrap();
        let expected = ssz::mix_in_length(&ssz::merkleize(&[ssz::padded_root(&[0xff])]), 8);
        assert_eq!(root, expected);
        assert!(hash_tree_root(&Ty::Bitlist(16), &[0x00]).is_err());
        assert!(hash_tree_root(&Ty::Bitlist(4), &[0b0010_0000]).is_err());
    }

    #[test]
    fn the_header_schema_matches_the_typed_header() {
        let h = BeaconBlockHeader {
            slot: 7,
            proposer_index: 9,
            parent_root: [1; 32],
            state_root: [2; 32],
            body_root: [3; 32],
        };
        assert_eq!(hash_tree_root(&BEACON_BLOCK_HEADER, &h.encode()).unwrap(), h.hash_tree_root());
    }

    #[test]
    fn malformed_containers_are_refused_not_panicked_on() {
        let fields = [U64, Ty::ByteList(64), Ty::ByteList(64)];
        // Fixed part 16: u64 + two offsets.
        let mut ok = vec![0u8; 16];
        ok[8..12].copy_from_slice(&16u32.to_le_bytes());
        ok[12..16].copy_from_slice(&16u32.to_le_bytes());
        assert!(container_fields(&fields, &ok).is_ok());
        let mut bad_first = ok.clone();
        bad_first[8..12].copy_from_slice(&15u32.to_le_bytes());
        assert!(container_fields(&fields, &bad_first).is_err());
        let mut out_of_order = ok.clone();
        out_of_order.extend_from_slice(b"xy");
        out_of_order[8..12].copy_from_slice(&16u32.to_le_bytes());
        out_of_order[12..16].copy_from_slice(&40u32.to_le_bytes());
        assert!(container_fields(&fields, &out_of_order).is_err());
        assert!(container_fields(&fields, &ok[..10]).is_err());
        assert!(decode_signed_block(&[], BodyPreset::MAINNET).is_err());
        assert!(decode_signed_block(&[0u8; 200], BodyPreset::MAINNET).is_err());
    }
}
