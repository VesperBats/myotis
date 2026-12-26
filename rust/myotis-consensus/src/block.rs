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

/// `ZERO_HASHES[d]`: the root of a full zero subtree of depth `d` (`d` ≤ 64),
/// the SSZ constants; `zero_hashes_are_the_computed_ones` pins them.
const ZERO_HASHES: [Root; 65] = [
    *b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    *b"\xf5\xa5\xfd\x42\xd1\x6a\x20\x30\x27\x98\xef\x6e\xd3\x09\x97\x9b\x43\x00\x3d\x23\x20\xd9\xf0\xe8\xea\x98\x31\xa9\x27\x59\xfb\x4b",
    *b"\xdb\x56\x11\x4e\x00\xfd\xd4\xc1\xf8\x5c\x89\x2b\xf3\x5a\xc9\xa8\x92\x89\xaa\xec\xb1\xeb\xd0\xa9\x6c\xde\x60\x6a\x74\x8b\x5d\x71",
    *b"\xc7\x80\x09\xfd\xf0\x7f\xc5\x6a\x11\xf1\x22\x37\x06\x58\xa3\x53\xaa\xa5\x42\xed\x63\xe4\x4c\x4b\xc1\x5f\xf4\xcd\x10\x5a\xb3\x3c",
    *b"\x53\x6d\x98\x83\x7f\x2d\xd1\x65\xa5\x5d\x5e\xea\xe9\x14\x85\x95\x44\x72\xd5\x6f\x24\x6d\xf2\x56\xbf\x3c\xae\x19\x35\x2a\x12\x3c",
    *b"\x9e\xfd\xe0\x52\xaa\x15\x42\x9f\xae\x05\xba\xd4\xd0\xb1\xd7\xc6\x4d\xa6\x4d\x03\xd7\xa1\x85\x4a\x58\x8c\x2c\xb8\x43\x0c\x0d\x30",
    *b"\xd8\x8d\xdf\xee\xd4\x00\xa8\x75\x55\x96\xb2\x19\x42\xc1\x49\x7e\x11\x4c\x30\x2e\x61\x18\x29\x0f\x91\xe6\x77\x29\x76\x04\x1f\xa1",
    *b"\x87\xeb\x0d\xdb\xa5\x7e\x35\xf6\xd2\x86\x67\x38\x02\xa4\xaf\x59\x75\xe2\x25\x06\xc7\xcf\x4c\x64\xbb\x6b\xe5\xee\x11\x52\x7f\x2c",
    *b"\x26\x84\x64\x76\xfd\x5f\xc5\x4a\x5d\x43\x38\x51\x67\xc9\x51\x44\xf2\x64\x3f\x53\x3c\xc8\x5b\xb9\xd1\x6b\x78\x2f\x8d\x7d\xb1\x93",
    *b"\x50\x6d\x86\x58\x2d\x25\x24\x05\xb8\x40\x01\x87\x92\xca\xd2\xbf\x12\x59\xf1\xef\x5a\xa5\xf8\x87\xe1\x3c\xb2\xf0\x09\x4f\x51\xe1",
    *b"\xff\xff\x0a\xd7\xe6\x59\x77\x2f\x95\x34\xc1\x95\xc8\x15\xef\xc4\x01\x4e\xf1\xe1\xda\xed\x44\x04\xc0\x63\x85\xd1\x11\x92\xe9\x2b",
    *b"\x6c\xf0\x41\x27\xdb\x05\x44\x1c\xd8\x33\x10\x7a\x52\xbe\x85\x28\x68\x89\x0e\x43\x17\xe6\xa0\x2a\xb4\x76\x83\xaa\x75\x96\x42\x20",
    *b"\xb7\xd0\x5f\x87\x5f\x14\x00\x27\xef\x51\x18\xa2\x24\x7b\xbb\x84\xce\x8f\x2f\x0f\x11\x23\x62\x30\x85\xda\xf7\x96\x0c\x32\x9f\x5f",
    *b"\xdf\x6a\xf5\xf5\xbb\xdb\x6b\xe9\xef\x8a\xa6\x18\xe4\xbf\x80\x73\x96\x08\x67\x17\x1e\x29\x67\x6f\x8b\x28\x4d\xea\x6a\x08\xa8\x5e",
    *b"\xb5\x8d\x90\x0f\x5e\x18\x2e\x3c\x50\xef\x74\x96\x9e\xa1\x6c\x77\x26\xc5\x49\x75\x7c\xc2\x35\x23\xc3\x69\x58\x7d\xa7\x29\x37\x84",
    *b"\xd4\x9a\x75\x02\xff\xcf\xb0\x34\x0b\x1d\x78\x85\x68\x85\x00\xca\x30\x81\x61\xa7\xf9\x6b\x62\xdf\x9d\x08\x3b\x71\xfc\xc8\xf2\xbb",
    *b"\x8f\xe6\xb1\x68\x92\x56\xc0\xd3\x85\xf4\x2f\x5b\xbe\x20\x27\xa2\x2c\x19\x96\xe1\x10\xba\x97\xc1\x71\xd3\xe5\x94\x8d\xe9\x2b\xeb",
    *b"\x8d\x0d\x63\xc3\x9e\xba\xde\x85\x09\xe0\xae\x3c\x9c\x38\x76\xfb\x5f\xa1\x12\xbe\x18\xf9\x05\xec\xac\xfe\xcb\x92\x05\x76\x03\xab",
    *b"\x95\xee\xc8\xb2\xe5\x41\xca\xd4\xe9\x1d\xe3\x83\x85\xf2\xe0\x46\x61\x9f\x54\x49\x6c\x23\x82\xcb\x6c\xac\xd5\xb9\x8c\x26\xf5\xa4",
    *b"\xf8\x93\xe9\x08\x91\x77\x75\xb6\x2b\xff\x23\x29\x4d\xbb\xe3\xa1\xcd\x8e\x6c\xc1\xc3\x5b\x48\x01\x88\x7b\x64\x6a\x6f\x81\xf1\x7f",
    *b"\xcd\xdb\xa7\xb5\x92\xe3\x13\x33\x93\xc1\x61\x94\xfa\xc7\x43\x1a\xbf\x2f\x54\x85\xed\x71\x1d\xb2\x82\x18\x3c\x81\x9e\x08\xeb\xaa",
    *b"\x8a\x8d\x7f\xe3\xaf\x8c\xaa\x08\x5a\x76\x39\xa8\x32\x00\x14\x57\xdf\xb9\x12\x8a\x80\x61\x14\x2a\xd0\x33\x56\x29\xff\x23\xff\x9c",
    *b"\xfe\xb3\xc3\x37\xd7\xa5\x1a\x6f\xbf\x00\xb9\xe3\x4c\x52\xe1\xc9\x19\x5c\x96\x9b\xd4\xe7\xa0\xbf\xd5\x1d\x5c\x5b\xed\x9c\x11\x67",
    *b"\xe7\x1f\x0a\xa8\x3c\xc3\x2e\xdf\xbe\xfa\x9f\x4d\x3e\x01\x74\xca\x85\x18\x2e\xec\x9f\x3a\x09\xf6\xa6\xc0\xdf\x63\x77\xa5\x10\xd7",
    *b"\x31\x20\x6f\xa8\x0a\x50\xbb\x6a\xbe\x29\x08\x50\x58\xf1\x62\x12\x21\x2a\x60\xee\xc8\xf0\x49\xfe\xcb\x92\xd8\xc8\xe0\xa8\x4b\xc0",
    *b"\x21\x35\x2b\xfe\xcb\xed\xdd\xe9\x93\x83\x9f\x61\x4c\x3d\xac\x0a\x3e\xe3\x75\x43\xf9\xb4\x12\xb1\x61\x99\xdc\x15\x8e\x23\xb5\x44",
    *b"\x61\x9e\x31\x27\x24\xbb\x6d\x7c\x31\x53\xed\x9d\xe7\x91\xd7\x64\xa3\x66\xb3\x89\xaf\x13\xc5\x8b\xf8\xa8\xd9\x04\x81\xa4\x67\x65",
    *b"\x7c\xdd\x29\x86\x26\x82\x50\x62\x8d\x0c\x10\xe3\x85\xc5\x8c\x61\x91\xe6\xfb\xe0\x51\x91\xbc\xc0\x4f\x13\x3f\x2c\xea\x72\xc1\xc4",
    *b"\x84\x89\x30\xbd\x7b\xa8\xca\xc5\x46\x61\x07\x21\x13\xfb\x27\x88\x69\xe0\x7b\xb8\x58\x7f\x91\x39\x29\x33\x37\x4d\x01\x7b\xcb\xe1",
    *b"\x88\x69\xff\x2c\x22\xb2\x8c\xc1\x05\x10\xd9\x85\x32\x92\x80\x33\x28\xbe\x4f\xb0\xe8\x04\x95\xe8\xbb\x8d\x27\x1f\x5b\x88\x96\x36",
    *b"\xb5\xfe\x28\xe7\x9f\x1b\x85\x0f\x86\x58\x24\x6c\xe9\xb6\xa1\xe7\xb4\x9f\xc0\x6d\xb7\x14\x3e\x8f\xe0\xb4\xf2\xb0\xc5\x52\x3a\x5c",
    *b"\x98\x5e\x92\x9f\x70\xaf\x28\xd0\xbd\xd1\xa9\x0a\x80\x8f\x97\x7f\x59\x7c\x7c\x77\x8c\x48\x9e\x98\xd3\xbd\x89\x10\xd3\x1a\xc0\xf7",
    *b"\xc6\xf6\x7e\x02\xe6\xe4\xe1\xbd\xef\xb9\x94\xc6\x09\x89\x53\xf3\x46\x36\xba\x2b\x6c\xa2\x0a\x47\x21\xd2\xb2\x6a\x88\x67\x22\xff",
    *b"\x1c\x9a\x7e\x5f\xf1\xcf\x48\xb4\xad\x15\x82\xd3\xf4\xe4\xa1\x00\x4f\x3b\x20\xd8\xc5\xa2\xb7\x13\x87\xa4\x25\x4a\xd9\x33\xeb\xc5",
    *b"\x2f\x07\x5a\xe2\x29\x64\x6b\x6f\x6a\xed\x19\xa5\xe3\x72\xcf\x29\x50\x81\x40\x1e\xb8\x93\xff\x59\x9b\x3f\x9a\xcc\x0c\x0d\x3e\x7d",
    *b"\x32\x89\x21\xde\xb5\x96\x12\x07\x68\x01\xe8\xcd\x61\x59\x21\x07\xb5\xc6\x7c\x79\xb8\x46\x59\x5c\xc6\x32\x0c\x39\x5b\x46\x36\x2c",
    *b"\xbf\xb9\x09\xfd\xb2\x36\xad\x24\x11\xb4\xe4\x88\x38\x10\xa0\x74\xb8\x40\x46\x46\x89\x98\x6c\x3f\x8a\x80\x91\x82\x7e\x17\xc3\x27",
    *b"\x55\xd8\xfb\x36\x87\xba\x3b\xa4\x9f\x34\x2c\x77\xf5\xa1\xf8\x9b\xec\x83\xd8\x11\x44\x6e\x1a\x46\x71\x39\x21\x3d\x64\x0b\x6a\x74",
    *b"\xf7\x21\x0d\x4f\x8e\x7e\x10\x39\x79\x0e\x7b\xf4\xef\xa2\x07\x55\x5a\x10\xa6\xdb\x1d\xd4\xb9\x5d\xa3\x13\xaa\xa8\x8b\x88\xfe\x76",
    *b"\xad\x21\xb5\x16\xcb\xc6\x45\xff\xe3\x4a\xb5\xde\x1c\x8a\xef\x8c\xd4\xe7\xf8\xd2\xb5\x1e\x8e\x14\x56\xad\xc7\x56\x3c\xda\x20\x6f",
    *b"\x6b\xfe\x8d\x2b\xcc\x42\x37\xb7\x4a\x50\x47\x05\x8e\xf4\x55\x33\x9e\xcd\x73\x60\xcb\x63\xbf\xbb\x8e\xe5\x44\x8e\x64\x30\xba\x04",
    *b"\xa7\xf2\x3c\xe9\x18\x17\x40\xdc\x22\x0c\x81\x47\x82\x65\x4f\xee\x6a\xce\xb9\xf1\xec\x92\x22\xc4\xe2\x46\x7d\x0a\xb1\x68\x08\x37",
    *b"\xae\xf9\x47\x6c\x89\x59\x0a\x2c\x8c\xc9\xb3\xb7\x4f\x49\x67\xc7\x57\xc4\x9d\x98\x66\xa4\x4b\xac\xf2\x1f\xa2\xed\x67\x5d\xdf\xa2",
    *b"\x9a\x42\xbc\xad\x82\xf6\xa9\xe4\x12\x84\xd8\x08\xea\xd3\x19\xf2\x9f\x3b\x08\x20\x9d\x68\x0f\x0e\x2c\xe7\x15\x10\xd0\x71\xe2\x05",
    *b"\xd1\xa6\x6d\x35\x4a\x67\xb9\xcf\x17\x95\x71\xd8\xe5\xf9\x77\x92\x71\x6e\x8d\xd4\xec\x44\x19\x68\x39\xa3\xf7\xc6\xb7\x4f\x8b\xac",
    *b"\xfa\xfa\x30\x25\xf2\xf8\x95\x09\xc2\xc7\x1c\x74\xfb\xa0\xcd\x92\x85\x8e\xf4\x9b\x07\x80\xfb\x54\x79\x74\x6c\x8a\x9b\xfc\xb3\x46",
    *b"\x33\x34\xa7\xc1\xe7\xf6\x70\x5a\xa6\x01\x1a\x6a\x94\x96\x45\x01\x6d\xb4\xac\xde\x0c\xa9\xab\xd6\x6d\xc7\x9d\x82\x66\x42\x30\x56",
    *b"\x07\x96\xfd\x75\x66\x4f\xae\xf7\x44\xee\x4e\x52\xd7\x27\x1e\x2b\xbb\x76\x9f\x91\xed\x6f\x9b\x74\xd8\xb6\x94\xf5\x66\x06\x85\x2c",
    *b"\x7b\xa3\xae\x4a\x41\x7f\xe8\x54\x5b\x14\x2b\xc8\x9f\x4a\xdc\xd7\xae\x13\x94\x1c\xba\xb7\x75\x0b\x83\xe9\xf0\xa6\x6d\x16\xbe\x64",
    *b"\x78\x8f\xaf\xcc\x4a\xa5\x20\x39\x9a\xdb\xae\xd1\x95\xf8\xb1\x2c\x4e\xb3\x1e\xc1\x01\x68\xe5\x0a\xab\xc6\x59\xa6\xae\xa5\x16\xdc",
    *b"\xe8\x33\xd7\xa6\x71\x60\xe6\x8b\xf4\xc9\x04\x4a\x53\x07\x7d\xf2\x72\x7a\xd0\x0c\xf3\x6f\x49\x49\xc7\xb6\x81\xa9\x12\x14\x0c\xbb",
    *b"\x30\x9e\xab\xf0\x95\xdc\x67\x14\xf9\xf4\xd8\x64\xbb\xa5\xaf\xfa\xe0\xb3\x5a\xe2\xf5\xe3\x56\x5b\xcc\x3a\x47\xb2\x12\x76\x77\x01",
    *b"\x22\x6a\x8e\xbe\xfa\x28\x86\x65\xa6\x44\xa5\x02\x73\x33\x5e\xfb\xb6\x10\x51\x0f\x24\x1b\x5b\x72\x0c\x8a\x36\x8d\x59\xa6\x9a\x5d",
    *b"\x41\xab\xfd\x99\x54\x25\x82\x76\x25\x93\x81\x31\xaf\x0c\x4f\x33\xfe\x0b\xd4\x68\x8c\x22\x2c\x21\xfa\x9d\xa8\xe8\x9c\xaa\x03\xf8",
    *b"\x44\x2c\x64\x2e\xf5\x0f\xa1\xa6\x67\xa6\xe6\xd1\x05\xc7\x7c\x5c\xc3\xfe\xc8\xd7\xaa\x25\x70\xcf\x1a\x30\x77\xb5\x03\xc3\x80\x69",
    *b"\xa0\xa0\x8d\xfc\x9b\x42\xd9\x6c\x2d\xe1\x9b\x6d\x12\x7b\x8a\xe1\x36\xdd\xcf\x3e\x5a\xd0\xdc\xe4\x22\xc4\x5a\x56\xf6\x1f\x6a\x74",
    *b"\x7d\x34\x83\x82\xaf\x09\x6d\xbe\x0b\xf0\x86\xc7\xbb\x39\xb2\xa2\xc0\xbc\x36\xb6\x21\xab\x0c\x73\x8e\x98\x85\xd7\x31\xd8\x17\x40",
    *b"\x3a\xb1\x34\x75\x1d\x19\x12\x69\x02\x6c\x86\x99\x4e\xaa\x8b\x43\xa8\x3b\x4a\xd1\xf6\xd0\xe7\x73\x81\xc4\xe2\x97\x4a\xfb\xc8\xf6",
    *b"\x9a\x74\x52\x61\x1d\xb2\xd2\x3e\xae\x26\xf9\xbd\xbb\x88\x95\x8e\xf4\x4c\x64\xd0\xfe\x98\x7b\xe9\xf7\x26\xad\xf9\x38\xf5\x0f\x6c",
    *b"\x72\x5c\x7f\x81\x60\x37\xbf\xe4\x52\xcd\x1e\x7b\xa3\x5a\xc4\x7e\xdc\xb4\x9a\x9a\x2b\x27\xae\xca\x70\xdc\xe4\x83\xcb\x7d\xed\x1f",
    *b"\x2c\xea\x1a\xf5\x1f\xb2\x8b\x62\x88\x7c\x39\x99\x8a\xc9\xfe\xf4\xdf\xde\xda\x1f\x07\xe0\x71\xba\x55\x8a\x17\x3a\xfd\x06\xcb\xc3",
    *b"\xff\x1d\x59\xf9\x8b\x6c\x55\x1d\x95\x08\x93\x57\x05\x7d\x5c\x8b\xe2\x64\x02\x27\x9e\x9d\xf0\xb1\xdf\x1a\x10\xb7\x2b\xf3\x92\x7f",
    *b"\x2f\x8a\x18\x1f\x7c\x99\xdd\x21\x5a\x75\x29\xbf\xe2\x96\xa9\x60\x3a\x14\x46\x73\x71\x86\xd2\x1a\xeb\x8b\xc7\xae\x59\xe1\xfd\x21",
    *b"\xec\xc5\x02\xc9\xb1\x14\x5f\x39\x50\xcb\x7d\x3e\x38\x42\x44\x6f\x81\xa4\xf0\xdf\x1d\xf5\x37\xce\xe1\x39\xef\x64\xea\x98\x4b\xd9",
    *b"\xc8\x85\xc2\x36\x14\x02\x49\xc9\xe1\x64\x0e\x5e\x99\xfb\x97\x2d\x81\xfb\xb3\x1e\xa5\xe2\x9f\xbd\xde\x06\x36\x27\xf0\xd6\xbd\xc8",
];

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
    let zero = &ZERO_HASHES[..=depth];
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
/// The most transactions a gossiped block may carry here. Every transaction
/// costs at least 21,000 gas, so this is a block of over 680M gas — far above
/// any gas limit in use — while it keeps a crafted list of a million empty
/// entries (the type's own limit, about 200 KB compressed) from costing
/// millions of hashes. A block over it gets no early head; nothing else reads
/// this decoder.
pub const MAX_EARLY_HEAD_TRANSACTIONS: usize = 1 << 15;

pub fn decode_signed_block(data: &[u8], preset: BodyPreset) -> Result<HeadBlock, SszError> {
    // SignedBeaconBlock { message: BeaconBlock (variable), signature: Bytes96 }
    let outer = container_fields(&[Ty::ByteList(usize::MAX), B96], data)?;
    let block = outer[0];
    // BeaconBlock { slot, proposer_index, parent_root, state_root, body }
    let block_fields = container_fields(&[U64, U64, B32, B32, Ty::ByteList(usize::MAX)], block)?;
    let body = block_fields[4];

    let fields = body_fields(preset.max_blob_commitments_per_block);
    let parts = container_fields(&fields, body)?;

    // The payload's shape first, and its cheap limits, before any hashing:
    // the transactions are hashed last, so nothing malformed elsewhere in the
    // block costs their hash.
    let withdrawals: &'static Ty = match preset.max_withdrawals_per_payload {
        16 => &WITHDRAWALS_16,
        8 => &WITHDRAWALS_8,
        n => return err(format!("no withdrawals schema for a limit of {n}")),
    };
    let payload_ty = execution_payload(withdrawals);
    let p = container_fields(&payload_ty, parts[PAYLOAD_FIELD])?;
    if p[10].len() > 32 {
        return err("extra_data over 32 bytes");
    }
    let Ty::List(tx_ty, _) = payload_ty[13] else {
        unreachable!("transactions is a list");
    };
    let txs = elements(tx_ty, p[13])?;
    if txs.len() > MAX_EARLY_HEAD_TRANSACTIONS {
        return err(format!("{} transactions, over the early head's {MAX_EARLY_HEAD_TRANSACTIONS}", txs.len()));
    }
    if txs.iter().any(|t| t.is_empty()) {
        return err("an empty transaction");
    }

    let mut roots = Vec::with_capacity(fields.len());
    for (i, (f, d)) in fields.iter().zip(parts.iter()).enumerate() {
        if i == PAYLOAD_FIELD {
            roots.push([0u8; 32]); // filled below
        } else {
            roots.push(hash_tree_root(f, d)?);
        }
    }

    let r = |d: &[u8]| -> Root { d.try_into().expect("Bytes32 field") };
    let u = |d: &[u8]| -> u64 { u64::from_le_bytes(d.try_into().expect("uint64 field")) };
    let withdrawals_root = hash_tree_root(&payload_ty[14], p[14])?;
    let transactions_root = hash_tree_root(&payload_ty[13], p[13])?;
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
        transactions_root,
        withdrawals_root,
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
    fn zero_hashes_are_the_computed_ones() {
        let mut z = [0u8; 32];
        for (d, want) in ZERO_HASHES.iter().enumerate() {
            assert_eq!(&z, want, "depth {d}");
            z = ssz::sha256_pair(&z, &z);
        }
    }

    #[test]
    fn transaction_lists_are_bounded_before_they_are_hashed() {
        let Ty::List(tx_ty, _) = TRANSACTIONS else { unreachable!() };
        // A list of n empty transactions: n offsets, all pointing at the end.
        let list = |n: usize, len: usize| -> Vec<u8> {
            let mut out = Vec::new();
            for i in 0..n {
                out.extend_from_slice(&((4 * n + i * len) as u32).to_le_bytes());
            }
            out.extend(core::iter::repeat_n(0xabu8, n * len));
            out
        };
        assert_eq!(elements(tx_ty, &list(3, 0)).unwrap().iter().filter(|t| t.is_empty()).count(), 3);
        assert_eq!(elements(tx_ty, &list(3, 2)).unwrap().len(), 3);
    }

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
