//! leanXMSS signature verification: one XMSS tree of height 32 over WOTS+C one-time
//! keys, every hash Keccak-256. Verification only; there is no signer here.
//!
//! Follows the scheme the specification pins (`py-lean-pq` 0.24.0, whose reference is
//! <https://github.com/ethereum/lean-xmss>). A signature is the leaf index (4 bytes,
//! LITTLE-endian in that version), the randomizer, 80 chain values and 32 siblings.
//! py-lean-pq 0.26.0 documents the leaf index as big-endian: when the specification
//! moves its pin, [`leaf_index`] is what changes.
//!
//! The checks consume public data only, so nothing here needs constant time.

use sha3::{Digest, Keccak256};

/// The Merkle root, then the public parameter.
pub const PUBKEY_SIZE: usize = 2 * N;
pub const SIGNATURE_SIZE: usize = CHAINS_AT + CHAINS * N + HEIGHT * N;
/// A signed message: a 32-byte signing root, then 8 zero bytes.
pub const MESSAGE_SIZE: usize = 40;

/// Bytes of a hash value.
const N: usize = 20;
/// Hash chains of a one-time key, one per 2-bit digit of the message digest.
const CHAINS: usize = 80;
/// Positions of a chain.
const CHAIN_LEN: u32 = 4;
/// The digit sum every signed digest has: it takes the place of a checksum, so
/// a digest with another sum is refused, whatever the chains say.
const TARGET_SUM: u32 = 160;
const HEIGHT: usize = 32;
/// Offset of the chain values: past the leaf index and the randomizer.
const CHAINS_AT: usize = 4 + N;

/// FIPS 205's pure framing of the context string: 0, its length, the string.
const FRAME: &[u8; 20] = b"\x00\x12leanXMSS:h32w4T160";

// Address types, FIPS 205's numbering.
const ADRS_CHAIN: u8 = 0;
const ADRS_WOTS_PK: u8 = 1;
const ADRS_TREE: u8 = 2;

const _: () = assert!(SIGNATURE_SIZE == 2264 && PUBKEY_SIZE == 40);

type Node = [u8; N];

/// `P | ADRSc`: the public parameter, then the 22-byte compressed address at layer 0
/// and tree 0, both of which stay zero. The input of every hash but the digest's
/// starts with it.
fn keyed(param: &[u8], typ: u8, words: [u32; 3]) -> Keccak256 {
    let mut adrs = [0u8; 22];
    adrs[9] = typ;
    for (i, word) in words.iter().enumerate() {
        adrs[10 + 4 * i..14 + 4 * i].copy_from_slice(&word.to_be_bytes());
    }
    let mut h = Keccak256::new();
    h.update(param);
    h.update(adrs);
    h
}

fn truncated(h: Keccak256) -> Node {
    let full = h.finalize();
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

fn leaf_index(signature: &[u8; SIGNATURE_SIZE]) -> u32 {
    u32::from_le_bytes([signature[0], signature[1], signature[2], signature[3]])
}

/// Whether `signature` signs `message` under `pubkey`, at the leaf the signature carries.
pub fn verify(
    pubkey: &[u8; PUBKEY_SIZE],
    message: &[u8; MESSAGE_SIZE],
    signature: &[u8; SIGNATURE_SIZE],
) -> bool {
    let (root, param) = pubkey.split_at(N);
    let leaf = leaf_index(signature);

    // The digest binds the randomizer, the key, the message and the leaf.
    let mut h = Keccak256::new();
    h.update(&signature[4..CHAINS_AT]);
    h.update(param);
    h.update(root);
    h.update(FRAME);
    h.update(message);
    h.update(leaf.to_be_bytes());
    let digest = h.finalize();
    // Digit i: two bits, most significant first within a byte.
    let digit = |i: usize| u32::from((digest[i / 4] >> (6 - 2 * (i % 4))) & 3);
    if (0..CHAINS).map(digit).sum::<u32>() != TARGET_SUM {
        return false;
    }

    // Walk each chain from its digit to its end; the ends hash to the leaf.
    let (chains, path) = signature[CHAINS_AT..].split_at(CHAINS * N);
    let mut ends = keyed(param, ADRS_WOTS_PK, [leaf, 0, 0]);
    for (i, start) in chains.chunks_exact(N).enumerate() {
        let mut value = [0u8; N];
        value.copy_from_slice(start);
        for step in digit(i)..CHAIN_LEN - 1 {
            let mut h = keyed(param, ADRS_CHAIN, [leaf, i as u32, step]);
            h.update(value);
            value = truncated(h);
        }
        ends.update(value);
    }
    let mut node = truncated(ends);

    for (level, sibling) in path.chunks_exact(N).enumerate() {
        // The address names the parent: its height and its index there. 64-bit,
        // because the shift reaches 32 at the root.
        let height = level as u32 + 1;
        let parent = (u64::from(leaf) >> height) as u32;
        let mut h = keyed(param, ADRS_TREE, [0, height, parent]);
        if (leaf >> level) & 1 == 0 {
            h.update(node);
            h.update(sibling);
        } else {
            h.update(sibling);
            h.update(node);
        }
        node = truncated(h);
    }
    node[..] == *root
}
