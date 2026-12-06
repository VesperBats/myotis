//! The EEZ RollupX network **696991** (`rollupx.eez.dev`, settling on Ethereum
//! mainnet): its execution-layer profile. **DEV-ONLY**, like the rest of
//! [`super`]: the module exists only with the `eez-dev` feature, so tests and
//! examples see it and no release build does (docs/ideas/gnosis-eez.md §4).
//! Exposing the network is a later part of `feature/gnosis-eez` (#951).
//!
//! Every value here was checked against the live network, never taken on
//! faith:
//!
//! - **Network id, genesis, fork id.** Both pinned peers announced exactly these
//!   in their eth Status on 2026-12-05 (`examples/eez_probe.rs`), and the fork
//!   id is CRC32 of the genesis hash with no fork scheduled (pinned by a test
//!   below). The chain document activates every fork through Osaka at genesis
//!   (`config.*Block = 0`, `*Time = 0`), so a later fork changes the fork id
//!   and this profile with it.
//! - **Peers.** No discv4 crawl finds a node of this chain (2026-12-04: 748
//!   nodes dialled from the chain's seed and 20 public bootnodes, none on
//!   696991). The network's operators named the two below. Both served
//!   eth/71 + snap/1 and verified account, storage and bytecode proofs at the
//!   L2 finalized block on 2026-12-05. They run on ONE host: a single point of
//!   failure until the operators publish more.
//! - **Registry.** Rollup 2 at `0x4b27…402c` on mainnet. Its root slot held
//!   the L2 finalized block hash at L1 finalized on 2026-11-24 and again on
//!   2026-12-06 (L2 #1,672,470).
//! - **Fees.** On 2026-12-06 the base fee was 49 wei and the sequencer
//!   suggested a 0 tip, so the floor is 1 wei, not Gnosis's 0.001 gwei
//!   (20,000 times the base fee).

use std::time::Duration;

use super::Registry;
use crate::el::pool::{Enode, PoolConfig};
use crate::el::reader::{parse_enode, ElConfig};

/// The L2 chain id and eth network id.
pub const NETWORK_ID: u64 = 696_991;

/// The L2 genesis block hash (`eth` Status gate).
pub const GENESIS_HASH: [u8; 32] = [
    0xb6, 0xbd, 0x21, 0x0b, 0x7e, 0x82, 0x4a, 0x1a, 0xab, 0xc4, 0xc1, 0xae, 0x5b, 0x64, 0xf5, 0x64,
    0x37, 0x15, 0x44, 0x1b, 0x33, 0x2c, 0x71, 0x52, 0xe6, 0x41, 0xa3, 0x6b, 0xa0, 0x18, 0x35, 0xb2,
];

/// EIP-2124 fork hash: CRC32 of [`GENESIS_HASH`], no fork past genesis.
pub const FORK_ID_HASH: [u8; 4] = [0x74, 0x78, 0xb5, 0x63];

/// The settling chain: Ethereum mainnet.
pub const L1_CHAIN_ID: u64 = 1;

/// The L2's registry on mainnet: rollup 2 of the EEZ registry. The EEZL2
/// proxy on the L2 sits at the same address by design, so an address alone
/// never says which chain a proof is for.
pub const REGISTRY: Registry = Registry {
    address: [
        0x4b, 0x27, 0x60, 0xf8, 0x4b, 0x83, 0xd6, 0xb3, 0x82, 0x9e, 0x30, 0xa7, 0x57, 0x3b, 0x01, 0x72,
        0xb6, 0xd6, 0x40, 0x2c,
    ],
    rollup_id: 2,
};

/// The EEZ L2 system contract: the one `to` of a `0x45` native system
/// transaction. The proxy on the L2, at the registry's address (see
/// [`REGISTRY`]).
pub const L2_SYSTEM_CONTRACT: [u8; 20] = REGISTRY.address;

/// The rules of the zone's system transactions ([`super::tx`]).
pub const TX_RULES: super::tx::Rules =
    super::tx::Rules { chain_id: NETWORK_ID, native_system_to: L2_SYSTEM_CONTRACT };

/// The L2 block time (`blockIntervalSeconds`; measured: 41,256 blocks over
/// 82,512 s on 2026-12-05).
pub const BLOCK_TIME: Duration = Duration::from_secs(2);

/// The peers the network's operators named (2026-12-05): Nethermind EEZ
/// followers serving eth/68–72 and snap/1. Their UDP discovery port equals
/// the TCP one.
pub const PINNED_ENODES: [&str; 2] = [
    "enode://94c3e3ae1718f646508770483ce335175f97420fe635be7a545a739ab9981d06de2fb3d1ec37737ddfc55ad619f2b1d12922f48dbd15f44501b8f244c9f99d72@104.196.3.9:30313",
    "enode://72e6f2ba05261417b31e05c77713ac3a2c31c28cd3d260c61ba9319af2be239bd11b7a7d5f84435b409beb84d448750537f33bab5afc6ace2edaac7e274eea62@104.196.3.9:30323",
];

/// The EL port a node of this profile advertises: the next after Chiado's
/// 30306 in the engine's per-network sequence.
pub const LISTEN_PORT: u16 = 30307;

/// [`PINNED_ENODES`], parsed. Strict: a pin this module ships must parse
/// (a test holds it to that), so nothing is skipped silently here.
pub fn pinned_enodes() -> Vec<Enode> {
    PINNED_ENODES
        .iter()
        .map(|e| parse_enode(e).expect("a pinned RollupX enode parses (pinned by a test)"))
        .collect()
}

/// The EL profile of 696991: dial the pinned peers, and seed discv4 with
/// them too (their UDP port equals their TCP port), so the node joins their
/// table rather than a stranger's.
pub fn el_config() -> ElConfig {
    let boot_enodes = pinned_enodes();
    ElConfig {
        network_id: NETWORK_ID,
        genesis_hash: GENESIS_HASH,
        fork_id_hash: FORK_ID_HASH,
        fork_next: 0,
        bootnodes: boot_enodes.iter().map(|(addr, _)| *addr).collect(),
        discv4_port: 0,
        listen_port: LISTEN_PORT,
        pool_config: PoolConfig::default(),
        cache_path: None,
        log_index_path: None,
        min_suggested_tip_wei: 1,
        block_time: BLOCK_TIME,
        traffic: crate::traffic::TrafficMeter::new(),
        boot_enodes,
        // The operators publish no EIP-1459 tree.
        enr_tree_urls: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_id_is_crc32_of_the_genesis_hash() {
        let crc = myotis_core::forkid::crc32_update(0, &GENESIS_HASH);
        assert_eq!(crc.to_be_bytes(), FORK_ID_HASH);
    }

    #[test]
    fn every_pin_parses_and_seeds_discovery() {
        let cfg = el_config();
        assert_eq!(cfg.boot_enodes.len(), PINNED_ENODES.len());
        assert_eq!(cfg.bootnodes.len(), PINNED_ENODES.len());
        for ((addr, _), seed) in cfg.boot_enodes.iter().zip(&cfg.bootnodes) {
            assert_eq!(addr, seed);
        }
        assert_eq!(cfg.network_id, NETWORK_ID);
        assert_eq!(cfg.genesis_hash, GENESIS_HASH);
    }

    /// One block of `testdata/el/eez/rollupx-696991-blocks.txt`.
    struct VectorBlock {
        number: u64,
        hash: [u8; 32],
        header_rlp: Vec<u8>,
        txs: Vec<Vec<u8>>,
        receipts: Vec<Vec<u8>>,
        verified: bool,
    }

    fn unhex(s: &str) -> Vec<u8> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("vector hex"))
            .collect()
    }

    fn vector_blocks() -> Vec<VectorBlock> {
        const VECTORS: &str = include_str!("../../../../testdata/el/eez/rollupx-696991-blocks.txt");
        let mut blocks: Vec<VectorBlock> = Vec::new();
        for line in VECTORS.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
            let (k, v) = line.split_once('=').expect("key=value");
            if k == "block" {
                blocks.push(VectorBlock {
                    number: v.parse().expect("block number"),
                    hash: [0; 32],
                    header_rlp: Vec::new(),
                    txs: Vec::new(),
                    receipts: Vec::new(),
                    verified: false,
                });
                continue;
            }
            let b = blocks.last_mut().expect("a value before the first block=");
            match k {
                "hash" => b.hash = unhex(v).try_into().expect("32-byte hash"),
                "header_rlp" => b.header_rlp = unhex(v),
                "tx" => b.txs.push(unhex(v)),
                "receipt" => b.receipts.push(unhex(v)),
                "verified" => b.verified = v == "transactionsRoot,receiptsRoot",
                other => panic!("unknown vector key {other}"),
            }
        }
        blocks
    }

    /// The recorded blocks, re-checked from their bytes alone: the header's
    /// keccak is its hash and it decodes as block `number`; its
    /// transactionsRoot and receiptsRoot rebuild from the recorded lists.
    /// Today's code does both for `0x45` and `0x46` too: the roots are over
    /// the raw envelopes, whatever the type.
    #[test]
    fn golden_vectors_verify_header_and_roots() {
        use myotis_core::header::BlockHeader;
        use myotis_core::keccak::keccak256;
        use myotis_core::triehash;
        let blocks = vector_blocks();
        assert_eq!(blocks.len(), 5);
        for b in &blocks {
            assert!(b.verified, "block {} was recorded with a failure", b.number);
            assert_eq!(keccak256(&b.header_rlp), b.hash, "block {} header keccak", b.number);
            let header = BlockHeader::decode(&b.header_rlp).expect("a RollupX header decodes");
            assert_eq!(header.number, b.number);
            assert!(
                triehash::verify(b.txs.iter().map(Vec::as_slice), &header.transactions_root),
                "block {} transactionsRoot",
                b.number
            );
            assert_eq!(b.receipts.len(), b.txs.len(), "block {}: one receipt per tx", b.number);
            assert!(
                triehash::verify(b.receipts.iter().map(Vec::as_slice), &header.receipts_root),
                "block {} receiptsRoot",
                b.number
            );
        }
        // A tampered transaction no longer matches its block's root.
        let b = blocks.iter().find(|b| !b.txs.is_empty()).expect("a block with a tx");
        let header = BlockHeader::decode(&b.header_rlp).unwrap();
        let mut tampered = b.txs.clone();
        let last = tampered[0].len() - 1;
        tampered[0][last] ^= 1;
        assert!(!triehash::verify(tampered.iter().map(Vec::as_slice), &header.transactions_root));
    }

    /// The types the set was chosen for are in it: `0x45` (native system
    /// transaction), `0x46` (L1 history update), `0x02`, and an empty block.
    /// The mainnet decoder (`el::tx::decode_summary`) stays `None` for both
    /// EEZ types; `el::eez::tx` decodes and checks them, with the fields the
    /// sequencer's RPC showed for the same transactions, and a transaction's
    /// hash is the keccak of its raw envelope, as for every typed type.
    #[test]
    fn eez_types_decode_as_the_zone_shows_them() {
        use super::super::tx::{decode, EezTx, L1_HISTORY_CONTRACT, SYSTEM_SENDER};
        let blocks = vector_blocks();
        let types: Vec<u8> = blocks.iter().flat_map(|b| b.txs.iter().map(|t| t[0])).collect();
        assert_eq!(types.iter().filter(|t| **t == 0x45).count(), 2);
        assert_eq!(types.iter().filter(|t| **t == 0x46).count(), 1);
        assert_eq!(types.iter().filter(|t| **t == 0x02).count(), 1);
        assert!(blocks.iter().any(|b| b.txs.is_empty()));
        let mut seen = Vec::new();
        for b in &blocks {
            for tx in &b.txs {
                // The mainnet decoder never learns the EEZ types.
                let mainnet = crate::el::tx::decode_summary(tx);
                match tx[0] {
                    0x45 | 0x46 => {
                        assert!(mainnet.is_none(), "el::tx decodes 0x{:02x}", tx[0]);
                        let eez = decode(tx).unwrap_or_else(|e| panic!("block {}: {e}", b.number));
                        eez.check(&TX_RULES).unwrap_or_else(|e| panic!("block {}: {e}", b.number));
                        let s = eez.summary();
                        assert_eq!((s.from, s.nonce, s.gas_price, s.chain_id), (Some(SYSTEM_SENDER), 0, Some(0), Some(NETWORK_ID)));
                        seen.push((b.number, eez));
                    }
                    0x02 => assert!(mainnet.is_some(), "a 0x02 tx decodes"),
                    t => panic!("unexpected type 0x{t:02x} in the vector set"),
                }
            }
        }
        // Field values the sequencer's RPC showed for the same transactions
        // (2026-12-06).
        for (number, tx) in &seen {
            match (number, tx) {
                (1_201_932, EezTx::NativeSystem(n)) => {
                    assert_eq!((n.gas, n.to), (16_777_216, L2_SYSTEM_CONTRACT));
                    assert_eq!(n.value, 100_000_000_000_000u64.to_be_bytes()[2..].to_vec()); // 1e14 wei
                    assert_eq!((n.input.len(), &n.input[..4]), (772, &[0xc3, 0xfb, 0x5f, 0x3d][..]));
                }
                (1_645_416, EezTx::NativeSystem(n)) => {
                    assert!(n.value.is_empty());
                    assert_eq!(n.input.len(), 2020);
                }
                (1_672_395, EezTx::L1History(h)) => {
                    assert_eq!(h.version, 1);
                    assert_eq!(h.blocks.len(), 1);
                    assert_eq!(h.blocks[0].0, 26_570_806);
                    assert_eq!(h.blocks[0].1[..5], [0x35, 0x96, 0x04, 0x74, 0x5c]);
                    let s = tx.summary();
                    assert_eq!((s.to, s.gas), (Some(L1_HISTORY_CONTRACT), 2_000_000));
                }
                (n, t) => panic!("unexpected system tx 0x{:02x} at block {n}", t.ty()),
            }
        }
        assert_eq!(seen.len(), 3);
        // The hashes the sequencer's RPC gives these unsigned transactions
        // (eth_getBlockByNumber, 2026-12-06): keccak of the raw envelope, so
        // lookups by hash (part 5) need nothing EEZ-specific.
        let raw_of = |n: u64| &blocks.iter().find(|b| b.number == n).unwrap().txs[0];
        let hex = |h: [u8; 32]| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(myotis_core::keccak::keccak256(raw_of(1_201_932))), "955528c172d5e54575f52ac7a089295c2874835e63a0a9752f4f1518f099d13c");
        assert_eq!(hex(myotis_core::keccak::keccak256(raw_of(1_672_395))), "d54714627076111f97eb8b921d69e2a4648f061b35286b567a8bed80772fffc3");
        // Two native system transactions never share a source hash.
        let sources: Vec<_> = seen
            .iter()
            .filter_map(|(_, t)| match t {
                EezTx::NativeSystem(n) => Some(n.source_hash),
                _ => None,
            })
            .collect();
        assert_ne!(sources[0], sources[1]);
    }

    #[test]
    fn registry_slot_is_rollup_twos_root() {
        let hex: String = REGISTRY.root_slot().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "679795a0195a1b76cdebb7c51d74e058aee92919b8c3389af86ef24535e8a28d");
    }
}
