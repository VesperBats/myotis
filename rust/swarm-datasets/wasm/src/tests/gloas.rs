//! A made-up light client across mainnet's Gloas fork (epoch 505,600), for the Node tests of
//! what the browser readers do there: two sync committees with real signatures, over synthetic
//! state and body trees that hold the proven leaves alone. Real mainnet objects of the fork
//! replace it once there are any. `E2S_REGENERATE=1 cargo test -p myotis-swarm-wasm` writes the
//! fixtures.

use std::collections::BTreeMap;

use blst::min_pk::{AggregatePublicKey, AggregateSignature, SecretKey};
use myotis_consensus::spec;
use myotis_consensus::ssz::{Root, sha256_pair};
use myotis_consensus::types::{BeaconBlockHeader, ExecutionPayloadHeader, SyncCommittee};
use myotis_consensus::verify::{compute_domain, compute_signing_root};
use myotis_swarm_reader::alloy_consensus::Header;
use myotis_swarm_reader::blocks1::codec::FileRef;
use myotis_swarm_reader::blocks1::layout::{
    Anchor, EndRecord, HeaderRecord, OriginRecord, end_id, header_id, origin_id,
};
use myotis_swarm_reader::chain::ChainSpec;

use super::*;

/// The signatures' ciphersuite (myotis-bls's `DST`).
const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
/// The fork's first slot, which is period 1,975's.
const FORK: u64 = 505_600 * 32;
/// The last period before it, and its first slot.
const PERIOD: u64 = 1_974;
const START: u64 = PERIOD * 8_192;
/// `historical_summaries` in an Electra or Fulu state: field 27, six levels down.
const SUMMARIES_GINDEX: u64 = 64 + 27;

/// The nodes of a Merkle tree at the given generalized indices, every other subtree zero.
struct Tree(BTreeMap<u64, Root>);

impl Tree {
    fn new(leaves: &[(u64, Root)]) -> Self {
        Self(leaves.iter().copied().collect())
    }

    fn node(&self, g: u64) -> Root {
        if let Some(v) = self.0.get(&g) {
            return *v;
        }
        let below = |mut k: u64| {
            while k > g {
                k /= 2;
            }
            k == g
        };
        if self.0.keys().any(|k| below(*k)) {
            sha256_pair(&self.node(2 * g), &self.node(2 * g + 1))
        } else {
            [0; 32]
        }
    }

    fn branch(&self, mut g: u64) -> Vec<u8> {
        let mut out = Vec::new();
        while g > 1 {
            out.extend(self.node(g ^ 1));
            g /= 2;
        }
        out
    }
}

struct Committee {
    keys: Vec<SecretKey>,
    ssz: Vec<u8>,
    root: Root,
}

impl Committee {
    fn new(seed: u64) -> Self {
        let keys: Vec<SecretKey> = (0..512u64)
            .map(|i| {
                let mut ikm = [0; 32];
                ikm[..8].copy_from_slice(&(seed + i).to_le_bytes());
                SecretKey::key_gen(&ikm, &[]).unwrap()
            })
            .collect();
        let points: Vec<_> = keys.iter().map(SecretKey::sk_to_pk).collect();
        let all: Vec<_> = points.iter().collect();
        let sum = AggregatePublicKey::aggregate(&all, false).unwrap();
        let mut ssz: Vec<u8> = points.iter().flat_map(|p| p.compress()).collect();
        ssz.extend(sum.to_public_key().compress());
        let root = SyncCommittee::decode(&ssz).unwrap().hash_tree_root();
        Self { keys, ssz, root }
    }

    /// The `SyncAggregate` of all members over `beacon`, signed at `slot`, and that slot.
    fn sign(&self, beacon: &BeaconBlockHeader, slot: u64) -> Vec<u8> {
        let spec = ChainSpec::known(1).unwrap();
        // The fork version of the slot before the signature's.
        let version = spec.fork_version_at(slot - 1);
        let gvr = spec.genesis_validators_root.0;
        let domain = compute_domain(&spec::DOMAIN_SYNC_COMMITTEE, &version, &gvr);
        let message = compute_signing_root(&beacon.hash_tree_root(), &domain);
        let sign = |k: &SecretKey| k.sign(&message, DST, &[]);
        let all: Vec<_> = self.keys.iter().map(sign).collect();
        let sum = AggregateSignature::aggregate(&all.iter().collect::<Vec<_>>(), false).unwrap();
        let mut out = vec![0xff; 64];
        out.extend(sum.to_signature().compress());
        out.extend(slot.to_le_bytes());
        out
    }
}

/// A light-client header: its beacon header and its SSZ.
struct LcHeader {
    beacon: BeaconBlockHeader,
    ssz: Vec<u8>,
}

fn beacon(slot: u64, state_root: Root, body_root: Root) -> BeaconBlockHeader {
    BeaconBlockHeader {
        slot,
        proposer_index: 0,
        parent_root: [0; 32],
        state_root,
        body_root,
    }
}

/// Before Gloas: with the payload header (Deneb's fields, no extra data) of `block`.
fn fulu(slot: u64, state_root: Root, block: &Header) -> LcHeader {
    let mut payload = vec![0; 584];
    payload[404..412].copy_from_slice(&block.number.to_le_bytes());
    payload[428..436].copy_from_slice(&block.timestamp.to_le_bytes());
    payload[436..440].copy_from_slice(&584u32.to_le_bytes());
    payload[472..504].copy_from_slice(block.hash_slow().as_slice());
    let g = spec::EXECUTION_PAYLOAD_GINDEX;
    let root = ExecutionPayloadHeader::decode(&payload).unwrap();
    let body = Tree::new(&[(g, root.hash_tree_root())]);
    let beacon = beacon(slot, state_root, body.node(1));
    let mut ssz = beacon.encode().to_vec();
    ssz.extend(244u32.to_le_bytes());
    ssz.extend(body.branch(g));
    ssz.extend(payload);
    LcHeader { beacon, ssz }
}

/// In Gloas: with the execution block's hash alone.
fn gloas(slot: u64, state_root: Root) -> LcHeader {
    let (g, hash) = (spec::EXECUTION_BLOCK_HASH_GINDEX_GLOAS, [0xee; 32]);
    let body = Tree::new(&[(g, hash)]);
    let beacon = beacon(slot, state_root, body.node(1));
    let mut ssz = beacon.encode().to_vec();
    ssz.extend(hash);
    ssz.extend(body.branch(g));
    LcHeader { beacon, ssz }
}

/// The fixed part's pieces, then `tail`'s: a 0-length piece of the former is the offset of the
/// next one of the latter.
fn container(fixed: &[&[u8]], tail: &[&[u8]]) -> Vec<u8> {
    let size = |p: &&[u8]| if p.is_empty() { 4 } else { p.len() };
    let mut at: usize = fixed.iter().map(size).sum();
    let (mut out, mut tails) = (Vec::new(), tail.iter());
    for piece in fixed {
        if piece.is_empty() {
            out.extend((at as u32).to_le_bytes());
            at += tails.next().unwrap().len();
        } else {
            out.extend(*piece);
        }
    }
    tail.iter().for_each(|t| out.extend(*t));
    out
}

/// A finality update before Gloas, attested two epochs after `finalized` by `signers`.
fn fulu_finality(signers: &Committee, finalized: &LcHeader, block: &Header) -> Vec<u8> {
    let g = spec::finalized_root_gindex(7);
    let state = Tree::new(&[(g, finalized.beacon.hash_tree_root())]);
    let slot = finalized.beacon.slot + 64;
    let attested = fulu(slot, state.node(1), block);
    let signed = signers.sign(&attested.beacon, slot + 1);
    container(
        &[&[], &[], &state.branch(g), &signed],
        &[&attested.ssz, &finalized.ssz],
    )
}

/// An execution block in beacon slot `slot`.
fn block(number: u64, slot: u64) -> Header {
    Header {
        number,
        timestamp: 1_606_824_023 + 12 * slot,
        ..Default::default()
    }
}

/// `address ‖ length (u32 LE) ‖ wire`.
fn put_soc(out: &mut Vec<u8>, key: &SigningKey, id: B256, payload: &[u8]) {
    let wire = sign_by(key, id, payload);
    out.extend(soc::soc_address(&id, &owner_of(key)).0);
    out.extend((wire.len() as u32).to_le_bytes());
    out.extend(wire);
}

/// The records a reader finds in period 1,975, signed by the test key:
///
/// - lc1: bootstrap and update of period 1,974; the finality update attested in the last epoch
///   before the fork; one of Gloas that finalizes the fork's first slot, under each epoch from
///   the fork's to its own, 505,602; and `summaries:1974`.
/// - blocks1: origin, the header records of the blocks that the update and the older finality
///   update finalize, and an end record in period 1,975.
///
/// The fixture: the number of SOCs (u32 LE), the SOCs, the owner, the anchor's root, the two
/// blocks' numbers (u64 LE, the update's first), then the lc1 files, each after its length
/// (u32 LE).
fn fixture() -> Vec<u8> {
    let (a, b) = (Committee::new(1_000), Committee::new(20_000));

    let state = Tree::new(&[(spec::sync_committee_gindex(6), a.root)]);
    let first = fulu(START + 32, state.node(1), &block(26_990_000, START + 32));
    let bootstrap = container(
        &[&[], &a.ssz, &state.branch(spec::sync_committee_gindex(6))],
        &[&first.ssz],
    );

    let walked = block(26_991_000, START + 1_024);
    let finalized = fulu(START + 1_024, [0; 32], &walked);
    let (next, fin) = (
        spec::next_sync_committee_gindex(6),
        spec::finalized_root_gindex(7),
    );
    let state = Tree::new(&[(next, b.root), (fin, finalized.beacon.hash_tree_root())]);
    let at = START + 1_024 + 64;
    let attested = fulu(at, state.node(1), &block(26_991_064, at));
    let signed = a.sign(&attested.beacon, at + 1);
    let update = container(
        &[
            &[],
            &b.ssz,
            &state.branch(next),
            &[],
            &state.branch(fin),
            &signed,
        ],
        &[&attested.ssz, &finalized.ssz],
    );

    let older = block(26_997_000, FORK - 96);
    let before = fulu_finality(
        &a,
        &fulu(FORK - 96, [0; 32], &older),
        &block(26_997_064, FORK - 32),
    );

    let finalized = gloas(FORK, [0; 32]);
    let g = spec::FINALIZED_ROOT_GINDEX_GLOAS;
    let state = Tree::new(&[(g, finalized.beacon.hash_tree_root())]);
    let attested = gloas(FORK + 64, state.node(1));
    let signed = b.sign(&attested.beacon, FORK + 65);
    let after = container(
        &[&attested.ssz, &finalized.ssz, &state.branch(g), &signed],
        &[],
    );

    let mut proof = SummariesProof {
        finality_update: vec![],
        branch: vec![B256::ZERO; 6],
        summaries: vec![(B256::repeat_byte(1), B256::repeat_byte(2)); (PERIOD - 758) as usize],
    };
    let state = Tree::new(&[(SUMMARIES_GINDEX, proof.summaries_root().0)]);
    assert_eq!(state.node(1), proof.state_root().0);
    proof.finality_update = fulu_finality(
        &a,
        &fulu(START, state.node(1), &block(26_989_968, START)),
        &block(26_990_032, START + 64),
    );
    let summaries = proof.encode().unwrap();

    let records = [
        (Kind::Bootstrap, PERIOD, &bootstrap),
        (Kind::Update, PERIOD, &update),
        (Kind::Finality, 505_599, &before),
        (Kind::Finality, 505_600, &after),
        (Kind::Finality, 505_601, &after),
        (Kind::Finality, 505_602, &after),
        (Kind::Summaries, PERIOD, &summaries),
    ];
    let mut out = (records.len() as u32 + 4).to_le_bytes().to_vec();
    for (kind, key_, object) in records {
        let r = Record::build(kind, key_, FULU, object, &mut |_, _, _| Ok(())).unwrap();
        put_soc(
            &mut out,
            &key(),
            identifier(1, kind, key_),
            &r.encode().unwrap(),
        );
    }
    let origin = OriginRecord {
        first_block: 26_900_000,
        first_block_hash: B256::ZERO,
    };
    put_soc(&mut out, &key(), origin_id(1), &origin.encode().unwrap());
    for header in [&walked, &older] {
        let r = HeaderRecord {
            anchor: Anchor::HistoricalSummaries,
            header: header.clone(),
            body: FileRef::plain(B256::ZERO),
            receipts: FileRef::plain(B256::ZERO),
        };
        put_soc(
            &mut out,
            &key(),
            header_id(1, header.number),
            &r.encode().unwrap(),
        );
    }
    let end = EndRecord {
        last_block: 27_000_000,
        last_block_hash: B256::ZERO,
        last_period: PERIOD + 1,
    };
    put_soc(&mut out, &key(), end_id(1), &end.encode().unwrap());
    out.extend(owner().0);
    out.extend(first.beacon.hash_tree_root());
    out.extend(walked.number.to_le_bytes());
    out.extend(older.number.to_le_bytes());
    for file in [bootstrap, update, summaries] {
        out.extend((file.len() as u32).to_le_bytes());
        out.extend(file);
    }
    out
}

/// For `blocks1-gloas-store.bin`, signed by its owner (eth2swarm's test key, 32 bytes of 5):
/// header record FIRST + 10 with another parent hash, as one SOC in [`fixture`]'s form.
fn forged() -> Vec<u8> {
    let store = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/blocks1-gloas-store.bin"
    ))
    .unwrap();
    let key = SigningKey::from_slice(&[5; 32]).unwrap();
    let (n, id) = (24_000_040, header_id(1, 24_000_040));
    let address = soc::soc_address(&id, &owner_of(&key));
    let at = store
        .windows(32)
        .position(|w| w == address.as_slice())
        .expect("the store holds the record");
    let len = u32::from_le_bytes(store[at + 32..at + 36].try_into().unwrap()) as usize;
    // The wire: identifier (32), signature (65), span (8), payload.
    let payload = &store[at + 36 + 105..at + 36 + len];
    let mut r = HeaderRecord::decode(payload, n).unwrap();
    r.header.parent_hash = B256::repeat_byte(9);
    let mut out = Vec::new();
    put_soc(&mut out, &key, id, &r.encode().unwrap());
    out
}

#[test]
fn the_gloas_node_fixtures_are_current() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/");
    for (name, now) in [
        ("lc1-gloas-socs.bin", fixture()),
        ("blocks1-gloas-forged.bin", forged()),
    ] {
        let path = format!("{dir}{name}");
        if std::env::var_os("E2S_REGENERATE").is_some() {
            std::fs::write(&path, &now).unwrap();
        }
        assert!(
            std::fs::read(&path).unwrap() == now,
            "{path} is stale: E2S_REGENERATE=1 cargo test -p myotis-swarm-wasm"
        );
    }
}
