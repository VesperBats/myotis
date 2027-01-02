//! The EIP-8576 store (`pq::sync`) over objects this file builds: a synthetic beacon
//! state holding attesting sets and randao mixes at the specification's generalized
//! indices, and real leanXMSS signatures.
//!
//! These are Myotis's own objects, for the refusals and corner cases. The
//! specification's own are replayed in `pq_spec_vectors.rs`.

use myotis_consensus::fork::ForkSchedule;
use myotis_consensus::pq::sync::{LightClientCoreStore, Refusal};
use myotis_consensus::pq::types::*;
use myotis_consensus::pq::xmss::SIGNATURE_SIZE;
use myotis_consensus::ssz::{self, Root};
use myotis_consensus::types::BeaconBlockHeader;
use myotis_consensus::verify::{compute_domain, compute_signing_root};
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;
use std::collections::BTreeMap;
use std::sync::Mutex;

const SLOTS: u64 = 8;
const GVR: Root = [0x42; 32];
const NOW: u64 = 1_000_000;

fn schedule() -> ForkSchedule {
    ForkSchedule::new(SLOTS, &[(0, [9, 0, 0, 0]), (11, [0xef, 0, 0, 0])])
}

fn sha(parts: &[&[u8]]) -> Root {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

// ---- a leanXMSS signer for one leaf ----

type Node = [u8; 20];

fn keccak20(parts: &[&[u8]]) -> Node {
    let mut h = Keccak256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize()[..20].try_into().unwrap()
}

fn th(param: &Node, typ: u8, words: [u32; 3], x: &[u8]) -> Node {
    let mut adrs = [0u8; 22];
    adrs[9] = typ;
    for (i, w) in words.iter().enumerate() {
        adrs[10 + 4 * i..14 + 4 * i].copy_from_slice(&w.to_be_bytes());
    }
    keccak20(&[param, &adrs, x])
}

/// A key with one real leaf; the rest of the tree is the arbitrary siblings on its path.
struct Key {
    leaf: u32,
    param: Node,
    root: Node,
    secrets: Vec<Node>,
    path: Vec<Node>,
}

impl Key {
    fn new(validator: u64) -> Self {
        let derive = |tag: &[u8], i: u64| keccak20(&[tag, &validator.to_le_bytes(), &i.to_le_bytes()]);
        let leaf = 0x8000_0000 | validator as u32;
        let param = derive(b"param", 0);
        let secrets: Vec<Node> = (0..80).map(|i| derive(b"chain", i)).collect();
        let path: Vec<Node> = (0..32).map(|i| derive(b"path", i)).collect();
        let ends: Vec<Node> = (0..80).map(|i| Self::chain(&param, leaf, i, 3, secrets[i])).collect();
        let mut node = th(&param, 1, [leaf, 0, 0], ends.as_flattened());
        for (level, sibling) in path.iter().enumerate() {
            let children = if (leaf >> level) & 1 == 0 { [node, *sibling] } else { [*sibling, node] };
            let parent = (u64::from(leaf) >> (level + 1)) as u32;
            node = th(&param, 2, [0, level as u32 + 1, parent], children.as_flattened());
        }
        Self { leaf, param, root: node, secrets, path }
    }

    fn chain(param: &Node, leaf: u32, i: usize, steps: u32, start: Node) -> Node {
        (0..steps).fold(start, |v, j| th(param, 0, [leaf, i as u32, j], &v))
    }

    fn pubkey(&self) -> [u8; 40] {
        [self.root, self.param].concat().try_into().unwrap()
    }

    /// The tests sign the same few votes again and again, and one signature takes about
    /// 100,000 hashes, so each is made once.
    fn sign(&self, signing_root: &Root) -> [u8; SIGNATURE_SIZE] {
        type Made = BTreeMap<(Node, Root), [u8; SIGNATURE_SIZE]>;
        static MADE: Mutex<Made> = Mutex::new(BTreeMap::new());
        let id = (self.root, *signing_root);
        if let Some(signature) = MADE.lock().unwrap().get(&id) {
            return *signature;
        }
        let signature = self.make_signature(signing_root);
        MADE.lock().unwrap().insert(id, signature);
        signature
    }

    fn make_signature(&self, signing_root: &Root) -> [u8; SIGNATURE_SIZE] {
        let digits = |r: &Node| -> Vec<u32> {
            let mut h = Keccak256::new();
            for part in [&r[..], &self.param, &self.root, b"\x00\x12leanXMSS:h32w4T160", signing_root, &[0; 8]] {
                h.update(part);
            }
            h.update(self.leaf.to_be_bytes());
            let d = h.finalize();
            (0..80).map(|i| u32::from((d[i / 4] >> (6 - 2 * (i % 4))) & 3)).collect()
        };
        let (randomizer, x) = (0u64..)
            .map(|c| {
                let mut r = [0u8; 20];
                r[..8].copy_from_slice(&c.to_le_bytes());
                (r, digits(&r))
            })
            .find(|(_, x)| x.iter().sum::<u32>() == 160)
            .unwrap();
        let mut out = self.leaf.to_le_bytes().to_vec();
        out.extend(randomizer);
        for (i, digit) in x.iter().enumerate() {
            out.extend(Self::chain(&self.param, self.leaf, i, *digit, self.secrets[i]));
        }
        out.extend(self.path.as_flattened());
        out.try_into().unwrap()
    }
}

// ---- a sparse Merkle tree: chosen nodes by generalized index, filler elsewhere ----

struct Tree(BTreeMap<u64, Root>);

impl Tree {
    fn new(leaves: &[(u64, Root)]) -> Self {
        let mut nodes: BTreeMap<u64, Root> = leaves.iter().copied().collect();
        let mut todo: std::collections::BinaryHeap<u64> = nodes.keys().copied().collect();
        // Deepest first: a parent is hashed after both its children are known.
        while let Some(g) = todo.pop().filter(|g| *g > 1) {
            let parent = g / 2;
            if nodes.contains_key(&parent) {
                continue;
            }
            let child = |g: u64| nodes.get(&g).copied().unwrap_or_else(|| filler(g));
            let hash = ssz::sha256_pair(&child(2 * parent), &child(2 * parent + 1));
            nodes.insert(parent, hash);
            todo.push(parent);
        }
        Self(nodes)
    }

    fn root(&self) -> Root {
        self.0[&1]
    }

    fn branch<const LEN: usize>(&self, mut g: u64) -> [Root; LEN] {
        let out = std::array::from_fn(|_| {
            let sibling = g ^ 1;
            g /= 2;
            self.0.get(&sibling).copied().unwrap_or_else(|| filler(sibling))
        });
        assert_eq!(g, 1);
        out
    }
}

fn filler(gindex: u64) -> Root {
    sha(&[b"filler", &gindex.to_le_bytes()])
}

// ---- epochs, blocks and votes ----

#[derive(Clone)]
struct Epoch {
    set: AttestingSetSummary,
    members: Vec<CoreMember>,
    mix: Root,
}

impl Epoch {
    /// `core` with balances in ETH; the orbit is disjoint from it.
    fn new(epoch: u64, core: &[(u64, u64)], orbit: &[u64]) -> Self {
        let mut members: Vec<CoreMember> = core
            .iter()
            .map(|&(index, eth)| CoreMember {
                validator_index: index,
                pubkey: Key::new(index).pubkey(),
                effective_balance: eth * 1_000_000_000,
            })
            .collect();
        members.sort_by_key(|m| m.validator_index);
        let set = AttestingSetSummary {
            epoch,
            core_list_root: sha(&[b"core list", &epoch.to_le_bytes()]),
            orbit: orbit.to_vec(),
            orbit_candidate_count: 500,
            core_root: core_members_root(&members),
        };
        Self { set, members, mix: sha(&[b"mix", &epoch.to_le_bytes()]) }
    }

    fn core_indices(&self) -> Vec<u64> {
        self.members.iter().map(|m| m.validator_index).collect()
    }

    /// `get_beacon_committee` for each committee of the slot, one index at a time, and
    /// the positions of the core members in them.
    fn duty(&self, slot: u64) -> Vec<usize> {
        let seed = sha(&[&[1, 0, 0, 0], &self.set.epoch.to_le_bytes(), &self.mix]);
        let mut indices = self.core_indices();
        indices.extend(&self.set.orbit);
        indices.sort();
        let n = indices.len() as u64;
        // Two committees a slot, where the specification would have one here: how the
        // slot is cut must not matter.
        let per_slot = 2;
        let count = per_slot * SLOTS;
        let mut on_duty = Vec::new();
        for committee in (slot % SLOTS) * per_slot..(slot % SLOTS + 1) * per_slot {
            for i in n * committee / count..n * (committee + 1) / count {
                on_duty.push(indices[shuffled_index(i, n, &seed) as usize]);
            }
        }
        (0..self.members.len()).filter(|p| on_duty.contains(&self.members[*p].validator_index)).collect()
    }
}

/// `compute_shuffled_index`, one index.
fn shuffled_index(mut index: u64, count: u64, seed: &Root) -> u64 {
    for round in 0..90u8 {
        let pivot = u64::from_le_bytes(sha(&[seed, &[round]])[..8].try_into().unwrap()) % count;
        let flip = (pivot + count - index) % count;
        let position = index.max(flip);
        let source = sha(&[seed, &[round], &((position / 256) as u32).to_le_bytes()]);
        if (source[(position % 256 / 8) as usize] >> (position % 8)) & 1 == 1 {
            index = flip;
        }
    }
    index
}

/// A block whose state holds `sets`, and that state's tree.
fn block(slot: u64, parent_root: Root, sets: &[&Epoch]) -> (LightClientCoreHeader, Tree) {
    block_recording(slot, parent_root, sets, [0; 32])
}

/// The same with `finalized` as the root of the state's finalized checkpoint.
fn block_recording(
    slot: u64,
    parent_root: Root,
    sets: &[&Epoch],
    finalized: Root,
) -> (LightClientCoreHeader, Tree) {
    let hash = sha(&[b"execution", &slot.to_le_bytes()]);
    let body = Tree::new(&[(EXECUTION_BLOCK_HASH_GINDEX, hash)]);
    let mut leaves = vec![(FINALIZED_ROOT_GINDEX, finalized)];
    for e in sets {
        leaves.push((attesting_set_gindex(e.set.epoch), e.set.attesting_set_root()));
        leaves.push((randao_mix_gindex(e.set.epoch), e.mix));
    }
    let state = Tree::new(&leaves);
    let header = LightClientCoreHeader {
        beacon: BeaconBlockHeader {
            slot,
            proposer_index: 3,
            parent_root,
            state_root: state.root(),
            body_root: body.root(),
        },
        execution_block_hash: hash,
        execution_branch: body.branch(EXECUTION_BLOCK_HASH_GINDEX),
    };
    (header, state)
}

fn vote(e: &Epoch, slot: u64, root: Root, signers: Vec<usize>, committee: u64) -> CompactCoreAttestation {
    let data = AttestationData {
        slot,
        index: committee,
        beacon_block_root: root,
        source: Checkpoint { epoch: e.set.epoch - 1, root: [5; 32] },
        target: Checkpoint { epoch: e.set.epoch, root: [6; 32] },
    };
    let version = schedule().version_at_epoch(e.set.epoch);
    let domain = compute_domain(&[1, 0, 0, 0], &version, &GVR);
    let signing_root = compute_signing_root(&data.hash_tree_root(), &domain);
    let signatures =
        signers.iter().map(|p| Key::new(e.members[*p].validator_index).sign(&signing_root)).collect();
    CompactCoreAttestation { data, signers, signatures }
}

/// Every core member on duty in the block's slot votes for the block.
fn confirm(e: &Epoch, header: &LightClientCoreHeader) -> LightClientHeadConfirmation {
    let slot = header.beacon.slot;
    LightClientHeadConfirmation {
        attested_header: header.clone(),
        head_chain: vec![],
        core_root: e.set.core_root,
        attestations: vec![vote(e, slot, header.beacon.hash_tree_root(), e.duty(slot), 0)],
    }
}

fn bootstrap_for(e: &Epoch, header: &LightClientCoreHeader, state: &Tree) -> LightClientCoreBootstrap {
    LightClientCoreBootstrap {
        header: header.clone(),
        snapshot: CoreSnapshot {
            attesting_set: e.set.clone(),
            attesting_set_branch: state.branch(attesting_set_gindex(e.set.epoch)),
            core_members: e.members.clone(),
            randao_mix: e.mix,
            randao_mix_branch: state.branch(randao_mix_gindex(e.set.epoch)),
        },
    }
}

fn start(e: &Epoch) -> LightClientCoreStore {
    let (header, state) = block(e.set.epoch * SLOTS, [1; 32], &[e]);
    let root = header.beacon.hash_tree_root();
    let bootstrap = LightClientCoreBootstrap::decode(&enc::bootstrap(&bootstrap_for(e, &header, &state))).unwrap();
    LightClientCoreStore::bootstrap(schedule(), GVR, &root, bootstrap).unwrap()
}

/// 24 core members of equal weight and 8 orbit members: 4 validators a slot.
fn epoch10() -> Epoch {
    let core: Vec<(u64, u64)> = (0..24).rev().map(|i| (100 + 3 * i, 2048)).collect();
    Epoch::new(10, &core, &[1, 2, 4, 5, 7, 8, 10, 11])
}

/// The next set: one member leaves, one joins, one gains balance, the orbit is redrawn.
fn epoch11(e: &Epoch) -> Epoch {
    let mut core: Vec<(u64, u64)> = e.core_indices().iter().map(|i| (*i, 2048)).filter(|c| c.0 != 106).collect();
    core.push((104, 2048));
    core[0].1 = 1900;
    Epoch::new(11, &core, &[1, 3, 4, 6, 7, 9, 10, 12])
}

/// A slot of the epoch after its first in which at least `n` core members are on duty.
fn slot_with(e: &Epoch, n: usize) -> u64 {
    (1..SLOTS).map(|s| e.set.epoch * SLOTS + s).find(|s| e.duty(*s).len() >= n).unwrap()
}

fn update_to(e: &Epoch, next: &Epoch) -> LightClientCoreUpdate {
    let (header, state) = block(slot_with(e, 3), [2; 32], &[e, next]);
    update_from(e, next, &header, &state)
}

/// The update from a given block, without finality.
fn update_from(
    e: &Epoch,
    next: &Epoch,
    header: &LightClientCoreHeader,
    state: &Tree,
) -> LightClientCoreUpdate {
    let before: BTreeMap<u64, &CoreMember> = e.members.iter().map(|m| (m.validator_index, m)).collect();
    let after: BTreeMap<u64, &CoreMember> = next.members.iter().map(|m| (m.validator_index, m)).collect();
    LightClientCoreUpdate {
        confirmation: confirm(e, header),
        attesting_set: next.set.clone(),
        attesting_set_branch: state.branch(attesting_set_gindex(next.set.epoch)),
        randao_mix: next.mix,
        randao_mix_branch: state.branch(randao_mix_gindex(next.set.epoch)),
        delta: CoreDelta {
            base_root: e.set.core_root,
            removed: before.keys().filter(|i| !after.contains_key(i)).copied().collect(),
            upserted: after.iter().filter(|(i, m)| before.get(i) != Some(m)).map(|(_, m)| (*m).clone()).collect(),
        },
        finalized_header: LightClientCoreHeader::default(),
        finality_branch: [[0; 32]; FINALITY_BRANCH_LEN],
    }
}

// ---- SSZ encoding, for the decoders ----

mod enc {
    use super::*;

    /// A container: fixed fields as bytes, variable ones by offset.
    pub enum Part {
        Fixed(Vec<u8>),
        Variable(Vec<u8>),
    }
    use Part::{Fixed, Variable};

    pub fn container(parts: Vec<Part>) -> Vec<u8> {
        let fixed: usize = parts.iter().map(|p| if let Fixed(b) = p { b.len() } else { 4 }).sum();
        let (mut head, mut tail) = (Vec::new(), Vec::new());
        for part in parts {
            match part {
                Fixed(b) => head.extend(b),
                Variable(b) => {
                    head.extend(((fixed + tail.len()) as u32).to_le_bytes());
                    tail.extend(b);
                }
            }
        }
        head.extend(tail);
        head
    }

    fn u64s(v: &[u64]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    fn members(v: &[CoreMember]) -> Vec<u8> {
        v.iter()
            .flat_map(|m| [&m.validator_index.to_le_bytes()[..], &m.pubkey, &m.effective_balance.to_le_bytes()].concat())
            .collect()
    }

    fn header(h: &LightClientCoreHeader) -> Vec<u8> {
        [&h.beacon.encode()[..], &h.execution_block_hash, h.execution_branch.as_flattened()].concat()
    }

    fn set(s: &AttestingSetSummary) -> Vec<u8> {
        container(vec![
            Fixed(u64s(&[s.epoch])),
            Fixed(s.core_list_root.to_vec()),
            Variable(u64s(&s.orbit)),
            Fixed(u64s(&[s.orbit_candidate_count])),
            Fixed(s.core_root.to_vec()),
        ])
    }

    pub fn attestation(a: &CompactCoreAttestation, core: usize) -> Vec<u8> {
        let d = &a.data;
        let mut bits = vec![0u8; core / 8 + 1];
        for bit in a.signers.iter().chain([&core]) {
            bits[bit / 8] |= 1 << (bit % 8);
        }
        container(vec![
            Fixed(u64s(&[d.slot, d.index])),
            Fixed(d.beacon_block_root.to_vec()),
            Fixed([&d.source.epoch.to_le_bytes()[..], &d.source.root].concat()),
            Fixed([&d.target.epoch.to_le_bytes()[..], &d.target.root].concat()),
            Variable(bits),
            Variable(a.signatures.concat()),
        ])
    }

    pub fn confirmation(c: &LightClientHeadConfirmation, core: usize) -> Vec<u8> {
        container(vec![
            Fixed(header(&c.attested_header)),
            Variable(c.head_chain.iter().flat_map(|h| h.encode()).collect()),
            Fixed(c.core_root.to_vec()),
            Variable(container(c.attestations.iter().map(|a| Variable(attestation(a, core))).collect())),
        ])
    }

    pub fn bootstrap(b: &LightClientCoreBootstrap) -> Vec<u8> {
        let s = &b.snapshot;
        let snapshot = container(vec![
            Variable(set(&s.attesting_set)),
            Fixed(s.attesting_set_branch.concat()),
            Variable(members(&s.core_members)),
            Fixed(s.randao_mix.to_vec()),
            Fixed(s.randao_mix_branch.concat()),
        ]);
        container(vec![Fixed(header(&b.header)), Variable(snapshot)])
    }

    pub fn update(u: &LightClientCoreUpdate, core: usize) -> Vec<u8> {
        let delta = container(vec![
            Fixed(u.delta.base_root.to_vec()),
            Variable(u64s(&u.delta.removed)),
            Variable(members(&u.delta.upserted)),
        ]);
        container(vec![
            Variable(confirmation(&u.confirmation, core)),
            Variable(set(&u.attesting_set)),
            Fixed(u.attesting_set_branch.concat()),
            Fixed(u.randao_mix.to_vec()),
            Fixed(u.randao_mix_branch.concat()),
            Variable(delta),
            Fixed(header(&u.finalized_header)),
            Fixed(u.finality_branch.concat()),
        ])
    }
}

// ---- tests ----

#[test]
fn bootstrap_checks_everything_it_stores() {
    let e = epoch10();
    let store = start(&e);
    assert_eq!((store.epoch(), store.core_members()), (10, &e.members[..]));
    assert_eq!(store.head(), store.header());

    let (header, state) = block(80, [1; 32], &[&e]);
    let good = bootstrap_for(&e, &header, &state);
    let root = header.beacon.hash_tree_root();
    let refusal = |change: &dyn Fn(&mut LightClientCoreBootstrap)| {
        let mut b = good.clone();
        change(&mut b);
        LightClientCoreStore::bootstrap(schedule(), GVR, &root, b).unwrap_err()
    };
    assert_eq!(refusal(&|b| b.header.beacon.slot += 1), Refusal::NotTrustedBlock);
    assert_eq!(refusal(&|b| b.header.execution_block_hash[0] ^= 1), Refusal::ExecutionBranch);
    assert_eq!(refusal(&|b| b.snapshot.attesting_set.epoch += 1), Refusal::WrongEpoch);
    assert_eq!(refusal(&|b| b.snapshot.attesting_set.orbit[0] += 1), Refusal::AttestingSetBranch);
    assert_eq!(refusal(&|b| b.snapshot.randao_mix[0] ^= 1), Refusal::RandaoMixBranch);
    assert_eq!(refusal(&|b| b.snapshot.core_members[4].effective_balance += 1), Refusal::CoreRoot);
}

#[test]
fn head_confirmation() {
    let e = epoch10();
    let mut store = start(&e);
    let (header, _) = block(slot_with(&e, 3), [1; 32], &[&e]);
    let good = confirm(&e, &header);
    let slot = header.beacon.slot;

    let decoded = LightClientHeadConfirmation::decode(&enc::confirmation(&good, 24)).unwrap();
    assert_eq!(decoded, good);

    let refusal = |change: &dyn Fn(&mut LightClientHeadConfirmation)| {
        let mut c = good.clone();
        change(&mut c);
        store.clone().process_head_confirmation(&c, NOW).unwrap_err()
    };
    let duty = e.duty(slot);
    let off_duty = (0..24).find(|p| !duty.contains(p)).unwrap();
    assert_eq!(refusal(&|c| c.core_root[0] ^= 1), Refusal::OtherCore);
    assert_eq!(refusal(&|c| c.attested_header.execution_branch[3][0] ^= 1), Refusal::ExecutionBranch);
    assert_eq!(refusal(&|c| c.attestations.clear()), Refusal::Weight);
    assert_eq!(refusal(&|c| c.attestations[0].data.slot += SLOTS), Refusal::VoteSlot);
    assert_eq!(refusal(&|c| c.attestations[0].data.slot -= 1), Refusal::VoteSlot);
    assert_eq!(refusal(&|c| c.attestations[0].data.beacon_block_root[0] ^= 1), Refusal::VoteData);
    assert_eq!(refusal(&|c| c.attestations[0].data.target.epoch += 1), Refusal::VoteData);
    assert_eq!(refusal(&|c| c.attestations[0].signers[0] = off_duty), Refusal::Signer);
    assert_eq!(refusal(&|c| c.attestations[0].signers[0] = 24), Refusal::Signer);
    assert_eq!(refusal(&|c| c.attestations[0].signers[1] = c.attestations[0].signers[0]), Refusal::Signer);
    // A second group repeating a vote counts it once: not at all.
    assert_eq!(refusal(&|c| c.attestations.push(c.attestations[0].clone())), Refusal::Signer);
    assert_eq!(refusal(&|c| c.attestations[0].signatures[2][100] ^= 1), Refusal::Signature);
    // Fewer signatures than signers, which only a value built by hand can have.
    assert_eq!(refusal(&|c| c.attestations[0].signatures.clear()), Refusal::Signer);
    // Signed data the rules do not read is still signed.
    assert_eq!(refusal(&|c| c.attestations[0].data.source.root[0] ^= 1), Refusal::Signature);
    assert_eq!(store.clone().process_head_confirmation(&good, slot - 1), Err(Refusal::VoteSlot));

    store.process_head_confirmation(&good, slot).unwrap();
    assert_eq!(store.head(), &header);
}

#[test]
fn an_older_confirmation_does_not_move_the_head_back() {
    let e = epoch10();
    let mut slots = (81..88).filter(|s| !e.duty(*s).is_empty());
    let older = slots.next().expect("a slot with a core member on duty");
    let newer = slots.next_back().expect("a second such slot");
    let (older, _) = block(older, [1; 32], &[&e]);
    let (newer, _) = block(newer, [1; 32], &[&e]);
    let mut store = start(&e);
    store.process_head_confirmation(&confirm(&e, &newer), NOW).unwrap();
    store.process_head_confirmation(&confirm(&e, &older), NOW).unwrap();
    assert_eq!(store.head(), &newer);
}

#[test]
fn two_thirds_of_the_weight_on_duty_confirm() {
    let e = epoch10();
    let slot = (81..88).find(|s| e.duty(*s).len() == 3).expect("a slot with three core members on duty");
    let (header, _) = block(slot, [1; 32], &[&e]);
    let root = header.beacon.hash_tree_root();
    let duty = e.duty(slot);
    let with = |attestations| LightClientHeadConfirmation { attestations, ..confirm(&e, &header) };

    // Exactly two thirds, cast as two groups that differ in their data.
    let split = with(vec![vote(&e, slot, root, vec![duty[2]], 0), vote(&e, slot, root, vec![duty[0]], 1)]);
    start(&e).process_head_confirmation(&split, slot).unwrap();
    let one = with(vec![vote(&e, slot, root, vec![duty[1]], 0)]);
    assert_eq!(start(&e).process_head_confirmation(&one, slot), Err(Refusal::Weight));
}

#[test]
fn votes_count_by_balance_not_by_head() {
    let equal = epoch10();
    let slot = (81..88).find(|s| equal.duty(*s).len() == 3).expect("a slot with three core members on duty");
    // The same members, so the same duty, with one of the three outweighing the others.
    let duty = equal.duty(slot);
    let heavy = equal.members[duty[0]].validator_index;
    let core: Vec<(u64, u64)> =
        equal.core_indices().iter().map(|i| (*i, if *i == heavy { 2048 } else { 32 })).collect();
    let e = Epoch::new(10, &core, &equal.set.orbit);
    assert_eq!(e.duty(slot), duty);
    let (header, _) = block(slot, [1; 32], &[&e]);
    let root = header.beacon.hash_tree_root();
    let by = |signers| LightClientHeadConfirmation {
        attestations: vec![vote(&e, slot, root, signers, 0)],
        ..confirm(&e, &header)
    };
    start(&e).process_head_confirmation(&by(vec![duty[0]]), slot).unwrap();
    let light = by(vec![duty[1], duty[2]]);
    assert_eq!(start(&e).process_head_confirmation(&light, slot), Err(Refusal::Weight));
}

#[test]
fn a_slot_without_core_members_on_duty_confirms_nothing() {
    let orbit: Vec<u64> = (1..32).collect();
    let e = Epoch::new(10, &[(100, 2048)], &orbit);
    let slot = (81..88).find(|s| e.duty(*s).is_empty()).expect("a slot without core members on duty");
    let (header, _) = block(slot, [1; 32], &[&e]);
    let empty = confirm(&e, &header);
    assert!(empty.attestations[0].signers.is_empty());
    assert_eq!(start(&e).process_head_confirmation(&empty, slot), Err(Refusal::Weight));
}

#[test]
fn votes_for_a_descendant_confirm_its_ancestor() {
    let e = epoch10();
    let slot = slot_with(&e, 3).max(82);
    let slot = (slot..88).find(|s| !e.duty(*s).is_empty()).unwrap();
    let (header, _) = block(80, [1; 32], &[&e]);
    let (child, _) = block(81, header.beacon.hash_tree_root(), &[&e]);
    let good = LightClientHeadConfirmation {
        attested_header: header.clone(),
        head_chain: vec![child.beacon.clone()],
        core_root: e.set.core_root,
        // Cast in a later, empty slot.
        attestations: vec![vote(&e, slot, child.beacon.hash_tree_root(), e.duty(slot), 0)],
    };
    assert_eq!(LightClientHeadConfirmation::decode(&enc::confirmation(&good, 24)).unwrap(), good);
    start(&e).process_head_confirmation(&good, NOW).unwrap();

    let mut unlinked = good.clone();
    unlinked.head_chain[0].parent_root[0] ^= 1;
    assert_eq!(start(&e).process_head_confirmation(&unlinked, NOW), Err(Refusal::HeadChain));
    let mut backwards = good;
    backwards.head_chain[0].slot = 80;
    assert_eq!(start(&e).process_head_confirmation(&backwards, NOW), Err(Refusal::HeadChain));
}

/// Epoch 11 also changes the fork version, so its votes verify only under its own domain.
#[test]
fn core_updates_carry_the_store_across_epochs() {
    let e = epoch10();
    let next = epoch11(&e);
    let update = update_to(&e, &next);
    let bytes = enc::update(&update, 24);
    assert_eq!(LightClientCoreUpdate::decode(&bytes).unwrap(), update);

    let mut store = start(&e);
    store.process_core_update(LightClientCoreUpdate::decode(&bytes).unwrap(), NOW).unwrap();
    assert_eq!((store.epoch(), store.core_members()), (11, &next.members[..]));
    assert_eq!((store.head(), store.header()), (&update.confirmation.attested_header, &update.confirmation.attested_header));
    assert_eq!(store.process_core_update(update, NOW), Err(Refusal::WrongEpoch));

    let (header, _) = block(slot_with(&next, 3), [3; 32], &[&next]);
    store.process_head_confirmation(&confirm(&next, &header), NOW).unwrap();
    assert_eq!(store.head(), &header);

    let after = Epoch { set: AttestingSetSummary { epoch: 12, ..next.set.clone() }, ..next.clone() };
    store.process_core_update(update_to(&next, &after), NOW).unwrap();
    assert_eq!(store.epoch(), 12);
}

#[test]
fn a_refused_update_changes_nothing() {
    let e = epoch10();
    let next = epoch11(&e);
    let good = update_to(&e, &next);
    let store = start(&e);
    let refusal = |change: &dyn Fn(&mut LightClientCoreUpdate)| {
        let mut u = good.clone();
        change(&mut u);
        let mut s = store.clone();
        let refusal = s.process_core_update(u, NOW).unwrap_err();
        assert_eq!((s.epoch(), s.core_members(), s.head()), (10, &e.members[..], store.head()));
        assert_eq!((s.header(), s.finalized_header()), (store.header(), store.finalized_header()));
        refusal
    };
    assert_eq!(refusal(&|u| u.confirmation.attested_header.beacon.slot += SLOTS), Refusal::WrongEpoch);
    assert_eq!(refusal(&|u| u.attesting_set.epoch += 1), Refusal::WrongEpoch);
    assert_eq!(refusal(&|u| u.confirmation.attested_header.beacon.proposer_index += 1), Refusal::VoteData);
    assert_eq!(refusal(&|u| u.confirmation.attestations.clear()), Refusal::Weight);
    assert_eq!(refusal(&|u| u.delta.base_root[0] ^= 1), Refusal::OtherCore);
    assert_eq!(refusal(&|u| u.attesting_set.core_list_root[0] ^= 1), Refusal::AttestingSetBranch);
    assert_eq!(refusal(&|u| u.randao_mix_branch[23][0] ^= 1), Refusal::RandaoMixBranch);
    assert_eq!(refusal(&|u| u.delta.removed.push(1)), Refusal::Delta);
    assert_eq!(refusal(&|u| u.delta.upserted[0].pubkey[0] ^= 1), Refusal::CoreRoot);
    assert_eq!(refusal(&|u| u.confirmation.attestations[0].signatures[0][9] ^= 1), Refusal::Signature);
    // A header without a branch, and a branch that proves another root.
    assert_eq!(refusal(&|u| u.finalized_header = u.confirmation.attested_header.clone()), Refusal::FinalityBranch);
    assert_eq!(refusal(&|u| u.finality_branch[8][0] ^= 1), Refusal::FinalityBranch);
    // The signatures are checked before the work a forged delta would cause.
    assert_eq!(
        refusal(&|u| {
            u.delta.removed.push(1);
            u.confirmation.attestations[0].signatures[0][9] ^= 1;
        }),
        Refusal::Signature
    );
}

/// The store accepted the state of its bootstrap block and of its head, so an update from
/// either needs no votes. From any other block it does.
#[test]
fn an_accepted_header_needs_no_votes_to_update_the_core() {
    let e = epoch10();
    let next = epoch11(&e);
    let (first, first_state) = block(80, [1; 32], &[&e, &next]);
    let root = first.beacon.hash_tree_root();
    let bootstrap = bootstrap_for(&e, &first, &first_state);
    let mut store = LightClientCoreStore::bootstrap(schedule(), GVR, &root, bootstrap).unwrap();
    let voteless = |header: &LightClientCoreHeader, state: &Tree| {
        let mut update = update_from(&e, &next, header, state);
        update.confirmation.attestations.clear();
        LightClientCoreUpdate::decode(&enc::update(&update, 24)).unwrap()
    };

    let mut from_bootstrap = store.clone();
    from_bootstrap.process_core_update(voteless(&first, &first_state), NOW).unwrap();
    assert_eq!((from_bootstrap.epoch(), from_bootstrap.core_members()), (11, &next.members[..]));
    assert_eq!(from_bootstrap.head(), &first);

    let (head, head_state) = block(slot_with(&e, 3), [2; 32], &[&e, &next]);
    let from_head = voteless(&head, &head_state);
    assert_eq!(store.process_core_update(from_head.clone(), NOW), Err(Refusal::Weight));
    store.process_head_confirmation(&confirm(&e, &head), NOW).unwrap();
    // The same beacon block with a header the store did not accept is another header.
    let mut other = from_head.clone();
    other.confirmation.attested_header.execution_block_hash[0] ^= 1;
    assert_eq!(store.process_core_update(other, NOW), Err(Refusal::ExecutionBranch));
    store.process_core_update(from_head, NOW).unwrap();
    assert_eq!((store.epoch(), store.header()), (11, &head));
}

#[test]
fn updates_carry_the_recorded_finalized_header() {
    let e = epoch10();
    let next = epoch11(&e);
    let slot = slot_with(&e, 3);
    let run = |recorded: Root, finalized: &LightClientCoreHeader| {
        let (header, state) = block_recording(slot, [2; 32], &[&e, &next], recorded);
        let mut update = update_from(&e, &next, &header, &state);
        update.finalized_header = finalized.clone();
        update.finality_branch = state.branch(FINALIZED_ROOT_GINDEX);
        let update = LightClientCoreUpdate::decode(&enc::update(&update, 24)).unwrap();
        let mut store = start(&e);
        store.process_core_update(update, NOW).map(|()| store.finalized_header().clone())
    };
    let bootstrap = start(&e).header().clone();
    let of = |slot| block(slot, [4; 32], &[&e]).0;
    let (older, newer) = (of(72), of(81));

    // A recorded checkpoint newer than the bootstrap block moves the header, no other does.
    assert_eq!(run(newer.beacon.hash_tree_root(), &newer).unwrap(), newer);
    assert_eq!(run(older.beacon.hash_tree_root(), &older).unwrap(), bootstrap);
    // Before the first finalized checkpoint the state records the zero root.
    let empty = LightClientCoreHeader::default();
    assert_eq!(run([0; 32], &empty).unwrap(), bootstrap);

    assert_eq!(run(newer.beacon.hash_tree_root(), &empty), Err(Refusal::FinalityBranch));
    assert_eq!(run([0; 32], &newer), Err(Refusal::FinalityBranch));
    assert_eq!(run(newer.beacon.hash_tree_root(), &older), Err(Refusal::FinalityBranch));
    let mut unproven = newer.clone();
    unproven.execution_block_hash[0] ^= 1;
    assert_eq!(run(newer.beacon.hash_tree_root(), &unproven), Err(Refusal::ExecutionBranch));
}

/// No truncation and no single changed offset byte decodes to the same object, and
/// nothing panics.
#[test]
fn malformed_bytes_are_refused() {
    let e = epoch10();
    let update = update_to(&e, &epoch11(&e));
    let bytes = enc::update(&update, 24);
    let decode = LightClientCoreUpdate::decode;
    for len in (0..bytes.len()).step_by(7) {
        assert_ne!(decode(&bytes[..len]).ok().as_ref(), Some(&update), "length {len}");
    }
    for at in 0..bytes.len().min(2400) {
        for flip in [1, 0x80] {
            let mut bad = bytes.clone();
            bad[at] ^= flip;
            assert_ne!(decode(&bad).ok().as_ref(), Some(&update), "byte {at}");
        }
    }
    let mut extra = bytes;
    extra.push(0);
    assert_ne!(decode(&extra).ok().as_ref(), Some(&update));
}
