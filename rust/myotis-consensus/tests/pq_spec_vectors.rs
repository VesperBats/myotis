//! Replays objects the executable EIP-8576 specification built, and compares the store
//! with the one it reached (`rust/testdata/lc/pq/spec`, see the README there).

use myotis_consensus::fork::ForkSchedule;
use myotis_consensus::pq::sync::{LightClientCoreStore, Refusal};
use myotis_consensus::pq::types::*;
use myotis_consensus::pq::xmss::SIGNATURE_SIZE;
use myotis_consensus::ssz::Root;

fn read(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/lc/pq/spec").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

/// The lines of `expected.txt` that start with `tag`, split into their other words.
fn expected(tag: &str) -> Vec<Vec<String>> {
    String::from_utf8(read("expected.txt"))
        .unwrap()
        .lines()
        .map(|l| l.split(' ').map(String::from).collect::<Vec<_>>())
        .filter(|words| words[0] == tag)
        .map(|words| words[1..].to_vec())
        .collect()
}

/// Compares the store with a line of epoch, core root, head root, slot and finalized root; returns the slot.
fn check(store: &LightClientCoreStore, tag: &str) -> u64 {
    let line = &expected(tag)[0];
    assert_eq!(store.epoch(), line[0].parse::<u64>().unwrap(), "{tag}");
    assert_eq!(core_members_root(store.core_members()), unhex::<32>(&line[1]), "{tag}");
    assert_eq!(store.head().beacon.hash_tree_root(), unhex::<32>(&line[2]), "{tag}");
    assert_eq!(store.finalized_header().beacon.hash_tree_root(), unhex::<32>(&line[4]), "{tag}");
    line[3].parse().unwrap()
}

fn start() -> LightClientCoreStore {
    let one = |tag: &str| expected(tag)[0][0].clone();
    let trusted: Root = unhex(&one("trusted_block_root"));
    let schedule = ForkSchedule::single(unhex(&one("fork_version")));
    let bootstrap = LightClientCoreBootstrap::decode(&read("bootstrap.ssz")).unwrap();
    LightClientCoreStore::bootstrap(schedule, unhex(&one("genesis_validators_root")), &trusted, bootstrap).unwrap()
}

fn confirmation(name: &str) -> LightClientHeadConfirmation {
    LightClientHeadConfirmation::decode(&read(name)).unwrap()
}

#[test]
fn replay() {
    let mut store = start();
    let half = confirmation("confirmation_half.ssz");
    assert_eq!(store.process_head_confirmation(&half, u64::MAX), Err(Refusal::Weight));
    store.process_head_confirmation(&confirmation("confirmation.ssz"), u64::MAX).unwrap();
    check(&store, "after_bootstrap");

    let update = LightClientCoreUpdate::decode(&read("update.ssz")).unwrap();
    let delta: Vec<usize> = expected("delta")[0].iter().map(|n| n.parse().unwrap()).collect();
    assert_eq!([update.delta.removed.len(), update.delta.upserted.len()], delta[..]);
    assert!(delta.iter().sum::<usize>() > 0, "an empty delta would test nothing");
    store.process_core_update(update, u64::MAX).unwrap();
    check(&store, "after_update");

    store.process_head_confirmation(&confirmation("confirmation_next.ssz"), u64::MAX).unwrap();
    let slot = check(&store, "after_next");
    assert_eq!(store.head().beacon.slot, slot);
}

/// The update that leaves the epoch of the trusted block: no votes, and a branch to the
/// zero root that genesis records as its finalized checkpoint.
#[test]
fn update_from_the_bootstrap_block() {
    let update = LightClientCoreUpdate::decode(&read("update_from_bootstrap.ssz")).unwrap();
    assert!(update.confirmation.attestations.is_empty());
    assert_eq!(update.finalized_header, LightClientCoreHeader::default());
    assert_ne!(update.finality_branch, [[0; 32]; FINALITY_BRANCH_LEN]);
    let mut store = start();
    store.process_core_update(update, u64::MAX).unwrap();
    check(&store, "after_update_from_bootstrap");
}

/// The members on duty in each slot are the specification's. Asked through votes with
/// empty signatures: every member it lists passes as a signer and fails only as a
/// signature, and any other member is refused as a signer.
#[test]
fn duties() {
    let mut store = start();
    let mut vote = confirmation("confirmation.ssz");
    let voted_slot = vote.attested_header.beacon.slot;
    let mut slots = 0;
    for line in expected("duty") {
        let slot: u64 = line[0].parse().unwrap();
        if slot < voted_slot {
            continue;
        }
        let duty: Vec<usize> = line[1].split(',').map(|p| p.parse().unwrap()).collect();
        let mut ask = |signers: Vec<usize>| {
            let attestation = &mut vote.attestations[0];
            attestation.data.slot = slot;
            attestation.signatures = vec![[0; SIGNATURE_SIZE]; signers.len()];
            attestation.signers = signers;
            store.process_head_confirmation(&vote, u64::MAX).unwrap_err()
        };
        assert_eq!(ask(duty.clone()), Refusal::Signature, "slot {slot}");
        for other in (0..192).filter(|p| !duty.contains(p)) {
            assert_eq!(ask([&duty[..], &[other]].concat()), Refusal::Signer, "slot {slot}, member {other}");
        }
        slots += 1;
    }
    assert!(slots >= 30);
}
