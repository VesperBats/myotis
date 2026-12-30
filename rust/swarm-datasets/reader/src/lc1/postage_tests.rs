//! The whole check on Gnosis Chain, as captured from the owner's nodes on 2026-12-09: a
//! Caplin bootstrap and finality update, and the Erigon head proof of the block that update
//! finalizes.

use crate::alloy_primitives::{Address, B256, U256};
use serde_json::Value;

use super::postage::stamp::*;
use super::postage::{POSTAGE_STAMP, StorageProof};
use super::verify::{AfterClock, NotNewEnough, Verifier};
use crate::chain::ChainSpec;

fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/testdata/lc1/gnosis/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    crate::alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap()
}

fn setup() -> (ChainSpec, Verifier, StorageProof, Vec<B256>, u64) {
    let spec = ChainSpec::known(100).unwrap();
    let root: B256 = String::from_utf8(testdata("bootstrap.root"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let v = Verifier::from_bootstrap(&spec, &root, &testdata("bootstrap.ssz")).unwrap();
    let f: Value = serde_json::from_slice(&testdata("proof.json")).unwrap();
    let nodes = |v: &Value| v.as_array().unwrap().iter().map(hex).collect::<Vec<_>>();
    let storage: Vec<(B256, Vec<Vec<u8>>)> = f["storageProof"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["key"].as_str().unwrap().parse().unwrap(),
                nodes(&s["proof"]),
            )
        })
        .collect();
    let finality = testdata("finality.ssz");
    let proof = StorageProof::build(
        finality,
        hex(&f["rawHeader"]),
        POSTAGE_STAMP,
        &nodes(&f["accountProof"]),
        &storage,
    )
    .unwrap();
    let batches = f["batches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_str().unwrap().parse().unwrap())
        .collect();
    let j: Value = serde_json::from_slice(&testdata("finality.json")).unwrap();
    let attested: u64 = j["data"]["attested_header"]["beacon"]["slot"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    (spec, v, proof, batches, attested)
}

#[test]
fn a_postage_record_verifies_end_to_end() {
    let (spec, mut v, proof, batches, attested) = setup();
    let interval = spec.postage_interval();
    assert_eq!(interval, 45);
    let key = spec.epoch_of(attested) / interval * interval;
    let (f, proven) = v.check_postage(key, attested + 2, &proof).unwrap();
    assert_eq!(f.attested_slot, attested);
    let funding = funding(&proven, &batches).unwrap();
    // The seven batches of the release, and one that does not exist.
    assert_eq!(funding.batches.len(), 8);
    assert!(batches.iter().all(|id| proves(&proven, id)));
    assert!(!proves(&proven, &B256::repeat_byte(7)));
    assert_eq!(
        funding
            .batches
            .iter()
            .filter(|b| b.owner == Address::ZERO)
            .count(),
        1
    );
    assert!(funding.last_price > 0);
    for b in funding.batches.iter().filter(|b| b.owner != Address::ZERO) {
        assert!(b.immutable && b.remaining > U256::ZERO, "batch {}", b.id);
    }
}

#[test]
fn a_postage_record_is_refused_under_a_later_interval_or_before_its_time() {
    let (spec, mut v, proof, _, attested) = setup();
    let key = spec.epoch_of(attested) / 45 * 45;
    // Put under the next interval: attested before it.
    let err = v
        .check_postage(key + 45, attested + 45 * 16, &proof)
        .unwrap_err();
    assert!(err.is::<NotNewEnough>());
    // A clock before the attested slot.
    let err = v.check_postage(key, attested - 1, &proof).unwrap_err();
    assert!(err.is::<AfterClock>(), "{err:#}");
    // A clock at the attested slot, before the signature.
    let err = v.check_postage(key, attested, &proof).unwrap_err();
    assert!(err.is::<AfterClock>(), "{err:#}");
    // Another block's header: the finalized header names a different hash.
    let mut other = proof.clone();
    other.header[10] ^= 1;
    assert!(v.check_postage(key, attested + 2, &other).is_err());
}
