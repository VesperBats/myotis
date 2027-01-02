//! The exports on mainnet's lc1 objects (testdata/lc1, measured 2026-12-03), called as the
//! browser calls them, natively. The SOCs of those objects, signed by a test key, are also
//! the fixture of the Node test (`js/test/lc1.test.mjs`): `tests/lc1-socs.bin`, which
//! [`the_node_fixture_is_current`] checks and `E2S_REGENERATE=1 cargo test -p
//! myotis-swarm-wasm` rewrites.

use super::*;

mod gloas;

use k256::ecdsa::SigningKey;
use myotis_swarm_reader::alloy_primitives::eip191_hash_message;
use myotis_swarm_reader::bmt::cac_address;
use myotis_swarm_reader::lc1::split_updates;

const ROOT_1925: &str = "0x3a7148994e64106d40403b4639a49f6a8f1da5cec1b26051ec38459c73666839";
const FULU: [u8; 4] = [6, 0, 0, 0];
/// The anchor of the head's light client: a finalized block of period 1,929.
const ROOT_1929: &str = "0x8fca0358556a29306b47583d45af54a87f230875c810282a7586a8ba676ccd3d";
const OPTIMISTIC_SLOT: u64 = 15_805_532;

/// A clock slot after every mainnet object here.
const NOW: u64 = 15_805_532;

fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/../reader/testdata/lc1/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// The test publisher's key: `keccak256("eth2swarm wasm test key")`.
fn key() -> SigningKey {
    SigningKey::from_slice(keccak256("eth2swarm wasm test key").as_slice()).unwrap()
}

fn owner() -> Address {
    owner_of(&key())
}

fn owner_of(key: &SigningKey) -> Address {
    let point = key.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
}

/// A SOC in wire form, signed as Bee expects (EIP-191 over `keccak256(id ‖ cac)`).
fn sign(id: B256, payload: &[u8]) -> Vec<u8> {
    sign_by(&key(), id, payload)
}

fn sign_by(key: &SigningKey, id: B256, payload: &[u8]) -> Vec<u8> {
    let cac = cac_address(payload.len() as u64, payload);
    let digest = eip191_hash_message(soc::signing_digest(&id, &cac));
    let (sig, recid) = key.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut wire = id.to_vec();
    wire.extend_from_slice(&sig.to_bytes());
    wire.push(27 + recid.to_byte());
    wire.extend((payload.len() as u64).to_le_bytes());
    wire.extend_from_slice(payload);
    wire
}

/// The mainnet objects of one walk: from the anchor of period 1,925 through the updates
/// of 1,925 and 1,926 to the finality update of slot 15,788,992 and its summaries.
struct Objects {
    bootstrap: Vec<u8>,
    updates: Vec<Vec<u8>>,
    summaries: Vec<u8>,
    finality: Vec<u8>,
    /// The epoch the finality record is filed under: its attested slot's.
    epoch: u64,
}

fn objects() -> Objects {
    let summaries = testdata("summaries-mainnet-15788992.bin");
    let finality = SummariesProof::decode(&summaries).unwrap().finality_update;
    // The attested header is the first field, variable-size: its offset, then its beacon
    // header, whose first field is the slot.
    let at = u32::from_le_bytes(finality[..4].try_into().unwrap()) as usize;
    let attested = u64::from_le_bytes(finality[at..at + 8].try_into().unwrap());
    Objects {
        bootstrap: testdata("bootstrap-mainnet-0x3a714899.ssz"),
        updates: split_updates(&testdata("updates-mainnet-1925-1926.bin")).unwrap(),
        summaries,
        finality,
        epoch: attested / 32,
    }
}

/// Every SOC of the walk, `(address, wire)`, in a fixed order.
fn socs() -> Vec<(B256, Vec<u8>)> {
    let o = objects();
    let optimistic = testdata("optimistic-mainnet-15805532.ssz");
    let records = [
        (Kind::Bootstrap, 1925, &o.bootstrap),
        (Kind::Update, 1925, &o.updates[0]),
        (Kind::Update, 1926, &o.updates[1]),
        (Kind::Finality, o.epoch, &o.finality),
        (Kind::Summaries, 1927, &o.summaries),
        // Mislabelled: period 1,925's bootstrap filed under 1,926 (the Node test's anchor
        // whose period is not its block's).
        (Kind::Bootstrap, 1926, &o.bootstrap),
        // The head (docs/explorer-live.md): the optimistic update signed at slot
        // 15,805,532, and the same one filed under the next slot, which a reader steps
        // back over.
        (Kind::Optimistic, OPTIMISTIC_SLOT, &optimistic),
        (Kind::Optimistic, OPTIMISTIC_SLOT + 1, &optimistic),
    ];
    records
        .into_iter()
        .map(|(kind, key, object)| {
            let r = Record::build(kind, key, FULU, object, &mut |_, _, _| Ok(())).unwrap();
            let id = identifier(1, kind, key);
            (
                soc::soc_address(&id, &owner()),
                sign(id, &r.encode().unwrap()),
            )
        })
        .collect()
}

/// `address ‖ length (u32 LE) ‖ wire` per SOC, then the owner (20 bytes).
fn fixture() -> Vec<u8> {
    let mut out = Vec::new();
    for (address, wire) in socs() {
        out.extend(address.0);
        out.extend((wire.len() as u32).to_le_bytes());
        out.extend(wire);
    }
    out.extend(owner().0);
    out
}

/// The output of a call, or its error.
fn call(status: i32) -> Result<Vec<u8>, String> {
    let out = OUT.with(|o| o.borrow().clone());
    if status == OK {
        Ok(out)
    } else {
        Err(String::from_utf8(out).unwrap())
    }
}

fn json(status: i32) -> Value {
    serde_json::from_slice(&call(status).unwrap()).unwrap()
}

/// A verified record's object: inline, or the file it names checked against its reference.
fn object_of(payload: &[u8], kind: Kind, key: u64, files: &[&Vec<u8>]) -> Vec<u8> {
    let r = call(unsafe { lc1_record(payload.as_ptr(), payload.len(), kind as u8, key) }).unwrap();
    assert_eq!(&r[1..5], &FULU);
    let length = u32::from_le_bytes(r[5..9].try_into().unwrap()) as usize;
    match r[0] {
        0 => r[9..].to_vec(),
        1 => {
            let reference = &r[9..41];
            let file = files
                .iter()
                .find(|f| {
                    call(unsafe { file_reference_of(f.as_ptr(), f.len()) }).unwrap() == reference
                })
                .expect("a file under the record's reference");
            assert_eq!(file.len(), length);
            file.to_vec()
        }
        s => panic!("storage {s}"),
    }
}

#[test]
fn walks_from_the_anchor_to_the_summaries_through_the_exports() {
    let o = objects();
    let files = [&o.bootstrap, &o.updates[0], &o.updates[1], &o.summaries];
    let socs = socs();
    let owner = owner();
    // Each SOC checked at its address for the owner, then decoded as the record asked for.
    let read = |i: usize, kind: Kind, key: u64| {
        let id = call(lc1_identifier(1, kind as u8, key)).unwrap();
        let address = call(unsafe { soc_address(id.as_ptr(), owner.as_ptr()) }).unwrap();
        let (a, wire) = &socs[i];
        assert_eq!(a.as_slice(), &address[..]);
        let payload = call(unsafe {
            verify_soc(wire.as_ptr(), wire.len(), address.as_ptr(), owner.as_ptr())
        })
        .unwrap();
        object_of(&payload, kind, key, &files)
    };

    let root: B256 = ROOT_1925.parse().unwrap();
    let boot = read(0, Kind::Bootstrap, 1925);
    let h = call(unsafe { lc_bootstrap(1, root.as_ptr(), boot.as_ptr(), boot.len()) }).unwrap();
    let h = u32::from_le_bytes(h.try_into().unwrap());
    assert_eq!(json(lc_state(h))["period"], 1925);

    for (i, p) in [(1, 1925u64), (2, 1926)] {
        let u = read(i, Kind::Update, p);
        // Signed after the clock's slot: refused, and nothing changes.
        let before = call(lc_save(h)).unwrap();
        assert!(call(unsafe { lc_apply_update(h, p, p * 8192, u.as_ptr(), u.len()) }).is_err());
        assert_eq!(call(lc_save(h)).unwrap(), before);
        let attested = call(unsafe { lc_apply_update(h, p, NOW, u.as_ptr(), u.len()) }).unwrap();
        let attested = u64::from_le_bytes(attested.try_into().unwrap());
        assert_eq!(attested / 8192, p);
    }
    // A saved state carries on where it was.
    let saved = call(lc_save(h)).unwrap();
    call(lc_drop(h)).unwrap();
    assert!(call(lc_state(h)).is_err());
    let h = call(unsafe { lc_restore(1, saved.as_ptr(), saved.len()) }).unwrap();
    let h = u32::from_le_bytes(h.try_into().unwrap());
    assert_eq!(json(lc_state(h))["period"], 1926);

    let f = read(3, Kind::Finality, o.epoch);
    let now = (o.epoch + 1) * 32;
    // Filed under a later epoch than it was attested in: refused, and nothing changes.
    let err = call(unsafe { lc_apply_finality(h, o.epoch + 1, now, f.as_ptr(), f.len()) });
    assert!(err.unwrap_err().contains("before epoch"));
    assert_eq!(json(lc_state(h))["period"], 1926);
    let fin = json(unsafe { lc_apply_finality(h, o.epoch, now, f.as_ptr(), f.len()) });
    assert_eq!(fin["finalizedSlot"], 15_788_992);
    assert_eq!(fin["advanced"], true);

    let state = json(lc_state(h));
    assert_eq!(state["period"], 1927);
    assert_eq!(
        state["finalizedRoot"],
        "0x5e82a5a6d5933f32454a3caff6cffa33f60f39c7178d058bda2d61d0cfb43ef2"
    );
    assert!(state["blockNumber"].as_u64().unwrap() > 24_000_000);

    let s = read(4, Kind::Summaries, 1927);
    let sum = json(unsafe { lc_check_summaries(h, 1927, NOW, s.as_ptr(), s.len()) });
    assert_eq!(sum["summaries"], 1927 - 758);
    assert!(call(unsafe { lc_check_summaries(h, 1928, NOW, s.as_ptr(), s.len()) }).is_err());
    let early = 1927 * 8192;
    assert!(call(unsafe { lc_check_summaries(h, 1927, early, s.as_ptr(), s.len()) }).is_err());
    call(lc_drop(h)).unwrap();
}

#[test]
fn checks_an_optimistic_record_through_the_exports() {
    let socs = socs();
    let owner = owner();
    let read = |i: usize, key: u64| {
        let id = call(lc1_identifier(1, Kind::Optimistic as u8, key)).unwrap();
        let address = call(unsafe { soc_address(id.as_ptr(), owner.as_ptr()) }).unwrap();
        let (a, wire) = &socs[i];
        assert_eq!(a.as_slice(), &address[..]);
        let payload = call(unsafe {
            verify_soc(wire.as_ptr(), wire.len(), address.as_ptr(), owner.as_ptr())
        })
        .unwrap();
        object_of(&payload, Kind::Optimistic, key, &[])
    };
    let root: B256 = ROOT_1929.parse().unwrap();
    let boot = testdata("bootstrap-mainnet-0x8fca0358.ssz");
    let h = call(unsafe { lc_bootstrap(1, root.as_ptr(), boot.as_ptr(), boot.len()) }).unwrap();
    let h = u32::from_le_bytes(h.try_into().unwrap());
    let now = OPTIMISTIC_SLOT + 8;

    let u = read(6, OPTIMISTIC_SLOT);
    let o = json(unsafe { lc_check_optimistic(h, OPTIMISTIC_SLOT, now, u.as_ptr(), u.len()) });
    assert_eq!(o["signatureSlot"], OPTIMISTIC_SLOT);
    assert_eq!(o["attestedSlot"], OPTIMISTIC_SLOT - 1);
    assert_eq!(o["blockNumber"], 26_565_361);
    assert!(o["participants"].as_u64().unwrap() * 3 >= 512 * 2);
    // Checked without changing the light client.
    assert_eq!(json(lc_state(h))["period"], 1929);

    // Filed under the next slot: refused.
    let u = read(7, OPTIMISTIC_SLOT + 1);
    let err =
        call(unsafe { lc_check_optimistic(h, OPTIMISTIC_SLOT + 1, now, u.as_ptr(), u.len()) });
    assert!(err.unwrap_err().contains("holds an update signed at slot"));
    call(lc_drop(h)).unwrap();
}

#[test]
fn refuses_what_is_not_what_was_asked_for() {
    let socs = socs();
    let owner = owner();
    let (address, wire) = &socs[3];
    // Another owner, another address, a flipped payload byte.
    let other = Address::repeat_byte(7);
    assert!(
        call(unsafe { verify_soc(wire.as_ptr(), wire.len(), address.as_ptr(), other.as_ptr()) })
            .is_err()
    );
    let (elsewhere, _) = &socs[2];
    assert!(
        call(unsafe {
            verify_soc(
                wire.as_ptr(),
                wire.len(),
                elsewhere.as_ptr(),
                owner.as_ptr(),
            )
        })
        .is_err()
    );
    let mut bad = wire.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(
        call(unsafe { verify_soc(bad.as_ptr(), bad.len(), address.as_ptr(), owner.as_ptr()) })
            .is_err()
    );
    // A finality record read as another epoch's, or as another kind.
    let payload =
        call(unsafe { verify_soc(wire.as_ptr(), wire.len(), address.as_ptr(), owner.as_ptr()) })
            .unwrap();
    let e = objects().epoch;
    let r = |kind: Kind, key: u64| unsafe {
        call(lc1_record(payload.as_ptr(), payload.len(), kind as u8, key))
    };
    assert!(r(Kind::Finality, e).is_ok());
    assert!(r(Kind::Finality, e + 1).is_err());
    assert!(r(Kind::Update, e).is_err());
    // A bootstrap for another root; an unknown chain; a handle that does not exist.
    let boot = objects().bootstrap;
    let wrong = B256::repeat_byte(1);
    assert!(call(unsafe { lc_bootstrap(1, wrong.as_ptr(), boot.as_ptr(), boot.len()) }).is_err());
    let root: B256 = ROOT_1925.parse().unwrap();
    let err = call(unsafe { lc_bootstrap(5, root.as_ptr(), boot.as_ptr(), boot.len()) });
    assert!(err.unwrap_err().contains("unknown chain 5"));
    assert!(call(lc_state(u32::MAX)).is_err());
}

#[test]
fn chain_table_and_file_chunks() {
    let m = json(e2s_chain(1));
    assert_eq!(m["slotsPerPeriod"], 8192);
    assert_eq!(m["capellaPeriod"], 758);
    assert_eq!(m["weakSubjectivityPeriods"], 13);
    assert_eq!(m["gloasEpoch"], 505_600);
    assert!(json(e2s_chain(100))["gloasEpoch"].is_null());
    assert_eq!(json(e2s_chain(100))["weakSubjectivityPeriods"], 3);
    assert!(call(e2s_chain(5)).is_err());
    // Bee 2.8.3's reference for "hello swarm" (bmt.rs), and the chunk under it.
    let data = b"hello swarm";
    let r = call(unsafe { file_reference_of(data.as_ptr(), data.len()) }).unwrap();
    let mut wire = (data.len() as u64).to_le_bytes().to_vec();
    wire.extend_from_slice(data);
    let c = call(unsafe { checked_file_chunk(wire.as_ptr(), wire.len(), r.as_ptr(), u64::MAX) })
        .unwrap();
    assert_eq!(&c[8..], data);
    assert!(
        call(unsafe { checked_file_chunk(wire.as_ptr(), wire.len(), r.as_ptr(), 12) }).is_err()
    );
    // Zeros after the data hash to the same address: the span says how long the leaf is.
    wire.push(0);
    let e = call(unsafe { checked_file_chunk(wire.as_ptr(), wire.len(), r.as_ptr(), u64::MAX) });
    assert!(e.unwrap_err().contains("states span 11"));
}

/// The Node test's SOCs are the ones this code signs (RFC 6979 signatures are
/// deterministic).
#[test]
fn the_node_fixture_is_current() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/lc1-socs.bin");
    if std::env::var_os("E2S_REGENERATE").is_some() {
        std::fs::write(path, fixture()).unwrap();
    }
    assert!(
        std::fs::read(path).unwrap() == fixture(),
        "{path} is stale: E2S_REGENERATE=1 cargo test -p myotis-swarm-wasm"
    );
}

/// Gnosis Chain's objects (testdata/lc1/gnosis, captured 2026-12-09 from the owner's
/// nodes): Caplin's bootstrap and finality update, and the postage record's object built
/// from that update and Erigon's head proof of the block it finalizes.
struct Gnosis {
    root: B256,
    bootstrap: Vec<u8>,
    finality: Vec<u8>,
    postage: Vec<u8>,
    /// The finality update's attested slot.
    attested: u64,
    /// The batch ids the record proves, concatenated.
    ids: Vec<u8>,
    block: Value,
}

fn gnosis() -> Gnosis {
    use myotis_swarm_reader::lc1::postage::{POSTAGE_STAMP, StorageProof};
    let g = |name: &str| testdata(&format!("gnosis/{name}"));
    let hex = |v: &Value| {
        myotis_swarm_reader::alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap()
    };
    let p: Value = serde_json::from_slice(&g("proof.json")).unwrap();
    let nodes = |v: &Value| v.as_array().unwrap().iter().map(hex).collect::<Vec<_>>();
    let storage: Vec<(B256, Vec<Vec<u8>>)> = p["storageProof"]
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
    let postage = StorageProof::build(
        g("finality.ssz"),
        hex(&p["rawHeader"]),
        POSTAGE_STAMP,
        &nodes(&p["accountProof"]),
        &storage,
    )
    .unwrap()
    .encode()
    .unwrap();
    let f: Value = serde_json::from_slice(&g("finality.json")).unwrap();
    let attested: u64 = f["data"]["attested_header"]["beacon"]["slot"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    Gnosis {
        root: String::from_utf8(g("bootstrap.root"))
            .unwrap()
            .trim()
            .parse()
            .unwrap(),
        bootstrap: g("bootstrap.ssz"),
        finality: g("finality.ssz"),
        postage,
        attested,
        ids: p["batches"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(hex)
            .collect(),
        block: p["block"].clone(),
    }
}

/// The Gnosis records as SOCs signed by the test key: `bootstrap:<p>` of the anchor, the
/// finality record of the update's attested epoch, and the postage record of its
/// interval. The Node test's second fixture (`tests/lc1-gnosis-socs.bin`, the format of
/// [`fixture`], then the postage object's length (u32 LE) and the object, which a reader
/// fetches by its reference).
fn gnosis_fixture() -> Vec<u8> {
    let o = gnosis();
    let period = o.attested / 8192;
    let epoch = o.attested / 16;
    let fork = myotis_swarm_reader::chain::ChainSpec::known(100)
        .unwrap()
        .fork_version_at(o.attested);
    let records = [
        (Kind::Bootstrap, period, &o.bootstrap),
        (Kind::Finality, epoch, &o.finality),
        (Kind::Postage, epoch / 45 * 45, &o.postage),
    ];
    let mut out = Vec::new();
    for (kind, key, object) in records {
        let r = Record::build(kind, key, fork, object, &mut |_, _, _| Ok(())).unwrap();
        let id = identifier(100, kind, key);
        let wire = sign(id, &r.encode().unwrap());
        out.extend(soc::soc_address(&id, &owner()).0);
        out.extend((wire.len() as u32).to_le_bytes());
        out.extend(wire);
    }
    out.extend(owner().0);
    out.extend((o.postage.len() as u32).to_le_bytes());
    out.extend(&o.postage);
    out
}

#[test]
fn the_gnosis_node_fixture_is_current() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/lc1-gnosis-socs.bin");
    if std::env::var_os("E2S_REGENERATE").is_some() {
        std::fs::write(path, gnosis_fixture()).unwrap();
    }
    assert!(
        std::fs::read(path).unwrap() == gnosis_fixture(),
        "{path} is stale: E2S_REGENERATE=1 cargo test -p myotis-swarm-wasm"
    );
}

/// Gnosis Chain (testdata/lc1/gnosis, captured 2026-12-09): a postage record's object built
/// from Caplin's finality update and Erigon's head proof, checked by `lc_check_postage` on a
/// light client started from Caplin's bootstrap (docs/lc1-postage.md).
#[test]
fn checks_a_gnosis_postage_record() {
    let o = gnosis();
    let (object, attested, ids) = (&o.postage, o.attested, &o.ids);
    let key = attested / 16 / 45 * 45;
    let (root, boot) = (o.root, &o.bootstrap);
    let h = call(unsafe { lc_bootstrap(100, root.as_ptr(), boot.as_ptr(), boot.len()) }).unwrap();
    let h = u32::from_le_bytes(h.try_into().unwrap());
    assert_eq!(json(e2s_chain(100))["postageInterval"], 45);

    let check = |key: u64, ids: &[u8]| unsafe {
        lc_check_postage(
            h,
            key,
            attested + 2,
            object.as_ptr(),
            object.len(),
            ids.as_ptr(),
            ids.len(),
        )
    };
    let r = json(check(key, ids));
    assert_eq!(r["blockNumber"], o.block);
    assert_eq!(r["batches"].as_array().unwrap().len(), 8);
    assert!(
        r["batches"][0]["remaining"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap()
            > 0
    );
    assert_eq!(
        r["batches"][7]["owner"],
        "0x0000000000000000000000000000000000000000"
    );
    // Under the next interval it is too old; a batch it does not prove is an error.
    assert!(
        call(check(key + 45, ids))
            .unwrap_err()
            .contains("before epoch")
    );
    // A batch the record does not prove: listed apart, the others still read.
    let mut more = ids.clone();
    more.extend([7u8; 32]);
    let r = json(check(key, &more));
    assert_eq!(r["batches"].as_array().unwrap().len(), 8);
    assert_eq!(r["unproven"][0], format!("0x{}", "07".repeat(32)));
    assert!(call(check(key, &ids[..31])).is_err());
    call(lc_drop(h)).unwrap();
}

/// Mainnet block 26,547,105's header as the page gets it, against what a node answered for the
/// block: the blob gas used and the excess, both not 0 there, are not mixed up (BLOBBASEFEE
/// follows from the excess).
#[test]
fn a_mainnet_headers_json_has_the_blocks_blob_gas() {
    let dir = env!("CARGO_MANIFEST_DIR");
    // `length (u32 LE) ‖ part`, the header's RLP first.
    let parts = std::fs::read(format!("{dir}/tests/blocks1-mainnet.bin")).unwrap();
    let len = u32::from_le_bytes(parts[..4].try_into().unwrap()) as usize;
    let header = crate::blocks1::header_rlp(&parts[4..4 + len]).unwrap();
    let got = crate::blocks1::header_json(&header, &header.hash_slow());
    let block: serde_json::Value = serde_json::from_slice(
        &std::fs::read(format!("{dir}/testdata/blocks1/block-26547105.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(got["hash"], block["hash"]);
    for k in ["blobGasUsed", "excessBlobGas", "gasUsed", "gasLimit"] {
        let want = block[k].as_str().unwrap().trim_start_matches("0x");
        let want = u64::from_str_radix(want, 16).unwrap();
        assert_ne!(want, 0, "{k}");
        assert_eq!(got[k], want, "{k}");
    }
}
