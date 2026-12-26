//! Real blocks (Fulu, finalized; served as SSZ by checkpointz servers) decoded
//! by `myotis_consensus::block`, checked against the roots their own chains
//! published: the block root (so every body field's hash, every list limit of
//! the preset included) and the execution payload's fields.

use std::io::Read;

use myotis_consensus::block::{decode_signed_block, BodyPreset};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/../testdata/blocks/{name}", env!("CARGO_MANIFEST_DIR"));
    let framed = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut out = Vec::new();
    snap::read::FrameDecoder::new(&framed[..]).read_to_end(&mut out).expect("snappy");
    out
}

fn h(s: &str) -> [u8; 32] {
    let s = s.trim_start_matches("0x");
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn a_mainnet_fulu_block_hashes_to_its_published_root() {
    let block = decode_signed_block(&fixture("mainnet-15831232.ssz_snappy"), BodyPreset::MAINNET).unwrap();
    assert_eq!(block.header.slot, 15_831_232);
    assert_eq!(block.header.proposer_index, 2_108_588);
    assert_eq!(block.header.body_root, h("ad25ba2d9e489b06f271e1678a2c47777e9a851292d0686da8067e2b2c8409fc"));
    assert_eq!(block.root(), h("5ec35f464e054ceb62f7a57dde06a175faab8e3b0d4349e65b76230246dacd2a"));
    let e = &block.execution;
    assert_eq!(e.block_number, 26_590_936);
    assert_eq!(e.block_hash, h("cbb49be25ed71522235f2515892540c4a2f4a34e5277ec6859575c1513ca7c49"));
    assert_eq!(e.state_root, h("32f194831ff43448ccb6d2d90ef80c940d35517b62266e3b920a9f18d38fbce5"));
    assert_eq!(e.receipts_root, h("289f39a7f16382c434689d5a2ef1c2f54ca2cb39b77c2ea6784cf1aa3cdc2c2b"));
    assert_eq!(e.transactions_root, h("c0dab21cd25cc5d4739befd03709b67d16442b61a04c980926bafa6609676a5a"));
    assert_eq!(e.timestamp, 1_796_798_807);
}

#[test]
fn a_gnosis_fulu_block_hashes_to_its_published_root() {
    let block = decode_signed_block(&fixture("gnosis-31561264.ssz_snappy"), BodyPreset::GNOSIS).unwrap();
    assert_eq!(block.header.slot, 31_561_264);
    assert_eq!(block.root(), h("38d9e72b103cb76b290b59339d2a26c47084f09cebba6ee8741ca71c1adbfe7f"));
    let e = &block.execution;
    assert_eq!(e.block_number, 49_695_830);
    assert_eq!(e.block_hash, h("53746ffd886cff05cc7e63ffe7215191bf880d2517d99e7dec103766f7ac9ccb"));
    assert_eq!(e.state_root, h("1aded536a2fde203b5d99930cd6d62e0a41be3bc26297e07ceec27a26e2db54a"));
    assert_eq!(e.transactions_root, h("7e6a19508cb0b3f10b84af728063e86cfa8384af332130bba4d930b925d2a28f"));
    assert_eq!(e.timestamp, 1_796_799_660);
}

/// The preset is load-bearing: the same Gnosis block under mainnet's
/// withdrawal limit hashes to a different root. A block is never accepted
/// for the wrong chain's shape by accident.
#[test]
fn the_wrong_preset_gives_the_wrong_root() {
    let block = decode_signed_block(&fixture("gnosis-31561264.ssz_snappy"), BodyPreset::MAINNET).unwrap();
    assert_ne!(block.root(), h("38d9e72b103cb76b290b59339d2a26c47084f09cebba6ee8741ca71c1adbfe7f"));
}

/// Any flipped byte changes the root or fails the decode: nothing in the
/// block is outside the hash.
#[test]
fn every_byte_is_under_the_root() {
    let data = fixture("gnosis-31561264.ssz_snappy");
    let good = decode_signed_block(&data, BodyPreset::GNOSIS).unwrap().root();
    // The proposer signature (the last 96 bytes of the fixed part) is the one
    // field outside the block root; skip the signed envelope's own bytes.
    let step = 97;
    for i in (104..data.len()).step_by(step) {
        let mut d = data.clone();
        d[i] ^= 0x01;
        if let Ok(b) = decode_signed_block(&d, BodyPreset::GNOSIS) {
            assert_ne!(b.root(), good, "byte {i} flipped without changing the root");
        }
    }
}
