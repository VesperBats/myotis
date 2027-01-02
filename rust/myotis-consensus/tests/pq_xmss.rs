//! leanXMSS verification against the known answers in `rust/testdata/lc/pq` (see its
//! README): the consensus-specs one, and the reference implementation's 32 verdicts.

use myotis_consensus::pq::xmss::{verify, PUBKEY_SIZE, SIGNATURE_SIZE};
use std::collections::HashMap;

fn read(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../testdata/lc/pq").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The quoted hex value of `key` in the flat KAT file.
fn field(json: &str, key: &str) -> Vec<u8> {
    let rest = json.split_once(&format!("\"{key}\": \"")).unwrap().1;
    unhex(rest.split_once('"').unwrap().0)
}

#[test]
fn consensus_specs_known_answer() {
    let json = read("xmss_kat.json");
    let pubkey: [u8; PUBKEY_SIZE] = field(&json, "pubkey").try_into().unwrap();
    let message: [u8; 40] = field(&json, "message").try_into().unwrap();
    let signature: [u8; SIGNATURE_SIZE] = field(&json, "signature").try_into().unwrap();
    assert!(verify(&pubkey, &message, &signature));

    assert!(!verify(&pubkey, &[0; 40], &signature));
    // One bit in each part: leaf index, randomizer, first and last chain, the path's ends.
    for at in [0, 3, 4, 23, 24, 1623, 1624, SIGNATURE_SIZE - 1] {
        let mut bad = signature;
        bad[at] ^= 1;
        assert!(!verify(&pubkey, &message, &bad), "byte {at}");
    }
    // The root and the public parameter.
    for at in [0, 19, 20, 39] {
        let mut bad = pubkey;
        bad[at] ^= 1;
        assert!(!verify(&bad, &message, &signature), "byte {at}");
    }
}

#[test]
fn reference_verdicts() {
    let mut fields: HashMap<String, [Vec<u8>; 3]> = HashMap::new();
    let (mut accepted, mut refused) = (0, 0);
    for line in read("xmss_reference.hex").lines().filter(|l| !l.starts_with('#')) {
        let parts: Vec<&str> = line.split(' ').collect();
        let case = match parts[3].strip_prefix('@') {
            None => [unhex(parts[3]), unhex(parts[4]), unhex(parts[5])],
            Some(base) => {
                let mut case = fields[base].clone();
                for (field, patch) in case.iter_mut().zip(&parts[4..]).filter(|(_, p)| **p != "-") {
                    for run in patch.split(',') {
                        let (offset, bytes) = run.split_once(':').unwrap();
                        let offset = usize::from_str_radix(offset, 16).unwrap();
                        let bytes = unhex(bytes);
                        field[offset..offset + bytes.len()].copy_from_slice(&bytes);
                    }
                }
                case
            }
        };
        let leaf: u32 = parts[2].parse().unwrap();
        let signature = [&leaf.to_le_bytes()[..], &case[2]].concat();
        let verdict = verify(
            &case[0][..].try_into().unwrap(),
            &case[1][..].try_into().unwrap(),
            &signature.try_into().unwrap(),
        );
        assert_eq!(verdict, parts[1] == "accept", "{}", parts[0]);
        *(if verdict { &mut accepted } else { &mut refused }) += 1;
        fields.insert(parts[0].to_string(), case);
    }
    assert_eq!((accepted, refused), (5, 27));
}
