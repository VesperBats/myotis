//! Reading a slice's small codes: the search in the tree of its section 8. The tree's records,
//! their identifiers and the builder are `ethswarm-format`'s, re-exported here.

use super::read::Fetch;
use crate::alloy_primitives::B256;
use anyhow::{Result, bail, ensure};
pub use ethswarm_format::state1::codes::{
    CodeTree, KIND_CODE_TREE, MAX_PACKED_CODE, id, is_packed, section8,
};

/// A record of the tree is empty, or not of the height the index above it says: either may be
/// the wrong one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeTreeMismatch(String);

impl std::fmt::Display for CodeTreeMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "state1: {}", self.0)
    }
}

impl std::error::Error for CodeTreeMismatch {}

/// The code with hash `want` in section 8 of a slice, `None` if it is not there. What the
/// tree says is not proved, only a code it gives. Records that do not fit together are a
/// [`CodeTreeMismatch`].
pub fn find(
    chain: u64,
    level: u8,
    hash: &B256,
    want: &B256,
    fetch: &mut Fetch,
) -> Result<Option<Vec<u8>>> {
    let mut node = CodeTree::decode(&fetch(id::root(chain, level, hash))?)?;
    loop {
        let (below, i) = match node {
            CodeTree::Leaf(codes) => {
                return Ok(codes.into_iter().find(|(h, _)| h == want).map(|(_, c)| c));
            }
            CodeTree::Index {
                height,
                first,
                separators,
            } => {
                let i = separators.partition_point(|s| s[..] <= want[..]) as u32;
                // The decoder refuses an index of height 0 and a child number that does not
                // fit; checked here too, since the walk ends only as the height goes down.
                height
                    .checked_sub(1)
                    .zip(first.checked_add(i))
                    .ok_or_else(|| {
                        CodeTreeMismatch(format!("an index of height {height} at child {first}"))
                    })?
            }
        };
        node = CodeTree::decode(&fetch(id::at(chain, level, hash, below, i))?)?;
        let got = match &node {
            CodeTree::Leaf(codes) if codes.is_empty() => {
                bail!(CodeTreeMismatch("an empty leaf below an index".into()))
            }
            CodeTree::Leaf(_) => 0,
            CodeTree::Index { height, .. } => *height,
        };
        ensure!(
            got == below,
            CodeTreeMismatch(format!(
                "a code tree record of height {got} at height {below}"
            ))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::account::{Account, EMPTY_CODE, EMPTY_ROOT};
    use super::super::records::Cut;
    use super::super::sread::Code;
    use super::super::step::{CodeRead, Need, VersionRead, read_over};
    use super::super::storage::{self, CodeRec};
    use super::super::versions::{self, CoverEntry, StorageVersion, Version};
    use super::super::vread::OpenVersion;
    use super::*;
    use crate::alloy_primitives::keccak256;
    use ethswarm_format::state1::records::MAX_RECORD;
    use std::collections::{BTreeMap, BTreeSet};

    const H: B256 = B256::repeat_byte(7);

    fn build(codes: &BTreeMap<B256, Vec<u8>>) -> BTreeMap<B256, Vec<u8>> {
        let mut out = BTreeMap::new();
        let it = codes.iter().map(|(h, c)| Ok((*h, c.clone())));
        section8(1, 3, &H, it, &mut |id, rec| {
            assert!(out.insert(id, rec).is_none(), "one identifier, one record");
            Ok(())
        })
        .unwrap();
        out
    }

    /// `n` codes of `len` bytes, by their hash.
    fn codes(n: u32, len: usize) -> BTreeMap<B256, Vec<u8>> {
        (0..n)
            .map(|i| {
                let mut c = vec![0xef; len];
                c[..4].copy_from_slice(&i.to_be_bytes());
                (keccak256(&c), c)
            })
            .collect()
    }

    fn look(recs: &BTreeMap<B256, Vec<u8>>, want: &B256) -> (Option<Vec<u8>>, usize) {
        let mut n = 0;
        let got = find(1, 3, &H, want, &mut |id| {
            n += 1;
            Ok(recs[&id].clone())
        });
        (got.unwrap(), n)
    }

    #[test]
    fn every_code_is_found_and_no_other() {
        // One leaf, two, one index, and an index above indexes. 511 codes of 7 bytes fill a
        // leaf to its last byte.
        for (n, len, heights) in [
            (0, 23, 1),
            (170, 23, 1),
            (171, 23, 2),
            (511, 7, 1),
            (512, 7, 2),
            (40_000, 255, 3),
        ] {
            let all = codes(n, len);
            let recs = build(&all);
            assert!(recs.values().all(|r| r.len() <= MAX_RECORD));
            for (h, c) in all.iter().step_by(all.len() / 500 + 1) {
                assert_eq!(look(&recs, h), (Some(c.clone()), heights), "{n} codes");
                // Its neighbours in the order of hashes: at the edges of the records too.
                let mut next = *h;
                next.0[31] ^= 1;
                assert_eq!(look(&recs, &next).0, None);
            }
            for h in [B256::ZERO, B256::repeat_byte(0xff)] {
                assert_eq!(look(&recs, &h).0, None);
            }
        }
    }

    /// A version whose cover has a slice for each of `slices`' codes, and their records.
    fn version(slices: &[BTreeMap<B256, Vec<u8>>]) -> (OpenVersion, BTreeMap<B256, Vec<u8>>) {
        let mut recs = BTreeMap::new();
        let mut cover = vec![];
        for (i, codes) in slices.iter().enumerate() {
            let hash = B256::repeat_byte(i as u8 + 1);
            let it = codes.iter().map(|(h, c)| Ok((*h, c.clone())));
            section8(1, 0, &hash, it, &mut |id, rec| {
                recs.insert(id, rec);
                Ok(())
            })
            .unwrap();
            cover.push(CoverEntry {
                level: 0,
                last: 100 - i as u64,
                hash,
                m: [1; 5],
            });
        }
        let v = OpenVersion {
            chain: 1,
            state_root: B256::ZERO,
            version: Version {
                generation_start: 100 - slices.len() as u64,
                generation_bits: 18,
                cut: Cut::Mainnet,
                cover,
            },
            m7: Some(vec![1; slices.len()]),
            codes_from: Some(101 - slices.len() as u64),
        };
        (v, recs)
    }

    fn holder(code_hash: B256) -> Account {
        Account {
            nonce: 1,
            balance: Default::default(),
            storage_root: EMPTY_ROOT,
            code_hash,
        }
    }

    /// The code, and the round trips after the account's when each wave is fetched at once.
    fn step(v: &OpenVersion, recs: &BTreeMap<B256, Vec<u8>>, want: B256) -> (Code, usize) {
        let mut r = CodeRead::at_version(v.clone(), holder(want));
        let mut have: BTreeSet<B256> = v.code_wave().into_iter().collect();
        let mut trips = 0;
        loop {
            match r.next().unwrap() {
                Need::Done(c) => return (c, trips),
                Need::Record(id) => {
                    if !have.contains(&id) {
                        trips += 1;
                        have.insert(id);
                        have.extend(r.wave());
                    }
                    r.feed(id, recs[&id].clone()).unwrap();
                }
            }
        }
    }

    #[test]
    fn a_step_searches_the_slices_side_by_side_then_reads_the_code_record() {
        let slices = [
            codes(400, 23),
            codes(0, 23),
            codes(300, 45),
            codes(5_000, 200),
        ];
        let (v, mut recs) = version(&slices);
        for (i, trips) in [(0, 1), (2, 1), (3, 1)] {
            let (h, c) = slices[i].iter().nth(150).unwrap();
            assert_eq!(step(&v, &recs, *h), (Code::Inline(c.clone()), trips), "{i}");
        }
        // A longer code: its record is fetched beside the leaves.
        let long = vec![7u8; 3_000];
        let h = keccak256(&long);
        let rec = CodeRec::Inline(long.clone()).encode().unwrap();
        recs.insert(storage::id::code(1, &h), rec);
        assert_eq!(step(&v, &recs, h), (Code::Inline(long.clone()), 1));
        // With no index among the slices it is the next round trip.
        let (v, mut recs) = version(&[codes(100, 23), codes(0, 23)]);
        let rec = CodeRec::Inline(long.clone()).encode().unwrap();
        recs.insert(storage::id::code(1, &h), rec);
        assert_eq!(step(&v, &recs, h), (Code::Inline(long), 1));
        assert_eq!(step(&v, &recs, EMPTY_CODE), (Code::Empty, 0));
        // A version of kind 43: every code has a record, and no slice is asked.
        let old = OpenVersion {
            codes_from: None,
            ..v.clone()
        };
        assert!(old.code_wave().is_empty());
        let (h, c) = slices[0].iter().next().unwrap();
        let rec = CodeRec::Inline(c.clone()).encode().unwrap();
        let mut all = BTreeMap::from([(storage::id::code(1, h), rec)]);
        assert_eq!(step(&old, &all, *h), (Code::Inline(c.clone()), 1));
        // Packed from the newest slice's block on: that one alone is searched.
        let since = OpenVersion {
            codes_from: Some(100),
            ..v
        };
        assert_eq!(since.code_wave(), [id::root(1, 0, &B256::repeat_byte(1))]);
        all.extend(recs);
        assert_eq!(step(&since, &all, *h).0, Code::Inline(c.clone()));
    }

    /// A record of the slices' trees that is not to be had costs a code only where it was.
    #[test]
    fn a_step_goes_on_without_a_slice_that_cannot_be_read() {
        let slices = [codes(400, 23), codes(300, 45)];
        let (v, mut recs) = version(&slices);
        let long = vec![7u8; 3_000];
        let h = keccak256(&long);
        let code = |h: &B256| storage::id::code(1, h);
        recs.insert(code(&h), CodeRec::Inline(long.clone()).encode().unwrap());
        let root = v.code_wave()[0];
        // Reads `want` without `gone`; the record it ends at, if it does.
        let read = |want: B256, gone: B256| {
            let mut r = CodeRead::at_version(v.clone(), holder(want));
            loop {
                match r.next().unwrap() {
                    Need::Done(c) => return Ok(c),
                    Need::Record(id) if id == gone || !recs.contains_key(&id) => {
                        assert!(r.skip(B256::ZERO).is_err(), "not asked for");
                        if !r.skip(id).unwrap() {
                            return Err(id);
                        }
                    }
                    Need::Record(id) => r.feed(id, recs[&id].clone()).unwrap(),
                }
            }
        };
        let (at_new, _) = slices[0].iter().nth(150).unwrap();
        let (at_old, c) = slices[1].iter().nth(150).unwrap();
        assert_eq!(read(h, root), Ok(Code::Inline(long.clone())));
        assert_eq!(read(*at_old, root), Ok(Code::Inline(c.clone())));
        assert_eq!(read(*at_new, root), Err(code(at_new)));
        // The second slice's root, given up after the first one's was fed.
        let (at_new, c) = slices[0].iter().nth(150).unwrap();
        let second = v.code_wave()[1];
        assert_eq!(read(h, second), Ok(Code::Inline(long.clone())));
        assert_eq!(read(*at_new, second), Ok(Code::Inline(c.clone())));
        assert_eq!(read(*at_old, second), Err(code(at_old)));
        // Nothing stands in for the code record.
        assert_eq!(read(h, code(&h)), Err(code(&h)));
    }

    /// A slice searched to its end, or given up, is not searched again.
    #[test]
    fn a_step_leaves_out_the_slices_it_is_done_with() {
        // Three roots that are leaves; the code is in none.
        let (v, recs) = version(&[codes(100, 23), codes(50, 45), codes(0, 23)]);
        let roots = v.code_wave();
        let mut r = CodeRead::at_version(v, holder(B256::ZERO));
        r.feed(roots[0], recs[&roots[0]].clone()).unwrap();
        assert_eq!(r.without, BTreeSet::from([0]));
        assert!(r.skip(roots[1]).unwrap());
        assert_eq!(r.without, BTreeSet::from([0, 1]));
        r.feed(roots[2], recs[&roots[2]].clone()).unwrap();
        assert_eq!(r.without, BTreeSet::from([0, 1, 2]));
        let code = storage::id::code(1, &B256::ZERO);
        assert_eq!(r.next().unwrap(), Need::Record(code));
    }

    /// A record refused alone may be given up like one that is not to be had.
    #[test]
    fn a_step_goes_on_after_a_refused_record_is_given_up() {
        let slices = [codes(100, 23), codes(50, 45)];
        let (v, recs) = version(&slices);
        let roots = v.code_wave();
        let refused = |r: &mut CodeRead, id: B256| {
            let e = r.feed(id, vec![1, 2, 3]).unwrap_err();
            assert!(!read_over(&e), "{e:#}");
            assert_eq!(r.next().unwrap(), Need::Record(id));
            assert!(r.skip(id).unwrap());
        };
        // The first record.
        let (h, c) = slices[1].iter().nth(20).unwrap();
        let mut r = CodeRead::at_version(v.clone(), holder(*h));
        refused(&mut r, roots[0]);
        r.feed(roots[1], recs[&roots[1]].clone()).unwrap();
        assert_eq!(r.next().unwrap(), Need::Done(Code::Inline(c.clone())));
        // After another one was fed.
        let mut r = CodeRead::at_version(v, holder(*h));
        r.feed(roots[0], recs[&roots[0]].clone()).unwrap();
        refused(&mut r, roots[1]);
        assert_eq!(r.next().unwrap(), Need::Record(storage::id::code(1, h)));
    }

    /// The version record says from which block on the slices have small codes.
    #[test]
    fn a_version_record_leads_to_its_small_codes() {
        let slices = [codes(400, 23), codes(300, 45)];
        let (v, recs) = version(&slices);
        let rec = StorageVersion {
            version: v.version.clone(),
            m7: vec![1; 2],
            codes_from: v.codes_from,
        }
        .encode()
        .unwrap();
        let id = versions::id::version(1, &v.state_root);
        let opened = OpenVersion::open(1, v.state_root, &mut |want| {
            assert_eq!(want, id);
            Ok(rec.clone())
        })
        .unwrap();
        let mut r = VersionRead::new(1, v.state_root, B256::ZERO);
        r.feed(id, rec).unwrap();
        for got in [opened, r.version().unwrap()] {
            assert_eq!(got.codes_from, Some(99));
            for s in &slices {
                let (h, c) = s.iter().nth(150).unwrap();
                assert_eq!(step(&got, &recs, *h).0, Code::Inline(c.clone()));
            }
        }
    }

    #[test]
    fn a_leaf_that_does_not_fit_its_index_ends_the_step() {
        let all = codes(400, 23);
        let (v, recs) = version(std::slice::from_ref(&all));
        let hash = v.version.cover[0].hash;
        let root = CodeTree::Index {
            height: 2,
            first: 0,
            separators: vec![],
        };
        let mut r = CodeRead::at_version(v, holder(*all.keys().next().unwrap()));
        r.feed(id::root(1, 0, &hash), root.encode().unwrap())
            .unwrap();
        // The right leaf, garbled: refused alone.
        let below = id::at(1, 0, &hash, 1, 0);
        assert_eq!(r.next().unwrap(), Need::Record(below));
        let e = r.feed(below, vec![1, 2, 3]).unwrap_err();
        assert!(!read_over(&e), "{e:#}");
        let leaf = recs[&id::at(1, 0, &hash, 0, 0)].clone();
        let e = r.feed(below, leaf).unwrap_err();
        assert!(read_over(&e), "{e:#}");
    }

    #[test]
    fn an_index_of_one_child_is_read_like_any_other() {
        let all = codes(30_000, 255);
        let first = &build(&all)[&id::at(1, 3, &H, 1, 0)];
        let CodeTree::Index { separators, .. } = CodeTree::decode(first).unwrap() else {
            panic!("an index")
        };
        // One leaf more than the first index names, of 15 codes each.
        let n = 15 * (separators.len() + 1) + 1;
        let some: BTreeMap<_, _> = all.into_iter().take(n).collect();
        let recs = build(&some);
        let one = &recs[&id::at(1, 3, &H, 1, 1)];
        assert!(
            matches!(CodeTree::decode(one).unwrap(), CodeTree::Index { separators, .. } if separators.is_empty())
        );
        for (h, c) in some.iter().rev().take(40) {
            assert_eq!(look(&recs, h), (Some(c.clone()), 3));
        }
    }

    #[test]
    fn a_crowded_range_of_hashes_costs_what_any_other_does() {
        // Codes whose hashes were searched for to share their first byte.
        let all: BTreeMap<B256, Vec<u8>> = codes(400_000, 23)
            .into_iter()
            .filter(|(h, _)| h[0] == 0x5a)
            .collect();
        assert!(all.len() > 1_300);
        let recs = build(&all);
        assert_eq!(recs.len(), all.len().div_ceil(170) + 1);
        for (h, c) in &all {
            assert_eq!(look(&recs, h).0.as_ref(), Some(c));
        }
    }

    #[test]
    fn a_child_that_does_not_fit_its_index_is_refused() {
        let want = keccak256([1]);
        let index = CodeTree::Index {
            height: 1,
            first: 0,
            separators: vec![vec![0x80]],
        };
        let root = index.encode().unwrap();
        // A child of another height, or an empty one, below an index.
        for child in [CodeTree::Leaf(vec![]).encode().unwrap(), root.clone()] {
            let e = find(1, 3, &H, &want, &mut |i| {
                Ok(if i == id::root(1, 3, &H) {
                    root.clone()
                } else {
                    child.clone()
                })
            })
            .unwrap_err();
            assert!(e.is::<CodeTreeMismatch>(), "{e:#}");
        }
    }
}
