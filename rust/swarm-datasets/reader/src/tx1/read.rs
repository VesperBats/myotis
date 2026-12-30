//! What a tx1 reader checks of each record before it uses it (`docs/tx-index.md`, "Client
//! lookup"), for the browser's reader: a head against the origin (addr1's check), a slice descriptor against
//! the slice it was read for, a page of a paged bucket against the hash looked up. The SOC
//! signatures and the pages file's chunks are checked by the caller ([`crate::soc`],
//! [`crate::file`]); the candidates are index claims until blocks1 verifies them.

use std::cmp::Ordering;

use crate::alloy_primitives::B256;
use anyhow::{Result, ensure};

use super::layout::{TxSliceRecord, fingerprint};
use super::lookup::{page_candidates, page_first_fp};
use crate::addr::cover::SliceId;
use crate::addr::layout::held_first_block;

// addr1 and tx1 share the head format and its check.
pub use crate::addr::read::head;

/// The descriptor of slice `s` in an index from unit `first_unit`: the record of `s`, starting
/// where that index makes it start. `s` must exist in that index ([`crate::addr::cover::held`]
/// not empty), as every slice [`super::lookup::slices`] names does.
pub fn slice(s: SliceId, first_unit: u64, payload: &[u8]) -> Result<TxSliceRecord> {
    let rec = TxSliceRecord::decode(payload)?;
    ensure!(
        (rec.level, rec.index) == s,
        "slice ({}, {}) holds the record of ({}, {})",
        s.0,
        s.1,
        rec.level,
        rec.index
    );
    ensure!(
        !crate::addr::cover::held(s, first_unit).is_empty(),
        "slice ({}, {}) ends before the index starts at unit {first_unit}",
        s.0,
        s.1
    );
    let first = held_first_block(s.0, s.1, first_unit);
    ensure!(
        rec.first_block == first,
        "slice ({}, {}) starts at block {}, the index makes it start at {first}",
        s.0,
        s.1,
        rec.first_block
    );
    Ok(rec)
}

/// One page of a paged bucket of `slice`, read for `t`: how the page's first fingerprint
/// compares with `t`'s (what the search over the pages steps by: `t`'s records start on the
/// last page whose first fingerprint is below it, or on page 0, and run on into the pages
/// whose first fingerprint equals it), and the candidates the page gives for `t`.
pub fn page(slice: &TxSliceRecord, page: &[u8], t: &B256) -> Result<(Ordering, Vec<(u64, u32)>)> {
    let first = page_first_fp(page)?;
    let candidates = page_candidates(slice, page, t)?;
    Ok((first.cmp(&fingerprint(t)), candidates))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx1::layout::{TxRecord, pages_file};

    #[test]
    fn a_slice_is_the_one_asked_for_from_the_index_s_start() {
        let rec = TxSliceRecord {
            level: 3,
            index: 0,
            first_block: 5 * 64,
            last_block_hash: B256::ZERO,
            bucket_count: 1,
            transactions: 0,
            buckets_root: B256::ZERO,
        };
        let p = rec.encode();
        assert_eq!(slice((3, 0), 5, &p).unwrap(), rec);
        assert!(slice((3, 1), 5, &p).is_err(), "another slice's record");
        assert!(slice((3, 0), 4, &p).is_err(), "another index's start");
        assert!(
            slice((3, 0), 8, &p).is_err(),
            "a slice that index does not hold"
        );
    }

    #[test]
    fn a_page_says_where_the_hash_lies() {
        let rec = TxSliceRecord {
            level: 0,
            index: 0,
            first_block: 0,
            last_block_hash: B256::ZERO,
            bucket_count: 1,
            transactions: 2,
            buckets_root: B256::ZERO,
        };
        let records = [5u8, 7].map(|b| TxRecord {
            fp: [b; 8],
            block: b as u64,
            position: 0,
        });
        let file = pages_file(&records, 0);
        let t = |fp: u8| {
            let mut t = [0u8; 32];
            t[4..12].copy_from_slice(&[fp; 8]);
            B256::from(t)
        };
        assert_eq!(
            page(&rec, &file, &t(4)).unwrap(),
            (Ordering::Greater, vec![])
        );
        assert_eq!(
            page(&rec, &file, &t(5)).unwrap(),
            (Ordering::Equal, vec![(5, 0)])
        );
        assert_eq!(
            page(&rec, &file, &t(7)).unwrap(),
            (Ordering::Less, vec![(7, 0)])
        );
    }
}
