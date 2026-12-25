//! Reading tx1 (`docs/tx-index.md`, "Client lookup"), without I/O: which slices to read,
//! which bucket of a slice holds a hash, and the candidates a bucket or a page gives. The
//! caller fetches the chunks; a candidate is only an answer once it is verified against the
//! block (blocks1), which this module does not do.

use crate::alloy_primitives::B256;
use anyhow::{Context, Result, ensure};

use super::layout::{
    TxBucketBody, TxBucketRecord, TxRecord, TxSliceRecord, decode_page, fingerprint, pages_file,
};
use crate::addr::cover::bucket_of;
use crate::addr::layout::PAGE_SIZE;
use crate::file::file_reference;

// addr1 and tx1 read the same slices for a head.
pub use crate::addr::read::slices;

/// The bucket of `t` in a slice with descriptor `slice`.
pub fn bucket(slice: &TxSliceRecord, t: &B256) -> u32 {
    bucket_of(t, slice.bucket_count)
}

/// What a bucket gives for a hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BucketHit {
    /// Candidates `(block, position)` from an inline bucket (empty: not in this slice).
    Candidates(Vec<(u64, u32)>),
    /// The records are in a pages file: search its pages ([`page_candidates`],
    /// [`page_first_fp`]).
    Paged {
        count: u32,
        pages: u32,
        pages_ref: B256,
    },
}

/// Decodes bucket `payload` of slice `slice`, checks that it is the bucket `t` belongs to,
/// and returns what it gives for `t`.
pub fn bucket_candidates(slice: &TxSliceRecord, payload: &[u8], t: &B256) -> Result<BucketHit> {
    let b = TxBucketRecord::decode(payload, slice.first_block)?;
    ensure!(
        (b.level, b.index) == (slice.level, slice.index),
        "bucket of slice ({}, {}) where ({}, {}) was asked",
        b.level,
        b.index,
        slice.level,
        slice.index
    );
    ensure!(
        b.bucket == bucket(slice, t),
        "bucket {} where {} was asked",
        b.bucket,
        bucket(slice, t)
    );
    Ok(match b.body {
        TxBucketBody::Inline(records) => BucketHit::Candidates(matching(&records, t)),
        TxBucketBody::Paged {
            count,
            pages,
            pages_ref,
        } => BucketHit::Paged {
            count,
            pages,
            pages_ref,
        },
    })
}

fn matching(records: &[TxRecord], t: &B256) -> Vec<(u64, u32)> {
    let fp = fingerprint(t);
    records
        .iter()
        .filter(|r| r.fp == fp)
        .map(|r| (r.block, r.position))
        .collect()
}

/// The fingerprint of the first record of a page: what a binary search over the pages of a
/// paged bucket compares. The records for one fingerprint start on the last page whose first
/// fingerprint is below it (or on page 0), and may run on into the following pages while
/// their first fingerprint equals it.
pub fn page_first_fp(page: &[u8]) -> Result<[u8; 8]> {
    ensure!(page.len() >= 2 + 8, "bucket page truncated");
    ensure!(page[..2] != [0, 0], "empty bucket page");
    Ok(page[2..10].try_into().unwrap())
}

/// The candidates one page of a paged bucket of slice `slice` gives for `t`.
pub fn page_candidates(slice: &TxSliceRecord, page: &[u8], t: &B256) -> Result<Vec<(u64, u32)>> {
    let records = decode_page(page, slice.first_block, slice.last_block())?;
    Ok(matching(&records, t))
}

/// The candidates for `t` in a paged bucket's whole pages file `file`, checked as [`find`]
/// checks it: its reference, its page count, the bucket order across pages, the record count
/// `count`, its canonical encoding, and that its records would not have fit inline.
pub fn paged_candidates(
    slice: &TxSliceRecord,
    count: u32,
    pages: u32,
    pages_ref: &B256,
    file: &[u8],
    t: &B256,
) -> Result<Vec<(u64, u32)>> {
    ensure!(
        file_reference(file) == *pages_ref,
        "pages file is not {pages_ref}"
    );
    let chunks: Vec<&[u8]> = file.chunks(PAGE_SIZE).collect();
    ensure!(
        chunks.len() == pages as usize,
        "pages file of {} pages, bucket says {pages}",
        chunks.len()
    );
    let mut records = Vec::new();
    for page in chunks {
        let recs = decode_page(page, slice.first_block, slice.last_block())?;
        let first = recs.first().context("an empty bucket page")?;
        ensure!(
            records.last().is_none_or(|prev| prev < first),
            "pages not in bucket order across a page boundary"
        );
        records.extend(recs);
    }
    ensure!(
        records.len() == count as usize,
        "pages hold {} records, bucket says {count}",
        records.len()
    );
    // Greedy pages, the last one unpadded: one file per bucket, as `pages_file`
    // writes it (the page search relies on it).
    ensure!(
        pages_file(&records, slice.first_block) == file,
        "pages file {pages_ref} is not the canonical encoding of its records"
    );
    let inline = TxBucketRecord::INLINE_HEADER
        + records
            .iter()
            .map(|r| TxRecord::encoded_len(r.block, r.position, slice.first_block))
            .sum::<usize>();
    ensure!(
        inline > PAGE_SIZE,
        "a paged bucket of {inline} bytes, which fits inline"
    );
    Ok(matching(&records, t))
}

/// Every candidate for `t` in a slice held in memory: its bucket payloads (index = bucket
/// number) and the pages files they name, by reference. For tools and tests; a client reads
/// one bucket and, for a paged one, a few pages. A pages file is checked whole: its
/// reference, its page count, the bucket order across pages, the record count, and that its
/// records would not have fit inline.
pub fn find(
    slice: &TxSliceRecord,
    buckets: &[Vec<u8>],
    files: &[(B256, Vec<u8>)],
    t: &B256,
) -> Result<Vec<(u64, u32)>> {
    ensure!(
        buckets.len() == slice.bucket_count as usize,
        "{} buckets for a slice of {}",
        buckets.len(),
        slice.bucket_count
    );
    let k = bucket(slice, t) as usize;
    let payload = buckets.get(k).context("a slice without buckets")?;
    match bucket_candidates(slice, payload, t)? {
        BucketHit::Candidates(c) => Ok(c),
        BucketHit::Paged {
            count,
            pages,
            pages_ref,
        } => {
            let (_, file) = files
                .iter()
                .find(|(r, _)| *r == pages_ref)
                .ok_or_else(|| anyhow::anyhow!("pages file {pages_ref} missing"))?;
            paged_candidates(slice, count, pages, &pages_ref, file, t)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::layout::HeadRecord;

    #[test]
    fn slices_are_the_resolved_cover_newest_first_from_the_start() {
        let head = HeadRecord {
            first_unit: 5,
            units: 13,
            last_block_hash: B256::ZERO,
            last_block_timestamp: 0,
            pending: vec![],
        };
        // Cover of 13 = (3, 0), (2, 2), (0, 12); all end after unit 5.
        assert_eq!(slices(&head), vec![(0, 12), (2, 2), (3, 0)]);
        let later = HeadRecord {
            first_unit: 9,
            ..head
        };
        assert_eq!(slices(&later), vec![(0, 12), (2, 2)]);
    }

    #[test]
    fn a_page_names_its_first_fingerprint() {
        use crate::tx1::layout::pages_file;
        let records: Vec<TxRecord> = (0..3u32)
            .map(|i| TxRecord {
                fp: [i as u8 + 7; 8],
                block: 1,
                position: i,
            })
            .collect();
        let file = pages_file(&records, 0);
        assert_eq!(page_first_fp(&file).unwrap(), [7; 8]);
        let slice = TxSliceRecord {
            level: 0,
            index: 0,
            first_block: 0,
            last_block_hash: B256::ZERO,
            bucket_count: 1,
            transactions: 3,
            buckets_root: B256::ZERO,
        };
        let mut t = [0u8; 32];
        t[4..12].copy_from_slice(&[8; 8]);
        assert_eq!(
            page_candidates(&slice, &file, &B256::from(t)).unwrap(),
            vec![(1, 1)]
        );
        assert!(page_first_fp(&[0, 1, 2]).is_err());
        assert!(page_first_fp(&[0; 12]).is_err(), "an empty page");
    }
}
