//! What a reader of addr1 checks of each record before it uses it (`docs/address-index.md`,
//! "Client lookup"), for the browser's reader: a head against the origin (tx1 shares the head
//! format, this check and the slices a lookup reads), a slice descriptor against the slice it
//! was read for, a bucket or a page of a paged bucket against the address looked up, a spill
//! page against its slice. The SOC signatures and the files' chunks are checked by the caller
//! ([`crate::soc`], [`crate::file`]); the entries are index claims until a block shows them.

use std::cmp::Ordering;

use crate::alloy_primitives::{Address, B256, keccak256};
use anyhow::{Context, Result, bail, ensure};

use super::cover::{SliceId, bucket_of, fingerprint, held, resolve};
use super::layout::{
    AddressRecord, BucketBody, BucketRecord, Entry, HeadRecord, SliceRecord, decode_bucket_page,
    held_first_block, spill_count as count_check, spill_page as decode_spill, spill_page_content,
    spill_pages_follow,
};

/// The slices a lookup reads for head `head`, newest first: the resolved cover (pending
/// merges expanded), without the slices that end before the index's start. The same for
/// addr1 and tx1.
pub fn slices(head: &HeadRecord) -> Vec<SliceId> {
    let mut out: Vec<SliceId> = resolve(head.units, &head.pending)
        .into_iter()
        .filter(|s| !held(*s, head.first_unit).is_empty())
        .collect();
    out.reverse();
    out
}

/// Head update `n` of an index whose origin is `origin`: it announces `N0 + n` units and the
/// origin's start, and update 0 is the origin itself (the origin is a copy of it).
pub fn head(origin: &HeadRecord, n: u64, payload: &[u8]) -> Result<HeadRecord> {
    let head = HeadRecord::decode(payload)?;
    ensure!(
        Some(head.units) == origin.units.checked_add(n),
        "head update {n} announces {} units, expected {} + {n}",
        head.units,
        origin.units
    );
    ensure!(
        head.first_unit == origin.first_unit,
        "head update {n} starts at block {}, the origin at {}",
        head.first_block(),
        origin.first_block()
    );
    ensure!(
        n > 0 || head == *origin,
        "head update 0 differs from the origin"
    );
    Ok(head)
}

/// The descriptor of slice `s` in an index from unit `first_unit`: the record of `s`, starting
/// where that index makes it start.
pub fn slice(s: SliceId, first_unit: u64, payload: &[u8]) -> Result<SliceRecord> {
    let rec = SliceRecord::decode(payload)?;
    ensure!(
        (rec.level, rec.index) == s,
        "slice ({}, {}) holds the record of ({}, {})",
        s.0,
        s.1,
        rec.level,
        rec.index
    );
    ensure!(
        !held(s, first_unit).is_empty(),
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

/// A descriptor's payload decoded again, once [`slice()`] has checked it (the browser's module
/// keeps no state between calls).
pub fn slice_record(payload: &[u8]) -> Result<SliceRecord> {
    SliceRecord::decode(payload)
}

/// The hash an address's bucket and fingerprint come from.
pub fn address_hash(a: &Address) -> B256 {
    keccak256(a.as_slice())
}

/// The bucket of address `a` in a slice with descriptor `slice`.
pub fn bucket(slice: &SliceRecord, a: &Address) -> u32 {
    bucket_of(&address_hash(a), slice.bucket_count)
}

/// The records of the address with hash `h` (its fingerprint's) among a bucket's records.
pub fn records_of(records: Vec<AddressRecord>, h: &B256) -> Vec<AddressRecord> {
    let fp = fingerprint(h);
    records.into_iter().filter(|r| r.fp == fp).collect()
}

/// Bucket `payload`, read as bucket `k` of slice `slice`: it must be that bucket.
pub fn bucket_record(slice: &SliceRecord, payload: &[u8], k: u32) -> Result<BucketRecord> {
    let b = BucketRecord::decode(payload, slice.first_block)?;
    ensure!(
        (b.level, b.index, b.bucket) == (slice.level, slice.index, k),
        "bucket {k} of slice ({}, {}) holds bucket {} of ({}, {})",
        slice.level,
        slice.index,
        b.bucket,
        b.level,
        b.index
    );
    Ok(b)
}

/// What a bucket gives for an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BucketHit {
    /// The records with the address's fingerprint, from an inline bucket (usually one, none
    /// when the slice does not hold the address, more on a fingerprint collision).
    Records(Vec<AddressRecord>),
    /// The records are in a pages file: search its pages ([`page`]).
    Paged {
        count: u32,
        pages: u32,
        pages_ref: B256,
    },
}

/// Decodes bucket `payload` of slice `slice`, checks that it is the bucket `a` belongs to, and
/// returns what it gives for `a`.
pub fn bucket_records(slice: &SliceRecord, payload: &[u8], a: &Address) -> Result<BucketHit> {
    let b = bucket_record(slice, payload, bucket(slice, a))?;
    Ok(match b.body {
        BucketBody::Inline(records) => BucketHit::Records(records_of(records, &address_hash(a))),
        BucketBody::Paged {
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

/// One page of a paged bucket of `slice`, read for address `a`: how the page's first
/// fingerprint compares with `a`'s (the search over the pages steps by it, as tx1's: `a`'s
/// records start on the last page whose first fingerprint is below it, or on page 0, and run
/// on into the pages whose first fingerprint equals it), and `a`'s records on the page.
pub fn page(
    slice: &SliceRecord,
    page: &[u8],
    a: &Address,
) -> Result<(Ordering, Vec<AddressRecord>)> {
    let records = decode_bucket_page(page, slice.first_block, slice.last_block())?;
    let first = records.first().context("an empty bucket page")?.fp;
    Ok((
        first.cmp(&fingerprint(&address_hash(a))),
        records_of(records, &address_hash(a)),
    ))
}

/// One page of a spill file of a record of `slice`, read on its own (a full page unless it is
/// the last, which is unpadded): its entries, ascending.
pub fn spill_page(slice: &SliceRecord, page: &[u8], last_page: bool) -> Result<Vec<Entry>> {
    decode_spill(page, slice.first_block, slice.last_block(), last_page)
}

/// Two pages of one spill file of a record of `slice`, each read with [`spill_page`], `lower`
/// before `upper` in the file: [`spill_pages_follow`], the checks across pages a reader of a
/// few pages makes on the pages it reads. `adjacent`: `upper` is the page after `lower`.
pub fn spill_pages(
    slice: &SliceRecord,
    lower: &[u8],
    upper: &[u8],
    upper_last: bool,
    adjacent: bool,
) -> Result<()> {
    let lower = spill_page(slice, lower, false)?;
    let upper = spill_page(slice, upper, upper_last)?;
    spill_pages_follow(
        spill_page_content(&lower),
        *lower.last().context("an empty spill page")?,
        *upper.first().context("an empty spill page")?,
        adjacent,
    )
}

/// The roles the slices of one head detect, each from its descriptor, newest first: the same
/// for every slice, or the index is refused (a lookup could not say which roles its
/// entries were detected under).
pub fn common_roles(roles: &[u8]) -> Result<u8> {
    let first = *roles.first().context("a head with no slices")?;
    if let Some(other) = roles.iter().find(|r| **r != first) {
        bail!("the slices detect different roles: {first:#04x} and {other:#04x}");
    }
    Ok(first)
}

/// A spill file's entry count, as a reader of a few of its `pages` pages checks it: the record's
/// `count` against the pages, and the `seen` entries of the pages read so far (`all_read`:
/// every page) against it.
pub fn spill_count(count: u64, pages: u64, seen: u64, all_read: bool) -> Result<()> {
    count_check(count, pages, seen, all_read)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::layout::{Entries, PAGE_SIZE, bucket_pages_file, spill_file};
    use crate::alloy_primitives::B256;

    fn origin() -> HeadRecord {
        HeadRecord {
            first_unit: 5,
            units: 13,
            last_block_hash: B256::ZERO,
            last_block_timestamp: 0,
            pending: vec![],
        }
    }

    #[test]
    fn a_head_announces_n0_plus_n_units_from_the_origin_s_start() {
        let o = origin();
        let h = HeadRecord {
            units: 15,
            ..o.clone()
        };
        assert_eq!(head(&o, 2, &h.encode()).unwrap(), h);
        assert!(head(&o, 1, &h.encode()).is_err());
        let moved = HeadRecord {
            first_unit: 6,
            ..h.clone()
        };
        assert!(head(&o, 2, &moved.encode()).is_err());
        assert!(head(&o, u64::MAX, &h.encode()).is_err());
        // Update 0 is the origin, all of it.
        assert_eq!(head(&o, 0, &o.encode()).unwrap(), o);
        let other = HeadRecord {
            last_block_hash: B256::repeat_byte(0x77),
            ..o.clone()
        };
        assert!(head(&o, 0, &other.encode()).is_err());
    }

    fn descriptor(level: u8, index: u32, first_block: u64, bucket_count: u32) -> SliceRecord {
        SliceRecord {
            level,
            index,
            first_block,
            last_block_hash: B256::ZERO,
            bucket_count,
            addresses: 0,
            appearances: 0,
            buckets_root: B256::ZERO,
            roles: 0xff,
        }
    }

    fn entry(block: u64, slot: u32) -> Entry {
        Entry {
            block,
            slot,
            roles: 1,
        }
    }

    #[test]
    fn a_slice_is_the_one_asked_for_from_the_index_s_start() {
        let rec = descriptor(3, 0, 5 * 64, 1);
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
    fn a_bucket_is_the_address_s_bucket_of_the_slice() {
        let rec = descriptor(1, 2, 256, 4);
        let a = Address::repeat_byte(0x9e);
        let k = bucket(&rec, &a);
        let mine = AddressRecord {
            fp: fingerprint(&address_hash(&a)),
            entries: Entries::Inline(vec![entry(258, 1)]),
        };
        let other = AddressRecord {
            fp: [0; 8],
            entries: Entries::Inline(vec![entry(257, 2)]),
        };
        let payload = |level, index, bucket| {
            BucketRecord {
                level,
                index,
                bucket,
                base: 256,
                body: BucketBody::Inline(vec![other.clone(), mine.clone()]),
            }
            .encode()
        };
        assert_eq!(
            bucket_records(&rec, &payload(1, 2, k), &a).unwrap(),
            BucketHit::Records(vec![mine.clone()])
        );
        assert!(
            bucket_records(&rec, &payload(1, 2, (k + 1) % 4), &a).is_err(),
            "another address's bucket"
        );
        assert!(
            bucket_records(&rec, &payload(1, 3, k), &a).is_err(),
            "another slice's bucket"
        );
        assert!(
            bucket_records(&rec, &payload(0, 2, k), &a).is_err(),
            "another level's bucket"
        );
    }

    #[test]
    fn a_page_says_where_the_address_lies() {
        let rec = descriptor(0, 0, 0, 1);
        let mut addresses: Vec<Address> = (1..=3u8).map(Address::repeat_byte).collect();
        addresses.sort_by_key(|a| fingerprint(&address_hash(a)));
        let [low, mid, high] = [addresses[0], addresses[1], addresses[2]];
        let records: Vec<_> = [mid, high]
            .iter()
            .map(|a| AddressRecord {
                fp: fingerprint(&address_hash(a)),
                entries: Entries::Inline(vec![entry(1, 1)]),
            })
            .collect();
        let file = bucket_pages_file(&records, 0);
        assert_eq!(
            page(&rec, &file, &low).unwrap(),
            (Ordering::Greater, vec![])
        );
        assert_eq!(
            page(&rec, &file, &mid).unwrap(),
            (Ordering::Equal, vec![records[0].clone()])
        );
        assert_eq!(
            page(&rec, &file, &high).unwrap(),
            (Ordering::Less, vec![records[1].clone()])
        );
    }

    #[test]
    fn spill_pages_read_apart_are_checked_against_each_other() {
        let rec = descriptor(4, 0, 0, 1);
        let entries: Vec<Entry> = (0..3000u64).map(|i| entry(i / 3, i as u32 % 3)).collect();
        let file = spill_file(&entries);
        let p: Vec<&[u8]> = file.chunks(PAGE_SIZE).collect();
        assert_eq!(p.len(), 3);
        spill_pages(&rec, p[0], p[1], false, true).unwrap();
        spill_pages(&rec, p[1], p[2], true, true).unwrap();
        spill_pages(&rec, p[0], p[2], true, false).unwrap();
        let err = |r: Result<()>| format!("{:#}", r.unwrap_err());
        assert!(err(spill_pages(&rec, p[1], p[0], false, true)).contains("not ascending"));
        assert!(err(spill_pages(&rec, p[1], p[0], false, false)).contains("not ascending"));
        // A first page cut one entry early, the rest moved on: not the writer's greedy fill,
        // and only adjacent pages show it.
        let n0 = decode_spill(p[0], 0, rec.last_block(), false)
            .unwrap()
            .len();
        let mut short = spill_file(&entries[..n0 - 1]);
        short.resize(PAGE_SIZE, 0);
        let rest = spill_file(&entries[n0 - 1..]);
        assert!(
            err(spill_pages(&rec, &short, &rest[..PAGE_SIZE], false, true)).contains("ends early")
        );
        spill_pages(&rec, &short, &rest[..PAGE_SIZE], false, false).unwrap();
    }

    #[test]
    fn the_slices_of_a_head_detect_the_same_roles() {
        assert_eq!(common_roles(&[0xdf, 0xdf]).unwrap(), 0xdf);
        let err = format!("{:#}", common_roles(&[0x9f, 0xdf]).unwrap_err());
        assert!(err.contains("different roles: 0x9f and 0xdf"), "{err}");
        assert!(common_roles(&[]).is_err());
    }

    #[test]
    fn a_spill_count_is_checked_as_pages_are_read() {
        spill_count(10, 3, 4, false).unwrap();
        spill_count(10, 3, 10, true).unwrap();
        assert!(
            spill_count(2, 3, 1, false).is_err(),
            "more pages than entries"
        );
        assert!(
            spill_count(10, 3, 11, false).is_err(),
            "more entries than stated"
        );
        assert!(
            spill_count(10, 3, 9, true).is_err(),
            "fewer entries than stated"
        );
    }
}
