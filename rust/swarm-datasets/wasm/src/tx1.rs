//! tx1 behind the module's exports (docs/wasm-readers.md, *tx1*): its records checked and
//! decoded, the slices a lookup reads, and the candidates a bucket or a page gives. Stateless:
//! `js/tx1.mjs` keeps the verified payloads and hands them back. Units (below 2^26), blocks
//! (below 2^32) and positions stay below 2^53; two raw `u64` fields no decoder bounds are
//! written as numbers too: `lastBlockTimestamp`, a timestamp as docs/wasm-readers.md
//! (*Values*) has them, and `transactions`, a count `js/tx1.mjs` does not use (`JSON.parse`
//! would round either from 2^53 on, which no honest publisher reaches).

use myotis_swarm_reader::addr::cover::SliceId;
use myotis_swarm_reader::addr::layout::{HeadRecord, held_first_block};
use myotis_swarm_reader::alloy_primitives::B256;
use myotis_swarm_reader::tx1::layout::{TxSliceRecord, bucket_id, head_id, origin_id, slice_id};
use myotis_swarm_reader::tx1::lookup::{BucketHit, bucket, bucket_candidates, slices};
use myotis_swarm_reader::tx1::read;
use serde_json::{Value, json};

use crate::{finish, fixed, input, json_out};

pub(crate) fn head_json(n: u64, h: &HeadRecord) -> Value {
    json!({
        "n": n,
        "firstUnit": h.first_unit,
        "units": h.units,
        "firstBlock": h.first_block(),
        "lastBlock": h.last_block(),
        "lastBlockHash": h.last_block_hash.to_string(),
        "lastBlockTimestamp": h.last_block_timestamp,
        "pending": slices_json(&h.pending),
        "slices": slices_json(&slices(h)),
        // Where each of those slices starts in this index (`held_first_block`), so that a
        // reader leaving out slices by block does not compute it again.
        "sliceFirstBlocks": slices(h)
            .iter()
            .map(|(l, i)| held_first_block(*l, *i, h.first_unit))
            .collect::<Vec<_>>(),
    })
}

fn slices_json(s: &[SliceId]) -> Value {
    Value::Array(s.iter().map(|(l, i)| json!([l, i])).collect())
}

fn candidates_json(c: &[(u64, u32)]) -> Value {
    Value::Array(
        c.iter()
            .map(|(block, position)| json!({ "block": block, "position": position }))
            .collect(),
    )
}

/// # Safety
/// As [`crate::input`].
unsafe fn hash(ptr: *const u8) -> anyhow::Result<B256> {
    // SAFETY: the caller's input.
    Ok(B256::from(unsafe { fixed::<32>(ptr) }?))
}

/// The SOC identifier of a tx1 record: `kind` 0 the origin, 1 head update `n`, 2 the
/// descriptor of slice `(level, index)`, 3 its bucket `bucket`. 32 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn tx1_identifier(
    chain_id: u64,
    kind: u8,
    n: u64,
    level: u8,
    index: u32,
    bucket: u32,
) -> i32 {
    finish(match kind {
        0 => Ok(origin_id(chain_id).to_vec()),
        1 => Ok(head_id(chain_id, n).to_vec()),
        2 => Ok(slice_id(chain_id, level, index).to_vec()),
        3 => Ok(bucket_id(chain_id, level, index, bucket).to_vec()),
        k => Err(anyhow::anyhow!("tx1 has no record kind {k}")),
    })
}

/// The origin (a verified SOC payload) as a head, `n` 0: `firstUnit`, `units` (`N0`),
/// `firstBlock`, `lastBlock`, `lastBlockHash`, `lastBlockTimestamp`, `pending`, and `slices`,
/// the slices a lookup reads for it, newest first (both as `[level, index]` pairs).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tx1_origin(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        // SAFETY: the caller's input.
        let o = HeadRecord::decode(unsafe { input(ptr, len) })?;
        json_out(head_json(0, &o))
    })())
}

/// Head update `n` (a verified SOC payload) checked against the origin's payload: `N0 + n`
/// units, the origin's start. As JSON, as [`tx1_origin`]'s, with `n`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tx1_head(
    origin_ptr: *const u8,
    origin_len: usize,
    n: u64,
    ptr: *const u8,
    len: usize,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let origin = HeadRecord::decode(unsafe { input(origin_ptr, origin_len) })?;
        let h = read::head(&origin, n, unsafe { input(ptr, len) })?;
        json_out(head_json(n, &h))
    })())
}

/// The descriptor of slice `(level, index)` of an index from unit `first_unit` (a verified
/// SOC payload), checked to be that slice's from that start, as JSON: `level`, `index`,
/// `firstBlock`, `lastBlock`, `bucketCount`, `transactions`, `lastBlockHash`, `bucketsRoot`,
/// and `bucket`, the bucket that holds the 32-byte hash at `hash_ptr`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tx1_slice(
    level: u8,
    index: u32,
    first_unit: u64,
    hash_ptr: *const u8,
    ptr: *const u8,
    len: usize,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let t = unsafe { hash(hash_ptr) }?;
        let s = read::slice((level, index), first_unit, unsafe { input(ptr, len) })?;
        json_out(json!({
            "level": s.level,
            "index": s.index,
            "firstBlock": s.first_block,
            "lastBlock": s.last_block(),
            "bucketCount": s.bucket_count,
            "transactions": s.transactions,
            "lastBlockHash": s.last_block_hash.to_string(),
            "bucketsRoot": s.buckets_root.to_string(),
            "bucket": bucket(&s, &t),
        }))
    })())
}

/// What a bucket (a verified SOC payload) of a slice (its descriptor's payload, checked
/// already) gives for the 32-byte hash at `hash_ptr`, checked to be that hash's bucket of that
/// slice: `{ candidates: [{ block, position }] }`, or for a paged bucket `{ count, pages,
/// pagesRef }`, whose pages `tx1_page` reads.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tx1_candidates(
    slice_ptr: *const u8,
    slice_len: usize,
    hash_ptr: *const u8,
    ptr: *const u8,
    len: usize,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let s = TxSliceRecord::decode(unsafe { input(slice_ptr, slice_len) })?;
        let t = unsafe { hash(hash_ptr) }?;
        json_out(
            match bucket_candidates(&s, unsafe { input(ptr, len) }, &t)? {
                BucketHit::Candidates(c) => json!({ "candidates": candidates_json(&c) }),
                BucketHit::Paged {
                    count,
                    pages,
                    pages_ref,
                } => json!({ "count": count, "pages": pages, "pagesRef": pages_ref.to_string() }),
            },
        )
    })())
}

/// One page of a paged bucket (a leaf of its pages file, checked against the file already)
/// of a slice (its descriptor's payload), read for the 32-byte hash at `hash_ptr`: `{ first,
/// candidates }`, `first` −1, 0 or 1 as the page's first fingerprint is below, equal to or
/// above the hash's (what the search over the pages steps by).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tx1_page(
    slice_ptr: *const u8,
    slice_len: usize,
    hash_ptr: *const u8,
    ptr: *const u8,
    len: usize,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let s = TxSliceRecord::decode(unsafe { input(slice_ptr, slice_len) })?;
        let t = unsafe { hash(hash_ptr) }?;
        let (first, c) = read::page(&s, unsafe { input(ptr, len) }, &t)?;
        json_out(json!({ "first": first as i8, "candidates": candidates_json(&c) }))
    })())
}
