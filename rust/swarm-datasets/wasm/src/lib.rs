//! The browser's verifier: `myotis-swarm-reader` behind plain `extern "C"` exports, for
//! `wasm32-unknown-unknown` (docs/wasm-verifier.md; here and in `js/`, `docs/` is that of
//! eth2swarm, which specifies the datasets: <https://github.com/VesperBats/eth2swarm>).
//!
//! The module imports nothing from JavaScript and does no I/O: the page fetches chunks
//! and files and hands their bytes in; the module says whether they are what was asked
//! for. Its calling convention, which `js/e2s.mjs` wraps:
//!
//! - **Inputs** are bytes the caller wrote into memory it took with [`e2s_alloc`] and
//!   gives back with [`e2s_free`]; a call only reads them.
//! - **Every call returns a status**, [`OK`] or [`ERR`], and leaves its output in one
//!   buffer, read with [`e2s_out_ptr`] and [`e2s_out_len`] before the next call: the
//!   result on success (bytes or JSON, as each call says), a UTF-8 message on failure.
//! - **A light client is a handle** (`u32`) to a verifier the module keeps until
//!   [`lc_drop`]. A call that fails leaves it as it was.
//! - **A trap** (a panic: the module aborts) ends the call with a `RuntimeError` in
//!   JavaScript. The wrapper then refuses every further call: load the module again.

use std::cell::RefCell;
use std::collections::HashMap;

use myotis_swarm_reader::alloy_primitives::{Address, B256, keccak256};
use myotis_swarm_reader::chain::ChainSpec;
use myotis_swarm_reader::file::{checked_chunk, descend, file_reference};
use myotis_swarm_reader::lc1::postage::{StorageProof, stamp};
use myotis_swarm_reader::lc1::record::{
    Kind, Object, Record, SummariesProof, identifier, object_max,
};
use myotis_swarm_reader::lc1::verify::{Finality, Verifier};
use myotis_swarm_reader::soc;
use serde_json::{Value, json};

/// The call succeeded; the output buffer holds its result.
pub const OK: i32 = 0;
/// The call failed; the output buffer holds the reason.
pub const ERR: i32 = 1;

thread_local! {
    static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static CLIENTS: RefCell<Clients> = RefCell::new(Clients::default());
}

#[derive(Default)]
struct Clients {
    next: u32,
    live: HashMap<u32, Verifier>,
}

/// Puts a call's result or error into the output buffer and returns its status.
fn finish(result: anyhow::Result<Vec<u8>>) -> i32 {
    let (status, bytes) = match result {
        Ok(b) => (OK, b),
        Err(e) => (ERR, format!("{e:#}").into_bytes()),
    };
    OUT.with(|o| *o.borrow_mut() = bytes);
    status
}

fn json_out(v: Value) -> anyhow::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&v)?)
}

/// The `len` bytes at `ptr`, which the caller wrote. A null or empty input is empty.
///
/// # Safety
/// `ptr` must point to `len` readable bytes (memory from [`e2s_alloc`]).
unsafe fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: the caller guarantees `len` readable bytes at `ptr`.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }
}

/// # Safety
/// As [`input`], with `N` bytes.
unsafe fn fixed<const N: usize>(ptr: *const u8) -> anyhow::Result<[u8; N]> {
    anyhow::ensure!(!ptr.is_null(), "a missing {N}-byte argument");
    // SAFETY: as `input`.
    Ok(unsafe { input(ptr, N) }.try_into()?)
}

fn spec(chain_id: u64) -> anyhow::Result<ChainSpec> {
    ChainSpec::known(chain_id).ok_or_else(|| anyhow::anyhow!("unknown chain {chain_id}"))
}

/// Runs `f` on light client `h`. The verifier is out of the map while `f` runs, so no
/// borrow is held across verifier code. (After a trap the wrapper refuses every call.)
fn with_client<T>(h: u32, f: impl FnOnce(&mut Verifier) -> anyhow::Result<T>) -> anyhow::Result<T> {
    let mut v = CLIENTS
        .with(|c| c.borrow_mut().live.remove(&h))
        .ok_or_else(|| anyhow::anyhow!("no light client {h}"))?;
    let result = f(&mut v);
    CLIENTS.with(|c| c.borrow_mut().live.insert(h, v));
    result
}

fn keep(v: Verifier) -> Vec<u8> {
    CLIENTS.with(|c| {
        let mut c = c.borrow_mut();
        c.next = c.next.wrapping_add(1).max(1);
        while c.live.contains_key(&c.next) {
            c.next = c.next.wrapping_add(1).max(1);
        }
        let h = c.next;
        c.live.insert(h, v);
        h.to_le_bytes().to_vec()
    })
}

fn hex(b: &[u8]) -> String {
    format!(
        "0x{}",
        myotis_swarm_reader::alloy_primitives::hex::encode(b)
    )
}

fn finality_json(f: &Finality) -> Value {
    json!({
        "attestedSlot": f.attested_slot,
        "signatureSlot": f.signature_slot,
        "finalizedSlot": f.finalized.slot,
        "finalizedRoot": f.finalized_root.to_string(),
        "blockNumber": f.finalized_execution.0,
        "blockHash": f.finalized_execution.1.to_string(),
        "advanced": f.advanced,
    })
}

// ---- memory ----

/// `len` bytes of memory for an input; give them back with [`e2s_free`].
#[unsafe(no_mangle)]
pub extern "C" fn e2s_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// Gives back memory from [`e2s_alloc`].
///
/// # Safety
/// `ptr` and `len` must be a pair [`e2s_alloc`] returned and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e2s_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        // SAFETY: allocated by `e2s_alloc` with capacity `len.max(1)`.
        drop(unsafe { Vec::from_raw_parts(ptr, 0, len.max(1)) });
    }
}

/// Where the last call's output is.
#[unsafe(no_mangle)]
pub extern "C" fn e2s_out_ptr() -> *const u8 {
    OUT.with(|o| o.borrow().as_ptr())
}

/// How long the last call's output is.
#[unsafe(no_mangle)]
pub extern "C" fn e2s_out_len() -> usize {
    OUT.with(|o| o.borrow().len())
}

// ---- chains and hashes ----

/// The parameters of a chain the module knows (`ChainSpec::known`), as JSON:
/// `chainId`, `genesisTime`, `secondsPerSlot`, `slotsPerEpoch`, `slotsPerPeriod`,
/// `capellaPeriod`, `gloasEpoch` (null if none is scheduled), `weakSubjectivityPeriods`,
/// `postageInterval`.
#[unsafe(no_mangle)]
pub extern "C" fn e2s_chain(chain_id: u64) -> i32 {
    finish(spec(chain_id).and_then(|s| {
        json_out(json!({
            "chainId": s.chain_id,
            "genesisTime": s.genesis_time,
            "secondsPerSlot": s.seconds_per_slot,
            "slotsPerEpoch": s.slots_per_epoch,
            "slotsPerPeriod": s.slots_per_period(),
            "capellaPeriod": s.capella_period(),
            "gloasEpoch": s.gloas_epoch,
            "weakSubjectivityPeriods": s.weak_subjectivity_periods(),
            "postageInterval": s.postage_interval(),
        }))
    }))
}

/// keccak256 of the input: 32 bytes.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn e2s_keccak256(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    finish(Ok(keccak256(unsafe { input(ptr, len) }).to_vec()))
}

// ---- Swarm ----

/// The address of the SOC `identifier` (32 bytes) of `owner` (20 bytes): 32 bytes.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn soc_address(identifier: *const u8, owner: *const u8) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let id = B256::from(unsafe { fixed::<32>(identifier) }?);
        let owner = Address::from(unsafe { fixed::<20>(owner) }?);
        Ok(soc::soc_address(&id, &owner).to_vec())
    })())
}

/// Checks a SOC as `GET /chunks/<address>` returns it (`identifier ‖ signature ‖ span ‖
/// payload`): signed by `owner` (20 bytes) and at `address` (32 bytes). Returns the
/// payload.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn verify_soc(
    raw: *const u8,
    raw_len: usize,
    address: *const u8,
    owner: *const u8,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let raw = unsafe { input(raw, raw_len) };
        let address = B256::from(unsafe { fixed::<32>(address) }?);
        let owner = Address::from(unsafe { fixed::<20>(owner) }?);
        soc::verify(raw, &address, &owner)
    })())
}

/// The reference of a Swarm file holding exactly the input (`POST /bytes`, unencrypted,
/// no erasure coding): 32 bytes. A file read whole is checked by comparing this with the
/// reference it was read under.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn file_reference_of(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    finish(Ok(file_reference(unsafe { input(ptr, len) }).to_vec()))
}

/// Checks one chunk of a file's tree as `GET /chunks/<address>` returns it (`span ‖
/// payload`) against `address` (32 bytes), and its span against `expected_span` (what
/// its parent says; `u64::MAX` for a root). Returns `span (u64 LE) ‖ payload`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn checked_file_chunk(
    wire: *const u8,
    wire_len: usize,
    address: *const u8,
    expected_span: u64,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let wire = unsafe { input(wire, wire_len) };
        let address = B256::from(unsafe { fixed::<32>(address) }?);
        let expected = (expected_span != u64::MAX).then_some(expected_span);
        let (span, payload) = checked_chunk(wire, &address, expected)?;
        let mut out = span.to_le_bytes().to_vec();
        out.extend(payload);
        Ok(out)
    })())
}

/// One step down a file's tree towards the byte at `offset`: checks the chunk as
/// [`checked_file_chunk`] does, then returns `0 ‖ payload` at a leaf, or `1 ‖ child address
/// (32) ‖ child span (u64 LE) ‖ offset within the child (u64 LE)`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn file_descend(
    wire: *const u8,
    wire_len: usize,
    address: *const u8,
    expected_span: u64,
    offset: u64,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let wire = unsafe { input(wire, wire_len) };
        let address = B256::from(unsafe { fixed::<32>(address) }?);
        let expected = (expected_span != u64::MAX).then_some(expected_span);
        let (span, payload) = checked_chunk(wire, &address, expected)?;
        Ok(match descend(span, &payload, offset)? {
            None => [&[0u8][..], &payload].concat(),
            Some((child, s, o)) => {
                let mut out = vec![1u8];
                out.extend(child.as_slice());
                out.extend(s.to_le_bytes());
                out.extend(o.to_le_bytes());
                out
            }
        })
    })())
}

// ---- lc1 records ----

fn kind(k: u8) -> anyhow::Result<Kind> {
    Kind::from_byte(k)
}

/// The SOC identifier of the lc1 record `kind` ([`Kind::from_byte`]) with `key`: 32 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn lc1_identifier(chain_id: u64, kind_byte: u8, key: u64) -> i32 {
    finish(kind(kind_byte).map(|k| identifier(chain_id, k, key).to_vec()))
}

/// Decodes a verified SOC payload as the lc1 record `kind` with `key`, refusing any
/// other. Returns `storage (1) ‖ fork_version (4) ‖ length (u32 LE) ‖ rest`: storage 0
/// with the object itself, or storage 1 with the 32-byte reference of the file holding
/// the object, whose size must be `length` (check it with [`file_reference_of`]). A file
/// longer than an object of its kind can be (`object_max`) is refused here, before the
/// caller fetches it.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc1_record(ptr: *const u8, len: usize, kind_byte: u8, key: u64) -> i32 {
    finish((|| {
        // SAFETY: the caller's input.
        let kind = kind(kind_byte)?;
        let r = Record::decode_expected(unsafe { input(ptr, len) }, kind, key)?;
        let mut out = Vec::new();
        match r.object {
            Object::Inline(data) => {
                out.push(0);
                out.extend(r.fork_version);
                out.extend((data.len() as u32).to_le_bytes());
                out.extend(data);
            }
            Object::File { reference, length } => {
                // The publisher's word: refused before the caller fetches the file.
                let max = object_max(kind);
                anyhow::ensure!(
                    length as usize <= max,
                    "lc1 {}:{key} names a file of {length} bytes, more than the {max} an \
                     object of its kind can have",
                    kind.label()
                );
                out.push(1);
                out.extend(r.fork_version);
                out.extend(length.to_le_bytes());
                out.extend(reference.0);
            }
        }
        Ok(out)
    })())
}

// ---- the light client ----

/// Starts a light client of `chain_id` from a bootstrap (SSZ) of the block `root` (32
/// bytes): the anchor the caller trusts. Returns the handle (`u32` LE).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_bootstrap(
    chain_id: u64,
    root: *const u8,
    ssz: *const u8,
    ssz_len: usize,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let root = B256::from(unsafe { fixed::<32>(root) }?);
        let v = Verifier::from_bootstrap(&spec(chain_id)?, &root, unsafe { input(ssz, ssz_len) })?;
        Ok(keep(v))
    })())
}

/// A light client from the bytes [`lc_save`] returned, for the same chain. Returns the
/// handle (`u32` LE). The caller checks the state's age (`lc_state`'s `period` against
/// the clock and the chain's weak-subjectivity bound) before trusting it.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_restore(chain_id: u64, ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        // SAFETY: the caller's input.
        let v = Verifier::restore(&spec(chain_id)?, unsafe { input(ptr, len) })?;
        Ok(keep(v))
    })())
}

/// The light client's state as bytes to keep (IndexedDB) and give to [`lc_restore`].
#[unsafe(no_mangle)]
pub extern "C" fn lc_save(h: u32) -> i32 {
    finish(with_client(h, |v| Ok(v.save())))
}

/// Forgets a light client.
#[unsafe(no_mangle)]
pub extern "C" fn lc_drop(h: u32) -> i32 {
    finish(CLIENTS.with(|c| {
        c.borrow_mut()
            .live
            .remove(&h)
            .map(|_| Vec::new())
            .ok_or_else(|| anyhow::anyhow!("no light client {h}"))
    }))
}

/// The light client's state as JSON: `period` (of its current committee), `nextKnown`
/// (whether `update:<period>` has been applied: it names the next committee),
/// `finalizedSlot`, `finalizedRoot`, `stateRoot` (the finalized header's), and the
/// finalized header's execution block,
/// `blockNumber` (null in the Gloas shape) and `blockHash`.
#[unsafe(no_mangle)]
pub extern "C" fn lc_state(h: u32) -> i32 {
    finish(with_client(h, |v| {
        let (header, root) = v
            .finalized()
            .ok_or_else(|| anyhow::anyhow!("no finalized header"))?;
        let (number, hash) = v
            .finalized_execution()
            .ok_or_else(|| anyhow::anyhow!("no finalized header"))?;
        json_out(json!({
            "period": v.period(),
            "nextKnown": v.knows_next_committee(),
            "finalizedSlot": header.slot,
            "finalizedRoot": root.to_string(),
            "stateRoot": hex(&header.state_root),
            "blockNumber": number,
            "blockHash": hash.to_string(),
        }))
    }))
}

/// Applies `update:<period>`'s object (SSZ `LightClientUpdate`) read at the clock slot
/// `now_slot`: refused if signed after it. Returns its attested slot (`u64` LE).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_apply_update(
    h: u32,
    period: u64,
    now_slot: u64,
    ptr: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: the caller's input.
    let ssz = unsafe { input(ptr, len) };
    finish(with_client(h, |v| {
        Ok(v.apply_update(period, now_slot, ssz)?
            .to_le_bytes()
            .to_vec())
    }))
}

/// Applies `finality:<epoch>`'s object (SSZ `LightClientFinalityUpdate`) read at the
/// clock slot `now_slot`: refused unless attested in `epoch` or later and not after
/// `now_slot`. Returns JSON: `attestedSlot`, `signatureSlot`, `finalizedSlot`,
/// `finalizedRoot`, the finalized header's execution block `blockNumber` (null in the Gloas
/// shape) and `blockHash`, and `advanced`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_apply_finality(
    h: u32,
    epoch: u64,
    now_slot: u64,
    ptr: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: the caller's input.
    let ssz = unsafe { input(ptr, len) };
    finish(with_client(h, |v| {
        json_out(finality_json(&v.apply_finality_of(epoch, now_slot, ssz)?))
    }))
}

/// Checks `optimistic:<slot>`'s object against light client `h` at the clock slot
/// `now_slot`, without changing the client (docs/explorer-live.md, *Head blocks*). Returns
/// JSON: `signatureSlot`, `attestedSlot`, `attestedRoot`, the attested header's execution
/// block `blockNumber` (null in the Gloas shape) and `blockHash`, and `participants` (of
/// 512, at least two thirds).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_check_optimistic(
    h: u32,
    slot: u64,
    now_slot: u64,
    ptr: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: the caller's input.
    let ssz = unsafe { input(ptr, len) };
    finish(with_client(h, |v| {
        let o = v.check_optimistic(slot, now_slot, ssz)?;
        json_out(json!({
            "signatureSlot": o.signature_slot,
            "attestedSlot": o.attested.slot,
            "attestedRoot": o.attested_root.to_string(),
            "blockNumber": o.execution.0,
            "blockHash": o.execution.1.to_string(),
            "participants": o.participants,
        }))
    }))
}

/// Checks `summaries:<period>`'s object, read at the clock slot `now_slot`, and applies the
/// finality update inside, refused if signed after it. Returns JSON: the finality fields as [`lc_apply_finality`], `summaries`, the number of
/// entries (closed periods since Capella), and `blockSummaryRoots`, their
/// `block_summary_root`s in order.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_check_summaries(
    h: u32,
    period: u64,
    now_slot: u64,
    ptr: *const u8,
    len: usize,
) -> i32 {
    // SAFETY: the caller's input.
    let bytes = unsafe { input(ptr, len) };
    finish(with_client(h, |v| {
        let proof = SummariesProof::decode(bytes)?;
        let f = v.check_summaries(period, now_slot, &proof)?;
        let mut j = finality_json(&f);
        j["summaries"] = proof.summaries.len().into();
        // What blocks1 checks a closed period's entries against (`b1_summaries`).
        j["blockSummaryRoots"] = proof
            .summaries
            .iter()
            .map(|(block, _)| block.to_string())
            .collect::<Vec<_>>()
            .into();
        json_out(j)
    }))
}

/// Checks `postage:<interval>`'s object (docs/lc1-postage.md; `interval` the first epoch of
/// its interval, the record's key) at the clock slot `now_slot`
/// and applies the finality update inside if it is newer, then reads PostageStamp's
/// figures for the batches `ids` (32 bytes each, concatenated). Refused unless the update
/// is attested in the interval's first epoch or later and not after `now_slot`, and the
/// trie proofs reach the state root of the block it finalizes. Returns JSON: the finality
/// fields as [`lc_apply_finality`], the proven block's `timestamp`, `paused`, `lastPrice`,
/// `totalOutPayment` (`currentTotalOutPayment()` at that block, decimal), and `batches`:
/// `{id, owner, depth, immutable, normalisedBalance, remaining}` each, balances decimal
/// strings, `owner` zero for a batch the contract removed. A batch of `ids` the record does
/// not prove is left out of `batches` and listed in `unproven` (the publisher's list lags
/// the caller's); the record itself still counts.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn lc_check_postage(
    h: u32,
    interval: u64,
    now_slot: u64,
    ptr: *const u8,
    len: usize,
    ids: *const u8,
    ids_len: usize,
) -> i32 {
    // SAFETY: the caller's inputs.
    let (bytes, ids) = unsafe { (input(ptr, len), input(ids, ids_len)) };
    finish(with_client(h, |v| {
        anyhow::ensure!(
            ids.len().is_multiple_of(32),
            "batch ids of {} bytes",
            ids.len()
        );
        let ids: Vec<B256> = ids.chunks(32).map(B256::from_slice).collect();
        let proof = StorageProof::decode(bytes)?;
        let mut trial = Verifier::restore(v.spec(), &v.save())?;
        let (f, proven) = trial.check_postage(interval, now_slot, &proof)?;
        let (ids, unproven): (Vec<B256>, Vec<B256>) =
            ids.into_iter().partition(|id| stamp::proves(&proven, id));
        let funding = stamp::funding(&proven, &ids)?;
        *v = trial;
        let mut j = finality_json(&f);
        j["blockNumber"] = proven.block_number.into();
        j["timestamp"] = proven.timestamp.into();
        j["paused"] = funding.paused.into();
        j["lastPrice"] = funding.last_price.to_string().into();
        j["totalOutPayment"] = funding.total_out_payment.to_string().into();
        j["batches"] = funding
            .batches
            .iter()
            .map(|b| {
                json!({
                    "id": b.id.to_string(),
                    "owner": b.owner.to_string(),
                    "depth": b.depth,
                    "immutable": b.immutable,
                    "normalisedBalance": b.normalised_balance.to_string(),
                    "remaining": b.remaining.to_string(),
                })
            })
            .collect::<Vec<_>>()
            .into();
        j["unproven"] = unproven
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .into();
        json_out(j)
    }))
}

pub mod addr1;
pub mod blocks1;
pub mod catalog;
pub mod state1;
pub mod tx1;

#[cfg(test)]
mod tests;
