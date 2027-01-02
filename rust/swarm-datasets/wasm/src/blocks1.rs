//! blocks1 behind the module's exports (docs/wasm-readers.md): its records decoded, a
//! `Trusted` as a handle that drives header verification, and a body and its receipts
//! checked against a header and handed out as JSON.
//!
//! Numbers that can pass 2^53 are `0x` hex strings in the JSON (`big`), which `js/blocks1.mjs`
//! turns into `bigint`: amounts, prices, nonces, chain IDs, a withdrawal's fields. Block
//! numbers, times and gas are JSON numbers.

use std::cell::RefCell;
use std::collections::HashMap;

use myotis_swarm_reader::alloy_consensus::transaction::SignerRecoverable;
use myotis_swarm_reader::alloy_consensus::{
    Eip658Value, Header, ReceiptEnvelope, Transaction, TxEnvelope, TxReceipt, Typed2718,
};
use myotis_swarm_reader::alloy_eips::eip2718::Encodable2718;
use myotis_swarm_reader::alloy_primitives::B256;
use myotis_swarm_reader::alloy_rlp::Decodable;
use myotis_swarm_reader::blocks1::beacon::{BeaconEras, SLOTS_PER_PERIOD};
use myotis_swarm_reader::blocks1::body::{Body, check_body, decode_body};
use myotis_swarm_reader::blocks1::codec::{Codec, FileRef};
use myotis_swarm_reader::blocks1::layout::{
    EndRecord, GroupRecord, OriginRecord, PeriodRecord, TipRecord, end_id, group_id, header_id,
    origin_id, period_id, tip_id,
};
use myotis_swarm_reader::blocks1::max_transactions;
use myotis_swarm_reader::blocks1::read::{self as check, Need, Route};
use myotis_swarm_reader::blocks1::receipts;
use serde_json::{Value, json};

use crate::{finish, fixed, hex, input, json_out};

thread_local! {
    static TRUSTED: RefCell<Handles> = RefCell::new(Handles::default());
}

#[derive(Default)]
struct Handles {
    next: u32,
    live: HashMap<u32, check::Trusted>,
}

fn eras(chain_id: u64) -> anyhow::Result<BeaconEras> {
    BeaconEras::for_chain(chain_id)
}

fn big(v: impl std::fmt::LowerHex) -> Value {
    Value::String(format!("{v:#x}"))
}

fn opt_big(v: Option<impl std::fmt::LowerHex>) -> Value {
    v.map_or(Value::Null, big)
}

/// A header as `js/blocks1.mjs` gives it, without `by`.
pub(crate) fn header_json(h: &Header, hash: &B256) -> Value {
    json!({
        "number": h.number,
        "hash": hash.to_string(),
        "parentHash": h.parent_hash.to_string(),
        "ommersHash": h.ommers_hash.to_string(),
        "timestamp": h.timestamp,
        "beneficiary": h.beneficiary.to_string().to_lowercase(),
        "stateRoot": h.state_root.to_string(),
        "transactionsRoot": h.transactions_root.to_string(),
        "receiptsRoot": h.receipts_root.to_string(),
        "withdrawalsRoot": h.withdrawals_root.map(|r| r.to_string()),
        "logsBloom": hex(h.logs_bloom.as_slice()),
        "difficulty": big(h.difficulty),
        "mixHash": h.mix_hash.to_string(),
        "nonce": hex(h.nonce.as_slice()),
        "gasLimit": h.gas_limit,
        "gasUsed": h.gas_used,
        "baseFeePerGas": opt_big(h.base_fee_per_gas),
        "blobGasUsed": h.blob_gas_used,
        "excessBlobGas": h.excess_blob_gas,
        "parentBeaconBlockRoot": h.parent_beacon_block_root.map(|r| r.to_string()),
        "requestsHash": h.requests_hash.map(|r| r.to_string()),
        // From Amsterdam on (EIP-7843): the EVM's context takes it (`evm.mjs`).
        "slotNumber": h.slot_number,
        "extraData": hex(&h.extra_data),
        "rlp": hex(&myotis_swarm_reader::alloy_rlp::encode(h)),
    })
}

pub(crate) fn header_rlp(rlp: &[u8]) -> anyhow::Result<Header> {
    let mut buf = rlp;
    let h = Header::decode(&mut buf)?;
    anyhow::ensure!(buf.is_empty(), "bytes after the header");
    Ok(h)
}

fn tx_json(i: usize, tx: &TxEnvelope) -> anyhow::Result<Value> {
    let from = tx
        // Unchecked: the body is tied to a verified header by its transactions root, and the
        // chain kept the high-s signatures of before Homestead (EIP-2).
        .recover_signer_unchecked()
        .map_err(|e| anyhow::anyhow!("transaction {i}: no sender: {e}"))?;
    let auths = tx.authorization_list().map(|list| {
        list.iter()
            .map(|a| {
                json!({
                    "chainId": big(*a.inner().chain_id()),
                    "address": a.inner().address().to_string().to_lowercase(),
                    "nonce": big(a.inner().nonce()),
                    "authority": a.recover_authority().ok().map(|x| x.to_string().to_lowercase()),
                })
            })
            .collect::<Vec<_>>()
    });
    Ok(json!({
        "hash": tx.tx_hash().to_string(),
        "index": i,
        "type": tx.ty(),
        "from": from.to_string().to_lowercase(),
        "to": tx.to().map(|a| a.to_string().to_lowercase()),
        "nonce": big(tx.nonce()),
        "value": big(tx.value()),
        "gasLimit": tx.gas_limit(),
        "gasPrice": opt_big(tx.gas_price()),
        "maxFeePerGas": if tx.is_dynamic_fee() { big(tx.max_fee_per_gas()) } else { Value::Null },
        "maxPriorityFeePerGas": opt_big(tx.max_priority_fee_per_gas()),
        "maxFeePerBlobGas": opt_big(tx.max_fee_per_blob_gas()),
        "chainId": opt_big(tx.chain_id()),
        "input": hex(tx.input()),
        "accessList": tx.access_list().map(|l| l.0.iter().map(|item| json!({
            "address": item.address.to_string().to_lowercase(),
            "storageKeys": item.storage_keys.iter().map(|k| k.to_string()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>()),
        "blobVersionedHashes": tx.blob_versioned_hashes().map(|h| h.iter().map(|x| x.to_string()).collect::<Vec<_>>()),
        "authorizations": auths,
        "raw": hex(&tx.encoded_2718()),
    }))
}

/// A body checked against its header, as JSON (`Body` in docs/wasm-readers.md).
pub(crate) fn body_json(body: &Body) -> anyhow::Result<Value> {
    let txs = body
        .transactions
        .iter()
        .enumerate()
        .map(|(i, tx)| tx_json(i, tx))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let withdrawals = body.withdrawals.as_ref().map(|w| {
        w.iter()
            .map(|w| {
                json!({
                    "index": big(w.index),
                    "validatorIndex": big(w.validator_index),
                    "address": w.address.to_string().to_lowercase(),
                    "amount": big(w.amount),
                })
            })
            .collect::<Vec<_>>()
    });
    Ok(json!({
        "transactions": txs,
        "withdrawals": withdrawals.unwrap_or_default(),
        "ommers": body.ommers.len(),
    }))
}

/// The receipts as JSON, all of them or `only` the one at that position.
fn receipts_json(
    header: &Header,
    body: &Body,
    rs: &[ReceiptEnvelope],
    only: Option<usize>,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        rs.len() == body.transactions.len(),
        "{} receipts for {} transactions",
        rs.len(),
        body.transactions.len()
    );
    let mut prev = 0u64;
    let mut log_index = 0usize;
    let mut out = Vec::with_capacity(rs.len());
    for (i, (r, tx)) in rs.iter().zip(&body.transactions).enumerate() {
        anyhow::ensure!(
            r.tx_type() as u8 == tx.ty(),
            "receipt {i} of type {}, its transaction is of type {}",
            r.tx_type() as u8,
            tx.ty()
        );
        let cumulative = r.cumulative_gas_used();
        let gas_used = cumulative
            .checked_sub(prev)
            .ok_or_else(|| anyhow::anyhow!("receipt {i}: cumulative gas goes down"))?;
        prev = cumulative;
        if only.is_some_and(|o| o != i) {
            log_index += r.logs().len();
            continue;
        }
        let (status, root) = match r.status_or_post_state() {
            Eip658Value::Eip658(ok) => (json!(u8::from(ok)), Value::Null),
            Eip658Value::PostState(root) => (Value::Null, json!(root.to_string())),
        };
        let contract = if tx.to().is_none() {
            let from = tx
                .recover_signer_unchecked()
                .map_err(|e| anyhow::anyhow!("transaction {i}: no sender: {e}"))?;
            json!(from.create(tx.nonce()).to_string().to_lowercase())
        } else {
            Value::Null
        };
        let logs: Vec<Value> = r
            .logs()
            .iter()
            .map(|l| {
                let v = json!({
                    "index": log_index,
                    "address": l.address.to_string().to_lowercase(),
                    "topics": l.topics().iter().map(|t| t.to_string()).collect::<Vec<_>>(),
                    "data": hex(&l.data.data),
                });
                log_index += 1;
                v
            })
            .collect();
        out.push(json!({
            "index": i,
            "status": status,
            "root": root,
            "cumulativeGasUsed": cumulative,
            "gasUsed": gas_used,
            "effectiveGasPrice": big(tx.effective_gas_price(header.base_fee_per_gas)),
            "blobGasUsed": tx.blob_gas_used(),
            "contractAddress": contract,
            "logs": logs,
        }))
    }
    Ok(Value::Array(out))
}

// ---- records ----

/// The SOC identifier of a blocks1 record: `kind` 11 header (`key` the block), 12 origin,
/// 13 group (`key` the group), 14 period (`key` the period), 15 end. 32 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn blocks1_identifier(chain_id: u64, kind: u8, key: u64) -> i32 {
    finish(match kind {
        11 => Ok(header_id(chain_id, key).to_vec()),
        12 => Ok(origin_id(chain_id).to_vec()),
        13 => Ok(group_id(chain_id, key).to_vec()),
        14 => Ok(period_id(chain_id, key).to_vec()),
        15 => Ok(end_id(chain_id).to_vec()),
        k => Err(anyhow::anyhow!("blocks1 has no record kind {k}")),
    })
}

/// The SOC identifier of the tip record of the block with the 32-byte hash at `hash_ptr`
/// (docs/explorer-live.md, *Head blocks*). 32 bytes.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_tip_identifier(chain_id: u64, hash_ptr: *const u8) -> i32 {
    // SAFETY: the caller's input.
    finish((|| {
        Ok(tip_id(chain_id, &B256::from(unsafe { fixed::<32>(hash_ptr) }?)).to_vec())
    })())
}

/// The tip record of the block whose hash is at `hash_ptr` (a verified SOC payload), as the
/// header JSON of [`blocks1_header`] without `slot` and `period`: refused unless its header
/// hashes to that hash. The hash is what verifies it, so it must come from a verified
/// optimistic update or a verified child's `parentHash`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_tip(hash_ptr: *const u8, ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        // SAFETY: the caller's input.
        let hash = B256::from(unsafe { fixed::<32>(hash_ptr) }?);
        // SAFETY: the caller's input.
        let rec = TipRecord::decode(unsafe { input(ptr, len) }, &hash)?;
        let mut j = header_json(&rec.header, &hash);
        files_json(&mut j, &rec.body, &rec.receipts);
        json_out(j)
    })())
}

/// Where a header or tip record's files are and how they are stored: `bodyRef`,
/// `receiptsRef`, and `bodyCodec`, `bodyLength`, `receiptsCodec`, `receiptsLength` for
/// [`blocks1_unpack`] (codec 0 with length null: stored as it is; `docs/blocks1.md`,
/// "Compression").
fn files_json(j: &mut Value, body: &FileRef, receipts: &FileRef) {
    for (name, f) in [("body", body), ("receipts", receipts)] {
        j[format!("{name}Ref")] = hex(f.reference.as_slice()).into();
        j[format!("{name}Codec")] = f.codec.id().into();
        j[format!("{name}Length")] = f.codec.length().into();
    }
}

/// A body or receipts file as its record stores it (`codec` and `length` from the header
/// JSON), unpacked: the bytes [`blocks1_body`] and [`blocks1_receipts`] check. A zstd file
/// is refused unless it decodes to exactly `length` bytes, at most 64 MiB; one stored as
/// it is comes back as it is (`length` is then ignored).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_unpack(
    codec: u32,
    length: u32,
    ptr: *const u8,
    len: usize,
) -> i32 {
    finish((|| {
        let c = match u8::try_from(codec) {
            Ok(Codec::ID_NONE) => Codec::None,
            Ok(Codec::ID_ZSTD) => Codec::Zstd { length },
            _ => anyhow::bail!("unknown file codec {codec}"),
        };
        // SAFETY: the caller's input.
        c.decode(unsafe { input(ptr, len) }.to_vec())
    })())
}

/// The origin record (a verified SOC payload) as JSON: `firstBlock`, `firstBlockHash`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_origin(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        // SAFETY: the caller's input.
        let o = OriginRecord::decode(unsafe { input(ptr, len) })?;
        json_out(
            json!({ "firstBlock": o.first_block, "firstBlockHash": o.first_block_hash.to_string() }),
        )
    })())
}

/// Header record `n` (a verified SOC payload) as JSON: the header (`header_json`), checked
/// to be block `n` under its era's anchor, with `bodyRef`, `receiptsRef`, `slot` and
/// `period`. Not tied to the chain: that is a `Trusted`'s.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_header(chain_id: u64, n: u64, ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        let eras = eras(chain_id)?;
        // SAFETY: the caller's input.
        let (rec, hash) = check::header_record(&eras, n, unsafe { input(ptr, len) })?;
        let slot = eras.slot_of(rec.header.timestamp)?;
        let mut j = header_json(&rec.header, &hash);
        files_json(&mut j, &rec.body, &rec.receipts);
        j["slot"] = slot.into();
        j["period"] = (slot / SLOTS_PER_PERIOD).into();
        json_out(j)
    })())
}

/// Group record `g` as JSON: `firstBlock`, `count`, `headersRef`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_group(g: u64, ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        // SAFETY: the caller's input.
        let r = GroupRecord::decode(unsafe { input(ptr, len) }, g)?;
        json_out(
            json!({ "firstBlock": r.first_block, "count": r.count, "headersRef": hex(r.headers_ref.as_slice()) }),
        )
    })())
}

/// Period record `p` as JSON: `firstBlock`, `lastBlock`, `proofsRef`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_period(p: u64, ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        // SAFETY: the caller's input.
        let r = PeriodRecord::decode(unsafe { input(ptr, len) }, p)?;
        json_out(
            json!({ "firstBlock": r.first_block, "lastBlock": r.last_block, "proofsRef": hex(r.proofs_ref.as_slice()) }),
        )
    })())
}

/// The end record as JSON: `lastBlock`, `lastBlockHash`, `lastPeriod` (unverified:
/// [`blocks1_check_end`] verifies it).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_end(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        // SAFETY: the caller's input.
        let e = EndRecord::decode(unsafe { input(ptr, len) })?;
        json_out(
            json!({ "lastBlock": e.last_block, "lastBlockHash": e.last_block_hash.to_string(), "lastPeriod": e.last_period }),
        )
    })())
}

/// The leaf of a period proofs file that holds the entry of `slot`: `u64` LE.
#[unsafe(no_mangle)]
pub extern "C" fn blocks1_entry_leaf(slot: u64) -> i32 {
    finish(Ok(check::entry_leaf(slot).0.to_le_bytes().to_vec()))
}

/// Splits `roots` (32 bytes each) into hashes.
fn roots_of(b: &[u8]) -> anyhow::Result<Vec<B256>> {
    anyhow::ensure!(b.len().is_multiple_of(32), "roots of {} bytes", b.len());
    Ok(b.chunks(32).map(B256::from_slice).collect())
}

/// An ended dataset's last block, verified: the end record, the header record of its last
/// block, its last period's record and the proofs-file leaf of that block's slot, and the
/// `block_summary_root`s (`roots`, 32 bytes each). JSON `{blockNumber, blockHash}`, or
/// `{stale: true}` while `roots` do not list the period.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn blocks1_check_end(
    chain_id: u64,
    end: *const u8,
    end_len: usize,
    header: *const u8,
    header_len: usize,
    period: *const u8,
    period_len: usize,
    leaf: *const u8,
    leaf_len: usize,
    roots: *const u8,
    roots_len: usize,
) -> i32 {
    finish((|| {
        let eras = eras(chain_id)?;
        // SAFETY: the caller's inputs.
        let (end, header, period, leaf, roots) = unsafe {
            (
                input(end, end_len),
                input(header, header_len),
                input(period, period_len),
                input(leaf, leaf_len),
                input(roots, roots_len),
            )
        };
        let end = EndRecord::decode(end)?;
        let period = PeriodRecord::decode(period, end.last_period)?;
        match check::check_end(&eras, &end, header, &period, leaf, &roots_of(roots)?)? {
            Some((n, h)) => json_out(json!({ "blockNumber": n, "blockHash": h.to_string() })),
            None => json_out(json!({ "stale": true })),
        }
    })())
}

// ---- a Trusted ----

fn with_trusted<T>(
    h: u32,
    f: impl FnOnce(&mut check::Trusted) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let mut t = TRUSTED
        .with(|c| c.borrow_mut().live.remove(&h))
        .ok_or_else(|| anyhow::anyhow!("no blocks1 Trusted {h}"))?;
    let result = f(&mut t);
    TRUSTED.with(|c| c.borrow_mut().live.insert(h, t));
    result
}

/// A `Trusted`: block `n` with `hash` (32 bytes), which the light client verified (or, with
/// `ended` 1, an ended dataset's last block from [`blocks1_check_end`]), its header record's
/// payload, and the origin's `first_block`. Returns the handle (`u32` LE).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn b1_trust(
    chain_id: u64,
    n: u64,
    hash: *const u8,
    ended: u8,
    first_block: u64,
    ptr: *const u8,
    len: usize,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let hash = B256::from(unsafe { fixed::<32>(hash) }?);
        let t = check::Trusted::new(
            eras(chain_id)?,
            (n, hash),
            unsafe { input(ptr, len) },
            ended == 1,
            first_block,
        )?;
        Ok(TRUSTED.with(|c| {
            let mut c = c.borrow_mut();
            c.next = c.next.wrapping_add(1).max(1);
            while c.live.contains_key(&c.next) {
                c.next = c.next.wrapping_add(1).max(1);
            }
            let h = c.next;
            c.live.insert(h, t);
            h.to_le_bytes().to_vec()
        }))
    })())
}

/// Forgets a `Trusted`.
#[unsafe(no_mangle)]
pub extern "C" fn b1_drop(h: u32) -> i32 {
    finish(TRUSTED.with(|c| {
        c.borrow_mut()
            .live
            .remove(&h)
            .map(|_| Vec::new())
            .ok_or_else(|| anyhow::anyhow!("no blocks1 Trusted {h}"))
    }))
}

/// Hands a `Trusted` the `block_summary_root`s (32 bytes each) of `historical_summaries` the
/// light client verified, from Capella's period on.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn b1_summaries(h: u32, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let b = unsafe { input(ptr, len) };
    finish(with_trusted(h, |t| {
        t.set_summaries(roots_of(b)?);
        Ok(Vec::new())
    }))
}

/// A [`Route`] as JSON.
fn route_json(route: Route) -> anyhow::Result<Vec<u8>> {
    json_out(match route {
        Route::Period { period, slot, leaf } => {
            json!({ "route": "period", "period": period, "slot": slot, "leaf": leaf })
        }
        Route::Child { number } => json!({ "route": "child", "number": number }),
        Route::Walk => json!({ "route": "walk" }),
        Route::StaleSummaries { period } => json!({ "route": "stale", "period": period }),
        Route::OutOfWindow => json!({ "route": "outOfWindow" }),
    })
}

/// How block `n`, whose header record is the input, is verified, as JSON `{route}`:
/// `"period"` (with `period`, `slot`, `leaf`), `"child"` (with `number`: a Gloas block, whose
/// entry is at the next block's slot; read that header record and ask [`b1_route_child`]),
/// `"walk"`, `"stale"` (with `period`), or `"outOfWindow"`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn b1_route(h: u32, n: u64, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let payload = unsafe { input(ptr, len) };
    finish(with_trusted(h, |t| {
        let (rec, _) = check::header_record(t.eras(), n, payload)?;
        route_json(t.route(n, &rec)?)
    }))
}

/// How a Gloas block `n` is verified, after [`b1_route`] answered `"child"`: its header
/// record's payload and that of header record `n + 1`. JSON as [`b1_route`]'s, with the
/// period, slot and leaf of block `n + 1`'s entry, for [`b1_check_period_child`].
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn b1_route_child(
    h: u32,
    n: u64,
    header: *const u8,
    header_len: usize,
    child: *const u8,
    child_len: usize,
) -> i32 {
    // SAFETY: the caller's inputs.
    let (header, child) = unsafe { (input(header, header_len), input(child, child_len)) };
    finish(with_trusted(h, |t| {
        let (rec, _) = check::header_record(t.eras(), n, header)?;
        route_json(t.route_child(n, &rec, child)?)
    }))
}

/// Verifies a Gloas block `n` through the entry of block `n + 1`'s slot, which
/// [`b1_route_child`] named: the header record's payload, that of header record `n + 1`,
/// the period record's payload and the leaf's bytes.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn b1_check_period_child(
    h: u32,
    n: u64,
    header: *const u8,
    header_len: usize,
    child: *const u8,
    child_len: usize,
    period: *const u8,
    period_len: usize,
    leaf: *const u8,
    leaf_len: usize,
) -> i32 {
    // SAFETY: the caller's inputs.
    let (header, child, period, leaf) = unsafe {
        (
            input(header, header_len),
            input(child, child_len),
            input(period, period_len),
            input(leaf, leaf_len),
        )
    };
    finish(with_trusted(h, |t| {
        let (rec, _) = check::header_record(t.eras(), n, header)?;
        let number = n
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("no block after the last number"))?;
        let (next, _) = check::header_record(t.eras(), number, child)?;
        let slot = t.eras().slot_of(next.header.timestamp)?;
        let period = PeriodRecord::decode(period, slot / SLOTS_PER_PERIOD)?;
        t.check_period_child(&rec, child, &period, leaf)?;
        Ok(Vec::new())
    }))
}

/// Verifies block `n` through its period record and the leaf [`b1_route`] named: the
/// header record's payload, the period record's payload and the leaf's bytes.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn b1_check_period(
    h: u32,
    n: u64,
    header: *const u8,
    header_len: usize,
    period: *const u8,
    period_len: usize,
    leaf: *const u8,
    leaf_len: usize,
) -> i32 {
    // SAFETY: the caller's inputs.
    let (header, period, leaf) = unsafe {
        (
            input(header, header_len),
            input(period, period_len),
            input(leaf, leaf_len),
        )
    };
    finish(with_trusted(h, |t| {
        let (rec, _) = check::header_record(t.eras(), n, header)?;
        let slot = t.eras().slot_of(rec.header.timestamp)?;
        let period = PeriodRecord::decode(period, slot / SLOTS_PER_PERIOD)?;
        t.check_period(&rec, &period, leaf)?;
        Ok(Vec::new())
    }))
}

/// A [`Need`] as JSON.
fn need_json(need: Need) -> anyhow::Result<Vec<u8>> {
    json_out(match need {
        Need::Group(g) => json!({ "need": "group", "group": g }),
        Need::Header(m) => json!({ "need": "header", "number": m }),
        Need::Done => json!({ "need": "done" }),
    })
}

/// The next step of the walk that verifies block `n` (its header record's payload): JSON
/// `{need: "group", group}`, `{need: "header", number}`, or `{need: "done"}`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn b1_walk(h: u32, n: u64, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let payload = unsafe { input(ptr, len) };
    finish(with_trusted(h, |t| {
        let (rec, _) = check::header_record(t.eras(), n, payload)?;
        need_json(t.walk(&rec)?)
    }))
}

/// As [`b1_walk`], for a Gloas block that [`b1_route_child`] said to walk to: its header
/// record's payload and that of header record `n + 1`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn b1_walk_child(
    h: u32,
    n: u64,
    header: *const u8,
    header_len: usize,
    child: *const u8,
    child_len: usize,
) -> i32 {
    // SAFETY: the caller's inputs.
    let (header, child) = unsafe { (input(header, header_len), input(child, child_len)) };
    finish(with_trusted(h, |t| {
        let (rec, _) = check::header_record(t.eras(), n, header)?;
        need_json(t.walk_child(&rec, child)?)
    }))
}

/// Feeds the walk group `g`: its record's payload and its file.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn b1_feed_group(
    h: u32,
    g: u64,
    record: *const u8,
    record_len: usize,
    file: *const u8,
    file_len: usize,
) -> i32 {
    // SAFETY: the caller's inputs.
    let (record, file) = unsafe { (input(record, record_len), input(file, file_len)) };
    finish(with_trusted(h, |t| {
        t.feed_group(g, &GroupRecord::decode(record, g)?, file)?;
        Ok(Vec::new())
    }))
}

/// Feeds the walk header record `m`'s payload.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn b1_feed_header(h: u32, m: u64, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let payload = unsafe { input(ptr, len) };
    finish(with_trusted(h, |t| {
        t.feed_header(m, payload)?;
        Ok(Vec::new())
    }))
}

// ---- body and receipts ----

/// A body file checked against a header (its RLP, from a verified `Header`'s `rlp`): the
/// `Body` as JSON, senders recovered.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_body(
    rlp: *const u8,
    rlp_len: usize,
    file: *const u8,
    file_len: usize,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let header = header_rlp(unsafe { input(rlp, rlp_len) })?;
        let body = decode_body(unsafe { input(file, file_len) }, max_transactions(&header))?;
        check_body(&header, &body)?;
        json_out(body_json(&body)?)
    })())
}

/// A lean receipts file checked against a header (its RLP), with the block's body file
/// (checked too) for the derived fields: the `Receipt`s as JSON.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_receipts(
    rlp: *const u8,
    rlp_len: usize,
    body: *const u8,
    body_len: usize,
    file: *const u8,
    file_len: usize,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let header = header_rlp(unsafe { input(rlp, rlp_len) })?;
        let body = decode_body(unsafe { input(body, body_len) }, max_transactions(&header))?;
        check_body(&header, &body)?;
        // A checked body says how many receipts there are; more are refused unbuilt.
        let rs = receipts::decode(unsafe { input(file, file_len) }, body.transactions.len())?;
        receipts::check(&header, &rs)?;
        json_out(receipts_json(&header, &body, &rs, None)?)
    })())
}

/// One transaction of a block and its receipt: the header's RLP, its body and lean receipts
/// files, both checked against it whole as [`blocks1_body`] and [`blocks1_receipts`] do, and the
/// position `index`. JSON `{transaction, receipt}`. Only that transaction's sender is
/// recovered, which is most of what a body costs.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blocks1_tx(
    rlp: *const u8,
    rlp_len: usize,
    body: *const u8,
    body_len: usize,
    file: *const u8,
    file_len: usize,
    index: u32,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let header = header_rlp(unsafe { input(rlp, rlp_len) })?;
        let body = decode_body(unsafe { input(body, body_len) }, max_transactions(&header))?;
        check_body(&header, &body)?;
        let rs = receipts::decode(unsafe { input(file, file_len) }, body.transactions.len())?;
        receipts::check(&header, &rs)?;
        let i = index as usize;
        let tx = body.transactions.get(i).ok_or_else(|| {
            anyhow::anyhow!(
                "no transaction {i}, the block has {}",
                body.transactions.len()
            )
        })?;
        let receipt = receipts_json(&header, &body, &rs, Some(i))?;
        json_out(json!({ "transaction": tx_json(i, tx)?, "receipt": receipt[0] }))
    })())
}
