//! state1 behind the module's exports (docs/wasm-readers.md, *state1*): the step API of
//! `myotis_swarm_reader::state1::step` as handles. A step asks for one record at a time by its
//! SOC identifier; `js/state1.mjs` fetches it (checking the SOC against the owner) and feeds
//! its payload, until the step is done. The module keeps the records a step was fed, so a
//! handle lives until [`s1_drop`].
//!
//! Five kinds of step, one handle space: an open ([`s1_open`]: the origin, the head and the
//! crown, giving the base), a read ([`s1_read`]: one account, or its absence, proved
//! against the state root of the base's block, from an open that is done), a read at a
//! version ([`s1v_read`]: the same at any block from the base up, docs/state1-versions.md,
//! *Reading an account at a version*), and, from a read that is done, a slot read
//! ([`s1s_read`]) and a code read ([`s1c_read`], the code's chunks checked with
//! [`s1c_chunks`]) at the block that read was at (docs/state1-storage.md, *Reading*). Numbers that can pass 2^53 (a nonce, a balance) are
//! written as `0x` hex strings.

use std::cell::RefCell;
use std::collections::HashMap;

use myotis_swarm_reader::alloy_primitives::{B256, keccak256};
use myotis_swarm_reader::state1::account::Account;
use myotis_swarm_reader::state1::read::Base;
use myotis_swarm_reader::state1::records::{Cut, id};
use myotis_swarm_reader::state1::sread::{Code, check_code_chunks};
use myotis_swarm_reader::state1::step::{
    At, CodeRead, Need, OpenBase, SlotRead, StateRead, VersionRead, read_over,
};
use myotis_swarm_reader::state1::storage::CODE_CHUNK;
use myotis_swarm_reader::state1::versions::{self, Ready};
use serde_json::{Value, json};

use crate::blocks1::header_rlp;
use crate::{finish, fixed, hex, input, json_out};

enum Step {
    Open(OpenBase),
    Read(StateRead),
    Version(VersionRead),
    Slot(SlotRead),
    Code(CodeRead),
}

thread_local! {
    static STEPS: RefCell<Handles> = RefCell::new(Handles::default());
}

#[derive(Default)]
struct Handles {
    next: u32,
    live: HashMap<u32, Step>,
    /// The accounts live reads proved, by handle: slot reads start from them one by one.
    /// [`s1_drop`] removes an entry with its read, whose number may be given again.
    proved: HashMap<u32, (At, B256, Account)>,
}

fn keep(step: Step) -> Vec<u8> {
    STEPS.with(|c| {
        let mut c = c.borrow_mut();
        c.next = c.next.wrapping_add(1).max(1);
        while c.live.contains_key(&c.next) {
            c.next = c.next.wrapping_add(1).max(1);
        }
        let h = c.next;
        c.live.insert(h, step);
        h.to_le_bytes().to_vec()
    })
}

fn with_step<T>(h: u32, f: impl FnOnce(&mut Step) -> anyhow::Result<T>) -> anyhow::Result<T> {
    let mut s = STEPS
        .with(|c| c.borrow_mut().live.remove(&h))
        .ok_or_else(|| anyhow::anyhow!("no state1 step {h}"))?;
    let result = f(&mut s);
    STEPS.with(|c| c.borrow_mut().live.insert(h, s));
    result
}

fn account_json(a: &Option<Account>) -> Value {
    a.as_ref().map_or(Value::Null, |a| {
        json!({
            "nonce": format!("{:#x}", a.nonce),
            "balance": format!("{:#x}", a.balance),
            "storageRoot": a.storage_root.to_string(),
            "codeHash": a.code_hash.to_string(),
        })
    })
}

fn code_json(c: &Code) -> Value {
    match c {
        Code::Empty => json!({ "kind": "empty" }),
        Code::Inline(code) => json!({ "kind": "inline", "code": hex(code) }),
        Code::Chunks { length, chunks } => json!({
            "kind": "chunks",
            "length": length,
            "chunks": chunks.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
        }),
    }
}

fn base_json(b: &Base) -> Value {
    json!({
        "block": b.origin.block,
        "blockHash": b.origin.block_hash.to_string(),
        "cut": match b.cut {
            Cut::Mainnet => "mainnet",
            Cut::Flat => "flat",
        },
    })
}

fn need_json<T>(n: Need<T>, done: impl FnOnce(&T) -> Value) -> Value {
    match n {
        Need::Record(id) => json!({ "need": "record", "id": id.to_string() }),
        Need::Done(t) => json!({ "need": "done", "done": done(&t) }),
    }
}

/// The SOC identifier of a record of the base at block `s`: `kind` 0 the origin, 1 crown
/// part `n`, 2 the path record of 5-nibble prefix `n`, 3 the bucket record of 23-bit prefix
/// `n`. 32 bytes. (The head's identifier needs the block hash: the open step asks for it.)
#[unsafe(no_mangle)]
pub extern "C" fn state1_identifier(chain_id: u64, kind: u8, s: u64, n: u32) -> i32 {
    finish(match kind {
        0 => Ok(id::origin(chain_id).to_vec()),
        1 if n < 3 => Ok(id::crown(chain_id, s, n as u8).to_vec()),
        2 if n < 1 << 20 => Ok(id::path(chain_id, s, n).to_vec()),
        3 if n < 1 << 23 => Ok(id::bucket(chain_id, s, n).to_vec()),
        k => Err(anyhow::anyhow!("state1 has no record kind {k} with {n}")),
    })
}

/// A new open of the base of `chain_id`. Returns the handle (`u32` LE).
#[unsafe(no_mangle)]
pub extern "C" fn s1_open(chain_id: u64) -> i32 {
    finish(Ok(keep(Step::Open(OpenBase::new(chain_id)))))
}

/// A new read, from the open `open` that is done, of the account whose key (keccak256 of
/// the address) is `key` (32 bytes), proved against the header whose RLP is the input: the
/// verified header of the base's block (taken as given, as `blocks1_body` takes it). The
/// module checks that its number and hash are the base's origin's (docs/state1.md, *Reading
/// an account*, step 1) and takes the state root from the same bytes. Returns `0` and the
/// handle (`u32` LE), or, for a header of the base's block at another hash, which shows the
/// base wrong (the header is blocks1's), `1` and the message: the caller drops the base and
/// opens it again. RLP that is not a header of the base's block is refused (`ERR`), the base
/// not in question.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn s1_read(open: u32, ptr: *const u8, len: usize, key: *const u8) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let (rlp, key) = unsafe { (input(ptr, len), B256::from(fixed::<32>(key)?)) };
        let header = header_rlp(rlp)?;
        let hash = keccak256(rlp);
        let base = with_step(open, |s| match s {
            Step::Open(o) => match o.next()? {
                Need::Done(base) => Ok(base),
                Need::Record(_) => Err(anyhow::anyhow!(
                    "state1 step {open}: the base is not open yet"
                )),
            },
            _ => Err(anyhow::anyhow!("state1 step {open} is not an open")),
        })?;
        let o = &base.origin;
        anyhow::ensure!(
            header.number == o.block,
            "state1: a header of block {}, the base is at {}",
            header.number,
            o.block
        );
        if hash != o.block_hash {
            let mut out = vec![1];
            out.extend(
                format!(
                    "state1: the base names block {} with hash {}, the verified header has {hash}",
                    o.block, o.block_hash
                )
                .into_bytes(),
            );
            return Ok(out);
        }
        let mut out = vec![0];
        out.extend(keep(Step::Read(StateRead::new(
            base,
            header.state_root,
            key,
        ))));
        Ok(out)
    })())
}

/// What step `h` needs next, as JSON: `{need: "record", id}` (the identifier of the record
/// to feed, `0x` hex), or `{need: "done", done}`: for an open the base, `{block, blockHash,
/// cut}` (`cut` `"mainnet"` or `"flat"`), whose header the caller verifies before a read;
/// for a read the account, `{nonce, balance, storageRoot, codeHash}`, or `null` (proved
/// absent); for a slot read the value, `0x` hex (`0x0` when the slot holds none); for a
/// code read `{kind: "empty"}`, `{kind: "inline", code}` (`0x` hex, checked against the
/// code hash) or `{kind: "chunks", length, chunks}` (the addresses of its data chunks,
/// checked with [`s1c_chunks`]). Fails once the step is over ([`s1_over`]).
#[unsafe(no_mangle)]
pub extern "C" fn s1_next(h: u32) -> i32 {
    finish(with_step(h, |s| {
        json_out(match s {
            Step::Open(o) => need_json(o.next()?, base_json),
            Step::Read(r) => need_json(r.next()?, account_json),
            Step::Version(v) => need_json(v.next()?, account_json),
            Step::Slot(r) => need_json(r.next()?, |v| Value::from(format!("{v:#x}"))),
            Step::Code(r) => need_json(r.next()?, code_json),
        })
    }))
}

/// Feeds step `h` the payload (of a SOC the caller checked against the owner) of record
/// `id` (32 bytes), which [`s1_next`] asked for. A refusal concerns that record, which is not
/// kept, unless it ended the step ([`s1_over`]).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn s1_feed(h: u32, id: *const u8, ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let (id, payload) = unsafe { (B256::from(fixed::<32>(id)?), input(ptr, len).to_vec()) };
        with_step(h, |s| match s {
            Step::Open(o) => o.feed(id, payload),
            Step::Read(r) => r.feed(id, payload),
            Step::Version(v) => v.feed(id, payload),
            Step::Slot(r) => r.feed(id, payload),
            Step::Code(r) => r.feed(id, payload),
        })?;
        Ok(Vec::new())
    })())
}

/// Whether step `h` is over (one byte, 1 or 0): it refuses everything, and the caller starts
/// again with a new open (`myotis_swarm_reader::state1::step::read_over`); for a read whose root
/// did not rebuild, the base's crown is a suspect too.
#[unsafe(no_mangle)]
pub extern "C" fn s1_over(h: u32) -> i32 {
    finish(with_step(h, |s| {
        let next = match s {
            Step::Open(o) => o.next().map(|_| ()),
            Step::Read(r) => r.next().map(|_| ()),
            Step::Version(v) => v.next().map(|_| ()),
            Step::Slot(r) => r.next().map(|_| ()),
            Step::Code(r) => r.next().map(|_| ()),
        };
        Ok(vec![matches!(next, Err(e) if read_over(&e)) as u8])
    }))
}

/// The origin an open `h` has been fed, as JSON `{block, blockHash}`, or `null` before it is
/// (`OpenBase::origin`): not proved until header `block` is verified and its hash is
/// `blockHash`. With it the caller knows the crown's identifiers and may fetch the crown
/// ahead.
#[unsafe(no_mangle)]
pub extern "C" fn s1_origin(h: u32) -> i32 {
    finish(with_step(h, |s| match s {
        Step::Open(o) => json_out(o.origin().map_or(
            Value::Null,
            |o| json!({ "block": o.block, "blockHash": o.block_hash.to_string() }),
        )),
        _ => Err(anyhow::anyhow!("state1 step {h} is not an open")),
    }))
}

/// Drops step `h` and the records it holds.
#[unsafe(no_mangle)]
pub extern "C" fn s1_drop(h: u32) -> i32 {
    finish(STEPS.with(|c| {
        let mut c = c.borrow_mut();
        c.proved.remove(&h);
        c.live
            .remove(&h)
            .map(|_| Vec::new())
            .ok_or_else(|| anyhow::anyhow!("no state1 step {h}"))
    }))
}

/// The SOC identifier of the ready record of beacon slot `slot` (docs/state1-versions.md,
/// *Which versions exist*). 32 bytes.
#[unsafe(no_mangle)]
pub extern "C" fn s1v_ready_id(chain_id: u64, slot: u64) -> i32 {
    finish(Ok(versions::id::ready(chain_id, slot).to_vec()))
}

/// A ready record's payload (of a SOC the caller checked against the owner), as JSON
/// `{block, blockHash, stateRoot}`: the newest block whose version is stored, every
/// version from the base up to it included. Not proved: the caller reads the version of a
/// block at or below it from a header it verified.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn s1v_ready(ptr: *const u8, len: usize) -> i32 {
    finish((|| {
        // SAFETY: the caller's input.
        let r = Ready::decode(unsafe { input(ptr, len) })?;
        json_out(json!({
            "block": r.block,
            "blockHash": r.block_hash.to_string(),
            "stateRoot": r.state_root.to_string(),
        }))
    })())
}

/// A new read at a version: the account whose key (keccak256 of the address) is `key` (32
/// bytes), proved against the state root of the header whose RLP is the input, a header
/// the caller verified (as `blocks1_body` takes it), of block `number` (RLP of another
/// block is refused). Returns the handle (`u32` LE). Its
/// first record is the block's version record; then [`s1v_wave`] names the records the
/// read asks for whatever they hold.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn s1v_read(
    chain_id: u64,
    number: u64,
    ptr: *const u8,
    len: usize,
    key: *const u8,
) -> i32 {
    finish((|| {
        // SAFETY: the caller's inputs.
        let (rlp, key) = unsafe { (input(ptr, len), B256::from(fixed::<32>(key)?)) };
        let header = header_rlp(rlp)?;
        anyhow::ensure!(
            header.number == number,
            "state1: a header of block {}, not {number}",
            header.number
        );
        Ok(keep(Step::Version(VersionRead::new(
            chain_id,
            header.state_root,
            key,
        ))))
    })())
}

/// The records version read `h` asks for whatever they hold, as a JSON list of `0x` hex
/// identifiers: the version record until it is fed, then the wave (the base's path record
/// and bucket, the version's crown, a chunk of each section of each slice of its cover, part
/// 0 of a chunk in parts; its one further part follows as `s1_next` asks for it).
/// The caller may fetch them at once; it still feeds each when [`s1_next`] asks for it.
/// Of a slot read at a version: the companion and each slice's section-7 chunk, and, once
/// those are fed and the contract is large, the records of it they name; of one at the
/// base, an empty list. Of a code read at a version: what the search of each slice's small
/// codes stands at, at first their roots, then the code record too, which need not exist; at
/// the base, an empty list.
#[unsafe(no_mangle)]
pub extern "C" fn s1v_wave(h: u32) -> i32 {
    finish(with_step(h, |s| match s {
        Step::Version(v) => json_out(Value::from(
            v.wave().iter().map(|id| id.to_string()).collect::<Vec<_>>(),
        )),
        Step::Slot(r) => json_out(Value::from(
            r.wave().iter().map(|id| id.to_string()).collect::<Vec<_>>(),
        )),
        Step::Code(r) => json_out(Value::from(
            r.wave().iter().map(|id| id.to_string()).collect::<Vec<_>>(),
        )),
        _ => Err(anyhow::anyhow!(
            "state1 step {h} is not a read at a version"
        )),
    }))
}

/// Whether version read `h`, whose version record is fed, is of a version that publishes
/// storage: one byte, 1 or 0. Slots cannot be read at one that does not.
#[unsafe(no_mangle)]
pub extern "C" fn s1v_storage(h: u32) -> i32 {
    finish(with_step(h, |s| match s {
        Step::Version(v) => match v.version() {
            Some(v) => Ok(vec![v.m7.is_some() as u8]),
            None => Err(anyhow::anyhow!(
                "state1 step {h}: the version record is not read yet"
            )),
        },
        _ => Err(anyhow::anyhow!(
            "state1 step {h} is not a read at a version"
        )),
    }))
}

/// The records a slot read of the account that version read `h` is of starts with
/// (`OpenVersion::storage_wave`), as [`s1v_wave`] lists them: empty until the version record
/// is fed, and at a version that publishes no storage. They hang on the address alone, so a
/// caller that will read slots may fetch them beside the account's.
#[unsafe(no_mangle)]
pub extern "C" fn s1v_storage_wave(h: u32) -> i32 {
    finish(with_step(h, |s| match s {
        Step::Version(v) => json_out(Value::from(
            v.version()
                .map(|o| o.storage_wave(&v.key()))
                .unwrap_or_default()
                .iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>(),
        )),
        _ => Err(anyhow::anyhow!(
            "state1 step {h} is not a read at a version"
        )),
    }))
}

/// The records a code read of the account that version read `h` is of starts with
/// (`OpenVersion::code_wave`), as [`s1v_storage_wave`] lists a slot read's: they hang on the
/// version alone.
#[unsafe(no_mangle)]
pub extern "C" fn s1v_code_wave(h: u32) -> i32 {
    finish(with_step(h, |s| match s {
        Step::Version(v) => json_out(Value::from(
            v.version()
                .map(|o| o.code_wave())
                .unwrap_or_default()
                .iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>(),
        )),
        _ => Err(anyhow::anyhow!(
            "state1 step {h} is not a read at a version"
        )),
    }))
}

/// The account a read `read` proved, which must be done and present, with its key and where.
/// Proved once per read, not per slot.
fn proved(read: u32) -> anyhow::Result<(At, B256, Account)> {
    let known = STEPS.with(|c| c.borrow().proved.get(&read).cloned());
    if let Some(p) = known {
        return Ok(p);
    }
    let p = with_step(read, |s| {
        let (need, key) = match s {
            Step::Read(r) => (r.next()?, r.key()),
            Step::Version(r) => (r.next()?, r.key()),
            _ => anyhow::bail!("state1 step {read} is not a read of an account"),
        };
        let account = match need {
            Need::Done(Some(a)) => a,
            Need::Done(None) => anyhow::bail!(
                "state1 step {read}: the account is absent, it has no storage and no code"
            ),
            Need::Record(_) => anyhow::bail!("state1 step {read}: the account is not read yet"),
        };
        let at = match s {
            Step::Read(r) => At::Base(r.base().clone()),
            Step::Version(r) => At::Version(r.version().expect("a done read has its version")),
            _ => unreachable!("matched above"),
        };
        Ok((at, key, account))
    })?;
    STEPS.with(|c| c.borrow_mut().proved.insert(read, p.clone()));
    Ok(p)
}

/// New reads of storage slots (the 32-byte positions, not their hashes; the input is
/// their concatenation) of the account that read `read` proved, at the block it
/// proved it at: the base's, or a version's (docs/state1-storage.md, *Reading*). `read` must be done and the account present (an
/// absent one holds no storage: every slot is zero), and it stays as it was. Returns a
/// handle (`u32` LE) per slot, in order; [`s1_next`] gives each value once done. Either
/// every handle is made or none.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn s1s_read(read: u32, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let slots = unsafe { input(ptr, len) };
    finish((|| {
        anyhow::ensure!(
            !slots.is_empty() && slots.len() % 32 == 0,
            "state1: {} bytes are not a list of 32-byte slots",
            slots.len()
        );
        let (at, key, account) = proved(read)?;
        Ok(slots
            .chunks(32)
            .flat_map(|s| {
                let (account, slot) = (account.clone(), B256::from_slice(s));
                keep(Step::Slot(SlotRead::from(at.clone(), key, account, slot)))
            })
            .collect())
    })())
}

/// A new read of the code of the account that read `read` proved, as
/// [`s1s_read`] takes it. Returns the handle (`u32` LE).
#[unsafe(no_mangle)]
pub extern "C" fn s1c_read(read: u32) -> i32 {
    finish((|| {
        let (at, _, account) = proved(read)?;
        Ok(keep(Step::Code(match at {
            At::Base(b) => CodeRead::new(b, account),
            At::Version(v) => CodeRead::at_version(v, account),
        })))
    })())
}

/// Gives up, in code read `h`, the slices' small codes that need record `id` (32 bytes), which
/// [`s1_next`] asked for and the caller cannot get (`CodeRead::skip`): the read goes on
/// without them. One byte: 0 if it is the code record, which nothing stands in for.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn s1c_skip(h: u32, id: *const u8) -> i32 {
    finish((|| {
        // SAFETY: the caller's input.
        let id = unsafe { B256::from(fixed::<32>(id)?) };
        with_step(h, |s| match s {
            Step::Code(r) => Ok(vec![r.skip(id)? as u8]),
            _ => Err(anyhow::anyhow!("state1 step {h} is not a code read")),
        })
    })())
}

/// The code of code read `h`, done with `{kind: "chunks"}`, from the data of its chunks:
/// the input is their data (each chunk without its 8-byte span), joined in the record's
/// order, 4,096 bytes each but the last. Checks each chunk's data against its address and
/// the whole against the account's code hash (`check_code_chunks`); returns the code. A
/// refusal says one of the chunks or the code record is wrong, and nothing says which: the
/// caller reads the code again from another source.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn s1c_chunks(h: u32, ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let data = unsafe { input(ptr, len) };
    finish(with_step(h, |s| match s {
        Step::Code(r) => match r.next()? {
            Need::Done(Code::Chunks { length, chunks }) => {
                let parts: Vec<Vec<u8>> = data.chunks(CODE_CHUNK).map(<[u8]>::to_vec).collect();
                check_code_chunks(r.account().code_hash, length, &chunks, &parts)
            }
            Need::Done(_) => Err(anyhow::anyhow!(
                "state1 step {h}: the code is not in chunks"
            )),
            Need::Record(_) => Err(anyhow::anyhow!(
                "state1 step {h}: the code record is not read yet"
            )),
        },
        _ => Err(anyhow::anyhow!("state1 step {h} is not a code read")),
    }))
}
