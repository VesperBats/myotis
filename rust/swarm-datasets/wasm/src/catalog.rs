//! The catalog feed (docs/catalog-feed.md): an update's identifier and payload, a manifest's
//! steps, and `catalog.json`. `js/catalog.mjs` reads the feed with them.

use myotis_swarm_reader::alloy_primitives::{B256, hex::encode};
use myotis_swarm_reader::catalog::{self, Coverage, Entry};
use myotis_swarm_reader::{feed, manifest};
use serde_json::{Value, json};

use crate::{finish, fixed, hex, input, json_out};

/// The SOC identifier of update `index` of the feed `topic` (32 bytes): 32 bytes.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn feed_identifier(topic: *const u8, index: u64) -> i32 {
    // SAFETY: the caller's input.
    let topic = unsafe { fixed::<32>(topic) };
    finish(topic.map(|t| feed::identifier(&B256::from(t), index).to_vec()))
}

/// A verified update's payload as JSON: `timestamp` (Unix seconds) and `reference`.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn feed_update(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let payload = unsafe { input(ptr, len) };
    finish(
        feed::decode_update(payload).and_then(|(timestamp, reference)| {
            json_out(json!({"timestamp": timestamp, "reference": hex(reference.as_slice())}))
        }),
    )
}

/// One step of looking `path` up from a manifest node (its file, checked against its
/// reference), as JSON: `{}` when nothing is there, `{file}`, or `{next, rest}`, the node to
/// read next and how many of the path's last bytes are left.
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manifest_step(
    node: *const u8,
    node_len: usize,
    path: *const u8,
    path_len: usize,
) -> i32 {
    // SAFETY: the caller's inputs.
    let (node, path) = unsafe { (input(node, node_len), input(path, path_len)) };
    finish(manifest::step(node, path).and_then(|s| {
        json_out(match s {
            manifest::Step::Absent => json!({}),
            manifest::Step::File(r) => json!({"file": hex(r.as_slice())}),
            manifest::Step::Next { reference, rest } => {
                json!({"next": hex(reference.as_slice()), "rest": rest})
            }
        })
    }))
}

/// `catalog.json` checked, as JSON: `updated` (Unix seconds), `movedTo` (`{owner, topic}` or
/// null), `datasets` (the entries as the file has them, owners in lower case, with
/// `unknownKinds`: the record kinds this module's readers do not read) and `skipped` (the
/// entries of an unknown dataset or status, as `name (status)`).
///
/// # Safety
/// See the module's calling convention.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn catalog_parse(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: the caller's input.
    let file = unsafe { input(ptr, len) };
    finish(catalog::parse(file).and_then(|c| {
        json_out(json!({
            "updated": c.updated,
            "movedTo": c.moved_to.map(|m| json!({"owner": hex(m.owner.as_slice()), "topic": m.topic})),
            "datasets": c.entries.iter().map(entry).collect::<Vec<_>>(),
            "skipped": c.skipped,
        }))
    }))
}

fn entry(e: &Entry) -> Value {
    // By the reader's own list, not the format crate's.
    let known = catalog::known_kinds(e.dataset);
    let unknown: Vec<_> = e.kinds.iter().filter(|k| !known.contains(k)).collect();
    let mut v = json!({
        "dataset": e.dataset.name(),
        "chain": e.chain,
        "owner": hex(e.owner.as_slice()),
        "status": e.status.name(),
        "kinds": e.kinds,
        "unknownKinds": unknown,
        "paidUntil": e.paid_until.map(catalog::format_day),
        "rolling": e.rolling,
        "batches": e.batches.iter().map(encode).collect::<Vec<_>>(),
    });
    match e.coverage {
        Coverage::Blocks { first, last } => {
            v["first"] = json!(first);
            v["last"] = json!(last);
        }
        Coverage::Periods { first } => v["firstPeriod"] = json!(first),
        Coverage::State {
            base,
            last,
            accounts,
            storage,
        } => {
            v["base"] = json!(base);
            v["last"] = json!(last);
            v["versions"] = json!({"accounts": accounts, "storage": storage});
        }
        Coverage::Newest => {}
    }
    v
}
