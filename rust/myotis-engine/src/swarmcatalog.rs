//! The catalog in the engine (`docs/ideas/swarm-client-plan.md`, part 2): reading a
//! publisher's catalog feed through the checked reads of [`crate::swarmfetch`], and keeping
//! what was read across restarts.
//!
//! The catalog says where the datasets are (which owner, which blocks), and is **never
//! proof of what is there**: every record a dataset's reader takes is checked against data
//! the light client verified, whoever the catalog names (`myotis_swarm_reader::catalog`).
//! A wrong or withheld catalog can hide data, which sends a read to the p2p paths; it
//! cannot change an answer.
//!
//! The decisions are the reader crate's: which update is the newest ([`FeedRead`]), when
//! to read again and which catalog is in use ([`Catalogs`]). This module does the I/O.

use crate::swarmfetch::{FetchError, Fetcher, RawChunks};
use myotis_swarm_reader::alloy_primitives::{hex, Address};
use myotis_swarm_reader::catalog::{Catalogs, FeedRead, Kept, Need, MAX_FILE};
use std::path::Path;
use tokio::time::Instant;

/// The file the kept catalogs are saved in, in the engine's data directory.
pub const SAVED: &str = "swarm-catalogs.json";

/// Runs `read` as far as Swarm answers by `deadline`, and returns it: done, or not, which
/// [`Catalogs::finish`] counts as a read that failed and tries again an hour later.
///
/// An update that is not delivered counts as not published, as the reader crate says: a
/// node that withholds one cannot be told from there being none. So does a chunk at an
/// update's address that is not the owner's record: whoever stored it, the owner did not
/// publish that update.
pub async fn run<S: RawChunks>(fetch: &Fetcher<S>, mut read: FeedRead, deadline: Instant) -> FeedRead {
    let owner = read.owner();
    loop {
        let step = match read.next() {
            Ok(Need::Done(_)) | Err(_) => break,
            Ok(Need::Update(identifier)) => {
                let update = tokio::time::timeout_at(deadline, fetch.soc(&owner, &identifier, true)).await;
                match update {
                    Ok(Ok(payload)) => read.feed(&payload),
                    Ok(Err(FetchError::NotDelivered | FetchError::Invalid(_))) => read.missing(),
                    Ok(Err(e)) => {
                        tracing::debug!(error = %e, "catalog: the feed could not be read");
                        break;
                    }
                    Err(_) => break,
                }
            }
            Ok(Need::File(reference)) => match fetch.file(&reference, MAX_FILE, deadline).await {
                Ok(file) => read.feed(&file),
                Err(e) => {
                    tracing::debug!(error = %e, "catalog: a file of the newest update could not be read");
                    break;
                }
            },
        };
        if let Err(e) = step {
            // The publisher's fault (an update that names no catalog, a file that is none):
            // the read is over, and the catalog kept stays in use.
            tracing::warn!(error = %format!("{e:#}"), %owner, "catalog: the feed's newest update was refused");
            break;
        }
    }
    read
}

/// Brings `catalogs` up to date at `now` (unix seconds): the feed set, and the feed it says
/// it moved to. Call it when [`Catalogs::due`] says so. Returns whether anything was read at
/// all (a setting without a feed reads nothing).
pub async fn refresh<S: RawChunks>(catalogs: &mut Catalogs, fetch: &Fetcher<S>, now: u64, deadline: Instant) -> bool {
    let Some(read) = catalogs.start(now) else { return false };
    let read = run(fetch, read, deadline).await;
    if let Some(moved) = catalogs.finish(read, now) {
        let moved = run(fetch, moved, deadline).await;
        catalogs.finish(moved, now);
    }
    true
}

/// What [`save`] writes: each feed's newest catalog as its publisher's file, byte for byte.
fn saved_json(catalogs: &Catalogs) -> serde_json::Value {
    let feeds: Vec<_> = catalogs
        .kept()
        .map(|(owner, kept)| {
            serde_json::json!({
                "owner": format!("{owner:#x}"),
                "index": kept.index,
                "at": kept.at,
                "file": hex::encode(kept.file()),
            })
        })
        .collect();
    serde_json::json!({ "version": 1, "feeds": feeds })
}

/// Saves what `catalogs` keeps into `dir` ([`SAVED`]), replacing the file in one step.
pub fn save(dir: &Path, catalogs: &Catalogs) -> std::io::Result<()> {
    let tmp = dir.join(format!("{SAVED}.tmp"));
    std::fs::write(&tmp, serde_json::to_vec(&saved_json(catalogs))?)?;
    std::fs::rename(tmp, dir.join(SAVED))
}

/// What was saved in `dir`, for [`Catalogs::new`]. A file that is missing, damaged or of
/// another version gives nothing, and so does an entry this version cannot read: the feed
/// is then read from the start, which costs a few requests and nothing else, since a
/// catalog is checked by nothing but its own format either way.
pub fn load(dir: &Path) -> Vec<(Address, Kept)> {
    let Ok(bytes) = std::fs::read(dir.join(SAVED)) else { return Vec::new() };
    // Larger than every kept catalog in hex and then some: not a file this module wrote.
    if bytes.len() as u64 > 64 * MAX_FILE {
        return Vec::new();
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return Vec::new() };
    if v["version"] != 1 {
        return Vec::new();
    }
    let feeds = v["feeds"].as_array().map(Vec::as_slice).unwrap_or_default();
    feeds
        .iter()
        .filter_map(|f| {
            let owner: Address = f["owner"].as_str()?.parse().ok()?;
            let file = hex::decode(f["file"].as_str()?).ok()?;
            let kept = Kept::new(f["index"].as_u64()?, file, f["at"].as_u64()).ok()?;
            Some((owner, kept))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::swarmfetch::tests::{rt, soon, Store};
    use myotis_core::nodekey::NodeKey;
    use myotis_swarm_reader::alloy_primitives::{keccak256, B256};
    use myotis_swarm_reader::catalog::{Answer, Source, DEFAULT_FEED, TOPIC};
    use myotis_swarm_reader::{feed, manifest};
    use std::sync::Arc;

    /// 2026-12-28T00:00:00Z.
    const T: u64 = 1_798_416_000;

    fn time(t: u64) -> String {
        // Days since 1970-01-01 to 2026-12-28 is 20,815; the tests stay within that day.
        assert!((T..T + 86_400).contains(&t));
        let s = t - T;
        format!("2026-12-28T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
    }

    /// `catalog.json` made at `updated`, with one lc1 entry of `owner`, perhaps moved.
    fn catalog(updated: u64, owner: Address, moved_to: Option<Address>) -> Vec<u8> {
        let moved = moved_to.map(|o| serde_json::json!({"owner": format!("{o:#x}"), "topic": TOPIC}));
        serde_json::to_vec(&serde_json::json!({
            "schema": 1, "updated": time(updated), "movedTo": moved,
            "datasets": [{"dataset": "lc1", "chain": 1, "owner": format!("{owner:#x}"), "status": "live",
                          "firstPeriod": 1053, "kinds": [16, 17, 19, 20], "paidUntil": "2027-02-07", "batches": []}],
        }))
        .unwrap()
    }

    /// A manifest node: its entry, and forks of (prefix, reference).
    fn node(entry: Option<B256>, forks: &[(&[u8], B256)]) -> Vec<u8> {
        let mut d = vec![0; 32];
        d.extend(&keccak256(manifest::VERSION_02)[..31]);
        d.push(32);
        d.extend(entry.unwrap_or_default());
        let mut bitmap = [0u8; 32];
        for (p, _) in forks {
            bitmap[p[0] as usize / 8] |= 1 << (p[0] % 8);
        }
        d.extend(bitmap);
        for (p, r) in forks {
            d.extend([2, p.len() as u8]);
            let mut prefix = p.to_vec();
            prefix.resize(manifest::PREFIX_MAX, 0);
            d.extend(prefix);
            d.extend(r);
        }
        d
    }

    /// Publishes update `index` of `key`'s feed, made at `updated`, naming `file`; the
    /// feed's owner.
    fn publish(store: &Store, key: &NodeKey, index: u64, updated: u64, file: &[u8]) -> Address {
        let f = store.add_file(file);
        let leaf = store.add_file(&node(Some(f), &[]));
        let root = store.add_file(&node(None, &[(b"catalog.json", leaf)]));
        let identifier = feed::identifier(&keccak256(TOPIC), index);
        store.add_soc(key, &identifier, &feed::encode_update(updated, &root))
    }

    fn key(n: u8) -> NodeKey {
        NodeKey::from_secret_bytes(&[n; 32]).unwrap()
    }

    fn owner_of(key: &NodeKey) -> Address {
        Address::from_slice(&keccak256(key.public_key_bytes())[12..])
    }

    fn answer(read: FeedRead) -> Option<Answer> {
        match read.next() {
            Ok(Need::Done(a)) => Some(a),
            _ => None,
        }
    }

    #[test]
    fn the_newest_update_of_a_feed_is_read_through_checked_reads() {
        let (store, k) = (Arc::new(Store::default()), key(1));
        let owner = owner_of(&k);
        for i in 0..5 {
            publish(&store, &k, i, T + i, &catalog(T + i, owner, None));
        }
        let fetch = Fetcher::new(Arc::clone(&store));
        let read = rt().block_on(run(&fetch, FeedRead::new(owner, None), soon()));
        let Some(Answer::New(kept)) = answer(read) else { panic!("no new catalog") };
        assert_eq!(kept.index, 4);
        assert!(kept.file() == catalog(T + 4, owner, None));
        // Read again from there: nothing newer.
        let read = rt().block_on(run(&fetch, FeedRead::new(owner, Some(4)), soon()));
        assert_eq!(answer(read), Some(Answer::Unchanged));
        // A feed nobody published.
        let read = rt().block_on(run(&fetch, FeedRead::new(owner_of(&key(2)), None), soon()));
        assert_eq!(answer(read), Some(Answer::Absent));
    }

    #[test]
    fn an_update_signed_by_another_key_is_no_update() {
        let (store, k, stranger) = (Arc::new(Store::default()), key(1), key(3));
        let owner = owner_of(&k);
        publish(&store, &k, 0, T, &catalog(T, owner, None));
        // The stranger's update 1, moved to where the owner's update 1 would be.
        let identifier = feed::identifier(&keccak256(TOPIC), 1);
        let forged_root = store.add_file(&node(None, &[]));
        let (_, wire) = crate::swarmfetch::tests::signed_soc(&stranger, &identifier, &feed::encode_update(T + 1, &forged_root));
        let address = myotis_swarm_reader::soc::soc_address(&identifier, &owner);
        store.chunks.lock().unwrap().insert(address.0, wire);
        let read = rt().block_on(run(&Fetcher::new(store), FeedRead::new(owner, None), soon()));
        let Some(Answer::New(kept)) = answer(read) else { panic!("no new catalog") };
        assert_eq!(kept.index, 0, "the forged update 1 was taken");
    }

    #[test]
    fn a_read_that_swarm_does_not_finish_is_not_done_and_changes_nothing() {
        let (store, k) = (Arc::new(Store::default()), key(1));
        let owner = owner_of(&k);
        publish(&store, &k, 0, T, &catalog(T, owner, None));
        // The catalog file of the newest update is withheld.
        let file = myotis_swarm_reader::file::file_reference(&catalog(T, owner, None));
        store.chunks.lock().unwrap().remove(&file.0);
        let fetch = Fetcher::new(Arc::clone(&store));
        let mut catalogs = Catalogs::new(Source::Feed(owner), []);
        assert!(catalogs.current().is_none());
        assert!(rt().block_on(refresh(&mut catalogs, &fetch, T + 10, soon())));
        assert!(catalogs.current().is_none(), "a catalog was taken without its file");
        assert!(!catalogs.due(T + 20, false), "tried again within the hour");
        assert!(catalogs.due(T + 10 + 3600, false), "and again an hour after the try");
        // The node stops mid-read: the same.
        *store.fail.lock().unwrap() = Some(myotis_swarm::SwarmError::Stopped);
        let read = rt().block_on(run(&fetch, FeedRead::new(owner, None), soon()));
        assert_eq!(answer(read), None);
    }

    #[test]
    fn a_refresh_follows_a_move_and_what_it_read_is_kept_across_a_restart() {
        let (store, old, new) = (Arc::new(Store::default()), key(1), key(2));
        let (a, b) = (owner_of(&old), owner_of(&new));
        publish(&store, &old, 0, T, &catalog(T, a, Some(b)));
        publish(&store, &new, 0, T + 1, &catalog(T + 1, b, None));
        let fetch = Fetcher::new(Arc::clone(&store));
        let mut catalogs = Catalogs::new(Source::Feed(a), []);
        assert!(catalogs.due(T + 5, false));
        assert!(rt().block_on(refresh(&mut catalogs, &fetch, T + 5, soon())));
        let current = catalogs.current().expect("a catalog in use");
        assert_eq!(current.feed, Some((b, 0)), "the feed it moved to is in use");
        assert_eq!(current.at, Some(T + 5));
        assert!(!catalogs.due(T + 3601, false), "read again within the day");

        // Saved, and loaded by a new engine: in use at once, with no read.
        let dir = std::env::temp_dir().join(format!("myotis-catalog-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        save(&dir, &catalogs).unwrap();
        let loaded = load(&dir);
        assert!(loaded.iter().any(|(o, k)| *o == a && k.index == 0));
        assert!(loaded.iter().any(|(o, k)| *o == b && k.at == Some(T + 5)));
        assert!(loaded.iter().any(|(o, _)| *o == DEFAULT_FEED), "the shipped default is kept too");
        let restarted = Catalogs::new(Source::Feed(a), loaded);
        assert_eq!(restarted.current().map(|c| c.feed), Some(Some((b, 0))));
        assert!(!restarted.due(T + 3601, false));

        // A damaged file, another version, an entry that is no catalog: nothing, or the rest.
        std::fs::write(dir.join(SAVED), b"{").unwrap();
        assert!(load(&dir).is_empty());
        std::fs::write(dir.join(SAVED), br#"{"version":2,"feeds":[]}"#).unwrap();
        assert!(load(&dir).is_empty());
        let mut v = saved_json(&catalogs);
        v["feeds"][0]["file"] = serde_json::json!(hex::encode(b"not a catalog"));
        std::fs::write(dir.join(SAVED), serde_json::to_vec(&v).unwrap()).unwrap();
        assert_eq!(load(&dir).len(), catalogs.kept().count() - 1);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(load(&dir).is_empty(), "no file: nothing kept");
    }

    #[test]
    fn a_setting_without_a_feed_reads_nothing() {
        let store = Arc::new(Store::default());
        let fetch = Fetcher::new(Arc::clone(&store));
        let mut off = Catalogs::new(Source::Off, []);
        assert!(!rt().block_on(refresh(&mut off, &fetch, T, soon())));
        assert!(store.asked.lock().unwrap().is_empty());
    }
}
