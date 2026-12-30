//! The catalog in the engine (`docs/ideas/swarm-client-plan.md`, part 2): reading a
//! publisher's catalog feed through the checked reads of [`crate::swarmfetch`], and keeping
//! what was read across restarts.
//!
//! The catalog says where the datasets are (which owner, which blocks), and is **never
//! proof of what is there**: every record a dataset's reader takes is checked against data
//! the light client verified, whoever the catalog names (`myotis_swarm_reader::catalog`).
//! A wrong or withheld catalog can hide data, which sends a read to the p2p paths. For
//! the datasets the light client checks it cannot change an answer. For the address
//! history it also chooses whose word counts (the importer's and the head publisher's): it
//! can name an index that leaves entries out, or that adds ones no block can show.
//!
//! The decisions are the reader crate's: which update is the newest ([`FeedRead`]), when
//! to read again and which catalog is in use ([`Catalogs`]). This module does the I/O.

use crate::swarmfetch::{FetchError, Fetcher, RawChunks};
use myotis_swarm_reader::alloy_primitives::{hex, keccak256, Address, B256};
use myotis_swarm_reader::catalog::{Catalogs, FeedRead, Kept, Need, Source, MAX_FILE};
use std::path::Path;
use tokio::time::Instant;

/// The file the kept catalogs are saved in, in the engine's data directory.
pub const SAVED: &str = "swarm-catalogs.json";

/// The most feed updates one read asks for. The newest of a feed with n updates takes about
/// 2·log2(n) lookups from the start and a handful from a known one, so this is a feed of
/// millions of updates; a feed that costs more (its owner signed updates far apart to make
/// every reader search) is not read.
const MAX_LOOKUPS: usize = 48;

/// The pause before an update that was not delivered is asked for a second time: at once,
/// the second ask would go to the same peers in the same order.
const SECOND_ASK: std::time::Duration = std::time::Duration::from_millis(500);

/// The pause before a node that answered "no usable peers yet" is asked again.
const NOT_READY_PAUSE: std::time::Duration = std::time::Duration::from_secs(1);

/// The peers a node needs before a feed is read through it. With one or two, the node can
/// report a chunk that exists as not found; a feed read ends on a miss, so it would then end
/// early.
const MIN_PEERS: u32 = crate::swarmsettings::READY_PEERS;

/// Waits, until `deadline` at most, for a node that can be asked: not in its first seconds
/// without usable peers, and with more than a handful of them. Whether it got there.
pub async fn ready<S: RawChunks>(fetch: &Fetcher<S>, deadline: Instant) -> bool {
    loop {
        if fetch.peers().is_none_or(|peers| peers >= MIN_PEERS) {
            return true;
        }
        let next = Instant::now() + std::time::Duration::from_millis(250);
        if next >= deadline {
            return false;
        }
        tokio::time::sleep_until(next).await;
    }
}

/// One update of the feed: its payload, `None` when it counts as not published, or the
/// error that ends the read.
///
/// An update that is not delivered counts as not published, as the reader crate says: a
/// node that withholds one cannot be told from there being none. So does a chunk at an
/// update's address that is not the owner's record: whoever stored it, the owner did not
/// publish that update. Because one miss decides where the search ends, and a catalog that
/// was read stays in use for a day, a miss counts only after two asks.
///
/// The first ask is like for a chunk that should be there (every peer of the routing
/// table). The node types such a lookup by its last answer alone, so a real miss often ends
/// as a failure ("all peers failed") or a timeout when the last peer asked closed its
/// stream; the second ask, after a pause, is the one for an expected miss, which stops at
/// enough "not found" answers and does not wait for the slowest peer. Its answer decides:
/// delivered, missing, or a failure, which ends the read for now. The caller bounds the
/// whole of it with the read's deadline.
async fn update<S: RawChunks>(fetch: &Fetcher<S>, owner: &Address, identifier: &B256) -> Result<Option<Vec<u8>>, FetchError> {
    loop {
        match fetch.soc(owner, identifier, false).await {
            Ok(payload) => return Ok(Some(payload)),
            // The node has peers and none it can use yet (its first seconds; measured on
            // mainnet: five connections after half a second, and this answer): asked
            // again shortly, for as long as the read's deadline allows. It says nothing
            // about the update.
            Err(FetchError::NotReady(_)) => tokio::time::sleep(NOT_READY_PAUSE).await,
            // No node to ask: a second ask finds none either.
            Err(e @ FetchError::Stopped) => return Err(e),
            Err(_) => break,
        }
    }
    tokio::time::sleep(SECOND_ASK).await;
    match fetch.soc(owner, identifier, true).await {
        Ok(payload) => Ok(Some(payload)),
        Err(FetchError::NotDelivered | FetchError::Invalid(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Runs `read` as far as Swarm answers by `deadline`, and returns it: done, or not, which
/// [`Catalogs::finish`] counts as a read that failed and tries again an hour later. The node
/// should be [`ready`] first: a read through a node without peers ends at its first step.
pub async fn run<S: RawChunks>(fetch: &Fetcher<S>, mut read: FeedRead, deadline: Instant) -> FeedRead {
    let owner = read.owner();
    let mut lookups = 0;
    loop {
        let step = match read.next() {
            Ok(Need::Done(_)) | Err(_) => break,
            Ok(Need::Update(identifier)) => {
                lookups += 1;
                if lookups > MAX_LOOKUPS {
                    tracing::warn!(%owner, "catalog: the feed's newest update was not found within {MAX_LOOKUPS} lookups");
                    break;
                }
                match tokio::time::timeout_at(deadline, update(fetch, &owner, &identifier)).await {
                    Ok(Ok(Some(payload))) => read.feed(&payload),
                    Ok(Ok(None)) => read.missing(),
                    Ok(Err(e)) => {
                        tracing::info!(error = %e, %owner, "catalog: the feed could not be read");
                        break;
                    }
                    Err(_) => {
                        tracing::info!(%owner, "catalog: the feed was not read in time");
                        break;
                    }
                }
            }
            Ok(Need::File(reference)) => match fetch.file(&reference, MAX_FILE, deadline).await {
                Ok(file) => read.feed(&file),
                // The publisher's fault, like a file that is no catalog.
                Err(e @ FetchError::TooLarge { .. }) => {
                    tracing::warn!(error = %e, %owner, "catalog: the feed's newest update was refused");
                    break;
                }
                Err(e) => {
                    tracing::info!(error = %e, %owner, "catalog: a file of the newest update could not be read");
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

/// What a [`refresh`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refreshed {
    /// The setting names no feed: nothing to read.
    NoFeed,
    /// The node was not ready in time: no peer was asked, and the try does not count, so
    /// the feed is due as before.
    NotReached,
    /// The feed was asked. What came of it is in the catalogs: a newer catalog, the same
    /// one read again, or a read that did not finish, which is tried again an hour later.
    Asked,
}

/// Brings `catalogs` up to date at `now` (unix seconds): the feed set, and the feed it says
/// it moved to, each read within `per_read` of its start, after the node is [`ready`]
/// (waited for within the first `per_read`). Call it when [`Catalogs::due`] says so, and
/// [`save`] after [`Refreshed::Asked`]: also a read that found nothing new is remembered
/// (when the feed was last read).
///
/// For `per_read`: a real miss can take the node 30 s when one peer hangs, a miss is asked
/// for twice, and every read ends on one.
pub async fn refresh<S: RawChunks>(catalogs: &mut Catalogs, fetch: &Fetcher<S>, now: u64, per_read: std::time::Duration) -> Refreshed {
    if !matches!(catalogs.source(), Source::Feed(_)) {
        return Refreshed::NoFeed;
    }
    let deadline = Instant::now() + per_read;
    if !ready(fetch, deadline).await {
        return Refreshed::NotReached;
    }
    let Some(read) = catalogs.start(now) else { return Refreshed::NoFeed };
    let read = run(fetch, read, deadline).await;
    if let Some(moved) = catalogs.finish(read, now) {
        let moved = run(fetch, moved, Instant::now() + per_read).await;
        catalogs.finish(moved, now);
    }
    Refreshed::Asked
}

/// What ties a saved entry's fields together: a file that was changed on disk in one of
/// them (damage, an edit) is then not taken. An index that is too high would otherwise
/// keep its feed from ever being read again: the search starts at the index known. Not a
/// protection against whoever can write the data directory, who can write this too.
fn seal(owner: &Address, index: u64, at: Option<u64>, file: &[u8]) -> String {
    let mut sealed = owner.to_vec();
    sealed.extend_from_slice(&index.to_be_bytes());
    sealed.extend_from_slice(&at.unwrap_or(u64::MAX).to_be_bytes());
    sealed.extend_from_slice(file);
    hex::encode(keccak256(sealed))
}

/// What [`save`] writes: each feed's newest catalog as its publisher's file, byte for byte.
fn saved_json<'a>(feeds: impl Iterator<Item = (&'a Address, &'a Kept)>) -> serde_json::Value {
    let feeds: Vec<_> = feeds
        .map(|(owner, kept)| {
            serde_json::json!({
                "owner": format!("{owner:#x}"),
                "index": kept.index,
                "at": kept.at,
                "file": hex::encode(kept.file()),
                "seal": seal(owner, kept.index, kept.at, kept.file()),
            })
        })
        .collect();
    serde_json::json!({ "version": 1, "feeds": feeds })
}

/// The largest file [`load`] reads: every catalog [`Catalogs`] keeps (the default, the feed
/// set, the one it moved to and eight others, each at most [`MAX_FILE`]) in hex, with room.
const MAX_SAVED: u64 = 64 * MAX_FILE;

/// The most feeds a saved file holds: what one engine keeps (eleven) and what another
/// engine in the same directory may keep beside it.
const MAX_SAVED_FEEDS: usize = 32;

/// Saves what `catalogs` keeps into `dir` ([`SAVED`]), with the tree's atomic writer (a
/// temporary file of this call's own, synced, renamed): a reader sees the old file or the
/// new one.
///
/// Never an older update over a newer one (`.claude/agent/data-sources.md`: the engine
/// never goes back behind the newest update it has seen), also with a second engine saving
/// into the same directory: what the file already holds is read first, and of each feed the
/// higher index is written, of the same index the later read. A feed only the file holds
/// stays in it, up to [`MAX_SAVED_FEEDS`], those read longest ago dropped first. Two saves
/// at the same instant can still lose one of them; the next save of the loser puts its
/// feeds back.
pub fn save(dir: &Path, catalogs: &Catalogs) -> std::io::Result<()> {
    let mut feeds: std::collections::BTreeMap<Address, Kept> = load(dir).into_iter().collect();
    for (owner, kept) in catalogs.kept() {
        match feeds.get(owner) {
            Some(old) if (old.index, old.at) >= (kept.index, kept.at) => {}
            _ => {
                feeds.insert(*owner, kept.clone());
            }
        }
    }
    if feeds.len() > MAX_SAVED_FEEDS {
        let ours: std::collections::BTreeSet<Address> = catalogs.kept().map(|(owner, _)| *owner).collect();
        let mut others: Vec<(Option<u64>, Address)> =
            feeds.iter().filter(|(owner, _)| !ours.contains(*owner)).map(|(owner, kept)| (kept.at, *owner)).collect();
        others.sort();
        for (_, owner) in others.into_iter().take(feeds.len() - MAX_SAVED_FEEDS) {
            feeds.remove(&owner);
        }
    }
    let json = saved_json(feeds.iter());
    myotis_net::el::logindex::write_atomic(&dir.join(SAVED), &serde_json::to_vec(&json)?)
}

/// What was saved in `dir`, for [`Catalogs::new`]. A file that is missing, too large,
/// damaged or of another version gives nothing, and so does an entry this version cannot
/// read or whose seal does not fit.
///
/// A saved catalog is taken on the data directory's word, like the engine's other saved
/// state: the seal is a checksum, and the feed owner's signature was checked when the
/// catalog was read, not now. What is lost with an entry is the index known: the feed is
/// read from the start again, which costs some requests, and a node that withholds the
/// later updates can then pass an older one as the newest.
pub fn load(dir: &Path) -> Vec<(Address, Kept)> {
    use std::io::Read;
    let Ok(file) = std::fs::File::open(dir.join(SAVED)) else { return Vec::new() };
    // Never more than the limit into memory, whatever the file is.
    let mut bytes = Vec::new();
    if file.take(MAX_SAVED + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > MAX_SAVED {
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
            let (index, at) = (f["index"].as_u64()?, f["at"].as_u64());
            if f["seal"].as_str()? != seal(&owner, index, at, &file) {
                return None;
            }
            Some((owner, Kept::new(index, file, at).ok()?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::swarmfetch::tests::{rt, soon, Store};
    use myotis_core::nodekey::NodeKey;
    use myotis_swarm_reader::alloy_primitives::B256;
    use std::time::Duration;
    use myotis_swarm_reader::catalog::{Answer, DEFAULT_FEED, TOPIC};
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
        assert_eq!(rt().block_on(refresh(&mut catalogs, &fetch, T + 10, Duration::from_secs(30))), Refreshed::Asked);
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
        assert_eq!(rt().block_on(refresh(&mut catalogs, &fetch, T + 5, Duration::from_secs(30))), Refreshed::Asked);
        let current = catalogs.current().expect("a catalog in use");
        assert_eq!(current.feed, Some((b, 0)), "the feed it moved to is in use");
        assert_eq!(current.at, Some(T + 5));
        assert!(!catalogs.due(T + 3601, false), "read again within the day");

        // Saved, and loaded by a new engine: in use at once, with no read.
        let dir = TempDir::new();
        let dir = dir.0.as_path();
        save(dir, &catalogs).unwrap();
        save(dir, &catalogs).unwrap();
        let left: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, [std::ffi::OsString::from(SAVED)], "a save left its temporary file");
        let loaded = load(dir);
        assert!(loaded.iter().any(|(o, k)| *o == a && k.index == 0));
        assert!(loaded.iter().any(|(o, k)| *o == b && k.at == Some(T + 5)));
        assert!(loaded.iter().any(|(o, _)| *o == DEFAULT_FEED), "the shipped default is kept too");
        let restarted = Catalogs::new(Source::Feed(a), loaded);
        assert_eq!(restarted.current().map(|c| c.feed), Some(Some((b, 0))));
        assert!(!restarted.due(T + 3601, false));

        // A damaged file, another version: nothing.
        std::fs::write(dir.join(SAVED), b"{").unwrap();
        assert!(load(dir).is_empty());
        std::fs::write(dir.join(SAVED), br#"{"version":2,"feeds":[]}"#).unwrap();
        assert!(load(dir).is_empty());
        // One field of one entry changed on disk: that entry is not taken, the rest is.
        let all = catalogs.kept().count();
        for (field, value) in [
            ("index", serde_json::json!(9)),
            ("at", serde_json::json!(T + 6)),
            ("file", serde_json::json!(hex::encode(catalog(T + 2, b, None)))),
            ("file", serde_json::json!(hex::encode(b"not a catalog"))),
            ("seal", serde_json::json!("00")),
        ] {
            let mut v = saved_json(catalogs.kept());
            v["feeds"][0][field] = value;
            std::fs::write(dir.join(SAVED), serde_json::to_vec(&v).unwrap()).unwrap();
            assert_eq!(load(dir).len(), all - 1, "{field} changed");
        }
        // Larger than anything a save writes: not read into memory, nothing taken.
        std::fs::write(dir.join(SAVED), vec![b' '; MAX_SAVED as usize + 1]).unwrap();
        assert!(load(dir).is_empty());
        std::fs::remove_file(dir.join(SAVED)).unwrap();
        assert!(load(dir).is_empty(), "no file: nothing kept");
    }

    /// A directory of this test's own, removed when the test ends, however it ends.
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
            let dir = std::env::temp_dir().join(format!("myotis-catalog-test-{}-{nanos}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn one_missed_lookup_does_not_end_the_search_and_a_feed_too_sparse_is_not_read() {
        /// Withholds each chunk the first time it is asked for.
        #[derive(Default)]
        struct Flaky(Store, std::sync::Mutex<std::collections::HashSet<[u8; 32]>>);
        impl RawChunks for Flaky {
            fn raw(&self, address: [u8; 32], m: bool) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, myotis_swarm::SwarmError>> + Send {
                let first = self.1.lock().unwrap().insert(address);
                let read = self.0.raw(address, m);
                async move {
                    let chunk = read.await?;
                    Ok(if first { None } else { chunk })
                }
            }
        }
        let (flaky, k) = (Arc::new(Flaky::default()), key(1));
        let owner = owner_of(&k);
        for i in 0..9 {
            publish(&flaky.0, &k, i, T + i, &catalog(T + i, owner, None));
        }
        // The files are read once each: only the updates are asked for twice.
        let read = rt().block_on(run(&Fetcher::new(Arc::clone(&flaky)), FeedRead::new(owner, None), soon()));
        assert_eq!(answer(read), None, "a file withheld once fails the read, to be tried again");
        // Every file chunk of the newest update was withheld once by now, some more reads
        // get through them all.
        let mut newest = None;
        for _ in 0..8 {
            let read = rt().block_on(run(&Fetcher::new(Arc::clone(&flaky)), FeedRead::new(owner, None), soon()));
            if let Some(Answer::New(kept)) = answer(read) {
                newest = Some(kept.index);
                break;
            }
        }
        assert_eq!(newest, Some(8), "a missed lookup ended the search early");

        // Updates only at 2^k - 1, far up: more lookups than one read makes.
        let (store, sparse) = (Arc::new(Store::default()), key(4));
        let far = owner_of(&sparse);
        let mut index = 0u64;
        for _ in 0..40 {
            let identifier = feed::identifier(&keccak256(TOPIC), index);
            store.add_soc(&sparse, &identifier, &feed::encode_update(T, &B256::ZERO));
            index = index * 2 + 1;
        }
        let read = rt().block_on(run(&Fetcher::new(Arc::clone(&store)), FeedRead::new(far, None), soon()));
        assert_eq!(answer(read), None);
        assert!(store.asked.lock().unwrap().len() <= 2 * MAX_LOOKUPS);
    }

    #[test]
    fn a_miss_the_node_reports_as_a_failure_is_asked_again_as_an_expected_miss() {
        /// As the node: a chunk it does not find, asked for like one that should be there,
        /// ends as "all peers failed"; asked for as an expected miss, as not found.
        #[derive(Default)]
        struct LikeTheNode(Store);
        impl RawChunks for LikeTheNode {
            fn raw(&self, address: [u8; 32], expect_missing: bool) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, myotis_swarm::SwarmError>> + Send {
                let read = self.0.raw(address, expect_missing);
                async move {
                    match read.await? {
                        None if !expect_missing => Err(myotis_swarm::SwarmError::Failed("all peers failed (last: io: closed)".into())),
                        other => Ok(other),
                    }
                }
            }
        }
        let (node, k) = (Arc::new(LikeTheNode::default()), key(1));
        let owner = owner_of(&k);
        for i in 0..3 {
            publish(&node.0, &k, i, T + i, &catalog(T + i, owner, None));
        }
        let read = rt().block_on(run(&Fetcher::new(node), FeedRead::new(owner, None), soon()));
        let Some(Answer::New(kept)) = answer(read) else { panic!("the read did not finish") };
        assert_eq!(kept.index, 2);
    }

    #[test]
    fn a_node_without_peers_is_waited_for_and_a_try_that_reached_nobody_does_not_count() {
        /// A node with this many peers.
        struct Peers(Store, std::sync::atomic::AtomicU32);
        impl RawChunks for Peers {
            fn raw(&self, address: [u8; 32], m: bool) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, myotis_swarm::SwarmError>> + Send {
                self.0.raw(address, m)
            }
            fn peers(&self) -> Option<u32> {
                Some(self.1.load(std::sync::atomic::Ordering::Relaxed))
            }
        }
        let (node, k) = (Arc::new(Peers(Store::default(), 0.into())), key(1));
        let owner = owner_of(&k);
        publish(&node.0, &k, 0, T, &catalog(T, owner, None));
        let fetch = Fetcher::new(Arc::clone(&node));
        let mut catalogs = Catalogs::new(Source::Feed(owner), []);
        // No peers within the time given: nobody asked, and the feed is still due.
        let short = Duration::from_millis(300);
        assert_eq!(rt().block_on(refresh(&mut catalogs, &fetch, T + 10, short)), Refreshed::NotReached);
        assert!(node.0.asked.lock().unwrap().is_empty());
        assert!(catalogs.due(T + 11, false), "a try that reached no peer held the feed back");
        // Too few peers is the same.
        node.1.store(MIN_PEERS - 1, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(rt().block_on(refresh(&mut catalogs, &fetch, T + 12, short)), Refreshed::NotReached);
        // The peers arrive while the refresh waits.
        let later = Arc::clone(&node);
        let waited = rt().block_on(async {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                later.1.store(MIN_PEERS, std::sync::atomic::Ordering::Relaxed);
            });
            refresh(&mut catalogs, &fetch, T + 13, Duration::from_secs(30)).await
        });
        assert_eq!(waited, Refreshed::Asked);
        assert_eq!(catalogs.current().map(|c| c.feed), Some(Some((owner, 0))));
    }

    #[test]
    fn a_save_never_puts_an_older_update_back() {
        let (store, k) = (Arc::new(Store::default()), key(1));
        let owner = owner_of(&k);
        publish(&store, &k, 0, T, &catalog(T, owner, None));
        let fetch = Fetcher::new(Arc::clone(&store));
        // Engine B read update 0.
        let mut b = Catalogs::new(Source::Feed(owner), []);
        rt().block_on(refresh(&mut b, &fetch, T + 5, Duration::from_secs(30)));
        // Engine A read update 1, later, and saved.
        publish(&store, &k, 1, T + 1, &catalog(T + 1, owner, None));
        let mut a = Catalogs::new(Source::Feed(owner), []);
        rt().block_on(refresh(&mut a, &fetch, T + 9, Duration::from_secs(30)));
        assert_eq!(a.current().unwrap().feed, Some((owner, 1)));
        let dir = TempDir::new();
        let dir = dir.0.as_path();
        save(dir, &a).unwrap();
        // B saves what it holds: the file keeps A's newer update.
        save(dir, &b).unwrap();
        let on_disk = |dir: &Path| load(dir).into_iter().find(|(o, _)| *o == owner).map(|(_, k)| (k.index, k.at));
        assert_eq!(on_disk(dir), Some((1, Some(T + 9))));
        // The same update read again later: the later read is kept.
        rt().block_on(refresh(&mut b, &fetch, T + 5 + 86_400, Duration::from_secs(30)));
        save(dir, &b).unwrap();
        assert_eq!(on_disk(dir), Some((1, Some(T + 5 + 86_400))));
        // A feed only the file holds stays in it.
        let other = Catalogs::new(Source::Off, []);
        save(dir, &other).unwrap();
        assert_eq!(on_disk(dir), Some((1, Some(T + 5 + 86_400))));
    }

    /// Live, on Swarm mainnet: how the read of the default feed ends, and how long it
    /// takes. Nothing is asserted about the answer (the feed may not be published): the
    /// point is what a miss looks like through a real node.
    #[test]
    #[ignore]
    fn the_default_feed_live() {
        let node = Arc::new(myotis_swarm::SwarmNode::start(myotis_swarm::SwarmConfig::mainnet()).expect("the node starts"));
        let fetch = Fetcher::new(Arc::clone(&node));
        let started = std::time::Instant::now();
        let (was_ready, read) = rt().block_on(async {
            let was_ready = ready(&fetch, Instant::now() + Duration::from_secs(60)).await;
            let waited = started.elapsed();
            println!("ready: {was_ready} after {waited:?}, {} peers", node.connected_peers());
            (was_ready, run(&fetch, FeedRead::new(DEFAULT_FEED, None), Instant::now() + Duration::from_secs(180)).await)
        });
        println!("the read ended after {:?}: {:?}", started.elapsed(), read.next().map(|n| match n {
            Need::Done(Answer::New(k)) => format!("update {} read, {} bytes", k.index, k.file().len()),
            other => format!("{other:?}"),
        }));
        assert!(was_ready);
    }

    #[test]
    fn a_setting_without_a_feed_reads_nothing() {
        let store = Arc::new(Store::default());
        let fetch = Fetcher::new(Arc::clone(&store));
        let mut off = Catalogs::new(Source::Off, []);
        assert_eq!(rt().block_on(refresh(&mut off, &fetch, T, Duration::from_secs(30))), Refreshed::NoFeed);
        assert!(store.asked.lock().unwrap().is_empty());
    }
}
