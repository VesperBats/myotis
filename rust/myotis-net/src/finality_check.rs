//! Cross-checks on the light client's finality (#968).
//!
//! Every answer rests on sync-committee signatures, and a sync committee is a
//! random set of 512 validators that no rule punishes for signing a wrong
//! header (`docs/how-it-works/verification.md`, *What the sync committee can
//! sign*). None of the checks here is a proof. Together they make a forged
//! history need more than 2/3 of a committee: it also needs every peer this
//! node meets to tell the same story.
//!
//! - **Conflicting finalized headers.** The light-client store remembers every
//!   finalized header it verified ([`LightClientStore::finalized_seen`]). Two
//!   different blocks finalized at one slot, or two checkpoint blocks in one
//!   epoch boundary window, cannot both be finalized on a chain that works.
//!   Either raises the alarm.
//! - **The peer census.** Every libp2p peer sends its finalized epoch and root
//!   in its `Status`. [`FinalityCensus`] keeps the latest one per source
//!   network (one vote per /24 or /48, as the fork watch counts them) and
//!   judges it against the checkpoint this node verified for that epoch.
//!   `Status` is unauthenticated, so a disagreement only WARNS and asks the
//!   long-known peers: letting anonymous peers refuse reads would be a cheap
//!   way to switch the node off.
//! - **The long-known peers** ([`crate::known_peers`]: pinned by peer ID in this
//!   release, or in this device's CL peer cache for at least a week) are asked
//!   for their `Status` when the census disagrees, at most once per
//!   [`ESCALATION_INTERVAL`]. One that names another root for an epoch this
//!   node verified raises the alarm.
//!
//! The alarm refuses every verified read with the permanent `-32602`
//! ([`crate::el::anchor::FINALITY_ALARM_PREFIX`]). It is written to
//! `finality-alarm[-net].txt` beside the sync snapshot, with both headers (or
//! both roots) as evidence, and stands across restarts. Only deleting that
//! file, with the node stopped, clears it (owner's decision on #968,
//! 2026-12-21). Without a data dir it is kept in memory only.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use myotis_consensus::store::{FinalityConflict, FinalityConflictReason, LightClientStore};
use myotis_consensus::types::BeaconBlockHeader;

use crate::el::anchor::FINALITY_ALARM_PREFIX;
use crate::known_peers::{self, KnownPeer};
use crate::reqresp::ReqRespClient;
use crate::status::StatusMessage;

/// The shortest time between two rounds of asking the long-known peers.
pub const ESCALATION_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// How old a peer's census report may be and still count.
pub const CENSUS_MAX_AGE: Duration = Duration::from_secs(60 * 60);

/// The most source networks the census keeps; the oldest report goes first.
const CENSUS_MAX_SOURCES: usize = 1024;

const ALARM_FILE_MAGIC: &str = "myotis finality alarm v1";

/// The checkpoint root this node verified for each epoch it can judge: the
/// epoch a checkpoint block's slot rounds up to (see
/// [`LightClientStore::checkpoint_root_for_epoch`]). The first block wins when
/// two map to one epoch (that is itself a conflict, reported apart).
pub fn checkpoint_epochs(store: &LightClientStore, slots_per_epoch: u64) -> BTreeMap<u64, [u8; 32]> {
    let mut out = BTreeMap::new();
    if slots_per_epoch == 0 {
        return out;
    }
    for seen in store.finalized_seen().values().filter(|s| s.checkpoint) {
        out.entry(seen.header.slot.div_ceil(slots_per_epoch)).or_insert(seen.root);
    }
    out
}

// -------------------------------------------------------------------------
// The census
// -------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Report {
    peer: String,
    epoch: u64,
    root: [u8; 32],
    at: Instant,
}

/// One peer report that names another root for an epoch this node verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contradiction {
    pub source: String,
    pub peer: String,
    pub epoch: u64,
    pub theirs: [u8; 32],
    pub ours: [u8; 32],
}

/// What the census says about this node's finality.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CensusVerdict {
    /// Source networks whose latest report names the root this node verified.
    pub agree: usize,
    /// Source networks whose latest report names another root.
    pub contradict: Vec<Contradiction>,
    /// Recent reports for an epoch this node has no checkpoint for (it lags,
    /// it is ahead, or it skipped that finality update).
    pub unjudged: usize,
}

/// The latest finalized `(epoch, root)` each source network's peers reported
/// in their `Status`, fed by the libp2p host, plus the escalation clock.
/// Shared across config clones, like the fork watch.
#[derive(Debug, Default)]
pub struct FinalityCensus {
    reports: Mutex<HashMap<String, Report>>,
    last_escalation: Mutex<Option<Instant>>,
    /// The last verdict logged, so an unchanged one is not logged at every
    /// status publish.
    last_logged: Mutex<Option<(usize, usize)>>,    /// A long-known peer's contradiction, found by a background round and
    /// raised by the next status publish.
    known_alarm: Mutex<Option<(String, Vec<String>)>>,
    /// The alarm once raised, kept here too: the census is shared by every
    /// clone of the handle's config, so a resumed sync (a new anchor) raises
    /// it again even without a data dir.
    standing: Mutex<Option<String>>,
}

impl FinalityCensus {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a peer's `Status`. A zero epoch or root (a peer at genesis, or
    /// one that sends no finality) is not a report.
    pub fn observe(&self, source: &str, peer: &str, epoch: u64, root: [u8; 32]) {
        self.observe_at(source, peer, epoch, root, Instant::now());
    }

    pub fn observe_at(&self, source: &str, peer: &str, epoch: u64, root: [u8; 32], at: Instant) {
        if epoch == 0 || root == [0u8; 32] {
            return;
        }
        let Ok(mut reports) = self.reports.lock() else { return };
        reports.insert(source.to_string(), Report { peer: peer.to_string(), epoch, root, at });
        if reports.len() > CENSUS_MAX_SOURCES {
            if let Some(oldest) = reports.iter().min_by_key(|(_, r)| r.at).map(|(s, _)| s.clone()) {
                reports.remove(&oldest);
            }
        }
    }

    /// Judge every report no older than `max_age` (at `now`) against `ours`
    /// ([`checkpoint_epochs`]).
    pub fn judge(&self, ours: &BTreeMap<u64, [u8; 32]>, max_age: Duration, now: Instant) -> CensusVerdict {
        let mut verdict = CensusVerdict::default();
        let Ok(reports) = self.reports.lock() else { return verdict };
        for (source, r) in reports.iter() {
            if now.saturating_duration_since(r.at) > max_age {
                continue;
            }
            match ours.get(&r.epoch) {
                Some(root) if *root == r.root => verdict.agree += 1,
                Some(root) => verdict.contradict.push(Contradiction {
                    source: source.clone(),
                    peer: r.peer.clone(),
                    epoch: r.epoch,
                    theirs: r.root,
                    ours: *root,
                }),
                None => verdict.unjudged += 1,
            }
        }
        verdict.contradict.sort_by(|a, b| a.source.cmp(&b.source));
        verdict
    }

    /// True, and the clock restarted, when the long-known peers may be asked
    /// again at `now`.
    pub fn escalation_due(&self, now: Instant) -> bool {
        let Ok(mut last) = self.last_escalation.lock() else { return false };
        match *last {
            Some(t) if now.saturating_duration_since(t) < ESCALATION_INTERVAL => false,
            _ => {
                *last = Some(now);
                true
            }
        }
    }

    /// The alarm raised in this process, if any.
    pub fn standing_alarm(&self) -> Option<String> {
        self.standing.lock().ok()?.clone()
    }

    /// Hand a long-known peer's contradiction to the next status publish.
    pub fn set_known_alarm(&self, alarm: (String, Vec<String>)) {
        if let Ok(mut slot) = self.known_alarm.lock() {
            slot.get_or_insert(alarm);
        }
    }

    /// The contradiction [`Self::set_known_alarm`] left, once.
    pub fn take_known_alarm(&self) -> Option<(String, Vec<String>)> {
        self.known_alarm.lock().ok()?.take()
    }

    /// Whether `verdict`'s counts differ from the last ones logged (and
    /// remember them).
    fn changed(&self, verdict: &CensusVerdict) -> bool {
        let key = (verdict.agree, verdict.contradict.len());
        let Ok(mut last) = self.last_logged.lock() else { return true };
        if *last == Some(key) {
            return false;
        }
        *last = Some(key);
        true
    }
}

// -------------------------------------------------------------------------
// The long-known peers
// -------------------------------------------------------------------------

/// What one long-known peer's `Status` says about this node's finality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnownVerdict {
    Confirms { epoch: u64 },
    Contradicts { epoch: u64, theirs: [u8; 32], ours: [u8; 32] },
    /// This node verified no checkpoint for the epoch the peer is at.
    Unjudged { epoch: u64 },
    NoAnswer { why: String },
}

/// Judge one peer's reported finality against `ours`. Pure, for tests.
pub fn judge_known(ours: &BTreeMap<u64, [u8; 32]>, reported: Result<(u64, [u8; 32]), String>) -> KnownVerdict {
    match reported {
        Ok((epoch, theirs)) => match ours.get(&epoch) {
            Some(root) if *root == theirs => KnownVerdict::Confirms { epoch },
            Some(root) => KnownVerdict::Contradicts { epoch, theirs, ours: *root },
            None => KnownVerdict::Unjudged { epoch },
        },
        Err(why) => KnownVerdict::NoAnswer { why },
    }
}

/// Ask every long-known peer for its `Status` at once.
pub async fn ask_long_known(
    client: &ReqRespClient,
    our_status: &StatusMessage,
    peers: &[KnownPeer],
    ours: &BTreeMap<u64, [u8; 32]>,
) -> Vec<(String, KnownVerdict)> {
    let asks = peers.iter().map(|p| async move {
        let reported = known_peers::peer_finalized(client, our_status, p).await;
        (p.label(), judge_known(ours, reported))
    });
    futures::future::join_all(asks).await
}

/// The alarm's message and evidence for a long-known peer's contradiction, or
/// `None` when no answer contradicts.
pub fn known_contradiction_alarm(verdicts: &[(String, KnownVerdict)]) -> Option<(String, Vec<String>)> {
    let named: Vec<String> = verdicts
        .iter()
        .filter_map(|(label, v)| match v {
            KnownVerdict::Contradicts { epoch, theirs, ours } => Some(format!(
                "{label} names {} for epoch {epoch}, this node verified {}",
                hex(theirs),
                hex(ours)
            )),
            _ => None,
        })
        .collect();
    if named.is_empty() {
        return None;
    }
    let message = format!(
        "{FINALITY_ALARM_PREFIX} a long-known peer names another finalized root than the one this \
         node's light client verified ({}). Verified reads are refused; see \
         docs/how-it-works/verification.md",
        named.join("; ")
    );
    Some((message, named))
}

// -------------------------------------------------------------------------
// Conflicting headers
// -------------------------------------------------------------------------

/// The alarm's message and evidence for two conflicting finalized headers.
pub fn conflict_alarm(c: &FinalityConflict) -> (String, Vec<String>) {
    let why = match c.reason {
        FinalityConflictReason::SameSlot => "two different blocks verified as finalized at the same slot",
        FinalityConflictReason::SameEpoch => {
            "two different checkpoint blocks verified as finalized for the same epoch"
        }
    };
    let message = format!(
        "{FINALITY_ALARM_PREFIX} {why} (slot {} root {}, slot {} root {}): a sync committee signed \
         two histories. Verified reads are refused; see docs/how-it-works/verification.md",
        c.first.slot,
        hex(&c.first.hash_tree_root()),
        c.second.slot,
        hex(&c.second.hash_tree_root()),
    );
    (message, vec![header_line("first", &c.first), header_line("second", &c.second)])
}

fn header_line(label: &str, h: &BeaconBlockHeader) -> String {
    format!(
        "{label} slot={} proposer_index={} parent_root={} state_root={} body_root={} root={}",
        h.slot,
        h.proposer_index,
        hex(&h.parent_root),
        hex(&h.state_root),
        hex(&h.body_root),
        hex(&h.hash_tree_root()),
    )
}

// -------------------------------------------------------------------------
// The alarm file
// -------------------------------------------------------------------------

/// The alarm file beside a sync snapshot: `sync-state[-net].snapshot` →
/// `finality-alarm[-net].txt`. `None` for a snapshot path of another shape.
pub fn alarm_path(snapshot_path: &Path) -> Option<PathBuf> {
    let suffix = snapshot_path.file_stem()?.to_str()?.strip_prefix("sync-state")?.to_string();
    Some(snapshot_path.with_file_name(format!("finality-alarm{suffix}.txt")))
}

/// The alarm kept at `path`, if any. Fails closed: a file that exists but
/// cannot be read, or holds no alarm line, still counts as an alarm.
pub fn load_alarm(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Some(
            text.lines()
                .find_map(|l| l.strip_prefix("alarm ").map(str::to_string))
                .unwrap_or_else(|| format!("{FINALITY_ALARM_PREFIX} {} holds no readable alarm", path.display())),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => Some(format!("{FINALITY_ALARM_PREFIX} {} is unreadable ({e})", path.display())),
    }
}

/// Write the alarm and its evidence to `path`, durably: written whole to a
/// sibling, synced, and renamed over the file.
pub fn save_alarm(path: &Path, message: &str, evidence: &[String]) -> std::io::Result<()> {
    use std::io::Write;
    let mut text = format!("{ALARM_FILE_MAGIC}\nalarm {}\n", message.replace('\n', " "));
    for line in evidence {
        text.push_str(&format!("evidence {}\n", line.replace('\n', " ")));
    }
    text.push_str("# Verified reads stay refused while this file exists. Delete it, with the node\n");
    text.push_str("# stopped, only once you know why it was written (docs/how-it-works/verification.md).\n");
    let tmp = path.with_extension("txt.tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Raise the alarm on `anchor` and keep it at `path` (when there is one).
pub fn raise(
    anchor: &crate::el::anchor::ExecAnchor,
    census: &FinalityCensus,
    path: Option<&Path>,
    message: &str,
    evidence: &[String],
) {
    if anchor.finality_alarm().is_some() {
        return;
    }
    tracing::error!(alarm = %message, evidence = ?evidence, "FINALITY ALARM: verified reads refused");
    anchor.raise_finality_alarm(message);
    if let (Ok(mut standing), Some(alarm)) = (census.standing.lock(), anchor.finality_alarm()) {
        standing.get_or_insert(alarm);
    }
    match path {
        Some(path) => {
            if let Err(e) = save_alarm(path, message, evidence) {
                tracing::error!(path = %path.display(), error = %e,
                    "the finality alarm could not be written: it holds until this process stops");
            }
        }
        None => tracing::warn!("no data dir: the finality alarm is kept in memory only"),
    }
}

/// Log the census verdict when it changed. Returns whether the long-known
/// peers should be asked now (a contradiction, and the interval passed).
pub fn log_census(census: &FinalityCensus, verdict: &CensusVerdict, now: Instant) -> bool {
    if census.changed(verdict) {
        if verdict.contradict.is_empty() {
            tracing::info!(agree = verdict.agree, unjudged = verdict.unjudged,
                "finality census: no peer contradicts the light client's finality");
        } else {
            let named: Vec<String> = verdict
                .contradict
                .iter()
                .map(|c| format!("{} ({}) names {} for epoch {}", c.source, c.peer, hex(&c.theirs), c.epoch))
                .collect();
            tracing::warn!(agree = verdict.agree, contradict = verdict.contradict.len(),
                peers = ?named,
                "finality census: peers name another finalized root than the light client verified \
                 — asking the long-known peers");
        }
    }
    !verdict.contradict.is_empty() && census.escalation_due(now)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 + bytes.len() * 2);
    s.push_str("0x");
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use myotis_consensus::types::{HeaderExecution, LightClientHeader};

    fn header(slot: u64, body: u8) -> LightClientHeader {
        LightClientHeader {
            beacon: BeaconBlockHeader { slot, body_root: [body; 32], ..Default::default() },
            execution: HeaderExecution::BlockHash([0; 32]),
            execution_branch: Vec::new(),
        }
    }

    fn store_with(slots: &[u64]) -> LightClientStore {
        let mut store = LightClientStore::new_mainnet_preset();
        for &s in slots {
            store.update_finalized(&header(s, 1), s);
        }
        store
    }

    #[test]
    fn checkpoint_epochs_round_up() {
        let store = store_with(&[64, 95]);
        let ours = checkpoint_epochs(&store, 32);
        assert_eq!(ours.keys().copied().collect::<Vec<_>>(), vec![2, 3]);
        assert_eq!(ours[&2], header(64, 1).beacon.hash_tree_root());
    }

    #[test]
    fn the_census_counts_one_vote_per_source() {
        let store = store_with(&[64]);
        let ours = checkpoint_epochs(&store, 32);
        let root = ours[&2];
        let census = FinalityCensus::new();
        let now = Instant::now();
        census.observe_at("10.0.0.0/24", "a", 2, root, now);
        census.observe_at("10.0.0.0/24", "b", 2, root, now); // same source: one vote
        census.observe_at("10.0.1.0/24", "c", 2, [9; 32], now);
        census.observe_at("10.0.2.0/24", "d", 7, [9; 32], now); // an epoch we have no checkpoint for
        census.observe_at("10.0.3.0/24", "e", 0, [9; 32], now); // not a report
        let v = census.judge(&ours, CENSUS_MAX_AGE, now);
        assert_eq!(v.agree, 1);
        assert_eq!(v.unjudged, 1);
        assert_eq!(v.contradict.len(), 1);
        assert_eq!(v.contradict[0].peer, "c");
        assert_eq!((v.contradict[0].theirs, v.contradict[0].ours), ([9; 32], root));
    }

    #[test]
    fn old_reports_do_not_count() {
        let ours = checkpoint_epochs(&store_with(&[64]), 32);
        let census = FinalityCensus::new();
        let then = Instant::now();
        census.observe_at("10.0.1.0/24", "c", 2, [9; 32], then);
        let v = census.judge(&ours, Duration::from_secs(60), then + Duration::from_secs(61));
        assert_eq!(v, CensusVerdict::default());
    }

    #[test]
    fn the_census_is_bounded() {
        let census = FinalityCensus::new();
        let now = Instant::now();
        for i in 0..(CENSUS_MAX_SOURCES + 5) {
            census.observe_at(&format!("s{i}"), "p", 1, [1; 32], now + Duration::from_millis(i as u64));
        }
        let reports = census.reports.lock().unwrap();
        assert_eq!(reports.len(), CENSUS_MAX_SOURCES);
        assert!(!reports.contains_key("s0"), "the oldest goes first");
    }

    #[test]
    fn escalation_waits_its_interval() {
        let census = FinalityCensus::new();
        let t = Instant::now();
        assert!(census.escalation_due(t));
        assert!(!census.escalation_due(t + Duration::from_secs(60)));
        assert!(census.escalation_due(t + ESCALATION_INTERVAL));
    }

    #[test]
    fn a_contradiction_asks_the_known_peers_and_agreement_does_not() {
        let ours = checkpoint_epochs(&store_with(&[64]), 32);
        let census = FinalityCensus::new();
        let now = Instant::now();
        census.observe_at("10.0.0.0/24", "a", 2, ours[&2], now);
        assert!(!log_census(&census, &census.judge(&ours, CENSUS_MAX_AGE, now), now));
        census.observe_at("10.0.1.0/24", "b", 2, [9; 32], now);
        let v = census.judge(&ours, CENSUS_MAX_AGE, now);
        assert!(log_census(&census, &v, now));
        assert!(!log_census(&census, &v, now), "once per interval");
    }

    #[test]
    fn known_peers_are_judged_against_the_verified_epoch() {
        let ours = checkpoint_epochs(&store_with(&[64]), 32);
        let root = ours[&2];
        assert_eq!(judge_known(&ours, Ok((2, root))), KnownVerdict::Confirms { epoch: 2 });
        assert_eq!(
            judge_known(&ours, Ok((2, [9; 32]))),
            KnownVerdict::Contradicts { epoch: 2, theirs: [9; 32], ours: root }
        );
        assert_eq!(judge_known(&ours, Ok((3, [9; 32]))), KnownVerdict::Unjudged { epoch: 3 });
        assert!(matches!(judge_known(&ours, Err("timeout".into())), KnownVerdict::NoAnswer { .. }));

        let verdicts = vec![
            ("pinned a".to_string(), KnownVerdict::Confirms { epoch: 2 }),
            ("known b".to_string(), KnownVerdict::Unjudged { epoch: 3 }),
        ];
        assert!(known_contradiction_alarm(&verdicts).is_none());
        let verdicts = vec![(
            "known c".to_string(),
            KnownVerdict::Contradicts { epoch: 2, theirs: [9; 32], ours: root },
        )];
        let (message, evidence) = known_contradiction_alarm(&verdicts).expect("alarm");
        assert!(message.starts_with(FINALITY_ALARM_PREFIX));
        assert_eq!(evidence.len(), 1);
    }

    #[test]
    fn a_conflict_alarm_names_both_headers() {
        let mut store = store_with(&[64]);
        store.update_finalized(&header(64, 2), 64);
        let c = store.any_finality_conflict(32).expect("conflict");
        let (message, evidence) = conflict_alarm(&c);
        assert!(message.starts_with(FINALITY_ALARM_PREFIX));
        assert!(message.contains("same slot"));
        assert_eq!(evidence.len(), 2);
        assert!(evidence[0].starts_with("first slot=64"));
    }

    #[test]
    fn the_alarm_path_sits_beside_the_snapshot() {
        assert_eq!(
            alarm_path(Path::new("/d/sync-state.snapshot")),
            Some(PathBuf::from("/d/finality-alarm.txt"))
        );
        assert_eq!(
            alarm_path(Path::new("/d/sync-state-gnosis.snapshot")),
            Some(PathBuf::from("/d/finality-alarm-gnosis.txt"))
        );
        assert_eq!(alarm_path(Path::new("/d/other.snapshot")), None);
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("myotis-finality-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_alarm_survives_a_restart_and_fails_closed() {
        let path = temp_dir("restart").join("finality-alarm.txt");
        assert_eq!(load_alarm(&path), None);
        let message = format!("{FINALITY_ALARM_PREFIX} test\nwith a newline");
        save_alarm(&path, &message, &["first x".into()]).unwrap();
        assert_eq!(load_alarm(&path).as_deref(), Some(&*message.replace('\n', " ")));
        // A file without an alarm line still refuses.
        std::fs::write(&path, "garbage").unwrap();
        assert!(load_alarm(&path).unwrap().starts_with(FINALITY_ALARM_PREFIX));
    }

    #[test]
    fn raise_refuses_the_anchor_and_writes_the_file() {
        let path = temp_dir("raise").join("finality-alarm.txt");
        let anchor = crate::el::anchor::ExecAnchor::new();
        let census = FinalityCensus::new();
        anchor.update_finalized(64, [1; 32], 100, [2; 32], 1_700_000_000);
        assert!(anchor.is_synced());
        raise(&anchor, &census, Some(&path), &format!("{FINALITY_ALARM_PREFIX} first"), &[]);
        assert!(!anchor.is_synced(), "what the anchor held is dropped");
        anchor.update_finalized(96, [1; 32], 101, [3; 32], 1_700_000_012);
        assert!(!anchor.is_synced(), "and nothing new lands");
        raise(&anchor, &census, Some(&path), &format!("{FINALITY_ALARM_PREFIX} second"), &[]);
        assert_eq!(anchor.finality_alarm().as_deref(), Some(&*format!("{FINALITY_ALARM_PREFIX} first")));
        // Kept in the census too, for a resumed sync's fresh anchor.
        assert_eq!(census.standing_alarm(), anchor.finality_alarm());
        assert!(load_alarm(&path).unwrap().ends_with("first"));
    }
}
