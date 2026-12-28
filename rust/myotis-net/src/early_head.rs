//! The early head: the newest block, vouched for by the sync committee's own
//! gossiped signatures seconds into its slot instead of by the next block's
//! aggregate ~12 s later (docs/how-it-works/early-head.md).
//!
//! A host that runs it (`ChainConfig::early_head`, off by default — it costs a
//! desktop's bandwidth and CPU, not a phone's) subscribes to `beacon_block` and
//! to the four `sync_committee_{subnet}` topics and:
//!
//! 1. decodes each gossiped block and recomputes its root from every byte
//!    (`myotis_consensus::block`), keeping it as a CANDIDATE — the proposer's
//!    signature is not checkable here, so a block alone proves nothing;
//! 2. verifies each sync-committee message against the committee key it
//!    belongs to and counts committee positions per block root
//!    (`myotis_consensus::headvote`);
//! 3. once one signature, then half the committee (256 of 512 positions),
//!    names a candidate's root, publishes that block and its execution payload
//!    header as the early head at that [`HeadLevel`]
//!    ([`ExecAnchor::set_early_head`]).
//!
//! The early head is NEVER final and never replaces the optimistic head the
//! light client derives from updates (the store's ≥2/3 rule is untouched). It
//! is a separate, labelled head: hosts show its level, and `eth_getProof`
//! serves a proof at its state root for its own number or hash, ahead of the
//! optimistic head, only when its level reaches the configured minimum. A block
//! becomes final only through the ordinary finality updates.
//!
//! Gossip hygiene: every message is ignored, never accepted or rejected, so
//! nothing is relayed and no peer loses score over a decoding gap of ours.
//! This node cannot check a block's proposer signature, nor which validator
//! index holds the key that signed a sync-committee message (`headvote`), so
//! relaying either could forward what the network rejects.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use myotis_consensus::block::{decode_signed_block, BodyPreset, HeadBlock};
use myotis_consensus::headvote::{HeadLevel, HeadVotes, SyncCommitteeMessage, Verdict, SYNC_COMMITTEE_SUBNET_COUNT};
use myotis_consensus::spec;
use myotis_consensus::store::LightClientStore;
use myotis_consensus::types::SyncCommittee;
use myotis_consensus::verify::{compute_domain, compute_signing_root};
use libp2p::PeerId;
use tokio::sync::{mpsc, watch};

use crate::el::anchor::ExecAnchor;
use crate::reqresp::{decompress_gossip, GossipMessage, GossipVerdict, ReqRespClient};
use crate::sync::ChainConfig;

/// Slots a candidate block or a tally is kept after its slot.
const KEEP_SLOTS: u64 = 4;
/// Candidate blocks kept per slot: an honest slot has one (two on an
/// equivocation). With [`BLOCK_ATTEMPTS_PER_PEER`] it takes that many
/// distinct peers to fill a slot with junk.
const BLOCKS_PER_SLOT: usize = 16;
/// Blocks one peer may have decoded per slot, failed decodes included: what
/// bounds the hashing a peer can cause, since a block that fails is never
/// stored.
const BLOCK_ATTEMPTS_PER_PEER: u8 = 2;
/// Slots a peer's sync-committee messages are skipped after it forwarded one
/// that verifies under no key of its subnet (an honest forwarder checks the
/// signature first).
const PENALTY_SLOTS: u64 = 2;
/// Connected peers the sync loop keeps dialing toward while the early head
/// runs (`sync::top_up_gossip_peers`).
pub const GOSSIP_TARGET_PEERS: usize = 40;
/// Gossip messages buffered between the swarm and the early-head thread.
pub const GOSSIP_QUEUE: usize = 4096;

/// The early head as hosts read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlyHead {
    pub slot: u64,
    pub block_root: [u8; 32],
    pub level: HeadLevel,
    /// Committee positions (of 512) whose signatures over `block_root` verified.
    pub signatures: usize,
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub timestamp: u64,
    /// Milliseconds into the slot when the block arrived here.
    pub block_ms: u64,
    /// Milliseconds into the slot when `level` was reached here.
    pub level_ms: u64,
}

/// The committees the early head checks signatures against, as the light
/// client holds them: the current period's and, once known, the next's.
#[derive(Clone)]
pub struct Committees {
    pub period: u64,
    pub current: Arc<SyncCommittee>,
    pub next: Option<Arc<SyncCommittee>>,
}

/// How the sync loop hands the early head the light client's committees: the
/// store lives in the sync loop, the counting on the early head's thread.
/// Cheap when nothing changed (compared by period and next-committee
/// presence), so `publish_status` offers on every call.
pub struct EarlyHeadFeed {
    tx: watch::Sender<Option<Committees>>,
    key: Mutex<Option<(u64, bool)>>,
}

impl std::fmt::Debug for EarlyHeadFeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EarlyHeadFeed").field("key", &self.key).finish()
    }
}

impl Default for EarlyHeadFeed {
    fn default() -> Self {
        let (tx, _) = watch::channel(None);
        Self { tx, key: Mutex::new(None) }
    }
}

impl EarlyHeadFeed {
    /// Offer the store's committees; sent on only when they changed.
    pub fn offer(&self, store: &LightClientStore) {
        let Some(current) = store.current_sync_committee() else {
            return;
        };
        let key = (store.current_period(), store.next_sync_committee().is_some());
        let mut held = self.key.lock().unwrap_or_else(|e| e.into_inner());
        if *held == Some(key) {
            return;
        }
        *held = Some(key);
        self.tx.send_replace(Some(Committees {
            period: key.0,
            current: Arc::new(current.clone()),
            next: store.next_sync_committee().cloned().map(Arc::new),
        }));
    }

    fn subscribe(&self) -> watch::Receiver<Option<Committees>> {
        self.tx.subscribe()
    }
}

/// The body preset a chain's blocks are hashed with.
pub fn body_preset(config: &ChainConfig) -> BodyPreset {
    match config.name {
        "gnosis" | "chiado" => BodyPreset::GNOSIS,
        _ => BodyPreset::MAINNET,
    }
}

/// The gossip topics the early head holds at `epoch`: none from Gloas on
/// (its blocks carry a payload bid, not the payload — see the module doc).
pub fn topics_at(config: &ChainConfig, epoch: u64) -> Vec<String> {
    if config.fork_schedule.gloas_epoch().is_some_and(|g| epoch >= g) {
        return Vec::new();
    }
    let digest: String = config.fork_digest_at_epoch(epoch).iter().map(|b| format!("{b:02x}")).collect();
    let mut out = vec![format!("/eth2/{digest}/beacon_block/ssz_snappy")];
    for i in 0..SYNC_COMMITTEE_SUBNET_COUNT {
        out.push(format!("/eth2/{digest}/sync_committee_{i}/ssz_snappy"));
    }
    out
}

/// What a topic carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Block,
    SyncCommittee(u8),
}

fn kind_of(topic: &str) -> Option<Kind> {
    let name = topic.strip_prefix("/eth2/")?.split('/').nth(1)?;
    if name == "beacon_block" {
        return Some(Kind::Block);
    }
    let subnet: u8 = name.strip_prefix("sync_committee_")?.parse().ok()?;
    ((subnet as usize) < SYNC_COMMITTEE_SUBNET_COUNT).then_some(Kind::SyncCommittee(subnet))
}

/// Start the early head for `config` on `client`'s host, whose gossip channel
/// is `rx`. Returns the task that keeps the topics in step with the fork
/// schedule; the counting runs on its own thread (BLS verification is CPU
/// work, ~1 ms a signature) and ends when the host drops the channel.
pub fn spawn(
    config: ChainConfig,
    client: ReqRespClient,
    rx: mpsc::Receiver<GossipMessage>,
    anchor: Arc<ExecAnchor>,
) -> tokio::task::JoinHandle<()> {
    let committees = config.early_head_feed.subscribe();
    let counter = Counter::new(config.clone(), anchor);
    let thread_client = client.clone();
    let spawned = std::thread::Builder::new()
        .name("early-head".into())
        .spawn(move || counter.run(rx, committees, thread_client));
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "early head: could not start its thread — off for this run");
    }
    tokio::spawn(async move {
        let mut held: Vec<String> = Vec::new();
        loop {
            let wanted = topics_at(&config, config.wall_clock_epoch());
            if wanted != held {
                client.set_gossip_topics(wanted.clone()).await;
                held = wanted;
            }
            tokio::time::sleep(Duration::from_secs(config.seconds_per_slot.max(1))).await;
        }
    })
}

/// The counting side: candidate blocks, the committees' tallies, and what was
/// last published.
struct Counter {
    config: ChainConfig,
    preset: BodyPreset,
    anchor: Arc<ExecAnchor>,
    blocks: BTreeMap<[u8; 32], (HeadBlock, u64)>,
    /// One tally per committee period (the current one, and the next one at a
    /// period's last slot).
    votes: BTreeMap<u64, HeadVotes>,
    /// When each `(slot, root)` first reached each level, ms into its slot.
    reached: BTreeMap<(u64, [u8; 32], HeadLevel), u64>,
    /// Blocks each peer had decoded, per slot ([`BLOCK_ATTEMPTS_PER_PEER`]).
    block_attempts: HashMap<(u64, PeerId), u8>,
    /// Peers whose sync-committee messages are skipped, until a slot
    /// ([`PENALTY_SLOTS`]).
    penalized: HashMap<PeerId, u64>,
    /// The wall-clock slot (the config's clock; a fixed one in tests).
    now_slot: Box<dyn Fn() -> u64 + Send>,
}

impl Counter {
    fn new(config: ChainConfig, anchor: Arc<ExecAnchor>) -> Self {
        let preset = body_preset(&config);
        let clock = config.clone();
        Self {
            config,
            preset,
            anchor,
            blocks: BTreeMap::new(),
            votes: BTreeMap::new(),
            reached: BTreeMap::new(),
            block_attempts: HashMap::new(),
            penalized: HashMap::new(),
            now_slot: Box::new(move || clock.current_slot_estimate()),
        }
    }

    fn run(mut self, mut rx: mpsc::Receiver<GossipMessage>, committees: watch::Receiver<Option<Committees>>, client: ReqRespClient) {
        tracing::info!(chain = self.config.name, "early head: listening for blocks and sync-committee messages");
        while let Some(msg) = rx.blocking_recv() {
            let held = committees.borrow().clone();
            let verdict = self.handle(&msg, held.as_ref());
            client.report_gossip(msg.id, msg.source, verdict);
        }
        tracing::debug!("early head: gossip channel closed");
    }

    /// Milliseconds into the slot `slot` starts at, now (saturating at 0).
    fn ms_into(&self, slot: u64) -> u64 {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let start_ms = (self.config.genesis_time + slot * self.config.seconds_per_slot) * 1000;
        now_ms.saturating_sub(start_ms)
    }

    /// Whether `slot` is near enough the wall clock to be the head: the
    /// current slot, or one either side (clock skew, a late block).
    fn slot_is_current(&self, slot: u64) -> bool {
        let now = (self.now_slot)();
        slot >= now.saturating_sub(1) && slot <= now.saturating_add(1)
    }

    fn handle(&mut self, msg: &GossipMessage, committees: Option<&Committees>) -> GossipVerdict {
        let Some(kind) = kind_of(&msg.topic) else {
            return GossipVerdict::Ignore;
        };
        let now = (self.now_slot)();
        if matches!(kind, Kind::SyncCommittee(_)) && self.penalized.get(&msg.source).is_some_and(|&until| now <= until) {
            return GossipVerdict::Ignore;
        }
        let Some(data) = decompress_gossip(&msg.data) else {
            return GossipVerdict::Ignore;
        };
        self.prune();
        match kind {
            Kind::Block => self.on_block(&data, msg.source),
            Kind::SyncCommittee(subnet) => {
                if let Some(c) = committees {
                    if self.on_sync_message(&data, subnet, c) == Some(Verdict::Invalid) {
                        tracing::debug!(peer = %msg.source, "early head: sync-committee message under no key — peer skipped");
                        self.penalized.insert(msg.source, now.saturating_add(PENALTY_SLOTS));
                    }
                }
            }
        }
        // Every message is ignored, counted or not (see the module doc).
        GossipVerdict::Ignore
    }

    fn on_block(&mut self, data: &[u8], source: PeerId) {
        // The slot first, from the SSZ prefix, and the peer's allowance for it,
        // so neither a flood of blocks nor of blocks that fail late costs
        // hashing past a peer's few attempts.
        let Some(slot) = peek_block_slot(data) else {
            return;
        };
        if !self.slot_is_current(slot)
            || self.blocks.values().filter(|(b, _)| b.header.slot == slot).count() >= BLOCKS_PER_SLOT
        {
            return;
        }
        let attempts = self.block_attempts.entry((slot, source)).or_insert(0);
        if *attempts >= BLOCK_ATTEMPTS_PER_PEER {
            return;
        }
        *attempts += 1;
        let block = match decode_signed_block(data, self.preset) {
            Ok(b) => b,
            Err(e) => {
                tracing::debug!(error = %e, "early head: gossiped block did not decode");
                return;
            }
        };
        if block.header.slot != slot {
            return;
        }
        let root = block.root();
        let ms = self.ms_into(slot);
        tracing::debug!(slot, root = %hex(&root), number = block.execution.block_number, ms, "early head: block candidate");
        self.blocks.entry(root).or_insert((block, ms));
        self.publish(slot, root);
    }

    /// The tally's verdict on a sync-committee message; `None` when it was
    /// not counted at all (malformed, off the clock, no committee).
    fn on_sync_message(&mut self, data: &[u8], subnet: u8, committees: &Committees) -> Option<Verdict> {
        let msg = SyncCommitteeMessage::decode(data).ok()?;
        if !self.slot_is_current(msg.slot) {
            return None;
        }
        // The committee that signs at `slot` is the one the next block's
        // aggregate is checked against: the period of `slot + 1`.
        let period = spec::compute_sync_committee_period_with(msg.slot + 1, self.config.slots_per_period());
        let committee = if period == committees.period {
            &committees.current
        } else if period == committees.period + 1 {
            committees.next.as_ref()?
        } else {
            return None;
        };
        let votes = self
            .votes
            .entry(period)
            .or_insert_with(|| HeadVotes::new(period, (**committee).clone()));
        // The signing domain is the fork of the message's own slot.
        let epoch = msg.slot / self.config.slots_per_epoch.max(1);
        let domain = compute_domain(
            &spec::DOMAIN_SYNC_COMMITTEE,
            &self.config.fork_version_at_epoch(epoch),
            &self.config.genesis_validators_root,
        );
        let signing_root = compute_signing_root(&msg.beacon_block_root, &domain);
        votes.set_clock((self.now_slot)());
        let verdict = votes.observe(&msg, subnet, &signing_root);
        if let Verdict::Counted { .. } = verdict {
            self.publish(msg.slot, msg.beacon_block_root);
        }
        Some(verdict)
    }

    /// Publish `(slot, root)` as the early head if its block is here, a level
    /// is reached, and it beats what the anchor holds: a later slot, or the
    /// same block with more signatures, or another block of the same slot
    /// with more.
    fn publish(&mut self, slot: u64, root: [u8; 32]) {
        let Some((block, block_ms)) = self.blocks.get(&root) else {
            return;
        };
        if block.header.slot != slot {
            return;
        }
        let period = spec::compute_sync_committee_period_with(slot + 1, self.config.slots_per_period());
        let Some(votes) = self.votes.get(&period) else {
            return;
        };
        let signatures = votes.signatures(slot, &root);
        let Some(level) = HeadLevel::of(signatures) else {
            return;
        };
        // Compared with what the anchor holds for THIS slot, so a slot whose
        // late messages lift it after a newer slot published still gets its
        // level (the anchor keeps one head per slot).
        let current = self.anchor.early_head_at(slot);
        let better = current.as_ref().is_none_or(|c| signatures > c.signatures);
        if !better {
            return;
        }
        let now_ms = self.ms_into(slot);
        let level_ms = *self.reached.entry((slot, root, level)).or_insert(now_ms);
        let e = &block.execution;
        let head = EarlyHead {
            slot,
            block_root: root,
            level,
            signatures,
            block_number: e.block_number,
            block_hash: e.block_hash,
            state_root: e.state_root,
            receipts_root: e.receipts_root,
            transactions_root: e.transactions_root,
            timestamp: e.timestamp,
            block_ms: *block_ms,
            level_ms,
        };
        let level_changed = current.as_ref().is_none_or(|c| c.block_root != root || c.level != level);
        if level_changed {
            // The measurement line the design asks for: per slot, when the
            // block came and when each level was reached.
            tracing::info!(slot, number = head.block_number, root = %hex(&root), level = level.as_str(),
                signatures, block_ms = head.block_ms, level_ms, "early head");
        }
        self.anchor.set_early_head(head);
    }

    fn prune(&mut self) {
        let floor = (self.now_slot)().saturating_sub(KEEP_SLOTS);
        self.blocks.retain(|_, (b, _)| b.header.slot >= floor);
        self.reached.retain(|(slot, _, _), _| *slot >= floor);
        self.block_attempts.retain(|(slot, _), _| *slot >= floor);
        let now = (self.now_slot)();
        self.penalized.retain(|_, until| *until >= now);
        let period = spec::compute_sync_committee_period_with(floor + 1, self.config.slots_per_period());
        self.votes.retain(|p, _| *p >= period);
        for v in self.votes.values_mut() {
            v.prune(floor);
        }
    }
}

/// A `SignedBeaconBlock`'s slot without decoding it: the 4-byte offset of
/// its message, whose first field is the slot.
fn peek_block_slot(data: &[u8]) -> Option<u64> {
    let offset = u32::from_le_bytes(data.get(0..4)?.try_into().ok()?) as usize;
    let end = offset.checked_add(8)?;
    Some(u64::from_le_bytes(data.get(offset..end)?.try_into().ok()?))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topics_follow_the_digest_and_stop_at_gloas() {
        let c = ChainConfig::mainnet();
        // A fixed epoch, not the wall clock's: mainnet has a Gloas epoch too.
        let gloas = c.fork_schedule.gloas_epoch().unwrap();
        assert!(topics_at(&c, gloas).is_empty());
        let epoch = gloas - 1;
        let t = topics_at(&c, epoch);
        assert_eq!(t.len(), 5);
        let digest: String = c.fork_digest_at_epoch(epoch).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(t[0], format!("/eth2/{digest}/beacon_block/ssz_snappy"));
        assert_eq!(t[4], format!("/eth2/{digest}/sync_committee_3/ssz_snappy"));
        let s = ChainConfig::sepolia();
        assert!(topics_at(&s, s.fork_schedule.gloas_epoch().unwrap()).is_empty());
        assert_eq!(topics_at(&s, s.fork_schedule.gloas_epoch().unwrap() - 1).len(), 5);
    }

    #[test]
    fn topic_kinds() {
        assert_eq!(kind_of("/eth2/aabbccdd/beacon_block/ssz_snappy"), Some(Kind::Block));
        assert_eq!(kind_of("/eth2/aabbccdd/sync_committee_2/ssz_snappy"), Some(Kind::SyncCommittee(2)));
        assert_eq!(kind_of("/eth2/aabbccdd/sync_committee_4/ssz_snappy"), None);
        assert_eq!(kind_of("/eth2/aabbccdd/beacon_attestation_1/ssz_snappy"), None);
        assert_eq!(kind_of("garbage"), None);
    }

    /// The whole path on a real block: a gossiped mainnet block (snappy
    /// block format, as on the wire) becomes a candidate; sync-committee
    /// messages over its root, signed by a synthetic committee under the
    /// mainnet domain, are verified and counted; the early head reaches one
    /// signature, then half the committee, and `eth_getProof` targets its
    /// state root only once two thirds of the committee signed.
    #[test]
    fn a_real_block_becomes_the_early_head_as_signatures_arrive() {
        use blst::min_pk::SecretKey;
        use std::io::Read;

        let framed = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/blocks/mainnet-15831232.ssz_snappy"))
            .unwrap();
        let mut ssz = Vec::new();
        snap::read::FrameDecoder::new(&framed[..]).read_to_end(&mut ssz).unwrap();
        let block = decode_signed_block(&ssz, BodyPreset::MAINNET).unwrap();
        let (slot, root) = (block.header.slot, block.root());
        let wire = snap::raw::Encoder::new().compress_vec(&ssz).unwrap();

        let config = ChainConfig::mainnet();
        let anchor = Arc::new(ExecAnchor::new());
        anchor.set_early_reads(Some(HeadLevel::TwoThirds));
        let mut counter = Counter::new(config.clone(), Arc::clone(&anchor));
        counter.now_slot = Box::new(move || slot);

        let keys: Vec<SecretKey> = (0..512u64)
            .map(|i| {
                let mut ikm = [0u8; 32];
                ikm[..8].copy_from_slice(&(i + 1).to_le_bytes());
                SecretKey::key_gen(&ikm, &[]).unwrap()
            })
            .collect();
        let mut pubkeys = Vec::new();
        for k in &keys {
            pubkeys.extend_from_slice(&k.sk_to_pk().compress());
        }
        let period = spec::compute_sync_committee_period_with(slot + 1, config.slots_per_period());
        let committees = Committees {
            period,
            current: Arc::new(SyncCommittee { pubkeys, aggregate_pubkey: [0u8; 48] }),
            next: None,
        };
        let domain = compute_domain(
            &spec::DOMAIN_SYNC_COMMITTEE,
            &config.fork_version_at_epoch(slot / config.slots_per_epoch),
            &config.genesis_validators_root,
        );
        let signing_root = compute_signing_root(&root, &domain);
        let digest: String = config.fork_digest_at_epoch(slot / 32).iter().map(|b| format!("{b:02x}")).collect();
        let gossip = |topic: String, data: Vec<u8>| GossipMessage {
            topic,
            id: libp2p::gossipsub::MessageId::from(vec![0u8]),
            source: libp2p::PeerId::random(),
            data,
            charge: Default::default(),
        };
        let signed = |p: usize| {
            let m = SyncCommitteeMessage {
                slot,
                beacon_block_root: root,
                validator_index: 10_000 + p as u64,
                signature: keys[p].sign(&signing_root, b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_", &[]).compress(),
            };
            gossip(
                format!("/eth2/{digest}/sync_committee_{}/ssz_snappy", p / 128),
                snap::raw::Encoder::new().compress_vec(&m.encode()).unwrap(),
            )
        };

        // Placing 256 fresh validators in one slot is over the per-slot
        // verification budget (by design); this test is about the levels.
        counter.votes.insert(period, HeadVotes::new(period, (*committees.current).clone()).with_trial_budget(usize::MAX));

        // A signature before its block: counted, nothing published yet.
        assert_eq!(counter.handle(&signed(0), Some(&committees)), GossipVerdict::Ignore);
        assert_eq!(anchor.early_head(), None);
        // The block: ignored on the wire (never relayed), published here at
        // the level its root already has.
        let block_msg = gossip(format!("/eth2/{digest}/beacon_block/ssz_snappy"), wire);
        assert_eq!(counter.handle(&block_msg, Some(&committees)), GossipVerdict::Ignore);
        let head = anchor.early_head().expect("published");
        assert_eq!((head.slot, head.block_root, head.level, head.signatures), (slot, root, HeadLevel::OneSignature, 1));
        assert_eq!(head.block_number, block.execution.block_number);
        assert_eq!(head.state_root, block.execution.state_root);
        // Below the read level: no proof target yet.
        assert_eq!(anchor.early_proof_target(Some(head.block_number), None), None);

        // A forged message (wrong signer for the subnet's keys) is ignored.
        let mut forged = signed(1);
        forged.topic = format!("/eth2/{digest}/sync_committee_3/ssz_snappy");
        assert_eq!(counter.handle(&forged, Some(&committees)), GossipVerdict::Ignore);

        for p in 1..256 {
            assert_eq!(counter.handle(&signed(p), Some(&committees)), GossipVerdict::Ignore, "position {p}");
        }
        let head = anchor.early_head().unwrap();
        assert_eq!((head.level, head.signatures), (HeadLevel::HalfCommittee, 256));
        // Half the committee is status only: proofs need two thirds.
        assert_eq!(anchor.early_proof_target(Some(head.block_number), None), None);
        for p in 256..342 {
            assert_eq!(counter.handle(&signed(p), Some(&committees)), GossipVerdict::Ignore, "position {p}");
        }
        let head = anchor.early_head().unwrap();
        assert_eq!((head.level, head.signatures), (HeadLevel::TwoThirds, 342));
        assert_eq!(
            anchor.early_proof_target(Some(head.block_number), None),
            Some((head.block_number, head.state_root))
        );
        assert_eq!(
            anchor.early_proof_target(None, Some(&head.block_hash)),
            Some((head.block_number, head.state_root))
        );
        assert_eq!(anchor.early_proof_target(Some(head.block_number + 1), None), None);

        // Without committees (the light client not yet bootstrapped) nothing counts.
        assert_eq!(counter.handle(&signed(300), None), GossipVerdict::Ignore);
        // A slot far from the clock is not the head.
        counter.now_slot = Box::new(move || slot + 10);
        assert_eq!(counter.handle(&signed(301), Some(&committees)), GossipVerdict::Ignore);
    }

    #[test]
    fn presets_by_chain() {
        assert_eq!(body_preset(&ChainConfig::gnosis()), BodyPreset::GNOSIS);
        assert_eq!(body_preset(&ChainConfig::chiado()), BodyPreset::GNOSIS);
        assert_eq!(body_preset(&ChainConfig::mainnet()), BodyPreset::MAINNET);
        assert_eq!(body_preset(&ChainConfig::sepolia()), BodyPreset::MAINNET);
    }
}
