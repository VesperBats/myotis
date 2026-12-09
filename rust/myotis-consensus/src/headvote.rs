//! Sync-committee messages, counted per block root: the early head's evidence.
//!
//! Every slot, each of the 512 members of the current sync committee signs the
//! root of the block it sees as the head and gossips that one signature on its
//! subnet (`sync_committee_{0..3}`, 128 committee positions each). The light
//! client already holds the 512 public keys (the committee it verifies updates
//! with), so it can check each message by itself, seconds before any aggregate
//! of them reaches a block — and count, per block root, the committee
//! positions that vouched for it. [`HeadLevel`] names the two thresholds the
//! early head reports: one valid signature, and half the committee.
//!
//! # Which key: the index problem
//!
//! A message names its signer by VALIDATOR index, and the light client knows
//! only the committee's keys, not the validators' indices (that mapping lives
//! in the beacon state). So the first message of a validator in a period is
//! tried against the distinct keys of its subnet's 128 positions until one
//! verifies; that key is then remembered for the index, and every later
//! message of that validator costs one verification.
//!
//! The remembered key is a CACHE, never a claim, because the signature covers
//! the block root and not the validator index: anyone can resend a member's
//! message under another index. So what is counted is always the positions of
//! the key that VERIFIED, whatever index the message names; a key may be
//! remembered for several indices, an index may remember
//! [`MAX_KEYS_PER_INDEX`] keys, and a remembered key that does not verify
//! falls back to the trial search instead of refusing the message. A
//! relabelled message therefore cannot block the real member or count a
//! position twice. (Nor is it relayed: the caller never forwards these
//! messages, since the index binding is only inferred.)
//!
//! Verifications are bounded per slot in two pools
//! ([`HeadVotes::with_trial_budget`]): one for messages checked against a
//! remembered key (one verification each, so the 512 honest messages of a
//! slot fit whatever else arrives) and one for the search that places a
//! validator. Both refill when the caller's WALL CLOCK moves to a new slot
//! ([`HeadVotes::set_clock`]), never on a message's own slot, so messages
//! labelled with a future slot cannot spend or refill a budget out of turn.
//! A message the budget cannot place is not counted, never guessed. A message
//! that verifies under no key of its subnet is [`Verdict::Invalid`]: an honest
//! forwarder validated it, so the caller may hold it against the peer that
//! sent it.
//!
//! Nothing here is final. A committee position that signs a block root says
//! that member saw it as the head; a reorg can still drop it. The early head
//! is promoted to final only by the ordinary finality updates.

#[allow(unused_imports)]
use alloc::{boxed::Box, collections::{BTreeMap, BTreeSet}, format, string::{String, ToString}, vec, vec::Vec};

use crate::ssz::{self, Root};
use crate::types::{SszError, SyncCommittee, SYNC_COMMITTEE_SIZE};

/// `SYNC_COMMITTEE_SUBNET_COUNT`.
pub const SYNC_COMMITTEE_SUBNET_COUNT: usize = 4;
/// Committee positions per subnet (512 / 4).
pub const SUBCOMMITTEE_SIZE: usize = SYNC_COMMITTEE_SIZE / SYNC_COMMITTEE_SUBNET_COUNT;
/// The half-committee level: 256 of 512 positions.
pub const HALF_COMMITTEE: usize = SYNC_COMMITTEE_SIZE / 2;
/// The two-thirds level: 342 of 512 positions, the least `n` with
/// `3n >= 2 * 512` — the participation the light client's own update rule
/// needs for the optimistic head.
pub const TWO_THIRDS: usize = (2 * SYNC_COMMITTEE_SIZE).div_ceil(3);
/// Default BLS verifications per slot (~1 ms each) in EACH of the two pools:
/// messages checked against a remembered key (the 512 of a slot, with room
/// for a validator on several subnets), and the search placing the rest.
pub const DEFAULT_TRIALS_PER_SLOT: usize = 1024;
/// Keys one validator index may remember (see the module doc).
pub const MAX_KEYS_PER_INDEX: usize = 2;
/// Validator indices remembered at most: a member's real index plus room for
/// relabelled copies, so forged indices cannot grow the map without bound.
const MAX_PLACED: usize = 4 * SYNC_COMMITTEE_SIZE;

/// `SyncCommitteeMessage` — 144 bytes fixed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncCommitteeMessage {
    pub slot: u64,
    pub beacon_block_root: Root,
    pub validator_index: u64,
    pub signature: [u8; 96],
}

impl SyncCommitteeMessage {
    pub const ENCODED_SIZE: usize = 144;

    pub fn decode(data: &[u8]) -> Result<Self, SszError> {
        if data.len() != Self::ENCODED_SIZE {
            return Err(SszError(format!("SyncCommitteeMessage is 144 bytes, got {}", data.len())));
        }
        Ok(Self {
            slot: ssz::read_u64(data, 0).expect("length checked"),
            beacon_block_root: ssz::read_root(data, 8).expect("length checked"),
            validator_index: ssz::read_u64(data, 40).expect("length checked"),
            signature: data[48..144].try_into().expect("length checked"),
        })
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_SIZE] {
        let mut out = [0u8; Self::ENCODED_SIZE];
        out[0..8].copy_from_slice(&self.slot.to_le_bytes());
        out[8..40].copy_from_slice(&self.beacon_block_root);
        out[40..48].copy_from_slice(&self.validator_index.to_le_bytes());
        out[48..].copy_from_slice(&self.signature);
        out
    }
}

/// How strongly the current sync committee vouches for a block root.
/// Ordered: a higher level includes the lower.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HeadLevel {
    /// At least one committee member's signature verified.
    OneSignature,
    /// At least [`HALF_COMMITTEE`] (256) committee positions signed it.
    HalfCommittee,
    /// At least [`TWO_THIRDS`] (342) committee positions signed it: the bar
    /// of the optimistic head, met by the individual messages instead of the
    /// next block's aggregate. A block at this level counts as verified
    /// (owner's decision, 2026-12-09), not final.
    TwoThirds,
}

impl HeadLevel {
    /// The level `positions` signing committee positions reach, if any.
    pub fn of(positions: usize) -> Option<HeadLevel> {
        if positions >= TWO_THIRDS {
            Some(HeadLevel::TwoThirds)
        } else if positions >= HALF_COMMITTEE {
            Some(HeadLevel::HalfCommittee)
        } else if positions >= 1 {
            Some(HeadLevel::OneSignature)
        } else {
            None
        }
    }

    /// The wire name hosts show (`oneSignature`, `halfCommittee`).
    pub fn as_str(&self) -> &'static str {
        match self {
            HeadLevel::OneSignature => "oneSignature",
            HeadLevel::HalfCommittee => "halfCommittee",
            HeadLevel::TwoThirds => "twoThirds",
        }
    }

    /// The inverse of [`Self::as_str`], also accepting the short forms
    /// `one` / `half` a command line takes.
    pub fn parse(s: &str) -> Option<HeadLevel> {
        match s {
            "oneSignature" | "one" | "1" => Some(HeadLevel::OneSignature),
            "halfCommittee" | "half" | "50%" => Some(HeadLevel::HalfCommittee),
            "twoThirds" | "two-thirds" | "2/3" => Some(HeadLevel::TwoThirds),
            _ => None,
        }
    }
}

/// What [`HeadVotes::observe`] made of one message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Verified; `positions` committee positions newly counted for its root.
    Counted { positions: usize },
    /// Verified, but every position of its key was already counted for this
    /// root: nothing changed.
    Duplicate,
    /// No key of its subnet verifies it (the whole subnet was tried).
    Invalid,
    /// Not placed: this slot's trial budget ran out before a key matched. Not
    /// counted; a later message of the same validator tries again.
    Unplaced,
}

/// A 512-bit set of committee positions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Positions([u64; SYNC_COMMITTEE_SIZE / 64]);

impl Positions {
    fn insert(&mut self, i: usize) -> bool {
        let (w, b) = (i / 64, 1u64 << (i % 64));
        let new = self.0[w] & b == 0;
        self.0[w] |= b;
        new
    }
    fn len(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }
}

/// The signatures of one period's committee, counted per `(slot, block root)`.
pub struct HeadVotes {
    period: u64,
    committee: SyncCommittee,
    /// Position → the lowest position holding the same key: a key's identity.
    key_of: Vec<u16>,
    /// Validator index → the keys (as `key_of` identities) its messages
    /// verified under, the latest last: a cache, see the module doc.
    placed: BTreeMap<u64, Vec<u16>>,
    tallies: BTreeMap<(u64, Root), Positions>,
    trials_per_slot: usize,
    /// The wall-clock slot the budgets belong to ([`Self::set_clock`]).
    clock: Option<u64>,
    /// What is left this slot for remembered keys, and for the search.
    known_left: usize,
    search_left: usize,
}

impl HeadVotes {
    /// Counting for `committee`, the sync committee of `period`.
    pub fn new(period: u64, committee: SyncCommittee) -> Self {
        let mut key_of: Vec<u16> = Vec::with_capacity(SYNC_COMMITTEE_SIZE);
        for p in 0..SYNC_COMMITTEE_SIZE {
            let first = (0..p).find(|&q| committee.pubkey(q) == committee.pubkey(p)).unwrap_or(p);
            key_of.push(first as u16);
        }
        Self {
            period,
            committee,
            key_of,
            placed: BTreeMap::new(),
            tallies: BTreeMap::new(),
            trials_per_slot: DEFAULT_TRIALS_PER_SLOT,
            clock: None,
            known_left: DEFAULT_TRIALS_PER_SLOT,
            search_left: DEFAULT_TRIALS_PER_SLOT,
        }
    }

    /// Spend at most `trials` BLS verifications per slot in each pool.
    pub fn with_trial_budget(mut self, trials: usize) -> Self {
        self.trials_per_slot = trials;
        self.known_left = trials;
        self.search_left = trials;
        self
    }

    /// The caller's wall-clock slot: the budgets refill when it moves on.
    pub fn set_clock(&mut self, now: u64) {
        if self.clock.is_none_or(|c| now > c) {
            if self.clock.is_some() {
                self.known_left = self.trials_per_slot;
                self.search_left = self.trials_per_slot;
            }
            self.clock = Some(now);
        }
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    /// Validator indices placed so far (the map's progress).
    pub fn placed_validators(&self) -> usize {
        self.placed.len()
    }

    fn verify(&self, position: usize, signing_root: &Root, signature: &[u8; 96]) -> bool {
        myotis_bls::fast_aggregate_verify(self.committee.pubkey(position), 1, signing_root, signature)
    }

    /// Every committee position holding key `key`.
    fn positions_of(&self, key: u16) -> Vec<u16> {
        (0..SYNC_COMMITTEE_SIZE as u16).filter(|&q| self.key_of[q as usize] == key).collect()
    }

    fn key_in_subnet(&self, key: u16, subnet: usize) -> bool {
        let range = subnet * SUBCOMMITTEE_SIZE..(subnet + 1) * SUBCOMMITTEE_SIZE;
        range.into_iter().any(|q| self.key_of[q] == key)
    }

    /// Remember `key` for `validator`; with the entry full, `key` takes the
    /// place of one that just failed for it (`failed`), else of the oldest.
    fn remember(&mut self, validator: u64, key: u16, failed: &[u16]) {
        if !self.placed.contains_key(&validator) && self.placed.len() >= MAX_PLACED {
            return;
        }
        let keys = self.placed.entry(validator).or_default();
        if keys.contains(&key) {
            return;
        }
        if keys.len() >= MAX_KEYS_PER_INDEX {
            let drop = keys.iter().position(|k| failed.contains(k)).unwrap_or(0);
            keys.remove(drop);
        }
        keys.push(key);
    }

    fn counted(&mut self, key: (u64, Root), k: u16) -> Verdict {
        let positions = self.positions_of(k);
        match self.count(key, &positions) {
            0 => Verdict::Duplicate,
            n => Verdict::Counted { positions: n },
        }
    }

    /// Count `msg`, received on `subnet`, whose signing root under the
    /// sync-committee domain of its slot's fork is `signing_root` (the caller
    /// knows the fork schedule; see `verify::compute_signing_root`). The caller
    /// also checks that the message's slot belongs to this committee's period
    /// (`period(slot + 1)`: the committee that includes it in the next block),
    /// and keeps [`Self::set_clock`] current. Nothing is answered without a
    /// verification: a remembered key is only where the search starts.
    pub fn observe(&mut self, msg: &SyncCommitteeMessage, subnet: u8, signing_root: &Root) -> Verdict {
        let subnet_usize = subnet as usize;
        if subnet_usize >= SYNC_COMMITTEE_SUBNET_COUNT {
            return Verdict::Invalid;
        }
        let key = (msg.slot, msg.beacon_block_root);
        let remembered = self.placed.get(&msg.validator_index).cloned().unwrap_or_default();
        let known: Vec<u16> = remembered.iter().rev().copied().filter(|&k| self.key_in_subnet(k, subnet_usize)).collect();
        for &k in &known {
            if self.known_left == 0 {
                return Verdict::Unplaced;
            }
            self.known_left -= 1;
            if self.verify(k as usize, signing_root, &msg.signature) {
                return self.counted(key, k);
            }
        }

        // Not (or wrongly) remembered: search the subnet's other keys.
        if self.search_left == 0 {
            return Verdict::Unplaced;
        }
        let range = subnet_usize * SUBCOMMITTEE_SIZE..(subnet_usize + 1) * SUBCOMMITTEE_SIZE;
        let mut candidates: Vec<u16> = Vec::new();
        for p in range {
            let k = self.key_of[p];
            if !known.contains(&k) && !candidates.contains(&k) {
                candidates.push(k);
            }
        }
        for k in candidates {
            if self.search_left == 0 {
                return Verdict::Unplaced;
            }
            self.search_left -= 1;
            if self.verify(k as usize, signing_root, &msg.signature) {
                self.remember(msg.validator_index, k, &known);
                return self.counted(key, k);
            }
        }
        Verdict::Invalid
    }

    fn count(&mut self, key: (u64, Root), positions: &[u16]) -> usize {
        let tally = self.tallies.entry(key).or_default();
        positions.iter().filter(|&&p| tally.insert(p as usize)).count()
    }

    /// Committee positions that signed `root` at `slot`.
    pub fn signatures(&self, slot: u64, root: &Root) -> usize {
        self.tallies.get(&(slot, *root)).map_or(0, Positions::len)
    }

    /// The level `root` at `slot` has reached, if any.
    pub fn level(&self, slot: u64, root: &Root) -> Option<HeadLevel> {
        HeadLevel::of(self.signatures(slot, root))
    }

    /// Forget tallies of slots below `min_slot`.
    pub fn prune(&mut self, min_slot: u64) {
        self.tallies.retain(|(slot, _), _| *slot >= min_slot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PUBKEY_SIZE;
    use blst::min_pk::SecretKey;

    const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

    fn sk(i: usize) -> SecretKey {
        let mut ikm = [0u8; 32];
        ikm[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        SecretKey::key_gen(&ikm, &[]).unwrap()
    }

    /// A committee of `n` distinct keys repeated to 512 positions, so key `k`
    /// sits at positions `k, k + n, …` — `n = 512` is the ordinary all-distinct
    /// case, a smaller `n` gives validators several positions.
    fn committee(n: usize) -> (SyncCommittee, Vec<SecretKey>) {
        let keys: Vec<SecretKey> = (0..n).map(sk).collect();
        let mut pubkeys = Vec::with_capacity(SYNC_COMMITTEE_SIZE * PUBKEY_SIZE);
        for i in 0..SYNC_COMMITTEE_SIZE {
            pubkeys.extend_from_slice(&keys[i % n].sk_to_pk().compress());
        }
        (SyncCommittee { pubkeys, aggregate_pubkey: [0u8; PUBKEY_SIZE] }, keys)
    }

    fn msg(slot: u64, root: Root, validator: u64, key: &SecretKey, signing_root: &Root) -> SyncCommitteeMessage {
        SyncCommitteeMessage {
            slot,
            beacon_block_root: root,
            validator_index: validator,
            signature: key.sign(signing_root, DST, &[]).compress(),
        }
    }

    #[test]
    fn the_wire_shape_round_trips() {
        let m = SyncCommitteeMessage { slot: 9, beacon_block_root: [3; 32], validator_index: 77, signature: [5; 96] };
        assert_eq!(SyncCommitteeMessage::decode(&m.encode()).unwrap(), m);
        assert!(SyncCommitteeMessage::decode(&[0u8; 143]).is_err());
        assert!(SyncCommitteeMessage::decode(&[0u8; 145]).is_err());
    }

    #[test]
    fn levels_order_and_thresholds() {
        assert_eq!(HeadLevel::of(0), None);
        assert_eq!(HeadLevel::of(1), Some(HeadLevel::OneSignature));
        assert_eq!(HeadLevel::of(255), Some(HeadLevel::OneSignature));
        assert_eq!(HeadLevel::of(256), Some(HeadLevel::HalfCommittee));
        assert_eq!(HeadLevel::of(341), Some(HeadLevel::HalfCommittee));
        assert_eq!(HeadLevel::of(342), Some(HeadLevel::TwoThirds));
        assert!(HeadLevel::TwoThirds > HeadLevel::HalfCommittee);
        assert!(HeadLevel::HalfCommittee > HeadLevel::OneSignature);
        for l in [HeadLevel::OneSignature, HeadLevel::HalfCommittee, HeadLevel::TwoThirds] {
            assert_eq!(HeadLevel::parse(l.as_str()), Some(l));
        }
        assert_eq!(HeadLevel::parse("half"), Some(HeadLevel::HalfCommittee));
        assert_eq!(HeadLevel::parse("most"), None);
    }

    #[test]
    fn a_member_is_placed_once_then_counted_by_one_verification() {
        let (c, keys) = committee(512);
        let mut votes = HeadVotes::new(0, c);
        let signing_root = [7u8; 32];
        let root = [1u8; 32];
        // Position 130 is in subnet 1 (128..256).
        let m = msg(10, root, 4242, &keys[130], &signing_root);
        assert_eq!(votes.observe(&m, 1, &signing_root), Verdict::Counted { positions: 1 });
        assert_eq!(votes.placed_validators(), 1);
        assert_eq!(votes.level(10, &root), Some(HeadLevel::OneSignature));
        // The same message again: a duplicate, nothing verified.
        assert_eq!(votes.observe(&m, 1, &signing_root), Verdict::Duplicate);
        // Its next slot's message is checked against the placed key only.
        let next_root = [2u8; 32];
        let m2 = msg(11, next_root, 4242, &keys[130], &signing_root);
        assert_eq!(votes.observe(&m2, 1, &signing_root), Verdict::Counted { positions: 1 });
        // On a subnet where it holds no position: refused.
        assert_eq!(votes.observe(&msg(12, next_root, 4242, &keys[130], &signing_root), 0, &signing_root), Verdict::Invalid);
    }

    #[test]
    fn a_forged_signature_is_never_counted() {
        let (c, keys) = committee(512);
        let mut votes = HeadVotes::new(0, c);
        let signing_root = [7u8; 32];
        // Signed over another root than the one checked.
        let m = msg(10, [1; 32], 5, &keys[3], &[8u8; 32]);
        assert_eq!(votes.observe(&m, 0, &signing_root), Verdict::Invalid);
        assert_eq!(votes.signatures(10, &[1; 32]), 0);
        // Not retried in the same slot.
        assert_eq!(votes.observe(&m, 0, &signing_root), Verdict::Invalid);
        // A key from outside the committee.
        let outsider = sk(9999);
        let m = msg(10, [1; 32], 6, &outsider, &signing_root);
        assert_eq!(votes.observe(&m, 0, &signing_root), Verdict::Invalid);
        // A placed validator's signature that verifies under no key.
        let good = msg(10, [1; 32], 7, &keys[4], &signing_root);
        assert_eq!(votes.observe(&good, 0, &signing_root), Verdict::Counted { positions: 1 });
        let bad = msg(11, [1; 32], 7, &keys[4], &[8u8; 32]);
        assert_eq!(votes.observe(&bad, 0, &signing_root), Verdict::Invalid);
        assert_eq!(votes.signatures(11, &[1; 32]), 0);
    }

    #[test]
    fn a_relabelled_message_neither_blocks_the_member_nor_counts_twice() {
        let (c, keys) = committee(512);
        let mut votes = HeadVotes::new(0, c);
        let signing_root = [7u8; 32];
        let root = [1u8; 32];
        // Member 5's real message, resent first under index 99.
        let forged = msg(10, root, 99, &keys[5], &signing_root);
        assert_eq!(votes.observe(&forged, 0, &signing_root), Verdict::Counted { positions: 1 });
        // The real message under index 5 verifies and counts nothing new:
        // the position is the same, and it is not refused.
        let real = msg(10, root, 5, &keys[5], &signing_root);
        assert_eq!(votes.observe(&real, 0, &signing_root), Verdict::Duplicate);
        assert_eq!(votes.signatures(10, &root), 1);
        // Member 6's message resent under member 5's index, then member 5's
        // own message of the next slot: counted under key 5, not refused.
        let swapped = msg(11, root, 5, &keys[6], &signing_root);
        assert_eq!(votes.observe(&swapped, 0, &signing_root), Verdict::Counted { positions: 1 });
        let own = msg(11, [2; 32], 5, &keys[5], &signing_root);
        assert_eq!(votes.observe(&own, 0, &signing_root), Verdict::Counted { positions: 1 });
        assert_eq!(votes.signatures(11, &[2; 32]), 1);
    }

    #[test]
    fn a_relabelled_message_cached_first_does_not_drop_the_members_own_vote() {
        let (c, keys) = committee(512);
        let mut votes = HeadVotes::new(0, c);
        let signing_root = [7u8; 32];
        let root = [1u8; 32];
        // Member 8's message resent under index 7 before 7 has spoken: index 7
        // now remembers key 8.
        assert_eq!(votes.observe(&msg(10, root, 7, &keys[8], &signing_root), 0, &signing_root), Verdict::Counted { positions: 1 });
        // Member 8 itself: already counted.
        assert_eq!(votes.observe(&msg(10, root, 8, &keys[8], &signing_root), 0, &signing_root), Verdict::Duplicate);
        // Member 7's own message for the same root: verified, not answered
        // from the cache, and counted.
        assert_eq!(votes.observe(&msg(10, root, 7, &keys[7], &signing_root), 0, &signing_root), Verdict::Counted { positions: 1 });
        assert_eq!(votes.signatures(10, &root), 2);
        // Two wrong keys pushed onto index 9 are replaced by its own once it
        // verifies: its next message costs one verification.
        let (c, keys) = committee(512);
        let mut votes = HeadVotes::new(0, c).with_trial_budget(200);
        votes.set_clock(20);
        votes.observe(&msg(20, root, 9, &keys[1], &signing_root), 0, &signing_root);
        votes.observe(&msg(20, root, 9, &keys[2], &signing_root), 0, &signing_root);
        assert_eq!(votes.observe(&msg(20, root, 9, &keys[9], &signing_root), 0, &signing_root), Verdict::Counted { positions: 1 });
        votes.set_clock(21);
        assert_eq!(votes.observe(&msg(21, root, 9, &keys[9], &signing_root), 0, &signing_root), Verdict::Counted { positions: 1 });
        assert_eq!(votes.known_left, 199, "found under its first remembered key");
    }

    #[test]
    fn garbage_cannot_spend_the_remembered_keys_pool() {
        let (c, keys) = committee(512);
        let mut votes = HeadVotes::new(0, c).with_trial_budget(130);
        let signing_root = [7u8; 32];
        votes.set_clock(10);
        // Place member 3, then flood the search with a bad signature.
        assert_eq!(votes.observe(&msg(10, [1; 32], 3, &keys[3], &signing_root), 0, &signing_root), Verdict::Counted { positions: 1 });
        let junk = msg(10, [1; 32], 1000, &keys[3], &[9u8; 32]);
        assert_eq!(votes.observe(&junk, 0, &signing_root), Verdict::Unplaced);
        // The search pool is spent; a remembered member still counts.
        assert_eq!(votes.observe(&msg(10, [2; 32], 3, &keys[3], &signing_root), 0, &signing_root), Verdict::Counted { positions: 1 });
    }

    #[test]
    fn a_validator_with_several_positions_counts_them_all() {
        // 128 distinct keys: key k at positions k, k+128, k+256, k+384 — one in
        // every subnet.
        let (c, keys) = committee(128);
        let mut votes = HeadVotes::new(0, c);
        let signing_root = [7u8; 32];
        let root = [1u8; 32];
        let m = msg(10, root, 1, &keys[9], &signing_root);
        assert_eq!(votes.observe(&m, 2, &signing_root), Verdict::Counted { positions: 4 });
        // The same message on another subnet adds nothing.
        assert_eq!(votes.observe(&m, 3, &signing_root), Verdict::Duplicate);
        assert_eq!(votes.signatures(10, &root), 4);
    }

    #[test]
    fn half_the_committee_reaches_the_half_level() {
        let (c, keys) = committee(512);
        let mut votes = HeadVotes::new(0, c).with_trial_budget(usize::MAX);
        let signing_root = [7u8; 32];
        let root = [1u8; 32];
        for p in 0..HALF_COMMITTEE {
            let m = msg(10, root, 1000 + p as u64, &keys[p], &signing_root);
            let v = votes.observe(&m, (p / SUBCOMMITTEE_SIZE) as u8, &signing_root);
            assert_eq!(v, Verdict::Counted { positions: 1 }, "position {p}");
            let expected = if p + 1 >= HALF_COMMITTEE { HeadLevel::HalfCommittee } else { HeadLevel::OneSignature };
            assert_eq!(votes.level(10, &root), Some(expected));
        }
        // Another root of the same slot is counted apart.
        assert_eq!(votes.level(10, &[2; 32]), None);
        votes.prune(11);
        assert_eq!(votes.signatures(10, &root), 0);
        assert_eq!(votes.placed_validators(), HALF_COMMITTEE, "placements outlive the slot");
    }

    #[test]
    fn the_trial_budget_bounds_placement_per_slot() {
        let (c, keys) = committee(512);
        let mut votes = HeadVotes::new(0, c).with_trial_budget(10);
        let signing_root = [7u8; 32];
        votes.set_clock(10);
        // Position 100 needs 101 trials in subnet 0: over a budget of 10.
        let m = msg(10, [1; 32], 1, &keys[100], &signing_root);
        assert_eq!(votes.observe(&m, 0, &signing_root), Verdict::Unplaced);
        // Position 3 would need 4, but this slot's budget is spent.
        let m3 = msg(10, [1; 32], 2, &keys[3], &signing_root);
        assert_eq!(votes.observe(&m3, 0, &signing_root), Verdict::Unplaced);
        // A message labelled with a later slot does not refill it...
        let m3 = msg(11, [1; 32], 2, &keys[3], &signing_root);
        assert_eq!(votes.observe(&m3, 0, &signing_root), Verdict::Unplaced);
        // ...the wall clock's next slot does.
        votes.set_clock(11);
        assert_eq!(votes.observe(&m3, 0, &signing_root), Verdict::Counted { positions: 1 });
        // Going back a slot does not refill it: slot 10 spends the 6 left.
        votes.set_clock(10);
        let m100 = msg(10, [1; 32], 1, &keys[100], &signing_root);
        assert_eq!(votes.observe(&m100, 0, &signing_root), Verdict::Unplaced);
        let m50 = msg(11, [1; 32], 3, &keys[50], &signing_root);
        assert_eq!(votes.observe(&m50, 0, &signing_root), Verdict::Unplaced);
    }
}
