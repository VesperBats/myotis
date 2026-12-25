//! Verifying lc1's objects with Myotis's light-client core (docs/lc1.md,
//! *Verifying*).
//!
//! The follower verifies every object before it writes it, because a record is write-once,
//! and `lc1-check` walks the published records the way the app will. Both hold a
//! [`Verifier`]: a light-client store started from a bootstrap whose block root the caller
//! trusts, carried forward by period and finality updates.

use crate::alloy_primitives::B256;
use anyhow::{Context, Result, bail, ensure};
use myotis_consensus::fork::{ForkSchedule, LcFork};
use myotis_consensus::spec::SYNC_COMMITTEE_SIZE;
use myotis_consensus::store::{FinalityOutcome, LightClientProcessor, LightClientStore};
use myotis_consensus::types::{
    BeaconBlockHeader, HeaderExecution, LightClientBootstrap, LightClientFinalityUpdate,
    LightClientHeader, LightClientUpdate, SszError, SyncAggregate,
};

use super::postage::{ProvenStorage, StorageProof};
use super::record::SummariesProof;
use crate::chain::ChainSpec;

/// The most slots an optimistic update's signature slot may lie after the slot it attests
/// (`lc1.md`, *Optimistic*): one, plus missed slots. The readers' step back is the same
/// (`lc1.mjs`, `OPTIMISTIC_LOOKBACK`), so a head shown is at most about twice that old.
pub const OPTIMISTIC_MAX_LAG: u64 = 8;

/// A finality update that verifies in form but is attested before the epoch it is asked
/// for: the source is behind, or finality is stalling. Not a fault of the source.
#[derive(Debug)]
pub struct NotNewEnough(String);

impl std::fmt::Display for NotNewEnough {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NotNewEnough {}

/// An update attested or signed after the reader's clock: the clock is behind, or the update
/// is forged (its signature slot is not signed). Nothing says which, so it is no proof
/// against the source.
#[derive(Debug)]
pub struct AfterClock {
    /// The attested or the signature slot, whichever was compared.
    pub slot: u64,
    pub now: u64,
}

impl std::fmt::Display for AfterClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "an update of slot {}, after the clock's {}",
            self.slot, self.now
        )
    }
}

impl std::error::Error for AfterClock {}

/// Refuses a slot after the clock's `now` ([`AfterClock`]).
fn not_after(slot: u64, now: u64) -> Result<()> {
    if slot > now {
        return Err(anyhow::Error::new(AfterClock { slot, now }));
    }
    Ok(())
}

/// Myotis's fork schedule for `spec`.
pub fn fork_schedule(spec: &ChainSpec) -> ForkSchedule {
    let schedule = ForkSchedule::new(spec.slots_per_epoch, &spec.forks);
    match spec.gloas_epoch {
        Some(epoch) => schedule.with_gloas_epoch(epoch),
        None => schedule,
    }
}

/// Decodes an object whose wire shape depends on the fork of the slot it is about. The
/// shape is not marked in the bytes, so both are tried; only the one whose header slot is
/// in that shape's forks is taken. (Gloas objects are fixed-size, so a pre-Gloas object
/// never decodes as one.)
fn decode_shaped<T>(
    schedule: &ForkSchedule,
    ssz: &[u8],
    decode: impl Fn(LcFork, &[u8]) -> Result<T, SszError>,
    slot: impl Fn(&T) -> u64,
    what: &str,
) -> Result<T> {
    let mut errors = Vec::new();
    for fork in [LcFork::PreGloas, LcFork::Gloas] {
        match decode(fork, ssz) {
            Ok(v) if schedule.lc_fork_at_slot(slot(&v)) == fork => return Ok(v),
            Ok(v) => errors.push(format!(
                "{fork:?} shape at slot {}, a slot of another fork",
                slot(&v)
            )),
            Err(e) => errors.push(format!("{fork:?}: {}", e.0)),
        }
    }
    bail!(
        "{what} of {} bytes does not decode: {}",
        ssz.len(),
        errors.join("; ")
    )
}

/// The attested slot and the signature slot of a `LightClientUpdate`, decoded in its fork's
/// shape and not verified: for checking a fetched update's period (`lc1-backfill`).
pub fn update_slots(spec: &ChainSpec, ssz: &[u8]) -> Result<(u64, u64)> {
    let u = decode_shaped(
        &fork_schedule(spec),
        ssz,
        LightClientUpdate::decode_for,
        |u| u.attested_header.beacon.slot,
        "a light-client update",
    )?;
    Ok((u.attested_header.beacon.slot, u.signature_slot))
}

/// What the store learned from a finality update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finality {
    pub attested_slot: u64,
    pub signature_slot: u64,
    pub finalized: BeaconBlockHeader,
    pub finalized_root: B256,
    /// The execution block of the finalized header: its number (`None` in the Gloas shape)
    /// and hash. Verified with the update even when it does not move the store (`advanced`
    /// false), so a reader can take the block of an older record from here, not from the
    /// store.
    pub finalized_execution: (Option<u64>, B256),
    /// The update moved the store's finalized or optimistic header forward.
    pub advanced: bool,
}

/// What a verified optimistic update names: the head as the sync committee signed it
/// (docs/explorer-live.md, *Head blocks*). Not finality: a reorg can still replace it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Optimistic {
    pub attested: BeaconBlockHeader,
    pub attested_root: B256,
    pub signature_slot: u64,
    /// The execution block of the attested header: number (`None` in the Gloas shape) and
    /// hash, bound to the beacon header by its branch.
    pub execution: (Option<u64>, B256),
    /// Members of the sync committee that signed, of 512 (at least two thirds).
    pub participants: usize,
}

/// A `LightClientOptimisticUpdate`: the attested header, the sync aggregate and the
/// signature slot. Myotis decodes the other light-client objects; this one is small.
struct OptimisticUpdate {
    attested_header: LightClientHeader,
    sync_aggregate: SyncAggregate,
    signature_slot: u64,
}

impl OptimisticUpdate {
    /// Pre-Gloas: an offset to the header (variable), the aggregate, the slot, the header.
    const FIXED: usize = 4 + SyncAggregate::ENCODED_SIZE + 8;
    /// Gloas: the fixed-size header, the aggregate, the slot.
    const GLOAS_SIZE: usize = LightClientHeader::GLOAS_SIZE + SyncAggregate::ENCODED_SIZE + 8;

    fn decode_for(fork: LcFork, b: &[u8]) -> Result<Self, SszError> {
        let slot = |at: usize| -> Result<u64, SszError> {
            Ok(u64::from_le_bytes(b[at..at + 8].try_into().map_err(
                |_| SszError("optimistic update: truncated".into()),
            )?))
        };
        match fork {
            LcFork::PreGloas => {
                if b.len() < Self::FIXED {
                    return Err(SszError(format!(
                        "optimistic update of {} bytes, at least {} expected",
                        b.len(),
                        Self::FIXED
                    )));
                }
                let offset = u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize;
                if offset != Self::FIXED {
                    return Err(SszError(format!(
                        "optimistic update: header offset {offset}, {} expected",
                        Self::FIXED
                    )));
                }
                Ok(Self {
                    sync_aggregate: SyncAggregate::decode(&b[4..4 + SyncAggregate::ENCODED_SIZE])?,
                    signature_slot: slot(4 + SyncAggregate::ENCODED_SIZE)?,
                    attested_header: LightClientHeader::decode(&b[Self::FIXED..])?,
                })
            }
            LcFork::Gloas => {
                if b.len() != Self::GLOAS_SIZE {
                    return Err(SszError(format!(
                        "Gloas optimistic update of {} bytes, {} expected",
                        b.len(),
                        Self::GLOAS_SIZE
                    )));
                }
                const H: usize = LightClientHeader::GLOAS_SIZE;
                Ok(Self {
                    attested_header: LightClientHeader::decode_gloas(&b[..H])?,
                    sync_aggregate: SyncAggregate::decode(&b[H..H + SyncAggregate::ENCODED_SIZE])?,
                    signature_slot: slot(H + SyncAggregate::ENCODED_SIZE)?,
                })
            }
        }
    }
}

/// The execution block a light-client header names: number (`None` in the Gloas shape) and
/// hash.
fn execution_of(e: &HeaderExecution) -> (Option<u64>, B256) {
    match e {
        HeaderExecution::Payload(p) => (Some(p.block_number), B256::from(p.block_hash)),
        HeaderExecution::BlockHash(h) => (None, B256::from(*h)),
    }
}

/// A light-client store and the chain it follows.
pub struct Verifier {
    spec: ChainSpec,
    schedule: ForkSchedule,
    processor: LightClientProcessor,
}

impl Verifier {
    /// Starts from `bootstrap` (SSZ), which must be the bootstrap of the block `root`.
    ///
    /// The caller trusts `root`, and bounds its age: a verifier walks any number of periods
    /// from it, and the keys of a sync committee long past prove nothing once its members
    /// have withdrawn. The engine's bound is `ws_anchor_stale` (`myotis-net`); a reader that
    /// starts from a release's anchor needs the same. A walk that ends at a block trusted
    /// for itself ([`Verifier::check_committee`]) proves the committee it ends at without
    /// the bound, and nothing it passed on the way.
    pub fn from_bootstrap(spec: &ChainSpec, root: &B256, bootstrap: &[u8]) -> Result<Self> {
        let schedule = fork_schedule(spec);
        let b = decode_bootstrap(&schedule, bootstrap)?;
        let processor = LightClientProcessor::new(
            LightClientStore::new(spec.slots_per_period()),
            schedule.clone(),
            spec.genesis_validators_root.0,
        );
        check_bootstrap(&processor, &b, root)?;
        let mut processor = processor;
        processor
            .store
            .initialize(b.header.clone(), b.current_sync_committee.clone());
        Ok(Verifier {
            spec: spec.clone(),
            schedule,
            processor,
        })
    }

    /// The store, for a state file ([`Verifier::restore`] reads it back).
    pub fn save(&self) -> Vec<u8> {
        let s = self
            .processor
            .store
            .snapshot()
            .expect("a verifier's store is initialized");
        myotis_consensus::snapshot::serialize(&s, &self.spec.genesis_validators_root.0)
    }

    /// A verifier with the store [`Verifier::save`] wrote, for the same chain.
    pub fn restore(spec: &ChainSpec, saved: &[u8]) -> Result<Self> {
        let s = myotis_consensus::snapshot::deserialize(saved, &spec.genesis_validators_root.0)
            .context("not a saved light-client store of this chain")?;
        let schedule = fork_schedule(spec);
        let mut processor = LightClientProcessor::new(
            LightClientStore::new(spec.slots_per_period()),
            schedule.clone(),
            spec.genesis_validators_root.0,
        );
        processor.store.restore(s);
        Ok(Verifier {
            spec: spec.clone(),
            schedule,
            processor,
        })
    }

    pub fn spec(&self) -> &ChainSpec {
        &self.spec
    }

    /// Runs `f` on the store, and puts the store back as it was if `f` fails: a rejected
    /// object leaves no trace, not even a committee rotation done before its check.
    fn atomically<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let saved = self
            .processor
            .store
            .snapshot()
            .expect("a verifier's store is initialized");
        let result = f(self);
        if result.is_err() {
            self.processor.store.restore(saved);
        }
        result
    }

    /// The period of the committee the store holds as current.
    pub fn period(&self) -> u64 {
        self.processor.store.current_period()
    }

    /// Whether the store knows the committee after its current one: the update of its
    /// current period has been applied.
    pub fn knows_next_committee(&self) -> bool {
        self.processor.store.next_sync_committee().is_some()
    }

    pub fn finalized_slot(&self) -> u64 {
        self.processor.store.finalized_slot()
    }

    /// The newest finalized header and its block root.
    pub fn finalized(&self) -> Option<(BeaconBlockHeader, B256)> {
        let h = &self.processor.store.finalized_header()?.beacon;
        Some((h.clone(), B256::from(h.hash_tree_root())))
    }

    /// The execution block of the newest finalized header: its number (`None` in the Gloas
    /// shape, which carries the block hash alone) and its hash. The light client checked
    /// the branch that binds it to the beacon header.
    pub fn finalized_execution(&self) -> Option<(Option<u64>, B256)> {
        Some(execution_of(
            &self.processor.store.finalized_header()?.execution,
        ))
    }

    /// Applies the best update of `period`: the store moves to that period (its committee
    /// being the one the store held as next) and learns the committee after it. An update
    /// attested or signed in another period, or signed after the clock slot `now`, is
    /// refused. The committee it names is proved even when the store knows it already: a
    /// reader that starts at this record needs it. Returns the attested slot.
    pub fn apply_update(&mut self, period: u64, now: u64, ssz: &[u8]) -> Result<u64> {
        self.atomically(|v| v.apply_update_inner(period, now, ssz))
    }

    fn apply_update_inner(&mut self, expected: u64, now: u64, ssz: &[u8]) -> Result<u64> {
        let u = decode_shaped(
            &self.schedule,
            ssz,
            LightClientUpdate::decode_for,
            |u| u.attested_header.beacon.slot,
            "a light-client update",
        )?;
        let attested = u.attested_header.beacon.slot;
        let period = self.spec.period_of(attested);
        ensure!(
            period == expected,
            "the update for period {expected} is attested at slot {attested}, in period {period}"
        );
        ensure!(
            period == self.period() || period == self.period() + 1,
            "an update of period {period}, the store is at {}",
            self.period()
        );
        ensure!(
            period == self.period() || self.processor.store.next_sync_committee().is_some(),
            "an update of period {period} before the update of period {} that names its \
             committee",
            self.period()
        );
        // Committee `period` alone verifies the record: an update signed in the next
        // period needs the committee it names.
        let signed = self.spec.period_of(u.signature_slot);
        ensure!(
            signed == period,
            "the update for period {period} is signed at slot {}, in period {signed}",
            u.signature_slot
        );
        signed_in_time(attested, u.signature_slot, now)?;
        // Rotate to the update's period first, as Myotis's sync loop does between
        // updates; its next committee is then the one after.
        self.processor.store.force_rotate_if_past_period(attested);
        // Myotis checks the branch of the committee an update names only when the store
        // holds none: take the one it holds out, and compare after.
        let mut s = self
            .processor
            .store
            .snapshot()
            .expect("a verifier's store is initialized");
        let known = s.next_sync_committee.take();
        self.processor.store.restore(s);
        ensure!(
            self.processor.process_update(&u),
            "the update of period {period} does not verify"
        );
        let named = self
            .processor
            .store
            .next_sync_committee()
            .with_context(|| {
                format!("the update of period {period} did not name the next committee")
            })?;
        ensure!(
            known.is_none_or(|k| k == *named),
            "the update of period {period} names another next committee than the store's"
        );
        Ok(attested)
    }

    /// Verifies a finality update against the store and applies it if it is newer.
    #[cfg(test)]
    pub fn apply_finality(&mut self, ssz: &[u8]) -> Result<Finality> {
        self.atomically(|v| v.apply_finality_inner(None, u64::MAX, ssz))
    }

    /// The finality record of epoch `e` read at the clock slot `now`: a finality update
    /// attested in epoch `e` or later and signed not after `now`, verified against the store
    /// and applied if it is newer. Any other is refused before it reaches the store. The
    /// attested slot is the one the committee signs: `signature_slot` is not signed, and
    /// can be moved within its period and fork, between the attested slot and `now`, without
    /// the update failing.
    pub fn apply_finality_of(&mut self, e: u64, now: u64, ssz: &[u8]) -> Result<Finality> {
        self.atomically(|v| v.apply_finality_inner(Some(e), now, ssz))
    }

    fn apply_finality_inner(
        &mut self,
        epoch: Option<u64>,
        now: u64,
        ssz: &[u8],
    ) -> Result<Finality> {
        let u = decode_finality(&self.schedule, ssz)?;
        let attested = u.attested_header.beacon.slot;
        if let Some(e) = epoch {
            self.finality_window(e, now, attested)?;
        }
        // The store orders updates by it, so one moved ahead holds back the genuine ones
        // before it: with this, until the clock's `now` at most.
        signed_in_time(attested, u.signature_slot, now)?;
        // The outcomes that mean "verified" are named: one a later Myotis adds has to be
        // looked at here before its update's fields count as verified.
        let advanced = match self.processor.apply_finality_update(&u) {
            FinalityOutcome::Advanced => true,
            FinalityOutcome::Stale => false,
            FinalityOutcome::Rejected => bail!(
                "the finality update signed at slot {} does not verify",
                u.signature_slot
            ),
        };
        let finalized = u.finalized_header.beacon.clone();
        Ok(Finality {
            attested_slot: u.attested_header.beacon.slot,
            signature_slot: u.signature_slot,
            finalized_root: B256::from(finalized.hash_tree_root()),
            finalized,
            finalized_execution: execution_of(&u.finalized_header.execution),
            advanced,
        })
    }

    /// Checks a summaries record of `period`, read at the clock slot `now`: its finality
    /// update is signed not after `now` and verifies, finalizes a header in `period`, and
    /// the list with its branch reaches that header's state root with one entry for each
    /// period since Capella. Returns the finality update inside: its finalized header's
    /// root is the block the period's bootstrap record is for.
    pub fn check_summaries(
        &mut self,
        period: u64,
        now: u64,
        proof: &SummariesProof,
    ) -> Result<Finality> {
        self.atomically(|v| v.check_summaries_inner(period, now, proof))
    }

    fn check_summaries_inner(
        &mut self,
        period: u64,
        now: u64,
        proof: &SummariesProof,
    ) -> Result<Finality> {
        let f = self.apply_finality_inner(None, now, &proof.finality_update)?;
        ensure!(
            !self.spec.is_gloas(f.finalized.slot),
            "the summaries of a Gloas state (slot {}) are not specified yet",
            f.finalized.slot
        );
        ensure!(
            self.spec.period_of(f.finalized.slot) == period,
            "the summaries of period {period} prove the state at slot {}, in period {}",
            f.finalized.slot,
            self.spec.period_of(f.finalized.slot)
        );
        proof.check_count(period, self.spec.capella_period())?;
        ensure!(
            proof.state_root() == B256::from(f.finalized.state_root),
            "the historical summaries do not reach the state root of slot {}",
            f.finalized.slot
        );
        Ok(f)
    }

    /// Checks the postage record `postage:<epoch>` read at the clock slot `now`
    /// (docs/lc1-postage.md): its finality update is attested in `epoch` (the first of its
    /// interval) or later and signed not after `now`, verifies against the store (and is
    /// applied if newer), and its trie proofs reach the state root of the execution block
    /// that the finalized header names. An update attested before the interval is
    /// [`NotNewEnough`].
    pub fn check_postage(
        &mut self,
        epoch: u64,
        now: u64,
        proof: &StorageProof,
    ) -> Result<(Finality, ProvenStorage)> {
        self.atomically(|v| {
            let f = v.apply_finality_inner(Some(epoch), now, &proof.finality_update)?;
            let storage = proof.check(f.finalized_execution.1)?;
            if let Some(n) = f.finalized_execution.0 {
                ensure!(
                    n == storage.block_number,
                    "the finalized header names block {n}, the execution header is {}",
                    storage.block_number
                );
            }
            Ok((f, storage))
        })
    }

    /// Whether the light client holds the committee that signs in slot `s` (its period's
    /// current or next one): an optimistic update of `s` it cannot check otherwise.
    pub fn knows_committee_of(&self, s: u64) -> bool {
        let store = &self.processor.store;
        let period = self.spec.period_of(s);
        (period == store.current_period() && store.current_sync_committee().is_some())
            || (period == store.current_period() + 1 && store.next_sync_committee().is_some())
    }

    /// Whether a finality update attested at `attested` may be the record of epoch `e` at
    /// the clock slot `now`: attested in `e` or later ([`NotNewEnough`] if not), and not
    /// after `now` ([`AfterClock`]). [`Verifier::apply_finality_of`] checks this first.
    pub fn finality_window(&self, e: u64, now: u64, attested: u64) -> Result<()> {
        if self.spec.epoch_of(attested) < e {
            return Err(anyhow::Error::new(NotNewEnough(format!(
                "the finality update is attested at slot {attested}, before epoch {e}"
            ))));
        }
        not_after(attested, now)
    }

    /// The attested and the signature slot a finality update names, unverified: for a
    /// publisher to know whether to wait for a newer one before
    /// [`Verifier::apply_finality_of`] checks it.
    pub fn finality_slots(&self, ssz: &[u8]) -> Result<(u64, u64)> {
        let u = decode_finality(&self.schedule, ssz)?;
        Ok((u.attested_header.beacon.slot, u.signature_slot))
    }

    /// The signature slot an optimistic update names, unverified: for a publisher to know
    /// which record it is before [`Verifier::check_optimistic`] checks it.
    pub fn optimistic_signature_slot(&self, ssz: &[u8]) -> Result<u64> {
        Ok(decode_shaped(
            &self.schedule,
            ssz,
            OptimisticUpdate::decode_for,
            |u| u.attested_header.beacon.slot,
            "an optimistic update",
        )?
        .signature_slot)
    }

    /// Checks the optimistic record of signature slot `s`, read at the clock slot `now`:
    /// an optimistic update signed at `s` (not after `now`) by at least two thirds of the
    /// committee the store holds for that slot's period, over an attested header from
    /// before `s` whose execution branch verifies. The store is not changed: the head is
    /// shown, never trusted for anything after it.
    pub fn check_optimistic(&self, s: u64, now: u64, ssz: &[u8]) -> Result<Optimistic> {
        let u = decode_shaped(
            &self.schedule,
            ssz,
            OptimisticUpdate::decode_for,
            |u| u.attested_header.beacon.slot,
            "an optimistic update",
        )?;
        ensure!(
            u.signature_slot == s,
            "the optimistic record of slot {s} holds an update signed at slot {}",
            u.signature_slot
        );
        not_after(s, now)?;
        let attested = u.attested_header.beacon.clone();
        // `signature_slot` is not signed: an old update relabelled with a newer slot would
        // pass the signature check. An honest update attests the block before `s`, more
        // than one slot back only over missed slots; bounded as the readers' step back.
        ensure!(
            attested.slot < s && s - attested.slot <= OPTIMISTIC_MAX_LAG,
            "an optimistic update signed at slot {s} attests slot {} (at most \
             {OPTIMISTIC_MAX_LAG} slots before it)",
            attested.slot
        );
        // Checked here too, not only by the dependency's signature check: a head block
        // rests on it (`lc1.md`).
        let participants = u.sync_aggregate.count_participants();
        ensure!(
            participants * 3 >= SYNC_COMMITTEE_SIZE * 2,
            "an optimistic update signed by {participants} of {SYNC_COMMITTEE_SIZE}, fewer \
             than two thirds"
        );
        let store = &self.processor.store;
        let period = self.spec.period_of(s);
        let committee = if period == store.current_period() {
            store.current_sync_committee()
        } else if period == store.current_period() + 1 {
            store.next_sync_committee()
        } else {
            None
        }
        .with_context(|| {
            format!(
                "an optimistic update signed in period {period}; the light client is at {}",
                store.current_period()
            )
        })?;
        ensure!(
            self.processor.verify_header(&u.attested_header),
            "the attested header of slot {} does not verify (execution branch)",
            attested.slot
        );
        let version = self.schedule.version_for_signature_slot(s);
        ensure!(
            myotis_consensus::verify::verify_sync_aggregate(
                &u.sync_aggregate,
                committee,
                &attested,
                &version,
                &self.spec.genesis_validators_root.0,
            ),
            "the optimistic update signed at slot {s} does not verify (a wrong signature)"
        );
        Ok(Optimistic {
            attested_root: B256::from(attested.hash_tree_root()),
            attested,
            signature_slot: s,
            execution: execution_of(&u.attested_header.execution),
            participants,
        })
    }

    /// Checks a bootstrap of the block `root` without changing the store.
    pub fn check_bootstrap(&self, root: &B256, ssz: &[u8]) -> Result<u64> {
        let b = decode_bootstrap(&self.schedule, ssz)?;
        check_bootstrap(&self.processor, &b, root)?;
        Ok(b.header.beacon.slot)
    }

    /// Checks that the bootstrap of the trusted block `root` holds the committee this store
    /// reached for the bootstrap's period: its current one, or the next one it learned from
    /// the update of the period before (`lc1-backfill`, docs/lc1.md, *Backfill before the
    /// anchor*). A chain of updates that ends in another committee, or that does not reach
    /// the period, is refused. Returns the period. The store is not changed.
    ///
    /// This proves the committee, not the walk: what the store and the updates on the way
    /// said, the finalized header included, is only as good as the keys of the oldest
    /// committee passed. To read on from the trusted block, start a new verifier from its
    /// bootstrap.
    pub fn check_committee(&self, root: &B256, ssz: &[u8]) -> Result<u64> {
        let b = decode_bootstrap(&self.schedule, ssz)?;
        check_bootstrap(&self.processor, &b, root)?;
        let period = self.spec.period_of(b.header.beacon.slot);
        let store = &self.processor.store;
        let derived = if period == self.period() {
            store.current_sync_committee()
        } else if period == self.period() + 1 {
            store.next_sync_committee()
        } else {
            None
        };
        let derived = derived.with_context(|| {
            format!(
                "the store (period {}) does not know the committee of period {period}",
                self.period()
            )
        })?;
        ensure!(
            *derived == b.current_sync_committee,
            "the committee of period {period} the updates lead to is not the one of the \
             trusted block {root}"
        );
        Ok(period)
    }

    /// A bootstrap record of `period` without a summaries record (docs/lc1-postage.md):
    /// the bootstrap is consistent (its committee branch reaches its own header's state
    /// root) and its header is in `period`. Its block is not proven by the store: it is an
    /// anchor candidate, which a release compares with a beacon node it trusts. Returns the
    /// header's root and slot.
    pub fn bootstrap_of(&self, period: u64, ssz: &[u8]) -> Result<(B256, u64)> {
        let b = decode_bootstrap(&self.schedule, ssz)?;
        let root = B256::from(b.header.beacon.hash_tree_root());
        check_bootstrap(&self.processor, &b, &root)?;
        let slot = b.header.beacon.slot;
        ensure!(
            self.spec.period_of(slot) == period,
            "the bootstrap of period {period} is of slot {slot}, in period {}",
            self.spec.period_of(slot)
        );
        Ok((root, slot))
    }
}

/// Refuses a signature slot that no honest update has: at or before the slot it attests, or
/// after the clock's `now` ([`AfterClock`]). It is not signed, so nothing else bounds it.
fn signed_in_time(attested: u64, signature: u64, now: u64) -> Result<()> {
    ensure!(
        attested < signature,
        "an update signed at slot {signature} attests slot {attested}, not an earlier one"
    );
    not_after(signature, now)
}

fn decode_bootstrap(schedule: &ForkSchedule, ssz: &[u8]) -> Result<LightClientBootstrap> {
    decode_shaped(
        schedule,
        ssz,
        LightClientBootstrap::decode_for,
        |b| b.header.beacon.slot,
        "a bootstrap",
    )
}

fn decode_finality(schedule: &ForkSchedule, ssz: &[u8]) -> Result<LightClientFinalityUpdate> {
    decode_shaped(
        schedule,
        ssz,
        LightClientFinalityUpdate::decode_for,
        |u| u.attested_header.beacon.slot,
        "a finality update",
    )
}

fn check_bootstrap(
    processor: &LightClientProcessor,
    b: &LightClientBootstrap,
    root: &B256,
) -> Result<()> {
    let actual = B256::from(b.header.beacon.hash_tree_root());
    ensure!(
        actual == *root,
        "the bootstrap is for block {actual}, not {root}"
    );
    if let Err(e) = processor.verify_bootstrap(b) {
        bail!("the bootstrap of {root} does not verify: {e:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lc1::split_updates;

    fn testdata(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/testdata/lc1/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    /// A clock slot after every fixture.
    const NOW: u64 = 15_900_000;

    fn mainnet() -> ChainSpec {
        ChainSpec::known(1).unwrap()
    }

    fn finality(ssz: &[u8]) -> LightClientFinalityUpdate {
        decode_finality(&fork_schedule(&mainnet()), ssz).unwrap()
    }

    const ROOT_1925: &str = "0x3a7148994e64106d40403b4639a49f6a8f1da5cec1b26051ec38459c73666839";

    fn start() -> Verifier {
        let root: B256 = ROOT_1925.parse().unwrap();
        Verifier::from_bootstrap(
            &mainnet(),
            &root,
            &testdata("bootstrap-mainnet-0x3a714899.ssz"),
        )
        .unwrap()
    }

    /// Mainnet, 2026-12-05: a bootstrap of the finalized block 0x8fca0358… (period 1929)
    /// and an optimistic update signed at slot 15,805,532 for block 26,565,361.
    #[test]
    fn checks_an_optimistic_update() {
        let root: B256 = "0x8fca0358556a29306b47583d45af54a87f230875c810282a7586a8ba676ccd3d"
            .parse()
            .unwrap();
        let v = Verifier::from_bootstrap(
            &mainnet(),
            &root,
            &testdata("bootstrap-mainnet-0x8fca0358.ssz"),
        )
        .unwrap();
        let ssz = testdata("optimistic-mainnet-15805532.ssz");
        let o = v.check_optimistic(15_805_532, 15_805_540, &ssz).unwrap();
        assert_eq!(o.attested.slot, 15_805_531);
        assert_eq!(o.execution.0, Some(26_565_361));
        assert!(o.participants * 3 >= 512 * 2);
        // Another slot's record, a clock before the signature, and a changed byte.
        assert!(v.check_optimistic(15_805_533, 15_805_540, &ssz).is_err());
        let e = v
            .check_optimistic(15_805_532, 15_805_531, &ssz)
            .unwrap_err();
        assert!(e.is::<AfterClock>(), "{e:#}");
        let mut bad = ssz.clone();
        bad[100] ^= 1;
        assert!(v.check_optimistic(15_805_532, 15_805_540, &bad).is_err());
        // Pre-Gloas layout: the header's offset (4), the sync aggregate (bits 4..68, then
        // the signature), signature_slot 164..172, the header from 172; its execution
        // payload header from 172 + 244, whose block hash is at 472.
        let err =
            |b: &[u8], s: u64| format!("{:#}", v.check_optimistic(s, 15_805_600, b).unwrap_err());
        // An old update relabelled with a later slot: signature_slot is not signed.
        let mut relabelled = ssz.clone();
        relabelled[164..172].copy_from_slice(&15_805_540u64.to_le_bytes());
        assert!(err(&relabelled, 15_805_540).contains("at most"));
        // Within the bound a relabelled update still verifies: the bound limits how old a
        // head it can show, it does not sign the slot.
        relabelled[164..172].copy_from_slice(&15_805_535u64.to_le_bytes());
        assert!(
            v.check_optimistic(15_805_535, 15_805_600, &relabelled)
                .is_ok()
        );
        // Fewer than two thirds of the committee.
        let mut few = ssz.clone();
        few[4..4 + 22].fill(0);
        assert!(err(&few, 15_805_532).contains("fewer than two thirds"));
        // The execution block hash the head rests on.
        let mut hash = ssz.clone();
        hash[172 + 244 + 472] ^= 1;
        assert!(err(&hash, 15_805_532).contains("execution branch"));
    }

    /// Mainnet, measured 2026-12-03: from the finalized block of period 1,925's update,
    /// through the updates of 1,925 and 1,926, to the finality update of slot 15,788,992
    /// in period 1,927 and its historical summaries.
    #[test]
    fn walks_from_a_checkpoint_to_the_summaries() {
        let mut v = start();
        assert_eq!(v.period(), 1925);
        assert_eq!(v.finalized_slot(), 15_769_600);
        let updates = split_updates(&testdata("updates-mainnet-1925-1926.bin")).unwrap();
        assert_eq!(v.apply_update(1925, NOW, &updates[0]).unwrap(), 15_769_667);
        assert_eq!(v.apply_update(1926, NOW, &updates[1]).unwrap(), 15_777_875);
        assert_eq!(v.period(), 1926);
        // A saved store carries on where it was.
        let mut v = Verifier::restore(&mainnet(), &v.save()).unwrap();
        assert_eq!(v.period(), 1926);
        let proof = SummariesProof::decode(&testdata("summaries-mainnet-15788992.bin")).unwrap();
        let root = v.check_summaries(1927, NOW, &proof).unwrap().finalized_root;
        assert_eq!(
            root.to_string(),
            "0x5e82a5a6d5933f32454a3caff6cffa33f60f39c7178d058bda2d61d0cfb43ef2"
        );
        assert_eq!(v.finalized_slot(), 15_788_992);
        assert_eq!(v.period(), 1927);
        let (number, hash) = v.finalized_execution().unwrap();
        assert!(number.is_some_and(|n| n > 24_000_000), "{number:?}");
        assert_ne!(hash, B256::ZERO);
        // Read before it was signed.
        let e = v.check_summaries(1927, 15_788_992, &proof).unwrap_err();
        assert!(e.is::<AfterClock>(), "{e:#}");
        // The same proof does not pass as another period's.
        assert!(v.check_summaries(1928, NOW, &proof).is_err());
    }

    /// The publisher at a period boundary: finality carries the store into period 1,927
    /// before the update of 1,927 arrives (mainnet, measured 2026-12-04), whose finalized
    /// header is older than the store's.
    #[test]
    fn applies_an_update_to_a_store_already_in_its_period() {
        let updates = split_updates(&testdata("updates-mainnet-1925-1926.bin")).unwrap();
        let mut v = start();
        v.apply_update(1925, NOW, &updates[0]).unwrap();
        v.apply_update(1926, NOW, &updates[1]).unwrap();
        let proof = SummariesProof::decode(&testdata("summaries-mainnet-15788992.bin")).unwrap();
        v.apply_finality(&proof.finality_update).unwrap();
        assert_eq!(v.period(), 1927);
        let finalized = v.finalized_slot();
        let update = split_updates(&testdata("updates-mainnet-1927.bin")).unwrap();
        assert_eq!(update.len(), 1);
        let attested = v.apply_update(1927, NOW, &update[0]).unwrap();
        assert_eq!(mainnet().period_of(attested), 1927);
        assert_eq!(v.period(), 1927);
        assert!(v.finalized_slot() >= finalized);
    }

    /// The committee check of `lc1-backfill`: after the updates of 1,925 and 1,926 the store
    /// knows committee 1,927, which the bootstrap of block 0x5e82a5a6… (period 1,927)
    /// carries; a period the store has left, or not reached, is refused.
    #[test]
    fn checks_a_trusted_committee_the_updates_reach() {
        let root_1927: B256 = "0x5e82a5a6d5933f32454a3caff6cffa33f60f39c7178d058bda2d61d0cfb43ef2"
            .parse()
            .unwrap();
        let bs_1927 = testdata("bootstrap-mainnet-0x5e82a5a6.ssz");
        let bs_1925 = testdata("bootstrap-mainnet-0x3a714899.ssz");
        let root_1925: B256 = ROOT_1925.parse().unwrap();
        let mut v = start();
        // Not reached yet: the store is at 1,925 and does not know 1,926's committee.
        assert!(v.check_committee(&root_1927, &bs_1927).is_err());
        assert_eq!(v.check_committee(&root_1925, &bs_1925).unwrap(), 1925);
        let updates = split_updates(&testdata("updates-mainnet-1925-1926.bin")).unwrap();
        v.apply_update(1925, NOW, &updates[0]).unwrap();
        v.apply_update(1926, NOW, &updates[1]).unwrap();
        let saved = v.save();
        assert_eq!(v.check_committee(&root_1927, &bs_1927).unwrap(), 1927);
        assert_eq!(v.save(), saved, "the check changes nothing");
        // Left behind: the store is at 1,926.
        assert!(v.check_committee(&root_1925, &bs_1925).is_err());
        // Another root than the bootstrap's.
        assert!(v.check_committee(&root_1925, &bs_1927).is_err());
        // A store whose committee of the period is not the bootstrap's: period 1,925's
        // header with committee 1,927's (real bootstraps carry the canonical one).
        let s = fork_schedule(&mainnet());
        let b25 = decode_bootstrap(&s, &bs_1925).unwrap();
        let b27 = decode_bootstrap(&s, &bs_1927).unwrap();
        let mut v = start();
        v.processor
            .store
            .initialize(b25.header.clone(), b27.current_sync_committee.clone());
        let e = v.check_committee(&root_1925, &bs_1925).unwrap_err();
        assert!(
            format!("{e:#}").contains("is not the one of the trusted block"),
            "{e:#}"
        );
    }

    #[test]
    fn reads_the_slots_of_an_update() {
        let updates = split_updates(&testdata("updates-mainnet-1925-1926.bin")).unwrap();
        let (attested, signed) = update_slots(&mainnet(), &updates[0]).unwrap();
        assert_eq!(attested, 15_769_667);
        assert_eq!(mainnet().period_of(signed), 1925);
        assert!(update_slots(&mainnet(), &updates[0][..100]).is_err());
    }

    #[test]
    fn rejects_a_bootstrap_for_another_root() {
        let wrong = B256::repeat_byte(1);
        assert!(
            Verifier::from_bootstrap(
                &mainnet(),
                &wrong,
                &testdata("bootstrap-mainnet-0x3a714899.ssz")
            )
            .is_err()
        );
        // The committee branch: after the header's offset (4) and the committee (24,624).
        let mut tampered = testdata("bootstrap-mainnet-0x3a714899.ssz");
        tampered[4 + 24_624 + 5] ^= 1;
        let root: B256 = ROOT_1925.parse().unwrap();
        assert!(Verifier::from_bootstrap(&mainnet(), &root, &tampered).is_err());
    }

    #[test]
    fn rejects_updates_out_of_order_or_tampered() {
        let updates = split_updates(&testdata("updates-mainnet-1925-1926.bin")).unwrap();
        // 1,926 before 1,925: the store has no committee for period 1,926 yet.
        assert!(start().apply_update(1926, NOW, &updates[1]).is_err());
        // The aggregate signature: the 96 bytes before the signature slot, which ends the
        // fixed part where the attested header's offset points.
        let mut v = start();
        let mut bad = updates[0].clone();
        let header_at = u32::from_le_bytes(bad[..4].try_into().unwrap()) as usize;
        bad[header_at - 8 - 50] ^= 1;
        let err = v.apply_update(1925, NOW, &bad).unwrap_err().to_string();
        assert!(err.contains("does not verify"), "{err}");
        // An update signed in the next period: committee 1,925 alone cannot verify it.
        let mut late = updates[0].clone();
        late[header_at - 8..header_at].copy_from_slice(&(1926 * 8192u64).to_le_bytes());
        let err = v.apply_update(1925, NOW, &late).unwrap_err().to_string();
        assert!(err.contains("in period 1926"), "{err}");
        // An update served for the wrong period is refused, and leaves no trace.
        assert!(v.apply_update(1926, NOW, &updates[0]).is_err());
        // Nothing of the rejected updates stays: the genuine one still applies.
        assert_eq!(v.period(), 1925);
        v.apply_update(1925, NOW, &updates[0]).unwrap();
        // A finality update attested before the epoch it is filed under, also with its
        // signature slot (which is not signed) moved into that epoch.
        let mut v = start();
        v.apply_update(1925, NOW, &updates[0]).unwrap();
        v.apply_update(1926, NOW, &updates[1]).unwrap();
        let proof = SummariesProof::decode(&testdata("summaries-mainnet-15788992.bin")).unwrap();
        let fin = &proof.finality_update;
        let attested = finality(fin).attested_header.beacon.slot;
        let late = mainnet().epoch_of(attested) + 1;
        let now = (late + 1) * 32;
        let mut relabelled = fin.clone();
        relabelled[392..400].copy_from_slice(&(late * 32).to_le_bytes());
        assert_eq!(finality(&relabelled).signature_slot, late * 32);
        for ssz in [fin, &relabelled] {
            let err = v.apply_finality_of(late, now, ssz).unwrap_err().to_string();
            assert!(err.contains("before epoch"), "{err}");
        }
        // Nor one attested after the clock.
        let err = v
            .apply_finality_of(late - 1, attested - 1, fin)
            .unwrap_err()
            .to_string();
        assert!(err.contains("after the clock"), "{err}");
        assert_eq!(v.period(), 1926);
        assert_eq!(v.finalized_slot(), 15_777_792);
        // Nor one whose signature slot is after the clock, or not after the attested one.
        let signed = finality(fin).signature_slot;
        let err = v
            .apply_finality_of(late - 1, signed - 1, fin)
            .unwrap_err()
            .to_string();
        assert!(err.contains("after the clock"), "{err}");
        let mut early = fin.clone();
        early[392..400].copy_from_slice(&attested.to_le_bytes());
        let err = v
            .apply_finality_of(late - 1, now, &early)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not an earlier one"), "{err}");
        let f = v.apply_finality_of(late - 1, signed, fin).unwrap();
        assert_eq!(f.attested_slot, attested);
        // A finality update of period 1,927 without the walk through 1,926.
        let proof = SummariesProof::decode(&testdata("summaries-mainnet-15788992.bin")).unwrap();
        assert!(start().apply_finality(&proof.finality_update).is_err());
    }

    /// The committee an update names is proved also when the store knows it: such an update
    /// would leave a reader that starts at its record without one.
    #[test]
    fn rejects_a_forged_next_committee_the_store_already_knows() {
        let updates = split_updates(&testdata("updates-mainnet-1925-1926.bin")).unwrap();
        let mut v = start();
        v.apply_update(1925, NOW, &updates[0]).unwrap();
        let saved = v.save();
        // The genuine update again.
        v.apply_update(1925, NOW, &updates[0]).unwrap();
        assert_eq!(v.save(), saved);
        // The committee follows the attested header's offset (4); its branch the committee
        // (24,624).
        for at in [4 + 100, 4 + 24_624 + 5] {
            let mut forged = updates[0].clone();
            forged[at] ^= 1;
            let err = v.apply_update(1925, NOW, &forged).unwrap_err().to_string();
            assert!(err.contains("does not verify"), "byte {at}: {err}");
            assert_eq!(v.save(), saved);
        }
        // Signed after the clock.
        assert!(start().apply_update(1925, 15_769_667, &updates[0]).is_err());
    }

    #[test]
    fn rejects_summaries_that_do_not_reach_the_state_root() {
        let updates = split_updates(&testdata("updates-mainnet-1925-1926.bin")).unwrap();
        let mut v = start();
        v.apply_update(1925, NOW, &updates[0]).unwrap();
        v.apply_update(1926, NOW, &updates[1]).unwrap();
        let mut proof =
            SummariesProof::decode(&testdata("summaries-mainnet-15788992.bin")).unwrap();
        proof.summaries[0].0 = B256::ZERO;
        assert!(v.check_summaries(1927, NOW, &proof).is_err());
        // The rejected record left the store in period 1,926.
        assert_eq!(v.period(), 1926);
        assert_eq!(v.finalized_slot(), 15_777_792);
    }

    /// A summaries record checked on a store that already holds its finalized header (the
    /// app's usual case: the newest finality record came first). Myotis verifies the
    /// signature and the branches before it calls an update stale
    /// (`process_finality_update`, then `FinalityOutcome::Stale`), so a stale update is
    /// still a verified one, and a forged one is refused, not waved through as stale.
    #[test]
    fn a_summaries_record_behind_the_store_is_still_verified() {
        let updates = split_updates(&testdata("updates-mainnet-1925-1926.bin")).unwrap();
        let mut v = start();
        v.apply_update(1925, NOW, &updates[0]).unwrap();
        v.apply_update(1926, NOW, &updates[1]).unwrap();
        let proof = SummariesProof::decode(&testdata("summaries-mainnet-15788992.bin")).unwrap();
        assert!(v.apply_finality(&proof.finality_update).unwrap().advanced);
        // The genuine record passes, as a stale update.
        let f = v.check_summaries(1927, NOW, &proof).unwrap();
        assert!(!f.advanced);
        // A flipped bit of the aggregate signature (the 96 bytes before the signature
        // slot, the last 8 bytes of the fixed part where the attested header begins).
        let at = u32::from_le_bytes(proof.finality_update[..4].try_into().unwrap()) as usize;
        let mut forged = proof.clone();
        forged.finality_update[at - 8 - 50] ^= 1;
        let err = v
            .check_summaries(1927, NOW, &forged)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not verify"), "{err}");
        // An invented finalized state root, with summaries and a branch that hash to it:
        // the finality branch no longer holds.
        let fin = u32::from_le_bytes(proof.finality_update[4..8].try_into().unwrap()) as usize;
        let mut forged = proof.clone();
        forged.summaries[0].0 = B256::repeat_byte(0xee);
        let root = forged.state_root();
        // The finalized header: slot, proposer index, parent root, then the state root.
        forged.finality_update[fin + 48..fin + 80].copy_from_slice(root.as_slice());
        assert_eq!(forged.state_root(), root);
        let err = v
            .check_summaries(1927, NOW, &forged)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not verify"), "{err}");
        assert_eq!(v.finalized_slot(), 15_788_992);

        // Behind the store, the record still names its own execution block, and a changed
        // block number or hash in its finalized header's execution payload is refused.
        let mut v = start();
        v.apply_update(1925, NOW, &updates[0]).unwrap();
        v.apply_update(1926, NOW, &updates[1]).unwrap();
        let first = v.apply_finality(&proof.finality_update).unwrap();
        let again = v.apply_finality(&proof.finality_update).unwrap();
        assert!(!again.advanced);
        assert_eq!(again.finalized_execution, first.finalized_execution);
        assert!(first.finalized_execution.0.is_some());
        // The finalized LightClientHeader: beacon header (112), the execution offset (4).
        let exe = fin
            + u32::from_le_bytes(
                proof.finality_update[fin + 112..fin + 116]
                    .try_into()
                    .unwrap(),
            ) as usize;
        // ExecutionPayloadHeader: block_number at 404, block_hash at 472.
        let u = &proof.finality_update;
        assert_eq!(
            first.finalized_execution,
            (
                Some(u64::from_le_bytes(
                    u[exe + 404..exe + 412].try_into().unwrap()
                )),
                B256::from_slice(&u[exe + 472..exe + 504])
            )
        );
        for at in [exe + 404, exe + 472] {
            let mut forged = proof.finality_update.clone();
            forged[at] ^= 1;
            let err = v.apply_finality(&forged).unwrap_err().to_string();
            assert!(err.contains("does not verify"), "byte {}: {err}", at - exe);
        }
    }
}
