//! The store of an EIP-8576 light client and its transitions, after `sync-protocol.md`
//! (`initialize_light_client_core_store`, `process_head_confirmation`,
//! `process_core_update`). A refused object leaves the store as it was.

use super::types::*;
use super::xmss;
use crate::fork::ForkSchedule;
use crate::ssz::{self, Root};
use crate::types::BeaconBlockHeader;
use crate::verify::compute_domain;
use alloc::collections::BTreeMap;
#[allow(unused_imports)]
use alloc::{vec, vec::Vec};
use sha2::{Digest, Sha256};

const DOMAIN_BEACON_ATTESTER: [u8; 4] = [1, 0, 0, 0];
const SHUFFLE_ROUND_COUNT: u8 = 90;

/// Why an object was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The bootstrap's header is not the trusted block.
    NotTrustedBlock,
    /// The execution block hash is not proven under the block body.
    ExecutionBranch,
    /// An attesting set is not the one of the epoch the store needs.
    WrongEpoch,
    AttestingSetBranch,
    RandaoMixBranch,
    /// The members do not hash to the attesting set's `core_root`.
    CoreRoot,
    /// The object is weighed with, or starts from, a core other than the stored one.
    OtherCore,
    /// The headers do not link from the confirmed block to the voted one, in slot order.
    HeadChain,
    /// The votes' slot is outside the stored epoch, before the voted block or in the future.
    VoteSlot,
    /// The attestations differ in slot, or name another block or target epoch.
    VoteData,
    /// A signer is not a core member on duty in the slot, or is counted twice.
    Signer,
    /// The signers hold less than two thirds of the core weight on duty.
    Weight,
    Signature,
    /// The finalized header is not the block the state records, or comes without a branch.
    FinalityBranch,
    /// A delta with a duplicate index, an index in both lists, or a removed non-member.
    Delta,
}

/// What a light client keeps. `head` and the attesting set are CONFIRMED, never final;
/// `finalized_header` is final only according to the state of a confirmed block.
#[derive(Debug, Clone)]
pub struct LightClientCoreStore {
    schedule: ForkSchedule,
    genesis_validators_root: Root,
    header: LightClientCoreHeader,
    attesting_set: AttestingSetSummary,
    core_members: Vec<CoreMember>,
    /// Seed of the attestation committees of the attesting set's epoch.
    seed: Root,
    head: LightClientCoreHeader,
    finalized_header: LightClientCoreHeader,
}

impl LightClientCoreStore {
    /// Start from a block root the caller already trusts, within the weak
    /// subjectivity period. `schedule` must carry the fork version of every epoch
    /// whose votes will be checked.
    pub fn bootstrap(
        schedule: ForkSchedule,
        genesis_validators_root: Root,
        trusted_block_root: &Root,
        bootstrap: LightClientCoreBootstrap,
    ) -> Result<Self, Refusal> {
        let LightClientCoreBootstrap { header, snapshot } = bootstrap;
        ensure(header.beacon.hash_tree_root() == *trusted_block_root, Refusal::NotTrustedBlock)?;
        check_execution_branch(&header)?;
        let epoch = header.beacon.slot / schedule.slots_per_epoch();
        ensure(snapshot.attesting_set.epoch == epoch, Refusal::WrongEpoch)?;
        check_set_branches(
            &snapshot.attesting_set,
            &snapshot.attesting_set_branch,
            &snapshot.randao_mix,
            &snapshot.randao_mix_branch,
            &header.beacon.state_root,
        )?;
        let root = core_members_root(&snapshot.core_members);
        ensure(root == snapshot.attesting_set.core_root, Refusal::CoreRoot)?;
        Ok(Self {
            schedule,
            genesis_validators_root,
            seed: attester_seed(epoch, &snapshot.randao_mix),
            attesting_set: snapshot.attesting_set,
            core_members: snapshot.core_members,
            head: header.clone(),
            finalized_header: header.clone(),
            header,
        })
    }

    /// The epoch whose votes the store can weigh.
    pub fn epoch(&self) -> u64 {
        self.attesting_set.epoch
    }

    /// The newest confirmed block.
    pub fn head(&self) -> &LightClientCoreHeader {
        &self.head
    }

    /// The block whose state supplied the attesting set.
    pub fn header(&self) -> &LightClientCoreHeader {
        &self.header
    }

    /// The block of the newest finalized checkpoint that the state of an accepted block
    /// records, and the bootstrap block before there is one.
    pub fn finalized_header(&self) -> &LightClientCoreHeader {
        &self.finalized_header
    }

    pub fn core_members(&self) -> &[CoreMember] {
        &self.core_members
    }

    /// Check a confirmation and move the head to its block if that is newer.
    pub fn process_head_confirmation(
        &mut self,
        confirmation: &LightClientHeadConfirmation,
        current_slot: u64,
    ) -> Result<(), Refusal> {
        self.validate(confirmation, current_slot)?;
        let header = &confirmation.attested_header;
        if header.beacon.slot > self.head.beacon.slot {
            self.head = header.clone();
        }
        Ok(())
    }

    /// Move the store from epoch `e` to `e + 1`. A client that missed `n` epochs
    /// applies `n` updates in order.
    ///
    /// A header the store accepted before, the bootstrap block or the head, needs no
    /// votes: its state was accepted with it.
    pub fn process_core_update(
        &mut self,
        update: LightClientCoreUpdate,
        current_slot: u64,
    ) -> Result<(), Refusal> {
        let header = &update.confirmation.attested_header;
        ensure(
            header.beacon.slot / self.schedule.slots_per_epoch() == self.epoch(),
            Refusal::WrongEpoch,
        )?;
        let next = self.epoch() + 1;
        ensure(update.attesting_set.epoch == next, Refusal::WrongEpoch)?;
        ensure(update.delta.base_root == self.attesting_set.core_root, Refusal::OtherCore)?;
        check_set_branches(
            &update.attesting_set,
            &update.attesting_set_branch,
            &update.randao_mix,
            &update.randao_mix_branch,
            &header.beacon.state_root,
        )?;
        check_finality(&update, &header.beacon.state_root)?;
        // Before the delta: for a new header the sender chose every byte checked so far,
        // and only the signatures cannot be made up. Rebuilding and hashing the whole
        // core comes after. For an accepted header no signature stands before that work,
        // so a caller must limit how often one peer can cause it with refused updates.
        if *header != self.header && *header != self.head {
            self.validate(&update.confirmation, current_slot)?;
        }
        let members = apply_delta(&self.core_members, &update.delta)?;
        ensure(
            core_members_root(&members) == update.attesting_set.core_root,
            Refusal::CoreRoot,
        )?;
        self.seed = attester_seed(next, &update.randao_mix);
        self.attesting_set = update.attesting_set;
        self.core_members = members;
        self.header = update.confirmation.attested_header;
        if self.header.beacon.slot > self.head.beacon.slot {
            self.head = self.header.clone();
        }
        // An update without finality has an empty header here, at slot 0.
        if update.finalized_header.beacon.slot > self.finalized_header.beacon.slot {
            self.finalized_header = update.finalized_header;
        }
        Ok(())
    }

    /// `validate_head_confirmation`. The signatures come after every other check, the
    /// weight included: all of them must hold, so the order changes only the cost of
    /// refusing.
    fn validate(
        &self,
        confirmation: &LightClientHeadConfirmation,
        current_slot: u64,
    ) -> Result<(), Refusal> {
        ensure(confirmation.core_root == self.attesting_set.core_root, Refusal::OtherCore)?;
        check_execution_branch(&confirmation.attested_header)?;
        let (voted_root, voted_slot) =
            follow_chain(&confirmation.attested_header.beacon, &confirmation.head_chain)?;

        let slot = confirmation.attestations.first().ok_or(Refusal::Weight)?.data.slot;
        ensure(
            slot / self.schedule.slots_per_epoch() == self.epoch()
                && voted_slot <= slot
                && slot <= current_slot,
            Refusal::VoteSlot,
        )?;

        let mut on_duty = self.on_duty(slot);
        let slot_weight = self.weight(&on_duty);
        let mut signed_weight = 0u128;
        for attestation in &confirmation.attestations {
            let data = &attestation.data;
            ensure(
                data.slot == slot
                    && data.beacon_block_root == voted_root
                    && data.target.epoch == self.epoch(),
                Refusal::VoteData,
            )?;
            // The decoder guarantees this; a value built by hand might not.
            ensure(attestation.signers.len() == attestation.signatures.len(), Refusal::Signer)?;
            for &position in &attestation.signers {
                // Taking the flag refuses a second vote of the same member.
                let duty = on_duty.get_mut(position).ok_or(Refusal::Signer)?;
                ensure(core::mem::take(duty), Refusal::Signer)?;
                signed_weight += u128::from(self.core_members[position].effective_balance);
            }
        }
        ensure(slot_weight > 0 && signed_weight * 3 >= slot_weight * 2, Refusal::Weight)?;

        let domain = compute_domain(
            &DOMAIN_BEACON_ATTESTER,
            &self.schedule.version_at_epoch(self.epoch()),
            &self.genesis_validators_root,
        );
        for attestation in &confirmation.attestations {
            let mut message = [0u8; xmss::MESSAGE_SIZE];
            message[..32]
                .copy_from_slice(&ssz::container_root(&[attestation.data.hash_tree_root(), domain]));
            for (&position, signature) in attestation.signers.iter().zip(&attestation.signatures) {
                let pubkey = &self.core_members[position].pubkey;
                ensure(xmss::verify(pubkey, &message, signature), Refusal::Signature)?;
            }
        }
        Ok(())
    }

    /// For each core member, whether it is on duty in `slot`.
    ///
    /// The specification unites the slot's committees. They are neighbours in the
    /// shuffled attesting set, so their union is one range, whose bounds do not depend
    /// on how many committees it is cut into.
    fn on_duty(&self, slot: u64) -> Vec<bool> {
        let core = self.core_members.iter().map(|m| m.validator_index);
        let mut indices: Vec<u64> = core.chain(self.attesting_set.orbit.iter().copied()).collect();
        indices.sort_unstable();
        let per_epoch = self.schedule.slots_per_epoch() as usize;
        let slot = (slot % self.schedule.slots_per_epoch()) as usize;
        let range = indices.len() * slot / per_epoch..indices.len() * (slot + 1) / per_epoch;
        let mut duty: Vec<u64> =
            shuffled_positions(range, indices.len(), &self.seed).map(|p| indices[p]).collect();
        duty.sort_unstable();
        self.core_members
            .iter()
            .map(|m| duty.binary_search(&m.validator_index).is_ok())
            .collect()
    }

    fn weight(&self, counted: &[bool]) -> u128 {
        self.core_members
            .iter()
            .zip(counted)
            .filter(|(_, counted)| **counted)
            .map(|(m, _)| u128::from(m.effective_balance))
            .sum()
    }
}

fn ensure(ok: bool, refusal: Refusal) -> Result<(), Refusal> {
    if ok {
        Ok(())
    } else {
        Err(refusal)
    }
}

fn check_execution_branch(header: &LightClientCoreHeader) -> Result<(), Refusal> {
    let proven = ssz::verify_merkle_branch(
        &header.execution_block_hash,
        &header.execution_branch,
        EXECUTION_BRANCH_LEN,
        EXECUTION_BLOCK_HASH_GINDEX,
        &header.beacon.body_root,
    );
    ensure(proven, Refusal::ExecutionBranch)
}

fn check_set_branches(
    set: &AttestingSetSummary,
    set_branch: &[Root],
    randao_mix: &Root,
    randao_mix_branch: &[Root],
    state_root: &Root,
) -> Result<(), Refusal> {
    let proven = |leaf: &Root, branch: &[Root], len, gindex| {
        ssz::verify_merkle_branch(leaf, branch, len, gindex, state_root)
    };
    let gindex = attesting_set_gindex(set.epoch);
    ensure(
        proven(&set.attesting_set_root(), set_branch, ATTESTING_SET_BRANCH_LEN, gindex),
        Refusal::AttestingSetBranch,
    )?;
    let gindex = randao_mix_gindex(set.epoch);
    ensure(
        proven(randao_mix, randao_mix_branch, RANDAO_MIX_BRANCH_LEN, gindex),
        Refusal::RandaoMixBranch,
    )
}

/// The update's finalized header is the block of the checkpoint the attested state
/// records, or empty. An empty header with a branch proves the zero root, recorded until
/// the first checkpoint after genesis is final; without one it says nothing.
fn check_finality(update: &LightClientCoreUpdate, state_root: &Root) -> Result<(), Refusal> {
    let header = &update.finalized_header;
    let empty = *header == LightClientCoreHeader::default();
    if update.finality_branch == [[0; 32]; FINALITY_BRANCH_LEN] {
        return ensure(empty, Refusal::FinalityBranch);
    }
    let root = if empty {
        [0; 32]
    } else {
        check_execution_branch(header)?;
        header.beacon.hash_tree_root()
    };
    let proven = ssz::verify_merkle_branch(
        &root,
        &update.finality_branch,
        FINALITY_BRANCH_LEN,
        FINALIZED_ROOT_GINDEX,
        state_root,
    );
    ensure(proven, Refusal::FinalityBranch)
}

/// The root and slot of the voted block: the last of `chain`, or `attested` itself.
fn follow_chain(
    attested: &BeaconBlockHeader,
    chain: &[BeaconBlockHeader],
) -> Result<(Root, u64), Refusal> {
    chain.iter().try_fold((attested.hash_tree_root(), attested.slot), |(root, slot), next| {
        ensure(next.parent_root == root && next.slot > slot, Refusal::HeadChain)?;
        Ok((next.hash_tree_root(), next.slot))
    })
}

/// `apply_core_delta`: the members sorted by validator index.
fn apply_delta(members: &[CoreMember], delta: &CoreDelta) -> Result<Vec<CoreMember>, Refusal> {
    let mut current: BTreeMap<u64, &CoreMember> =
        members.iter().map(|m| (m.validator_index, m)).collect();
    // A second removal of one index finds it gone, so this refuses duplicates too.
    for index in &delta.removed {
        ensure(current.remove(index).is_some(), Refusal::Delta)?;
    }
    let mut upserted: BTreeMap<u64, &CoreMember> = BTreeMap::new();
    for member in &delta.upserted {
        ensure(upserted.insert(member.validator_index, member).is_none(), Refusal::Delta)?;
    }
    ensure(!delta.removed.iter().any(|i| upserted.contains_key(i)), Refusal::Delta)?;
    current.append(&mut upserted);
    ensure(current.len() <= ATTESTING_SET_LIMIT, Refusal::Delta)?;
    Ok(current.into_values().cloned().collect())
}

/// `compute_attester_seed`.
fn attester_seed(epoch: u64, randao_mix: &Root) -> Root {
    let mut h = Sha256::new();
    h.update(DOMAIN_BEACON_ATTESTER);
    h.update(epoch.to_le_bytes());
    h.update(randao_mix);
    h.finalize().into()
}

/// `compute_shuffled_index` for each position in `range` of a list of `count`: swap or
/// not, 90 rounds, with each round's hashes shared by all positions.
fn shuffled_positions(
    range: core::ops::Range<usize>,
    count: usize,
    seed: &Root,
) -> impl Iterator<Item = usize> {
    let mut positions: Vec<usize> = range.collect();
    let hash = |round: u8, bucket: Option<u32>| -> Root {
        let mut h = Sha256::new();
        h.update(seed);
        h.update([round]);
        if let Some(bucket) = bucket {
            h.update(bucket.to_le_bytes());
        }
        h.finalize().into()
    };
    // Nothing to shuffle, and no modulus, in an empty list.
    let rounds = if positions.is_empty() { 0 } else { SHUFFLE_ROUND_COUNT };
    for round in 0..rounds {
        let pivot = hash(round, None);
        let pivot = u64::from_le_bytes(pivot[..8].try_into().unwrap()) % count as u64;
        let pivot = pivot as usize;
        let mut sources: Vec<Option<Root>> = vec![None; count.div_ceil(256)];
        for position in &mut positions {
            let flip = (pivot + count - *position) % count;
            let decider = flip.max(*position);
            let bucket = decider / 256;
            let source = sources[bucket].get_or_insert_with(|| hash(round, Some(bucket as u32)));
            if (source[decider % 256 / 8] >> (decider % 8)) & 1 == 1 {
                *position = flip;
            }
        }
    }
    positions.into_iter()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any range is that range of the whole permutation, and the whole is a permutation.
    #[test]
    fn shuffle_is_a_permutation() {
        let seed = [7u8; 32];
        let whole: Vec<usize> = shuffled_positions(0..1000, 1000, &seed).collect();
        let mut sorted = whole.clone();
        sorted.sort_unstable();
        assert!(sorted.iter().copied().eq(0..1000));
        assert_ne!(whole, sorted);
        let part: Vec<usize> = shuffled_positions(300..340, 1000, &seed).collect();
        assert_eq!(part, whole[300..340]);
        assert_eq!(shuffled_positions(0..0, 0, &seed).count(), 0);
    }

    #[test]
    fn delta_rules() {
        let member = |validator_index, effective_balance| CoreMember {
            validator_index,
            pubkey: [0; 40],
            effective_balance,
        };
        let members = [member(1, 32), member(5, 32), member(9, 32)];
        let apply = |removed: &[u64], upserted: &[CoreMember]| {
            let delta = CoreDelta {
                base_root: [0; 32],
                removed: removed.to_vec(),
                upserted: upserted.to_vec(),
            };
            apply_delta(&members, &delta)
        };
        assert_eq!(
            apply(&[5], &[member(9, 64), member(3, 32)]).unwrap(),
            [member(1, 32), member(3, 32), member(9, 64)]
        );
        for (removed, upserted) in [
            (&[4][..], &[][..]),
            (&[5, 5], &[]),
            (&[5], &[member(5, 64)]),
            (&[], &[member(3, 32), member(3, 64)]),
        ] {
            assert_eq!(apply(removed, upserted), Err(Refusal::Delta));
        }
    }
}
