package com.jaeckel.ethp2p.consensus.lightclient;

import com.jaeckel.ethp2p.consensus.types.LightClientHeader;
import com.jaeckel.ethp2p.consensus.types.SyncCommittee;

/**
 * Thread-safe store for the light client state.
 *
 * <p>Holds the finalized and optimistic headers, the current and next sync committees,
 * and associated slot numbers. All access is synchronized on {@code this}.
 */
public class LightClientStore {

    private LightClientHeader finalizedHeader;
    private LightClientHeader optimisticHeader;
    private SyncCommittee currentSyncCommittee;
    private SyncCommittee nextSyncCommittee; // may be null
    private long finalizedSlot;
    private long optimisticSlot;
    /**
     * Period of the committee currently in {@code currentSyncCommittee}. Tracked explicitly
     * because it can run ahead of {@code finalizedSlot}'s period after {@code forceRotate}:
     * finality lags the attested chain by ~2 epochs, so when wall-clock crosses a period
     * boundary we need to rotate the committee before finalizedSlot catches up. Using
     * {@code computeSyncCommitteePeriod(finalizedSlot)} as the committee period in that
     * window would make catch-up re-fetch an update whose signer we no longer hold.
     */
    private long currentSyncCommitteePeriod;

    /**
     * Initialize the store from a bootstrap.
     *
     * @param header    the trusted light client header
     * @param committee the current sync committee at the header's slot
     */
    public synchronized void initialize(LightClientHeader header, SyncCommittee committee) {
        this.finalizedHeader = header;
        this.optimisticHeader = header;
        this.currentSyncCommittee = committee;
        this.nextSyncCommittee = null;
        this.finalizedSlot = header.beacon().slot();
        this.optimisticSlot = header.beacon().slot();
        this.currentSyncCommitteePeriod = BeaconChainSpec.computeSyncCommitteePeriod(this.finalizedSlot);
    }

    /**
     * Update the finalized header and slot.
     *
     * @param header the new finalized header
     * @param slot   the finalized slot
     */
    public synchronized void updateFinalized(LightClientHeader header, long slot) {
        if (slot > this.finalizedSlot) {
            this.finalizedHeader = header;
            this.finalizedSlot = slot;
        }
    }

    /**
     * Take {@code header}, attested by an update signed at {@code slot}, as the optimistic
     * header if it attests a later slot than the header held (spec
     * {@code process_light_client_update}: {@code attested_header.beacon.slot >
     * optimistic_header.beacon.slot}). The order is the HEADER's own slot, which the sync
     * committee signed, never {@code slot}: an update's signature slot is not covered by its
     * signature, so ordering by it let a genuine older update, its signature slot raised,
     * replace a newer header and then hold every honest update back until the clock passed
     * that slot. Rust twin: {@code LightClientStore::update_optimistic}.
     *
     * @param header the attested header of a verified update
     * @param slot   that update's signature slot, kept beside the header
     */
    public synchronized void updateOptimistic(LightClientHeader header, long slot) {
        if (this.optimisticHeader == null || header.beacon().slot() > this.optimisticHeader.beacon().slot()) {
            this.optimisticHeader = header;
            this.optimisticSlot = slot;
        }
    }

    /** The slot the optimistic header itself attests (0 without one): what "newer" means
     *  for it, where {@link #getOptimisticSlot} is the signature slot of the update that
     *  brought it. */
    public synchronized long getOptimisticAttestedSlot() {
        return optimisticHeader == null ? 0L : optimisticHeader.beacon().slot();
    }

    /**
     * Store the next sync committee.
     *
     * @param next the next sync committee
     */
    public synchronized void updateNextSyncCommittee(SyncCommittee next) {
        this.nextSyncCommittee = next;
    }

    /**
     * Rotate nextSyncCommittee → currentSyncCommittee once {@code newFinalizedSlot} lies in a
     * period past the store's own ({@link #getCurrentSyncCommitteePeriod}).
     *
     * <p>Compared with the store's period, not with the previous finalized slot's: in catch-up
     * {@link #forceRotateIfPastPeriod} may already have rotated into the period this update
     * finalizes, and a second rotation would leave the store a period ahead of its finalized
     * header, refusing every update signed in the period it is really in (#737). Without a
     * force-rotation the store's period is the previous finalized slot's, so the verdict is the
     * one the old crossing rule gave. Rust twin: {@code LightClientStore::apply_next_when_period_changes}.
     *
     * @param newFinalizedSlot the newly finalized slot
     */
    public synchronized void applyNextSyncCommitteeWhenPeriodChanges(long newFinalizedSlot) {
        if (nextSyncCommittee == null) {
            return;
        }
        long newPeriod = BeaconChainSpec.computeSyncCommitteePeriod(newFinalizedSlot);
        if (newPeriod > currentSyncCommitteePeriod) {
            currentSyncCommittee = nextSyncCommittee;
            nextSyncCommittee = null;
            currentSyncCommitteePeriod++;
        }
    }

    /**
     * Force-rotate the sync committee if the wall clock indicates we are past the
     * boundary. Used during catch-up when finality hasn't crossed the boundary yet
     * but we know from wall clock that the next period's committee should be active.
     *
     * @param currentSlotEstimate estimated current slot from wall clock
     */
    public synchronized void forceRotateIfPastPeriod(long currentSlotEstimate) {
        if (nextSyncCommittee == null) {
            return;
        }
        long wallPeriod = BeaconChainSpec.computeSyncCommitteePeriod(currentSlotEstimate);
        if (wallPeriod > currentSyncCommitteePeriod) {
            currentSyncCommittee = nextSyncCommittee;
            nextSyncCommittee = null;
            currentSyncCommitteePeriod++;
        }
    }

    public synchronized LightClientHeader getFinalizedHeader() {
        return finalizedHeader;
    }

    public synchronized LightClientHeader getOptimisticHeader() {
        return optimisticHeader;
    }

    public synchronized SyncCommittee getCurrentSyncCommittee() {
        return currentSyncCommittee;
    }

    public synchronized SyncCommittee getNextSyncCommittee() {
        return nextSyncCommittee;
    }

    public synchronized long getFinalizedSlot() {
        return finalizedSlot;
    }

    /**
     * The SIGNATURE slot of the update that set the optimistic header — one or more above the
     * header's own {@code beacon().slot()}, the block it attests (until the first update, the
     * bootstrap header's own slot). Kept beside the header and persisted as is. It is not
     * covered by the update's signature and orders nothing: what is newer is decided by
     * {@link #getOptimisticAttestedSlot} (#774). A slot to report or to label the head's block
     * with is {@code getOptimisticHeader().beacon().slot()} (#658).
     */
    public synchronized long getOptimisticSlot() {
        return optimisticSlot;
    }

    /**
     * Returns the sync committee period of {@code currentSyncCommittee}. This is the
     * authoritative "how far forward are we" signal for catch-up — finalizedSlot's period
     * lags because finality lags attestation by ~2 epochs, so deriving the committee
     * period from finalizedSlot races with forceRotate.
     */
    public synchronized long getCurrentSyncCommitteePeriod() {
        return currentSyncCommitteePeriod;
    }

    public synchronized boolean isInitialized() {
        return currentSyncCommittee != null;
    }

    /**
     * Immutable, consistent view of the full store state — everything needed to
     * resume verification after a restart without re-bootstrapping from the
     * embedded checkpoint. Captured atomically under the store monitor.
     */
    public record Snapshot(
            LightClientHeader finalizedHeader,
            LightClientHeader optimisticHeader,
            SyncCommittee currentSyncCommittee,
            SyncCommittee nextSyncCommittee,   // nullable
            long finalizedSlot,
            long optimisticSlot,
            long currentSyncCommitteePeriod) {}

    /** Atomically capture the full store state for persistence. Null until initialized. */
    public synchronized Snapshot snapshot() {
        if (currentSyncCommittee == null || finalizedHeader == null) return null;
        return new Snapshot(finalizedHeader, optimisticHeader, currentSyncCommittee,
                nextSyncCommittee, finalizedSlot, optimisticSlot, currentSyncCommitteePeriod);
    }

    /**
     * Restore the full store state from a persisted {@link Snapshot} (resume
     * after restart). Unlike {@link #initialize}, this preserves the exact
     * committee period and the next committee — i.e. it picks up verification
     * exactly where the previous run left off, so catch-up only needs to cover
     * periods since then. The snapshot must come from our own prior, BLS-verified
     * run; callers gate on it being newer than the embedded checkpoint.
     */
    public synchronized void restore(Snapshot s) {
        this.finalizedHeader = s.finalizedHeader();
        this.optimisticHeader = s.optimisticHeader();
        this.currentSyncCommittee = s.currentSyncCommittee();
        this.nextSyncCommittee = s.nextSyncCommittee();
        this.finalizedSlot = s.finalizedSlot();
        this.optimisticSlot = s.optimisticSlot();
        this.currentSyncCommitteePeriod = s.currentSyncCommitteePeriod();
    }
}
