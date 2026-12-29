package io.myotis.api;

/**
 * What a chain reads from Swarm before its peers, and how the engine's Swarm node is
 * ({@link StatusSnapshot#swarm}; the settings are {@link MyotisEngine#setSwarmSettingsJson}).
 * Everything read from Swarm is checked on the device as a peer's answer is, and where
 * Swarm lacks the data, is too slow or fails the check the peers are asked: this says
 * where reads are tried first, never what was trusted.
 *
 * @param state        accounts, storage and code are read from Swarm first
 * @param lightClient  light-client updates and the newest head are read from Swarm
 * @param blocks       block bodies and receipts are read from Swarm first
 * @param transactions where a transaction was mined is looked up on Swarm, for a hash
 *                     the scan of the newest blocks does not find
 * @param node         the Swarm node as the dataset readers see it: {@link #NODE_OFF}
 *                     (every dataset is off, or none runs: not started yet, the chain
 *                     is paused, or it did not start), {@link #NODE_TOR} (Tor routing is
 *                     on, under which nothing is read from Swarm), {@link #NODE_STARTING}
 *                     (it runs and has too few peers to be asked yet) or
 *                     {@link #NODE_READY}. While it is not ready, every read goes to the
 *                     peers. A node that runs for the address history alone is not the
 *                     readers'. A newer engine may report a value this list does not
 *                     have: show it as it is
 * @param peers        the node's connected peers, 0 unless it is starting or ready
 */
public record SwarmStatus(
        boolean state,
        boolean lightClient,
        boolean blocks,
        boolean transactions,
        String node,
        int peers) {

    public static final String NODE_OFF = "off";
    public static final String NODE_TOR = "tor";
    public static final String NODE_STARTING = "starting";
    public static final String NODE_READY = "ready";

    /** Whether any dataset is on. */
    public boolean anyOn() {
        return state || lightClient || blocks || transactions;
    }
}
