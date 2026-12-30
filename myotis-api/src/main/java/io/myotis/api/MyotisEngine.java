package io.myotis.api;

import io.myotis.api.ports.EnginePorts;

import java.util.List;

/**
 * The engine's root object: knows the embedded network catalog and hosts one
 * {@link ChainHandle} per enabled network. One process can host several networks
 * side by side (mainnet + Gnosis + …), each on its own ports; a failure in one is
 * isolated to that network.
 *
 * <p>Hosts construct exactly one implementation at their composition root (the
 * single line naming a concrete engine class) and use only this API from there on.
 */
public interface MyotisEngine {

    /** The networks compiled into this engine, in display order. */
    List<NetworkInfo> availableNetworks();

    /**
     * Resolve a user-supplied network name or alias (case-insensitive; e.g.
     * {@code xdai}/{@code gbc} → {@code gnosis}) to the canonical name used
     * everywhere else in this API.
     *
     * @throws EngineException on an unknown network
     */
    String canonicalNetworkName(String nameOrAlias);

    /**
     * Construct and register one network's stack with the host's injected ports.
     * Does NOT start it — call {@link ChainHandle#start()}. Creating a network
     * that is already hosted throws.
     *
     * @throws EngineException on an unknown network or one already hosted
     */
    ChainHandle create(EngineConfig config, EnginePorts ports);

    /** The handle for {@code networkName}, or {@code null} if not hosted. */
    ChainHandle get(String networkName);

    /** Canonical names of the networks currently hosted. */
    List<String> hostedNetworks();

    /** Stop and unregister one network (no-op if absent). */
    void stop(String networkName);

    /** Stop and unregister every hosted network. */
    void shutdownAll();

    /**
     * Tell the engine what kind of network the device is on now — mobile hosts
     * call it on every connectivity change. Bytes moved while it is
     * {@link NetworkMetering#METERED} count toward the {@code todayMetered*}
     * figures of {@link DataUsage}, and every status reports it back
     * ({@link StatusSnapshot#networkMetering()}). Engine-wide: it is the
     * device's network, not a chain's. {@link NetworkMetering#UNKNOWN} until a
     * host calls this.
     */
    void setNetworkMetering(NetworkMetering metering);

    /** The metering last set by {@link #setNetworkMetering}. */
    NetworkMetering networkMetering();

    /**
     * The address history's settings, engine-wide (#899; {@link VerifiedReads#addressHistoryJson}):
     * {@code {"importer": "0x…" | null, "swarm": {"network": "mainnet"} | {"network": "dev",
     * "networkId": N, "bootnodes": ["/ip4/…", …]}}}. The importer key is an experimental setting:
     * the user trusts that importer for the list's completeness. Applied whole ({@code "{}"})
     * or refused with the permanent {@code {"error","code":-32602}}. Default: refused, no
     * address history on this engine.
     *
     * <p>{@code "importer"} is one key for every chain. In its place, {@code "importers"} gives a
     * key per chain, keyed by the decimal chain id (ABI 62), for example
     * {@code {"importers": {"1": "0x…", "100": "0x…"}, "swarm": {"network": "mainnet"}}}: each
     * chain's history is read from the index its own importer signed, and a read on a chain the
     * map does not name is refused ({@code -32602}), as every read is with
     * {@code "importer": null}. Both fields at once, a chain id that is not a canonical decimal
     * (no sign, no leading zero, not 0), an invalid key, or a chain id given twice: the whole
     * settings are refused.
     */
    default String setAddressHistoryConfigJson(String configJson) {
        return VerifiedReads.ADDRESS_HISTORY_REFUSED;
    }

    /**
     * Which datasets the engine reads from Swarm before the peers, engine-wide (ABI 65):
     * {@code {"state": true, "lightClient": true, "blocks": true, "transactions": true}}. Each
     * key is a boolean and {@code false} when left out; the settings are applied whole
     * ({@code "{}"}), so a key left out turns its dataset off. {@code state}: accounts, storage
     * and code; {@code lightClient}: light-client updates and the newest head; {@code blocks}:
     * block bodies and receipts; {@code transactions}: where a transaction was mined. What is
     * read from Swarm is checked on the device against a block the light client verified, as a
     * peer's answer is; where Swarm lacks the data, is too slow or fails the check, the peers
     * are asked. Until set, all are on in an engine that ships the Swarm reader (the Rust engine
     * on desktop and Android) and off in any other: a host that wants the peers alone sets
     * {@code "{}"} before it starts a chain. The datasets are Ethereum mainnet's: on another chain a
     * dataset that is on reads nothing from Swarm. The address history has its own settings
     * ({@link #setAddressHistoryConfigJson}).
     *
     * <p>{@code "latestMaxAgeSeconds"}, 0 to 60 (60 when left out): with {@code state} on,
     * {@code latest} is the newest block Swarm holds while that block's timestamp is no older
     * than this, the same block for every method ({@code eth_blockNumber} included), so it may
     * be a slot or two behind the light client's head; it never goes back to an older block
     * because the source changed. A host whose user prefers the peers' newer block sets a
     * shorter limit, down to 0 (the light client's head always; the peers alone answer the
     * latest data). A longer limit is refused, not shortened.
     *
     * <p>Anything else is refused whole with the permanent {@code {"error","code":-32602}}, and
     * what was set before stays: an unknown key, a value that is not a boolean, a key given
     * twice, a dataset turned on in a build without the Swarm reader (iOS; the desktop and
     * Android builds ship it). Default, an engine that reads nothing from Swarm: the empty
     * object, the peers alone, is what it does and is applied; anything else is refused.
     */
    default String setSwarmSettingsJson(String settingsJson) {
        boolean peersAlone = settingsJson != null && settingsJson.replaceAll("[ \\t\\r\\n]", "").equals("{}");
        return peersAlone ? "{}" : SWARM_SETTINGS_REFUSED;
    }

    /** The permanent refusal of an engine that reads nothing from Swarm. */
    String SWARM_SETTINGS_REFUSED =
            "{\"error\":\"reading from Swarm needs the Rust engine built with its Swarm reader\",\"code\":-32602}";
}
