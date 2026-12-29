package io.myotis.engines.rust;

import io.myotis.engines.common.LoopbackRpc;
import com.eclipsesource.json.Json;
import com.eclipsesource.json.JsonArray;
import com.eclipsesource.json.JsonObject;
import com.eclipsesource.json.JsonValue;
import io.myotis.api.ChainHandle;
import io.myotis.api.EngineConfig;
import io.myotis.api.EngineException;
import io.myotis.api.MyotisEngine;
import io.myotis.api.NetworkInfo;
import io.myotis.api.NetworkMetering;
import io.myotis.api.ports.DnsTxtLookup;
import io.myotis.api.ports.EnginePorts;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The Rust engine behind the {@link MyotisEngine} contract, via {@link RustEngineNative}.
 *
 * <p>The network CATALOG is answered from Rust ({@link #availableNetworks()},
 * {@link #canonicalNetworkName}) and the engine HOSTS mainnet, Sepolia and Gnosis —
 * {@link #create} returns a {@link RustChainHandle} driving the Rust light-client sync
 * loop and EL reader, with the verified reads, the EVM, ENS, the log index and the
 * rest of the engine surface behind it. A network the Rust catalog does not know is
 * rejected with a named {@link EngineException}, on which the selector's {@code auto}
 * mode falls back to the Java engine; the one thing this engine refuses by design is
 * resuming a data dir bound to a caller-supplied checkpoint ({@link AnchorMismatchException}).
 */
public final class RustMyotisEngine implements MyotisEngine {
    private static final Logger log = LoggerFactory.getLogger(RustMyotisEngine.class);

    /** The resolver the last {@code create} pushed, so a changing one is logged: -1
     *  none yet, 1 the system's configured servers, 2 the host's own lookups. */
    private static final AtomicInteger DNS_DISCOVERY = new AtomicInteger(-1);


    /** A create() refused because the dataDir belongs to a caller-supplied checkpoint
     *  generation (native {@code ANCHOR_MISMATCH}). Distinct from a generic
     *  {@link EngineException} so the selector's auto mode rethrows it instead
     *  of falling back to the Java engine on the same directory. */
    public static final class AnchorMismatchException extends EngineException {
        AnchorMismatchException(String message) { super(message); }
    }

    /** Networks this engine currently hosts, keyed by canonical name. */
    private final Map<String, RustChainHandle> hosted = new ConcurrentHashMap<>();

    /** Builds each handle's loopback listener, or null: no listener (the engine library). */
    private final LoopbackRpc.Factory rpcFactory;

    /** True when libmyotis_engine loaded and passed the ABI handshake. */
    public static boolean isAvailable() {
        return RustEngineNative.isAvailable();
    }

    /**
     * Drain up to {@code max} buffered engine tracing lines (oldest first,
     * newline-joined; empty when idle or when the library is not available). The
     * observability seam hosts pump into their own log pipeline; it never throws.
     */
    public static String drainLogs(int max) {
        if (!RustEngineNative.isAvailable()) return "";
        try {
            String batch = RustEngineNative.nativeDrainLogs(max);
            return batch != null ? batch : "";
        } catch (Throwable t) {
            return ""; // observability must never take the host down
        }
    }

    /**
     * An engine whose handles attach NO loopback listener: {@code reads()} answers
     * in-process once a network is started, and nothing listens on {@code rpcPort}.
     * The engine library's constructor.
     *
     * @throws EngineException when libmyotis_engine is not available on this host
     */
    public RustMyotisEngine() {
        this(null);
    }

    /**
     * Public because the selector ({@code :myotis-engines}) and the engine library
     * construct it from other modules — the same standing as {@code JavaMyotisEngine}
     * in node-core. Host composition roots still go through {@code Engines.engine()}
     * (CLAUDE.md): a second instance built here is unknown to the selector's
     * ownership routing.
     *
     * @param rpcFactory builds the loopback JSON-RPC listener each {@link #create}
     *        attaches to its handle (the selector passes the Ktor one for the JVM
     *        hosts); null attaches none
     * @throws EngineException when libmyotis_engine is not available on this host
     */
    public RustMyotisEngine(LoopbackRpc.Factory rpcFactory) {
        this.rpcFactory = rpcFactory;
        if (!RustEngineNative.isAvailable()) {
            throw new EngineException("libmyotis_engine is not available on this host");
        }
    }

    @Override
    public List<NetworkInfo> availableNetworks() {
        String json = RustEngineNative.nativeAvailableNetworksJson();
        if (json == null) throw new EngineException("Rust engine returned no network catalog");
        return parseNetworks(json);
    }

    /**
     * Parse the catalog JSON (a JSON array of camelCase NetworkInfo objects — the schema
     * pinned by rust/testdata/networks_catalog.json and the golden tests on both sides).
     * Public for the selector module's golden test, which compares the parsed sample
     * with the JAVA engine's catalog and so cannot live next to this parser.
     */
    public static List<NetworkInfo> parseNetworks(String json) {
        try {
            JsonArray arr = Json.parse(json).asArray();
            List<NetworkInfo> out = new ArrayList<>(arr.size());
            for (JsonValue v : arr) {
                JsonObject o = v.asObject();
                out.add(new NetworkInfo(
                        o.get("name").asString(),
                        o.get("displayName").asString(),
                        o.get("chainId").asLong(),
                        o.get("hasEns").asBoolean(),
                        o.get("defaultElPort").asInt(),
                        o.get("defaultDiscv5Port").asInt(),
                        o.get("defaultRpcPort").asInt(),
                        o.get("clGenesisTime").asLong(),
                        o.get("secondsPerSlot").asInt()));
            }
            return out;
        } catch (RuntimeException e) {
            throw new EngineException("malformed network catalog JSON from the Rust engine: "
                    + e.getMessage(), e);
        }
    }

    @Override
    public String canonicalNetworkName(String nameOrAlias) {
        if (nameOrAlias == null) throw new EngineException("network name is required");
        String canonical = RustEngineNative.nativeCanonicalNetworkName(nameOrAlias);
        if (canonical == null) {
            // Mirrors the Java engine's message shape (NetworkConfig.byName).
            throw new EngineException("Unknown network: " + nameOrAlias
                    + ". Supported: mainnet, sepolia, gnosis");
        }
        return canonical;
    }

    // create/stop/shutdownAll are synchronized so lifecycle transitions are mutually
    // exclusive: without it, a create() racing shutdownAll() could publish a fresh
    // native handle AFTER shutdownAll finished iterating, orphaning a running tokio/
    // libp2p host. The ConcurrentHashMap ops are individually atomic, but the
    // multi-step create (nativeCreate → putIfAbsent) and teardown are not. These are
    // cold lifecycle paths, so the coarse lock costs nothing. (synchronized is
    // reentrant, so shutdownAll → stop() on the same thread is fine.)
    /** The catalog entry for a canonical name, or null when unknown. */
    private NetworkInfo networkInfo(String canonical) {
        if (canonical == null) return null;
        for (NetworkInfo n : availableNetworks()) {
            if (canonical.equals(n.name())) return n;
        }
        return null;
    }

    @Override
    public synchronized ChainHandle create(EngineConfig config, EnginePorts ports) {
        if (config == null) throw new EngineException("engine config is required");
        String canonical = canonicalNetworkName(config.networkName());
        NetworkInfo net = networkInfo(canonical);
        if (net == null) {
            throw new EngineException("unknown network: " + config.networkName());
        }
        // The host's listener for this handle, built BEFORE the native handle: a
        // factory that throws must not leak a native tokio/libp2p host.
        LoopbackRpc rpc = rpcFactory != null ? rpcFactory.create() : null;
        // The native side is the single source of truth for which networks it
        // hosts: nativeCreate returns UNSUPPORTED_NETWORK for a canonical network
        // whose Rust config hasn't landed yet, and auto mode falls back to Java
        // on the exception.
        long id = RustEngineNative.nativeCreate(canonical, config.dataDir());
        if (id == RustEngineNative.UNSUPPORTED_NETWORK) {
            throw new EngineException(
                    "the Rust engine does not host " + canonical + " yet");
        }
        if (id == RustEngineNative.ANCHOR_MISMATCH) {
            // Not a fallback signal: the directory holds verified state that descends
            // from a checkpoint the host supplied to the plain-C/Node engine, and the
            // Java engine would resume that snapshot under the embedded anchor —
            // exactly the silent trust-anchor swap -3 exists to refuse.
            throw new AnchorMismatchException(
                    "dataDir " + config.dataDir() + " is bound to a caller-supplied checkpoint"
                    + " (sync-anchor" + ("mainnet".equals(canonical) ? "" : "-" + canonical)
                    + ".json); the JVM hosts cannot resume it — use a fresh dataDir, or the"
                    + " Node/C-ABI host that created it");
        }
        if (id < 0) {
            throw new EngineException("the Rust engine could not initialize the runtime"
                    + " or create the dataDir for " + canonical);
        }
        // EIP-1459 DNS discovery (#809): on EVERY platform, and only through the
        // device's own resolvers. A host that performs the lookups (Android: the
        // OS lookup API, which honours Private DNS, VPN DNS and per-app rules)
        // hands them over as a port and the engine asks those; a host without one
        // (desktop, daemon) leaves the engine to the system's configured servers,
        // which is the whole of a desktop's resolver configuration. A refusal is
        // respected — no public fallback, ever — and the engine skips the walk
        // under Tor on its own. The port and the switch are PROCESS-GLOBAL and the
        // last create wins for every network already running, so a host must hand
        // the same kind of ports to each network it hosts (today's hosts do); a
        // create that flips an already-set value is logged rather than guessed about.
        DnsTxtLookup port = ports != null ? ports.dnsTxtLookup() : null;
        // 1 = the system's servers, 2 = the host's lookups (see DNS_DISCOVERY).
        int resolverKind = port != null ? 2 : 1;
        int previous = DNS_DISCOVERY.getAndSet(resolverKind);
        if (previous >= 0 && previous != resolverKind) {
            log.warn("[engines] the create of {} switched the EIP-1459 DNS resolver for every"
                    + " hosted network ({}): the port is process-global and the last create wins",
                    canonical, port != null ? "the host's lookups" : "the system's servers");
        }
        RustEngineNative.nativeSetDnsTxtLookup(port != null ? new PortTxtLookup(port) : null);
        // Installing a port already allows the walk; say it outright, because a
        // null port leaves the previous state alone and the switch can have been
        // turned off (under Tor) between two creates.
        RustEngineNative.nativeSetDnsDiscovery(true);
        // Mirror JavaMyotisEngine: honour a host-supplied RPC port, else the
        // network's catalog default (mainnet 8545, sepolia 8547, ...).
        int rpcPort = config.rpcPort() > 0 ? config.rpcPort() : net.defaultRpcPort();
        RustChainHandle handle = new RustChainHandle(id, canonical, net.chainId(), rpcPort,
                net.hasEns(), ports != null ? ports.httpGateway() : null, rpc);
        // Atomic claim (mirrors JavaMyotisEngine.putIfAbsent): reject a re-create rather
        // than orphaning the previous handle's native entry. On a lost race, release the
        // native handle we just allocated so it doesn't leak a tokio/libp2p host.
        if (hosted.putIfAbsent(canonical, handle) != null) {
            RustEngineNative.nativeStop(id);
            throw new EngineException("network already hosted: " + canonical);
        }
        return handle;
    }

    @Override
    public ChainHandle get(String networkName) {
        return hosted.get(networkName);
    }

    @Override
    public List<String> hostedNetworks() {
        return new ArrayList<>(hosted.keySet());
    }

    @Override
    public synchronized void stop(String networkName) {
        RustChainHandle handle = hosted.remove(networkName);
        if (handle != null) handle.stop();
    }

    @Override
    public synchronized void shutdownAll() {
        for (String name : new ArrayList<>(hosted.keySet())) {
            stop(name);
        }
    }

    /** Process-global in the native engine (it is the device's network), like the
     *  DNS-discovery switch. The codes are the native {@code usage::Metering}'s. */
    @Override
    public void setNetworkMetering(NetworkMetering metering) {
        if (metering == null) throw new EngineException("metering is required");
        int code = switch (metering) {
            case UNKNOWN -> 0;
            case UNMETERED -> 1;
            case METERED -> 2;
        };
        if (!RustEngineNative.nativeSetNetworkMetering(code)) {
            throw new EngineException("the Rust engine refused network metering " + metering);
        }
    }

    @Override
    public NetworkMetering networkMetering() {
        return meteringOf(RustEngineNative.nativeNetworkMetering());
    }

    /** The address history's settings (#899), engine-wide: the native answer as it came
     *  ({@code "{}"} or the permanent refusal). */
    @Override
    public String setAddressHistoryConfigJson(String configJson) {
        return RustEngineNative.nativeSetAddressHistoryConfigJson(configJson);
    }

    /** Which datasets are read from Swarm first, engine-wide: the native answer as it came
     *  ({@code "{}"} or the permanent refusal). */
    @Override
    public String setSwarmSettingsJson(String settingsJson) {
        return RustEngineNative.nativeSetSwarmSettingsJson(settingsJson);
    }

    /**
     * The host's {@link DnsTxtLookup} as the generated callback interface the
     * engine calls (blocking, on an engine worker): a refusal crosses as null,
     * which is what the engine reads as "no answer from this resolver" — it then
     * asks nobody else. Both the refusal and a host fault are logged, because on
     * the engine side they collapse into one word ("the host's TXT lookup
     * failed"); the reason (rcode, timeout, exception) is only here.
     */
    static final class PortTxtLookup implements uniffi.myotis_engine.DnsTxtLookup {
        private final DnsTxtLookup port;

        PortTxtLookup(DnsTxtLookup port) {
            this.port = port;
        }

        @Override
        public List<String> txt(String name) {
            try {
                List<String> answer = port.txt(name);
                if (answer == null) return null;
                // The shim marshals this list after the method has returned, so a
                // null element would be an NPE there, past every catch below.
                List<String> clean = new ArrayList<>(answer.size());
                for (String txt : answer) {
                    if (txt != null) clean.add(txt);
                }
                return clean;
            } catch (DnsTxtLookup.Refused e) {
                log.debug("the DNS resolver refused the TXT query for {}: {}", name, e.getMessage());
                return null;
            } catch (Throwable t) {
                // Only HostTxtException is lifted across the FFI; anything else (a
                // checked exception from a Kotlin host, an Error) would surface as an
                // unexpected-error panic. Report it as the failure it is.
                log.debug("the host's TXT lookup for {} failed: {}", name, t.toString(), t);
                throw txtFailure(String.valueOf(t.getMessage()));
            }
        }
    }

    /**
     * A {@link uniffi.myotis_engine.HostTxtException} as an unchecked throw. The
     * interface method it leaves from declares no {@code throws}, so Java may not
     * throw a checked exception itself — Kotlin, which generates and consumes this
     * API, has no such rule and reads the type normally.
     */
    @SuppressWarnings("unchecked")
    private static <T extends Throwable> RuntimeException txtFailure(String reason) throws T {
        throw (T) new uniffi.myotis_engine.HostTxtException.Host(reason);
    }

    /** A native metering code (or the status JSON's name's ordinal) → the API enum;
     *  anything unknown reads as UNKNOWN (display-only). */
    static NetworkMetering meteringOf(int code) {
        return switch (code) {
            case 1 -> NetworkMetering.UNMETERED;
            case 2 -> NetworkMetering.METERED;
            default -> NetworkMetering.UNKNOWN;
        };
    }
}
