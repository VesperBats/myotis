package io.myotis.api.ports;

import java.util.List;

/**
 * The host performs one DNS TXT lookup for the EIP-1459 node-list walk (#809) —
 * the port is the lookup, not a server list, because only the OS lookup API
 * honours the user's resolver settings (Android Private DNS, VPN DNS, per-app
 * network rules); a hand-picked server would bypass them.
 *
 * <p><b>Only the resolvers the system is configured with are ever asked.</b>
 * There is no public fallback: a user who routes DNS over Tor's {@code DNSPort},
 * {@code dnscrypt-proxy} or DNS-over-TLS must not have a walk query
 * {@code 1.1.1.1} in the clear. A resolver that refuses TXT (filters, captive
 * portals, Tor) is equally respected — the engine then walks nothing and says
 * so once, carrying on with bootnodes and discv4.
 *
 * <p>BLOCKING, FFI-portable shape: one lookup per call, bounded by the host's
 * own DNS timeout — which must stay well under the engine's shutdown grace
 * (10 s: a walk is waited for that long after its deadline to hand back what it
 * collected, and the call cannot be interrupted). Called on engine worker threads, and concurrently for the EL
 * and CL trees — an implementation keeps no per-lookup state in a field without
 * guarding it.
 */
public interface DnsTxtLookup {

    /**
     * The TXT records at {@code name}: one string per record, each its segments
     * concatenated in order. Empty when the name has no TXT record. A refusal —
     * the resolver answered <i>not for TXT</i> (SERVFAIL, refused, truncated,
     * timeout, no resolver at all) — is a {@link Refused} throw, never an empty
     * list, so the engine can tell "no such record in the tree" from "this
     * resolver won't say".
     *
     * @throws Refused when the resolver refused the query or the lookup failed
     */
    List<String> txt(String name) throws Refused;

    /** The resolver refused or could not answer the TXT query. */
    final class Refused extends Exception {
        private static final long serialVersionUID = 1L;

        public Refused(String message) {
            super(message);
        }

        public Refused(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
