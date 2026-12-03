package com.jaeckel.ethp2p.networking.dns;

import com.jaeckel.ethp2p.core.enr.Enr;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.crypto.Hash;
import org.apache.tuweni.crypto.SECP256K1;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Rcode;
import org.xbill.DNS.ResolverConfig;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.TXTRecord;
import org.xbill.DNS.Type;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * EIP-1459 DNS ENR tree resolver.
 *
 * <p>Walks an {@code enrtree://} tree anchored at a DNS domain, verifies the
 * root TXT record against the tree operator's secp256k1 public key, and returns
 * the list of ENRs at the leaves. Failures are logged and do not propagate —
 * the resolver returns whatever it successfully resolved.
 *
 * <p>Only the ENR subtree ({@code e=}) is walked; the link subtree ({@code l=})
 * is ignored because this client doesn't chase cross-tree links.
 *
 * <p><b>Only the resolvers the system is configured with are asked (#809).</b>
 * There is no public fallback ({@code 1.1.1.1}/{@code 8.8.8.8} are gone): a user
 * who routes DNS over a local Tor {@code DNSPort}, {@code dnscrypt-proxy} or
 * DNS-over-TLS must not have a walk query the clearnet from their real IP
 * around the setup they chose. A resolver that refuses TXT (a filter, a captive
 * portal, Tor) is respected — the walk then finds nothing ({@link #lastFailure()}
 * says why, once, and the caller carries on with bootnodes and discv4).
 *
 * <p>The lookups come from the {@link TxtResolver} handed in: on Android the
 * host performs them through {@code DnsResolver.rawQuery}, which honours Private
 * DNS, VPN DNS and per-app network rules. Without one they go to the system's
 * configured servers through dnsjava, which is what a desktop has.
 */
public final class DnsEnrResolver {

    private static final Logger log = LoggerFactory.getLogger(DnsEnrResolver.class);

    private static final String ROOT_PREFIX = "enrtree-root:v1 ";
    private static final String BRANCH_PREFIX = "enrtree-branch:";
    private static final String LEAF_PREFIX = "enr:";

    /** Maximum total TXT lookups (branch + leaf) per tree. Caps DNS traffic even when
     *  a tree is large or malformed. 512 comfortably covers dev/seed needs. */
    static final int DEFAULT_MAX_NODES = 512;
    /** Maximum branch depth to walk. */
    static final int DEFAULT_MAX_DEPTH = 16;
    /** Grace beyond the deadline to let an in-flight tree walk return its partial
     *  results before we snapshot them. Covers one last lookup (which may try a few
     *  servers), so it must exceed the longest a single one can block: a host lookup
     *  — {@code DnsResolver.rawQuery} is bounded at 8 s on Android — or a few
     *  {@link #LOOKUP_TIMEOUT} server attempts on the dnsjava path. Without it, the
     *  ENRs collected right at the deadline are dropped by {@code shutdownNow}. */
    private static final Duration SHUTDOWN_GRACE = Duration.ofSeconds(10);

    private final TxtResolver txtResolver;
    private final int maxNodes;
    private final int maxDepth;

    /** Why the last walk failed at a root, or null when it did not. The caller
     *  shows it once as a status: it is a property of the resolver, not of a tree,
     *  so the FIRST failure of a walk stands for all of it (several trees with
     *  several wordings must not make the status flicker). */
    private final java.util.concurrent.atomic.AtomicReference<String> lastFailure =
            new java.util.concurrent.atomic.AtomicReference<>();

    /** The system's configured resolvers, through dnsjava. */
    public DnsEnrResolver() {
        this.maxNodes = DEFAULT_MAX_NODES;
        this.maxDepth = DEFAULT_MAX_DEPTH;
        this.txtResolver = this::instanceTxtLookup;
    }

    /** The host's own TXT lookups (the {@code DnsTxtLookup} port). */
    public DnsEnrResolver(TxtResolver resolver) {
        this(resolver, DEFAULT_MAX_NODES, DEFAULT_MAX_DEPTH);
    }

    /** Package-private for tests. */
    DnsEnrResolver(TxtResolver resolver, int maxNodes, int maxDepth) {
        this.txtResolver = resolver;
        this.maxNodes = maxNodes;
        this.maxDepth = maxDepth;
    }

    /** Why the last {@code resolveAll*} left trees unwalked, or null. */
    public String lastFailure() {
        return lastFailure.get();
    }

    /**
     * Why a tree failed at its root — the status' closed set of reasons, the
     * Rust twin's ({@code WalkErrorKind}) word for word. Received text stays in
     * the log.
     */
    enum Reason {
        /** The resolver answered no TXT at the tree's apex. */
        NO_ROOT("the tree's apex carries no enrtree-root TXT record"),
        /** No answer to the root query at all: refused, timed out, no resolver. */
        LOOKUP("the DNS resolver did not answer the root query"),
        /** A root record that does not parse. */
        MALFORMED("the tree's root record is malformed"),
        /** A root record that does not verify against the tree's key. */
        BAD_SIGNATURE("the tree's root record does not verify");

        private final String status;

        Reason(String status) {
            this.status = status;
        }

        String status() {
            return status;
        }
    }

    /**
     * Classify a walk failure. The messages are {@code parseAndVerifyRoot}'s, so
     * they must not drift out from under the prefixes here (the Rust twin
     * {@code root_failure} does the same; {@code ReasonTest} pins it). Anything
     * that is not one of them is the root query itself failing: a host port's
     * refusal reaches the walk as its own exception, as does dnsjava's.
     */
    static Reason reasonOf(Throwable e) {
        if (e instanceof RefusedText) return Reason.LOOKUP;
        String message = String.valueOf(e.getMessage());
        if (message.startsWith("no enrtree-root")) return Reason.NO_ROOT;
        if (message.startsWith("root sig")) return Reason.BAD_SIGNATURE;
        return Reason.MALFORMED;
    }

    /** A host's TXT lookups: the records at a name (empty when it has none), and a
     *  throw when the resolver refused. Tests inject one; production passes the
     *  host's port. */
    @FunctionalInterface
    public interface TxtResolver {
        List<String> lookup(String name) throws Exception;
    }

    /** The resolver refused or could not answer the TXT query — the twin of the
     *  {@code api.ports.DnsTxtLookup.Refused} a host raises. */
    public static final class RefusedText extends Exception {
        private static final long serialVersionUID = 1L;

        public RefusedText(String message) {
            super(message);
        }

        public RefusedText(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** Resolve every tree URL in parallel and concatenate successful ENR lists. */
    public List<Enr> resolveAll(List<EnrTreeUrl> urls, Duration timeout) {
        lastFailure.set(null);
        if (urls == null || urls.isEmpty()) return List.of();
        long start = System.nanoTime();
        long deadline = start + timeout.toNanos();
        List<Enr> all = java.util.Collections.synchronizedList(new ArrayList<>());

        // A plain fixed thread pool — NOT Executors.newVirtualThreadPerTaskExecutor():
        // virtual threads are a Java 21 API absent on Android/ART (NoSuchMethodError),
        // and this resolver must run on Android. Likewise we shut down explicitly
        // instead of try-with-resources, since ExecutorService.close() is a Java 19+
        // AutoCloseable method that isn't guaranteed on the Android runtime.
        ExecutorService exec = Executors.newFixedThreadPool(Math.min(urls.size(), 8));
        try {
            for (EnrTreeUrl url : urls) {
                exec.submit(() -> {
                    try {
                        all.addAll(resolve(url, deadline));
                    } catch (Exception e) {
                        // A root that is missing or unverifiable: no walk, and the
                        // hosts hear why once (nothing else is asked — the resolver
                        // in front of us answered). The first failure stands, and it
                        // is the reason's fixed words, not the message: that one
                        // carries the record as received, i.e. a stranger's text, and
                        // this ends up on the wallet's status — only the log gets it.
                        lastFailure.compareAndSet(null, reasonOf(e).status());
                        log.warn("[dns] {} failed: {}", url.domain(), e.getMessage());
                    }
                });
            }
            exec.shutdown();
            // resolve() self-bounds by `deadline` and returns its PARTIAL list shortly
            // after the deadline (it checks between lookups). We must wait for that
            // return so all.addAll() runs — NOT cut off AT the deadline, which would
            // snapshot an empty `all` and drop everything the walk collected. So wait
            // the remaining time PLUS a grace window covering one last in-flight lookup.
            long graceNanos = (deadline - System.nanoTime()) + SHUTDOWN_GRACE.toNanos();
            if (graceNanos > 0) {
                exec.awaitTermination(graceNanos, TimeUnit.NANOSECONDS);
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        } finally {
            exec.shutdownNow();
        }
        log.info("[dns] resolved {} ENR(s) from {} tree(s) in {} ms",
                all.size(), urls.size(), (System.nanoTime() - start) / 1_000_000);
        return new ArrayList<>(all);
    }

    /** Resolve a single tree with no deadline. Throws on hard failures. */
    public List<Enr> resolve(EnrTreeUrl url) throws Exception {
        return resolve(url, Long.MAX_VALUE);
    }

    /**
     * Resolve a single tree, returning partial results if {@code deadlineNanos} expires.
     * Throws only if the root record is missing or its signature doesn't verify — any
     * subtree fetch failure is logged and the walk continues with remaining nodes.
     */
    public List<Enr> resolve(EnrTreeUrl url, long deadlineNanos) throws Exception {
        String rootTxt;
        try {
            rootTxt = pickRootRecord(txtResolver.lookup(url.domain()));
        } catch (RefusedText e) {
            throw e; // already the resolver's refusal
        } catch (Exception e) {
            // Whatever else a port (or dnsjava) throws, the root query failed.
            throw new RefusedText(String.valueOf(e.getMessage()), e);
        }
        if (rootTxt == null) throw new IllegalStateException("no enrtree-root TXT record at " + url.domain());
        Root root = parseAndVerifyRoot(rootTxt, url.publicKey());

        List<Enr> enrs = new ArrayList<>();
        Set<String> visited = new HashSet<>();
        Deque<HashNode> queue = new ArrayDeque<>();
        queue.push(new HashNode(root.eRoot, 0));
        int fetches = 0;

        while (!queue.isEmpty()) {
            if (System.nanoTime() > deadlineNanos) {
                log.info("[dns] {} deadline reached after {} lookups, {} ENRs collected",
                        url.domain(), fetches, enrs.size());
                break;
            }
            if (fetches >= maxNodes) {
                log.warn("[dns] {} hit maxNodes={} cap after collecting {} ENRs", url.domain(), maxNodes, enrs.size());
                break;
            }
            HashNode node = queue.pop();
            if (!visited.add(node.hash)) continue;
            if (node.depth > maxDepth) continue;

            fetches++;
            String txt;
            try {
                String name = node.hash + "." + url.domain();
                // A name may serve more than the tree's record (a zone apex with an
                // SPF record does): pick the record that hashes to the label, as
                // geth and the Rust twin do — that hash is the whole of the tree's
                // integrity below the signed root.
                txt = pickTreeRecord(name, txtResolver.lookup(name));
                if (txt == null) {
                    log.debug("[dns] no record at {} hashes to its label", name);
                    continue;
                }
            } catch (Exception e) {
                log.warn("[dns] subnode {}.{} failed: {}", node.hash, url.domain(), e.getMessage());
                continue;
            }
            if (txt.startsWith(BRANCH_PREFIX)) {
                String list = txt.substring(BRANCH_PREFIX.length());
                for (String child : list.split(",")) {
                    child = child.trim();
                    if (!child.isEmpty()) queue.push(new HashNode(child, node.depth + 1));
                }
            } else if (txt.startsWith(LEAF_PREFIX)) {
                try {
                    enrs.add(Enr.fromEnrString(txt));
                } catch (Exception e) {
                    log.debug("[dns] skipping invalid ENR at {}: {}", node.hash, e.getMessage());
                }
            } else {
                log.warn("[dns] unexpected record at {}.{}: {}", node.hash, url.domain(),
                        truncate(txt, 60));
            }
        }
        return enrs;
    }

    /**
     * The record at {@code name} that belongs to the tree, or null: the first one
     * whose keccak256 truncated to 16 bytes, base32, is {@code label}. A name
     * serving only other records was not published under this root (or the zone
     * was altered in flight).
     *
     * <p>The root is fetched under the bare domain, where no label applies, so it
     * goes through {@link #pickRootRecord} directly; the fallback here covers a
     * subnode name whose only answer is the apex's root record, which then reads
     * as an unexpected record instead of vanishing.
     */
    static String pickTreeRecord(String name, List<String> records) {
        if (records == null || records.isEmpty()) return null;
        String label = name.split("\\.", 2)[0];
        for (String record : records) {
            String txt = record == null ? "" : record.trim();
            if (labelOf(txt).equalsIgnoreCase(label)) return txt;
        }
        return pickRootRecord(records);
    }

    /** The tree's root record among a domain's TXT records, or null. A zone apex
     *  may carry unrelated records (SPF, a verification token). */
    static String pickRootRecord(List<String> records) {
        if (records == null) return null;
        for (String record : records) {
            String txt = record == null ? "" : record.trim();
            if (txt.startsWith(ROOT_PREFIX)) return txt;
        }
        return null;
    }

    /** Base32 (unpadded, RFC 4648) of the first 16 bytes of the record's keccak256. */
    static String labelOf(String txt) {
        byte[] hash = Hash.keccak256(Bytes.wrap(txt.getBytes(StandardCharsets.UTF_8))).toArrayUnsafe();
        byte[] head = java.util.Arrays.copyOf(hash, 16);
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        StringBuilder out = new StringBuilder(26);
        int buffer = 0, bits = 0;
        for (byte b : head) {
            buffer = (buffer << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                out.append(alphabet.charAt((buffer >> bits) & 31));
            }
            buffer &= (1 << bits) - 1;
        }
        if (bits > 0) out.append(alphabet.charAt((buffer << (5 - bits)) & 31));
        return out.toString();
    }

    // ---- root record parse + signature verify ----

    record Root(String eRoot, String lRoot, long seq) {}

    private record HashNode(String hash, int depth) {}

    /**
     * Verify the root-record ECDSA signature against the tree's expected pubkey,
     * then return the parsed fields.
     *
     * <p>Per EIP-1459 §3, the signed message is the record string minus the
     * trailing {@code " sig=<base64>"} segment; the signature is 65 bytes
     * {@code r||s||v} base64url-no-padding, over {@code keccak256(message)}.
     */
    static Root parseAndVerifyRoot(String txt, SECP256K1.PublicKey expected) {
        if (txt == null || !txt.startsWith(ROOT_PREFIX)) {
            throw new IllegalArgumentException("not an enrtree-root:v1 record: " + truncate(txt, 60));
        }
        int sigIdx = txt.lastIndexOf(" sig=");
        if (sigIdx < 0) {
            throw new IllegalArgumentException("root record missing sig= field");
        }
        String signed = txt.substring(0, sigIdx);
        String sigB64 = txt.substring(sigIdx + " sig=".length()).trim();

        // Parse k=v tokens of the signed portion.
        String body = signed.substring(ROOT_PREFIX.length());
        String eRoot = null, lRoot = null;
        long seq = -1;
        for (String tok : body.split(" ")) {
            if (tok.isEmpty()) continue;
            int eq = tok.indexOf('=');
            if (eq < 0) continue;
            String k = tok.substring(0, eq);
            String v = tok.substring(eq + 1);
            switch (k) {
                case "e" -> eRoot = v;
                case "l" -> lRoot = v;
                case "seq" -> seq = Long.parseLong(v);
                default -> { /* ignore unknown */ }
            }
        }
        if (eRoot == null || lRoot == null || seq < 0) {
            throw new IllegalArgumentException("root missing e/l/seq: " + truncate(signed, 80));
        }

        byte[] sigBytes = Base64.getUrlDecoder().decode(padBase64(sigB64));
        if (sigBytes.length != 65) {
            throw new IllegalArgumentException("expected 65-byte signature, got " + sigBytes.length);
        }
        Bytes32 hash = Hash.keccak256(Bytes.wrap(signed.getBytes(StandardCharsets.UTF_8)));
        BigInteger r = new BigInteger(1, java.util.Arrays.copyOfRange(sigBytes, 0, 32));
        BigInteger s = new BigInteger(1, java.util.Arrays.copyOfRange(sigBytes, 32, 64));
        byte v = sigBytes[64];
        SECP256K1.Signature sig = SECP256K1.Signature.create(v, r, s);

        SECP256K1.PublicKey recovered = SECP256K1.PublicKey.recoverFromHashAndSignature(hash, sig);
        if (recovered == null || !recovered.equals(expected)) {
            throw new IllegalStateException("root signature does not match tree public key");
        }
        return new Root(eRoot, lRoot, seq);
    }

    // ---- the system resolver ----

    /** Per-DNS-query timeout. Caps blocking on a single unresponsive nameserver so
     *  the overall deadline in {@link #resolveAll} can actually fire. */
    private static final Duration LOOKUP_TIMEOUT = Duration.ofSeconds(2);

    /** The system's configured resolvers, in order, through dnsjava — the desktop
     *  path. Android's {@code /etc/resolv.conf} is gone, so a host there passes its
     *  own {@link TxtResolver} ({@code DnsResolver.rawQuery}). Nothing else is
     *  tried: no public fallback. */
    private List<String> instanceTxtLookup(String name) throws Exception {
        var servers = ResolverConfig.getCurrentConfig().servers();
        if (servers.isEmpty()) {
            throw new RefusedText(
                    "no DNS resolver configured (the platform has no resolver configuration)");
        }
        Exception last = null;
        for (var server : servers) {
            try {
                return txtLookupVia(name, server);
            } catch (Silent e) {
                // This server never answered at all (a timeout, a dead socket). The
                // resolver has not spoken yet, so the next one in the system's own
                // order is asked.
                last = e;
                log.debug("[dns] TXT {} via {}: no answer: {}", name, server, e.getMessage());
            } catch (RefusedText e) {
                // The server answered and said no (REFUSED, FORMERR, SERVFAIL): the
                // resolver has a verdict, and asking a sibling would route around
                // it (#809). The host port path behaves the same — it throws.
                log.debug("[dns] TXT {} via {} refused: {}", name, server, e.getMessage());
                throw e;
            }
        }
        throw last != null ? last : new RefusedText("no DNS server answered " + name);
    }

    /** A nameserver that neither answered nor refused: no reply at all. */
    private static final class Silent extends Exception {
        private static final long serialVersionUID = 1L;

        Silent(String message) {
            super(message);
        }
    }

    private static List<String> txtLookupVia(String name, java.net.InetSocketAddress server)
            throws Exception {
        org.xbill.DNS.SimpleResolver resolver = new org.xbill.DNS.SimpleResolver(server);
        resolver.setTimeout(LOOKUP_TIMEOUT);
        Message answer;
        try {
            // The query is asked directly, not through `Lookup`: that class folds a
            // timeout and a SERVFAIL into the same result code, and the difference
            // decides whether a sibling server may be asked.
            Name qname = Name.fromString(name, Name.root);
            answer = resolver.send(Message.newQuery(Record.newRecord(qname, Type.TXT, DClass.IN)));
        } catch (java.io.IOException e) {
            throw new Silent(String.valueOf(e.getMessage()));
        }
        int rcode = answer.getHeader().getRcode();
        // A name that is not there and a name without TXT records both count as "no
        // record": the resolver answered, the answer is just empty.
        if (rcode == Rcode.NXDOMAIN) return new ArrayList<>();
        if (rcode != Rcode.NOERROR) {
            throw new RefusedText("TXT lookup for " + name + " answered " + Rcode.string(rcode));
        }
        List<String> out = new ArrayList<>();
        List<Record> records = answer.getSection(Section.ANSWER);
        if (records == null) return out;
        // One string per TXT record, its segments concatenated in order (TXT
        // strings are at most 255 bytes; a long ENR is split over several).
        for (Record r : records) {
            if (!(r instanceof TXTRecord txt)) continue;
            StringBuilder sb = new StringBuilder();
            for (Object seg : txt.getStrings()) sb.append(seg);
            out.add(sb.toString());
        }
        return out;
    }

    // ---- small utilities ----

    private static String padBase64(String s) {
        int rem = s.length() % 4;
        if (rem == 0) return s;
        return s + "====".substring(rem);
    }

    private static String truncate(String s, int n) {
        if (s == null) return "null";
        return s.length() <= n ? s : s.substring(0, n) + "...";
    }

    /**
     * Convenience: take tree URLs as strings, parse each, resolve all in parallel,
     * return the combined ENR list. Logs and skips unparseable URLs.
     */
    public List<Enr> resolveAllFromStrings(List<String> urlStrings, Duration timeout) {
        if (urlStrings == null || urlStrings.isEmpty()) return Collections.emptyList();
        List<EnrTreeUrl> parsed = new ArrayList<>(urlStrings.size());
        for (String s : urlStrings) {
            try {
                parsed.add(EnrTreeUrl.parse(s));
            } catch (Exception e) {
                log.warn("[dns] invalid enrtree URL '{}': {}", s, e.getMessage());
            }
        }
        return resolveAll(parsed, timeout);
    }
}
