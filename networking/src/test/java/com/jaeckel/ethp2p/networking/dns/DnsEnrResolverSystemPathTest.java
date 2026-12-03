package com.jaeckel.ethp2p.networking.dns;

import com.jaeckel.ethp2p.core.enr.Enr;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.crypto.Hash;
import org.apache.tuweni.crypto.SECP256K1;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.xbill.DNS.ResolverConfig;

import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The dnsjava path — the one a desktop takes, and the one that used to fall back
 * to {@code 1.1.1.1}/{@code 8.8.8.8} (#809). A throwaway DNS server on loopback
 * is pinned as the ONLY resolver by the {@code dns.server} property dnsjava
 * reads, so a query reaching it can only have come from the configured server
 * and a query missing it can only have gone elsewhere.
 *
 * <p>Two decision-3 properties are pinned: the walk asks the configured server
 * and nothing else, and a resolver that answers REFUSED is respected — one
 * query, no retry against a public resolver.
 */
class DnsEnrResolverSystemPathTest {

    private static final String LEAF_ENR =
            "enr:-Iu4QLm7bZGdAt9NSeJG0cEnJohWcQTQaI9wFLu3Q7eHIDfrI4cwtzvEW3F3VbG9XdFXlrHyFGeXPn9snTCQJ9bnMRABgmlkgnY0gmlwhAOTJQCJc2VjcDI1NmsxoQIZdZD6tDYpkpEfVo5bgiU8MGRjhcOmHGD2nErK0UKRrIN0Y3CCIyiDdWRwgiMo";

    private static FakeDns server;
    private static String previousProperty;

    @BeforeAll
    static void installFakeResolver() throws Exception {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
        server = new FakeDns();
        previousProperty = System.getProperty("dns.server");
        System.setProperty("dns.server", "127.0.0.1:" + server.port());
        // The property provider only wins once dnsjava re-reads its sources; it is
        // the first of them, so a set property is the sole resolver while it lasts.
        ResolverConfig.refresh();
    }

    @AfterAll
    static void restore() throws Exception {
        if (previousProperty != null) {
            System.setProperty("dns.server", previousProperty);
        } else {
            System.clearProperty("dns.server");
        }
        ResolverConfig.refresh();
        server.close();
    }

    @Test
    void theWalkAsksTheConfiguredResolverAndFindsTheTree() throws Exception {
        server.refuseAll(false);
        SECP256K1.KeyPair kp = SECP256K1.KeyPair.random();
        String domain = "wire.test";
        String root = signRoot(kp, DnsEnrResolver.labelOf(LEAF_ENR), 1L);
        server.answer(domain, root);
        server.answer(DnsEnrResolver.labelOf(LEAF_ENR) + "." + domain, LEAF_ENR);

        List<Enr> enrs = new DnsEnrResolver()
                .resolve(new EnrTreeUrl(kp.publicKey(), domain));

        assertEquals(1, enrs.size(), "the leaf must come back over the wire");
        assertTrue(enrs.get(0).tcpAddress().isPresent());
        assertTrue(server.asked.get() >= 2, "root and leaf both went to the configured server");
        assertTrue(server.askedNames.contains(domain), "the root was asked at the tree's name");
    }

    @Test
    void aRefusedResolverIsRespectedWithoutAPublicFallback() throws Exception {
        // A resolver that refuses TXT outright — a Tor DNSPort, a filter. The root
        // record is registered, but the server never serves it.
        server.refuseAll(true);
        SECP256K1.KeyPair kp = SECP256K1.KeyPair.random();
        String domain = "refused.test";
        server.answer(domain, signRoot(kp, DnsEnrResolver.labelOf(LEAF_ENR), 2L));

        DnsEnrResolver resolver = new DnsEnrResolver();
        int before = server.asked.get();
        List<Enr> enrs = resolver.resolveAllFromStrings(
                List.of("enrtree://" + base32(kp) + "@" + domain), Duration.ofSeconds(5));

        assertTrue(enrs.isEmpty(), "a refusal means no walk");
        assertNotNull(resolver.lastFailure(), "and the reason is reported");
        assertEquals("the DNS resolver did not answer the root query", resolver.lastFailure());
        // Only the root name was asked (dnsjava retries the same server, which a
        // stub resolver would too); no subnode query followed.
        assertTrue(server.asked.get() > before, "the configured server was asked");
        assertFalse(server.askedNames.contains(DnsEnrResolver.labelOf(LEAF_ENR) + "." + domain),
                "no subnode query after the refusal");
    }

    /**
     * Two configured resolvers, the first one refuses: the refusal is the
     * resolver's verdict, so the second is not asked (#809). Routing around a
     * refusal would let a filtered network be quietly answered from elsewhere.
     */
    @Test
    void aRefusalIsNotRoutedAroundToTheNextConfiguredServer() throws Exception {
        try (FakeDns second = new FakeDns()) {
            server.refuseAll(true);
            second.refuseAll(false);
            SECP256K1.KeyPair kp = SECP256K1.KeyPair.random();
            String domain = "two-refusing.test";
            String root = signRoot(kp, DnsEnrResolver.labelOf(LEAF_ENR), 3L);
            second.answer(domain, root);
            second.answer(DnsEnrResolver.labelOf(LEAF_ENR) + "." + domain, LEAF_ENR);
            pinServers(server, second); // refusing first, answering second

            DnsEnrResolver resolver = new DnsEnrResolver();
            List<Enr> enrs = resolver.resolveAllFromStrings(
                    List.of("enrtree://" + base32(kp) + "@" + domain), Duration.ofSeconds(5));

            assertTrue(enrs.isEmpty(), "the refusal stands, the second server is not asked");
            assertEquals(0, second.asked.get(), "nothing was routed around");
            assertEquals("the DNS resolver did not answer the root query", resolver.lastFailure());
        } finally {
            server.refuseAll(false);
        }
    }

    /** The other way round: a server that never answers has no verdict, so the
     *  next configured one is asked (a dead first nameserver must not disable the
     *  walk). Costs one {@code LOOKUP_TIMEOUT} per lookup. */
    @Test
    void aSilentServerIsSkippedForTheNextConfiguredOne() throws Exception {
        try (FakeDns first = new FakeDns()) {
            first.silent(true);
            server.refuseAll(false);
            SECP256K1.KeyPair kp = SECP256K1.KeyPair.random();
            String domain = "silent-first.test";
            server.answer(domain, signRoot(kp, DnsEnrResolver.labelOf(LEAF_ENR), 4L));
            server.answer(DnsEnrResolver.labelOf(LEAF_ENR) + "." + domain, LEAF_ENR);
            pinServers(first, server); // silent first, answering second

            List<Enr> enrs = new DnsEnrResolver().resolve(new EnrTreeUrl(kp.publicKey(), domain));

            assertEquals(1, enrs.size(), "the answering server was reached");
            assertTrue(first.asked.get() >= 1, "the silent one had its turn first");
        }
    }

    /** Pin the given servers as the resolver list, in the order given: the
     *  system's own order is what the loop follows. */
    private static void pinServers(FakeDns... order) {
        StringBuilder list = new StringBuilder();
        for (FakeDns s : order) {
            if (list.length() > 0) list.append(',');
            list.append("127.0.0.1:").append(s.port());
        }
        System.setProperty("dns.server", list.toString());
        ResolverConfig.refresh();
    }

    // ---- fixtures ----

    /** The tree's URL key: the compressed public key, RFC 4648 base32, no padding.
     *  Tuweni's key bytes are the 64-byte uncompressed form (no 0x04 prefix), so
     *  the SEC1 parity prefix has to be rebuilt from y. */
    private static String base32(SECP256K1.KeyPair kp) {
        byte[] uncompressed = kp.publicKey().bytes().toArrayUnsafe();
        assertEquals(64, uncompressed.length, "expected Tuweni's 64-byte key form");
        byte[] key = new byte[33];
        key[0] = (byte) ((uncompressed[63] & 1) == 0 ? 2 : 3);
        System.arraycopy(uncompressed, 0, key, 1, 32);
        return new org.apache.commons.codec.binary.Base32().encodeAsString(key).replaceAll("=+$", "");
    }

    private static String signRoot(SECP256K1.KeyPair kp, String e, long seq) {
        String signed = "enrtree-root:v1 e=" + e + " l=" + e + " seq=" + seq;
        Bytes32 hash = Hash.keccak256(Bytes.wrap(signed.getBytes(StandardCharsets.UTF_8)));
        SECP256K1.Signature sig = SECP256K1.signHashed(hash, kp);
        byte[] sigBytes = new byte[65];
        System.arraycopy(pad(sig.r().toByteArray()), 0, sigBytes, 0, 32);
        System.arraycopy(pad(sig.s().toByteArray()), 0, sigBytes, 32, 32);
        sigBytes[64] = (byte) sig.v();
        return signed + " sig=" + Base64.getUrlEncoder().withoutPadding().encodeToString(sigBytes);
    }

    private static byte[] pad(byte[] in) {
        byte[] out = new byte[32];
        int src = in.length > 32 ? in.length - 32 : 0;
        System.arraycopy(in, src, out, 32 - (in.length - src), in.length - src);
        return out;
    }

    /** A one-answer DNS server on loopback. Any name it has no record for gets
     *  NXDOMAIN, so a search path suffix costs the test nothing. */
    private static final class FakeDns implements AutoCloseable {
        private final DatagramSocket socket;
        private final Thread thread;
        private final Map<String, String> records = new HashMap<>();
        final AtomicInteger asked = new AtomicInteger();
        final List<String> askedNames = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        private volatile boolean refusing;
        private volatile boolean silent;

        FakeDns() throws Exception {
            socket = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
            thread = new Thread(this::serve, "fake-dns");
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return socket.getLocalPort();
        }

        void answer(String name, String txt) {
            synchronized (records) {
                records.put(name, txt);
            }
        }

        void refuseAll(boolean on) {
            refusing = on;
        }

        /** Swallow every query: the server never answers, as a dead one would. */
        void silent(boolean on) {
            silent = on;
        }

        private void serve() {
            byte[] buf = new byte[2048];
            while (!socket.isClosed()) {
                DatagramPacket in = new DatagramPacket(buf, buf.length);
                try {
                    socket.receive(in);
                    if (silent) {
                        asked.incrementAndGet();
                        continue; // received, never answered
                    }
                    byte[] query = java.util.Arrays.copyOfRange(in.getData(), 0, in.getLength());
                    byte[] reply = respond(query);
                    socket.send(new DatagramPacket(reply, reply.length, in.getAddress(), in.getPort()));
                } catch (Exception e) {
                    return; // closed
                }
            }
        }

        private byte[] respond(byte[] query) {
            asked.incrementAndGet();
            String name = qname(query);
            askedNames.add(name);
            String txt;
            synchronized (records) {
                txt = records.get(name);
            }
            boolean refuse = refusing;
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(query[0]);                                  // id
            out.write(query[1]);
            out.write(0x81);                                      // QR, RD
            if (refuse) {
                out.write(0x85);                                  // REFUSED
            } else {
                out.write(txt == null ? 0x83 : 0x80);             // NXDOMAIN or NOERROR
            }
            out.write(query[4]);                                  // QDCOUNT as asked
            out.write(query[5]);
            out.write(0);
            out.write(txt == null || refuse ? 0 : 1);             // ANCOUNT
            out.write(0);
            out.write(0);
            out.write(0);
            out.write(0);
            int questionEnd = questionEnd(query);
            out.write(query, 12, questionEnd - 12);               // the question, echoed
            if (txt != null && !refuse) {
                out.write(0xC0);                                  // owner: the question's name
                out.write(0x0C);
                out.write(0);
                out.write(16);                                    // TXT
                out.write(0);
                out.write(1);                                     // IN
                out.writeBytes(new byte[4]);                      // TTL
                // TXT rdata: character-strings of at most 255 bytes each — an ENR
                // is far longer than one, so it takes several, as a real record does.
                byte[] text = txt.getBytes(StandardCharsets.UTF_8);
                ByteArrayOutputStream rdata = new ByteArrayOutputStream();
                for (int i = 0; i < text.length; i += 255) {
                    int n = Math.min(255, text.length - i);
                    rdata.write(n);
                    rdata.write(text, i, n);
                }
                byte[] rd = rdata.toByteArray();
                out.write(rd.length >> 8);
                out.write(rd.length & 0xff);
                out.writeBytes(rd);
            }
            return out.toByteArray();
        }

        private static String qname(byte[] query) {
            StringBuilder sb = new StringBuilder();
            int pos = 12;
            while (pos < query.length) {
                int len = query[pos++] & 0xff;
                if (len == 0) break;
                if (sb.length() > 0) sb.append('.');
                sb.append(new String(query, pos, len, StandardCharsets.US_ASCII));
                pos += len;
            }
            return sb.toString();
        }

        private static int questionEnd(byte[] query) {
            int pos = 12;
            while (pos < query.length) {
                int len = query[pos++] & 0xff;
                if (len == 0) break;
                pos += len;
            }
            return pos + 4;                                       // QTYPE + QCLASS
        }

        @Override
        public void close() {
            socket.close();
        }
    }
}
