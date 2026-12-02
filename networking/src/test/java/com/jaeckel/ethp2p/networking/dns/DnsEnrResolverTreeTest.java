package com.jaeckel.ethp2p.networking.dns;

import com.jaeckel.ethp2p.core.enr.Enr;
import org.apache.tuweni.bytes.Bytes;
import org.apache.tuweni.bytes.Bytes32;
import org.apache.tuweni.crypto.Hash;
import org.apache.tuweni.crypto.SECP256K1;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the tree walk with an in-memory {@link DnsEnrResolver.TxtResolver} that
 * serves a small fabricated tree: signed root → branch → two ENR leaves. Verifies
 * the walk decodes both leaves, dedupes when a branch references the same hash
 * twice, and respects the depth cap.
 */
class DnsEnrResolverTreeTest {

    @BeforeAll
    static void setup() {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /** Lighthouse mainnet ENR — reused for fixture leaves; content doesn't matter for the walk. */
    private static final String LEAF_ENR =
            "enr:-Iu4QLm7bZGdAt9NSeJG0cEnJohWcQTQaI9wFLu3Q7eHIDfrI4cwtzvEW3F3VbG9XdFXlrHyFGeXPn9snTCQJ9bnMRABgmlkgnY0gmlwhAOTJQCJc2VjcDI1NmsxoQIZdZD6tDYpkpEfVo5bgiU8MGRjhcOmHGD2nErK0UKRrIN0Y3CCIyiDdWRwgiMo";

    private static String signRoot(SECP256K1.KeyPair kp, String e, String l, long seq) {
        String signed = "enrtree-root:v1 e=" + e + " l=" + l + " seq=" + seq;
        Bytes32 hash = Hash.keccak256(Bytes.wrap(signed.getBytes(StandardCharsets.UTF_8)));
        SECP256K1.Signature sig = SECP256K1.signHashed(hash, kp);
        byte[] r = padTo32(sig.r().toByteArray());
        byte[] s = padTo32(sig.s().toByteArray());
        byte[] sigBytes = new byte[65];
        System.arraycopy(r, 0, sigBytes, 0, 32);
        System.arraycopy(s, 0, sigBytes, 32, 32);
        sigBytes[64] = (byte) sig.v();
        return signed + " sig=" + Base64.getUrlEncoder().withoutPadding().encodeToString(sigBytes);
    }

    private static byte[] padTo32(byte[] in) {
        if (in.length == 32) return in;
        byte[] out = new byte[32];
        int src = in.length > 32 ? in.length - 32 : 0;
        int dst = 32 - (in.length - src);
        System.arraycopy(in, src, out, dst, in.length - src);
        return out;
    }

    /** A second address-bearing mainnet ENR (a different node than {@link #LEAF_ENR}). */
    private static final String OTHER_ENR =
            "enr:-KG4QKUnChEU8InNkAxOj6e_KZzebsvUQYJ850DJaEQAygKJb_8Y2Mv5IxDEOacUs0pkVctDN1f8CjrCfG7Vf2leulkIhGV0aDKQjJ9i_gYAAAD__________4JpZIJ2NIJpcIS8RCAQiXNlY3AyNTZrMaEC41NP_bzrL7-rq6KmsQIeTl2Nw9yvIlgEvz-Pjz2dwTmDdGNwgiOVg3VkcIIjlQ";

    /** The label a record must be served under: base32 of its keccak's first 16 bytes. */
    private static String label(String record) {
        return DnsEnrResolver.labelOf(record);
    }

    @Test
    void walksBranchAndDecodesTwoLeaves() throws Exception {
        String domain = "tree.example";
        SECP256K1.KeyPair kp = SECP256K1.KeyPair.random();

        String branch = "enrtree-branch:" + label(LEAF_ENR) + "," + label(OTHER_ENR);

        Map<String, String> records = new HashMap<>();
        records.put(domain, signRoot(kp, label(branch), "LINK", 1L));
        records.put(label(branch) + "." + domain, branch);
        records.put(label(LEAF_ENR) + "." + domain, LEAF_ENR);
        records.put(label(OTHER_ENR) + "." + domain, OTHER_ENR);

        DnsEnrResolver.TxtResolver fake = name -> {
            String v = records.get(name);
            if (v == null) throw new IllegalStateException("no record for " + name);
            return List.of(v);
        };

        DnsEnrResolver resolver = new DnsEnrResolver(fake, 100, 8);
        EnrTreeUrl url = new EnrTreeUrl(kp.publicKey(), domain);

        List<Enr> result = resolver.resolve(url);
        assertEquals(2, result.size(), "expected two leaves");
        for (Enr enr : result) {
            assertTrue(enr.tcpAddress().isPresent(), "each leaf should decode to an address-bearing ENR");
        }
    }

    @Test
    void dedupesRepeatedChildHash() throws Exception {
        String domain = "dup.example";
        SECP256K1.KeyPair kp = SECP256K1.KeyPair.random();

        String branch = "enrtree-branch:" + label(LEAF_ENR) + "," + label(LEAF_ENR);

        Map<String, String> records = new HashMap<>();
        records.put(domain, signRoot(kp, label(branch), "LINK", 1L));
        // Branch lists the same leaf twice — should still be visited once.
        records.put(label(branch) + "." + domain, branch);
        records.put(label(LEAF_ENR) + "." + domain, LEAF_ENR);

        DnsEnrResolver.TxtResolver fake = name -> {
            String v = records.get(name);
            if (v == null) throw new IllegalStateException("no record for " + name);
            return List.of(v);
        };

        DnsEnrResolver resolver = new DnsEnrResolver(fake, 100, 8);
        EnrTreeUrl url = new EnrTreeUrl(kp.publicKey(), domain);

        List<Enr> result = resolver.resolve(url);
        assertEquals(1, result.size(), "duplicate child hash should be visited once");
    }

    @Test
    void respectsDepthCap() throws Exception {
        String domain = "deep.example";
        SECP256K1.KeyPair kp = SECP256K1.KeyPair.random();

        // Root → b1 → b2 → b3 → leaf. With maxDepth=2 we should stop before the leaf.
        String b3 = "enrtree-branch:" + label(LEAF_ENR);
        String b2 = "enrtree-branch:" + label(b3);
        String b1 = "enrtree-branch:" + label(b2);
        Map<String, String> records = new HashMap<>();
        records.put(domain, signRoot(kp, label(b1), "LINK", 1L));
        records.put(label(b1) + "." + domain, b1);
        records.put(label(b2) + "." + domain, b2);
        records.put(label(b3) + "." + domain, b3);
        records.put(label(LEAF_ENR) + "." + domain, LEAF_ENR);

        DnsEnrResolver.TxtResolver fake = name -> {
            String v = records.get(name);
            if (v == null) throw new IllegalStateException("no record for " + name);
            return List.of(v);
        };

        DnsEnrResolver resolver = new DnsEnrResolver(fake, 100, 2);
        EnrTreeUrl url = new EnrTreeUrl(kp.publicKey(), domain);

        List<Enr> result = resolver.resolve(url);
        assertEquals(0, result.size(), "depth cap should prevent reaching any leaves");
    }

    /** The EIP-1459 example tree: every record hashes to the label it is served
     *  under (the vectors the Rust twin pins too). Pins the label function, so the
     *  fixtures above are not merely self-consistent. */
    @Test
    void labelsAreTheBase32OfTheAbbreviatedKeccak() {
        assertEquals("JWXYDBPXYWG6FX3GMDIBFA6CJ4", label(
                "enrtree-branch:2XS2367YHAXJFGLZHVAWLQD4ZY,H4FHT4B454P6UXFD7JCYQ5PWDY,MHTDO6TMUBRIA2XWG5LUDACK24"));
        assertEquals("2XS2367YHAXJFGLZHVAWLQD4ZY", label(
                "enr:-HW4QOFzoVLaFJnNhbgMoDXPnOvcdVuj7pDpqRvh6BRDO68aVi5ZcjB3vzQRZH2IcLBGHzo8uUN3snqmgTiE56CH3AMBgmlkgnY0iXNlY3AyNTZrMaECC2_24YYkYHEgdzxlSNKQEnHhuNAbNlMlWJxrJxbAFvA"));
    }

    @Test
    void dropsARecordThatDoesNotHashToItsLabel() throws Exception {
        String domain = "forged.example";
        SECP256K1.KeyPair kp = SECP256K1.KeyPair.random();
        String branch = "enrtree-branch:FORGEDLABEL";
        Map<String, String> records = new HashMap<>();
        records.put(domain, signRoot(kp, label(branch), "LINK", 1L));
        records.put(label(branch) + "." + domain, branch);
        // Served under a label the record does not hash to: not the tree's.
        records.put("FORGEDLABEL." + domain, LEAF_ENR);

        DnsEnrResolver.TxtResolver fake = name -> List.of(records.get(name));
        List<Enr> result = new DnsEnrResolver(fake, 100, 8)
                .resolve(new EnrTreeUrl(kp.publicKey(), domain));
        assertEquals(0, result.size(), "a record off its label is dropped");
    }

    @Test
    void theRootIsFoundAmongUnrelatedApexRecords() throws Exception {
        String domain = "apex.example";
        SECP256K1.KeyPair kp = SECP256K1.KeyPair.random();
        String branch = "enrtree-branch:" + label(LEAF_ENR);
        Map<String, String> records = new HashMap<>();
        records.put(label(branch) + "." + domain, branch);
        records.put(label(LEAF_ENR) + "." + domain, LEAF_ENR);
        String root = signRoot(kp, label(branch), "LINK", 1L);
        // The apex carries an SPF record as well; the walk must pick the root.
        DnsEnrResolver.TxtResolver fake = name ->
                name.equals(domain) ? List.of("v=spf1 -all", root) : List.of(records.get(name));

        List<Enr> result = new DnsEnrResolver(fake, 100, 8)
                .resolve(new EnrTreeUrl(kp.publicKey(), domain));
        assertEquals(1, result.size());
    }

    @Test
    void aRefusalIsRespectedAndRemembered() {
        String domain = "refused.example";
        SECP256K1.KeyPair kp = SECP256K1.KeyPair.random();
        // A resolver that refuses TXT outright — a Tor DNSPort, a filter.
        java.util.concurrent.atomic.AtomicInteger asked = new java.util.concurrent.atomic.AtomicInteger();
        DnsEnrResolver.TxtResolver refusing = name -> {
            asked.incrementAndGet();
            throw new DnsEnrResolver.RefusedText("SERVFAIL: no TXT");
        };
        DnsEnrResolver resolver = new DnsEnrResolver(refusing, 100, 8);
        List<Enr> result = resolver.resolveAllFromStrings(
                List.of("enrtree://AM5FCQLWIZX2QFPNJAP7VUERCCRNGRHWZG3YYHIUV7BVDQ5FDPRT2@nodes.example.org"),
                java.time.Duration.ofSeconds(5));
        assertTrue(result.isEmpty(), "no walk");
        assertEquals(1, asked.get(), "the root is asked once and nothing else follows");
        assertEquals("the DNS resolver did not answer the root query", resolver.lastFailure(),
                "the refusal is reported");
    }

    @Test
    void oneFailureStandsForTheWholeWalkAndIsResetByTheNext() {
        // Two trees, both refused: the status must carry ONE reason (the first),
        // not whichever tree finished last — the hosts warn on a change, so a
        // per-tree text would make it warn on every walk. It is the reason's
        // fixed words, not the resolver's message (that one is in the log).
        DnsEnrResolver.TxtResolver refusing = name -> {
            throw new DnsEnrResolver.RefusedText("SERVFAIL: no TXT at " + name);
        };
        DnsEnrResolver resolver = new DnsEnrResolver(refusing, 100, 8);
        List<String> twoTrees = List.of(
                "enrtree://AM5FCQLWIZX2QFPNJAP7VUERCCRNGRHWZG3YYHIUV7BVDQ5FDPRT2@one.example",
                "enrtree://AM5FCQLWIZX2QFPNJAP7VUERCCRNGRHWZG3YYHIUV7BVDQ5FDPRT2@two.example");
        assertTrue(resolver.resolveAllFromStrings(twoTrees, java.time.Duration.ofSeconds(5)).isEmpty());
        String first = resolver.lastFailure();
        assertNotNull(first);
        // A second walk reports the same reason, word for word (so no flicker);
        // the resolver's own message (SERVFAIL) stays out of it.
        assertEquals("the DNS resolver did not answer the root query", first);
        assertFalse(first.contains("SERVFAIL"));
        assertTrue(resolver.resolveAllFromStrings(twoTrees, java.time.Duration.ofSeconds(5)).isEmpty());
        assertEquals(first, resolver.lastFailure());

        // A walk that refuses nothing leaves no failure behind.
        DnsEnrResolver.TxtResolver answering = name -> List.of("v=spf1 -all");
        assertTrue(new DnsEnrResolver(answering, 100, 8)
                .resolveAllFromStrings(List.of("enrtree://AM5FCQLWIZX2QFPNJAP7VUERCCRNGRHWZG3YYHIUV7BVDQ5FDPRT2@one.example"),
                        java.time.Duration.ofSeconds(5))
                .isEmpty());
    }
}
