package com.jaeckel.ethp2p.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import org.junit.Test;

/**
 * The TXT reply reader of the {@code DnsTxtLookup} port (#809): minSdk 29 has no
 * {@code DnsResolver.TYPE_TXT}, so the engine's answer is parsed out of the raw
 * response message here. The fixtures are hand-built wire packets — an
 * EIP-1459 tree only ever carries ASCII TXT records, so no IDN or compression
 * corner beyond the pointer that follows.
 *
 * <p>The parser is fed by the platform, so it must degrade rather than throw: a
 * malformed tail ends the read with whatever was decoded before it, which the
 * walk then treats as the resolver's (possibly empty) answer.
 */
public class DnsTxtCodecTest {

    @Test
    public void aTxtAnswerIsConcatenatedAndABranchIsRead() {
        byte[] message = message(
                answer("ab.mainnet.ethdisco.net", 16, txt("enr:-x", "enrtree-")));
        List<byte[]> rdata = DnsTxtCodec.rdata(message);
        assertEquals(1, rdata.size());
        // One record is a sequence of length-prefixed segments; the walk needs
        // them joined, in order, without the length bytes.
        assertEquals("enr:-xenrtree-", DnsTxtCodec.text(rdata.get(0)));
    }

    @Test
    public void everyAnswerOfTypeTxtIsReadAndOtherTypesAreSkipped() {
        byte[] message = message(
                answer("a.example", 16, txt("first")),
                answer("a.example", 28, new byte[] {1, 2, 3, 4}),   // AAAA
                answer("a.example", 16, txt("second")));
        List<byte[]> rdata = DnsTxtCodec.rdata(message);
        assertEquals(2, rdata.size());
        assertEquals("first", DnsTxtCodec.text(rdata.get(0)));
        assertEquals("second", DnsTxtCodec.text(rdata.get(1)));
    }

    @Test
    public void aCompressedAnswerNameIsFollowed() {
        // 0xC00C is a pointer to offset 12, the question's own name: legal for an
        // answer, and the common shape of a real response.
        byte[] message = message(answerAtPointer(txt("enrtree-root:AA")));
        List<byte[]> rdata = DnsTxtCodec.rdata(message);
        assertEquals(1, rdata.size());
        assertEquals("enrtree-root:AA", DnsTxtCodec.text(rdata.get(0)));
    }

    @Test
    public void aTruncatedOrMalformedMessageYieldsWhatWasReadNotAnException() {
        assertEquals(0, DnsTxtCodec.rdata(null).size());
        assertEquals(0, DnsTxtCodec.rdata(new byte[0]).size());
        assertEquals(0, DnsTxtCodec.rdata(new byte[12]).size());
        byte[] good = message(answer("a.example", 16, txt("kept")));
        // Cut inside the rdata: the record's length runs past the end.
        byte[] cut = Arrays.copyOf(good, good.length - 3);
        List<byte[]> rdata = DnsTxtCodec.rdata(cut);
        assertEquals(0, rdata.size());
    }

    @Test
    public void theTruncationBitIsTheResponsesOwn() {
        byte[] message = message(answer("a.example", 16, txt("x")));
        assertFalse(DnsTxtCodec.truncated(message));
        message[2] |= 0x02;
        assertTrue(DnsTxtCodec.truncated(message));
        assertFalse(DnsTxtCodec.truncated(null));
        assertFalse(DnsTxtCodec.truncated(new byte[1]));
    }

    @Test
    public void anEmptyTxtRecordHasEmptyText() {
        assertEquals("", DnsTxtCodec.text(new byte[0]));
        // Zero-length segments (a record of "" — what a stripped answer looks like).
        assertEquals("", DnsTxtCodec.text(new byte[] {0, 0}));
    }

    // ---- fixture builders ----

    /** A response message with one question (a.example, TXT) and [answers]. */
    private static byte[] message(byte[]... answers) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0x12);                          // id
        out.write(0x34);
        out.write(0x81);                          // QR, RD, RA
        out.write(0x80);                          // rcode NOERROR
        out.write(0);
        out.write(1);                             // QDCOUNT
        out.write(0);
        out.write(answers.length);                // ANCOUNT
        out.write(0);
        out.write(0);                             // NSCOUNT
        out.write(0);
        out.write(0);                             // ARCOUNT
        name(out, "a.example");
        out.write(0);
        out.write(16);                            // QTYPE TXT
        out.write(0);
        out.write(1);                             // QCLASS IN
        for (byte[] a : answers) out.writeBytes(a);
        return out.toByteArray();
    }

    /** An answer whose owner name is given in full (uncompressed). */
    private static byte[] answer(String owner, int type, byte[] rdata) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        name(out, owner);
        out.writeBytes(type(type, rdata));
        return out.toByteArray();
    }

    /** An answer whose owner name is the compression pointer to the question. */
    private static byte[] answerAtPointer(byte[] rdata) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0xC0);
        out.write(0x0C);
        out.writeBytes(type(16, rdata));
        return out.toByteArray();
    }

    /** TYPE, CLASS, TTL, RDLENGTH and the rdata. */
    private static byte[] type(int type, byte[] rdata) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(0);
        out.write(type);
        out.write(0);
        out.write(1);                             // CLASS IN
        out.writeBytes(new byte[4]);              // TTL
        out.write(rdata.length >> 8);
        out.write(rdata.length & 0xff);
        out.writeBytes(rdata);
        return out.toByteArray();
    }

    /** TXT rdata: each text as its own length-prefixed character-string. */
    private static byte[] txt(String... texts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String t : texts) {
            byte[] bytes = t.getBytes(StandardCharsets.US_ASCII);
            out.write(bytes.length);
            out.writeBytes(bytes);
        }
        return out.toByteArray();
    }

    private static void name(ByteArrayOutputStream out, String name) {
        for (String label : name.split("\\.")) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            out.write(bytes.length);
            out.writeBytes(bytes);
        }
        out.write(0);
    }
}
