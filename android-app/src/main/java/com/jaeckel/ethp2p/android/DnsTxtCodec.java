package com.jaeckel.ethp2p.android;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Wire reading for the {@code DnsTxtLookup} port (#809).
 *
 * <p>minSdk 29 has no {@code DnsResolver.TYPE_TXT} — the {@code TYPE_*} constants
 * arrived later — so the record type travels as its IANA number and the answers
 * are read out of the raw response message the platform hands back. This class is
 * that reading, kept apart from {@link NodeService} so it stays testable without
 * the engine or a device.
 *
 * <p>It degrades instead of throwing: the message comes from the platform, and a
 * malformed tail ends the read with whatever was decoded before it. The walk then
 * sees an empty or short answer, which is a resolver fact, not a crash.
 */
final class DnsTxtCodec {

    /** TXT's IANA record type. (The class is {@code DnsResolver.CLASS_IN}, which the
     *  platform does have at minSdk 29 — only a type constant is missing.) */
    static final int RR_TYPE_TXT = 16;

    private DnsTxtCodec() {}

    /** Whether the TC bit of a DNS response is set (header byte 2, bit 0x02). A
     *  truncated answer is partial, so it is not the resolver's word on the name. */
    static boolean truncated(byte[] message) {
        return message != null && message.length > 2 && (message[2] & 0x02) != 0;
    }

    /** The TXT rdata of every answer in a DNS response message (the rcode is read
     *  separately by the caller). */
    static List<byte[]> rdata(byte[] message) {
        List<byte[]> out = new ArrayList<>();
        if (message == null || message.length < 12) return out;
        int qd = ((message[4] & 0xff) << 8) | (message[5] & 0xff);
        int an = ((message[6] & 0xff) << 8) | (message[7] & 0xff);
        int pos = 12;
        for (int q = 0; q < qd && pos < message.length; q++) {
            pos = skipName(message, pos);
            pos += 4;                       // QTYPE + QCLASS
        }
        for (int a = 0; a < an && pos + 10 <= message.length; a++) {
            pos = skipName(message, pos);
            if (pos + 10 > message.length) break;
            int type = ((message[pos] & 0xff) << 8) | (message[pos + 1] & 0xff);
            int length = ((message[pos + 8] & 0xff) << 8) | (message[pos + 9] & 0xff);
            pos += 10;
            if (pos + length > message.length) break;
            if (type == RR_TYPE_TXT) out.add(Arrays.copyOfRange(message, pos, pos + length));
            pos += length;
        }
        return out;
    }

    /** The index after a possibly-compressed name at {@code pos}. */
    static int skipName(byte[] message, int pos) {
        while (pos < message.length) {
            int len = message[pos] & 0xff;
            if (len == 0) return pos + 1;
            if ((len & 0xC0) == 0xC0) return pos + 2;     // compression pointer
            pos += len + 1;
        }
        return pos;
    }

    /** One TXT record's rdata → its text: the wire format is a sequence of
     *  length-prefixed (&lt; 256) character strings, concatenated in order. */
    static String text(byte[] rdata) {
        StringBuilder sb = new StringBuilder(rdata.length);
        int i = 0;
        while (i < rdata.length) {
            int len = rdata[i++] & 0xff;
            int end = Math.min(rdata.length, i + len);
            sb.append(new String(rdata, i, end - i, StandardCharsets.UTF_8));
            i = end;
        }
        return sb.toString();
    }
}
