package com.jaeckel.ethp2p.networking.dns;

import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Which status reason a walk failure becomes (#809). The status is the
 * wallet's, so it carries only the engine's own fixed words — never the record
 * as received, which is a stranger's text at that point — while the message
 * with the excerpt stays in the log.
 *
 * <p>{@code DnsEnrResolver.reasonOf} decides by exception type and message
 * prefix; the messages are {@code parseAndVerifyRoot}'s and the port bridge's,
 * so they must not drift out from under it. The Rust twin has the same test
 * ({@code parse_root_errors_have_a_kind}).
 */
class DnsEnrResolverReasonTest {

    @Test
    void aMissingRootRecordIsNoRoot() {
        assertEquals(DnsEnrResolver.Reason.NO_ROOT, DnsEnrResolver.reasonOf(
                new IllegalStateException("no enrtree-root TXT record at tree.test")));
    }

    @Test
    void aRecordThatDoesNotParseIsMalformed() {
        for (String message : new String[] {
                "not an enrtree-root:v1 record: enrtree-branch:AAAA",
                "root record missing sig= field",
                "root missing e/l/seq: enrtree-root:v1 e=A",
                "expected 65-byte signature, got 3",
        }) {
            assertEquals(DnsEnrResolver.Reason.MALFORMED,
                    DnsEnrResolver.reasonOf(new IllegalArgumentException(message)), message);
        }
    }

    @Test
    void aSignatureThatDoesNotVerifyIsReportedAsThat() {
        assertEquals(DnsEnrResolver.Reason.BAD_SIGNATURE, DnsEnrResolver.reasonOf(
                new IllegalStateException("root signature does not match tree public key")));
    }

    @Test
    void aRefusedRootQueryIsALookupFailure() {
        assertEquals(DnsEnrResolver.Reason.LOOKUP, DnsEnrResolver.reasonOf(
                new DnsEnrResolver.RefusedText("SERVFAIL: no TXT at tree.test")));
        // A host port or dnsjava throwing something else arrives wrapped as one:
        // the root query did not come back.
        assertEquals(DnsEnrResolver.Reason.LOOKUP, DnsEnrResolver.reasonOf(
                new DnsEnrResolver.RefusedText("timed out", new IOException("timed out"))));
    }
}
