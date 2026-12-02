package io.myotis.engines.rust;

import io.myotis.api.ports.DnsTxtLookup;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * The bridge from the host's {@link DnsTxtLookup} port to the engine's callback
 * interface (#809). Two things are pinned here: a host's {@link
 * DnsTxtLookup.Refused} becomes the engine's `null` (which it reads as "this
 * resolver said no" — it must never look like "no record", or the walk would go
 * on asking), and a host bug cannot escape into a native callback, where an
 * exception has no way back into the walk.
 *
 * <p>JNI-free: the adapter is a plain object and the port is a fake.
 */
class PortTxtLookupTest {

    @Test
    void aHostAnswerCrossesUnchanged() {
        PortRecorded port = new PortRecorded(List.of("enrtree-root:AA", "enr:-x"));
        assertEquals(List.of("enrtree-root:AA", "enr:-x"), new RustMyotisEngine.PortTxtLookup(port).txt("t.example"));
        assertEquals("t.example", port.asked, "the name must cross verbatim");
    }

    @Test
    void anEmptyAnswerIsNotARefusal() {
        // A resolver that answered "no TXT here" — the walk keeps going.
        assertEquals(List.of(), new RustMyotisEngine.PortTxtLookup(name -> List.of()).txt("t.example"));
    }

    @Test
    void aRefusalCrossesAsNull() {
        assertEquals(null, new RustMyotisEngine.PortTxtLookup(name -> {
            throw new DnsTxtLookup.Refused("SERVFAIL");
        }).txt("t.example"));
        assertNull(new RustMyotisEngine.PortTxtLookup(name -> {
            throw new DnsTxtLookup.Refused("wrapped", new java.io.IOException("boom"));
        }).txt("t.example"));
    }

    @Test
    void aHostBugCrossesAsNoAnswerRatherThanAnException() {
        assertNull(new RustMyotisEngine.PortTxtLookup(name -> {
            throw new IllegalStateException("port not ready");
        }).txt("t.example"));
        assertNull(new RustMyotisEngine.PortTxtLookup(name -> {
            throw new NullPointerException();
        }).txt("t.example"));
    }

    /** A port that records the name it was asked for. */
    private static final class PortRecorded implements DnsTxtLookup {
        private final List<String> answer;
        private String asked;

        PortRecorded(List<String> answer) {
            this.answer = answer;
        }

        @Override
        public List<String> txt(String name) {
            asked = name;
            return answer;
        }
    }
}
