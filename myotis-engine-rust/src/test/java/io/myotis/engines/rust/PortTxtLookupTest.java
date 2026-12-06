package io.myotis.engines.rust;

import io.myotis.api.ports.DnsTxtLookup;
import org.junit.jupiter.api.Test;
import uniffi.myotis_engine.HostTxtException;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The bridge from the host's {@link DnsTxtLookup} port to the engine's callback
 * interface (#809). What is pinned here: a host's {@link DnsTxtLookup.Refused}
 * becomes the engine's `null` (which it reads as "this resolver said no" — it
 * must never look like "no record", or the walk would go on asking), and
 * anything a host throws crosses as {@link HostTxtException}, never as a raw
 * exception: only that type is lifted by the binding, and the ones that are not
 * end in a panic of the (abort-on-panic) engine.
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
    void aHostBugCrossesAsTheEnginesErrorType() {
        assertEquals("port not ready", assertThrows(HostTxtException.Host.class,
                () -> new RustMyotisEngine.PortTxtLookup(name -> {
                    throw new IllegalStateException("port not ready");
                }).txt("t.example")).getReason());
    }

    @Test
    void aNullAnswerCrossesAsNoAnswer() {
        assertNull(new RustMyotisEngine.PortTxtLookup(name -> null).txt("t.example"));
    }

    @Test
    void aCheckedExceptionCrossesToo() {
        // Kotlin hosts need not declare anything; a checked exception is as likely
        // here as a RuntimeException (a timed future.get), and Java can only throw
        // it through a helper — the port declares no throws.
        assertEquals("boom", assertThrows(HostTxtException.Host.class,
                () -> new RustMyotisEngine.PortTxtLookup(new PortChecked(new IOException("boom")))
                        .txt("t.example")).getReason());
    }

    @Test
    void anErrorCrossesToo() {
        // Not a kotlin.Exception: the binding's own catch would miss it entirely.
        assertEquals("not implemented", assertThrows(HostTxtException.Host.class,
                () -> new RustMyotisEngine.PortTxtLookup(name -> {
                    throw new AssertionError("not implemented");
                }).txt("t.example")).getReason());
    }

    @Test
    void nullElementsAreDroppedBeforeTheMarshal() {
        // The list is lowered after txt() has returned: a null element would be an
        // NPE in the binding, past every catch on the host side.
        assertEquals(List.of("a", "b"), new RustMyotisEngine.PortTxtLookup(
                name -> Arrays.asList("a", null, "b")).txt("t.example"));
        List<String> withNull = new ArrayList<>();
        withNull.add("only");
        withNull.add(null);
        assertEquals(List.of("only"), new RustMyotisEngine.PortTxtLookup(name -> withNull).txt("t.example"));
    }

    /** A port that throws a checked exception, as a Kotlin host may. */
    private static final class PortChecked implements DnsTxtLookup {
        private final IOException thrown;

        PortChecked(IOException thrown) {
            this.thrown = thrown;
        }

        @Override
        public List<String> txt(String name) {
            return PortTxtLookupTest.<RuntimeException>sneak(thrown);
        }
    }

    /** The same trick the adapter needs for its own throw. */
    @SuppressWarnings("unchecked")
    private static <T extends Throwable> List<String> sneak(IOException e) throws T {
        throw (T) e;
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
