package io.myotis.evm;

import io.myotis.evm.besu.EvmFactory;
import io.myotis.evm.world.AccountState;
import io.myotis.evm.world.FixtureSnapStateOracle;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.ExecutionException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@link BlobBaseFee} and the {@code BLOBBASEFEE} opcode: the twins of the Rust
 *  engine's {@code blob_fee} and {@code blobbasefee_*} tests. */
class BlobBaseFeeTest {

    private static final Address TARGET = Address.fromHex("0x3333333333333333333333333333333333333333");
    /** BLOBBASEFEE, returned as one word. */
    private static final byte[] READS_THE_FEE = HexFormat.of().parseHex("4a60005260206000f3");

    /** Real blocks and a full node's fee for each, shared by the tests of all three
     *  tables (the file says where they come from). */
    @Test
    void theFeeIsAFullNodesInEveryEra() throws Exception {
        int blocks = 0;
        for (String line : Files.readAllLines(Path.of("../rust/testdata/evm/blob-base-fees.txt"))) {
            if (line.isEmpty() || line.startsWith("#")) continue;
            long[] v = Arrays.stream(line.split(" ")).mapToLong(Long::parseLong).toArray();
            assertEquals(BigInteger.valueOf(v[4]), ctx(v[0], v[1], v[2], v[3]).blobBaseFee(), line);
            blocks++;
        }
        assertTrue(blocks >= 20, blocks + " blocks");
    }

    @Test
    void noFeeIsMadeUp() {
        assertNull(ctx(1, 25_000_000, 1_800_000_000, null).blobBaseFee(), "no excessBlobGas");
        assertNull(ctx(5, 25_000_000, 1_800_000_000, 0L).blobBaseFee(), "no schedule");
        assertNull(ctx(1, 19_000_000, EvmFactory.CANCUN_TIME - 1, 0L).blobBaseFee(), "before Cancun");
        assertNull(ctx(1, 25_000_000, 1_800_000_000, Long.MAX_VALUE).blobBaseFee(), "an absurd excess");
        assertNull(ctx(1, 25_000_000, 1_800_000_000, 89 * 11_684_671L).blobBaseFee(), "past 2^128");
    }

    @Test
    void theOpcodeReadsTheBlocksOwnFee() throws Exception {
        BlockContext block = ctx(1, 25_000_000, 1_777_637_363, 194_935_605L);
        for (EvmExecutor executor : executors(READS_THE_FEE)) {
            byte[] out = executor.callView(TARGET, new byte[0], block).get();
            assertEquals(BigInteger.valueOf(17_593_154), new BigInteger(1, out));
        }
    }

    @Test
    void theOpcodeWithoutAKnownFeeIsRefused() throws Exception {
        BlockContext block = ctx(1, 25_000_000, 1_777_637_363, null);
        // The second code reads it in an inner call whose outcome the outer frame ignores.
        for (String code : new String[]{"4a60005260206000f3", "3660125760006000600160005f305af150005b4a"}) {
            for (EvmExecutor executor : executors(HexFormat.of().parseHex(code))) {
                var failure = assertThrows(ExecutionException.class,
                        () -> executor.callView(TARGET, new byte[0], block).get());
                var error = assertInstanceOf(EvmExecutionException.class, failure.getCause()).error();
                assertEquals(new EvmExecutionError.BlobBaseFeeUnknown(25_000_000), error);
                assertInstanceOf(EvmExecutionError.Refusal.class, error);
            }
        }
        // A call that does not read it needs no fee.
        for (EvmExecutor executor : executors(new byte[]{0x00})) {
            assertEquals(0, executor.callView(TARGET, new byte[0], block).get().length);
        }
        // Before Cancun the opcode is invalid, not refused.
        var early = assertThrows(ExecutionException.class, () -> executors(READS_THE_FEE)[0]
                .callView(TARGET, new byte[0], ctx(1, 17_500_000, EvmFactory.CANCUN_TIME - 1, null)).get());
        assertInstanceOf(EvmExecutionError.Halted.class,
                assertInstanceOf(EvmExecutionException.class, early.getCause()).error());
    }

    private static EvmExecutor[] executors(byte[] code) {
        var oracle = FixtureSnapStateOracle.builder()
                .account(new AccountState(TARGET, 1L, BigInteger.ZERO, FixtureSnapStateOracle.codeHashOf(code)))
                .bytecode(code)
                .build();
        return new EvmExecutor[]{new DefaultEvmExecutor(oracle), new PrefetchingEvmExecutor(new DefaultEvmExecutor(oracle))};
    }

    private static BlockContext ctx(long chain, long number, long time, Long excess) {
        return new BlockContext(new byte[32], number, time, BigInteger.valueOf(7), Address.ZERO,
                new byte[32], BigInteger.valueOf(chain), 30_000_000L, excess);
    }
}
