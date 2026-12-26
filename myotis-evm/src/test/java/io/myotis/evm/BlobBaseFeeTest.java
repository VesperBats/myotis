package io.myotis.evm;

import io.myotis.evm.besu.EvmFactory;
import io.myotis.evm.world.AccountState;
import io.myotis.evm.world.FixtureSnapStateOracle;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.HexFormat;
import java.util.concurrent.ExecutionException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** {@link BlobBaseFee} and the {@code BLOBBASEFEE} opcode: the twins of the Rust
 *  engine's {@code blob_fee} and {@code blobbasefee_*} tests. */
class BlobBaseFeeTest {

    /** Real blocks: {chain, block, timestamp, excessBlobGas, fee}, the fee being the
     *  {@code baseFeePerBlobGas} a full node's {@code eth_feeHistory} answered
     *  ({@code BlobFeesTest.kt} says which nodes). */
    private static final long[][] VECTORS = {
            {1L, 22_000_000L, 1_741_410_875L, 22_151_168L, 761L},
            {1L, 22_300_000L, 1_745_028_923L, 58_195_968L, 37_202_675L},
            {1L, 23_600_000L, 1_760_735_723L, 1_966_080L, 1L},
            {1L, 23_940_000L, 1_764_855_107L, 76_677_072L, 4_465_024L},
            {1L, 23_980_000L, 1_765_341_539L, 134_563_573L, 10_046_639L},
            {1L, 24_000_000L, 1_765_584_371L, 117_695_473L, 1_331_338L},
            {1L, 24_200_000L, 1_767_996_347L, 170_475_583L, 2_168_784L},
            {1L, 25_000_000L, 1_777_637_363L, 194_935_605L, 17_593_154L},
            {11_155_111L, 5_500_000L, 1_710_621_432L, 80_216_064L, 27_234_271_276L},
            {11_155_111L, 9_000_000L, 1_755_386_580L, 88_866_816L, 50_930_759L},
            {11_155_111L, 9_200_000L, 1_757_828_772L, 123_207_680L, 48_438_838_333L},
            {11_155_111L, 11_000_000L, 1_780_724_904L, 233_457_503L, 475_467_791L},
            {11_155_111L, 11_800_000L, 1_790_592_324L, 208_534_403L, 56_335_511L},
            {11_155_111L, 12_050_000L, 1_793_644_908L, 198_006_004L, 22_880_417L},
            {100L, 49_080_000L, 1_793_666_620L, 0L, 1_000_000_000L},
            {10_200L, 8_098_977L, 1_707_210_330L, 131_072L, 1_124_999_975L},
            {10_200L, 8_098_988L, 1_707_210_385L, 262_144L, 1_265_624_944L},
            {10_200L, 23_837_766L, 1_793_781_760L, 0L, 1_000_000_000L},
    };

    private static final Address TARGET = Address.fromHex("0x3333333333333333333333333333333333333333");
    /** BLOBBASEFEE, returned as one word. */
    private static final byte[] READS_THE_FEE = HexFormat.of().parseHex("4a60005260206000f3");

    @Test
    void theFeeIsAFullNodesInEveryEra() {
        for (long[] v : VECTORS) {
            assertEquals(BigInteger.valueOf(v[4]), ctx(v[0], v[1], v[2], v[3]).blobBaseFee(),
                    "chain " + v[0] + " block " + v[1]);
        }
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
