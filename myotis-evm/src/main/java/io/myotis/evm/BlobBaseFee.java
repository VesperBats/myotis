package io.myotis.evm;

import io.myotis.evm.besu.EvmFactory;

import java.math.BigInteger;

/**
 * The EIP-4844 blob base fee of a block, which {@code BLOBBASEFEE} reads: EIP-4844's
 * {@code fake_exponential} over the block's own verified {@code excessBlobGas}, with the
 * update fraction of the fork the block's timestamp falls in (EIP-7840's blob schedule)
 * and the network's minimum.
 *
 * <p>The twin of the Rust engine's {@code blob_fee.rs}. The schedules are those of
 * {@code eth_blobBaseFee} ({@code BlobFees.kt} in {@code :jsonrpc-server}, which names
 * their sources). A fork that changes the fraction goes into all three, with a block in
 * {@code rust/testdata/evm/blob-base-fees.txt}, which the tests of all three read.
 */
final class BlobBaseFee {

    private BlobBaseFee() {}

    /** {from timestamp, update fraction}, ascending; a fork that is not here keeps the
     *  fraction of the one before it. Mainnet: Cancun, Prague (Osaka keeps it), BPO1, BPO2. */
    private static final long[][] MAINNET = {
            {EvmFactory.CANCUN_TIME, 3_338_477L},
            {EvmFactory.PRAGUE_TIME, 5_007_716L},
            {1_765_290_071L, 8_346_193L},
            {1_767_747_671L, 11_684_671L},
    };
    /** Sepolia: the same fractions on its own dates. */
    private static final long[][] SEPOLIA = {
            {EvmFactory.SEPOLIA_CANCUN_TIME, 3_338_477L},
            {EvmFactory.SEPOLIA_PRAGUE_TIME, 5_007_716L},
            {1_761_017_184L, 8_346_193L},
            {1_761_607_008L, 11_684_671L},
    };
    /** Gnosis and Chiado: one fraction since Cancun, over a 1 gwei minimum. */
    private static final long[][] GNOSIS = {{EvmFactory.GNOSIS_CANCUN_TIME, 1_112_826L}};
    private static final long[][] CHIADO = {{EvmFactory.CHIADO_CANCUN_TIME, 1_112_826L}};

    /**
     * The blob base fee in wei, or null where it cannot be given: a block without
     * {@code excessBlobGas}, a chain without a schedule here, a block before its Cancun,
     * or an excess whose fee passes 2^128-1, which no real header has.
     */
    static BigInteger of(BlockContext ctx) {
        Long excess = ctx.excessBlobGas();
        if (excess == null || excess < 0 || ctx.chainId().bitLength() > 31) return null;
        long minimum = 1;
        long[][] eras;
        switch (ctx.chainId().intValue()) {
            case 1 -> eras = MAINNET;
            case 11_155_111 -> eras = SEPOLIA;
            case 100 -> {
                eras = GNOSIS;
                minimum = 1_000_000_000L;
            }
            case 10_200 -> {
                eras = CHIADO;
                minimum = 1_000_000_000L;
            }
            default -> {
                return null;
            }
        }
        for (int i = eras.length - 1; i >= 0; i--) {
            if (ctx.timestamp() >= eras[i][0]) return fakeExponential(minimum, excess, eras[i][1]);
        }
        return null;
    }

    /**
     * EIP-4844's {@code fake_exponential(factor, numerator, denominator)}, exactly, or
     * null past 2^128-1. For a result below that no step passes 2^256; the terms of a
     * larger one grow until they do, so the loop is short either way.
     */
    private static BigInteger fakeExponential(long factor, long numerator, long denominator) {
        BigInteger n = BigInteger.valueOf(numerator);
        BigInteger d = BigInteger.valueOf(denominator);
        BigInteger output = BigInteger.ZERO;
        BigInteger term = BigInteger.valueOf(factor).multiply(d);
        for (long i = 1; term.signum() > 0; i++) {
            output = output.add(term);
            term = term.multiply(n);
            if (output.bitLength() > 256 || term.bitLength() > 256) return null;
            term = term.divide(d.multiply(BigInteger.valueOf(i)));
        }
        BigInteger fee = output.divide(d);
        return fee.bitLength() > 128 ? null : fee;
    }
}
