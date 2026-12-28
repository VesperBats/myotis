package io.myotis.jsonrpc

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.math.BigInteger

/**
 * `eth_blobBaseFee`'s computation (#715) against full nodes: real blocks of every
 * blob fee era in `rust/testdata/evm/blob-base-fees.txt`, which says where they come
 * from and which the engines' `BLOBBASEFEE` tests read too.
 */
class BlobFeesTest {

    @Test fun matchesFullNodes_inEveryEra() {
        val blocks = File("../rust/testdata/evm/blob-base-fees.txt").readLines()
            .filter { it.isNotEmpty() && !it.startsWith("#") }
        assertTrue(blocks.size >= 20, "${blocks.size} blocks")
        for (line in blocks) {
            val (chainId, _, timestamp, excess, fee) = line.split(" ").map { it.toLong() }
            val answer = BlobFees.baseFeePerBlobGas(chainId, timestamp, excess.toULong())
            assertEquals("0x" + fee.toString(16), (answer as? BlobFees.Answer.Fee)?.hexWei, line)
        }
    }

    @Test fun bigResults_matchTheReferenceArithmetic() {
        // EIP-4844's fake_exponential in arbitrary precision, past 64 bits.
        fun reference(factor: Long, numerator: Long, denominator: Long): String {
            val d = BigInteger.valueOf(denominator)
            val n = BigInteger.valueOf(numerator)
            var i = BigInteger.ONE
            var out = BigInteger.ZERO
            var acc = BigInteger.valueOf(factor) * d
            while (acc.signum() > 0) {
                out += acc
                acc = acc * n / (d * i)
                i += BigInteger.ONE
            }
            return "0x" + (out / d).toString(16)
        }
        for ((f, n, d) in listOf(
            Triple(1L, 400_000_000L, 3_338_477L),
            Triple(1L, 1_000_000_000L, 5_007_716L),
            Triple(1_000_000_000L, 60_000_000L, 1_112_826L),
            Triple(1L, 5_000_000_000L, 11_684_671L),   // a numerator past 32 bits
            Triple(1L, 0L, 11_684_671L),
        )) {
            assertEquals(reference(f, n, d), BlobFees.fakeExponential(f, n.toULong(), d)!!.toHexQuantity(), "$f $n $d")
        }
    }

    @Test fun refusals_sayWhy() {
        val unknown = BlobFees.baseFeePerBlobGas(5, 1_800_000_000, 0uL) as BlobFees.Answer.Refused
        assertTrue(unknown.why.contains("chain 5"), unknown.why)
        val early = BlobFees.baseFeePerBlobGas(1, 1_700_000_000, 0uL) as BlobFees.Answer.Refused
        assertTrue(early.why.contains("Cancun"), early.why)
        // An excess no header could carry sums past the term cap: refused, not a hang.
        val absurd = BlobFees.baseFeePerBlobGas(1, 1_800_000_000, ULong.MAX_VALUE)
        assertTrue(absurd is BlobFees.Answer.Refused)
    }

    @Test fun bigUnsigned_hexAndArithmetic() {
        assertEquals("0x0", BigUnsigned.ZERO.toHexQuantity())
        assertEquals("0x1", BigUnsigned.of(1uL).toHexQuantity())
        assertEquals("0xffffffffffffffff", BigUnsigned.of(ULong.MAX_VALUE).toHexQuantity())
        val big = BigUnsigned.of(ULong.MAX_VALUE).times(ULong.MAX_VALUE)
        assertEquals("0x" + BigInteger("ffffffffffffffff", 16).pow(2).toString(16), big.toHexQuantity())
        assertEquals("0x100000000", BigUnsigned.of(0xffff_ffffuL).plus(BigUnsigned.of(1uL)).toHexQuantity())
        assertEquals("0x" + (BigInteger("ffffffffffffffff", 16).pow(2) / BigInteger.valueOf(7)).toString(16),
            big.div32(7u).toHexQuantity())
    }
}
