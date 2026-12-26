//! The EIP-4844 blob base fee of a block, which `BLOBBASEFEE` reads: EIP-4844's
//! `fake_exponential` over the block's own verified `excessBlobGas`, with the
//! update fraction of the fork the block's timestamp falls in (EIP-7840's blob
//! schedule) and the network's minimum.
//!
//! The schedules and the test vectors are those of `eth_blobBaseFee`
//! (`BlobFees.kt` in `:jsonrpc-server`, which names their sources) and of the
//! Java engine (`BlobBaseFee.java` in `:myotis-evm`): keep the three in step
//! whenever a fork changes the fraction.

use revm::primitives::U256;

/// `(from timestamp, update fraction)`, ascending; a fork that is not here keeps
/// the fraction of the one before it.
type Eras = &'static [(u64, u64)];

/// Mainnet: Cancun, Prague (Osaka keeps it), BPO1, BPO2.
const MAINNET: Eras = &[
    (crate::fork::CANCUN_TIME, 3_338_477),
    (crate::fork::PRAGUE_TIME, 5_007_716),
    (1_765_290_071, 8_346_193),
    (1_767_747_671, 11_684_671),
];
/// Sepolia: the same fractions on its own dates (Amsterdam keeps BPO2's).
const SEPOLIA: Eras = &[
    (crate::fork::SEPOLIA_CANCUN_TIME, 3_338_477),
    (crate::fork::SEPOLIA_PRAGUE_TIME, 5_007_716),
    (1_761_017_184, 8_346_193),
    (1_761_607_008, 11_684_671),
];
/// Gnosis and Chiado: one fraction since Cancun, over a 1 gwei minimum.
const GNOSIS: Eras = &[(crate::fork::GNOSIS_CANCUN_TIME, 1_112_826)];
const CHIADO: Eras = &[(crate::fork::CHIADO_CANCUN_TIME, 1_112_826)];

/// The blob base fee in wei. `None` where it cannot be given: a chain without a
/// schedule here, a block before its Cancun, or an excess whose fee passes
/// 2^128-1, which no real header has.
pub fn blob_base_fee(chain_id: u64, timestamp: u64, excess_blob_gas: u64) -> Option<u128> {
    let (minimum, eras) = match chain_id {
        1 => (1, MAINNET),
        11_155_111 => (1, SEPOLIA),
        100 => (1_000_000_000, GNOSIS),
        10_200 => (1_000_000_000, CHIADO),
        _ => return None,
    };
    let (_, fraction) = eras.iter().rev().find(|(from, _)| timestamp >= *from)?;
    fake_exponential(minimum, excess_blob_gas, *fraction)
}

/// EIP-4844's `fake_exponential(factor, numerator, denominator)`, exactly, or
/// `None` past 2^128-1. For a result below that no step passes 2^256, so an
/// overflow is a result that is too large; and as the terms of a larger one grow
/// until they overflow, the loop is short either way.
fn fake_exponential(factor: u64, numerator: u64, denominator: u64) -> Option<u128> {
    let (n, d) = (U256::from(numerator), U256::from(denominator));
    let mut output = U256::ZERO;
    let mut term = U256::from(factor) * d;
    let mut i = 1u64;
    while !term.is_zero() {
        output = output.checked_add(term)?;
        term = term.checked_mul(n)? / (d * U256::from(i));
        i += 1;
    }
    u128::try_from(output / d).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real blocks: `(chain, block, timestamp, excessBlobGas, fee)`, the fee being
    /// the `baseFeePerBlobGas` a full node's `eth_feeHistory` answered
    /// (`BlobFeesTest.kt` says which nodes).
    const VECTORS: [(u64, u64, u64, u64, u128); 18] = [
        (1, 22_000_000, 1_741_410_875, 22_151_168, 761),
        (1, 22_300_000, 1_745_028_923, 58_195_968, 37_202_675),
        (1, 23_600_000, 1_760_735_723, 1_966_080, 1),
        (1, 23_940_000, 1_764_855_107, 76_677_072, 4_465_024),
        (1, 23_980_000, 1_765_341_539, 134_563_573, 10_046_639),
        (1, 24_000_000, 1_765_584_371, 117_695_473, 1_331_338),
        (1, 24_200_000, 1_767_996_347, 170_475_583, 2_168_784),
        (1, 25_000_000, 1_777_637_363, 194_935_605, 17_593_154),
        (11_155_111, 5_500_000, 1_710_621_432, 80_216_064, 27_234_271_276),
        (11_155_111, 9_000_000, 1_755_386_580, 88_866_816, 50_930_759),
        (11_155_111, 9_200_000, 1_757_828_772, 123_207_680, 48_438_838_333),
        (11_155_111, 11_000_000, 1_780_724_904, 233_457_503, 475_467_791),
        (11_155_111, 11_800_000, 1_790_592_324, 208_534_403, 56_335_511),
        (11_155_111, 12_050_000, 1_793_644_908, 198_006_004, 22_880_417),
        (100, 49_080_000, 1_793_666_620, 0, 1_000_000_000),
        (10_200, 8_098_977, 1_707_210_330, 131_072, 1_124_999_975),
        (10_200, 8_098_988, 1_707_210_385, 262_144, 1_265_624_944),
        (10_200, 23_837_766, 1_793_781_760, 0, 1_000_000_000),
    ];

    #[test]
    fn the_fee_is_a_full_nodes_in_every_era() {
        for (chain, block, time, excess, fee) in VECTORS {
            assert_eq!(blob_base_fee(chain, time, excess), Some(fee), "chain {chain} block {block}");
        }
    }

    #[test]
    fn no_fee_is_made_up() {
        assert_eq!(blob_base_fee(5, 1_800_000_000, 0), None, "no schedule");
        assert_eq!(blob_base_fee(1, crate::fork::CANCUN_TIME - 1, 0), None, "before Cancun");
        assert_eq!(blob_base_fee(1, 1_800_000_000, u64::MAX), None, "an absurd excess");
        // Either side of 2^128: e^88.7 wei is the last that fits.
        assert!(blob_base_fee(1, 1_800_000_000, 88 * 11_684_671).is_some());
        assert_eq!(blob_base_fee(1, 1_800_000_000, 89 * 11_684_671), None);
    }
}
