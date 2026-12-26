//! [`BlockContext`]: the verified block-level inputs a view call runs against.
//!
//! Mirrors the Java `BlockContext`. **Every field must come from the verified
//! header** — none may be sourced locally (a local clock for `timestamp`, say,
//! would desync the fork selection from consensus). `block_number` + `timestamp`
//! select the fork (see [`crate::fork`]); the rest feed EVM opcodes.

use revm::context::BlockEnv;
use revm::context_interface::block::BlobExcessGasAndPrice;
use revm::primitives::{Address, B256, U256};

/// Verified block-level context for one view call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockContext {
    /// State root the call's proofs verify against (SNAP view root). Not a fork
    /// or opcode input — it selects the world the [`crate::database::OracleDatabase`]
    /// reads.
    pub state_root: [u8; 32],
    /// Block number: NUMBER opcode, and pre-merge fork selection.
    pub block_number: u64,
    /// The header's `parentHash`: what `BLOCKHASH(block_number - 1)` returns,
    /// and the anchor a header walk to an older `BLOCKHASH` starts from (see
    /// [`crate::database`]). `None` only for a context that never carried it
    /// (a fixture recorded before the field existed): `BLOCKHASH` of that
    /// block, and every block a header walk would reach, is then refused,
    /// never answered with a made-up hash.
    pub parent_hash: Option<[u8; 32]>,
    /// Unix-seconds timestamp: TIMESTAMP opcode, and post-merge fork selection.
    pub timestamp: u64,
    /// EIP-1559 base fee (wei): BASEFEE opcode. 0 pre-London (there is none).
    pub base_fee_per_gas: u64,
    /// Block proposer: COINBASE opcode.
    pub coinbase: [u8; 20],
    /// The header's mixHash slot = post-merge PREVRANDAO. The DIFFICULTY/PREVRANDAO
    /// opcode (0x44) reads this on every spec this engine serves (all post-merge).
    pub prev_randao: [u8; 32],
    /// EIP-155 chain id: CHAINID opcode (and the cfg chain id).
    pub chain_id: u64,
    /// Block gas limit: GASLIMIT opcode.
    pub gas_limit: u64,
    /// EIP-7843 slot number from the verified header: the SLOTNUM opcode.
    /// `None` before Amsterdam, whose headers carry no such field. The executor
    /// refuses an AMSTERDAM-spec context without it
    /// ([`EvmError::MissingSlotNumber`](crate::EvmError::MissingSlotNumber))
    /// rather than run SLOTNUM against a made-up 0, and an earlier-spec context
    /// with it ([`EvmError::UnexpectedSlotNumber`](crate::EvmError::UnexpectedSlotNumber)):
    /// an Amsterdam block the fork table does not know about.
    pub slot_number: Option<u64>,
    /// EIP-4844 `excessBlobGas` from the verified header: what the blob base fee,
    /// the BLOBBASEFEE opcode, follows from ([`Self::blob_base_fee`]). `None`
    /// before Cancun, whose headers carry no such field, and for a fixture
    /// recorded before this field existed: from Cancun on, a run that reads
    /// BLOBBASEFEE is then refused
    /// ([`EvmError::BlobBaseFeeUnknown`](crate::EvmError::BlobBaseFeeUnknown)).
    pub excess_blob_gas: Option<u64>,
}

impl BlockContext {
    /// The block's blob base fee in wei; `None` where it is not known
    /// ([`crate::blob_fee`]).
    pub fn blob_base_fee(&self) -> Option<u128> {
        crate::blob_fee::blob_base_fee(self.chain_id, self.timestamp, self.excess_blob_gas?)
    }

    /// The revm [`BlockEnv`] for this context.
    ///
    /// Post-merge (every spec this engine serves), the DIFFICULTY opcode reads
    /// `prevrandao`, so the `difficulty` field is unused and left 0 — which is also
    /// the true value in a post-merge header. It is deliberately NOT fed from the
    /// mixHash bytes: a pre-London..Paris block would then read a wrong difficulty,
    /// but such blocks aren't servable anyway (no snap state, outside the anchored
    /// head window). Add a `difficulty` field here if a pre-merge `eth_call` is
    /// ever needed.
    ///
    /// BLOBBASEFEE reads `blob_gasprice`. Where the fee is unknown the executor
    /// refuses the run that reads it, so the `0` fallback below is never
    /// observable.
    ///
    /// SLOTNUM (EIP-7843) reads `slot_num`. It is an invalid opcode before
    /// Amsterdam, so the value is never read there; from Amsterdam the executor
    /// has already refused a context without a slot, so the `0` fallback below
    /// is never observable.
    pub fn block_env(&self) -> BlockEnv {
        BlockEnv {
            number: U256::from(self.block_number),
            timestamp: U256::from(self.timestamp),
            gas_limit: self.gas_limit,
            basefee: self.base_fee_per_gas,
            beneficiary: Address::from(self.coinbase),
            difficulty: U256::ZERO,
            prevrandao: Some(B256::from(self.prev_randao)),
            slot_num: self.slot_number.unwrap_or(0),
            blob_excess_gas_and_price: Some(BlobExcessGasAndPrice {
                excess_blob_gas: self.excess_blob_gas.unwrap_or(0),
                blob_gasprice: self.blob_base_fee().unwrap_or(0),
            }),
            ..BlockEnv::default()
        }
    }
}
