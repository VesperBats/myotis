//! A source of block bodies and receipts besides the peers
//! (`docs/ideas/swarm-client-part5.md`): asked first, for a block whose header the
//! reader has verified (the rule: Swarm first, then p2p). Where it hands over nothing
//! that verifies within a short budget, the peers are asked exactly as without a
//! source, and are judged by their own answers; where they fail too, the source is
//! asked once more, with more time.
//!
//! **A source is a transport, never an authority.** It hands over bytes in the shape a
//! peer's response carries them, and the reader checks them as it checks a peer's: a body
//! against the verified header's `transactionsRoot`, `ommersHash` and `withdrawalsRoot`,
//! receipts against its `receiptsRoot`. Bytes that fail are dropped, and the read fails
//! as the peers left it. The seam keeps this crate free of the source
//! itself: the engine implements it over the block dataset on Swarm (`myotis-engine`,
//! feature `swarm`) and installs it on the reader
//! ([`ElReader::set_block_source`](super::reader::ElReader::set_block_source)).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// The bytes, or `None`: not available from this source, ask the peers. Shared with the
/// source and whoever else asked for them: nobody has checked them yet, so they are held
/// once, however many wait.
pub type Answer = Pin<Box<dyn Future<Output = Option<Arc<Vec<u8>>>> + Send>>;

pub trait BlockSource: Send + Sync + 'static {
    /// Whether the source is to be asked now: a host's switch lives in the source.
    /// While it is not, every read runs as without a source.
    fn on(&self) -> bool {
        true
    }

    /// The body of block `number` with hash `hash`, as one item of an eth `BlockBodies`
    /// response: the RLP list `[transactions, ommers, withdrawals?]`.
    fn body(&self, number: u64, hash: [u8; 32]) -> Answer;

    /// The receipts of that block as one block's list of an eth/69 `Receipts` response:
    /// the RLP list of `[txType, statusOrState, cumulativeGas, logs]`.
    fn receipts(&self, number: u64, hash: [u8; 32]) -> Answer;
}
