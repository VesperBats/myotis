//! A source of where a transaction was mined, besides the scan of the newest blocks
//! (`docs/ideas/swarm-client-part5.md`): asked for a hash the scan did not find, which
//! without a source reads as not seen however old the transaction is.
//!
//! **A source is a transport, never an authority.** What it hands over are candidates:
//! a block number and a position in that block. The reader takes one only if the block
//! at that number, read and verified as every block it serves is (its header linked to
//! what the node attested, its body against that header's `transactionsRoot`), has a
//! transaction at that position whose hash is the hash asked for. A candidate that does
//! not hold is dropped, and a source that names none leaves the answer as the scan left
//! it. The seam keeps this crate free of the source itself: the engine implements it
//! over the transaction index on Swarm (`myotis-engine`, feature `swarm`) and installs
//! it on the reader ([`ElReader::set_tx_source`](super::reader::ElReader::set_tx_source)).

use std::future::Future;
use std::pin::Pin;

/// The candidates `(block, position)`, newest first (none: the source names no block
/// for this hash), or `None`: the source could not be read now.
pub type Answer = Pin<Box<dyn Future<Output = Option<Vec<(u64, u32)>>> + Send>>;

pub trait TxSource: Send + Sync + 'static {
    /// Whether the source is to be asked now: a host's switch lives in the source.
    fn on(&self) -> bool {
        true
    }

    /// Where the transaction with hash `hash` may have been mined.
    fn candidates(&self, hash: [u8; 32]) -> Answer;
}
