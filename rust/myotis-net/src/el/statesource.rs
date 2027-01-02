//! A source of state besides the peers (`docs/ideas/swarm-client-part3.md`): asked before a
//! proof is fetched, for the state at a block the engine already chose and whose state root
//! the light client attested.
//!
//! The seam keeps this crate free of the source itself: the engine implements it over the
//! state dataset on Swarm (`myotis-engine`, feature `swarm`) and installs it on the reader
//! ([`ElReader::set_state_source`](super::reader::ElReader::set_state_source)).
//!
//! **What a source answers is verified by the source, against the root it is given**, to
//! the same bar as a proof from a peer: the value is the one the trie under that root
//! holds. The reader gives it only roots the anchor attests, and labels the answer with its
//! own `verifyMethod`. A source never chooses the block: for a read it cannot answer (the
//! block is not in its data, the read did not end in time, anything failed its checks) it
//! says so, and the peers are asked for the same block.

use std::future::Future;
use std::pin::Pin;

pub use super::activity::AccountValues;

/// `verifyMethod` of an answer from a [`StateSource`]: the value was rebuilt to the
/// attested state root from the state dataset on Swarm, not proven by a peer's proof.
pub const VERIFY_SWARM_STATE: &str = "swarmState";

/// For a read of the latest state, a source's newest block older than this, by the
/// block's own timestamp, is stale: the peers are asked (the owner's decision of
/// 2026-12-26, `.claude/agent/data-sources.md`). A host may set a shorter limit, never a
/// longer one ([`StateSource::latest_max_age_secs`]): this is the longest.
pub const STALE_AFTER_SECS: u64 = 60;

/// An answer, or `None`: not available from this source, ask the peers.
pub type Answer<T> = Pin<Box<dyn Future<Output = Option<T>> + Send>>;

pub trait StateSource: Send + Sync + 'static {
    /// Whether the source is to be asked now: a host's switch lives in the source.
    /// While it is not, every read runs as without a source.
    fn on(&self) -> bool {
        true
    }

    /// Whether reads are asked of this source first now: not while it is switched off,
    /// nor while it is left alone because it does not deliver
    /// ([`sourcegate`](super::sourcegate)). `latest` is served at the source's block only
    /// while it is.
    fn open(&self) -> bool {
        self.on()
    }

    /// Lets a source that is left alone try itself at `block` with `state_root`, a block it
    /// says it holds, if a try is due. (A read of the latest data cannot be the try: it is
    /// then at the light client's head, which a source on Swarm does not hold yet.)
    fn try_at(&self, _state_root: [u8; 32], _block: u64) {}

    /// Whether `block` is only a little newer than what this source holds so far, so that it
    /// cannot answer there yet. Only for the measurement of [`crate::quiet`].
    fn ahead(&self, _block: u64) -> bool {
        false
    }

    /// Forgets that it did not deliver: the node or the settings behind it changed.
    fn start_over(&self) {}

    /// How old, by its timestamp, the block may be that this source answers the latest
    /// data from: [`STALE_AFTER_SECS`] at most, less where the host prefers the peers'
    /// newer block, 0 for never (the peers alone answer the latest data).
    fn latest_max_age_secs(&self) -> u64 {
        STALE_AFTER_SECS
    }

    /// The account `address` in the state under `state_root`, the state root of block
    /// `block`: its values, with `exists` false for an account the state does not hold.
    /// `None` when this source cannot say.
    fn account(&self, state_root: [u8; 32], block: u64, address: [u8; 20]) -> Answer<AccountValues>;

    /// The value at the raw 32-byte storage `position` of `address` in that state, big
    /// endian without leading zeros (empty: the slot holds none), with the account it was
    /// proved against. A slot of an account the state does not hold is empty. `None` when
    /// this source cannot say.
    fn storage(&self, state_root: [u8; 32], block: u64, address: [u8; 20], position: [u8; 32]) -> Answer<(AccountValues, Vec<u8>)>;

    /// The code of `address` in that state (empty: none). The caller holds the account's
    /// code hash already and checks the bytes against it. `None` when this source cannot
    /// say.
    fn code(&self, state_root: [u8; 32], block: u64, address: [u8; 20]) -> Answer<Vec<u8>>;
}
