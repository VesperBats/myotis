//! A source of light-client objects besides the libp2p peers
//! (`docs/ideas/swarm-client-part4.md`): asked by the sync loop before it asks a peer,
//! for the sync-committee updates it lacks and for a finality update when its own is
//! old; and after the peers' poll, where that did not move the store, for an optimistic
//! update when its head is old.
//!
//! **A source is a transport, never an authority.** What it hands over is raw SSZ, as a
//! peer's response chunk is, and goes through the loop's own
//! [`LightClientProcessor`](myotis_consensus::LightClientProcessor): the same decode, the
//! same sync-committee signature and Merkle checks, against the committee the loop
//! holds. Bytes that fail are dropped, and the peers are asked as if the source had
//! said nothing. The seam keeps this crate free of the source itself: the engine
//! implements it over the light-client dataset on Swarm (`myotis-engine`, feature
//! `swarm`) and sets it on the chain's config ([`ChainConfig::lc_source`](crate::ChainConfig)).

use std::future::Future;
use std::pin::Pin;

/// The SSZ of one object, or `None`: not available from this source, ask the peers.
pub type Answer = Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>>;

pub trait LcSource: Send + Sync + 'static {
    /// Whether the source is to be asked at all: a host's switch lives in the source.
    /// While it is not, the loop runs as without a source, and waits for nothing.
    fn on(&self) -> bool {
        true
    }

    /// Whether the source can be asked now. `false` while it is still coming up (a node
    /// that has not found its peers): its `None` then says nothing about what it holds,
    /// and the loop neither asks it nor counts that against it.
    fn ready(&self) -> bool;

    /// A `LightClientUpdate` attested and signed in sync-committee period `period`,
    /// which carries the committee of the period after it.
    fn update(&self, period: u64) -> Answer;

    /// A `LightClientFinalityUpdate` the source holds for epoch `epoch` of the clock:
    /// one attested in that epoch or later.
    fn finality(&self, epoch: u64) -> Answer;

    /// A `LightClientOptimisticUpdate` signed at slot `slot`: the newest header the
    /// sync committee attested, without a finality proof. A source that holds none
    /// answers `None`.
    fn optimistic(&self, _slot: u64) -> Answer {
        Box::pin(async { None })
    }
}

/// Where a chain's config holds its source: empty until a host sets one, then that one
/// for good.
#[derive(Default)]
pub struct Slot(std::sync::OnceLock<std::sync::Arc<dyn LcSource>>);

impl Slot {
    /// Sets the source, unless one is set already.
    pub fn set(&self, source: std::sync::Arc<dyn LcSource>) {
        let _ = self.0.set(source);
    }

    pub fn get(&self) -> Option<&std::sync::Arc<dyn LcSource>> {
        self.0.get()
    }
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.get().is_some() { "Slot(set)" } else { "Slot(empty)" })
    }
}
