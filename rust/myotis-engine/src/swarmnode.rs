//! The embedded Swarm node, one for the whole engine (`docs/ideas/swarm-client-plan.md`).
//! The address history started it for itself until the other datasets' readers needed it
//! too; this module now decides about it for all of them:
//!
//! - **Which network** it joins: [`set_network`] (Swarm mainnet unless a host's settings
//!   name a local one, which today only the address history's settings can).
//! - **When it runs:** it starts on the first read that needs it ([`node`]), and stops when
//!   no reader wants it any more ([`set_wanted`]), when the chains go idle, and when Tor
//!   routing is turned on ([`stop`]): the node does not route through Tor, so no Swarm
//!   connection may outlive that switch. A node replaced for another network is stopped at
//!   once, also for reads still holding it.
//!
//! Without the `swarm` feature there is no node: [`stop`] does nothing, and the settings
//! are kept for nobody.

use std::sync::Mutex;

/// The Swarm network the node joins.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Network {
    /// Swarm mainnet, through its published bootnodes.
    #[default]
    Mainnet,
    /// A local network: its network id and the multiaddrs of its nodes.
    Dev { network_id: u64, bootnodes: Vec<String> },
}

/// A reader of the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reader {
    /// The address history (addr1).
    History,
    /// The state reader (state1).
    #[cfg_attr(not(feature = "swarm"), allow(dead_code))]
    State,
}

struct Wanted {
    #[cfg_attr(not(feature = "swarm"), allow(dead_code))]
    network: Network,
    history: bool,
    state: bool,
}

static WANTED: Mutex<Wanted> = Mutex::new(Wanted { network: Network::Mainnet, history: false, state: false });

/// Whether Tor routing is on (the node would bypass it).
pub(crate) fn tor_on() -> bool {
    #[cfg(feature = "tor")]
    {
        myotis_net::el::tor::is_enabled()
    }
    #[cfg(not(feature = "tor"))]
    {
        false
    }
}

/// Sets the network the node joins. A running node of another network is replaced by the
/// next read ([`node`]), not here.
pub fn set_network(network: Network) {
    if let Ok(mut wanted) = WANTED.lock() {
        wanted.network = network;
    }
}

/// The network set.
#[cfg(feature = "swarm")]
pub fn network() -> Network {
    WANTED.lock().map(|w| w.network.clone()).unwrap_or_default()
}

/// Says whether `reader` may read through the node (its settings allow a read at all). The
/// node stops when no reader wants it any more: nothing may be read then, so no node keeps
/// running, with its connections and timers, for it.
pub fn set_wanted(reader: Reader, wanted: bool) {
    let none = match WANTED.lock() {
        Ok(mut w) => {
            match reader {
                Reader::History => w.history = wanted,
                Reader::State => w.state = wanted,
            }
            !w.history && !w.state
        }
        Err(_) => false,
    };
    if none {
        stop();
    }
}

#[cfg(feature = "swarm")]
mod running {
    use super::Network;
    use myotis_swarm::{SwarmConfig, SwarmNode};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    /// Why no node was handed out.
    #[derive(Debug)]
    pub enum StartError {
        /// Tor routing is on: nothing is read from Swarm, for good while it stays on.
        Tor,
        /// The settings cannot work (a bootnode that is no multiaddr): permanent.
        Refused(String),
        /// The node did not start, or its lock is poisoned: retryable.
        Retry(String),
    }

    struct Running {
        network: Network,
        node: Arc<SwarmNode>,
        started: Instant,
    }

    static NODE: Mutex<Option<Running>> = Mutex::new(None);

    /// Stop the node, if one runs: at once, also for reads still holding it, so that no Swarm
    /// request outlives the switch that asked for this.
    pub fn stop() {
        if let Ok(mut slot) = NODE.lock() {
            if let Some(running) = slot.take() {
                running.node.stop();
                tracing::info!("Swarm reader stopped");
            }
        }
    }

    /// The node for the network set ([`super::set_network`]), started (or restarted for
    /// another network) on first use, and the instant it started: a fresh node answers "no
    /// usable peers yet" for its first seconds, and what a reader remembers about a node (the
    /// address history's head hints) ends with it.
    pub fn node() -> Result<(Arc<SwarmNode>, Instant), StartError> {
        let network = super::network();
        let mut slot = NODE.lock().map_err(|_| StartError::Retry("Swarm reader lock poisoned".into()))?;
        // Checked under the lock: Tor turned on between a caller's own check and here (its
        // stop() found no node) must not see one started now.
        if super::tor_on() {
            return Err(StartError::Tor);
        }
        // One whose task has ended serves nobody: replaced like one of another network.
        if !slot.as_ref().is_some_and(|r| r.network == network && r.node.is_running()) {
            let cfg = match &network {
                Network::Mainnet => SwarmConfig::mainnet(),
                Network::Dev { network_id, bootnodes } => {
                    let addrs = bootnodes
                        .iter()
                        .map(|b| b.parse().map_err(|_| StartError::Refused(format!("invalid bootnode multiaddr '{b}'"))))
                        .collect::<Result<Vec<_>, _>>()?;
                    SwarmConfig::dev(*network_id, addrs)
                }
            };
            // The node of another network stops now, also for reads still holding it:
            // dropping the slot's `Arc` alone would leave it connected, and out of `stop()`'s
            // reach, until the last of them ended.
            if let Some(old) = slot.take() {
                old.node.stop();
            }
            let node = SwarmNode::start(cfg).map_err(|e| StartError::Retry(format!("Swarm reader did not start: {e}")))?;
            *slot = Some(Running { network, node: Arc::new(node), started: Instant::now() });
        }
        let running = slot.as_ref().expect("set above");
        Ok((Arc::clone(&running.node), running.started))
    }

    /// The node that runs now, if one does, of whichever network: never starts one.
    pub fn current() -> Option<(Network, Arc<SwarmNode>)> {
        let slot = NODE.lock().ok()?;
        slot.as_ref().map(|r| (r.network.clone(), Arc::clone(&r.node)))
    }

    /// The running node of Swarm mainnet, which alone holds the datasets.
    pub fn mainnet() -> Option<Arc<SwarmNode>> {
        current().and_then(|(network, node)| (network == Network::Mainnet && node.is_running()).then_some(node))
    }

    /// Whether a node runs (is held here).
    #[cfg(test)]
    pub fn running() -> bool {
        NODE.lock().map(|s| s.is_some()).unwrap_or(false)
    }
}

#[cfg(feature = "swarm")]
pub use running::{current, mainnet, node, stop, StartError};

#[cfg(all(feature = "swarm", test))]
pub use running::running;

/// No node in this build: nothing to stop.
#[cfg(not(feature = "swarm"))]
pub fn stop() {}
