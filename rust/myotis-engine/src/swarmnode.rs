//! The embedded Swarm node, one for the whole engine (`docs/ideas/swarm-client-plan.md`,
//! part 1). The address history started it for itself until the other datasets' readers
//! needed it too. One thing changed with the move: a node replaced for another network is
//! stopped at once, also for reads still holding it ([`node`]).
//!
//! It starts on the first read that needs it and stops when the chains go idle or Tor
//! routing is turned on: the node does not route through Tor, so no Swarm connection may
//! outlive that switch.
//!
//! Still the address history's to decide, until a second reader uses the node (the plan's
//! part 2): which network it joins (`addrhist::Config::network`), and a stop when the
//! history's settings name no importer. `host.rs` reaches [`stop`] through
//! `addrhist::chains_idle` and `addrhist::tor_switched_on`.

use crate::addrhist::Network;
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

/// The node for `network`, started (or restarted for another network) on first use, and the
/// instant it started: a fresh node answers "no usable peers yet" for its first seconds, and
/// what a reader remembers about a node (the address history's head hints) ends with it.
pub fn node(network: &Network) -> Result<(Arc<SwarmNode>, Instant), StartError> {
    let mut slot = NODE.lock().map_err(|_| StartError::Retry("Swarm reader lock poisoned".into()))?;
    // Checked under the lock: Tor turned on between a caller's own check and here (its
    // stop() found no node) must not see one started now.
    if crate::addrhist::tor_on() {
        return Err(StartError::Tor);
    }
    if slot.as_ref().map(|r| &r.network) != Some(network) {
        let cfg = match network {
            Network::Mainnet => SwarmConfig::mainnet(),
            Network::Dev { network_id, bootnodes } => {
                let addrs = bootnodes
                    .iter()
                    .map(|b| b.parse().map_err(|_| StartError::Refused(format!("invalid bootnode multiaddr '{b}'"))))
                    .collect::<Result<Vec<_>, _>>()?;
                SwarmConfig::dev(*network_id, addrs)
            }
        };
        // The node of another network stops now, also for reads still holding it: dropping
        // the slot's `Arc` alone would leave it connected, and out of `stop()`'s reach, until
        // the last of them ended.
        if let Some(old) = slot.take() {
            old.node.stop();
        }
        let node = SwarmNode::start(cfg).map_err(|e| StartError::Retry(format!("Swarm reader did not start: {e}")))?;
        *slot = Some(Running { network: network.clone(), node: Arc::new(node), started: Instant::now() });
    }
    let running = slot.as_ref().expect("set above");
    Ok((Arc::clone(&running.node), running.started))
}

/// Whether a node runs (is held here).
#[cfg(test)]
pub fn running() -> bool {
    NODE.lock().map(|s| s.is_some()).unwrap_or(false)
}
