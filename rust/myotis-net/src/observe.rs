//! An opt-in tap on the wire, for measurements (docs/how-it-works/p2p-overhead.md): what each
//! message was, how many bytes it took, and when a peer came and went.
//!
//! [`crate::traffic`] answers "how many bytes", per layer, for every host. This module
//! answers "for what", and only for a program that asks: [`set`] installs one observer for the
//! process, which the measuring build does (`myotis-engine/src/measure.rs`, feature `measure`) and
//! no release host. Without one, a message costs one atomic load.
//!
//! The observer is called on the network tasks: it must be quick and must not block.

use std::sync::OnceLock;

/// Something seen on the wire.
#[derive(Clone, Copy)]
pub enum Event<'a> {
    /// One message, or one datagram.
    Message {
        proto: Proto<'a>,
        /// We sent it (else: received it).
        sent: bool,
        /// RLPx: the whole frame. discv4: the datagram's payload. Req/resp and gossip: the
        /// message as the protocol carries it (compressed), without libp2p's own framing.
        bytes: usize,
    },
    /// A peer's connection changed state.
    Peer { layer: Layer, addr: &'a dyn std::fmt::Display, id: &'a dyn std::fmt::Display, change: PeerChange },
}

/// What a message belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto<'a> {
    /// A discv4 datagram, by packet type (0 = too short to say).
    Discv4(u8),
    /// The ECIES auth (sent) or ack (received).
    RlpxHandshake,
    /// An RLPx frame by message code. `eth_version` places the snap codes, which start
    /// behind eth's; 0 while the versions are still being agreed (Hello, Status).
    Rlpx { code: u64, eth_version: u64 },
    /// A req/resp stream by protocol id. `response` tells its two halves apart.
    ReqResp { protocol: &'a str, response: bool },
    /// A gossipsub message by topic.
    Gossip(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    El,
    Cl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerChange {
    /// EL: pooled (handshake done, same network, serves snap). CL: libp2p connected.
    Connected,
    /// The dial failed, or the transport's handshake did.
    DialFailed,
    /// EL only: it answered and is of no use (another network, no snap, too many peers).
    Unusable,
    /// A connected peer is gone, whichever side ended it.
    Disconnected,
}

static OBSERVER: OnceLock<fn(Event<'_>)> = OnceLock::new();

/// Install the process's observer. False if there is one already: it stays.
pub fn set(observer: fn(Event<'_>)) -> bool {
    OBSERVER.set(observer).is_ok()
}

#[inline]
pub(crate) fn message(proto: Proto<'_>, sent: bool, bytes: usize) {
    if let Some(observer) = OBSERVER.get() {
        observer(Event::Message { proto, sent, bytes });
    }
}

#[inline]
pub(crate) fn peer(layer: Layer, addr: &dyn std::fmt::Display, id: &dyn std::fmt::Display, change: PeerChange) {
    if let Some(observer) = OBSERVER.get() {
        observer(Event::Peer { layer, addr, id, change });
    }
}

/// A node's public key, shown as its enode id: formatted only if an observer asks.
#[derive(Clone, Copy)]
pub(crate) struct NodeId(pub(crate) [u8; 64]);

impl std::fmt::Display for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// Reports a peer as connected now, and as gone when dropped: held by whatever lives exactly
/// as long as the connection does.
pub(crate) struct PeerGuard {
    layer: Layer,
    addr: std::net::SocketAddr,
    id: NodeId,
}

impl PeerGuard {
    pub(crate) fn connected(layer: Layer, addr: std::net::SocketAddr, id: NodeId) -> PeerGuard {
        peer(layer, &addr, &id, PeerChange::Connected);
        PeerGuard { layer, addr, id }
    }
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        peer(self.layer, &self.addr, &self.id, PeerChange::Disconnected);
    }
}
