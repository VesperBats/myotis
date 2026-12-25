//! Readers of the eth2swarm datasets, without I/O: blocks1 (headers, bodies, receipts), tx1
//! (transaction hash to block) and addr1 (an address's transactions). The caller fetches;
//! this crate says which record to fetch next and whether what came back is what was asked
//! for. The records and the Swarm hashing are `ethswarm-format`, re-exported here.
//!
//! blocks1's answers are proved against a header the caller already trusts. tx1's and
//! addr1's are the index publisher's claims until a block shows them.
//!
//! It builds for `wasm32-unknown-unknown`. The datasets are specified in
//! <https://github.com/VesperBats/eth2swarm/tree/7d8f4ee058d7c32a9f3c1ba4b5c68d23c3b47965/docs>,
//! at the commit whose format crate this one uses.

// Re-exported so dependents name the same types.
pub use ethswarm_format::{alloy_consensus, alloy_eips, alloy_primitives, alloy_rlp};
pub use ethswarm_format::{bmt, chain, file, format, soc};

pub mod addr;
pub mod blocks1;
pub mod tx1;
