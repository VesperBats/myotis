//! Readers of the eth2swarm datasets, without I/O: lc1 (the light client's objects), state1
//! (accounts, storage slots and code), blocks1 (headers, bodies, receipts), tx1 (transaction
//! hash to block) and addr1 (an address's transactions); and of the catalog that says where
//! they are. The caller fetches; this crate says which record to fetch next and whether what
//! came back is what was asked for. The records and the Swarm hashing are `ethswarm-format`, re-exported here.
//!
//! lc1 starts from a block root the caller trusts; the sync committees' signatures carry it
//! forward. state1's answers are proved against a state root, and blocks1's against a header,
//! that the caller already trusts. tx1's and
//! addr1's are the index publisher's claims until a block shows them.
//!
//! It builds for `wasm32-unknown-unknown`. The datasets are specified in
//! <https://github.com/VesperBats/eth2swarm/tree/28c87468a4e2e4e7fa5857ec73102f6916937a8a/docs>,
//! at the commit whose format crate this one uses.

// Re-exported so dependents name the same types.
/// The error type of this crate's reads, for a caller that names it in a signature.
pub use anyhow;
pub use ethswarm_format::{alloy_consensus, alloy_eips, alloy_primitives, alloy_rlp};
pub use ethswarm_format::{bmt, chain, feed, file, format, manifest, soc};

pub mod addr;
pub mod blocks1;
pub mod catalog;
pub mod lc1;
pub mod state1;
pub mod tx1;
