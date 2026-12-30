//! lc1: light-client records on Swarm. The verifier, on Myotis's light client
//! (`myotis-consensus`), over the records and postage proofs of `ethswarm-format`.

pub mod verify;

#[cfg(test)]
mod postage_tests;

pub use ethswarm_format::lc1::{batches, fill, postage, record, split_updates};
