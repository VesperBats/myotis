//! state1: the account state at a block, on Swarm. The reader, over the records, tries and
//! proofs of `ethswarm-format`: accounts (`read`, at a version `vread`), storage slots and
//! code (`sread`, at a version `svread`, its small codes `codes`), step by step for a caller
//! that fetches (`step`).

pub mod codes;
pub mod read;
pub mod sread;
pub mod step;
pub mod svread;
pub mod vread;

#[cfg(any(test, feature = "testkit"))]
use ethswarm_format::state1::testkit;
pub use ethswarm_format::state1::{
    account, build, records, rlp, slice, sproof, sslice, storage, trie, versions,
};

#[cfg(any(test, feature = "testkit"))]
pub mod history;
#[cfg(any(test, feature = "testkit"))]
pub mod shistory;
#[cfg(test)]
mod synthetic;
#[cfg(test)]
mod vtests;
