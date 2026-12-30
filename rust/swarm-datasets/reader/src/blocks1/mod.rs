//! blocks1 (`docs/blocks1.md`): what a reader decides (`read`), over the records, beacon
//! branches, bodies and receipts of `ethswarm-format`.

pub mod read;

pub use ethswarm_format::blocks1::{
    MIN_TX_GAS, beacon, body, codec, layout, max_transactions, receipts,
};
