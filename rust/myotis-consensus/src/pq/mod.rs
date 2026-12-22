//! The light client after the sync committee: a verifier for the DRAFT EIP-8566
//! (PQ Orbit, EIP-8558), as written in consensus-specs pull request 6055 at commit
//! `20d16ad3f497659eea08e2bbdc651d4ff443c6a2`, `specs/_features/pq/light-client/`.
//!
//! Nothing in the engine calls this module. The specification is an open pull
//! request; sizes, field orders, generalized indices and the fork version can all
//! still change, and every value taken from it is named here or in [`types`].
//!
//! - [`xmss`]: verification of one leanXMSS signature. Keccak-256 only, no proof
//!   system and no leanVM.
//! - [`types`]: the containers, decoded from untrusted SSZ, and their roots.
//! - [`sync`]: the store and its three transitions (bootstrap, head confirmation,
//!   core set update).
//!
//! What a caller must not read into the result: a head or a core reached here is
//! CONFIRMED (two thirds of the core weight on duty in one slot), not justified and
//! not finalized. The specification reaches finality only through an epoch proof,
//! whose registry of proof systems is empty, so this module has no entry point for
//! one instead of one that always refuses.

pub mod sync;
pub mod types;
pub mod xmss;
