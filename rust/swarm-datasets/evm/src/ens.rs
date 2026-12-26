//! ENS names in the browser's EVM (docs/wasm-evm.md, *ENS names*): Myotis's resolver walk
//! (`myotis_evm::ens`: the registry, an ENSIP-10 wildcard resolver of an ancestor, the
//! reverse record and its forward check) run over the state a [`Session`] holds.
//!
//! Myotis's walk makes one `eth_call` after another through its [`EthCaller`] and cannot
//! wait for a fetch. So a lookup here runs the walk until a call needs state the world does
//! not hold, stops it there, and answers with what that call needs; the page reads it,
//! hands it in, and runs the lookup again from the start. The calls already answered run
//! again over held state, which costs the module microseconds and the page nothing. No
//! answer comes from a walk in which a call was held back: the walk treats any failure that
//! is not a revert as an error, never as "no record" (Myotis's own rule: missing state must
//! never read as "name unregistered"), and a held-back call is reported as needs before the
//! walk's result is looked at.
//!
//! What ENS decides is ENS's own code, run as deployed: ENSv2's names resolve through the
//! wildcard resolver ENSv2 put on `eth` in the v1 registry, as any client that walks the
//! registry resolves them. A name whose resolver reverts with EIP-3668's `OffchainLookup`
//! is reported as off-chain, with what the revert names; nothing here fetches it.

use std::cell::RefCell;

use anyhow::{Result, anyhow};
use myotis_evm::{EnsError, EthCaller, EvmError, OffchainLookup, OracleError};
use serde_json::{Value, json};

use crate::{Needs, Outcome, Session, hex0x};

/// What a lookup asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// The address record (`addr`, coin 60) of a name, given normalized (ENSIP-15).
    Address(String),
    /// The primary name of an address: its reverse record, kept only if the name's own
    /// address record is the address again (the forward check).
    Name([u8; 20]),
    /// A text record (ENSIP-5: `text(node, key)`) of a name, given normalized.
    Text(String, String),
    /// The content hash record (ENSIP-7) of a name, given normalized.
    Contenthash(String),
}

/// What a lookup came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnsOutcome {
    /// The name's address, or `None`: no resolver, no address record, or a zero one.
    Address(Option<[u8; 20]>),
    /// The primary name, or `None`: no reverse record, or one whose forward check failed.
    Name(Option<String>),
    /// A text record, or `None`: none, or an empty one.
    Text(Option<String>),
    /// A content hash record (its multicodec bytes), or `None`: none, or an empty one.
    Contenthash(Option<Vec<u8>>),
    /// The resolver answers off-chain (EIP-3668): what its `OffchainLookup` names (`None`
    /// if the revert does not parse), and for a primary name the name whose forward
    /// check went off-chain (`claim`).
    Offchain {
        lookup: Option<Box<OffchainLookup>>,
        claim: Option<String>,
    },
    /// A name Myotis's walk refuses: one it cannot DNS-encode (an empty label, a label
    /// longer than 63 bytes), as ENSIP-10's `resolve(bytes,bytes)` takes the name.
    Invalid(String),
    /// A call of the walk needs this state first: hand it in and run the lookup again.
    Needs(Needs),
}

/// Myotis's [`EthCaller`] over a session: answers what the world holds, and stops the walk
/// at the first call that needs more.
struct Caller<'a> {
    session: &'a Session,
    /// Set by the first call that could not be answered: what it needs, or why it failed.
    stopped: RefCell<Option<Result<Needs>>>,
}

impl Caller<'_> {
    /// The error a stopped call gives the walk: state the walk did not get. It is never
    /// shown; [`run`] answers with what [`Caller::stopped`] holds.
    fn unavailable(&self, address: [u8; 20]) -> EvmError {
        EvmError::Oracle(OracleError::StateUnavailable {
            state_root: self.session.ctx.state_root,
            address,
            slot: None,
        })
    }
}

impl EthCaller for Caller<'_> {
    fn eth_call(&self, target: [u8; 20], calldata: &[u8]) -> Result<Vec<u8>, EvmError> {
        // Nothing runs after a stop: the walk may go on past an error it treats as an
        // answer only if it is a revert, and this is none.
        if self.stopped.borrow().is_some() {
            return Err(self.unavailable(target));
        }
        match self.session.call([0; 20], target, calldata) {
            Ok(Outcome::Done(out)) => Ok(out),
            Ok(Outcome::Reverted(data)) => Err(EvmError::Reverted { data }),
            Ok(Outcome::Needs(needs)) => {
                *self.stopped.borrow_mut() = Some(Ok(needs));
                Err(self.unavailable(target))
            }
            Err(e) => {
                *self.stopped.borrow_mut() = Some(Err(e));
                Err(self.unavailable(target))
            }
        }
    }

    fn chain_id(&self) -> u64 {
        self.session.ctx.chain_id
    }
}

/// Runs `lookup` over what `session` holds: an answer, or what it needs first. An error
/// for a lookup the module cannot run: a chain with no name tree Myotis pins (mainnet,
/// Sepolia and Holesky have ENS; Gnosis has Genome's `.gno`, with no reverse records), or
/// a call that failed for another reason than missing state.
pub fn run(session: &Session, lookup: &Lookup) -> Result<EnsOutcome> {
    if let Some(refused) = myotis_evm::ens_refusal(
        session.ctx.chain_id,
        match lookup {
            Lookup::Address(name) | Lookup::Text(name, _) | Lookup::Contenthash(name) => {
                Some(name.as_str())
            }
            Lookup::Name(_) => None,
        },
    ) {
        return Err(anyhow!("{refused}"));
    }
    let caller = Caller {
        session,
        stopped: RefCell::new(None),
    };
    let result = match lookup {
        Lookup::Address(name) => {
            myotis_evm::resolve_address(&caller, name).map(EnsOutcome::Address)
        }
        Lookup::Name(address) => {
            myotis_evm::reverse_resolve(&caller, *address).map(EnsOutcome::Name)
        }
        Lookup::Text(name, key) => {
            myotis_evm::resolve_text(&caller, name, key).map(EnsOutcome::Text)
        }
        Lookup::Contenthash(name) => {
            myotis_evm::resolve_contenthash(&caller, name).map(EnsOutcome::Contenthash)
        }
    };
    // A stopped walk's result is not an answer, whatever the walk made of the stop.
    if let Some(stopped) = caller.stopped.into_inner() {
        return stopped.map(EnsOutcome::Needs);
    }
    match result {
        Ok(o) => Ok(o),
        Err(EnsError::OffchainLookup {
            lookup,
            reverse_claim,
            ..
        }) => Ok(EnsOutcome::Offchain {
            lookup,
            claim: reverse_claim,
        }),
        Err(EnsError::InvalidName(why)) => Ok(EnsOutcome::Invalid(why.to_string())),
        Err(e) => Err(anyhow!("{e}")),
    }
}

/// An outcome as JSON: `{status: "done", address}` (`0x` hex or null), `{status: "done",
/// name}` or `{status: "done", text}` (a string or null), `{status: "done", contenthash}`
/// (`0x` hex or null), `{status: "offchain", lookup, claim}` (`lookup` null when the
/// revert does not parse, else `{sender, urls, callData, callback, extraData}`),
/// `{status: "invalid", reason}`, or the needs of [`crate::outcome_json`].
pub fn outcome_json(session: &Session, o: &EnsOutcome) -> Value {
    match o {
        EnsOutcome::Address(a) => json!({ "status": "done", "address": a.map(|a| hex0x(&a)) }),
        EnsOutcome::Name(n) => json!({ "status": "done", "name": n }),
        EnsOutcome::Text(t) => json!({ "status": "done", "text": t }),
        EnsOutcome::Contenthash(c) => {
            json!({ "status": "done", "contenthash": c.as_ref().map(|c| hex0x(c)) })
        }
        EnsOutcome::Offchain { lookup, claim } => json!({
            "status": "offchain",
            "lookup": lookup.as_ref().map(|l| json!({
                "sender": hex0x(&l.sender),
                "urls": l.urls,
                "callData": hex0x(&l.call_data),
                "callback": hex0x(&l.callback_function),
                "extraData": hex0x(&l.extra_data),
            })),
            "claim": claim,
        }),
        EnsOutcome::Invalid(reason) => json!({ "status": "invalid", "reason": reason }),
        EnsOutcome::Needs(n) => crate::outcome_json(session.world(), &Outcome::Needs(n.clone())),
    }
}

#[cfg(test)]
#[path = "ens_tests.rs"]
mod tests;
