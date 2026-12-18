//! ENS resolution (EL-C-5) over verified `eth_call`s.
//!
//! On a chain where ENS deployed its Universal Resolver (mainnet, Sepolia), every
//! record and the primary name are resolved THROUGH it (owner's decision,
//! 2026-12-17): `resolve(dnsName, recordCall)` and `reverse(address, 60)`, ENS's own
//! contract deciding how a name finds its resolver (v1 registry, ENSIP-10 wildcards,
//! ENSv2's registries, ENSIP-19 default primary names) and, for a primary name,
//! running the forward check. A later ENS change is an upgrade of that contract,
//! not a change here. Every call still runs against verified state.
//!
//! Elsewhere (Genome's `.gno` names on Gnosis Chain), and wherever an [`EthCaller`]
//! names no Universal Resolver ([`EthCaller::universal_resolver`]), the Java
//! `EnsResolver`'s direct registry-walk resolves: find the resolver for the name (or
//! an ancestor, for ENSIP-10 wildcard), detect a wildcard/extended resolver via
//! `supportsInterface`, then call the record method (`addr(bytes32)`, …) directly
//! (legacy) or wrap it in `resolve(bytes,bytes)` (ENSIP-10). Every step is an
//! `eth_call` against verified state, abstracted behind [`EthCaller`] so both paths
//! are unit-testable without a node. Ownership ([`resolve_ownership`]) reads the
//! registries directly and asks the Universal Resolver only whether ENSv2 decides a
//! name (#671).
//!
//! Scope: forward records ([`resolve_address`] and the other `resolve_*`
//! record types), [`resolve_ownership`], and reverse resolution
//! ([`reverse_resolve`], forward-verified through the full forward path).
//! CCIP-Read: an `OffchainLookup` revert surfaces as the distinguishable
//! [`EnsError::OffchainLookup`] carrying the decoded tuple (never folded into
//! "no record"); the HOST drives the gateway — HTTP stays outside this crate —
//! and re-enters through [`ccip_callback`] (EL-C-5-3).
//!
//! Both engines fail closed: a NON-revert failure (state unavailable, halt)
//! during the walk or the `supportsInterface` probe propagates — as
//! [`EnsError::Call`] here, as a failed future from the Java `walkResolver` /
//! `decodeSupportsInterface` — and only a revert continues the walk or reads as
//! "not extended". Missing state must never read as "name unregistered".

mod abi;
mod name;

pub use name::{dns_encode, namehash, namehash_from};

use crate::block::BlockContext;
use crate::error::EvmError;
use crate::executor::EvmExecutor;

/// The ENS registry, identical on every EIP-137 network.
const REGISTRY: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x2E, 0x07, 0x4e, 0xC6, 0x9A, 0x0d, 0xFb, 0x29, 0x97, 0xBA,
    0x6C, 0x7d, 0x2e, 0x1e,
];

/// ENS's Universal Resolver proxy, the same address on mainnet and Sepolia:
/// `0xeEeEEEeE14D718C2B47D9923Deab1335E144EeEe`. Every record and primary name is
/// resolved through it where it is pinned (owner's decision, 2026-12-17), and ownership
/// asks it whether ENSv2 decides a name (#671).
const UNIVERSAL_RESOLVER: [u8; 20] = [
    0xee, 0xee, 0xee, 0xee, 0x14, 0xd7, 0x18, 0xc2, 0xb4, 0x7d, 0x99, 0x23, 0xde, 0xab, 0x13, 0x35,
    0xe1, 0x44, 0xee, 0xee,
];

/// `IExtendedResolver` (ENSIP-10 wildcard) ERC-165 interface id.
const EXTENDED_RESOLVER_INTERFACE_ID: [u8; 4] = [0x90, 0x61, 0xb9, 0x23];

/// The `.eth` BaseRegistrar (ERC-721 of the second-level names), the same
/// address on mainnet and Sepolia (verified against both chains' `ens()`):
/// `0x57f1887a8BF19b14fC0dF6Fd9B2acc9Af147eA85`.
const BASE_REGISTRAR: [u8; 20] = [
    0x57, 0xf1, 0x88, 0x7a, 0x8b, 0xf1, 0x9b, 0x14, 0xfc, 0x0d, 0xf6, 0xfd, 0x9b, 0x2a, 0xcc, 0x9a,
    0xf1, 0x47, 0xea, 0x85,
];

/// ENSv2's v1 mirror per chain (`ENSV1Resolver`): the resolver ENSv2 sets for a
/// name not migrated yet, which resolves it through the v1 registry. Pinned, not
/// recognised by its `REGISTRY_V1()` getter alone: a name's ENSv2 owner sets its
/// resolver and could deploy one that answers that getter too (#672 review).
/// Sepolia `0x322B7581cA210a69c6D0e0D7c88a7688D2789Cb0` (ENS's deployments page,
/// and the resolver ENSv2 names for every unmigrated name probed, 2026-10-19).
/// Mainnet `0x394d8eb4a4fdf599384deab25f31d111d755c398` (ENSv2 live there since
/// block 26,284,289; ENS's deployments page, the resolver ENSv2 names for every
/// unmigrated name probed, its `REGISTRY_V1()` the v1 registry, 2026-11-26).
/// None where ENSv2 is not live.
fn ensv1_mirror(chain_id: u64) -> Option<[u8; 20]> {
    match chain_id {
        1 => Some([
            0x39, 0x4d, 0x8e, 0xb4, 0xa4, 0xfd, 0xf5, 0x99, 0x38, 0x4d, 0xea, 0xb2, 0x5f, 0x31,
            0xd1, 0x11, 0xd7, 0x55, 0xc3, 0x98,
        ]),
        11155111 => Some([
            0x32, 0x2b, 0x75, 0x81, 0xca, 0x21, 0x0a, 0x69, 0xc6, 0xd0, 0xe0, 0xd7, 0xc8, 0x8a,
            0x76, 0x88, 0xd2, 0x78, 0x9c, 0xb0,
        ]),
        _ => None,
    }
}

/// The NameWrapper per chain — the ERC-1155 a wrapped name's registry owner
/// points at; its `ownerOf(uint256(node))` is the user behind it. Verified by
/// each contract's `ens()` / `registrar()` answers. None on a chain without one.
/// Mainnet `0xD4416b13d2b3a9aBae7AcD5D6C2BbDBE25686401`, Sepolia
/// `0x0635513f179D50A207757E05759CbD106d7dFcE8`.
fn name_wrapper(chain_id: u64) -> Option<[u8; 20]> {
    match chain_id {
        1 => Some([
            0xd4, 0x41, 0x6b, 0x13, 0xd2, 0xb3, 0xa9, 0xab, 0xae, 0x7a, 0xcd, 0x5d, 0x6c, 0x2b,
            0xbd, 0xbe, 0x25, 0x68, 0x64, 0x01,
        ]),
        11155111 => Some([
            0x06, 0x35, 0x51, 0x3f, 0x17, 0x9d, 0x50, 0xa2, 0x07, 0x75, 0x7e, 0x05, 0x75, 0x9c,
            0xbd, 0x10, 0x6d, 0x7d, 0xfc, 0xe8,
        ]),
        _ => None,
    }
}

/// Genome's `.gno` names on Gnosis Chain (chain id 100): a SPACE ID deployment —
/// an ENS fork with the same registry/resolver interfaces — whose names hash
/// under a per-TLD root node instead of ENS's zero root. Java `EnsAddresses`
/// twin (`GNOSIS_GENOME_*`, sources and on-chain cross-check documented there).
pub const GENOME_TLD: &str = "gno";

/// Genome's SID registry on Gnosis Chain: `0x5dC881dDA4e4a8d312be3544AD13118D1a04Cb17`.
const GENOME_REGISTRY: [u8; 20] = [
    0x5d, 0xc8, 0x81, 0xdd, 0xa4, 0xe4, 0xa8, 0xd3, 0x12, 0xbe, 0x35, 0x44, 0xad, 0x13, 0x11, 0x8d,
    0x1a, 0x04, 0xcb, 0x17,
];

/// Genome's `.gno` registrar ("Base", ERC-721, token id = labelhash, the `.eth`
/// BaseRegistrar's `ownerOf`/`nameExpires`/`GRACE_PERIOD`):
/// `0x942fcaf68a0c264d5447b03a2011b395a899f2d3`.
const GENOME_REGISTRAR: [u8; 20] = [
    0x94, 0x2f, 0xca, 0xf6, 0x8a, 0x0c, 0x26, 0x4d, 0x54, 0x47, 0xb0, 0x3a, 0x20, 0x11, 0xb3, 0x95,
    0xa8, 0x99, 0xf2, 0xd3,
];

/// `namehash("")` of the Genome tree on Gnosis Chain:
/// `0xc4a8c56f9b0096f720f38bd557d30306dbd78f7751d277e05f062d1b85912a63`.
pub const GENOME_ROOT: [u8; 32] = [
    0xc4, 0xa8, 0xc5, 0x6f, 0x9b, 0x00, 0x96, 0xf7, 0x20, 0xf3, 0x8b, 0xd5, 0x57, 0xd3, 0x03, 0x06,
    0xdb, 0xd7, 0x8f, 0x77, 0x51, 0xd2, 0x77, 0xe0, 0x5f, 0x06, 0x2d, 0x1b, 0x85, 0x91, 0x2a, 0x63,
];

/// One name tree: where its registry lives, the node its empty name hashes to,
/// its second-level registrar, and — for a single-TLD tree — the only TLD it
/// serves. Selected by chain id ([`Namespace::for_chain`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Namespace {
    registry: [u8; 20],
    root: [u8; 32],
    /// The TLD whose second-level names `registrar` registers.
    registrar_tld: &'static str,
    registrar: [u8; 20],
    /// `Some(tld)` = refuse every name outside `.tld` (Genome); `None` = any (ENS).
    required_tld: Option<&'static str>,
    /// The Universal Resolver that resolves records and primary names and tells
    /// whether ENSv2 decides a name (ENS only; Genome has none).
    universal_resolver: Option<[u8; 20]>,
}

impl Namespace {
    /// The name tree a chain resolves: ENS on mainnet (1), Sepolia (11155111)
    /// and retired Holesky (17000), Genome on Gnosis Chain (100), and NONE
    /// elsewhere — Chiado
    /// (10200) included. The Java `EnsResolver.forChainId` twin, which throws
    /// for the same chains; the catalog's `hasEns` is pinned to this table by
    /// `myotis-engine`'s catalog tests. `None` is a refusal
    /// ([`NO_NAME_SERVICE`]), never a fallback: mainnet's registry address
    /// holds nothing on another chain, so resolving there would answer a
    /// well-formed "no record" the caller cannot tell from a real one.
    pub fn for_chain(chain_id: u64) -> Option<Namespace> {
        match chain_id {
            100 => Some(Namespace {
                registry: GENOME_REGISTRY,
                root: GENOME_ROOT,
                registrar_tld: GENOME_TLD,
                registrar: GENOME_REGISTRAR,
                required_tld: Some(GENOME_TLD),
                universal_resolver: None,
            }),
            // Holesky (17000) is retired and not hosted, but stays an ENS chain
            // here as in the Java table, which still pins it.
            1 | 11_155_111 | 17_000 => Some(Namespace {
                registry: REGISTRY,
                root: [0u8; 32],
                registrar_tld: "eth",
                registrar: BASE_REGISTRAR,
                required_tld: None,
                universal_resolver: Some(UNIVERSAL_RESOLVER),
            }),
            _ => None,
        }
    }

    /// [`Namespace::for_chain`], refusing a chain without a tree.
    fn of_chain(chain_id: u64) -> Result<Namespace, EnsError> {
        Self::for_chain(chain_id).ok_or(EnsError::Unsupported(NO_NAME_SERVICE))
    }

    /// Whether this tree serves `name`: any name for ENS; for a single-TLD tree
    /// only `x.tld` (one trailing root dot allowed). Java `servesName` twin.
    pub fn serves(&self, name: &str) -> bool {
        let Some(tld) = self.required_tld else { return true };
        let lower = name.to_lowercase();
        let n = lower.strip_suffix('.').unwrap_or(&lower);
        n.len() > tld.len() + 1 && n.ends_with(tld) && n.as_bytes()[n.len() - tld.len() - 1] == b'.'
    }

    /// `name`'s node in this tree, refusing a name outside a single-TLD tree —
    /// `vitalik.eth` hashed under the Genome root is no one's name, and "no
    /// record" would hide the mistake.
    fn node(&self, name: &str) -> Result<[u8; 32], EnsError> {
        if !self.serves(name) {
            return Err(EnsError::Unsupported(ONLY_GNO_NAMES));
        }
        Ok(namehash_from(&self.root, name))
    }

    /// Whether reverse (`address → name`) resolution is served: ENS only.
    pub fn serves_reverse(&self) -> bool {
        self.required_tld.is_none()
    }
}

/// The refusal a query on `chain_id` gets before any state is touched: a name
/// outside the chain's tree (`name`), or a reverse lookup (`name` = None) where
/// the tree has none. `None` = the query can be tried. Hosts and the reader call
/// it first so a refused query costs no EVM setup and no AUTO-ladder retry.
pub fn refusal(chain_id: u64, name: Option<&str>) -> Option<EnsError> {
    let ns = match Namespace::of_chain(chain_id) {
        Ok(ns) => ns,
        Err(refused) => return Some(refused),
    };
    match name {
        Some(n) if !ns.serves(n) => Some(EnsError::Unsupported(ONLY_GNO_NAMES)),
        Some(_) => None,
        None if !ns.serves_reverse() => Some(EnsError::Unsupported(NO_GNO_REVERSE)),
        None => None,
    }
}

/// The ERC-3668 `OffchainLookup(address,string[],bytes,bytes4,bytes)` revert
/// selector — an offchain (CCIP-Read) name announcing itself.
const OFFCHAIN_LOOKUP_SELECTOR: [u8; 4] = [0x55, 0x6f, 0x18, 0x30];

/// An ENS resolution failure. `Ok(None)` from the resolver means "no record"
/// (absent name, zero address, non-wildcard ancestor); `EnsError` is a hard
/// failure — including an offchain name, which is DISTINGUISHABLE from "no
/// record" (mirrors the Java `decodeOutcome`, which rethrows an `OffchainLookup`
/// revert rather than folding it into empty).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnsError {
    /// The name is malformed (empty/oversized label).
    InvalidName(&'static str),
    /// The resolver reverted with ERC-3668 `OffchainLookup`: the record resolves
    /// OFFCHAIN via a CCIP-Read gateway. Carries the decoded 5-tuple (when the
    /// revert body parsed) so the HOST can drive the gateway and re-enter via
    /// the callback (EL-C-5-3 — HTTP stays outside this crate by design).
    /// `wrapped` = the ORIGINAL dispatch went through the ENSIP-10 `resolve()`
    /// wrap, so whichever callback round finally answers must bytes-unwrap its
    /// return; it describes the original call's decode contract, NOT where this
    /// particular revert occurred, and is therefore carried unchanged through
    /// callback rounds. A tuple that fails to parse is `lookup: None` — still
    /// distinguishable from "no record".
    ///
    /// `reverse_claim` names the step of a reverse lookup the revert came from.
    /// `Some(name)`: forward-verifying `name`, the claim the reverse record
    /// already made — the round answers `name`'s ADDRESS record, which the
    /// continuation compares with the queried address
    /// ([`reverse_forward_answer`]). `None`: any other lookup, a reverse one's
    /// claim read included, whose round answers the queried record itself.
    OffchainLookup {
        lookup: Option<Box<OffchainLookup>>,
        wrapped: bool,
        reverse_claim: Option<String>,
    },
    /// A resolution `eth_call` failed for a non-revert reason (state unavailable,
    /// halt, unsupported chain), or the Universal Resolver reported that a gateway
    /// behind its batch gateway failed (then carrying that revert). A plain revert
    /// is treated as "no record", not an error.
    Call(EvmError),
    /// The query is outside what this engine can answer for this chain — a
    /// non-`.gno` name on Gnosis Chain, or a reverse lookup there (Genome keeps
    /// reverse records outside the tree this resolver reads), refused before any
    /// call; or the ownership of a name ENSv2 decides ([`ENSV2_OWNERSHIP`]),
    /// refused once chain state shows it. Never answered as "no record".
    Unsupported(&'static str),
}

/// Whether `chain_id` has a name tree ([`Namespace::for_chain`]); every other
/// chain is refused by [`refusal`] and by each resolution entry point.
pub fn has_name_tree(chain_id: u64) -> bool {
    Namespace::for_chain(chain_id).is_some()
}

/// The refusal for a name query on a chain with no pinned name tree.
pub const NO_NAME_SERVICE: &str = "no name service is pinned for this chain";

/// The refusal for a non-`.gno` name on Gnosis Chain (Java `EnsResolver` uses the
/// same words).
pub const ONLY_GNO_NAMES: &str = "only .gno names resolve on Gnosis Chain";
/// The refusal for a reverse lookup on Gnosis Chain (Java parity).
pub const NO_GNO_REVERSE: &str = "reverse resolution is not supported for .gno names";

/// The ownership refusal for a name ENSv2 decides (#671): the v1 registry and
/// registrar no longer speak for it, and this engine does not read ENSv2's
/// registries yet. A name neither ENSv2 nor v1 holds is not refused but answered
/// as nothing on chain ([`Decider::Nobody`]). Answering from v1 would show a name
/// registered in ENSv2 as unowned, or a stale v1 holder as its owner.
pub const ENSV2_OWNERSHIP: &str =
    "ENSv2 decides this name's ownership, and this engine does not read ENSv2 yet";

/// The decoded ERC-3668 `OffchainLookup(address,string[],bytes,bytes4,bytes)`
/// revert body (Java `OffchainLookupRevert` twin — same bounds: body ≥ 160
/// bytes, ≤ 32 URLs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffchainLookup {
    /// The callback TARGET (Java parity: the callback is sent to the tuple's
    /// sender, and no sender==callee check is made — a lying resolver can only
    /// redirect its own callback).
    pub sender: [u8; 20],
    /// Gateway URL templates (`{sender}` / `{data}` substitution — host-side).
    pub urls: Vec<String>,
    /// The data for the gateway request.
    pub call_data: Vec<u8>,
    /// The 4-byte callback selector on `sender`.
    pub callback_function: [u8; 4],
    /// Opaque state echoed into the callback.
    pub extra_data: Vec<u8>,
}

impl std::fmt::Display for EnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnsError::InvalidName(why) => write!(f, "invalid ENS name: {why}"),
            EnsError::OffchainLookup { .. } => write!(
                f,
                "name resolves offchain (ERC-3668 OffchainLookup); a CCIP-Read gateway round is required"
            ),
            EnsError::Call(e) => write!(f, "ENS resolution call failed: {e}"),
            EnsError::Unsupported(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for EnsError {}

/// Who holds a name and for how long — the registry and, for a `.eth`
/// second-level name, the BaseRegistrar, read directly (no resolver involved).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnsOwnership {
    /// The `.eth` registrant: the BaseRegistrar's token owner, seen through the
    /// NameWrapper when it holds the token. None for a subname, an unregistered
    /// name, or an expired one (`ownerOf` reverts from the expiry on, grace
    /// period included).
    pub registrant: Option<[u8; 20]>,
    /// The manager: the registry owner, seen through the NameWrapper when the
    /// name is wrapped. None when the registry holds no owner.
    pub manager: Option<[u8; 20]>,
    /// The registry owner is this chain's NameWrapper.
    pub wrapped: bool,
    /// The registry's resolver for the exact name (no parent walk), if any.
    pub resolver: Option<[u8; 20]>,
    /// `nameExpires` (unix seconds) for a `.eth` second-level name; None for a
    /// subname or an unregistered name.
    pub expires_at: Option<u64>,
    /// The registrar's `GRACE_PERIOD` (seconds past `expires_at` in which only
    /// the registrant may renew), read alongside `expires_at`.
    pub grace_period: Option<u64>,
}

/// The verified-`eth_call` capability the resolver reads through. Implemented for
/// the real [`EvmExecutor`] via [`ExecutorCaller`]; mocked in tests.
pub trait EthCaller {
    /// A from-less view call to `target` with `calldata`. A revert surfaces as
    /// `Err(EvmError::Reverted { .. })` (the resolver treats that as "no record").
    fn eth_call(&self, target: [u8; 20], calldata: &[u8]) -> Result<Vec<u8>, EvmError>;

    /// The chain the calls run against — selects the name tree
    /// ([`Namespace::for_chain`]). Required, so no caller can silently hash a
    /// Gnosis name into the ENS tree; [`ExecutorCaller`] reports its block's id.
    fn chain_id(&self) -> u64;

    /// The Universal Resolver that resolves records and primary names on this
    /// chain, or `None` for the registry walk: by default the chain's pinned one
    /// ([`Namespace::for_chain`]: mainnet, Sepolia, retired Holesky; none for
    /// Genome). A test of the walk's own semantics overrides it with `None`.
    fn universal_resolver(&self) -> Option<[u8; 20]> {
        Namespace::for_chain(self.chain_id()).and_then(|ns| ns.universal_resolver)
    }
}

/// Binds an [`EvmExecutor`] + [`BlockContext`] as an [`EthCaller`] (anonymous
/// zero-sender view calls, which is what ENS registry/resolver reads are).
pub struct ExecutorCaller<'a> {
    pub executor: &'a EvmExecutor,
    pub ctx: &'a BlockContext,
}

impl EthCaller for ExecutorCaller<'_> {
    fn eth_call(&self, target: [u8; 20], calldata: &[u8]) -> Result<Vec<u8>, EvmError> {
        self.executor.call_view(target, calldata, self.ctx)
    }

    fn chain_id(&self) -> u64 {
        self.ctx.chain_id
    }
}

struct ResolverInfo {
    resolver: [u8; 20],
    /// The resolver was found for the exact name (not an ancestor).
    exact: bool,
    /// The resolver implements `IExtendedResolver` (ENSIP-10 wildcard).
    extended: bool,
}

/// Resolve `name` to its ENS address record, or `Ok(None)` when there is no
/// (onchain) address record.
pub fn resolve_address(
    caller: &dyn EthCaller,
    name: &str,
) -> Result<Option<[u8; 20]>, EnsError> {
    let node = Namespace::of_chain(caller.chain_id())?.node(name)?;
    let inner = abi::encode_call_bytes32("addr(bytes32)", &node);
    let Some(raw) = resolve_record(caller, name, &inner)? else {
        return Ok(None);
    };
    // A zero address is "no record", not an answer. decode_address is stricter
    // than the Java decoder (a dirty upper-12-byte word → None rather than
    // slicing the trailing 20) — deliberately fail-safe for a fund-destination.
    Ok(decode_address_answer(&raw))
}

/// Read who holds `name`: the registry's `owner(node)` and `resolver(node)`,
/// then for a second-level name of the tree's registrar TLD (`x.eth`; `x.gno`
/// on Gnosis Chain) the registrar's `ownerOf`,
/// `nameExpires` and `GRACE_PERIOD`, each unwrapped through this chain's
/// NameWrapper where it is the holder. `Ok(None)` = nothing on chain for the
/// name (no registry owner or resolver, no registrar token, no expiry). A
/// reverting `ownerOf` (an expired or never registered token) is "no
/// registrant", never an error. The name is validated and hashed exactly as the
/// record reads validate and hash it (`dns_encode`, `namehash`), so this read
/// and the record reads of one input answer about the same node.
/// On a chain without a known NameWrapper a wrapped name's holders read as the
/// wrapper contract itself and `wrapped` stays false — the chain's own answer.
/// A name ENSv2 decides is refused ([`ENSV2_OWNERSHIP`], #671): v1's registry
/// and registrar would read it as unowned or name a stale holder. A name ENSv2
/// registers nothing for and names no resolver for is `Ok(None)` when v1 holds
/// nothing either, and refused when v1 still does (a stale entry).
pub fn resolve_ownership(
    caller: &dyn EthCaller,
    name: &str,
) -> Result<Option<EnsOwnership>, EnsError> {
    // The record reads' own validation (an empty label, more than one trailing dot)
    // and their node: namehash lowercases as it hashes, and keeps a trailing dot as
    // an empty label — so "x.eth." is the three-label node the records look at, not
    // the 2LD's, and the registrar is asked only for a two-label .eth name.
    let dns = dns_encode(name)?;
    let lower = name.to_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    // The tree and the wrapper come from the CALLER's chain, like every other
    // read here: the caller's executor is the state being read. There is no
    // separate chain id argument (#737): one that disagreed with the caller
    // would either be silently ignored or hash the name into one tree and read
    // through another chain's state, a well-formed wrong answer.
    let chain_id = caller.chain_id();
    let ns = Namespace::of_chain(chain_id)?;
    let node = ns.node(name)?;
    let wrapper = name_wrapper(chain_id);
    let decider = match ns.universal_resolver {
        // ENSv2 is asked about the name `dns` spells, the one the Universal
        // Resolver answers for: without a trailing root dot's empty label.
        Some(ur) => decider(caller, ur, ns.registry, &dns, labels.strip_suffix(&[""]).unwrap_or(&labels))?,
        None => Decider::V1,
    };
    if decider == Decider::Ensv2 {
        return Err(EnsError::Unsupported(ENSV2_OWNERSHIP));
    }

    let owner =
        call_address(caller, ns.registry, &abi::encode_call_bytes32("owner(bytes32)", &node))?;
    let resolver =
        call_address(caller, ns.registry, &abi::encode_call_bytes32("resolver(bytes32)", &node))?;
    let wrapped = matches!((owner, wrapper), (Some(o), Some(w)) if o == w);
    let manager = match (wrapped, wrapper) {
        (true, Some(w)) => {
            call_address(caller, w, &abi::encode_call_bytes32("ownerOf(uint256)", &node))?
        }
        _ => owner,
    };

    let (registrant, expires_at, grace_period) = if labels.len() == 2 && labels[1] == ns.registrar_tld {
        let label_hash = myotis_core::keccak::keccak256(labels[0].as_bytes());
        let token_owner = call_address(
            caller,
            ns.registrar,
            &abi::encode_call_bytes32("ownerOf(uint256)", &label_hash),
        )?;
        let registrant = match (token_owner, wrapper) {
            (Some(t), Some(w)) if t == w => manager,
            (other, _) => other,
        };
        let expires = call_u64(
            caller,
            ns.registrar,
            &abi::encode_call_bytes32("nameExpires(uint256)", &label_hash),
        )?
        .filter(|e| *e > 0);
        let grace = match expires {
            Some(_) => call_u64(caller, ns.registrar, &abi::encode_call_no_args("GRACE_PERIOD()"))?,
            None => None,
        };
        (registrant, expires, grace)
    } else {
        (None, None, None)
    };

    if owner.is_none() && resolver.is_none() && registrant.is_none() && expires_at.is_none() {
        return Ok(None);
    }
    // ENSv2 holds nothing for the name, but v1 still does: a stale entry (an
    // expired name ENSv2 does not carry), not v1's to answer for.
    if decider == Decider::Nobody {
        return Err(EnsError::Unsupported(ENSV2_OWNERSHIP));
    }
    Ok(Some(EnsOwnership { registrant, manager, wrapped, resolver, expires_at, grace_period }))
}

/// Who decides a name's ownership ([`decider`], #671).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decider {
    /// The v1 registry and registrar.
    V1,
    /// ENSv2, which this engine does not read yet: refused.
    Ensv2,
    /// Nobody: ENSv2 names no resolver for the name and registers nothing for it
    /// ([`Ensv2Walk::Nothing`]). The v1 reads still run, and only their own
    /// "nothing" is answered; a v1 entry is stale and refused.
    Nobody,
}

/// `IPermissionedRegistry.Status`, as an ENSv2 registry's `getStatus(uint256)`
/// answers it.
const STATUS_AVAILABLE: u64 = 0;
const STATUS_RESERVED: u64 = 1;
const STATUS_REGISTERED: u64 = 2;

/// What ENSv2's registries hold for a name ([`ensv2_walk`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ensv2Walk {
    /// Nothing: a label on the way is AVAILABLE (never registered, or expired:
    /// ENSv2 has no grace period), or REGISTERED with no subregistry below it.
    Nothing,
    /// The name or an ancestor is RESERVED: handed to v1, not migrated yet.
    Reserved,
    /// The name itself is REGISTERED in ENSv2.
    Registered,
    /// An answer that cannot be read: a revert, a status outside the enum, a
    /// subregistry word that is no clean address, or no label to ask about.
    Unknown,
}

/// Who decides the name `dns` encodes (#671). ENSv2 is live on a chain when its
/// Universal Resolver names a root registry (`ROOT_REGISTRY()`: Sepolia since
/// the ENSv2 beta, mainnet since block 26,284,289). Where it is not, v1 decides
/// everything. Where it is, v1 decides only a name the Universal Resolver hands
/// to this chain's pinned v1 mirror ([`ensv1_mirror`]), which ENSv2 sets for
/// names not migrated yet; its `REGISTRY_V1()` must still name this registry,
/// and ENSv2's registries must not hold the name as REGISTERED ([`ensv2_walk`]):
/// the mirror is a public contract a migrated name's owner can set as its
/// resolver too (#938 review). A name it names no resolver for is nobody's when
/// ENSv2's registries hold nothing for it. Every other answer belongs to ENSv2:
/// a name registered there, one whose v1 entry is stale, or one the Universal
/// Resolver or the registries could not answer for (unknown, which is neither
/// v1 nor nobody).
fn decider(
    caller: &dyn EthCaller,
    ur: [u8; 20],
    registry: [u8; 20],
    dns: &[u8],
    labels: &[&str],
) -> Result<Decider, EnsError> {
    let Some(root) = call_address(caller, ur, &abi::encode_call_no_args("ROOT_REGISTRY()"))? else {
        return Ok(Decider::V1);
    };
    let resolver = match caller.eth_call(ur, &abi::encode_call_bytes("findResolver(bytes)", dns)) {
        Ok(out) => abi::decode_address(&out),
        Err(EvmError::Reverted { .. }) => None,
        Err(e) => return Err(EnsError::Call(e)),
    };
    let Some(resolver) = resolver else {
        return Ok(Decider::Ensv2);
    };
    if resolver == [0u8; 20] {
        return Ok(match ensv2_walk(caller, root, labels)? {
            Ensv2Walk::Nothing => Decider::Nobody,
            _ => Decider::Ensv2,
        });
    }
    if Some(resolver) != ensv1_mirror(caller.chain_id())
        || call_address(caller, resolver, &abi::encode_call_no_args("REGISTRY_V1()"))? != Some(registry)
    {
        return Ok(Decider::Ensv2);
    }
    // The mirror hands an unmigrated name (RESERVED) to v1, and so a name ENSv2
    // registers nothing for whose resolver it inherits (the root's `reverse`, the
    // children of a migrated wrapped name); never one REGISTERED in ENSv2.
    Ok(match ensv2_walk(caller, root, labels)? {
        Ensv2Walk::Reserved | Ensv2Walk::Nothing => Decider::V1,
        Ensv2Walk::Registered | Ensv2Walk::Unknown => Decider::Ensv2,
    })
}

/// What ENSv2's registries hold for the name `labels` spell (#671), walked down
/// from `root` one label at a time (`eth`, then `x` for `x.eth`) as ENSv2
/// resolves it; see [`Ensv2Walk`]. The labels are those of the name the
/// Universal Resolver was asked about: a trailing root dot's empty label is not
/// among them, so `x.eth.` is judged as `x.eth`.
fn ensv2_walk(caller: &dyn EthCaller, root: [u8; 20], labels: &[&str]) -> Result<Ensv2Walk, EnsError> {
    let mut registry = root;
    for (depth, label) in labels.iter().enumerate().rev() {
        let id = myotis_core::keccak::keccak256(label.as_bytes());
        let status = match caller.eth_call(registry, &abi::encode_call_bytes32("getStatus(uint256)", &id)) {
            Ok(out) => abi::decode_u64(&out),
            Err(EvmError::Reverted { .. }) => return Ok(Ensv2Walk::Unknown),
            Err(e) => return Err(EnsError::Call(e)),
        };
        match status {
            Some(STATUS_AVAILABLE) => return Ok(Ensv2Walk::Nothing),
            Some(STATUS_RESERVED) => return Ok(Ensv2Walk::Reserved),
            Some(STATUS_REGISTERED) if depth == 0 => return Ok(Ensv2Walk::Registered),
            Some(STATUS_REGISTERED) => {
                let sub = abi::encode_call_bytes("getSubregistry(string)", label.as_bytes());
                match caller.eth_call(registry, &sub) {
                    Ok(out) => match abi::decode_address(&out) {
                        Some(a) if a == [0u8; 20] => return Ok(Ensv2Walk::Nothing),
                        Some(a) => registry = a,
                        None => return Ok(Ensv2Walk::Unknown),
                    },
                    Err(EvmError::Reverted { .. }) => return Ok(Ensv2Walk::Unknown),
                    Err(e) => return Err(EnsError::Call(e)),
                }
            }
            _ => return Ok(Ensv2Walk::Unknown),
        }
    }
    Ok(Ensv2Walk::Unknown)
}

/// One `address`-returning view: the zero address and a revert are both "none".
fn call_address(
    caller: &dyn EthCaller,
    target: [u8; 20],
    call: &[u8],
) -> Result<Option<[u8; 20]>, EnsError> {
    match caller.eth_call(target, call) {
        Ok(out) => Ok(abi::decode_address(&out).filter(|a| a != &[0u8; 20])),
        Err(EvmError::Reverted { .. }) => Ok(None),
        Err(e) => Err(EnsError::Call(e)),
    }
}

/// One `uint256`-returning view that must fit a `u64`; a revert is "none".
fn call_u64(caller: &dyn EthCaller, target: [u8; 20], call: &[u8]) -> Result<Option<u64>, EnsError> {
    match caller.eth_call(target, call) {
        Ok(out) => Ok(abi::decode_u64(&out)),
        Err(EvmError::Reverted { .. }) => Ok(None),
        Err(e) => Err(EnsError::Call(e)),
    }
}

/// Resolve a `text(bytes32,string)` record. `Ok(None)` = no record (absent
/// name/resolver, empty string — Java `decodeStringResult` parity).
pub fn resolve_text(
    caller: &dyn EthCaller,
    name: &str,
    key: &str,
) -> Result<Option<String>, EnsError> {
    let node = Namespace::of_chain(caller.chain_id())?.node(name)?;
    let inner = abi::encode_call_bytes32_string("text(bytes32,string)", &node, key);
    let Some(raw) = resolve_record(caller, name, &inner)? else {
        return Ok(None);
    };
    Ok(decode_text_answer(&raw))
}

/// Resolve a `contenthash(bytes32)` record (raw multicodec bytes). `Ok(None)` =
/// no record (empty bytes).
pub fn resolve_contenthash(
    caller: &dyn EthCaller,
    name: &str,
) -> Result<Option<Vec<u8>>, EnsError> {
    let node = Namespace::of_chain(caller.chain_id())?.node(name)?;
    let inner = abi::encode_call_bytes32("contenthash(bytes32)", &node);
    let Some(raw) = resolve_record(caller, name, &inner)? else {
        return Ok(None);
    };
    Ok(decode_bytes_answer(&raw))
}

/// Resolve an ENSIP-9 multi-coin `addr(bytes32,uint256)` record (raw
/// coin-specific address bytes). `Ok(None)` = no record (empty bytes).
pub fn resolve_multicoin(
    caller: &dyn EthCaller,
    name: &str,
    coin_type: u64,
) -> Result<Option<Vec<u8>>, EnsError> {
    let node = Namespace::of_chain(caller.chain_id())?.node(name)?;
    let inner = abi::encode_call_bytes32_u64("addr(bytes32,uint256)", &node, coin_type);
    let Some(raw) = resolve_record(caller, name, &inner)? else {
        return Ok(None);
    };
    Ok(decode_bytes_answer(&raw))
}

/// Resolve a `pubkey(bytes32)` record — a fixed `(bytes32 x, bytes32 y)` tuple,
/// NO dynamic offsets. `Ok(None)` = no record (short return or both words zero).
pub fn resolve_pubkey(
    caller: &dyn EthCaller,
    name: &str,
) -> Result<Option<([u8; 32], [u8; 32])>, EnsError> {
    let node = Namespace::of_chain(caller.chain_id())?.node(name)?;
    let inner = abi::encode_call_bytes32("pubkey(bytes32)", &node);
    let Some(raw) = resolve_record(caller, name, &inner)? else {
        return Ok(None);
    };
    Ok(decode_pubkey_answer(&raw))
}

/// Resolve an `ABI(bytes32,uint256)` record → `(contentType, data)`. `Ok(None)`
/// = no record (empty data — the contentType word alone is NOT checked, Java
/// `decodeAbiResult` parity).
pub fn resolve_abi(
    caller: &dyn EthCaller,
    name: &str,
    content_types: u64,
) -> Result<Option<(u64, Vec<u8>)>, EnsError> {
    let node = Namespace::of_chain(caller.chain_id())?.node(name)?;
    let inner = abi::encode_call_bytes32_u64("ABI(bytes32,uint256)", &node, content_types);
    let Some(raw) = resolve_record(caller, name, &inner)? else {
        return Ok(None);
    };
    Ok(decode_abi_answer(&raw))
}

/// Resolve a `dnsRecord(bytes32,bytes,uint16)` record: `dns_name` is the DNS
/// name queried (its RAW wire encoding is the second arg — the Java engine's
/// signature, selector 0xee8de1f7; see [`abi::encode_call_bytes32_bytes_u64`]),
/// `resource` the DNS record type (1 = A, 16 = TXT, …). `Ok(None)` = no record.
pub fn resolve_dns_record(
    caller: &dyn EthCaller,
    name: &str,
    dns_name: &str,
    resource: u16,
) -> Result<Option<Vec<u8>>, EnsError> {
    let node = Namespace::of_chain(caller.chain_id())?.node(name)?;
    let wire = dns_encode(dns_name)?;
    let inner = abi::encode_call_bytes32_bytes_u64(
        "dnsRecord(bytes32,bytes,uint16)",
        &node,
        &wire,
        u64::from(resource),
    );
    let Some(raw) = resolve_record(caller, name, &inner)? else {
        return Ok(None);
    };
    Ok(decode_bytes_answer(&raw))
}

/// Resolve an `interfaceImplementer(bytes32,bytes4)` record (EIP-1820 over
/// ENS). `Ok(None)` = no record (zero address).
pub fn resolve_interface_implementer(
    caller: &dyn EthCaller,
    name: &str,
    interface_id: [u8; 4],
) -> Result<Option<[u8; 20]>, EnsError> {
    let node = Namespace::of_chain(caller.chain_id())?.node(name)?;
    let inner = abi::encode_call_bytes32_bytes4(
        "interfaceImplementer(bytes32,bytes4)",
        &node,
        interface_id,
    );
    let Some(raw) = resolve_record(caller, name, &inner)? else {
        return Ok(None);
    };
    Ok(decode_address_answer(&raw))
}

/// Reverse-resolve `address` → its primary ENS name, **forward-verified**: the
/// claimed name is forward-resolved and must map back to `address`, or the
/// answer is discarded. Empty reverse record, no reverse resolver, and a failed
/// forward-verify are all indistinguishable `Ok(None)` (Java parity — no
/// special error token).
///
/// The claim comes from the resolver of the EXACT `<hex>.addr.reverse` node when
/// it has one, read as always (Java `resolveName` parity): `name(bytes32)`
/// called directly, with no `supportsInterface` probe and no ENSIP-10 wrap —
/// the old reverse resolvers predate ERC-165 and halt on the probe (mainnet's
/// `0x5fBb…F358`, vitalik's). Only an address WITHOUT a reverse resolver of its
/// own walks up (#671): the nearest resolver of `addr.reverse` or `reverse`
/// answers when it is an ENSIP-10 wildcard one, through `resolve(bytes,bytes)`.
/// A primary name set through ENSv2 on Sepolia is answered that way, and so, on
/// mainnet, is one the `reverse` node's wildcard resolver keeps for an address
/// (`0x51fd…9f0d` → `myotis.eth`, 2026-10-19).
///
/// One deliberate divergence from the Java reverse path: a plain REVERT during
/// the reverse lookup (registry or `name()`) folds to `Ok(None)` here, where
/// Java surfaces it as an error record — this matches the FORWARD path's
/// revert-is-no-record classification on both engines, and a reverse resolver
/// without a `name(bytes32)` function simply has no reverse record to give.
/// Non-revert failures (state unavailable) still propagate as errors.
pub fn reverse_resolve(
    caller: &dyn EthCaller,
    address: [u8; 20],
) -> Result<Option<String>, EnsError> {
    let ns = Namespace::of_chain(caller.chain_id())?;
    if !ns.serves_reverse() {
        // Genome keeps its reverse records in SPACE ID's own reverse scheme (an
        // `addr.reverse` node read through `tldName`/`name` with the TLD's
        // identifier), which this resolver does not implement. Refuse rather
        // than answer "no primary name", which would look like a real answer
        // (Java `resolveName` parity).
        return Err(EnsError::Unsupported(NO_GNO_REVERSE));
    }
    if let Some(ur) = caller.universal_resolver() {
        // As in `resolve_record`: no contract there, or an off-chain answer, goes to
        // the walk.
        match universal_reverse(caller, ur, address) {
            None | Some(Err(EnsError::OffchainLookup { .. })) => {}
            Some(answer) => return answer,
        }
    }
    let rev_name = reverse_name(address);
    let rev_node = namehash(&rev_name);
    // name(node) → the claimed primary name (empty/malformed → no record).
    let name_call = abi::encode_call_bytes32("name(bytes32)", &rev_node);

    // Exact resolver lookup; a revert is "no reverse record".
    let call = abi::encode_call_bytes32("resolver(bytes32)", &rev_node);
    let out = match caller.eth_call(ns.registry, &call) {
        Ok(out) => out,
        Err(EvmError::Reverted { .. }) => return Ok(None),
        Err(e) => return Err(EnsError::Call(e)),
    };
    let raw = match abi::decode_address(&out).filter(|a| a != &[0u8; 20]) {
        // An OffchainLookup revert stays distinguishable, like every resolver call.
        Some(resolver) => match caller.eth_call(resolver, &name_call) {
            Ok(out) => out,
            Err(EvmError::Reverted { data }) => {
                // name() is a direct legacy-style call — never ENSIP-10-wrapped.
                return match revert_outcome(&data, false) {
                    Ok(_) => Ok(None),
                    Err(e) => Err(e),
                };
            }
            Err(e) => return Err(EnsError::Call(e)),
        },
        None => {
            let Some(info) = find_resolver(caller, "addr.reverse")? else {
                return Ok(None);
            };
            if !info.extended {
                return Ok(None);
            }
            match call_wrapped(caller, info.resolver, &dns_encode(&rev_name)?, &name_call)? {
                Some(raw) => raw,
                None => return Ok(None),
            }
        }
    };
    let Some(claimed) = decode_name_answer(&raw) else {
        return Ok(None);
    };
    verify_reverse_claim(caller, address, claimed)
}

/// Forward-verify `claimed`, the name `address`'s reverse record claims, through
/// the FULL forward path (registry walk + ENSIP-10): `Some(claimed)` iff its
/// address record is `address`, byte-equal. A MALFORMED claimed name is a failed
/// verify (no record), not an error — a malicious reverse record must not be
/// able to force an error result where "no verified reverse record" is the
/// truthful answer.
///
/// An off-chain address record surfaces as an `OffchainLookup` carrying the
/// claim (`reverse_claim`), whether the claim itself was read on chain or came
/// back from a gateway round: the host's round for it then answers the name's
/// address, which [`reverse_forward_answer`] checks. Without the claim the
/// continuation would read that address as the reverse record's name.
pub fn verify_reverse_claim(
    caller: &dyn EthCaller,
    address: [u8; 20],
    claimed: String,
) -> Result<Option<String>, EnsError> {
    match resolve_address(caller, &claimed) {
        Ok(Some(fwd)) if fwd == address => Ok(Some(claimed)),
        Ok(_) | Err(EnsError::InvalidName(_)) => Ok(None),
        Err(EnsError::OffchainLookup { lookup, wrapped, .. }) => {
            Err(EnsError::OffchainLookup { lookup, wrapped, reverse_claim: Some(claimed) })
        }
        Err(e) => Err(e),
    }
}

/// The continuation of a CCIP round that forward-verified `claimed` (an
/// `OffchainLookup` whose `reverse_claim` was `claimed`): the callback's `raw`
/// answer is `claimed`'s address record, so the claim stands iff it is
/// `address`. Decoded as [`decode_address_answer`] decodes, so a zero or dirty
/// word is no record.
pub fn reverse_forward_answer(address: [u8; 20], claimed: &str, raw: &[u8]) -> Option<String> {
    (decode_address_answer(raw) == Some(address)).then(|| claimed.to_string())
}

/// `<lowercase-hex-no-0x>.addr.reverse` (EIP-181; Java `ReverseLookup.nameFor`).
fn reverse_name(address: [u8; 20]) -> String {
    let mut s = String::with_capacity(40 + 13);
    for b in address {
        s.push_str(&format!("{b:02x}"));
    }
    s.push_str(".addr.reverse");
    s
}

/// Decode an address-shaped answer (addr / interfaceImplementer): strict
/// (dirty upper 12 bytes → None) and zero → None. Shared by the direct path
/// and the CCIP callback continuation.
pub fn decode_address_answer(raw: &[u8]) -> Option<[u8; 20]> {
    abi::decode_address(raw).filter(|a| a != &[0u8; 20])
}

/// Decode a text answer: dynamic string, empty → None.
pub fn decode_text_answer(raw: &[u8]) -> Option<String> {
    abi::decode_string(raw).filter(|s| !s.is_empty())
}

/// Decode a bytes answer (contenthash / multicoin / dnsRecord): empty → None.
pub fn decode_bytes_answer(raw: &[u8]) -> Option<Vec<u8>> {
    abi::decode_dynamic_bytes(raw, 0).filter(|b| !b.is_empty())
}

/// Decode a pubkey answer (fixed tuple): BOTH-zero → None.
pub fn decode_pubkey_answer(raw: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    abi::decode_two_words(raw).filter(|(x, y)| x != &[0u8; 32] || y != &[0u8; 32])
}

/// Decode an ABI answer: `(contentType, data)`, empty data → None (the
/// contentType word alone is NOT checked — Java parity).
pub fn decode_abi_answer(raw: &[u8]) -> Option<(u64, Vec<u8>)> {
    abi::decode_uint_bytes(raw).filter(|(_, data)| !data.is_empty())
}

/// Decode a reverse `name()` answer: dynamic string, empty → None. The caller
/// must still forward-verify the claimed name.
pub fn decode_name_answer(raw: &[u8]) -> Option<String> {
    abi::decode_string(raw).filter(|s| !s.is_empty())
}

/// The shared resolution path every record type rides: find the (possibly
/// wildcard) resolver for `name`, dispatch `inner_call` to it — wrapped in
/// ENSIP-10 `resolve(bytes,bytes)` for an extended resolver, direct for a legacy
/// one — and return the raw inner return bytes. `Ok(None)` = no resolver / a
/// non-wildcard ancestor / a plain revert / an unwrappable extended return;
/// per-record "empty answer" semantics (zero address, empty string, …) belong to
/// the typed wrappers on top.
fn resolve_record(
    caller: &dyn EthCaller,
    name: &str,
    inner_call: &[u8],
) -> Result<Option<Vec<u8>>, EnsError> {
    // DNS-encode BEFORE the walk (Java `dispatchResolve` ordering): a malformed
    // name (empty / oversized label) is always an InvalidName error — never a
    // "no record" — even when the walk would find no resolver or the legacy
    // path wouldn't need the wire form.
    let dns = dns_encode(name)?;
    if let Some(ur) = caller.universal_resolver() {
        // `None`: no Universal Resolver at that address in this state (its call
        // returned nothing), so the registry walk below resolves. An off-chain
        // answer goes to the walk too: the Universal Resolver's round would need a
        // batch gateway, the walk's is the resolver's own gateway (no third party),
        // until the host runs the batch itself (part 2 of
        // feature/ens-universal-resolver).
        match universal_resolve(caller, ur, &dns, inner_call) {
            None | Some(Err(EnsError::OffchainLookup { .. })) => {}
            Some(answer) => return answer,
        }
    }

    let Some(info) = find_resolver(caller, name)? else {
        return Ok(None);
    };
    // A resolver found only for an ancestor can answer a subname ONLY if it is a
    // wildcard (ENSIP-10) resolver; a legacy ancestor resolver cannot.
    if !info.exact && !info.extended {
        return Ok(None);
    }

    if info.extended {
        call_wrapped(caller, info.resolver, &dns, inner_call)
    } else {
        // Legacy exact resolver: dispatch the inner call directly.
        match caller.eth_call(info.resolver, inner_call) {
            Ok(out) => Ok(Some(out)),
            Err(EvmError::Reverted { data }) => revert_outcome(&data, false),
            Err(e) => Err(EnsError::Call(e)),
        }
    }
}

/// The coin type of a primary name on Ethereum (ENSIP-11: SLIP-44's ETH), the one
/// [`universal_reverse`] asks for.
const ETH_COIN_TYPE: u64 = 60;

/// Resolve `inner_call` for the name `dns` encodes through the Universal Resolver
/// `ur`: `resolve(dns, inner_call)` returns `(bytes result, address resolver)`, the
/// result being what the name's resolver returned for `inner_call`, however the
/// Universal Resolver found it. Its reverts are read by [`universal_revert`]. An
/// `OffchainLookup` (the Universal Resolver's batch-gateway round, ENSIP-21) is
/// `wrapped`: its callback returns the same `(bytes, address)`, unwrapped as an
/// ENSIP-10 answer is. `None` when the call returned nothing at all: no contract at
/// `ur` in this state, which leaves the name to the registry walk.
fn universal_resolve(
    caller: &dyn EthCaller,
    ur: [u8; 20],
    dns: &[u8],
    inner_call: &[u8],
) -> Option<Result<Option<Vec<u8>>, EnsError>> {
    Some(match caller.eth_call(ur, &abi::encode_resolve(dns, inner_call)) {
        Ok(out) if out.is_empty() => return None,
        Ok(out) => Ok(abi::decode_dynamic_bytes(&out, 0)),
        Err(EvmError::Reverted { data }) => universal_revert(&data, true, false),
        Err(e) => Err(EnsError::Call(e)),
    })
}

/// The primary name of `address` through the Universal Resolver `ur`:
/// `reverse(address, 60)` returns `(string name, address resolver, address
/// reverseResolver)`, having read the reverse record (ENSIP-19: the address's own,
/// else its default primary name) and checked that the name's address record is
/// `address` again. An empty name is none; so is a mismatch
/// (`ReverseAddressMismatch`), and a name that is not a valid ENS name (no forward
/// check could have passed). An `OffchainLookup` is not `wrapped`: its callback
/// returns the same tuple, whose first word is the name as a `name(bytes32)` answer
/// encodes it. `None` as for [`universal_resolve`].
fn universal_reverse(
    caller: &dyn EthCaller,
    ur: [u8; 20],
    address: [u8; 20],
) -> Option<Result<Option<String>, EnsError>> {
    let call = abi::encode_call_bytes_u64("reverse(bytes,uint256)", &address, ETH_COIN_TYPE);
    Some(match caller.eth_call(ur, &call) {
        Ok(out) if out.is_empty() => return None,
        Ok(out) => Ok(decode_name_answer(&out).filter(|n| dns_encode(n).is_ok())),
        Err(EvmError::Reverted { data }) => universal_revert(&data, false, false).map(|_| None),
        Err(e) => Err(EnsError::Call(e)),
    })
}

/// The Universal Resolver's `HttpError(uint16,string)`: a gateway it asked (through
/// the batch gateway) failed.
const HTTP_ERROR_SELECTOR: [u8; 4] = [0x01, 0x80, 0x01, 0x52];
/// The Universal Resolver's `ResolverError(bytes)`, wrapping a resolver's revert.
const RESOLVER_ERROR_SELECTOR: [u8; 4] = [0x95, 0xc0, 0xc7, 0x52];

/// Solidity's `Error(string)`.
const ERROR_STRING_SELECTOR: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];
/// Solidity's `Panic(uint256)`.
const PANIC_SELECTOR: [u8; 4] = [0x4e, 0x48, 0x7b, 0x71];

/// The Universal Resolver's errors that mean "no record": `ResolverNotFound(bytes)`,
/// `ResolverNotContract(bytes,address)`, `UnsupportedResolverProfile(bytes4)`,
/// `ReverseAddressMismatch(string,bytes)`.
const UR_NO_RECORD_SELECTORS: [[u8; 4]; 4] = [
    [0x77, 0x20, 0x9f, 0xe8],
    [0x1e, 0x95, 0x35, 0xf2],
    [0x7b, 0x1c, 0x46, 0x1b],
    [0xef, 0x9c, 0x03, 0xce],
];

/// Classify a revert of the Universal Resolver, from a direct call or (`callback`) from
/// its batch-gateway callback. It fails closed: an `OffchainLookup` is the batch-gateway
/// round, as [`revert_outcome`] reads it; its errors that mean no record
/// ([`UR_NO_RECORD_SELECTORS`]) and a `ResolverError` wrapping a resolver's own revert
/// are no record, as a plain revert is on the walk; everything else is an error, never
/// "no record": a gateway that failed (`HttpError`, or a `ResolverError` wrapping one,
/// or any `Error(string)` from the callback, a batch failure or an off-chain answer its
/// resolver refused), and any revert it does not name (an empty one, a `Panic`, an error
/// a later upgrade adds).
fn universal_revert(data: &[u8], wrapped: bool, callback: bool) -> Result<Option<Vec<u8>>, EnsError> {
    if data.starts_with(&OFFCHAIN_LOOKUP_SELECTOR) {
        return revert_outcome(data, wrapped);
    }
    let failed = |e: &[u8]| e.starts_with(&HTTP_ERROR_SELECTOR) || (callback && e.starts_with(&ERROR_STRING_SELECTOR));
    // A resolver's own revert, wrapped: no record, unless it is a gateway that failed,
    // an off-chain lookup the Universal Resolver could not follow, or a Panic.
    let unreached = |e: &[u8]| failed(e) || e.starts_with(&OFFCHAIN_LOOKUP_SELECTOR) || e.starts_with(&PANIC_SELECTOR);
    let no_record = UR_NO_RECORD_SELECTORS.iter().any(|sel| data.starts_with(sel))
        || (data.starts_with(&RESOLVER_ERROR_SELECTOR)
            && abi::decode_dynamic_bytes(&data[4..], 0).is_some_and(|inner| !unreached(&inner)));
    if no_record {
        return Ok(None);
    }
    Err(EnsError::Call(EvmError::Reverted { data: data.to_vec() }))
}

/// ENSIP-10: `resolver.resolve(dns, inner)` → the bytes wrapping the inner
/// call's return. A plain revert is no record; an `OffchainLookup` surfaces
/// with `wrapped`, so the callback's answer is unwrapped the same way.
fn call_wrapped(
    caller: &dyn EthCaller,
    resolver: [u8; 20],
    dns: &[u8],
    inner_call: &[u8],
) -> Result<Option<Vec<u8>>, EnsError> {
    let call = abi::encode_resolve(dns, inner_call);
    match caller.eth_call(resolver, &call) {
        Ok(out) => Ok(abi::decode_dynamic_bytes(&out, 0)),
        Err(EvmError::Reverted { data }) => revert_outcome(&data, true),
        Err(e) => Err(EnsError::Call(e)),
    }
}

/// Execute one ERC-3668 CALLBACK re-entry (EL-C-5-3): the host drove the
/// gateway and hands back its response; this calls
/// `sender.callbackFunction(response, extraData)` as a verified eth_call and
/// returns the raw answer bytes (bytes-unwrapped when the original revert came
/// from inside the ENSIP-10 wrap). A plain revert is "no record" (Java
/// `decodeOutcome` parity); ANOTHER OffchainLookup revert surfaces
/// distinguishably so the host can enforce the recursion cap (Java
/// `MAX_RECURSION_DEPTH = 1`).
pub fn ccip_callback(
    caller: &dyn EthCaller,
    sender: [u8; 20],
    callback_function: [u8; 4],
    response: &[u8],
    extra_data: &[u8],
    wrapped: bool,
) -> Result<Option<Vec<u8>>, EnsError> {
    let mut call = callback_function.to_vec();
    call.extend_from_slice(&abi::encode_two_bytes_args(response, extra_data));
    match caller.eth_call(sender, &call) {
        Ok(out) => {
            if wrapped {
                Ok(abi::decode_dynamic_bytes(&out, 0))
            } else {
                Ok(Some(out))
            }
        }
        // A second OffchainLookup carries the ORIGINAL `wrapped` forward: the
        // flag is the original call's decode contract (see the variant doc),
        // so a deeper round — if the cap were ever raised — still applies the
        // right final unwrap. It carries no `reverse_claim`: the step a round
        // answers is the caller's to re-attach (the reader does, for a
        // forward-check round).
        // The Universal Resolver's callback reverts as its direct call does: a
        // failed gateway behind its batch gateway is an error, not no record.
        Err(EvmError::Reverted { data }) if Some(sender) == caller.universal_resolver() => {
            universal_revert(&data, wrapped, true)
        }
        Err(EvmError::Reverted { data }) => revert_outcome(&data, wrapped),
        Err(e) => Err(EnsError::Call(e)),
    }
}

/// Classify a resolver-call revert: an ERC-3668 `OffchainLookup` is a
/// distinguishable "resolves offchain" failure carrying the decoded gateway
/// tuple (never folded into "no record"); any other revert is "no record".
fn revert_outcome(data: &[u8], wrapped: bool) -> Result<Option<Vec<u8>>, EnsError> {
    if data.len() >= 4 && data[..4] == OFFCHAIN_LOOKUP_SELECTOR {
        Err(EnsError::OffchainLookup {
            lookup: decode_offchain_lookup(&data[4..]).map(Box::new),
            wrapped,
            reverse_claim: None,
        })
    } else {
        Ok(None)
    }
}

/// Decode the `OffchainLookup` revert BODY (after the selector): head slots are
/// sender, urls offset, callData offset, callbackFunction (bytes4
/// left-aligned), extraData offset (Java `OffchainLookupRevert.parseBody`
/// bounds: ≥ 160 bytes, ≤ 32 URLs). `None` on any malformed field — the host
/// then reports "offchain, but unparseable" instead of calling a gateway.
fn decode_offchain_lookup(body: &[u8]) -> Option<OffchainLookup> {
    if body.len() < 160 {
        return None;
    }
    let sender = abi::decode_address(body)?;
    let urls = abi::decode_string_array(body, 1, MAX_CCIP_URLS)?;
    let call_data = abi::decode_dynamic_bytes(body, 2)?;
    let callback_function: [u8; 4] = body.get(96..100)?.try_into().ok()?;
    let extra_data = abi::decode_dynamic_bytes(body, 4)?;
    Some(OffchainLookup { sender, urls, call_data, callback_function, extra_data })
}

/// Java `OffchainLookupRevert.MAX_URLS` twin.
const MAX_CCIP_URLS: usize = 32;

/// Walk the registry from the full name up through its ancestors (the root node
/// itself is NOT queried — Java's `walkResolver` stops at the last label, and the
/// root has no resolver), returning the first non-zero resolver and whether it was
/// found for the exact name + is a wildcard resolver.
///
/// The walk splits like Java's `split("\\.")`: trailing empty labels are dropped
/// (interior ones kept), while [`namehash`] itself keeps them — the same
/// asymmetry as the Java engine, so both engines treat a trailing-dot name
/// identically (walk the trimmed suffixes, hash the raw name → "no record").
fn find_resolver(caller: &dyn EthCaller, name: &str) -> Result<Option<ResolverInfo>, EnsError> {
    let lower = name.to_lowercase();
    let trimmed = lower.trim_end_matches('.');
    let labels: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('.').collect()
    };

    let ns = Namespace::of_chain(caller.chain_id())?;
    for i in 0..labels.len() {
        let suffix = labels[i..].join(".");
        let suffix_node = namehash_from(&ns.root, &suffix);
        let call = abi::encode_call_bytes32("resolver(bytes32)", &suffix_node);
        let out = match caller.eth_call(ns.registry, &call) {
            Ok(out) => out,
            Err(EvmError::Reverted { .. }) => continue,
            Err(e) => return Err(EnsError::Call(e)),
        };
        if let Some(resolver) = abi::decode_address(&out).filter(|a| a != &[0u8; 20]) {
            let extended = supports_interface(caller, resolver, EXTENDED_RESOLVER_INTERFACE_ID)?;
            return Ok(Some(ResolverInfo { resolver, exact: i == 0, extended }));
        }
    }
    Ok(None)
}

/// ERC-165 `supportsInterface` — `false` on a revert (a non-165 resolver).
fn supports_interface(
    caller: &dyn EthCaller,
    resolver: [u8; 20],
    interface_id: [u8; 4],
) -> Result<bool, EnsError> {
    let call = abi::encode_supports_interface(interface_id);
    match caller.eth_call(resolver, &call) {
        Ok(out) => Ok(abi::decode_bool(&out)),
        Err(EvmError::Reverted { .. }) => Ok(false),
        Err(e) => Err(EnsError::Call(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A scripted [`EthCaller`]: each closure inspects (target, calldata) and
    /// returns a response, an error, or falls through to the next.
    struct MockCaller {
        #[allow(clippy::type_complexity)]
        handlers: Vec<Box<dyn Fn([u8; 20], &[u8]) -> Option<Result<Vec<u8>, EvmError>>>>,
        calls: RefCell<usize>,
        chain: u64,
        /// The Universal Resolver resolution goes through: none by default, so a
        /// test of the registry walk reads the registry ([`MockCaller::universal`]).
        universal: Option<[u8; 20]>,
    }

    impl MockCaller {
        fn new() -> MockCaller {
            MockCaller { handlers: Vec::new(), calls: RefCell::new(0), chain: 1, universal: None }
        }
        /// Resolve through the chain's pinned Universal Resolver, as production does.
        fn universal(mut self) -> Self {
            self.universal = Namespace::for_chain(self.chain).and_then(|ns| ns.universal_resolver);
            self
        }
        fn on_chain(mut self, chain: u64) -> Self {
            self.chain = chain;
            self
        }
        fn on(
            mut self,
            f: impl Fn([u8; 20], &[u8]) -> Option<Result<Vec<u8>, EvmError>> + 'static,
        ) -> Self {
            self.handlers.push(Box::new(f));
            self
        }
    }

    impl EthCaller for MockCaller {
        fn eth_call(&self, target: [u8; 20], calldata: &[u8]) -> Result<Vec<u8>, EvmError> {
            *self.calls.borrow_mut() += 1;
            for h in &self.handlers {
                if let Some(r) = h(target, calldata) {
                    return r;
                }
            }
            // Unmatched call → empty (decodes to zero address / false).
            Ok(vec![0u8; 32])
        }

        fn chain_id(&self) -> u64 {
            self.chain
        }

        fn universal_resolver(&self) -> Option<[u8; 20]> {
            self.universal
        }
    }

    fn sel(calldata: &[u8]) -> [u8; 4] {
        [calldata[0], calldata[1], calldata[2], calldata[3]]
    }
    fn addr_word(a: [u8; 20]) -> Vec<u8> {
        let mut w = vec![0u8; 32];
        w[12..].copy_from_slice(&a);
        w
    }
    fn bool_word(b: bool) -> Vec<u8> {
        let mut w = vec![0u8; 32];
        if b {
            w[31] = 1;
        }
        w
    }
    fn revert() -> Result<Vec<u8>, EvmError> {
        Err(EvmError::Reverted { data: Vec::new() })
    }

    const RESOLVER: [u8; 20] = [0x44; 20];
    const VITALIK: [u8; 20] = [0xd8; 20];

    fn gno(name: &str) -> [u8; 32] {
        namehash_from(&GENOME_ROOT, name)
    }

    #[test]
    fn genome_pins_match_the_java_engine() {
        // Byte-for-byte the Java EnsAddresses pins (GNOSIS_GENOME_*).
        assert_eq!(
            GENOME_ROOT.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "c4a8c56f9b0096f720f38bd557d30306dbd78f7751d277e05f062d1b85912a63"
        );
        assert_eq!(
            GENOME_REGISTRY.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "5dc881dda4e4a8d312be3544ad13118d1a04cb17"
        );
        assert_eq!(
            GENOME_REGISTRAR.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "942fcaf68a0c264d5447b03a2011b395a899f2d3"
        );
        // namehash("gno") in that tree — what the registrar must report as baseNode().
        assert_eq!(
            gno("gno").iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "b610db9c8c31e1a841d7e46f0184e3ae40589639b590138de0de5df028245ce2"
        );
    }

    #[test]
    fn gnosis_resolves_gno_names_against_the_genome_registry() {
        let resolver_sel = abi::selector("resolver(bytes32)");
        let addr_sel = abi::selector("addr(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let node = gno("levvv.gno");
        let mock = MockCaller::new()
            .on_chain(100)
            .on(move |t, cd| {
                (t == GENOME_REGISTRY && sel(cd) == resolver_sel && cd[4..36] == node)
                    .then(|| Ok(addr_word(RESOLVER)))
            })
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(|| Ok(bool_word(false))))
            .on(move |t, cd| {
                (t == RESOLVER && sel(cd) == addr_sel && cd[4..36] == node).then(|| Ok(addr_word(VITALIK)))
            })
            // Any ENS-registry read would be a bug: the Genome tree only.
            .on(|t, _| (t == REGISTRY).then(|| panic!("ENS registry read on Gnosis")));
        assert_eq!(resolve_address(&mock, "Levvv.GNO").unwrap(), Some(VITALIK));
    }

    #[test]
    fn a_chain_without_a_name_tree_refuses_every_query() {
        // Chiado (10200) has no pinned tree: refused up front, never resolved
        // against mainnet's ENS addresses (which hold nothing there).
        for name in [Some("vitalik.eth"), Some("levvv.gno"), None] {
            assert_eq!(refusal(10_200, name), Some(EnsError::Unsupported(NO_NAME_SERVICE)), "{name:?}");
        }
        assert!(!has_name_tree(10_200));
        for chain in [1, 11_155_111, 100] {
            assert!(has_name_tree(chain), "{chain}");
        }
        assert_eq!(refusal(11_155_111, Some("vitalik.eth")), None);
        // ...and every resolution entry point refuses it too, before any call: the
        // refusal is the table's, not a guard a caller has to remember.
        let mock = MockCaller::new().on_chain(10_200);
        let refused = Some(EnsError::Unsupported(NO_NAME_SERVICE));
        assert_eq!(resolve_address(&mock, "vitalik.eth").err(), refused);
        assert_eq!(resolve_ownership(&mock, "vitalik.eth").err(), refused);
        assert_eq!(reverse_resolve(&mock, [0x11; 20]).err(), refused);
        assert_eq!(*mock.calls.borrow(), 0, "refused before any call");
    }

    #[test]
    fn gnosis_refuses_names_outside_gno() {
        let mock = MockCaller::new().on_chain(100);
        assert_eq!(resolve_address(&mock, "vitalik.eth"), Err(EnsError::Unsupported(ONLY_GNO_NAMES)));
        assert_eq!(
            resolve_ownership(&mock, "vitalik.eth"),
            Err(EnsError::Unsupported(ONLY_GNO_NAMES))
        );
        assert_eq!(refusal(100, Some("vitalik.eth")), Some(EnsError::Unsupported(ONLY_GNO_NAMES)));
        assert_eq!(refusal(100, Some("levvv.gno")), None);
        assert_eq!(refusal(1, Some("levvv.gno")), None);
        assert_eq!(*mock.calls.borrow(), 0, "refused before any call");
        let ns = Namespace::for_chain(100).expect("Genome tree");
        assert!(ns.serves("levvv.gno"));
        assert!(ns.serves("a.levvv.gno."));
        assert!(!ns.serves("gno"));
        assert!(!ns.serves("xgno"));
        assert!(!ns.serves("levvv.gno.eth"));
        // ENS serves any name.
        assert!(Namespace::for_chain(1).expect("ENS tree").serves("levvv.gno"));
    }

    #[test]
    fn gnosis_refuses_reverse_resolution() {
        let mock = MockCaller::new().on_chain(100);
        assert_eq!(reverse_resolve(&mock, VITALIK), Err(EnsError::Unsupported(NO_GNO_REVERSE)));
        assert_eq!(*mock.calls.borrow(), 0);
        assert_eq!(refusal(100, None), Some(EnsError::Unsupported(NO_GNO_REVERSE)));
        assert_eq!(refusal(1, None), None);
    }

    #[test]
    fn gnosis_ownership_reads_the_gno_registrar() {
        let owner_sel = abi::selector("owner(bytes32)");
        let resolver_sel = abi::selector("resolver(bytes32)");
        let owner_of_sel = abi::selector("ownerOf(uint256)");
        let expires_sel = abi::selector("nameExpires(uint256)");
        let grace_sel = abi::selector("GRACE_PERIOD()");
        let node = gno("levvv.gno");
        let label = myotis_core::keccak::keccak256(b"levvv");
        let user = [0x51u8; 20];
        let u64_word = |v: u64| {
            let mut w = vec![0u8; 32];
            w[24..].copy_from_slice(&v.to_be_bytes());
            w
        };
        let (e, g) = (u64_word(1_900_000_000), u64_word(7_776_000));
        let mock = MockCaller::new()
            .on_chain(100)
            .on(move |t, cd| {
                (t == GENOME_REGISTRY && sel(cd) == owner_sel && cd[4..36] == node)
                    .then(|| Ok(addr_word(user)))
            })
            .on(move |t, cd| {
                (t == GENOME_REGISTRY && sel(cd) == resolver_sel && cd[4..36] == node)
                    .then(|| Ok(addr_word(RESOLVER)))
            })
            .on(move |t, cd| {
                (t == GENOME_REGISTRAR && sel(cd) == owner_of_sel && cd[4..36] == label)
                    .then(|| Ok(addr_word(user)))
            })
            .on(move |t, cd| {
                (t == GENOME_REGISTRAR && sel(cd) == expires_sel && cd[4..36] == label)
                    .then(|| Ok(e.clone()))
            })
            .on(move |t, cd| (t == GENOME_REGISTRAR && sel(cd) == grace_sel).then(|| Ok(g.clone())))
            // Genome has no ENSv2: its ownership never asks ENS's Universal Resolver.
            .on(|t, _| (t == UNIVERSAL_RESOLVER).then(|| panic!("Universal Resolver read on Gnosis")));
        let o = resolve_ownership(&mock, "levvv.gno").unwrap().unwrap();
        assert_eq!(o.registrant, Some(user));
        assert_eq!(o.manager, Some(user));
        assert!(!o.wrapped);
        assert_eq!(o.resolver, Some(RESOLVER));
        assert_eq!(o.expires_at, Some(1_900_000_000));
        assert_eq!(o.grace_period, Some(7_776_000));
    }

    #[test]
    fn extended_resolver_id_is_the_resolve_selector() {
        // The IExtendedResolver ERC-165 id is defined as the `resolve(bytes,bytes)`
        // selector; lock the constant to it so an edit to either can't drift.
        assert_eq!(EXTENDED_RESOLVER_INTERFACE_ID, abi::selector("resolve(bytes,bytes)"));
    }

    #[test]
    fn offchain_lookup_selector_is_locked() {
        assert_eq!(
            OFFCHAIN_LOOKUP_SELECTOR,
            abi::selector("OffchainLookup(address,string[],bytes,bytes4,bytes)")
        );
    }

    #[test]
    fn offchain_lookup_revert_is_distinguishable_from_no_record() {
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let resolve_sel = abi::selector("resolve(bytes,bytes)");
        // A wildcard resolver that reverts with OffchainLookup(...) → the caller
        // must see EnsError::OffchainLookup, NOT Ok(None).
        let caller = MockCaller::new()
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(|| Ok(bool_word(true))))
            .on(move |t, cd| {
                (t == RESOLVER && sel(cd) == resolve_sel).then(|| {
                    let mut data = OFFCHAIN_LOOKUP_SELECTOR.to_vec();
                    data.extend_from_slice(&[0u8; 32]); // truncated body — selector is enough
                    Err(EvmError::Reverted { data })
                })
            });
        // A truncated body decodes to lookup:None but the WRAPPED flag and the
        // offchain classification survive.
        assert!(matches!(
            resolve_address(&caller, "offchain.eth"),
            Err(EnsError::OffchainLookup { lookup: None, wrapped: true, reverse_claim: None })
        ));
        // A plain revert stays "no record".
        let plain = MockCaller::new()
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(revert))
            .on(move |t, _cd| (t == RESOLVER).then(revert));
        assert_eq!(resolve_address(&plain, "plain.eth"), Ok(None));
    }

    // ---- The Universal Resolver (owner's decision, 2026-12-17) ----

    /// ABI `(bytes result, address resolver)`, as `UR.resolve` returns it.
    fn ur_resolve_answer(result: &[u8], resolver: [u8; 20]) -> Vec<u8> {
        let mut out = vec![0u8; 32];
        out[31] = 0x40;
        out.extend_from_slice(&addr_word(resolver));
        let mut len = vec![0u8; 32];
        len[31] = result.len() as u8;
        out.extend_from_slice(&len);
        out.extend_from_slice(result);
        out.extend(std::iter::repeat_n(0u8, (32 - result.len() % 32) % 32));
        out
    }

    /// ABI `(string name, address resolver, address reverseResolver)`, as
    /// `UR.reverse` returns it.
    fn ur_reverse_answer(name: &str) -> Vec<u8> {
        let mut out = vec![0u8; 32];
        out[31] = 0x60;
        out.extend_from_slice(&addr_word(RESOLVER));
        out.extend_from_slice(&addr_word(RESOLVER));
        let mut len = vec![0u8; 32];
        len[31] = name.len() as u8;
        out.extend_from_slice(&len);
        out.extend_from_slice(name.as_bytes());
        out.extend(std::iter::repeat_n(0u8, (32 - name.len() % 32) % 32));
        out
    }

    fn custom_error(signature: &str) -> Result<Vec<u8>, EvmError> {
        let mut data = abi::selector(signature).to_vec();
        data.extend_from_slice(&[0u8; 64]);
        Err(EvmError::Reverted { data })
    }

    #[test]
    fn production_callers_resolve_through_the_universal_resolver_where_one_is_pinned() {
        struct Plain(u64);
        impl EthCaller for Plain {
            fn eth_call(&self, _: [u8; 20], _: &[u8]) -> Result<Vec<u8>, EvmError> {
                unreachable!()
            }
            fn chain_id(&self) -> u64 {
                self.0
            }
        }
        assert_eq!(Plain(1).universal_resolver(), Some(UNIVERSAL_RESOLVER));
        assert_eq!(
            Plain(11_155_111).universal_resolver(),
            Some(UNIVERSAL_RESOLVER)
        );
        // Genome's tree has none: .gno names keep the registry walk.
        assert_eq!(Plain(100).universal_resolver(), None);
        assert_eq!(Plain(10_200).universal_resolver(), None);
    }

    #[test]
    fn a_record_is_the_universal_resolvers_answer_for_the_named_call() {
        let resolve_sel = abi::selector("resolve(bytes,bytes)");
        let node = namehash("vitalik.eth");
        let want = abi::encode_resolve(
            &dns_encode("vitalik.eth").unwrap(),
            &abi::encode_call_bytes32("addr(bytes32)", &node),
        );
        let caller = MockCaller::new()
            .universal()
            .on(move |t, cd| {
                (t == UNIVERSAL_RESOLVER && sel(cd) == resolve_sel && cd == want.as_slice())
                    .then(|| Ok(ur_resolve_answer(&addr_word(VITALIK), RESOLVER)))
            })
            // The registry is never asked: the Universal Resolver finds the resolver.
            .on(|t, _| {
                (t == REGISTRY).then(|| panic!("registry read through the Universal Resolver"))
            });
        assert_eq!(
            resolve_address(&caller, "Vitalik.eth").unwrap(),
            Some(VITALIK)
        );
        // Every record rides the same call: a text record.
        let text = MockCaller::new().universal().on(move |t, cd| {
            (t == UNIVERSAL_RESOLVER && sel(cd) == resolve_sel).then(|| {
                let mut s = vec![0u8; 32];
                s[31] = 0x20;
                let mut len = vec![0u8; 32];
                len[31] = 3;
                s.extend_from_slice(&len);
                s.extend_from_slice(b"hi!");
                s.extend(std::iter::repeat_n(0u8, 29));
                Ok(ur_resolve_answer(&s, RESOLVER))
            })
        });
        assert_eq!(
            resolve_text(&text, "x.eth", "url").unwrap().as_deref(),
            Some("hi!")
        );
    }

    #[test]
    fn the_universal_resolvers_no_record_errors_are_pinned() {
        let want = [
            "ResolverNotFound(bytes)",
            "ResolverNotContract(bytes,address)",
            "UnsupportedResolverProfile(bytes4)",
            "ReverseAddressMismatch(string,bytes)",
        ]
        .map(abi::selector);
        assert_eq!(UR_NO_RECORD_SELECTORS, want);
    }

    #[test]
    fn the_universal_resolvers_own_reverts_are_no_record_and_offchain_stays_distinguishable() {
        for e in [
            "ResolverNotFound(bytes)",
            "ResolverNotContract(bytes,address)",
            "UnsupportedResolverProfile(bytes4)",
            "ResolverError(bytes)",
        ] {
            let caller = MockCaller::new()
                .universal()
                .on(move |t, _| (t == UNIVERSAL_RESOLVER).then(|| custom_error(e)));
            assert_eq!(resolve_address(&caller, "nobody.eth"), Ok(None), "{e}");
        }
        // Its batch-gateway round (ENSIP-21) is not followed: the registry walk
        // resolves the name, whose off-chain round is its resolver's own gateway.
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let resolve_sel = abi::selector("resolve(bytes,bytes)");
        let offchain = || {
            let mut data = OFFCHAIN_LOOKUP_SELECTOR.to_vec();
            data.extend_from_slice(&[0u8; 32]);
            Err(EvmError::Reverted { data })
        };
        let caller = MockCaller::new()
            .universal()
            .on(move |t, _| (t == UNIVERSAL_RESOLVER).then(offchain))
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(|| Ok(bool_word(true))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == resolve_sel).then(offchain));
        assert!(matches!(
            resolve_address(&caller, "jesse.base.eth"),
            Err(EnsError::OffchainLookup { lookup: None, wrapped: true, reverse_claim: None })
        ));
        assert!(*caller.calls.borrow() > 1, "the walk ran after the Universal Resolver");
        // A ResolverError wrapping a lookup it could not follow, or a Panic: an error.
        for inner in [OFFCHAIN_LOOKUP_SELECTOR, PANIC_SELECTOR] {
            let mut data = abi::selector("ResolverError(bytes)").to_vec();
            data.extend_from_slice(&{
                let mut w = [0u8; 32];
                w[31] = 0x20;
                w
            });
            data.extend_from_slice(&{
                let mut w = [0u8; 32];
                w[31] = 36;
                w
            });
            data.extend_from_slice(&inner);
            data.extend_from_slice(&[0u8; 60]);
            let c = MockCaller::new()
                .universal()
                .on(move |t, _| (t == UNIVERSAL_RESOLVER).then(|| Err(EvmError::Reverted { data: data.clone() })));
            assert!(matches!(resolve_address(&c, "x.eth"), Err(EnsError::Call(_))));
        }
        // A malformed name is refused before any call.
        let none = MockCaller::new().universal();
        assert!(matches!(
            resolve_address(&none, "a..eth"),
            Err(EnsError::InvalidName(_))
        ));
        assert_eq!(*none.calls.borrow(), 0);
    }

    #[test]
    fn a_primary_name_is_the_universal_resolvers_checked_answer() {
        let reverse_sel = abi::selector("reverse(bytes,uint256)");
        let mut want = reverse_sel.to_vec();
        want.extend_from_slice(&{
            let mut w = [0u8; 32];
            w[31] = 0x40;
            w
        });
        want.extend_from_slice(&{
            let mut w = [0u8; 32];
            w[31] = 60;
            w
        });
        want.extend_from_slice(&{
            let mut w = [0u8; 32];
            w[31] = 20;
            w
        });
        want.extend_from_slice(&VITALIK);
        want.extend_from_slice(&[0u8; 12]);
        let caller = MockCaller::new()
            .universal()
            .on(move |t, cd| {
                (t == UNIVERSAL_RESOLVER && cd == want.as_slice())
                    .then(|| Ok(ur_reverse_answer("vitalik.eth")))
            })
            .on(|t, _| {
                (t == REGISTRY).then(|| panic!("registry read through the Universal Resolver"))
            });
        assert_eq!(
            reverse_resolve(&caller, VITALIK).unwrap().as_deref(),
            Some("vitalik.eth")
        );
        // No primary name: an empty string.
        let empty = MockCaller::new().universal().on(move |t, cd| {
            (t == UNIVERSAL_RESOLVER && sel(cd) == reverse_sel).then(|| Ok(ur_reverse_answer("")))
        });
        assert_eq!(reverse_resolve(&empty, VITALIK), Ok(None));
        // A name that does not point back, or any other revert of its own: none.
        for e in [
            "ReverseAddressMismatch(string,bytes)",
            "ResolverNotFound(bytes)",
        ] {
            let c = MockCaller::new()
                .universal()
                .on(move |t, _| (t == UNIVERSAL_RESOLVER).then(|| custom_error(e)));
            assert_eq!(reverse_resolve(&c, VITALIK), Ok(None), "{e}");
        }
        // A name no forward check could have passed (an empty label): none.
        let bad = MockCaller::new()
            .universal()
            .on(move |t, _| (t == UNIVERSAL_RESOLVER).then(|| Ok(ur_reverse_answer("a..eth"))));
        assert_eq!(reverse_resolve(&bad, VITALIK), Ok(None));
        // Off chain: the registry walk reads the reverse record instead (here it
        // finds none), as for a record.
        let off = MockCaller::new().universal().on(|t, _| {
            (t == UNIVERSAL_RESOLVER).then(|| {
                let mut data = OFFCHAIN_LOOKUP_SELECTOR.to_vec();
                data.extend_from_slice(&[0u8; 32]);
                Err(EvmError::Reverted { data })
            })
        });
        assert_eq!(reverse_resolve(&off, VITALIK), Ok(None));
        assert!(*off.calls.borrow() > 1, "the walk ran after the Universal Resolver");
        assert_eq!(
            decode_name_answer(&ur_reverse_answer("vitalik.eth")).as_deref(),
            Some("vitalik.eth")
        );
    }

    /// ABI `HttpError(uint16 status, string message)`.
    fn http_error() -> Vec<u8> {
        let mut data = abi::selector("HttpError(uint16,string)").to_vec();
        data.extend_from_slice(&{
            let mut w = [0u8; 32];
            w[30] = 0x01;
            w[31] = 0xf4; // 500
            w
        });
        data.extend_from_slice(&{
            let mut w = [0u8; 32];
            w[31] = 0x40;
            w
        });
        data.extend_from_slice(&[0u8; 32]); // ""
        data
    }

    #[test]
    fn a_failed_gateway_behind_the_universal_resolver_is_an_error_not_no_record() {
        assert_eq!(abi::selector("HttpError(uint16,string)"), HTTP_ERROR_SELECTOR);
        assert_eq!(abi::selector("ResolverError(bytes)"), RESOLVER_ERROR_SELECTOR);
        let direct = MockCaller::new()
            .universal()
            .on(|t, _| (t == UNIVERSAL_RESOLVER).then(|| Err(EvmError::Reverted { data: http_error() })));
        assert!(matches!(resolve_address(&direct, "jesse.base.eth"), Err(EnsError::Call(_))));
        assert!(matches!(reverse_resolve(&direct, VITALIK), Err(EnsError::Call(_))));
        // A ResolverError wrapping one, as the callback of a batch-gateway round
        // reverts when the name's own gateway failed.
        let wrapped = {
            let inner = http_error();
            let mut data = abi::selector("ResolverError(bytes)").to_vec();
            data.extend_from_slice(&{
                let mut w = [0u8; 32];
                w[31] = 0x20;
                w
            });
            data.extend_from_slice(&{
                let mut w = [0u8; 32];
                w[31] = inner.len() as u8;
                w
            });
            data.extend_from_slice(&inner);
            data.extend(std::iter::repeat_n(0u8, (32 - inner.len() % 32) % 32));
            data
        };
        let cb = MockCaller::new()
            .universal()
            .on(move |t, _| (t == UNIVERSAL_RESOLVER).then(|| Err(EvmError::Reverted { data: wrapped.clone() })));
        assert!(matches!(
            ccip_callback(&cb, UNIVERSAL_RESOLVER, [0xef, 0x46, 0xc0, 0xb8], &[0xaa], &[], true),
            Err(EnsError::Call(_))
        ));
        // An Error(string) from its callback (a batch failure, or an off-chain
        // answer its resolver refused) is an error too; and so is one from a direct
        // call, which the Universal Resolver itself or its proxy raised (a
        // resolver's own revert comes wrapped in ResolverError): it fails closed.
        let mut reason = abi::selector("Error(string)").to_vec();
        reason.extend_from_slice(&[0u8; 64]);
        assert_eq!(&reason[..4], &ERROR_STRING_SELECTOR);
        let (r1, r2) = (reason.clone(), reason.clone());
        let cb2 = MockCaller::new().universal().on(move |t, _| (t == UNIVERSAL_RESOLVER).then(|| Err(EvmError::Reverted { data: r1.clone() })));
        assert!(matches!(
            ccip_callback(&cb2, UNIVERSAL_RESOLVER, [0xef, 0x46, 0xc0, 0xb8], &[0xaa], &[], true),
            Err(EnsError::Call(_))
        ));
        let direct2 = MockCaller::new().universal().on(move |t, _| (t == UNIVERSAL_RESOLVER).then(|| Err(EvmError::Reverted { data: r2.clone() })));
        assert!(matches!(resolve_address(&direct2, "x.eth"), Err(EnsError::Call(_))));
        // An empty revert or a Panic: not a reason it names, so an error.
        for data in [Vec::new(), abi::selector("Panic(uint256)").to_vec()] {
            let c = MockCaller::new().universal().on(move |t, _| (t == UNIVERSAL_RESOLVER).then(|| Err(EvmError::Reverted { data: data.clone() })));
            assert!(matches!(resolve_address(&c, "x.eth"), Err(EnsError::Call(_))));
            assert!(matches!(reverse_resolve(&c, VITALIK), Err(EnsError::Call(_))));
        }
        // The same revert from another contract's callback keeps the walk's rule.
        let other = MockCaller::new().universal().on(|t, _| (t == RESOLVER).then(|| Err(EvmError::Reverted { data: http_error() })));
        assert_eq!(ccip_callback(&other, RESOLVER, [0xcb; 4], &[0xaa], &[], true), Ok(None));
    }

    #[test]
    fn no_contract_at_the_universal_resolver_leaves_the_name_to_the_walk() {
        // Its call returns nothing (no code in this state): the registry walk
        // resolves, as on a chain without one.
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let addr_sel = abi::selector("addr(bytes32)");
        let caller = MockCaller::new()
            .universal()
            .on(|t, _| (t == UNIVERSAL_RESOLVER).then(|| Ok(Vec::new())))
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(|| Ok(bool_word(false))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == addr_sel).then(|| Ok(addr_word(VITALIK))));
        assert_eq!(resolve_address(&caller, "vitalik.eth"), Ok(Some(VITALIK)));
    }

    #[test]
    fn dirty_supports_interface_word_is_not_extended() {
        // A dirty word with a ZERO last byte must classify as legacy (Solidity
        // bool = last byte), so the resolver is still queried via addr().
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let addr_sel = abi::selector("addr(bytes32)");
        let caller = MockCaller::new()
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| {
                (t == RESOLVER && sel(cd) == supports_sel).then(|| {
                    let mut dirty = vec![0u8; 32];
                    dirty[0] = 0xff; // non-zero high byte, zero last byte
                    Ok(dirty)
                })
            })
            .on(move |t, cd| (t == RESOLVER && sel(cd) == addr_sel).then(|| Ok(addr_word(VITALIK))));
        assert_eq!(resolve_address(&caller, "vitalik.eth").unwrap(), Some(VITALIK));
    }

    #[test]
    fn legacy_exact_resolver_resolves_addr() {
        let addr_sel = abi::selector("addr(bytes32)");
        let resolver_sel = abi::selector("resolver(bytes32)");
        let caller = MockCaller::new()
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            // legacy resolver: supportsInterface reverts → not extended
            .on(move |t, cd| {
                (t == RESOLVER && sel(cd) == abi::selector("supportsInterface(bytes4)")).then(revert)
            })
            .on(move |t, cd| (t == RESOLVER && sel(cd) == addr_sel).then(|| Ok(addr_word(VITALIK))));
        let got = resolve_address(&caller, "vitalik.eth").unwrap();
        assert_eq!(got, Some(VITALIK));
    }

    #[test]
    fn wildcard_resolver_uses_ensip10_resolve() {
        let resolver_sel = abi::selector("resolver(bytes32)");
        let resolve_sel = abi::selector("resolve(bytes,bytes)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        // Registry: only the PARENT (eth) has a resolver → wildcard path.
        let caller = MockCaller::new()
            .on(move |t, cd| {
                if t != REGISTRY || sel(cd) != resolver_sel {
                    return None;
                }
                // resolver(namehash("vitalik.eth")) → 0 (no exact); resolver(namehash("eth")) → RESOLVER
                let node = &cd[4..36];
                if node == super::namehash("eth") {
                    Some(Ok(addr_word(RESOLVER)))
                } else {
                    Some(Ok(vec![0u8; 32])) // zero → keep walking
                }
            })
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(|| Ok(bool_word(true))))
            .on(move |t, cd| {
                // resolve(bytes,bytes) → bytes-wrapping the addr word
                (t == RESOLVER && sel(cd) == resolve_sel).then(|| {
                    // `resolve` returns `bytes` wrapping the inner addr return:
                    // offset(0x20) + length(0x20) + the addr word.
                    let mut o = vec![0u8; 32];
                    o[31] = 0x20;
                    let mut len = vec![0u8; 32];
                    len[31] = 0x20;
                    o.extend_from_slice(&len);
                    o.extend_from_slice(&addr_word(VITALIK));
                    Ok(o)
                })
            });
        let got = resolve_address(&caller, "vitalik.eth").unwrap();
        assert_eq!(got, Some(VITALIK));
    }

    #[test]
    fn no_resolver_is_none() {
        // Registry returns zero for every suffix → no resolver anywhere.
        let caller = MockCaller::new().on(|_t, _cd| Some(Ok(vec![0u8; 32])));
        assert_eq!(resolve_address(&caller, "nonexistent.eth").unwrap(), None);
    }

    #[test]
    fn malformed_name_errors_even_without_a_resolver() {
        // DNS-encoding runs BEFORE the walk (Java dispatchResolve ordering): an
        // interior empty label is InvalidName, never a clean "no record" — even
        // when the registry has no resolver for any suffix.
        let caller = MockCaller::new().on(|_t, _cd| Some(Ok(vec![0u8; 32])));
        assert!(matches!(
            resolve_address(&caller, "a..eth"),
            Err(EnsError::InvalidName(_))
        ));
    }

    #[test]
    fn non_wildcard_ancestor_cannot_resolve_subname() {
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        // Resolver only at the parent, and it is NOT a wildcard resolver.
        let caller = MockCaller::new()
            .on(move |t, cd| {
                if t != REGISTRY || sel(cd) != resolver_sel {
                    return None;
                }
                let node = &cd[4..36];
                Some(Ok(if node == super::namehash("eth") {
                    addr_word(RESOLVER)
                } else {
                    vec![0u8; 32]
                }))
            })
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(revert)); // not extended
        assert_eq!(resolve_address(&caller, "sub.eth").unwrap(), None);
    }

    #[test]
    fn zero_address_record_is_none() {
        let resolver_sel = abi::selector("resolver(bytes32)");
        let addr_sel = abi::selector("addr(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let caller = MockCaller::new()
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(revert))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == addr_sel).then(|| Ok(vec![0u8; 32]))); // zero addr
        assert_eq!(resolve_address(&caller, "vitalik.eth").unwrap(), None);
    }

    // ---- record types (EL-C-5-2) ----

    /// A legacy exact resolver answering `record_sel` with `response`.
    fn legacy_resolver_caller(
        record_sel: [u8; 4],
        response: Vec<u8>,
    ) -> MockCaller {
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        MockCaller::new()
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(revert))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == record_sel).then(|| Ok(response.clone())))
    }

    /// `bytes`/`string` head-tail wrapping of `payload` (offset ‖ len ‖ data ‖ pad).
    fn dyn_bytes_return(payload: &[u8]) -> Vec<u8> {
        let mut o = vec![0u8; 32];
        o[31] = 0x20;
        let mut len = vec![0u8; 32];
        len[24..].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        o.extend_from_slice(&len);
        o.extend_from_slice(payload);
        o.extend(std::iter::repeat_n(0u8, (32 - (payload.len() % 32)) % 32));
        o
    }

    #[test]
    fn text_record_resolves_and_empty_is_none() {
        let text_sel = abi::selector("text(bytes32,string)");
        let caller = legacy_resolver_caller(text_sel, dyn_bytes_return(b"https://vitalik.ca"));
        assert_eq!(
            resolve_text(&caller, "vitalik.eth", "url").unwrap(),
            Some("https://vitalik.ca".to_string())
        );
        // The queried key must be inside the calldata (dynamic string arg).
        let empty = legacy_resolver_caller(text_sel, dyn_bytes_return(b""));
        assert_eq!(resolve_text(&empty, "vitalik.eth", "url").unwrap(), None);
        // Short return (< offset+len words) → None, not an error.
        let short = legacy_resolver_caller(text_sel, vec![0u8; 32]);
        assert_eq!(resolve_text(&short, "vitalik.eth", "url").unwrap(), None);
    }

    #[test]
    fn contenthash_and_multicoin_and_dnsrecord_empty_bytes_are_none() {
        for (sel4, run) in [
            (abi::selector("contenthash(bytes32)"),
             Box::new(|c: &dyn EthCaller| resolve_contenthash(c, "a.eth").unwrap())
                 as Box<dyn Fn(&dyn EthCaller) -> Option<Vec<u8>>>),
            (abi::selector("addr(bytes32,uint256)"),
             Box::new(|c: &dyn EthCaller| resolve_multicoin(c, "a.eth", 0).unwrap())),
            (abi::selector("dnsRecord(bytes32,bytes,uint16)"),
             Box::new(|c: &dyn EthCaller| resolve_dns_record(c, "a.eth", "a.eth", 1).unwrap())),
        ] {
            let payload = vec![0xC0u8, 0xFF, 0xEE];
            let full = legacy_resolver_caller(sel4, dyn_bytes_return(&payload));
            assert_eq!(run(&full), Some(payload), "selector {sel4:02x?}");
            let empty = legacy_resolver_caller(sel4, dyn_bytes_return(b""));
            assert_eq!(run(&empty), None, "selector {sel4:02x?}");
        }
    }

    #[test]
    fn pubkey_fixed_tuple_and_zero_is_none() {
        let pk_sel = abi::selector("pubkey(bytes32)");
        let mut xy = vec![0x0A; 32];
        xy.extend_from_slice(&[0x0B; 32]);
        let caller = legacy_resolver_caller(pk_sel, xy);
        assert_eq!(
            resolve_pubkey(&caller, "a.eth").unwrap(),
            Some(([0x0A; 32], [0x0B; 32]))
        );
        let zero = legacy_resolver_caller(pk_sel, vec![0u8; 64]);
        assert_eq!(resolve_pubkey(&zero, "a.eth").unwrap(), None);
        let short = legacy_resolver_caller(pk_sel, vec![0u8; 32]);
        assert_eq!(resolve_pubkey(&short, "a.eth").unwrap(), None);
    }

    #[test]
    fn abi_record_returns_content_type_and_data() {
        let abi_sel = abi::selector("ABI(bytes32,uint256)");
        // (uint256 contentType=1, bytes data="{}") — offset 0x40 (after 2 head words).
        let mut ret = vec![0u8; 32];
        ret[31] = 1;
        let mut off = vec![0u8; 32];
        off[31] = 0x40;
        ret.extend_from_slice(&off);
        let mut len = vec![0u8; 32];
        len[31] = 2;
        ret.extend_from_slice(&len);
        ret.extend_from_slice(b"{}");
        ret.extend_from_slice(&[0u8; 30]);
        let caller = legacy_resolver_caller(abi_sel, ret);
        assert_eq!(resolve_abi(&caller, "a.eth", 0xF).unwrap(), Some((1, b"{}".to_vec())));
        // Empty data → None even with a non-zero contentType word shape.
        let mut empty = vec![0u8; 32];
        empty[31] = 1;
        let mut off2 = vec![0u8; 32];
        off2[31] = 0x40;
        empty.extend_from_slice(&off2);
        empty.extend_from_slice(&[0u8; 32]); // len 0
        let caller2 = legacy_resolver_caller(abi_sel, empty);
        assert_eq!(resolve_abi(&caller2, "a.eth", 0xF).unwrap(), None);
    }

    #[test]
    fn interface_implementer_zero_is_none() {
        let ii_sel = abi::selector("interfaceImplementer(bytes32,bytes4)");
        let caller = legacy_resolver_caller(ii_sel, addr_word([0x77; 20]));
        assert_eq!(
            resolve_interface_implementer(&caller, "a.eth", [0x5b, 0x5e, 0x13, 0x9f]).unwrap(),
            Some([0x77; 20])
        );
        let zero = legacy_resolver_caller(ii_sel, vec![0u8; 32]);
        assert_eq!(
            resolve_interface_implementer(&zero, "a.eth", [0x5b, 0x5e, 0x13, 0x9f]).unwrap(),
            None
        );
    }

    #[test]
    fn records_ride_the_ensip10_wrap() {
        // A WILDCARD resolver: the text() inner call must arrive wrapped in
        // resolve(bytes,bytes) and the answer is bytes-unwrapped.
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let resolve_sel = abi::selector("resolve(bytes,bytes)");
        let text_sel = abi::selector("text(bytes32,string)");
        let caller = MockCaller::new()
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(|| Ok(bool_word(true))))
            .on(move |t, cd| {
                if t != RESOLVER || sel(cd) != resolve_sel {
                    return None;
                }
                // The inner call (2nd dynamic arg) must be the text() call.
                let inner = abi::decode_dynamic_bytes(&cd[4..], 1).unwrap();
                assert_eq!(&inner[..4], &text_sel);
                // Return bytes-wrapping of the inner string return.
                Some(Ok(dyn_bytes_return(&dyn_bytes_return(b"wrapped!"))))
            });
        assert_eq!(
            resolve_text(&caller, "sub.gateway.eth", "url").unwrap(),
            Some("wrapped!".to_string())
        );
    }

    // ---- reverse resolution (EL-C-5-2) ----

    /// registry.resolver(REVERSE node) → REV_RESOLVER; name(node) → `claimed`;
    /// then the forward path for `claimed` → `forward_addr`.
    fn reverse_caller(claimed: &str, forward_addr: [u8; 20]) -> MockCaller {
        const REV_RESOLVER: [u8; 20] = [0x55; 20];
        let resolver_sel = abi::selector("resolver(bytes32)");
        let name_sel = abi::selector("name(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let addr_sel = abi::selector("addr(bytes32)");
        let rev_node = namehash(&reverse_name(VITALIK));
        let claimed_ret = dyn_bytes_return(claimed.as_bytes());
        MockCaller::new()
            .on(move |t, cd| {
                (t == REGISTRY && sel(cd) == resolver_sel && cd[4..36] == rev_node)
                    .then(|| Ok(addr_word(REV_RESOLVER)))
            })
            .on(move |t, cd| {
                (t == REV_RESOLVER && sel(cd) == name_sel).then(|| Ok(claimed_ret.clone()))
            })
            // forward path: exact resolver for the claimed name, legacy.
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(revert))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == addr_sel).then(|| Ok(addr_word(forward_addr))))
    }

    #[test]
    fn reverse_resolves_with_forward_verify() {
        let caller = reverse_caller("vitalik.eth", VITALIK);
        assert_eq!(reverse_resolve(&caller, VITALIK).unwrap(), Some("vitalik.eth".to_string()));
    }

    #[test]
    fn reverse_impersonation_is_rejected() {
        // The reverse record claims "vitalik.eth" but the forward resolution of
        // that name points at a DIFFERENT address → the claim is discarded.
        let caller = reverse_caller("vitalik.eth", [0xBA; 20]);
        assert_eq!(reverse_resolve(&caller, VITALIK).unwrap(), None);
    }

    #[test]
    fn reverse_malformed_claimed_name_is_none_not_error() {
        // A malicious reverse record claiming a malformed name ("a..eth") must
        // read as a failed forward-verify (None) — not surface InvalidName.
        let caller = reverse_caller("a..eth", VITALIK);
        assert_eq!(reverse_resolve(&caller, VITALIK).unwrap(), None);
    }

    #[test]
    fn reverse_empty_record_and_no_resolver_are_none() {
        // No resolver at the reverse node.
        let no_resolver = MockCaller::new().on(|_t, _cd| Some(Ok(vec![0u8; 32])));
        assert_eq!(reverse_resolve(&no_resolver, VITALIK).unwrap(), None);
        // Resolver set but name() returns an empty string.
        let caller = reverse_caller("", VITALIK);
        assert_eq!(reverse_resolve(&caller, VITALIK).unwrap(), None);
    }

    #[test]
    fn reverse_walks_up_to_a_wildcard_resolver_on_the_reverse_node() {
        // A primary name set through ENSv2 on Sepolia (#671): no resolver at
        // <hex>.addr.reverse or addr.reverse; the `reverse` node's ENSIP-10
        // resolver answers name() through resolve(bytes,bytes).
        const WILD: [u8; 20] = [0x66; 20];
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let resolve_sel = abi::selector("resolve(bytes,bytes)");
        let name_sel = abi::selector("name(bytes32)");
        let addr_sel = abi::selector("addr(bytes32)");
        let rev = reverse_name(VITALIK);
        let rev_node = namehash(&rev);
        let rev_dns = dns_encode(&rev).unwrap();
        let reverse_node = namehash("reverse");
        let fwd_node = namehash("myotis.eth");
        let caller = MockCaller::new()
            .on(move |t, cd| {
                (t == REGISTRY && sel(cd) == resolver_sel && cd[4..36] == reverse_node)
                    .then(|| Ok(addr_word(WILD)))
            })
            .on(move |t, cd| {
                (t == REGISTRY && sel(cd) == resolver_sel && cd[4..36] == fwd_node)
                    .then(|| Ok(addr_word(RESOLVER)))
            })
            // Every other registry node (<hex>.addr.reverse, addr.reverse): none.
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word([0u8; 20]))))
            .on(move |t, cd| (t == WILD && sel(cd) == supports_sel).then(|| Ok(bool_word(true))))
            .on(move |t, cd| {
                if t != WILD || sel(cd) != resolve_sel {
                    return None;
                }
                assert_eq!(abi::decode_dynamic_bytes(&cd[4..], 0).unwrap(), rev_dns);
                let inner = abi::decode_dynamic_bytes(&cd[4..], 1).unwrap();
                assert_eq!(&inner[..4], &name_sel);
                assert_eq!(inner[4..36], rev_node);
                Some(Ok(dyn_bytes_return(&dyn_bytes_return(b"myotis.eth"))))
            })
            // The forward check: myotis.eth's own legacy resolver points back.
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(revert))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == addr_sel).then(|| Ok(addr_word(VITALIK))));
        assert_eq!(reverse_resolve(&caller, VITALIK).unwrap(), Some("myotis.eth".to_string()));
    }

    #[test]
    fn reverse_reads_an_exact_resolver_without_probing_it() {
        // vitalik's reverse resolver on mainnet (0x5fBb…F358) predates ERC-165:
        // supportsInterface hits INVALID, a halt the walk would report as a
        // failure. The exact reverse resolver is read as always, name() directly.
        const OLD_REVERSE: [u8; 20] = [0x5f; 20];
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let name_sel = abi::selector("name(bytes32)");
        let addr_sel = abi::selector("addr(bytes32)");
        let rev_node = namehash(&reverse_name(VITALIK));
        let claimed = dyn_bytes_return(b"vitalik.eth");
        let caller = MockCaller::new()
            .on(move |t, cd| {
                (t == REGISTRY && sel(cd) == resolver_sel && cd[4..36] == rev_node)
                    .then(|| Ok(addr_word(OLD_REVERSE)))
            })
            .on(move |t, cd| {
                (t == OLD_REVERSE && sel(cd) == supports_sel)
                    .then(|| Err(EvmError::Halted { reason: "InvalidFEOpcode".into() }))
            })
            .on(move |t, cd| (t == OLD_REVERSE && sel(cd) == name_sel).then(|| Ok(claimed.clone())))
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(revert))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == addr_sel).then(|| Ok(addr_word(VITALIK))));
        assert_eq!(reverse_resolve(&caller, VITALIK).unwrap(), Some("vitalik.eth".to_string()));
    }

    #[test]
    fn an_offchain_ancestor_reverse_resolver_surfaces_a_wrapped_lookup() {
        // The walk-up asks through resolve(), so its OffchainLookup must carry
        // wrapped=true: the callback's answer is then bytes-unwrapped before the
        // name is decoded. With wrapped=false an off-chain primary name would decode
        // as garbage, fail the forward check and vanish as "no record".
        const WILD: [u8; 20] = [0x66; 20];
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let resolve_sel = abi::selector("resolve(bytes,bytes)");
        let reverse_node = namehash("reverse");
        let body = offchain_revert_body(&["https://gateway.example/{sender}/{data}"]);
        let caller = MockCaller::new()
            .on(move |t, cd| {
                (t == REGISTRY && sel(cd) == resolver_sel && cd[4..36] == reverse_node)
                    .then(|| Ok(addr_word(WILD)))
            })
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word([0u8; 20]))))
            .on(move |t, cd| (t == WILD && sel(cd) == supports_sel).then(|| Ok(bool_word(true))))
            .on(move |t, cd| {
                (t == WILD && sel(cd) == resolve_sel)
                    .then(|| Err(EvmError::Reverted { data: body.clone() }))
            });
        match reverse_resolve(&caller, VITALIK) {
            Err(EnsError::OffchainLookup { lookup: Some(_), wrapped: true, reverse_claim: None }) => {}
            other => panic!("expected a wrapped OffchainLookup, got {other:?}"),
        }
    }

    #[test]
    fn reverse_does_not_ask_an_ancestors_legacy_resolver() {
        // A resolver on `reverse` without ENSIP-10 cannot answer for a subname.
        let resolver_sel = abi::selector("resolver(bytes32)");
        let name_sel = abi::selector("name(bytes32)");
        let reverse_node = namehash("reverse");
        let caller = MockCaller::new()
            .on(move |t, cd| {
                (t == REGISTRY && sel(cd) == resolver_sel && cd[4..36] == reverse_node)
                    .then(|| Ok(addr_word(RESOLVER)))
            })
            .on(move |t, cd| {
                (t == RESOLVER && sel(cd) == name_sel)
                    .then(|| panic!("name() asked of an ancestor's legacy resolver"))
            });
        assert_eq!(reverse_resolve(&caller, VITALIK).unwrap(), None);
    }

    // ---- CCIP-Read (EL-C-5-3) ----

    /// Hand-build a full OffchainLookup revert body (selector + 5-tuple).
    fn offchain_revert_body(urls: &[&str]) -> Vec<u8> {
        let word = |v: u64| {
            let mut w = [0u8; 32];
            w[24..].copy_from_slice(&v.to_be_bytes());
            w
        };
        let dyn_bytes = |b: &[u8]| {
            let mut out = word(b.len() as u64).to_vec();
            out.extend_from_slice(b);
            out.extend(std::iter::repeat_n(0u8, (32 - (b.len() % 32)) % 32));
            out
        };
        // Tail parts: urls array, callData, extraData — offsets from body start.
        let mut urls_tail = word(urls.len() as u64).to_vec();
        let mut elems = Vec::new();
        let mut rel = urls.len() * 32;
        for u in urls {
            urls_tail.extend_from_slice(&word(rel as u64));
            let e = dyn_bytes(u.as_bytes());
            rel += e.len();
            elems.extend_from_slice(&e);
        }
        urls_tail.extend_from_slice(&elems);
        let call_data = dyn_bytes(&[0xCA, 0x11]);
        let extra_data = dyn_bytes(&[0xEE; 3]);

        let urls_off = 160u64;
        let calldata_off = urls_off + urls_tail.len() as u64;
        let extra_off = calldata_off + call_data.len() as u64;

        let mut body = OFFCHAIN_LOOKUP_SELECTOR.to_vec();
        body.extend_from_slice(&addr_word([0x5E; 20])); // sender
        body.extend_from_slice(&word(urls_off));
        body.extend_from_slice(&word(calldata_off));
        let mut cb = [0u8; 32];
        cb[..4].copy_from_slice(&[0xCB, 0xCB, 0xCB, 0xCB]); // left-aligned bytes4
        body.extend_from_slice(&cb);
        body.extend_from_slice(&word(extra_off));
        body.extend_from_slice(&urls_tail);
        body.extend_from_slice(&call_data);
        body.extend_from_slice(&extra_data);
        body
    }

    #[test]
    fn offchain_lookup_tuple_round_trips() {
        let body = offchain_revert_body(&["https://gw.example/{sender}/{data}", "https://b.example"]);
        let got = decode_offchain_lookup(&body[4..]).expect("decodes");
        assert_eq!(got.sender, [0x5E; 20]);
        assert_eq!(got.urls, vec!["https://gw.example/{sender}/{data}", "https://b.example"]);
        assert_eq!(got.call_data, vec![0xCA, 0x11]);
        assert_eq!(got.callback_function, [0xCB, 0xCB, 0xCB, 0xCB]);
        assert_eq!(got.extra_data, vec![0xEE; 3]);

        // The resolver path carries the tuple out through the error.
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let body2 = body.clone();
        let caller = MockCaller::new()
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(RESOLVER))))
            .on(move |t, cd| (t == RESOLVER && sel(cd) == supports_sel).then(revert))
            .on(move |t, _cd| (t == RESOLVER).then(|| Err(EvmError::Reverted { data: body2.clone() })));
        match resolve_address(&caller, "offchain.eth") {
            Err(EnsError::OffchainLookup { lookup: Some(l), wrapped: false, reverse_claim: None }) => {
                assert_eq!(l.sender, [0x5E; 20]);
                assert_eq!(l.urls.len(), 2);
            }
            other => panic!("expected carried tuple, got {other:?}"),
        }
    }

    #[test]
    fn oversized_url_list_is_rejected() {
        let urls: Vec<String> = (0..33).map(|i| format!("https://{i}.example")).collect();
        let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
        let body = offchain_revert_body(&refs);
        assert!(decode_offchain_lookup(&body[4..]).is_none()); // > MAX_CCIP_URLS
    }

    #[test]
    fn ccip_callback_calls_sender_and_unwraps() {
        const SENDER: [u8; 20] = [0x5E; 20];
        let caller = MockCaller::new().on(move |t, cd| {
            if t != SENDER || cd[..4] != [0xCB, 0xCB, 0xCB, 0xCB] {
                return None;
            }
            // (response, extraData) arrive head-tail after the selector.
            let resp = abi::decode_dynamic_bytes(&cd[4..], 0).unwrap();
            let extra = abi::decode_dynamic_bytes(&cd[4..], 1).unwrap();
            assert_eq!(resp, vec![0xAA]);
            assert_eq!(extra, vec![0xEE; 3]);
            // Return bytes-wrapping of an addr word (the wrapped path unwraps).
            Some(Ok(dyn_bytes_return(&addr_word(VITALIK))))
        });
        let out = ccip_callback(&caller, SENDER, [0xCB; 4], &[0xAA], &[0xEE; 3], true)
            .unwrap()
            .unwrap();
        assert_eq!(abi::decode_address(&out), Some(VITALIK));
        // A second OffchainLookup revert from the callback stays distinguishable
        // (the host enforces the recursion cap).
        let again = MockCaller::new().on(move |t, _cd| {
            (t == SENDER).then(|| {
                Err(EvmError::Reverted { data: OFFCHAIN_LOOKUP_SELECTOR.to_vec() })
            })
        });
        assert!(matches!(
            ccip_callback(&again, SENDER, [0xCB; 4], &[0xAA], &[], false),
            Err(EnsError::OffchainLookup { .. })
        ));
    }

    /// An exact legacy reverse resolver that claims `claimed` on chain, and a
    /// `cb.id`-style ENSIP-10 resolver on `cb.id` whose `resolve()` reverts with
    /// an OffchainLookup for every forward record of a subname.
    fn onchain_claim_offchain_forward_caller(claimed: &'static str) -> MockCaller {
        const REV_RESOLVER: [u8; 20] = [0x5f; 20];
        const CB_RESOLVER: [u8; 20] = [0x6c; 20];
        let resolver_sel = abi::selector("resolver(bytes32)");
        let supports_sel = abi::selector("supportsInterface(bytes4)");
        let resolve_sel = abi::selector("resolve(bytes,bytes)");
        let name_sel = abi::selector("name(bytes32)");
        let rev_node = namehash(&reverse_name(VITALIK));
        let cb_node = namehash("cb.id");
        let body = offchain_revert_body(&["https://gw.example/{sender}/{data}.json"]);
        MockCaller::new()
            .on(move |t, cd| {
                (t == REGISTRY && sel(cd) == resolver_sel && cd[4..36] == rev_node)
                    .then(|| Ok(addr_word(REV_RESOLVER)))
            })
            .on(move |t, cd| {
                (t == REV_RESOLVER && sel(cd) == name_sel)
                    .then(|| Ok(dyn_bytes_return(claimed.as_bytes())))
            })
            .on(move |t, cd| {
                (t == REGISTRY && sel(cd) == resolver_sel && cd[4..36] == cb_node)
                    .then(|| Ok(addr_word(CB_RESOLVER)))
            })
            // x.cb.id itself has no resolver: the walk finds cb.id's.
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word([0u8; 20]))))
            .on(move |t, cd| (t == CB_RESOLVER && sel(cd) == supports_sel).then(|| Ok(bool_word(true))))
            .on(move |t, cd| {
                (t == CB_RESOLVER && sel(cd) == resolve_sel)
                    .then(|| Err(EvmError::Reverted { data: body.clone() }))
            })
    }

    #[test]
    fn an_onchain_claim_with_an_offchain_forward_record_surfaces_the_claim() {
        // The claim is on chain, its forward check is not: the lookup the host
        // drives is the FORWARD one, so it must say so and carry the claim —
        // the round answers x.cb.id's address, not a name.
        let caller = onchain_claim_offchain_forward_caller("x.cb.id");
        match reverse_resolve(&caller, VITALIK) {
            Err(EnsError::OffchainLookup { lookup: Some(l), wrapped: true, reverse_claim }) => {
                assert_eq!(l.sender, [0x5E; 20]);
                assert_eq!(reverse_claim.as_deref(), Some("x.cb.id"));
            }
            other => panic!("expected the forward check's lookup with its claim, got {other:?}"),
        }
    }

    #[test]
    fn a_forward_check_round_answers_the_claim_when_it_points_back() {
        // The continuation of the lookup above: the gateway answered, the
        // resolver's callback returns x.cb.id's address (ENSIP-10-wrapped).
        const SENDER: [u8; 20] = [0x5E; 20];
        let callback = |answer: [u8; 20]| {
            MockCaller::new().on(move |t, cd| {
                (t == SENDER && cd[..4] == [0xCB; 4])
                    .then(|| Ok(dyn_bytes_return(&addr_word(answer))))
            })
        };
        let raw = ccip_callback(&callback(VITALIK), SENDER, [0xCB; 4], &[0xAA], &[0xEE; 3], true)
            .unwrap()
            .unwrap();
        assert_eq!(reverse_forward_answer(VITALIK, "x.cb.id", &raw), Some("x.cb.id".to_string()));
        // Read as the reverse record's own name() answer, as the continuation did
        // before the claim travelled with the lookup, the address is no name:
        // a valid primary name vanished as "no record".
        assert_eq!(decode_name_answer(&raw), None);

        // The claimed name pointing elsewhere is a failed verify.
        let raw = ccip_callback(&callback([0xBA; 20]), SENDER, [0xCB; 4], &[0xAA], &[0xEE; 3], true)
            .unwrap()
            .unwrap();
        assert_eq!(reverse_forward_answer(VITALIK, "x.cb.id", &raw), None);
        // A zero address record is no record, never a match for the zero address.
        assert_eq!(reverse_forward_answer([0u8; 20], "x.cb.id", &addr_word([0u8; 20])), None);
    }

    #[test]
    fn verifying_a_gateway_supplied_claim_carries_it_into_the_forward_lookup() {
        // An off-chain claim (decoded from a claim round's callback) whose forward
        // record is off chain too: the second lookup is the forward check's and
        // says so, like the on-chain claim's.
        let caller = onchain_claim_offchain_forward_caller("unused.eth");
        match verify_reverse_claim(&caller, VITALIK, "x.cb.id".to_string()) {
            Err(EnsError::OffchainLookup { lookup: Some(_), wrapped: true, reverse_claim }) => {
                assert_eq!(reverse_claim.as_deref(), Some("x.cb.id"));
            }
            other => panic!("expected the forward check's lookup with its claim, got {other:?}"),
        }
        // A malformed claim stays a failed verify, before any lookup.
        assert_eq!(verify_reverse_claim(&caller, VITALIK, "a..eth".to_string()), Ok(None));
    }

    #[test]
    fn reverse_name_is_lowercase_hex() {
        assert_eq!(
            reverse_name([0xd8; 20]),
            format!("{}.addr.reverse", "d8".repeat(20))
        );
    }

    // ---- ownership ----

    const USER: [u8; 20] = [0x51; 20];
    const WRAPPER_MAINNET: [u8; 20] = [
        0xd4, 0x41, 0x6b, 0x13, 0xd2, 0xb3, 0xa9, 0xab, 0xae, 0x7a, 0xcd, 0x5d, 0x6c, 0x2b, 0xbd,
        0xbe, 0x25, 0x68, 0x64, 0x01,
    ];

    fn u64_word(v: u64) -> Vec<u8> {
        let mut w = vec![0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        w
    }

    /// The registry's owner/resolver answers for every node, plus the registrar's
    /// `ownerOf` / `nameExpires` / `GRACE_PERIOD` as given (`ownerOf` None = revert).
    fn ownership_caller(
        owner: [u8; 20],
        token_owner: Option<[u8; 20]>,
        expires: u64,
    ) -> MockCaller {
        ownership_caller_with_resolver(owner, RESOLVER, token_owner, expires)
    }

    /// The Universal Resolver is unscripted here: its zero answer to
    /// `ROOT_REGISTRY()` reads as no ENSv2 root (mainnet before block 26,284,289).
    fn ownership_caller_with_resolver(
        owner: [u8; 20],
        resolver: [u8; 20],
        token_owner: Option<[u8; 20]>,
        expires: u64,
    ) -> MockCaller {
        with_v1_ownership(MockCaller::new(), owner, resolver, token_owner, expires)
    }

    /// [`ownership_caller_with_resolver`]'s v1 answers, added to `caller`.
    fn with_v1_ownership(
        caller: MockCaller,
        owner: [u8; 20],
        resolver: [u8; 20],
        token_owner: Option<[u8; 20]>,
        expires: u64,
    ) -> MockCaller {
        let owner_sel = abi::selector("owner(bytes32)");
        let resolver_sel = abi::selector("resolver(bytes32)");
        let owner_of_sel = abi::selector("ownerOf(uint256)");
        let expires_sel = abi::selector("nameExpires(uint256)");
        let grace_sel = abi::selector("GRACE_PERIOD()");
        caller
            .on(move |t, cd| (t == REGISTRY && sel(cd) == owner_sel).then(|| Ok(addr_word(owner))))
            .on(move |t, cd| (t == REGISTRY && sel(cd) == resolver_sel).then(|| Ok(addr_word(resolver))))
            .on(move |t, cd| {
                (t == BASE_REGISTRAR && sel(cd) == owner_of_sel)
                    .then(|| token_owner.map(addr_word).ok_or(EvmError::Reverted { data: vec![] }))
            })
            .on(move |t, cd| (t == BASE_REGISTRAR && sel(cd) == expires_sel).then(|| Ok(u64_word(expires))))
            .on(move |t, cd| (t == BASE_REGISTRAR && sel(cd) == grace_sel).then(|| Ok(u64_word(7_776_000))))
            // The NameWrapper's ownerOf(uint256(node)) → the user behind a wrapped name.
            .on(move |t, cd| (t == WRAPPER_MAINNET && sel(cd) == owner_of_sel).then(|| Ok(addr_word(USER))))
    }

    #[test]
    fn ownership_of_an_unwrapped_eth_name() {
        let caller = ownership_caller(USER, Some(USER), 1_823_155_031);
        let o = resolve_ownership(&caller, "Myotis.eth").unwrap().unwrap();
        assert_eq!(o.registrant, Some(USER));
        assert_eq!(o.manager, Some(USER));
        assert!(!o.wrapped);
        assert_eq!(o.resolver, Some(RESOLVER));
        assert_eq!(o.expires_at, Some(1_823_155_031));
        assert_eq!(o.grace_period, Some(7_776_000));
    }

    #[test]
    fn ownership_of_a_wrapped_eth_name_is_seen_through_the_wrapper() {
        // Registry owner and registrar token owner are both the NameWrapper; the
        // wrapper's own ownerOf(node) names the user.
        let caller = ownership_caller(WRAPPER_MAINNET, Some(WRAPPER_MAINNET), 1_823_155_031);
        let o = resolve_ownership(&caller, "myotis.eth").unwrap().unwrap();
        assert!(o.wrapped);
        assert_eq!(o.manager, Some(USER));
        assert_eq!(o.registrant, Some(USER));
        // On a chain without a known wrapper the same answers are taken as they are.
        let caller = ownership_caller(WRAPPER_MAINNET, Some(WRAPPER_MAINNET), 1_823_155_031)
            .on_chain(17000);
        let o = resolve_ownership(&caller, "myotis.eth").unwrap().unwrap();
        assert!(!o.wrapped);
        assert_eq!(o.manager, Some(WRAPPER_MAINNET));
        assert_eq!(o.registrant, Some(WRAPPER_MAINNET));
    }

    #[test]
    fn a_subname_has_a_manager_but_no_registrar_entry() {
        let caller = ownership_caller(USER, Some(USER), 1_823_155_031);
        let o = resolve_ownership(&caller, "sub.myotis.eth").unwrap().unwrap();
        assert_eq!(o.manager, Some(USER));
        assert_eq!(o.registrant, None);
        assert_eq!(o.expires_at, None);
        assert_eq!(o.grace_period, None);
        // Only the Universal Resolver (no ENSv2 root) and the registry (owner +
        // resolver) were asked.
        assert_eq!(*caller.calls.borrow(), 3);
    }

    #[test]
    fn an_expired_name_in_its_grace_period_keeps_its_expiry_but_no_registrant() {
        // ownerOf reverts from the expiry on; the registry still lists the old owner.
        let caller = ownership_caller(USER, None, 1_700_000_000);
        let o = resolve_ownership(&caller, "myotis.eth").unwrap().unwrap();
        assert_eq!(o.registrant, None);
        assert_eq!(o.manager, Some(USER));
        assert_eq!(o.expires_at, Some(1_700_000_000));
        assert_eq!(o.grace_period, Some(7_776_000));
    }

    #[test]
    fn an_unregistered_name_is_none_and_a_malformed_name_an_error() {
        let caller = ownership_caller_with_resolver([0u8; 20], [0u8; 20], None, 0);
        assert_eq!(resolve_ownership(&caller, "nobody-has-this.eth").unwrap(), None);
        // What the record reads reject (dns_encode), this rejects.
        assert!(matches!(resolve_ownership(&caller, "x..eth"), Err(EnsError::InvalidName(_))));
        assert!(matches!(resolve_ownership(&caller, ".eth"), Err(EnsError::InvalidName(_))));
        assert!(matches!(resolve_ownership(&caller, "x.eth.."), Err(EnsError::InvalidName(_))));
    }

    #[test]
    fn a_name_whose_owner_was_burned_but_keeps_a_resolver_is_on_chain() {
        // setOwner(node, 0) after setting the resolver — immutable records: the
        // records still resolve, so "nothing on chain" would contradict them.
        let caller = ownership_caller([0u8; 20], None, 0);
        let o = resolve_ownership(&caller, "fixed.myotis.eth").unwrap().unwrap();
        assert_eq!(o.manager, None);
        assert_eq!(o.registrant, None);
        assert_eq!(o.resolver, Some(RESOLVER));
        assert_eq!(o.expires_at, None);
    }

    #[test]
    fn a_trailing_dot_is_the_records_three_label_node_not_the_2ld() {
        // namehash("myotis.eth.") keeps the empty label, as the record reads do, so
        // the registrar (two-label .eth names only) is not asked.
        let caller = ownership_caller(USER, Some(USER), 1_823_155_031);
        let o = resolve_ownership(&caller, "myotis.eth.").unwrap().unwrap();
        assert_eq!(o.registrant, None);
        assert_eq!(o.expires_at, None);
        assert_eq!(*caller.calls.borrow(), 3);
    }

    // ---- ENSv2 (#671) ----

    const ROOT_V2: [u8; 20] = [0xb4; 20];
    const V2_RESOLVER: [u8; 20] = [0x5e; 20];
    /// Sepolia's pinned v1 mirror.
    const MIRROR: [u8; 20] = [
        0x32, 0x2b, 0x75, 0x81, 0xca, 0x21, 0x0a, 0x69, 0xc6, 0xd0, 0xe0, 0xd7, 0xc8, 0x8a, 0x76,
        0x88, 0xd2, 0x78, 0x9c, 0xb0,
    ];
    /// Mainnet's pinned v1 mirror.
    const MAINNET_MIRROR: [u8; 20] = [
        0x39, 0x4d, 0x8e, 0xb4, 0xa4, 0xfd, 0xf5, 0x99, 0x38, 0x4d, 0xea, 0xb2, 0x5f, 0x31, 0xd1,
        0x11, 0xd7, 0x55, 0xc3, 0x98,
    ];
    /// A name owner's own resolver that claims to be a v1 mirror.
    const SPOOF: [u8; 20] = [0x33; 20];
    /// ENSv2's `.eth` registry, the root's subregistry for `eth`.
    const ETH_REGISTRY_V2: [u8; 20] = [0xf6; 20];

    /// An ENSv2 chain: the Universal Resolver names a root registry and answers
    /// `findResolver(expect_dns)` with `found`. MIRROR is the v1 mirror (its
    /// `REGISTRY_V1()` is the v1 registry); V2_RESOLVER has no such getter.
    fn ensv2_chain(caller: MockCaller, expect_dns: Vec<u8>, found: [u8; 20]) -> MockCaller {
        let root_sel = abi::selector("ROOT_REGISTRY()");
        let find_sel = abi::selector("findResolver(bytes)");
        let v1_sel = abi::selector("REGISTRY_V1()");
        caller
            .on(move |t, cd| {
                (t == UNIVERSAL_RESOLVER && sel(cd) == root_sel).then(|| Ok(addr_word(ROOT_V2)))
            })
            .on(move |t, cd| {
                if t != UNIVERSAL_RESOLVER || sel(cd) != find_sel {
                    return None;
                }
                assert_eq!(abi::decode_dynamic_bytes(&cd[4..], 0).unwrap(), expect_dns);
                // (resolver, node, offset)
                let mut out = addr_word(found);
                out.extend_from_slice(&[0u8; 64]);
                Some(Ok(out))
            })
            .on(move |t, cd| (t == MIRROR && sel(cd) == v1_sel).then(|| Ok(addr_word(REGISTRY))))
            .on(move |t, cd| {
                (t == MAINNET_MIRROR && sel(cd) == v1_sel).then(|| Ok(addr_word(REGISTRY)))
            })
            .on(move |t, cd| (t == SPOOF && sel(cd) == v1_sel).then(|| Ok(addr_word(REGISTRY))))
            .on(move |t, cd| (t == V2_RESOLVER && sel(cd) == v1_sel).then(revert))
    }

    #[test]
    fn ownership_of_a_name_ensv2_decides_is_refused_before_any_v1_read() {
        // myotis.eth on Sepolia: registered in ENSv2 only. v1 would read it as
        // unowned, so nothing of v1 is asked. The name reaches the Universal
        // Resolver lowercased, as the registries hash it.
        let dns = dns_encode("myotis.eth").unwrap();
        let caller = ensv2_chain(MockCaller::new().on_chain(11_155_111), dns, V2_RESOLVER).on(|t, _| {
            (t == REGISTRY || t == BASE_REGISTRAR).then(|| panic!("v1 read for an ENSv2 name"))
        });
        assert_eq!(
            resolve_ownership(&caller, "Myotis.eth"),
            Err(EnsError::Unsupported(ENSV2_OWNERSHIP))
        );
    }

    #[test]
    fn a_name_ensv2_hands_to_its_v1_mirror_keeps_its_v1_ownership() {
        // Not migrated (ens.eth on Sepolia): ENSv2 resolves it through the v1
        // mirror, so v1's registry and registrar still decide it.
        let dns = dns_encode("ens.eth").unwrap();
        let caller = with_v1_ownership(
            ensv2_chain(MockCaller::new().on_chain(11_155_111), dns, MIRROR),
            USER,
            RESOLVER,
            Some(USER),
            1_823_155_031,
        );
        let o = resolve_ownership(&caller, "ens.eth").unwrap().unwrap();
        assert_eq!(o.registrant, Some(USER));
        assert_eq!(o.resolver, Some(RESOLVER));
        assert_eq!(o.expires_at, Some(1_823_155_031));
    }

    #[test]
    fn the_universal_resolver_pin_matches_the_java_engine() {
        // Byte-for-byte the Java EnsAddresses.UNIVERSAL_RESOLVER. A typo would fail
        // OPEN: a codeless account answers ROOT_REGISTRY() with nothing, read as "no
        // ENSv2 root", and v1 would answer for ENSv2 names again (#672 review).
        assert_eq!(
            UNIVERSAL_RESOLVER.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "eeeeeeee14d718c2b47d9923deab1335e144eeee"
        );
    }

    #[test]
    fn the_v1_mirror_pins_match_the_java_engine() {
        // Byte-for-byte the Java EnsAddresses.SEPOLIA_ENSV1_MIRROR and
        // MAINNET_ENSV1_MIRROR; none where ENSv2 is not live.
        let hex = |a: [u8; 20]| a.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(ensv1_mirror(11_155_111).unwrap()), "322b7581ca210a69c6d0e0d7c88a7688d2789cb0");
        assert_eq!(ensv1_mirror(11_155_111), Some(MIRROR));
        assert_eq!(
            hex(ensv1_mirror(1).unwrap()),
            "394d8eb4a4fdf599384deab25f31d111d755c398"
        );
        assert_eq!(ensv1_mirror(1), Some(MAINNET_MIRROR));
        assert_eq!(ensv1_mirror(17_000), None);
    }

    #[test]
    fn a_resolver_that_only_claims_to_be_the_mirror_does_not_hand_the_name_to_v1() {
        // #672 review: the name's ENSv2 owner sets its resolver and can make it
        // answer REGISTRY_V1() with the v1 registry. Only the pinned mirror counts,
        // or an ENSv2-only name would read as unowned again, on demand.
        let dns = dns_encode("myotis.eth").unwrap();
        let caller = ensv2_chain(MockCaller::new().on_chain(11_155_111), dns, SPOOF).on(|t, _| {
            (t == REGISTRY || t == BASE_REGISTRAR).then(|| panic!("v1 read for an ENSv2 name"))
        });
        assert_eq!(
            resolve_ownership(&caller, "myotis.eth"),
            Err(EnsError::Unsupported(ENSV2_OWNERSHIP))
        );
    }

    #[test]
    fn where_ensv2_is_live_but_no_mirror_is_pinned_no_name_is_v1s() {
        // An ENS chain without a pinned mirror (Holesky's table; mainnet between
        // activation and its pin): even the genuine mirror is not taken as v1's
        // word. Refusals, never v1 answers for names ENSv2 may have taken over.
        let dns = dns_encode("ens.eth").unwrap();
        let caller = ensv2_chain(MockCaller::new().on_chain(17_000), dns, MIRROR).on(|t, _| {
            (t == REGISTRY || t == BASE_REGISTRAR).then(|| panic!("v1 read for an ENSv2 name"))
        });
        assert_eq!(
            resolve_ownership(&caller, "ens.eth"),
            Err(EnsError::Unsupported(ENSV2_OWNERSHIP))
        );
    }

    #[test]
    fn a_mirror_of_another_registry_does_not_hand_the_name_to_v1() {
        // REGISTRY_V1() must name THIS registry: a resolver mirroring some other
        // registry is no evidence that this one decides the name.
        let dns = dns_encode("ens.eth").unwrap();
        let v1_sel = abi::selector("REGISTRY_V1()");
        let caller = MockCaller::new()
            .on_chain(11_155_111)
            .on(move |t, cd| (t == MIRROR && sel(cd) == v1_sel).then(|| Ok(addr_word([0x77; 20]))));
        let caller = ensv2_chain(caller, dns, MIRROR);
        assert_eq!(
            resolve_ownership(&caller, "ens.eth"),
            Err(EnsError::Unsupported(ENSV2_OWNERSHIP))
        );
    }

    #[test]
    fn a_universal_resolver_that_cannot_run_fails_ownership_instead_of_reading_v1() {
        // State that cannot be served is not "no ENSv2 root": answering from v1 then
        // would put the unowned reading of an ENSv2 name back.
        let root_sel = abi::selector("ROOT_REGISTRY()");
        let caller = MockCaller::new()
            .on_chain(11_155_111)
            .on(move |t, cd| {
                (t == UNIVERSAL_RESOLVER && sel(cd) == root_sel)
                    .then(|| Err(EvmError::Halted { reason: "state unavailable".into() }))
            })
            .on(|t, _| {
                (t == REGISTRY || t == BASE_REGISTRAR).then(|| panic!("v1 read after a failed check"))
            });
        assert!(matches!(
            resolve_ownership(&caller, "myotis.eth"),
            Err(EnsError::Call(EvmError::Halted { .. }))
        ));
    }

    #[test]
    fn a_stale_v1_entry_ensv2_knows_no_resolver_for_is_refused() {
        // alice.eth on Sepolia: expired, still holding a v1 resolver, unknown to
        // ENSv2. v1's answer is stale, not v1's to give.
        let dns = dns_encode("alice.eth").unwrap();
        let caller = with_v1_ownership(
            ensv2_chain(MockCaller::new().on_chain(11_155_111), dns, [0u8; 20]),
            USER,
            RESOLVER,
            Some(USER),
            1_785_054_756,
        );
        assert_eq!(
            resolve_ownership(&caller, "alice.eth"),
            Err(EnsError::Unsupported(ENSV2_OWNERSHIP))
        );
    }

    /// ENSv2's registries: the root answers `getStatus(labelhash("eth"))` with
    /// REGISTERED and `getSubregistry("eth")` with [`ETH_REGISTRY_V2`], which
    /// answers `getStatus` with `status(label)` (None = a revert) and
    /// `getSubregistry` with `sub(label)`. Labels are matched by their hash.
    fn with_v2_registries(
        caller: MockCaller,
        status: impl Fn(&str) -> Option<u64> + 'static,
        sub: impl Fn(&str) -> [u8; 20] + 'static,
    ) -> MockCaller {
        let status_sel = abi::selector("getStatus(uint256)");
        let sub_sel = abi::selector("getSubregistry(string)");
        let label_of = |cd: &[u8], known: &[&'static str]| -> &'static str {
            known
                .iter()
                .find(|l| cd[4..36] == myotis_core::keccak::keccak256(l.as_bytes()))
                .copied()
                .unwrap_or("?")
        };
        let known: &'static [&'static str] = &["eth", "nobody", "taken", "vitalik", "ens", "sub", ""];
        caller
            .on(move |t, cd| {
                (t == ROOT_V2 && sel(cd) == status_sel).then(|| {
                    Ok(u64_word(if label_of(cd, known) == "eth" {
                        STATUS_REGISTERED
                    } else {
                        STATUS_AVAILABLE
                    }))
                })
            })
            .on(move |t, cd| {
                (t == ROOT_V2 && sel(cd) == sub_sel).then(|| {
                    let label = abi::decode_dynamic_bytes(&cd[4..], 0).unwrap();
                    Ok(addr_word(if label == b"eth" {
                        ETH_REGISTRY_V2
                    } else {
                        [0u8; 20]
                    }))
                })
            })
            .on(move |t, cd| {
                (t == ETH_REGISTRY_V2 && sel(cd) == status_sel).then(|| {
                    status(label_of(cd, known))
                        .map(u64_word)
                        .ok_or(EvmError::Reverted { data: vec![] })
                })
            })
            .on(move |t, cd| {
                (t == ETH_REGISTRY_V2 && sel(cd) == sub_sel).then(|| {
                    let label = abi::decode_dynamic_bytes(&cd[4..], 0).unwrap();
                    Ok(addr_word(sub(std::str::from_utf8(&label).unwrap())))
                })
            })
    }

    #[test]
    fn a_name_neither_ensv2_nor_v1_holds_is_nothing_on_chain() {
        // streamonswarm.eth on mainnet: AVAILABLE in ENSv2's .eth registry, no
        // resolver named, nothing in v1 — nothing on chain, not a refusal.
        let dns = dns_encode("nobody.eth").unwrap();
        let caller = with_v1_ownership(
            with_v2_registries(
                ensv2_chain(MockCaller::new(), dns, [0u8; 20]),
                |_| Some(STATUS_AVAILABLE),
                |_| [0u8; 20],
            ),
            [0u8; 20],
            [0u8; 20],
            None,
            0,
        );
        assert_eq!(resolve_ownership(&caller, "nobody.eth"), Ok(None));
    }

    #[test]
    fn a_name_ensv2_holds_nothing_for_but_v1_still_does_is_refused() {
        // A stale v1 entry (an expired name ENSv2 does not carry): v1's answer is
        // not v1's to give, and "nothing" would contradict the v1 registry.
        let dns = dns_encode("nobody.eth").unwrap();
        let caller = with_v1_ownership(
            with_v2_registries(
                ensv2_chain(MockCaller::new(), dns, [0u8; 20]),
                |_| Some(STATUS_AVAILABLE),
                |_| [0u8; 20],
            ),
            USER,
            RESOLVER,
            None,
            1_785_054_756,
        );
        assert_eq!(
            resolve_ownership(&caller, "nobody.eth"),
            Err(EnsError::Unsupported(ENSV2_OWNERSHIP))
        );
    }

    #[test]
    fn a_name_ensv2_registered_without_a_resolver_is_refused_before_any_v1_read() {
        // REGISTERED, RESERVED, or a status that cannot be read: something is
        // there (or may be), so no "nothing" and no v1 answer.
        for status in [Some(STATUS_REGISTERED), Some(1), Some(7), None] {
            let dns = dns_encode("taken.eth").unwrap();
            let caller = with_v2_registries(
                ensv2_chain(MockCaller::new(), dns, [0u8; 20]),
                move |_| status,
                |_| [0u8; 20],
            )
            .on(|t, _| {
                (t == REGISTRY || t == BASE_REGISTRAR).then(|| panic!("v1 read for an ENSv2 name"))
            });
            assert_eq!(
                resolve_ownership(&caller, "taken.eth"),
                Err(EnsError::Unsupported(ENSV2_OWNERSHIP)),
                "status {status:?}"
            );
        }
    }

    #[test]
    fn a_trailing_dot_asks_ensv2_about_the_name_the_universal_resolver_answered_for() {
        // findResolver gets dns_encode("taken.eth.") = taken.eth, so ENSv2 is asked
        // about taken.eth too: REGISTERED there is refused, not read as the empty
        // label's AVAILABLE (code review).
        let dns = dns_encode("taken.eth").unwrap();
        let caller = with_v2_registries(
            ensv2_chain(MockCaller::new(), dns, [0u8; 20]),
            |_| Some(STATUS_REGISTERED),
            |_| [0u8; 20],
        )
        .on(|t, _| (t == REGISTRY || t == BASE_REGISTRAR).then(|| panic!("v1 read for an ENSv2 name")));
        assert_eq!(resolve_ownership(&caller, "taken.eth."), Err(EnsError::Unsupported(ENSV2_OWNERSHIP)));
        // AVAILABLE: nothing, with v1 read at the dotted node, as the records are.
        let dns = dns_encode("nobody.eth").unwrap();
        let caller = with_v1_ownership(
            with_v2_registries(ensv2_chain(MockCaller::new(), dns, [0u8; 20]), |_| Some(STATUS_AVAILABLE), |_| [0u8; 20]),
            [0u8; 20],
            [0u8; 20],
            None,
            0,
        );
        assert_eq!(resolve_ownership(&caller, "nobody.eth."), Ok(None));
    }

    #[test]
    fn a_subname_below_a_registered_name_without_a_subregistry_is_nothing() {
        // sub.taken.eth: taken.eth is REGISTERED in ENSv2 but has no subregistry,
        // so ENSv2 registers nothing below it; v1 holds nothing either.
        let dns = dns_encode("sub.taken.eth").unwrap();
        let caller = with_v1_ownership(
            with_v2_registries(
                ensv2_chain(MockCaller::new(), dns, [0u8; 20]),
                |_| Some(STATUS_REGISTERED),
                |_| [0u8; 20],
            ),
            [0u8; 20],
            [0u8; 20],
            None,
            0,
        );
        assert_eq!(resolve_ownership(&caller, "sub.taken.eth"), Ok(None));
    }

    #[test]
    fn a_universal_resolver_that_cannot_walk_the_name_is_not_nothing() {
        // A reverting findResolver: which resolver ENSv2 names is unknown, so the
        // registries are not asked and the read is refused.
        let find_sel = abi::selector("findResolver(bytes)");
        let root_sel = abi::selector("ROOT_REGISTRY()");
        let caller = MockCaller::new()
            .on(move |t, cd| {
                (t == UNIVERSAL_RESOLVER && sel(cd) == root_sel).then(|| Ok(addr_word(ROOT_V2)))
            })
            .on(move |t, cd| (t == UNIVERSAL_RESOLVER && sel(cd) == find_sel).then(revert))
            .on(|t, _| {
                (t == ROOT_V2 || t == REGISTRY)
                    .then(|| panic!("read after an unusable findResolver"))
            });
        assert_eq!(
            resolve_ownership(&caller, "nobody.eth"),
            Err(EnsError::Unsupported(ENSV2_OWNERSHIP))
        );
    }

    #[test]
    fn a_name_registered_in_ensv2_with_the_mirror_as_its_resolver_is_refused() {
        // #938 review: the mirror is a public contract, and a migrated name's owner
        // can set it as the resolver. REGISTERED in ENSv2 is ENSv2's, whatever its
        // resolver; so is a name whose ENSv2 state cannot be read. No v1 read.
        for status in [Some(STATUS_REGISTERED), Some(7), None] {
            for (chain, mirror) in [(11_155_111, MIRROR), (1, MAINNET_MIRROR)] {
                let dns = dns_encode("taken.eth").unwrap();
                let caller = with_v2_registries(
                    ensv2_chain(MockCaller::new().on_chain(chain), dns, mirror),
                    move |_| status,
                    |_| [0u8; 20],
                )
                .on(|t, _| (t == REGISTRY || t == BASE_REGISTRAR).then(|| panic!("v1 read for an ENSv2 name")));
                assert_eq!(
                    resolve_ownership(&caller, "taken.eth"),
                    Err(EnsError::Unsupported(ENSV2_OWNERSHIP)),
                    "chain {chain}, status {status:?}"
                );
            }
        }
    }

    #[test]
    fn a_mainnet_name_ensv2_hands_to_the_mainnet_mirror_keeps_its_v1_ownership() {
        // vitalik.eth on mainnet (RESERVED in ENSv2): the Universal Resolver
        // names mainnet's pinned mirror, so v1 decides.
        let dns = dns_encode("vitalik.eth").unwrap();
        let caller = with_v1_ownership(
            with_v2_registries(
                ensv2_chain(MockCaller::new().on_chain(1), dns, MAINNET_MIRROR),
                |_| Some(STATUS_RESERVED),
                |_| [0u8; 20],
            ),
            USER,
            RESOLVER,
            Some(USER),
            1_823_155_031,
        );
        let o = resolve_ownership(&caller, "vitalik.eth").unwrap().unwrap();
        assert_eq!(o.registrant, Some(USER));
        // Sepolia's mirror is not mainnet's.
        let dns = dns_encode("vitalik.eth").unwrap();
        let caller = ensv2_chain(MockCaller::new().on_chain(1), dns, MIRROR);
        assert_eq!(
            resolve_ownership(&caller, "vitalik.eth"),
            Err(EnsError::Unsupported(ENSV2_OWNERSHIP))
        );
    }
}
