//! The Wei Name Service (`.wei`) and the Gwei Name Service (`.gwei`): name trees
//! outside ENS, each one immutable `NameNFT` contract that is registry, registrar
//! and resolver at once. GNS is a fork of WNS without an owner; every read used
//! here is the same in both.
//!
//! A name's token id is its EIP-137 namehash under the zero root, and the contract
//! answers ENS's own record calls (`addr`, `text`, `contenthash` by node), so a
//! record is one `eth_call` to it: no registry walk, no Universal Resolver, no
//! gateway. An expired name, and a subname whose parent changed hands, answers as
//! empty by the contract's own rule, judged at the block the call runs against.
//!
//! Java twin: `io.myotis.ens.NameNft`.

use myotis_core::keccak::{keccak256, keccak256_concat};

use super::{abi, call_address, call_u64, revert_outcome, EnsError, EnsOwnership, EthCaller};
use crate::error::EvmError;

/// WNS on mainnet: `0x0000000000696760E15f265e828DB644A0c242EB` (z0r0z/wei-names;
/// `name()` = "Wei Name Service" on chain, 2026-12-24). No code there on Sepolia.
pub(super) const WNS: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x69, 0x67, 0x60, 0xe1, 0x5f, 0x26, 0x5e, 0x82, 0x8d, 0xb6, 0x44,
    0xa0, 0xc2, 0x42, 0xeb,
];

/// GNS on mainnet and Sepolia: `0x9D51D507BC7264d4fE8Ad1cf7Fe191933A0a81d6`
/// (lucadonnoh/gwei-names; `name()` = "Gwei Name Service" on both, 2026-12-24).
pub(super) const GNS: [u8; 20] = [
    0x9d, 0x51, 0xd5, 0x07, 0xbc, 0x72, 0x64, 0xd4, 0xfe, 0x8a, 0xd1, 0xcf, 0x7f, 0xe1, 0x91, 0x93,
    0x3a, 0x0a, 0x81, 0xd6,
];

/// Both contracts' `GRACE_PERIOD` (90 days): a compile-time constant without a
/// getter, in contracts that cannot be upgraded.
pub(super) const GRACE_PERIOD: u64 = 90 * 24 * 60 * 60;

/// Both contracts' `MAX_LABEL_LENGTH`, in bytes; ENS's DNS encoding stops at 63.
const MAX_LABEL_LENGTH: usize = 255;

/// The refusal for a `.wei` name on a testnet (the Java engine uses the same words).
pub const WEI_MAINNET_ONLY: &str = ".wei names resolve on mainnet only";
/// The refusal for a `.gwei` name on an ENS chain without GNS (Java parity).
pub const GWEI_NOT_HERE: &str = ".gwei names resolve on mainnet and Sepolia only";
/// The refusal for a record these contracts do not have (Java parity).
pub const NO_SUCH_RECORD_KIND: &str =
    ".wei and .gwei names have address, coin address, text and contenthash records only";

/// The contract that decides one name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NameNft {
    contract: [u8; 20],
}

/// Whether `name` is under `.wei` or `.gwei`, on whatever chain.
pub fn is_name_nft(name: &str) -> bool {
    tld(name).is_some()
}

/// `wei` / `gwei` for `x.wei` / `x.gwei` (one trailing root dot allowed).
fn tld(name: &str) -> Option<&'static str> {
    let (rest, last) = name.strip_suffix('.').unwrap_or(name).rsplit_once('.')?;
    if rest.is_empty() {
        return None;
    }
    ["wei", "gwei"].into_iter().find(|t| last.eq_ignore_ascii_case(t))
}

impl NameNft {
    /// The contract that decides `name` on `chain_id`. `Ok(None)` = the name is the
    /// chain's own tree's to answer or refuse (`Namespace`). On an ENS chain where
    /// the service is not deployed the name is refused: ENS holds nothing under
    /// these TLDs, and "no record" would hide that nobody was asked.
    pub(super) fn serving(chain_id: u64, name: &str) -> Result<Option<NameNft>, EnsError> {
        let Some(tld) = tld(name) else { return Ok(None) };
        match (chain_id, tld) {
            (1, "wei") => Ok(Some(NameNft { contract: WNS })),
            (1 | 11_155_111, _) if tld == "gwei" => Ok(Some(NameNft { contract: GNS })),
            (11_155_111 | 17_000, "wei") => Err(EnsError::Unsupported(WEI_MAINNET_ONLY)),
            (17_000, _) => Err(EnsError::Unsupported(GWEI_NOT_HERE)),
            _ => Ok(None),
        }
    }

    /// `name`'s node (= token id) as the contract computes it: ASCII letters are
    /// lowercased and every other byte is hashed as it is. ENS's [`super::namehash`]
    /// lowercases all of Unicode, which would name another token here.
    pub(super) fn node(name: &str) -> Result<[u8; 32], EnsError> {
        let mut node = [0u8; 32];
        for label in labels(name).rev() {
            if label.is_empty() {
                return Err(EnsError::InvalidName("empty label"));
            }
            if label.len() > MAX_LABEL_LENGTH {
                return Err(EnsError::InvalidName("label exceeds 255 bytes"));
            }
            node = keccak256_concat(&node, &keccak256(label.to_ascii_lowercase().as_bytes()));
        }
        Ok(node)
    }

    /// One record call, sent to the contract as it is; a revert is no record.
    pub(super) fn record(
        self,
        caller: &dyn EthCaller,
        call: &[u8],
    ) -> Result<Option<Vec<u8>>, EnsError> {
        match caller.eth_call(self.contract, call) {
            Ok(out) => Ok(Some(out)),
            Err(EvmError::Reverted { data }) => revert_outcome(&data, false),
            Err(e) => Err(EnsError::Call(e)),
        }
    }

    /// Who holds `name`. The token's owner is registrant and manager in one; a
    /// subname has no registrant and no expiry of its own, as in ENS.
    ///
    /// `ownerOf` keeps naming the last holder after the expiry, so it is believed
    /// only while the name is active: `addr(node)` is non-zero exactly then (it
    /// falls back to the owner when no address is set). A lapsed name answers with
    /// its expiry and no holder; `Ok(None)` = never registered, or a dead subname.
    pub(super) fn ownership(
        self,
        caller: &dyn EthCaller,
        name: &str,
    ) -> Result<Option<EnsOwnership>, EnsError> {
        let node = Self::node(name)?;
        let word = |sig| abi::encode_call_bytes32(sig, &node);
        let active = call_address(caller, self.contract, &word("addr(bytes32)"))?.is_some();
        let owner = if active {
            call_address(caller, self.contract, &word("ownerOf(uint256)"))?
        } else {
            None
        };
        let second_level = labels(name).count() == 2;
        let expires_at = if second_level {
            call_u64(caller, self.contract, &word("expiresAt(uint256)"))?.filter(|e| *e > 0)
        } else {
            None
        };
        if owner.is_none() && expires_at.is_none() {
            return Ok(None);
        }
        Ok(Some(EnsOwnership {
            registrant: owner.filter(|_| second_level),
            manager: owner,
            wrapped: false,
            resolver: owner.map(|_| self.contract),
            expires_at,
            grace_period: expires_at.map(|_| GRACE_PERIOD),
        }))
    }
}

fn labels(name: &str) -> std::str::Split<'_, char> {
    name.strip_suffix('.').unwrap_or(name).split('.')
}
