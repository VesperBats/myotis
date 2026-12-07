//! Field decoding of the two EEZ system transaction types. **DEV-ONLY**, like
//! all of [`super`]: part 4 of `feature/gnosis-eez` (#951,
//! docs/ideas/gnosis-eez.md §7).
//!
//! An EEZ zone carries, next to the ordinary Ethereum types, two typed
//! (EIP-2718) transactions that nobody signs. Their layout and every constant
//! here follow the reference implementation, Nethermind's EEZ execution
//! branch (PR #13867, still open) **at commit `06616aab`** (`EezConstants`,
//! `EezChainRules`, `EezNativeSystemTxDecoder`, `NativeHistoryTransaction`),
//! read on 2026-12-06: a later part diffs the reference against that commit.
//! The layouts are also checked against the RollupX 696991 golden vectors and against how the
//! zone's sequencer RPC shows them:
//!
//! - **`0x45`, native system transaction**:
//!   `0x45 ‖ rlp([chainId, sourceHash, gasLimit, to, value, data])`. Executed
//!   from [`SYSTEM_SENDER`] with nonce 0 and gas price 0; `to` is the zone's
//!   EEZ L2 system contract ([`Rules::native_system_to`]).
//! - **`0x46`, L1 history update**:
//!   `0x46 ‖ rlp([version = 1, chainId, [[l1Number, l1Hash], …]])`, 1 to
//!   [`MAX_L1_BLOCKS`] pairs. Executed from [`SYSTEM_SENDER`] against
//!   [`L1_HISTORY_CONTRACT`] with [`L1_HISTORY_GAS`], value 0, and NO calldata
//!   on the wire (the call's input is built from the pairs at execution:
//!   part 6).
//!
//! Two steps, kept apart on purpose:
//!
//! - [`decode`] reads the LAYOUT: field counts, byte sizes, canonical
//!   scalars, and the `0x46` version (which fixes the layout). A transaction
//!   reaching it has already been checked against its block's
//!   `transactionsRoot`, so bytes it cannot read the way the reference reads
//!   them make the summary missing (`Err`), never a guessed one: the same
//!   rule as [`crate::el::tx::decode_summary`]'s `None`.
//! - [`EezTx::check`] holds a decoded transaction to the reference's rules and
//!   a zone's [`Rules`]: chain id; a `0x45`'s target and gas cap
//!   ([`NATIVE_SYSTEM_GAS_CAP`]); a `0x46`'s 1 to [`MAX_L1_BLOCKS`] L1 blocks,
//!   their numbers strictly increasing and no hash zero. The reference refuses
//!   most of these while decoding; here a breach says the BLOCK is invalid,
//!   and a read keeps the decoded fields either way. What the system
//!   contracts do is execution's (part 6).
//!
//! The mainnet decoder [`crate::el::tx`] does not know these types and keeps
//! answering `None` for them: only an EEZ network's reader calls this one
//! (wired in a later part).

use myotis_core::rlp::{self, Item};

use crate::el::tx::TxSummary;

/// The type byte of the native system transaction.
pub const NATIVE_SYSTEM_TX_TYPE: u8 = 0x45;
/// The type byte of the L1 history update.
pub const L1_HISTORY_TX_TYPE: u8 = 0x46;

/// The sender both system types execute from (the reference's `SystemUser`),
/// the `from` the zone's RPC shows for them.
pub const SYSTEM_SENDER: [u8; 20] = {
    let mut a = [0xff; 20];
    a[19] = 0xfe;
    a
};

/// The contract an L1 history update calls (`…eeee0077`).
pub const L1_HISTORY_CONTRACT: [u8; 20] = {
    let mut a = [0xee; 20];
    a[18] = 0x00;
    a[19] = 0x77;
    a
};

/// The gas limit of an L1 history update (the reference's `L1HistoryTxGasCap`).
pub const L1_HISTORY_GAS: u64 = 2_000_000;

/// The highest gas limit of a native system transaction (the reference's
/// `RollupXSystemTxGasCap`: the EIP-7825 default cap, 2^24).
pub const NATIVE_SYSTEM_GAS_CAP: u64 = 1 << 24;

/// The only L1 history update version there is.
pub const L1_HISTORY_VERSION: u64 = 1;

/// The most L1 blocks one history update may carry.
pub const MAX_L1_BLOCKS: usize = 64;

/// What a zone fixes for its system transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rules {
    /// The zone's chain id; both types carry it.
    pub chain_id: u64,
    /// The one `to` a native system transaction may name: the zone's EEZ L2
    /// system contract.
    pub native_system_to: [u8; 20],
}

/// A native system transaction (`0x45`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSystemTx {
    pub chain_id: u64,
    /// The hash of what caused it on L1 (unique per transaction: it alone
    /// tells two otherwise equal system calls apart).
    pub source_hash: [u8; 32],
    pub gas: u64,
    pub to: [u8; 20],
    /// The wei value, minimal big-endian (empty = 0).
    pub value: Vec<u8>,
    pub input: Vec<u8>,
}

/// An L1 history update (`0x46`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L1HistoryTx {
    pub version: u64,
    pub chain_id: u64,
    /// `(L1 block number, L1 block hash)`, in wire order.
    pub blocks: Vec<(u64, [u8; 32])>,
}

/// One decoded EEZ system transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EezTx {
    NativeSystem(NativeSystemTx),
    L1History(L1HistoryTx),
}

/// Whether a raw transaction is one of the EEZ system types (by its type
/// byte alone; [`decode`] says whether it is a well-formed one).
pub fn is_system_tx(raw: &[u8]) -> bool {
    matches!(raw.first(), Some(&NATIVE_SYSTEM_TX_TYPE) | Some(&L1_HISTORY_TX_TYPE))
}

/// Decode a raw EEZ system transaction's layout (see the module docs; the
/// zone's rules are [`EezTx::check`]'s).
pub fn decode(raw: &[u8]) -> Result<EezTx, String> {
    let (&ty, payload) = raw.split_first().ok_or("empty transaction")?;
    if !is_system_tx(raw) {
        return Err(format!("0x{ty:02x} is not an EEZ system transaction"));
    }
    let item = rlp::decode(payload).map_err(|e| format!("0x{ty:02x}: {}", e.0))?;
    let list = item.as_list().map_err(|_| format!("0x{ty:02x}: payload is not a list"))?;
    match ty {
        NATIVE_SYSTEM_TX_TYPE => decode_native_system(list).map(EezTx::NativeSystem),
        _ => decode_l1_history(list).map(EezTx::L1History),
    }
}

fn decode_native_system(list: &[Item]) -> Result<NativeSystemTx, String> {
    let [chain_id, source_hash, gas, to, value, input] = list else {
        return Err(format!("0x45: {} fields, expected 6", list.len()));
    };
    let chain_id = u64_field(chain_id, "0x45 chainId")?;
    let source_hash: [u8; 32] = source_hash
        .as_fixed_bytes(32)
        .map_err(|_| "0x45: sourceHash is not 32 bytes".to_string())?
        .try_into()
        .expect("32 bytes");
    let gas = u64_field(gas, "0x45 gasLimit")?;
    let to: [u8; 20] = to
        .as_fixed_bytes(20)
        .map_err(|_| "0x45: to is not a 20-byte address".to_string())?
        .try_into()
        .expect("20 bytes");
    let value = value.as_bytes().map_err(|_| "0x45: value is a list".to_string())?;
    if value.len() > 32 || value.first() == Some(&0) {
        return Err("0x45: value is not a canonical 256-bit scalar".into());
    }
    let input = input.as_bytes().map_err(|_| "0x45: data is a list".to_string())?;
    Ok(NativeSystemTx { chain_id, source_hash, gas, to, value: value.to_vec(), input: input.to_vec() })
}

fn decode_l1_history(list: &[Item]) -> Result<L1HistoryTx, String> {
    let [version, chain_id, blocks] = list else {
        return Err(format!("0x46: {} fields, expected 3", list.len()));
    };
    let version = u64_field(version, "0x46 version")?;
    if version != L1_HISTORY_VERSION {
        return Err(format!("0x46: version {version}, expected {L1_HISTORY_VERSION}"));
    }
    let chain_id = u64_field(chain_id, "0x46 chainId")?;
    let pairs = blocks.as_list().map_err(|_| "0x46: blocks is not a list".to_string())?;
    let blocks = pairs
        .iter()
        .map(|pair| {
            let [number, hash] = pair.as_list().map_err(|_| "0x46: an L1 block is not a list".to_string())?
            else {
                return Err("0x46: an L1 block is not [number, hash]".to_string());
            };
            let number = u64_field(number, "0x46 L1 block number")?;
            let hash: [u8; 32] = hash
                .as_fixed_bytes(32)
                .map_err(|_| "0x46: an L1 block hash is not 32 bytes".to_string())?
                .try_into()
                .expect("32 bytes");
            Ok((number, hash))
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(L1HistoryTx { version, chain_id, blocks })
}

fn u64_field(item: &Item, what: &str) -> Result<u64, String> {
    item.as_u64().map_err(|e| format!("{what}: {}", e.0))
}

impl EezTx {
    /// Hold the transaction to the reference's rules and a zone's `rules`
    /// (the module docs list them). `Err` says the block carrying it breaks
    /// them; the decoded fields stay readable either way.
    pub fn check(&self, rules: &Rules) -> Result<(), String> {
        let chain_id = match self {
            EezTx::NativeSystem(t) => t.chain_id,
            EezTx::L1History(t) => t.chain_id,
        };
        let ty = self.ty();
        if chain_id != rules.chain_id {
            return Err(format!("0x{ty:02x}: chainId {chain_id}, the zone is {}", rules.chain_id));
        }
        match self {
            EezTx::NativeSystem(t) if t.to != rules.native_system_to => {
                Err("0x45: to is not the zone's EEZ L2 system contract".into())
            }
            EezTx::NativeSystem(t) if t.gas > NATIVE_SYSTEM_GAS_CAP => {
                Err(format!("0x45: gas {} above the cap {NATIVE_SYSTEM_GAS_CAP}", t.gas))
            }
            EezTx::L1History(t) if t.blocks.is_empty() || t.blocks.len() > MAX_L1_BLOCKS => {
                Err(format!("0x46: {} L1 blocks, expected 1 to {MAX_L1_BLOCKS}", t.blocks.len()))
            }
            EezTx::L1History(t) => {
                let mut previous = 0;
                for (number, hash) in &t.blocks {
                    if *number <= previous || *hash == [0; 32] {
                        return Err("0x46: L1 block numbers do not increase, or a hash is zero".into());
                    }
                    previous = *number;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }


    /// The type byte.
    pub fn ty(&self) -> u8 {
        match self {
            EezTx::NativeSystem(_) => NATIVE_SYSTEM_TX_TYPE,
            EezTx::L1History(_) => L1_HISTORY_TX_TYPE,
        }
    }

    /// The fields the verified-read responses share with every other type,
    /// as the zone's RPC shows them: `from` [`SYSTEM_SENDER`], nonce 0, gas
    /// price 0 (so `effectiveGasPrice` 0), no fee caps, a zero signature. An
    /// L1 history update shows its wire input (empty), not the call built
    /// from its pairs. The type-specific fields (`sourceHash`; `version`,
    /// `blocks`) stay on [`EezTx`].
    pub fn summary(&self) -> TxSummary {
        let (chain_id, to, gas, value, input) = match self {
            EezTx::NativeSystem(t) => (t.chain_id, t.to, t.gas, t.value.clone(), t.input.clone()),
            EezTx::L1History(t) => (t.chain_id, L1_HISTORY_CONTRACT, L1_HISTORY_GAS, Vec::new(), Vec::new()),
        };
        TxSummary {
            ty: self.ty(),
            chain_id: Some(chain_id),
            nonce: 0,
            to: Some(to),
            gas_price: Some(0),
            max_priority_fee_per_gas: None,
            max_fee_per_gas: None,
            gas,
            value,
            input,
            v: 0,
            r: [0; 32],
            s: [0; 32],
            from: Some(SYSTEM_SENDER),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: Rules = Rules { chain_id: 696_991, native_system_to: [0x11; 20] };

    fn typed(ty: u8, fields: &[Vec<u8>]) -> Vec<u8> {
        let mut raw = vec![ty];
        raw.extend_from_slice(&rlp::encode_list_payload(&fields.concat()));
        raw
    }

    fn bytes(b: &[u8]) -> Vec<u8> {
        rlp::encode_bytes(b)
    }

    fn native(chain: u64, to: &[u8], value: &[u8]) -> Vec<u8> {
        typed(
            0x45,
            &[
                bytes(&scalar(chain)),
                bytes(&[0xab; 32]),
                bytes(&scalar(16_777_216)),
                bytes(to),
                bytes(value),
                bytes(&[0xde, 0xad]),
            ],
        )
    }

    fn scalar(n: u64) -> Vec<u8> {
        let b = n.to_be_bytes();
        b[b.iter().position(|x| *x != 0).unwrap_or(8)..].to_vec()
    }

    fn history(version: u64, chain: u64, pairs: &[(u64, [u8; 32])]) -> Vec<u8> {
        let list: Vec<u8> = pairs
            .iter()
            .flat_map(|(n, h)| rlp::encode_list_payload(&[bytes(&scalar(*n)), bytes(h)].concat()))
            .collect();
        typed(0x46, &[bytes(&scalar(version)), bytes(&scalar(chain)), rlp::encode_list_payload(&list)])
    }

    #[test]
    fn the_constants_are_the_references() {
        assert_eq!(SYSTEM_SENDER[..19], [0xff; 19]);
        assert_eq!(SYSTEM_SENDER[19], 0xfe);
        assert_eq!(L1_HISTORY_CONTRACT[..18], [0xee; 18]);
        assert_eq!(L1_HISTORY_CONTRACT[18..], [0x00, 0x77]);
    }

    fn dec(raw: &[u8]) -> Result<EezTx, String> {
        decode(raw)
    }

    fn checked(raw: &[u8]) -> Result<EezTx, String> {
        let tx = decode(raw)?;
        tx.check(&RULES)?;
        Ok(tx)
    }

    #[test]
    fn a_native_system_tx_decodes_and_summarises_as_the_rpc_shows_it() {
        let tx = checked(&native(696_991, &[0x11; 20], &[0x01])).unwrap();
        let EezTx::NativeSystem(n) = &tx else { panic!("0x45") };
        assert_eq!(n.source_hash, [0xab; 32]);
        assert_eq!(n.input, [0xde, 0xad]);
        let s = tx.summary();
        assert_eq!((s.ty, s.nonce, s.gas_price, s.v), (0x45, 0, Some(0), 0));
        assert_eq!((s.from, s.to, s.gas), (Some(SYSTEM_SENDER), Some([0x11; 20]), 16_777_216));
        assert_eq!((s.r, s.s), ([0; 32], [0; 32]));
        assert_eq!(crate::el::tx::effective_gas_price(&s, 49), Some(0));
    }

    #[test]
    fn a_rule_breach_fails_the_check_but_keeps_the_fields() {
        let wrong_chain = dec(&native(1, &[0x11; 20], &[])).unwrap();
        assert!(wrong_chain.check(&RULES).unwrap_err().contains("chainId"));
        let wrong_to = dec(&native(696_991, &[0x22; 20], &[])).unwrap();
        assert!(wrong_to.check(&RULES).unwrap_err().contains("system contract"));
        assert_eq!(wrong_to.summary().to, Some([0x22; 20]));
        let one = [(1, [0; 32])];
        assert!(dec(&history(1, 100, &one)).unwrap().check(&RULES).unwrap_err().contains("chainId"));
        let none = dec(&history(1, 696_991, &[])).unwrap();
        assert!(none.check(&RULES).unwrap_err().contains("0 L1 blocks"));
        let many: Vec<_> = (0..65).map(|n| (n, [1; 32])).collect();
        let over = dec(&history(1, 696_991, &many)).unwrap();
        assert!(over.check(&RULES).unwrap_err().contains("65 L1 blocks"));
        let many: Vec<_> = (1..=64).map(|n| (n, [1; 32])).collect();
        assert!(checked(&history(1, 696_991, &many)).is_ok());
        for bad in [vec![(5, [1; 32]), (5, [2; 32])], vec![(5, [1; 32]), (3, [2; 32])], vec![(0, [1; 32])], vec![(5, [0; 32])]] {
            let tx = dec(&history(1, 696_991, &bad)).unwrap();
            assert!(tx.check(&RULES).unwrap_err().contains("do not increase"), "{bad:?}");
        }
        let gas = |g: u64| {
            typed(0x45, &[bytes(&scalar(696_991)), bytes(&[0; 32]), bytes(&scalar(g)), bytes(&[0x11; 20]), bytes(&[]), bytes(&[])])
        };
        assert!(checked(&gas(NATIVE_SYSTEM_GAS_CAP)).is_ok());
        assert!(dec(&gas(NATIVE_SYSTEM_GAS_CAP + 1)).unwrap().check(&RULES).unwrap_err().contains("cap"));
    }

    #[test]
    fn a_native_system_tx_with_a_bad_layout_is_refused() {
        assert!(dec(&native(696_991, &[], &[])).unwrap_err().contains("20-byte"));
        assert!(dec(&native(696_991, &[0x11; 20], &[0, 1])).unwrap_err().contains("canonical"));
        assert!(dec(&native(696_991, &[0x11; 20], &[1; 33])).unwrap_err().contains("canonical"));
        let fields = |source: Vec<u8>, value: Vec<u8>, data: Vec<u8>| {
            typed(0x45, &[bytes(&scalar(696_991)), source, bytes(&[1]), bytes(&[0x11; 20]), value, data])
        };
        let empty_list = rlp::encode_list_payload(&[]);
        assert!(dec(&fields(bytes(&[0; 31]), bytes(&[]), bytes(&[]))).unwrap_err().contains("sourceHash"));
        assert!(dec(&fields(bytes(&[0; 32]), empty_list.clone(), bytes(&[]))).unwrap_err().contains("value is a list"));
        assert!(dec(&fields(bytes(&[0; 32]), bytes(&[]), empty_list)).unwrap_err().contains("data is a list"));
        let scalars = |chain: Vec<u8>, gas: Vec<u8>| {
            typed(0x45, &[chain, bytes(&[0; 32]), gas, bytes(&[0x11; 20]), bytes(&[]), bytes(&[])])
        };
        assert!(dec(&scalars(bytes(&[0, 1]), bytes(&[1]))).unwrap_err().contains("chainId"));
        assert!(dec(&scalars(bytes(&[1]), bytes(&[1; 9]))).unwrap_err().contains("gasLimit"));
        let five = typed(0x45, &[bytes(&scalar(696_991)), bytes(&[0; 32]), bytes(&[1]), bytes(&[0x11; 20]), bytes(&[])]);
        assert!(dec(&five).unwrap_err().contains("5 fields"));
    }

    #[test]
    fn an_l1_history_update_decodes_and_summarises_as_the_rpc_shows_it() {
        let tx = checked(&history(1, 696_991, &[(26_570_806, [0x35; 32]), (26_570_807, [0x36; 32])])).unwrap();
        let EezTx::L1History(h) = &tx else { panic!("0x46") };
        assert_eq!(h.blocks, vec![(26_570_806, [0x35; 32]), (26_570_807, [0x36; 32])]);
        let s = tx.summary();
        assert_eq!((s.ty, s.to, s.gas), (0x46, Some(L1_HISTORY_CONTRACT), L1_HISTORY_GAS));
        assert!(s.value.is_empty() && s.input.is_empty());
        assert_eq!(s.from, Some(SYSTEM_SENDER));
    }

    #[test]
    fn an_l1_history_update_with_a_bad_layout_is_refused() {
        // Another version may have another layout.
        assert!(dec(&history(2, 696_991, &[(1, [0; 32])])).unwrap_err().contains("version"));
        let with = |pairs: Vec<u8>| {
            typed(0x46, &[bytes(&[1]), bytes(&scalar(696_991)), rlp::encode_list_payload(&pairs)])
        };
        let pair = |items: &[Vec<u8>]| rlp::encode_list_payload(&items.concat());
        assert!(dec(&with(bytes(&[1]))).unwrap_err().contains("not a list"));
        assert!(dec(&with(pair(&[bytes(&[1])]))).unwrap_err().contains("[number, hash]"));
        assert!(dec(&with(pair(&[bytes(&[1]), bytes(&[0; 32]), bytes(&[])]))).unwrap_err().contains("[number, hash]"));
        assert!(dec(&with(pair(&[bytes(&[1]), bytes(&[0; 31])]))).unwrap_err().contains("32 bytes"));
        assert!(dec(&with(pair(&[bytes(&[0, 1]), bytes(&[0; 32])]))).unwrap_err().contains("number"));
        let blocks_bytes = typed(0x46, &[bytes(&[1]), bytes(&scalar(696_991)), bytes(&[])]);
        assert!(dec(&blocks_bytes).unwrap_err().contains("blocks is not a list"));
        let two = typed(0x46, &[bytes(&[1]), bytes(&scalar(696_991))]);
        assert!(dec(&two).unwrap_err().contains("2 fields"));
        // Non-canonical scalars: a leading zero byte, or wider than 8 bytes.
        let pairs = rlp::encode_list_payload(&pair(&[bytes(&[1]), bytes(&[1; 32])]));
        let v0 = typed(0x46, &[bytes(&[0, 1]), bytes(&scalar(696_991)), pairs.clone()]);
        assert!(dec(&v0).unwrap_err().contains("version"));
        let c9 = typed(0x46, &[bytes(&[1]), bytes(&[1; 9]), pairs]);
        assert!(dec(&c9).unwrap_err().contains("chainId"));
    }

    #[test]
    fn other_types_and_garbage_are_refused() {
        assert!(!is_system_tx(&[0x02]) && is_system_tx(&[0x45]) && is_system_tx(&[0x46]));
        assert!(dec(&[]).is_err());
        assert!(dec(&[0x02, 0xc0]).unwrap_err().contains("not an EEZ"));
        assert!(dec(&[0x02, 0x80]).unwrap_err().contains("not an EEZ"));
        assert!(dec(&[0x45, 0x80]).unwrap_err().contains("not a list"));
        assert!(dec(&[0x46, 0xc5]).is_err());
    }
}
