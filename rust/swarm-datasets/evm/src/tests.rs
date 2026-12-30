//! A token and a proxy in front of it, written in bytecode below, called the way the page
//! calls them: run, hand in what the call needs from a made-up chain, run again.

use super::*;
use myotis_core::keccak::keccak256;

/// A few opcodes, and labels: enough for the two contracts below.
enum Op {
    Code(&'static [u8]),
    Push(Vec<u8>),
    /// `PUSH1` of a label's offset.
    To(&'static str),
    Label(&'static str),
}

fn assemble(ops: &[Op]) -> Vec<u8> {
    // Two passes: offsets first (every label jump is a PUSH1, two bytes).
    let mut at = HashMap::new();
    let mut n = 0;
    for op in ops {
        match op {
            Op::Code(c) => n += c.len(),
            Op::Push(b) => n += 1 + b.len(),
            Op::To(_) => n += 2,
            Op::Label(l) => {
                at.insert(*l, n);
                n += 1;
            }
        }
    }
    let mut out = Vec::new();
    for op in ops {
        match op {
            Op::Code(c) => out.extend_from_slice(c),
            Op::Push(b) => {
                out.push(0x5f + b.len() as u8);
                out.extend(b);
            }
            Op::To(l) => out.extend([0x60, u8::try_from(at[l]).unwrap()]),
            Op::Label(_) => out.push(0x5b),
        }
    }
    out
}

const PUSH0: &[u8] = &[0x5f];

/// `balanceOf(address)` reads `balances[holder]` at mapping slot 0, `decimals()` slot 3;
/// any other selector reverts with no data.
fn token() -> Vec<u8> {
    use Op::*;
    assemble(&[
        // selector = calldata[0..4]
        Code(PUSH0),
        Code(&[0x35, 0x60, 0xe0, 0x1c]), // CALLDATALOAD, PUSH1 0xe0, SHR
        Code(&[0x80]),                   // DUP1
        Push(vec![0x70, 0xa0, 0x82, 0x31]),
        Code(&[0x14]), // EQ
        To("balance"),
        Code(&[0x57]), // JUMPI
        Push(vec![0x31, 0x3c, 0xe5, 0x67]),
        Code(&[0x14]),
        To("decimals"),
        Code(&[0x57]),
        Code(PUSH0),
        Code(PUSH0),
        Code(&[0xfd]), // REVERT
        Label("balance"),
        Push(vec![4]),
        Code(&[0x35]), // CALLDATALOAD holder
        Code(PUSH0),
        Code(&[0x52]), // MSTORE at 0
        Code(PUSH0),
        Push(vec![0x20]),
        Code(&[0x52]), // MSTORE slot 0 at 32
        Push(vec![0x40]),
        Code(PUSH0),
        Code(&[0x20, 0x54]), // KECCAK256, SLOAD
        Code(PUSH0),
        Code(&[0x52]),
        Push(vec![0x20]),
        Code(PUSH0),
        Code(&[0xf3]), // RETURN
        Label("decimals"),
        Push(vec![3]),
        Code(&[0x54]),
        Code(PUSH0),
        Code(&[0x52]),
        Push(vec![0x20]),
        Code(PUSH0),
        Code(&[0xf3]),
    ])
}

/// The EIP-1967 implementation slot.
fn impl_slot() -> [u8; 32] {
    let mut s = keccak256(b"eip1967.proxy.implementation");
    // minus one
    let mut i = 31;
    loop {
        let (v, borrow) = s[i].overflowing_sub(1);
        s[i] = v;
        if !borrow {
            break;
        }
        i -= 1;
    }
    s
}

/// Delegates every call to the address at the EIP-1967 implementation slot.
fn proxy() -> Vec<u8> {
    use Op::*;
    assemble(&[
        Code(&[0x36]), // CALLDATASIZE
        Code(PUSH0),
        Code(PUSH0),
        Code(&[0x37]), // CALLDATACOPY
        Code(PUSH0),
        Code(PUSH0),
        Code(&[0x36]),
        Code(PUSH0),
        Push(impl_slot().to_vec()),
        Code(&[0x54, 0x5a, 0xf4]), // SLOAD, GAS, DELEGATECALL
        Code(&[0x3d]),             // RETURNDATASIZE
        Code(PUSH0),
        Code(PUSH0),
        Code(&[0x3e]), // RETURNDATACOPY
        To("ok"),
        Code(&[0x57]),
        Code(&[0x3d]),
        Code(PUSH0),
        Code(&[0xfd]),
        Label("ok"),
        Code(&[0x3d]),
        Code(PUSH0),
        Code(&[0xf3]),
    ])
}

const ROOT: [u8; 32] = [0x5a; 32];
const TOKEN: [u8; 20] = [0x14; 20];
const PROXY: [u8; 20] = [0x15; 20];
const HOLDER: [u8; 20] = [0x77; 20];
const BLOB: [u8; 20] = [0x16; 20];

/// The blob base fee of `ctx()`'s block, in wei.
const BLOB_FEE: u64 = 1_331_338;

/// Returns BLOBBASEFEE, whatever it is called with.
fn blob_fee_reader() -> Vec<u8> {
    // BLOBBASEFEE, PUSH0, MSTORE, PUSH1 32, PUSH0, RETURN
    vec![0x4a, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]
}

fn ctx() -> BlockContext {
    BlockContext {
        state_root: ROOT,
        block_number: 24_000_000,
        parent_hash: Some([0x11; 32]),
        // 2026-01: Osaka on mainnet.
        timestamp: 1_767_225_600,
        base_fee_per_gas: 1_000_000_000,
        coinbase: [0x22; 20],
        prev_randao: [0x33; 32],
        chain_id: 1,
        gas_limit: 60_000_000,
        slot_number: None,
        // With `BLOB_FEE`, mainnet block 24,000,000's in rust/testdata/evm/blob-base-fees.txt.
        excess_blob_gas: Some(117_695_473),
    }
}

fn balance_slot(holder: [u8; 20]) -> [u8; 32] {
    let mut m = [0u8; 64];
    m[12..32].copy_from_slice(&holder);
    keccak256(&m)
}

fn word(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

/// The made-up chain: every account, slot and code the page could read.
struct Chain {
    accounts: HashMap<[u8; 20], Option<OracleAccount>>,
    storage: HashMap<([u8; 20], [u8; 32]), U256>,
    code: HashMap<[u8; 32], Vec<u8>>,
}

impl Chain {
    fn new() -> Self {
        let mut c = Chain {
            accounts: HashMap::new(),
            storage: HashMap::new(),
            code: HashMap::new(),
        };
        let (t, p, b) = (token(), proxy(), blob_fee_reader());
        for (a, code) in [(TOKEN, &t), (PROXY, &p), (BLOB, &b)] {
            let hash = keccak256(code);
            c.code.insert(hash, code.clone());
            c.accounts.insert(
                a,
                Some(OracleAccount {
                    nonce: 1,
                    balance: U256::ZERO,
                    code_hash: hash,
                    storage_root: [0xee; 32],
                }),
            );
        }
        // The token's state lives in the proxy's storage (DELEGATECALL).
        let mut impl_word = [0u8; 32];
        impl_word[12..].copy_from_slice(&TOKEN);
        c.storage
            .insert((PROXY, impl_slot()), U256::from_be_bytes(impl_word));
        c.storage
            .insert((PROXY, balance_slot(HOLDER)), U256::from(1_234_567u64));
        c.storage.insert((PROXY, word(3)), U256::from(6u64));
        c.storage
            .insert((TOKEN, balance_slot(HOLDER)), U256::from(42u64));
        c
    }

    /// What the page would hand in for `needs`: each proved (here: looked up).
    fn answer(&self, world: &World, needs: &Needs) -> Vec<Item> {
        let mut out = Vec::new();
        let mut code = BTreeSet::new();
        for a in &needs.accounts {
            let account = self.accounts.get(a).cloned().flatten();
            // As the page does: an account's code comes with it (State1.code() reads both),
            // since a contract a call reaches is mostly one it runs.
            if let Some(acct) = &account
                && acct.code_hash != EMPTY_CODE
            {
                code.insert(acct.code_hash);
            }
            out.push(Item::Account(*a, account));
        }
        for (a, s) in &needs.slots {
            out.push(Item::Slot(
                *a,
                *s,
                self.storage.get(&(*a, *s)).copied().unwrap_or(U256::ZERO),
            ));
        }
        for h in &needs.code {
            assert!(
                !world.with_code(h).is_empty(),
                "code asked for through no account"
            );
            code.insert(*h);
        }
        for h in code {
            out.push(Item::Code(self.code[&h].clone()));
        }
        out
    }
}

/// Runs a call to its answer, handing in what it asks for; returns it and the rounds taken.
fn run(chain: &Chain, s: &Session, to: [u8; 20], calldata: &[u8]) -> (Outcome, usize) {
    for round in 1..=16 {
        match s.call([0; 20], to, calldata).unwrap() {
            Outcome::Needs(n) => {
                for item in chain.answer(s.world(), &n) {
                    s.world().put(item).unwrap();
                }
            }
            o => return (o, round),
        }
    }
    panic!("no answer in 16 rounds");
}

fn balance_of(holder: [u8; 20]) -> Vec<u8> {
    let mut c = vec![0x70, 0xa0, 0x82, 0x31];
    c.extend([0u8; 12]);
    c.extend(holder);
    c
}

#[test]
fn a_token_answers_after_the_state_it_names() {
    let chain = Chain::new();
    let s = Session::new(ctx());
    let (o, rounds) = run(&chain, &s, TOKEN, &balance_of(HOLDER));
    assert_eq!(o, Outcome::Done(word(42).to_vec()));
    // The target's account with its code (and the caller and the coinbase, which every
    // call reads), then its slot, then the answer.
    assert_eq!(rounds, 3);
    // Asked again, it reads nothing new.
    assert_eq!(s.call([0; 20], TOKEN, &balance_of(HOLDER)).unwrap(), o);
    // An unknown holder holds zero; an unknown selector reverts.
    let (o, _) = run(&chain, &s, TOKEN, &balance_of([0x01; 20]));
    assert_eq!(o, Outcome::Done(word(0).to_vec()));
    let (o, _) = run(&chain, &s, TOKEN, &[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(o, Outcome::Reverted(vec![]));
}

#[test]
fn a_proxy_finds_its_implementation_and_the_state_in_its_own_storage() {
    let chain = Chain::new();
    let s = Session::new(ctx());
    let (o, rounds) = run(&chain, &s, PROXY, &balance_of(HOLDER));
    assert_eq!(o, Outcome::Done(word(1_234_567).to_vec()));
    // The proxy with its code, the implementation slot, the implementation with its code
    // (one round: the executor's caches are the world, so its discovery runs the code it
    // just got), the slots, the answer.
    assert_eq!(rounds, 5);
    let (o, _) = run(&chain, &s, PROXY, &[0x31, 0x3c, 0xe5, 0x67]);
    assert_eq!(o, Outcome::Done(word(6).to_vec()));
}

#[test]
fn a_round_asks_for_what_a_pass_found_together() {
    // With the token's account and code handed in, one round names its slot (the
    // discovery pass), not one read after another.
    let chain = Chain::new();
    let s = Session::new(ctx());
    let n = Needs {
        accounts: [TOKEN].into(),
        code: [keccak256(&token())].into(),
        ..Default::default()
    };
    for item in chain.answer(
        s.world(),
        &Needs {
            accounts: n.accounts.clone(),
            ..Default::default()
        },
    ) {
        s.world().put(item).unwrap();
    }
    for item in chain.answer(s.world(), &n) {
        s.world().put(item).unwrap();
    }
    // Every call reads its caller and the block's coinbase too.
    for a in [[0; 20], ctx().coinbase] {
        s.world().put(Item::Account(a, None)).unwrap();
    }
    match s.call([0; 20], TOKEN, &balance_of(HOLDER)).unwrap() {
        Outcome::Needs(n) => {
            assert!(n.accounts.is_empty() && n.code.is_empty(), "{n:?}");
            assert_eq!(n.slots, [(TOKEN, balance_slot(HOLDER))].into());
        }
        o => panic!("{o:?}"),
    }
}

#[test]
fn an_account_without_storage_or_an_absent_one_reads_zero_without_asking() {
    let s = Session::new(ctx());
    let w = s.world();
    w.put(Item::Account([1; 20], None)).unwrap();
    w.put(Item::Account(
        [2; 20],
        Some(OracleAccount {
            nonce: 0,
            balance: U256::from(5u64),
            code_hash: EMPTY_CODE,
            storage_root: EMPTY_ROOT,
        }),
    ))
    .unwrap();
    for a in [[1; 20], [2; 20]] {
        assert_eq!(w.fetch_storage(&ROOT, a, U256::from(7u64)), Ok(U256::ZERO));
    }
    assert!(w.take_needs().is_empty());
    // A call to an account without code returns nothing, once the caller and the coinbase
    // are known.
    for a in [[0; 20], ctx().coinbase] {
        w.put(Item::Account(a, None)).unwrap();
    }
    assert_eq!(
        s.call([0; 20], [2; 20], &[1, 2, 3]).unwrap(),
        Outcome::Done(vec![])
    );
}

#[test]
fn state_of_another_root_or_handed_in_twice_differently_is_refused() {
    let s = Session::new(ctx());
    let w = s.world();
    assert!(matches!(
        w.fetch_account(&[0; 32], TOKEN),
        Err(OracleError::StateUnavailable { .. })
    ));
    let (needs, refused) = w.take();
    assert!(needs.is_empty(), "another root's state is never asked for");
    assert!(refused, "but the read counts as refused");
    assert!(w.fetch_storage(&[0; 32], TOKEN, U256::from(1u64)).is_err());
    assert_eq!(
        w.take(),
        (Needs::default(), true),
        "a slot at another root too"
    );
    // A run with such a read and nothing noted gives no answer, whatever the executor made
    // of it.
    assert!(outcome(Ok(vec![1]), Needs::default(), true).is_err());
    w.put(Item::Slot(TOKEN, word(1), U256::from(1u64))).unwrap();
    w.put(Item::Slot(TOKEN, word(1), U256::from(1u64))).unwrap();
    assert!(w.put(Item::Slot(TOKEN, word(1), U256::from(2u64))).is_err());
    w.put(Item::Account(TOKEN, None)).unwrap();
    assert!(
        w.put(Item::Account(TOKEN, Some(OracleAccount::empty())))
            .is_err()
    );
}

#[test]
fn code_of_no_account_an_account_left_out_or_a_list_that_is_not_one_is_refused() {
    let s = Session::new(ctx());
    assert!(
        s.world().put(Item::Code(token())).is_err(),
        "no account has its hash"
    );
    assert!(items(&json!({ "accounts": [{ "address": hex0x(&TOKEN) }] })).is_err());
    assert!(items(&json!({ "slots": { "address": hex0x(&TOKEN) } })).is_err());
    assert!(items(&json!({})).unwrap().is_empty());
}

#[test]
fn a_hand_in_is_for_the_world_s_root_and_all_or_nothing() {
    let s = Session::new(ctx());
    let w = s.world();
    // State proved at another block's root is refused.
    assert!(
        w.put_all(&[0; 32], vec![Item::Account(TOKEN, None)])
            .is_err()
    );
    // A batch with one refused item leaves nothing behind.
    let batch = vec![
        Item::Account(PROXY, None),
        Item::Slot(TOKEN, word(1), U256::from(1u64)),
        Item::Code(token()), // no account has its hash
    ];
    assert!(w.put_all(&ROOT, batch).is_err());
    assert!(w.get_account(&ROOT, &PROXY).is_none());
    // Code whose account comes in the same batch is taken.
    let t = token();
    let acct = OracleAccount {
        nonce: 1,
        balance: U256::ZERO,
        code_hash: keccak256(&t),
        storage_root: EMPTY_ROOT,
    };
    w.put_all(
        &ROOT,
        vec![Item::Code(t.clone()), Item::Account(TOKEN, Some(acct))],
    )
    .unwrap();
    assert_eq!(
        BytecodeCache::get(w, &keccak256(&t)).map(|b| b.to_vec()),
        Some(t)
    );
}

#[test]
fn an_answer_is_held_back_by_a_refused_read_not_by_a_wave_s_notes() {
    let noted = Needs {
        slots: [(TOKEN, word(1))].into(),
        ..Default::default()
    };
    let unavailable = || {
        EvmError::Oracle(OracleError::StateUnavailable {
            state_root: ROOT,
            address: TOKEN,
            slot: None,
        })
    };
    // Only a wave noted it: the answer stands.
    assert_eq!(
        outcome(Ok(vec![7]), noted.clone(), false).unwrap(),
        Outcome::Done(vec![7])
    );
    assert_eq!(
        outcome(
            Err(EvmError::Reverted { data: vec![1] }),
            noted.clone(),
            false
        )
        .unwrap(),
        Outcome::Reverted(vec![1])
    );
    // A read was refused: no answer or revert, whatever the executor made of it.
    for r in [
        Ok(vec![7]),
        Err(EvmError::Reverted { data: vec![] }),
        Err(EvmError::OutOfGas),
    ] {
        assert_eq!(
            outcome(r, noted.clone(), true).unwrap(),
            Outcome::Needs(noted.clone())
        );
    }
    assert_eq!(
        outcome(Err(unavailable()), noted.clone(), false).unwrap(),
        Outcome::Needs(noted.clone())
    );
    // A miss that names nothing, or another failure, is an error.
    assert!(outcome(Err(unavailable()), Needs::default(), true).is_err());
    assert!(outcome(Err(EvmError::OutOfGas), Needs::default(), false).is_err());
}

#[test]
fn hex_is_ascii_digits_only() {
    assert_eq!(unhex("0x0aFf").unwrap(), vec![0x0a, 0xff]);
    assert_eq!(unhex("0aff").unwrap(), vec![0x0a, 0xff]);
    for bad in ["0x1\u{e9}1", "0x+f+f", "0x123"] {
        assert!(unhex(bad).is_err(), "{bad}");
    }
}

#[test]
fn json_in_and_out() {
    let v = json!({
        "stateRoot": hex0x(&ROOT), "number": 24_000_000, "parentHash": hex0x(&[0x11; 32]),
        "timestamp": "0x6955b900", "baseFee": "0x3b9aca00", "coinbase": hex0x(&[0x22; 20]),
        "prevRandao": hex0x(&[0x33; 32]), "gasLimit": 60_000_000, "chainId": 1, "difficulty": 0,
        "excessBlobGas": 117_695_473,
    });
    assert_eq!(context(&v).unwrap(), ctx());
    let mut early = v.clone();
    early["difficulty"] = "0x1".into();
    assert!(context(&early).is_err(), "a block before the Merge");
    early.as_object_mut().unwrap().remove("difficulty");
    assert!(context(&early).is_err(), "no difficulty");
    let t = token();
    let items = items(&json!({
        "accounts": [
            { "address": hex0x(&TOKEN), "account": { "nonce": "0x1", "balance": "0x0",
              "storageRoot": hex0x(&[0xee; 32]), "codeHash": hex0x(&keccak256(&t)) } },
            { "address": hex0x(&HOLDER), "account": null },
            { "address": hex0x(&[0; 20]), "account": null },
            { "address": hex0x(&[0x22; 20]), "account": null },
        ],
        "slots": [{ "address": hex0x(&TOKEN), "slot": hex0x(&balance_slot(HOLDER)), "value": "0x2a" }],
        "code": [hex0x(&t)],
    }))
    .unwrap();
    assert_eq!(items.len(), 6);
    let s = Session::new(ctx());
    for i in items {
        s.world().put(i).unwrap();
    }
    let o = s.call([0; 20], TOKEN, &balance_of(HOLDER)).unwrap();
    assert_eq!(
        outcome_json(s.world(), &o),
        json!({ "status": "done", "output": hex0x(&word(42)) })
    );
    let n = Outcome::Needs(Needs {
        accounts: [PROXY].into(),
        slots: [(PROXY, word(3))].into(),
        code: [keccak256(&t)].into(),
    });
    assert_eq!(
        outcome_json(s.world(), &n),
        json!({
            "status": "needs",
            "accounts": [hex0x(&PROXY)],
            "slots": [{ "address": hex0x(&PROXY), "slot": hex0x(&word(3)) }],
            "code": [{ "hash": hex0x(&keccak256(&t)), "from": [hex0x(&TOKEN)] }],
        })
    );
}

/// The world `js/test/evm.test.mjs` runs the same calls in (`evm/tests/world.json`):
/// a header the context is taken from, the chain's state, and the answers expected.
/// Regenerate with `E2S_REGENERATE=1 cargo test -p myotis-swarm-evm`.
fn node_fixture() -> Value {
    let chain = Chain::new();
    let c = ctx();
    let mut accounts: Vec<_> = chain.accounts.iter().collect();
    accounts.sort_by_key(|(a, _)| **a);
    let mut storage: Vec<_> = chain.storage.iter().collect();
    storage.sort();
    let mut code: Vec<_> = chain.code.iter().collect();
    code.sort();
    let s = Session::new(c.clone());
    let mut calls = Vec::new();
    for (to, data) in [
        (TOKEN, balance_of(HOLDER)),
        (PROXY, balance_of(HOLDER)),
        (PROXY, vec![0x31, 0x3c, 0xe5, 0x67]),
        (TOKEN, vec![0xde, 0xad, 0xbe, 0xef]),
        (BLOB, vec![]),
    ] {
        let (o, _) = run(&chain, &s, to, &data);
        calls.push(json!({ "to": hex0x(&to), "data": hex0x(&data), "outcome": outcome_json(s.world(), &o) }));
    }
    json!({
        // The fields of a header as blocks1.mjs gives it that the context takes.
        "header": {
            "number": c.block_number,
            "parentHash": hex0x(&c.parent_hash.unwrap()),
            "timestamp": c.timestamp,
            "beneficiary": hex0x(&c.coinbase),
            "stateRoot": hex0x(&c.state_root),
            "mixHash": hex0x(&c.prev_randao),
            "gasLimit": c.gas_limit,
            "baseFeePerGas": format!("{:#x}", c.base_fee_per_gas),
            "difficulty": "0x0",
            "excessBlobGas": c.excess_blob_gas,
        },
        "chainId": c.chain_id,
        "accounts": accounts.iter().map(|(a, acct)| json!({
            "address": hex0x(*a),
            "account": acct.as_ref().map(|x| json!({
                "nonce": format!("{:#x}", x.nonce),
                "balance": format!("{:#x}", x.balance),
                "storageRoot": hex0x(&x.storage_root),
                "codeHash": hex0x(&x.code_hash),
            })),
        })).collect::<Vec<_>>(),
        "storage": storage.iter().map(|((a, k), v)| json!({
            "address": hex0x(a), "slot": hex0x(k), "value": format!("{v:#x}"),
        })).collect::<Vec<_>>(),
        "code": code.iter().map(|(h, c)| json!({ "hash": hex0x(*h), "code": hex0x(c) })).collect::<Vec<_>>(),
        "calls": calls,
    })
}

#[test]
fn the_node_fixture_is_current() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/world.json");
    let want = serde_json::to_string_pretty(&node_fixture()).unwrap() + "\n";
    if std::env::var_os("E2S_REGENERATE").is_some() {
        std::fs::write(path, &want).unwrap();
    }
    assert!(
        std::fs::read_to_string(path).unwrap() == want,
        "{path} is stale: E2S_REGENERATE=1 cargo test -p myotis-swarm-evm"
    );
}

#[test]
fn the_context_reads_the_slot_number_the_page_sends() {
    let base = serde_json::json!({
        "stateRoot": format!("0x{}", ROOT.iter().map(|b| format!("{b:02x}")).collect::<String>()),
        "number": "0x16e3600",
        "parentHash": format!("0x{}", "11".repeat(32)),
        "timestamp": "0x69559a00",
        "baseFee": "0x3b9aca00",
        "coinbase": format!("0x{}", "22".repeat(20)),
        "prevRandao": format!("0x{}", "33".repeat(32)),
        "gasLimit": "0x3938700",
        "chainId": 1,
        "difficulty": "0x0",
    });
    assert_eq!(context(&base).unwrap().slot_number, None);
    let mut null = base.clone();
    null["slotNumber"] = serde_json::Value::Null;
    assert_eq!(context(&null).unwrap().slot_number, None);
    // evm.mjs sends it as 0x hex (`evm.test.mjs`: 13,000,000 as "0xc65d40").
    let mut with = base.clone();
    with["slotNumber"] = "0xc65d40".into();
    assert_eq!(context(&with).unwrap().slot_number, Some(13_000_000));
}

#[test]
fn blobbasefee_is_the_blocks_or_the_call_fails() {
    let chain = Chain::new();
    let (o, _) = run(&chain, &Session::new(ctx()), BLOB, &[]);
    assert_eq!(o, Outcome::Done(word(BLOB_FEE).to_vec()));
    // Without the header's excess blob gas the fee is not known: no answer, not a low fee.
    let s = Session::new(BlockContext {
        excess_blob_gas: None,
        ..ctx()
    });
    // The state is asked for first, as for any call; then it fails.
    let e = (0..16)
        .find_map(|_| match s.call([0; 20], BLOB, &[]) {
            Ok(Outcome::Needs(n)) => {
                for item in chain.answer(s.world(), &n) {
                    s.world().put(item).unwrap();
                }
                None
            }
            o => Some(o.unwrap_err().to_string()),
        })
        .expect("an end in 16 rounds");
    assert!(e.contains("blob base fee"), "{e}");
    // A call that does not read it is served all the same.
    let (o, _) = run(&chain, &s, TOKEN, &balance_of(HOLDER));
    assert_eq!(o, Outcome::Done(word(42).to_vec()));
}

#[test]
fn the_context_reads_the_excess_blob_gas_the_page_sends() {
    let of = |x: Value| {
        let mut v = json!({
            "stateRoot": hex0x(&ROOT), "number": 1, "parentHash": hex0x(&ROOT), "timestamp": 1,
            "baseFee": 1, "coinbase": hex0x(&TOKEN), "prevRandao": hex0x(&ROOT), "gasLimit": 1,
            "chainId": 1, "difficulty": 0,
        });
        v["excessBlobGas"] = x;
        context(&v).map(|c| c.excess_blob_gas)
    };
    assert_eq!(of(Value::Null).unwrap(), None);
    assert_eq!(of("0x0".into()).unwrap(), Some(0));
    assert_eq!(of("0x703e3f1".into()).unwrap(), Some(117_695_473));
    assert!(of("x".into()).is_err());
}
