//! ENS lookups over mainnet state: `evm/tests/ens-mainnet.json` holds every account,
//! slot and code the lookups below read at one mainnet block, as an RPC node gave them, and
//! what each lookup came to. The replay runs each lookup the way the page does (run, hand
//! in what it needs, run again) and checks the answers, among them ones known off chain.
//!
//! Record it again (a node with the block's state, `eth_getProof` and `eth_getCode`):
//!   E2S_ENS_RPC=http://… cargo test -p myotis-swarm-evm record_ens_fixture -- --ignored
//! `E2S_ENS_BLOCK` picks the block (default: the node's newest minus 8).

use std::collections::{BTreeMap, HashMap};

use super::*;
use crate::{EMPTY_CODE, Item, OracleAccount, U256, context, items};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/ens-mainnet.json");

/// The lookups the fixture records. Their answers are checked against what is known about
/// these names off chain in `answers_known_off_chain`.
fn lookups() -> Vec<Lookup> {
    let a = |s: &str| -> [u8; 20] { crate::unhex(s).unwrap().try_into().unwrap() };
    vec![
        Lookup::Address("vitalik.eth".into()),
        Lookup::Address("nick.eth".into()),
        Lookup::Address("ens.eth".into()),
        Lookup::Address("e2s-no-such-name-4f1c9.eth".into()),
        Lookup::Address("jesse.base.eth".into()),
        Lookup::Address("a..eth".into()),
        Lookup::Name(a("d8da6bf26964af9d7eed9e03e53415d37aa96045")),
        Lookup::Name(a("b8c2c29ee19d8307cb7255e1cd9cbde883a267d5")),
        Lookup::Name(a("0000000000000000000000000000000000000001")),
        Lookup::Contenthash("vitalik.eth".into()),
        Lookup::Text("vitalik.eth".into(), "url".into()),
        Lookup::Text("nick.eth".into(), "com.github".into()),
        Lookup::Text("vitalik.eth".into(), "e2s-no-such-key".into()),
    ]
}

/// A lookup as the fixture names it: what it asks for (`kind`), of which name or address.
fn lookup_json(l: &Lookup) -> Value {
    match l {
        Lookup::Address(n) => json!({ "kind": "address", "name": n }),
        Lookup::Name(a) => json!({ "kind": "name", "address": hex0x(a) }),
        Lookup::Text(n, k) => json!({ "kind": "text", "name": n, "key": k }),
        Lookup::Contenthash(n) => json!({ "kind": "contenthash", "name": n }),
    }
}

/// The state a fixture holds, answered as the page answers (an account with its code).
struct Recorded {
    accounts: HashMap<[u8; 20], Option<OracleAccount>>,
    storage: HashMap<([u8; 20], [u8; 32]), U256>,
    code: HashMap<[u8; 32], Vec<u8>>,
}

impl Recorded {
    fn from_json(v: &Value) -> Self {
        let mut r = Recorded {
            accounts: HashMap::new(),
            storage: HashMap::new(),
            code: HashMap::new(),
        };
        let state = json!({ "accounts": v["accounts"], "slots": v["storage"], "code": v["code"].as_array().unwrap().iter().map(|c| c["code"].clone()).collect::<Vec<_>>() });
        for item in items(&state).unwrap() {
            match item {
                Item::Account(a, acct) => {
                    r.accounts.insert(a, acct);
                }
                Item::Slot(a, s, v) => {
                    r.storage.insert((a, s), v);
                }
                Item::Code(c) => {
                    r.code.insert(myotis_core::keccak::keccak256(&c), c);
                }
            }
        }
        r
    }

    fn answer(&self, needs: &Needs) -> Vec<Item> {
        let mut out = Vec::new();
        let mut code = std::collections::BTreeSet::new();
        for a in &needs.accounts {
            let acct = self
                .accounts
                .get(a)
                .unwrap_or_else(|| {
                    panic!(
                        "the fixture holds no account 0x{}: record it again",
                        crate::hex(a)
                    )
                })
                .clone();
            if let Some(x) = &acct
                && x.code_hash != EMPTY_CODE
            {
                code.insert(x.code_hash);
            }
            out.push(Item::Account(*a, acct));
        }
        for (a, s) in &needs.slots {
            let v = self.storage.get(&(*a, *s)).unwrap_or_else(|| {
                panic!(
                    "the fixture holds no slot 0x{} of 0x{}: record it again",
                    crate::hex(s),
                    crate::hex(a)
                )
            });
            out.push(Item::Slot(*a, *s, *v));
        }
        code.extend(needs.code.iter().copied());
        for h in code {
            out.push(Item::Code(self.code[&h].clone()));
        }
        out
    }
}

/// Runs a lookup to its answer, handing in what it asks for from `answer`; returns the
/// answer and the runs it took.
fn resolve(
    s: &Session,
    l: &Lookup,
    mut answer: impl FnMut(&Needs) -> Vec<Item>,
) -> (EnsOutcome, usize) {
    for run_no in 1..=200 {
        match run(s, l).unwrap() {
            EnsOutcome::Needs(n) => {
                assert!(!n.is_empty());
                s.world()
                    .put_all(&s.ctx.state_root.clone(), answer(&n))
                    .unwrap();
            }
            o => return (o, run_no),
        }
    }
    panic!("{l:?}: no answer in 200 runs");
}

fn fixture() -> Value {
    serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap()
}

fn session_of(v: &Value) -> Session {
    let h = &v["header"];
    Session::new(
        context(&json!({
            "stateRoot": h["stateRoot"], "number": h["number"], "parentHash": h["parentHash"],
            "timestamp": h["timestamp"], "baseFee": h["baseFeePerGas"], "coinbase": h["beneficiary"],
            "prevRandao": h["mixHash"], "gasLimit": h["gasLimit"], "chainId": v["chainId"],
            "difficulty": h["difficulty"], "excessBlobGas": h["excessBlobGas"],
        }))
        .unwrap(),
    )
}

#[test]
fn the_recorded_lookups_come_to_what_they_came_to() {
    let v = fixture();
    let chain = Recorded::from_json(&v);
    let s = session_of(&v);
    let want = v["lookups"].as_array().unwrap();
    assert_eq!(
        want.len(),
        lookups().len(),
        "the fixture's lookups are not lookups(): record it again"
    );
    for (l, w) in lookups().iter().zip(want) {
        assert_eq!(
            lookup_json(l),
            w["lookup"],
            "the fixture's lookups are not lookups(): record it again"
        );
        let (o, _) = resolve(&s, l, |n| chain.answer(n));
        assert_eq!(outcome_json(&s, &o), w["outcome"], "{l:?}");
    }
}

/// What these names and addresses are known to resolve to, from ENS's own app, so a fixture
/// recorded again is checked against something other than itself.
#[test]
fn answers_known_off_chain() {
    let v = fixture();
    let by: BTreeMap<String, &Value> = v["lookups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| (w["lookup"].to_string(), &w["outcome"]))
        .collect();
    let out = |l: Lookup| by[&lookup_json(&l).to_string()];
    let a = |s: &str| -> [u8; 20] { crate::unhex(s).unwrap().try_into().unwrap() };
    assert_eq!(
        out(Lookup::Address("vitalik.eth".into())),
        &json!({ "status": "done", "address": "0xd8da6bf26964af9d7eed9e03e53415d37aa96045" })
    );
    assert_eq!(
        out(Lookup::Name(a("d8da6bf26964af9d7eed9e03e53415d37aa96045"))),
        &json!({ "status": "done", "name": "vitalik.eth" })
    );
    assert_eq!(
        out(Lookup::Address("nick.eth".into())),
        &json!({ "status": "done", "address": "0xb8c2c29ee19d8307cb7255e1cd9cbde883a267d5" })
    );
    assert_eq!(
        out(Lookup::Name(a("b8c2c29ee19d8307cb7255e1cd9cbde883a267d5"))),
        &json!({ "status": "done", "name": "nick.eth" })
    );
    assert_eq!(
        out(Lookup::Address("e2s-no-such-name-4f1c9.eth".into())),
        &json!({ "status": "done", "address": null })
    );
    assert_eq!(
        out(Lookup::Name(a("0000000000000000000000000000000000000001"))),
        &json!({ "status": "done", "name": null })
    );
    assert_eq!(
        out(Lookup::Address("a..eth".into())),
        &json!({ "status": "invalid", "reason": "empty label" })
    );
    // Records other than the address: vitalik.eth's site is on IPFS (ENSIP-7's
    // ipfs-ns codec 0xe3), its url record is set, and a key nobody set is none.
    let ch = out(Lookup::Contenthash("vitalik.eth".into()));
    assert!(
        ch["contenthash"].as_str().unwrap().starts_with("0xe301"),
        "{ch}"
    );
    assert_eq!(
        out(Lookup::Text("vitalik.eth".into(), "url".into()))["status"],
        "done"
    );
    assert!(out(Lookup::Text("vitalik.eth".into(), "url".into()))["text"].is_string());
    assert_eq!(
        out(Lookup::Text("nick.eth".into(), "com.github".into())),
        &json!({ "status": "done", "text": "arachnid" })
    );
    assert_eq!(
        out(Lookup::Text("vitalik.eth".into(), "e2s-no-such-key".into())),
        &json!({ "status": "done", "text": null })
    );
    // Basenames on L1 answer through a CCIP-Read gateway.
    assert_eq!(
        out(Lookup::Address("jesse.base.eth".into()))["status"],
        "offchain"
    );
}

#[test]
fn a_lookup_stops_at_the_first_call_that_needs_state() {
    let v = fixture();
    let s = session_of(&v);
    // Nothing handed in: the first call of the walk (the registry's `resolver`) asks for
    // the caller, the registry and the coinbase, and nothing after it runs.
    let o = run(&s, &Lookup::Address("vitalik.eth".into())).unwrap();
    let EnsOutcome::Needs(n) = o else {
        panic!("{o:?}")
    };
    let registry: [u8; 20] = crate::unhex("00000000000c2e074ec69a0dfb2997ba6c7d2e1e")
        .unwrap()
        .try_into()
        .unwrap();
    assert!(n.accounts.contains(&registry), "{n:?}");
    assert!(n.slots.is_empty() && n.code.is_empty(), "{n:?}");
}

#[test]
fn a_chain_without_a_name_tree_is_refused() {
    let v = fixture();
    let mut c = v.clone();
    c["chainId"] = json!(1337);
    let s = session_of(&c);
    for l in [Lookup::Address("vitalik.eth".into()), Lookup::Name([1; 20])] {
        let e = run(&s, &l).unwrap_err();
        assert!(e.to_string().contains("no name service"), "{e}");
    }
}

// -------------------------------------------------------------------------------------
// The recorder.

fn rpc(url: &str, method: &str, params: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let out = std::process::Command::new("curl")
        .args([
            "-sS",
            "-m",
            "60",
            "-H",
            "content-type: application/json",
            "--data-binary",
            "@-",
            url,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            use std::io::Write;
            c.stdin.take().unwrap().write_all(body.as_bytes())?;
            c.wait_with_output()
        })
        .expect("curl");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{method}: {e}"));
    assert!(v["error"].is_null(), "{method}: {}", v["error"]);
    v["result"].clone()
}

#[test]
#[ignore = "records evm/tests/ens-mainnet.json from a node: E2S_ENS_RPC"]
fn record_ens_fixture() {
    let url = std::env::var("E2S_ENS_RPC").expect("E2S_ENS_RPC: a mainnet node's RPC");
    let block = match std::env::var("E2S_ENS_BLOCK") {
        Ok(b) => b.parse::<u64>().unwrap(),
        Err(_) => {
            let head = rpc(&url, "eth_blockNumber", json!([]));
            u64::from_str_radix(head.as_str().unwrap().trim_start_matches("0x"), 16).unwrap() - 8
        }
    };
    let tag = format!("{block:#x}");
    let b = rpc(&url, "eth_getBlockByNumber", json!([tag, false]));
    let chain_id = u64::from_str_radix(
        rpc(&url, "eth_chainId", json!([]))
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap();
    let header = json!({
        "number": block,
        "parentHash": b["parentHash"],
        "timestamp": u64::from_str_radix(b["timestamp"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap(),
        "beneficiary": b["miner"],
        "stateRoot": b["stateRoot"],
        "mixHash": b["mixHash"],
        "gasLimit": u64::from_str_radix(b["gasLimit"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap(),
        "baseFeePerGas": b["baseFeePerGas"],
        "difficulty": b["difficulty"],
        "excessBlobGas": b["excessBlobGas"],
    });
    let base = json!({ "header": header, "chainId": chain_id });
    let s = session_of(&base);
    let mut accounts: BTreeMap<[u8; 20], Option<OracleAccount>> = BTreeMap::new();
    let mut storage: BTreeMap<([u8; 20], [u8; 32]), U256> = BTreeMap::new();
    let mut code: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
    let word =
        |v: &Value| U256::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let mut recorded = Vec::new();
    for l in lookups() {
        let (o, runs) = resolve(&s, &l, |n| {
            let mut out = Vec::new();
            for a in &n.accounts {
                let p = rpc(&url, "eth_getProof", json!([hex0x(a), [], tag]));
                let acct = OracleAccount {
                    nonce: u64::try_from(word(&p["nonce"])).unwrap(),
                    balance: word(&p["balance"]),
                    storage_root: crate::fixed(&p["storageHash"], "storageHash").unwrap(),
                    code_hash: crate::fixed(&p["codeHash"], "codeHash").unwrap(),
                };
                // An empty account is absent to the EVM (EIP-161).
                let acct =
                    (acct.nonce != 0 || acct.balance != U256::ZERO || acct.code_hash != EMPTY_CODE)
                        .then_some(acct);
                if let Some(x) = &acct
                    && x.code_hash != EMPTY_CODE
                    && !code.contains_key(&x.code_hash)
                {
                    let c = crate::unhex(
                        rpc(&url, "eth_getCode", json!([hex0x(a), tag]))
                            .as_str()
                            .unwrap(),
                    )
                    .unwrap();
                    assert_eq!(myotis_core::keccak::keccak256(&c), x.code_hash);
                    code.insert(x.code_hash, c);
                }
                accounts.insert(*a, acct.clone());
                out.push(Item::Account(*a, acct));
                if let Some(x) = accounts[a].clone()
                    && x.code_hash != EMPTY_CODE
                {
                    out.push(Item::Code(code[&x.code_hash].clone()));
                }
            }
            for (a, k) in &n.slots {
                let v = word(&rpc(
                    &url,
                    "eth_getStorageAt",
                    json!([hex0x(a), hex0x(k), tag]),
                ));
                storage.insert((*a, *k), v);
                out.push(Item::Slot(*a, *k, v));
            }
            for h in &n.code {
                out.push(Item::Code(code[h].clone()));
            }
            out
        });
        eprintln!("{l:?}: {o:?} in {runs} runs");
        recorded.push(
            json!({ "lookup": lookup_json(&l), "outcome": outcome_json(&s, &o), "runs": runs }),
        );
    }
    let v = json!({
        "header": base["header"],
        "chainId": chain_id,
        "accounts": accounts.iter().map(|(a, acct)| json!({
            "address": hex0x(a),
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
        "code": code.iter().map(|(h, c)| json!({ "hash": hex0x(h), "code": hex0x(c) })).collect::<Vec<_>>(),
        "lookups": recorded,
    });
    std::fs::write(FIXTURE, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}
