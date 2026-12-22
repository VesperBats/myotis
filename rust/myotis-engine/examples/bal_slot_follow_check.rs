//! LIVE cross-check of token balances read through followed storage slots
//! (docs/how-it-works/address-activity.md, *Token balances: following storage
//! slots*).
//!
//! Starts the Rust engine on a network whose blocks commit to a BAL (Sepolia
//! since Amsterdam), collects holders of a WETH9 token from the transactions
//! sent to it, watches them, and calls `balanceOf(holder)` at `latest` over and
//! over. Once a call about a watched holder has proven the balance slot, the
//! engine follows it by each verified BAL and later calls read it from there.
//! Every answer is compared with an `eth_getProof` of the token's balance slot
//! (`keccak256(pad32(holder) ‖ 3)`, WETH9's `balanceOf` mapping) at the SAME
//! block, which is always a fresh snap proof. A mismatch is a failure; so is a
//! run in which no call read followed state, since that would compare nothing
//! a BAL carried.
//!
//! ```bash
//! cd rust
//! cargo run --release -p myotis-engine --example bal_slot_follow_check -- sepolia 10
//! ```
//!
//! Arguments: the network (default `sepolia`), the minutes to run (default
//! 10), the token (default Sepolia's WETH9) and the index of its `balanceOf`
//! mapping (default 3, WETH9's; Sepolia's USDC, a FiatToken proxy, is
//! `0x1c7d4b196cb0c7b01d743fbc6116a902379c7238 9`, its balance in the low 255
//! bits of the slot). It prints one line per compared read, the engine's
//! once-a-minute BAL lines, and a summary.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use myotis_core::keccak::keccak256;
use myotis_engine::ffi;
use serde_json::Value;

const SEPOLIA_WETH: &str = "0xfff9976782d46cc05630d1f6ebab18b2324d6b14";
/// WETH9 declares `name`, `symbol`, `decimals`, then `balanceOf`.
const WETH9_BALANCE_SLOT: u8 = 3;

fn hex20(s: &str) -> [u8; 20] {
    let s = s.trim_start_matches("0x");
    let mut out = [0u8; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex address");
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A quantity or a 32-byte word as a number, for comparing values written
/// with or without leading zeros.
fn quantity(v: &str) -> Option<u128> {
    let digits = v.trim_start_matches("0x").trim_start_matches('0');
    if digits.is_empty() {
        return Some(0);
    }
    u128::from_str_radix(digits, 16).ok()
}

/// The engine's once-a-minute BAL lines, and how many EVM runs they say got
/// followed state.
fn bal_lines(primed: &mut u64) {
    for line in ffi::drain_logs(10_000).lines() {
        if line.contains("block access lists in the last minute") {
            println!("engine: {line}");
            if let Some(n) = line.split("followed_slots_read=").nth(1).and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next()) {
                *primed += n.parse::<u64>().unwrap_or(0);
            }
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let network = args.next().unwrap_or_else(|| "sepolia".to_string());
    let minutes: u64 = args.next().and_then(|m| m.parse().ok()).unwrap_or(10);
    let token = args.next().unwrap_or_else(|| SEPOLIA_WETH.to_string()).to_lowercase();
    let balance_slot: u8 = args.next().and_then(|m| m.parse().ok()).unwrap_or(WETH9_BALANCE_SLOT);
    let dir = std::env::temp_dir().join(format!("myotis-bal-slot-follow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("data dir");
    let handle = ffi::create_handle(network.clone(), dir.to_string_lossy().into_owned());
    assert!(handle > 0, "create failed: {handle}");
    assert!(ffi::start_handle(handle), "start failed");
    println!("started {network} in {}", dir.display());

    // Holders: the senders of transactions to the token, collected from new
    // heads once a head block reads verified with its transactions.
    let started = Instant::now();
    let mut holders = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut progress = Instant::now();
    while holders.len() < 6 {
        assert!(started.elapsed() < Duration::from_secs(1800), "fewer than 6 holders within 30 minutes: {holders:?}");
        if progress.elapsed() >= Duration::from_secs(60) {
            progress = Instant::now();
            println!("{:?}: {} heads read, {} holders so far", started.elapsed(), seen.len(), holders.len());
        }
        std::thread::sleep(Duration::from_secs(4));
        let block: Value = serde_json::from_str(&ffi::get_block_by_number_json(handle, "latest".into(), true))
            .unwrap_or(Value::Null);
        let (Some(number), Some(txs)) = (block.get("number").cloned(), block.get("transactions").and_then(Value::as_array))
        else {
            continue;
        };
        if !seen.insert(number.to_string()) {
            continue;
        }
        for tx in txs {
            let to = tx.get("to").and_then(Value::as_str).map(str::to_lowercase);
            if to.as_deref() == Some(token.as_str()) {
                if let Some(from) = tx.get("from").and_then(Value::as_str) {
                    holders.insert(from.to_lowercase());
                }
            }
        }
    }
    let holders: Vec<String> = holders.into_iter().take(16).collect();
    println!("synced and collected after {:?}; watching {} holders of {token}", started.elapsed(), holders.len());
    let push = serde_json::json!({ "watch": holders }).to_string();
    assert!(ffi::set_activity_watch(handle, push), "watch push refused");

    let deadline = Instant::now() + Duration::from_secs(minutes * 60);
    let (mut calls, mut compared, mut changed, mut mismatches, mut no_proof, mut primed) = (0, 0, 0, 0, 0, 0u64);
    let mut last: HashMap<String, u128> = HashMap::new();
    while Instant::now() < deadline {
        for holder in &holders {
            let data = format!("0x70a08231{}{}", "0".repeat(24), holder.trim_start_matches("0x"));
            let call: Value = serde_json::from_str(&ffi::eth_call_json(
                handle,
                String::new(),
                token.clone(),
                data,
                "0".into(),
                "latest".into(),
            ))
            .unwrap_or(Value::Null);
            if call["status"].as_str() != Some("ok") {
                continue;
            }
            calls += 1;
            let Some(block) = call["blockNumber"].as_u64() else { continue };
            let Some(balance) = call["resultHex"].as_str().and_then(quantity) else { continue };
            let mut preimage = [0u8; 64];
            preimage[12..32].copy_from_slice(&hex20(holder));
            preimage[63] = balance_slot;
            let key = format!("0x{}", hex(&keccak256(&preimage)));
            let proof: Value = serde_json::from_str(&ffi::get_proof_json(
                handle,
                token.clone(),
                serde_json::json!([key]).to_string(),
                format!("0x{block:x}"),
            ))
            .unwrap_or(Value::Null);
            // FiatToken keeps its blacklist flag in the slot's top bit.
            let low255 = |v: &str| {
                let digits = format!("{:0>64}", v.trim_start_matches("0x"));
                let top = u8::from_str_radix(&digits[..1], 16).ok()? & 0x7;
                quantity(&format!("{top:x}{}", &digits[1..]))
            };
            let Some(want) = proof["storageProof"][0]["value"].as_str().and_then(low255) else {
                no_proof += 1;
                println!("{holder} @{block}: no proof to compare ({proof})");
                continue;
            };
            compared += 1;
            let moved = last.insert(holder.clone(), balance).is_some_and(|p| p != balance);
            if moved {
                changed += 1;
            }
            if want == balance {
                println!("{holder} @{block}: match ({balance}{})", if moved { ", CHANGED" } else { "" });
            } else {
                mismatches += 1;
                println!("{holder} @{block}: MISMATCH call {balance}, proof {want}\n  call:  {call}\n  proof: {proof}");
            }
        }
        bal_lines(&mut primed);
        std::thread::sleep(Duration::from_secs(6));
    }
    bal_lines(&mut primed);
    println!(
        "summary: {calls} calls, {compared} compared, {changed} saw a changed balance, \
         {mismatches} mismatches, {no_proof} without a proof to compare, {primed} followed slots read"
    );
    ffi::stop_handle(handle);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(mismatches, 0, "a balance disagreed with a proof of its slot at its block");
    assert!(primed > 0, "no call read followed state: nothing a BAL carried was compared");
}
