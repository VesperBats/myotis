//! Measures what the engine's peer-to-peer traffic is spent on, how long a cold start takes
//! and which peers come and go (docs/how-it-works/p2p-overhead.md). One run, one process:
//! `bench/overhead/run.sh` runs the series, `bench/overhead/analyse.py` evaluates it.
//!
//! ```bash
//! cargo run --release -p myotis-engine --features swarm,measure --example p2p_overhead -- \
//!     --mode default --data-dir /tmp/fresh --out run.jsonl --seconds 600
//! ```
//!
//! `--mode`: `default` (Swarm first, then the peers: what a release does), `p2p` (nothing
//! read from Swarm, no Swarm node) or `swarm` (the embedded Swarm node alone, no engine;
//! `--chunk <hex>` is read until it arrives). `--reads idle` makes no read but the first;
//! `--reads wallet` repeats a wallet's reads every 30 s.
//!
//! Under `bench/overhead/netshim.c` (LD_PRELOAD) each sample also holds the process's bytes
//! and packets per socket owner; without it `net` is null.

use std::sync::Arc;
use std::time::Duration;

use myotis_engine::{ffi, measure};
use serde_json::json;

struct Args {
    mode: String,
    data_dir: String,
    out: String,
    seconds: u64,
    wallet: bool,
    chunk: Option<[u8; 32]>,
    port: u16,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        mode: "default".into(),
        data_dir: String::new(),
        out: "run.jsonl".into(),
        seconds: 600,
        wallet: false,
        chunk: None,
        port: 0,
    };
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let v = args.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--mode" if ["default", "p2p", "swarm"].contains(&v.as_str()) => a.mode = v,
            "--data-dir" => a.data_dir = v,
            "--out" => a.out = v,
            "--seconds" => a.seconds = v.parse().map_err(|_| "--seconds: a number")?,
            "--reads" if v == "wallet" || v == "idle" => a.wallet = v == "wallet",
            // The first of four UDP/TCP ports, so that the shim's lines name the protocol.
            "--port" => a.port = v.parse().map_err(|_| "--port: a port")?,
            "--chunk" => {
                let bytes: Option<Vec<u8>> =
                    (0..v.len() / 2).map(|i| u8::from_str_radix(v.get(2 * i..2 * i + 2)?, 16).ok()).collect();
                a.chunk = Some(bytes.and_then(|b| b.try_into().ok()).ok_or("--chunk: 64 hex digits")?);
            }
            _ => return Err(format!("unknown argument {flag} {v}")),
        }
    }
    Ok(a)
}

const ACCOUNT: &str = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
const USDC: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
const BALANCE_OF: &str = "0x70a08231000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045";

/// True when it brought a verified answer (the engine's recorder logs the read itself).
fn account(handle: i64) -> bool {
    let answer = ffi::request_account_json(handle, ACCOUNT.into(), "latest".into());
    serde_json::from_str::<serde_json::Value>(&answer).is_ok_and(|v| v["verifyMethod"].is_string())
}

/// What a wallet asks when it shows a balance and prepares a transfer.
fn wallet_reads(handle: i64) {
    account(handle);
    ffi::eth_call_json(handle, ACCOUNT.into(), USDC.into(), BALANCE_OF.into(), "0".into(), "latest".into());
    ffi::get_block_by_number_json(handle, "latest".into(), false);
    ffi::fee_estimate_json(handle);
}

fn main() -> Result<(), String> {
    let args = parse_args()?;
    ffi::engine_init();
    if args.mode == "p2p" {
        ffi::set_swarm_settings_json("{}".into());
    }
    let mut log = std::fs::File::create(format!("{}.log", args.out)).map_err(|e| e.to_string())?;
    let about = json!({
        "mode": args.mode, "seconds": args.seconds, "wallet": args.wallet, "port": args.port,
        "warm": std::fs::read_dir(&args.data_dir).is_ok_and(|mut d| d.next().is_some()),
    });
    if !measure::start(args.out.as_ref(), about) {
        return Err(format!("cannot record to {}", args.out));
    }

    // `swarm`: the node alone. Its reads run on a runtime of this program's own.
    let mut node = None;
    let mut handle = None;
    if args.mode == "swarm" {
        let n = Arc::new(
            myotis_swarm::SwarmNode::start(myotis_swarm::SwarmConfig::mainnet()).map_err(|e| e.to_string())?,
        );
        if let Some(address) = args.chunk {
            let n = Arc::clone(&n);
            std::thread::spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
                while !matches!(rt.block_on(n.chunk(address, false)), Ok(Some(_))) {
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
        }
        node = Some(n);
    } else {
        std::fs::create_dir_all(&args.data_dir).map_err(|e| e.to_string())?;
        // As on a phone, which does not walk the DNS tree.
        ffi::set_dns_discovery(false);
        let h = ffi::create_handle("mainnet".into(), args.data_dir.clone());
        if h <= 0 {
            return Err(format!("create_handle: {h}"));
        }
        if args.port != 0 {
            let p = args.port;
            if !myotis_engine::capi::myotis_set_listen_ports(h, p, p + 1, p + 2, p + 3) {
                return Err("the ports were refused".into());
            }
        }
        if !ffi::start_handle(h) {
            return Err("start_handle failed".into());
        }
        let wallet = args.wallet;
        std::thread::spawn(move || {
            // The first verified answer: asked for from the start, as a wallet would.
            while !account(h) {
                std::thread::sleep(Duration::from_millis(500));
            }
            if wallet {
                loop {
                    wallet_reads(h);
                    std::thread::sleep(Duration::from_secs(30));
                }
            }
        });
        handle = Some(h);
    }

    let mut swarm_peers = 0;
    for _ in 0..args.seconds * 5 {
        std::thread::sleep(Duration::from_millis(200));
        let lines = ffi::drain_logs(4096);
        if !lines.is_empty() {
            let _ = std::io::Write::write_all(&mut log, format!("{lines}\n").as_bytes());
        }
        if let Some(n) = &node {
            let peers = n.connected_peers();
            if peers != swarm_peers {
                swarm_peers = peers;
                measure::emit(json!({"e": "swarmPeers", "peers": peers}));
            }
        }
    }
    measure::finish();
    if let Some(h) = handle {
        ffi::stop_handle(h);
    }
    if let Some(n) = node {
        n.stop();
    }
    Ok(())
}
