//! Measures what the engine's peer-to-peer traffic is spent on, how long a cold start takes
//! and which peers come and go (docs/how-it-works/p2p-overhead.md). One run, one process:
//! `bench/overhead/run.sh` runs the series, `bench/overhead/analyse.py` evaluates it.
//!
//! ```bash
//! cargo run --release -p myotis-engine --features swarm --example p2p_overhead -- \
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

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use myotis_engine::ffi;
use myotis_net::observe::{self, Event, PeerChange, Proto};
use serde_json::{json, Value};

/// Messages and bytes, received and sent.
type Counts = [u64; 4];

struct Tap {
    out: BufWriter<File>,
    start: Instant,
    kinds: BTreeMap<String, Counts>,
}

static TAP: OnceLock<Mutex<Tap>> = OnceLock::new();

fn with_tap(f: impl FnOnce(&mut Tap)) {
    if let Some(tap) = TAP.get() {
        f(&mut tap.lock().unwrap_or_else(|e| e.into_inner()));
    }
}

impl Tap {
    fn line(&mut self, mut v: Value) {
        v["ms"] = json!(self.start.elapsed().as_millis() as u64);
        let _ = writeln!(self.out, "{v}");
    }

    fn count(&mut self, kind: String, sent: bool, bytes: usize) {
        let c = self.kinds.entry(kind).or_default();
        let i = usize::from(sent);
        c[i] += 1;
        c[2 + i] += bytes as u64;
    }
}

fn emit(v: Value) {
    with_tap(|t| t.line(v));
}

/// `layer/protocol/message`: the names `analyse.py` groups by.
fn kind(proto: Proto<'_>) -> String {
    match proto {
        Proto::Discv4(t) => {
            let name = match t {
                1 => "ping",
                2 => "pong",
                3 => "findnode",
                4 => "neighbors",
                5 => "enrrequest",
                6 => "enrresponse",
                _ => "other",
            };
            format!("el/discv4/{name}")
        }
        Proto::RlpxHandshake => "el/rlpx/ecies".into(),
        Proto::Rlpx { code, eth_version } => {
            let snap_base = match eth_version {
                0 => u64::MAX,
                ..=68 => 0x21,
                69 | 70 => 0x22,
                _ => 0x24,
            };
            if code >= snap_base {
                let name = match code - snap_base {
                    0 => "getaccountrange",
                    1 => "accountrange",
                    2 => "getstorageranges",
                    3 => "storageranges",
                    4 => "getbytecodes",
                    5 => "bytecodes",
                    6 => "gettrienodes",
                    7 => "trienodes",
                    8 => "getbal",
                    9 => "bal",
                    _ => "other",
                };
                return format!("el/snap/{name}");
            }
            let name = match code {
                0x00 => "p2p/hello",
                0x01 => "p2p/disconnect",
                0x02 => "p2p/ping",
                0x03 => "p2p/pong",
                0x10 => "eth/status",
                0x11 => "eth/newblockhashes",
                0x12 => "eth/transactions",
                0x13 => "eth/getheaders",
                0x14 => "eth/headers",
                0x15 => "eth/getbodies",
                0x16 => "eth/bodies",
                0x17 => "eth/newblock",
                0x18 => "eth/newpooledhashes",
                0x19 => "eth/getpooledtransactions",
                0x1a => "eth/pooledtransactions",
                0x1f => "eth/getreceipts",
                0x20 => "eth/receipts",
                0x21 => "eth/blockrangeupdate",
                0x22 => "eth/getbal",
                0x23 => "eth/bal",
                _ => "eth/other",
            };
            format!("el/{name}")
        }
        Proto::ReqResp { protocol, response } => {
            // /eth2/beacon_chain/req/<name>/<version>/ssz_snappy
            let name = protocol.split('/').nth(4).unwrap_or("other");
            format!("cl/reqresp/{name}/{}", if response { "response" } else { "request" })
        }
        Proto::Gossip(topic) => {
            // /eth2/<digest>/<name>/ssz_snappy; a subnet's number is dropped.
            let name = topic.split('/').nth(3).unwrap_or("other");
            format!("cl/gossip/{}", name.trim_end_matches(|c: char| c.is_ascii_digit()).trim_end_matches('_'))
        }
    }
}

fn on_event(event: Event<'_>) {
    match event {
        Event::Message { proto, sent, bytes } => {
            let kind = kind(proto);
            with_tap(|t| t.count(kind, sent, bytes));
        }
        Event::Peer { layer, addr, id, change } => {
            let change = match change {
                PeerChange::Connected => "connected",
                PeerChange::DialFailed => "dialfailed",
                PeerChange::Unusable => "unusable",
                PeerChange::Disconnected => "disconnected",
            };
            emit(json!({
                "e": "peer", "layer": format!("{layer:?}").to_lowercase(), "change": change,
                "addr": addr.to_string(), "id": id.to_string(),
            }));
        }
    }
}

fn on_chunk(read: myotis_swarm::ChunkRead) {
    let address: String = read.address.iter().map(|b| format!("{b:02x}")).collect();
    with_tap(|t| {
        // A node without peers answers at once: nothing was asked of anybody.
        if !read.not_ready {
            t.count("swarm/chunk/request".into(), true, 0);
        }
        if let Some(bytes) = read.bytes {
            t.count("swarm/chunk/delivery".into(), false, bytes);
        }
        t.line(json!({
            "e": "chunk", "addr": address, "bytes": read.bytes, "notReady": read.not_ready,
            "took": read.took.as_millis() as u64,
        }));
    });
}

/// The shim's totals, if the process runs under it.
fn net_totals() -> Value {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: a lookup by a NUL-terminated name; the symbol, where it exists, is
        // netshim.c's `void netshim_totals(uint64_t[20])`.
        unsafe {
            let f = libc::dlsym(libc::RTLD_DEFAULT, c"netshim_totals".as_ptr());
            if f.is_null() {
                return Value::Null;
            }
            let f: extern "C" fn(*mut u64) = std::mem::transmute(f);
            let mut n = [0u64; 20];
            f(n.as_mut_ptr());
            let four = |i: usize| json!({"rx": n[i], "tx": n[i + 1], "prx": n[i + 2], "ptx": n[i + 3]});
            json!({
                "ethTcp": four(0), "ethUdp": four(4), "swarmTcp": four(8), "swarmUdp": four(12),
                "opened": {"ethTcp": n[16], "ethUdp": n[17], "swarmTcp": n[18], "swarmUdp": n[19]},
            })
        }
    }
    #[cfg(not(target_os = "linux"))]
    Value::Null
}

fn net_dump() {
    #[cfg(target_os = "linux")]
    // SAFETY: as above, `void netshim_dump(void)`.
    unsafe {
        let f = libc::dlsym(libc::RTLD_DEFAULT, c"netshim_dump".as_ptr());
        if !f.is_null() {
            let f: extern "C" fn() = std::mem::transmute(f);
            f();
        }
    }
}

/// `key=value` out of a formatted log line.
fn field(line: &str, key: &str) -> Option<usize> {
    let rest = &line[line.find(&format!("{key}="))? + key.len() + 1..];
    rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// ant names its hive and pricing messages only in its trace log: counted from there.
fn drain_logs(log: &mut impl Write) {
    let lines = ffi::drain_logs(4096);
    for line in lines.lines() {
        for (target, kind) in [("ant_p2p::hive", "swarm/hive/peers"), ("ant_p2p::pricing", "swarm/pricing/announce")] {
            if line.contains(target) && line.contains("drained") {
                let bytes = field(line, "headers").unwrap_or(0) + field(line, "body").unwrap_or(0);
                with_tap(|t| {
                    t.count(kind.into(), false, bytes);
                    if let (Some(peers), true) = (field(line, "peers"), kind.contains("hive")) {
                        let c = t.kinds.entry("swarm/hive/entries".into()).or_default();
                        c[0] += peers as u64;
                    }
                });
            }
        }
        if !line.contains("TRACE") {
            let _ = writeln!(log, "{line}");
        }
    }
}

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

/// One read, logged with its duration. True when it brought an answer.
fn read(name: &str, f: impl FnOnce() -> String) -> bool {
    let asked = Instant::now();
    let answer = f();
    let v: Value = serde_json::from_str(&answer).unwrap_or(Value::Null);
    let error = v.get("error").filter(|e| !e.is_null()).map(|e| e.to_string());
    let method = v.get("verifyMethod").cloned().unwrap_or(Value::Null);
    // An account or slot answer without a verdict proves nothing yet.
    let ok = v.is_object() && error.is_none() && (v.get("verifyMethod").is_none() || !method.is_null());
    emit(json!({
        "e": "read", "name": name, "ok": ok, "took": asked.elapsed().as_millis() as u64,
        "verifyMethod": method, "failReason": v.get("failReason"), "error": error,
        "answerBytes": answer.len(),
    }));
    ok
}

fn account(handle: i64) -> bool {
    read("account", || ffi::request_account_json(handle, ACCOUNT.into(), "latest".into()))
}

/// What a wallet asks when it shows a balance and prepares a transfer.
fn wallet_reads(handle: i64) {
    account(handle);
    read("tokenBalance", || {
        ffi::eth_call_json(handle, ACCOUNT.into(), USDC.into(), BALANCE_OF.into(), "0x0".into(), "latest".into())
    });
    read("block", || ffi::get_block_by_number_json(handle, "latest".into(), false));
    read("fees", || ffi::fee_estimate_json(handle));
}

fn sample(handle: Option<i64>) {
    let status: Value =
        handle.and_then(|h| serde_json::from_str(&ffi::status_json(h)).ok()).unwrap_or(Value::Null);
    let keep = [
        "beaconState", "bootstrapped", "peerCount", "discv5TableSize", "snapPeers", "snapServingPeers",
        "readyPeers", "discoveredPeers", "attemptedDials", "backedOffPeers", "blacklistedPeers",
        "optimisticBlockNumber", "finalizedBlockNumber", "dataUsage", "swarm",
    ];
    let status: serde_json::Map<String, Value> =
        keep.iter().filter_map(|k| Some((k.to_string(), status.get(k)?.clone()))).collect();
    let net = net_totals();
    with_tap(|t| {
        let kinds = json!(t.kinds);
        t.line(json!({"e": "sample", "status": status, "kinds": kinds, "net": net}));
        let _ = t.out.flush();
    });
}

fn main() -> Result<(), String> {
    let args = parse_args()?;
    if std::env::var_os("RUST_LOG").is_none() {
        std::env::set_var(
            "RUST_LOG",
            "info,discv5=warn,libp2p=warn,libp2p_swarm=warn,libp2p_identify=warn,yamux=warn,\
             multistream_select=warn,netlink_proto=warn,ant_p2p::hive=trace,ant_p2p::pricing=trace",
        );
    }
    let out = File::create(&args.out).map_err(|e| format!("{}: {e}", args.out))?;
    let mut log = File::create(format!("{}.log", args.out)).map_err(|e| e.to_string())?;
    let abi = ffi::engine_init();
    if args.mode == "p2p" {
        ffi::set_swarm_settings_json("{}".into());
    }
    let _ = TAP.set(Mutex::new(Tap { out: BufWriter::new(out), start: Instant::now(), kinds: BTreeMap::new() }));
    observe::set(on_event);
    myotis_swarm::observe_reads(on_chunk);
    let unix = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    emit(json!({
        "e": "start", "mode": args.mode, "abi": abi, "unixMs": unix, "seconds": args.seconds,
        "wallet": args.wallet, "port": args.port, "warm": std::fs::read_dir(&args.data_dir).is_ok_and(|mut d| d.next().is_some()),
    }));

    // `swarm`: the node alone. Its reads run on a runtime of this program's own.
    let mut node = None;
    let mut handle = None;
    if args.mode == "swarm" {
        let n = std::sync::Arc::new(
            myotis_swarm::SwarmNode::start(myotis_swarm::SwarmConfig::mainnet()).map_err(|e| e.to_string())?,
        );
        if let Some(address) = args.chunk {
            let n = std::sync::Arc::clone(&n);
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
        // A phone takes its EL seeds from discv4; the daemon and desktop also walk DNS.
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
            emit(json!({"e": "firstAnswer"}));
            while wallet {
                wallet_reads(h);
                std::thread::sleep(Duration::from_secs(30));
            }
        });
        handle = Some(h);
    }

    let started = Instant::now();
    let mut next_sample = Duration::ZERO;
    let mut swarm_peers = 0;
    while started.elapsed() < Duration::from_secs(args.seconds) {
        std::thread::sleep(Duration::from_millis(200));
        drain_logs(&mut log);
        if let Some(n) = &node {
            let peers = n.connected_peers();
            if peers != swarm_peers {
                swarm_peers = peers;
                emit(json!({"e": "swarmPeers", "peers": peers}));
            }
        }
        if started.elapsed() >= next_sample {
            sample(handle);
            // Every second while it starts, then every ten.
            next_sample += Duration::from_secs(if started.elapsed().as_secs() < 180 { 1 } else { 10 });
        }
    }
    drain_logs(&mut log);
    sample(handle);
    net_dump();
    emit(json!({"e": "end"}));
    if let Some(h) = handle {
        ffi::stop_handle(h);
    }
    if let Some(n) = node {
        n.stop();
    }
    with_tap(|t| {
        let _ = t.out.flush();
    });
    Ok(())
}
