//! The recorder of the P2P overhead measurement (docs/how-it-works/p2p-overhead.md): what each
//! message was, which peers came and went, how long reads took, as JSON Lines.
//!
//! Only with the `measure` feature, which no release build turns on. There it runs in the
//! engine library itself, so that an app on a phone can be measured unchanged: a handle
//! created on a data directory that holds a file named [`MARKER`] is recorded to
//! `measure-<unix ms>.jsonl` beside it. One record per process, the first handle's: messages
//! are observed process-wide, so host one network at a time while measuring.
//!
//! A file named [`QUIET`] beside the marker turns on quiet mode ([`myotis_net::quiet`]), which
//! is otherwise only followed: the record then says when it would have been on.
//!
//! Without the feature every function here is empty.

#[cfg(feature = "measure")]
pub use on::*;

#[cfg(not(feature = "measure"))]
mod off {
    pub(crate) fn created(_handle: i64, _data_dir: &str) {}
    pub(crate) fn mark(_handle: i64, _what: &str) {}
    pub(crate) fn read(_name: &str, f: impl FnOnce() -> String) -> String {
        f()
    }
}
#[cfg(not(feature = "measure"))]
pub(crate) use off::*;

#[cfg(feature = "measure")]
mod on {
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use myotis_net::observe::{self, Event, PeerChange, Proto};
use myotis_net::quiet;
use serde_json::{json, Value};

/// The file whose presence in a data directory asks for a record.
pub const MARKER: &str = "measure.on";

/// The file that turns on quiet mode: empty, or a JSON object with any of `afterSecs`,
/// `elPeers`, `clPeers` and `misses`.
pub const QUIET: &str = "quiet.on";

/// Messages and bytes, received and sent.
type Counts = [u64; 4];

struct Tap {
    out: BufWriter<File>,
    start: Instant,
    kinds: BTreeMap<String, Counts>,
    /// Chunks delivered so far: one that comes again came from the node's own memory.
    #[cfg(feature = "swarm")]
    chunks: std::collections::HashSet<[u8; 32]>,
    /// The handle sampled, and since when it runs (`None`: created or paused).
    handle: Option<i64>,
    running: Option<Instant>,
}

static TAP: OnceLock<Mutex<Tap>> = OnceLock::new();

fn with_tap(f: impl FnOnce(&mut Tap)) {
    if let Some(tap) = TAP.get() {
        f(&mut tap.lock().unwrap_or_else(|e| e.into_inner()));
    }
}

impl Tap {
    /// `v` is an object; anything else is written as it is, without a time.
    fn line(&mut self, mut v: Value) {
        if let Some(o) = v.as_object_mut() {
            o.insert("ms".into(), json!(self.start.elapsed().as_millis() as u64));
        }
        let _ = writeln!(self.out, "{v}");
    }

    fn count(&mut self, kind: String, sent: bool, bytes: usize) {
        let c = self.kinds.entry(kind).or_default();
        let i = usize::from(sent);
        c[i] += 1;
        c[2 + i] += bytes as u64;
    }
}

/// Starts the record in `path`. `about` goes into its first line. False if one runs already
/// or the file cannot be made.
pub fn start(path: &Path, mut about: Value) -> bool {
    // Before the file is made: that would empty the one of a record that runs.
    if TAP.get().is_some() {
        return false;
    }
    let Ok(file) = File::create(path) else { return false };
    let tap = Tap {
        out: BufWriter::new(file),
        start: Instant::now(),
        kinds: BTreeMap::new(),
        #[cfg(feature = "swarm")]
        chunks: std::collections::HashSet::new(),
        handle: None,
        running: None,
    };
    if TAP.set(Mutex::new(tap)).is_err() {
        return false;
    }
    if let Some(o) = about.as_object_mut() {
        o.insert("e".into(), json!("start"));
        o.insert("unixMs".into(), json!(unix_ms()));
        o.insert("abi".into(), json!(crate::ABI_VERSION));
    }
    emit(about);
    observe::set(on_event);
    #[cfg(feature = "swarm")]
    myotis_swarm::observe_reads(on_chunk);
    std::thread::Builder::new().name("measure".into()).spawn(sampler).is_ok()
}

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Adds a line of the measuring program's own; `ms` is filled in.
pub fn emit(v: Value) {
    with_tap(|t| t.line(v));
}

/// Writes a last sample and everything buffered, and one line per open socket under the shim.
pub fn finish() {
    sample();
    net_dump();
    emit(json!({"e": "end"}));
    with_tap(|t| {
        let _ = t.out.flush();
    });
}

/// A handle was created on `data_dir`: record it if the marker is there.
pub(crate) fn created(handle: i64, data_dir: &str) {
    if handle <= 0 || data_dir.is_empty() {
        return;
    }
    let dir = Path::new(data_dir);
    if TAP.get().is_none() && dir.join(MARKER).exists() {
        let warm = std::fs::read_dir(dir)
            .is_ok_and(|d| d.flatten().any(|f| f.file_name().to_string_lossy().contains(".cache")));
        start(&dir.join(format!("measure-{}.jsonl", unix_ms())), json!({"mode": "app", "warm": warm}));
    }
    let mut first = false;
    with_tap(|t| {
        first = t.handle.is_none();
        t.handle.get_or_insert(handle);
    });
    if first {
        follow_quiet(dir);
    }
}

fn follow_quiet(dir: &Path) {
    let asked = std::fs::read_to_string(dir.join(QUIET)).ok();
    let Some(cfg) = quiet_config(asked.as_deref()) else {
        emit(json!({"e": "quietRefused"}));
        return;
    };
    let note = |event| match event {
        quiet::Event::Changed(c) => emit(json!({"e": "quiet", "on": c.on, "why": c.why})),
        quiet::Event::Missed(m) => {
            emit(json!({"e": "miss", "what": m.what, "why": m.why, "took": m.took.as_millis() as u64}));
        }
    };
    if quiet::enable(cfg, note) {
        emit(json!({
            "e": "quietConfig", "enforce": cfg.enforce, "afterSecs": cfg.after.as_secs(),
            "elPeers": cfg.el_peers, "clPeers": cfg.cl_peers, "misses": cfg.misses,
        }));
    }
}

/// From the content of [`QUIET`], if there is such a file. `None` if it is not understood: a
/// run must not be taken for one with settings it did not have.
fn quiet_config(asked: Option<&str>) -> Option<quiet::Config> {
    let mut cfg = quiet::Config::default();
    let Some(asked) = asked else { return Some(cfg) };
    cfg.enforce = true;
    if asked.trim().is_empty() {
        return Some(cfg);
    }
    for (key, value) in serde_json::from_str::<serde_json::Map<String, Value>>(asked).ok()? {
        let value = value.as_u64().filter(|&v| v > 0)?;
        match key.as_str() {
            "afterSecs" => cfg.after = Duration::from_secs(value),
            "elPeers" => cfg.el_peers = usize::try_from(value).ok()?,
            "clPeers" => cfg.cl_peers = usize::try_from(value).ok()?,
            "misses" => cfg.misses = u32::try_from(value).ok()?,
            _ => return None,
        }
    }
    Some(cfg)
}

/// The recorded handle started, is about to pause, paused, resumed or is about to stop.
pub(crate) fn mark(handle: i64, what: &str) {
    if !TAP.get().is_some_and(|t| t.lock().unwrap_or_else(|e| e.into_inner()).handle == Some(handle)) {
        return;
    }
    if what == "paused" || what == "stopped" {
        sample();
    }
    // The peers start over, and so does the wait.
    quiet::wake("lifecycle");
    with_tap(|t| {
        t.running = matches!(what, "started" | "resumed").then(Instant::now);
        t.line(json!({"e": what}));
        let _ = t.out.flush();
    });
}

/// Every second for the first three minutes after a start or resume, then every ten; nothing
/// while paused. What was written is flushed every second: an app can be killed any time.
fn sampler() {
    let mut last = Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let mut due = false;
        with_tap(|t| {
            let _ = t.out.flush();
            // Without a handle (the Swarm node alone) it samples all the time.
            let since = match t.handle {
                Some(_) => t.running,
                None => Some(t.start),
            };
            due = since.is_some_and(|s| s.elapsed().as_secs() < 180 || last.elapsed().as_secs() >= 10);
        });
        if due {
            last = Instant::now();
            sample();
        }
    }
}

fn sample() {
    let mut handle = None;
    with_tap(|t| handle = t.handle);
    // Outside the lock: the status takes locks of the engine's, under which messages are counted.
    let status: Value =
        handle.and_then(|h| serde_json::from_str(&crate::host::status_json(h)).ok()).unwrap_or(Value::Null);
    let keep = [
        "beaconState", "bootstrapped", "peerCount", "discv5TableSize", "snapPeers", "snapServingPeers",
        "readyPeers", "discoveredPeers", "attemptedDials", "backedOffPeers", "blacklistedPeers",
        "optimisticBlockNumber", "finalizedBlockNumber", "dataUsage", "networkMetering", "swarm",
    ];
    let status: serde_json::Map<String, Value> =
        keep.iter().filter_map(|k| Some((k.to_string(), status.get(k)?.clone()))).collect();
    let net = net_totals();
    let quiet = quiet::counts().map(|q| json!({"on": q.on, "hits": q.hits, "misses": q.misses, "ahead": q.ahead}));
    with_tap(|t| {
        let kinds = json!(t.kinds);
        t.line(json!({"e": "sample", "status": status, "kinds": kinds, "net": net, "quiet": quiet}));
    });
}

/// A read a host made: how long it took and whether it brought a verified answer.
pub(crate) fn read(name: &str, f: impl FnOnce() -> String) -> String {
    if TAP.get().is_none() {
        return f();
    }
    let asked = Instant::now();
    let answer = f();
    let v: Value = serde_json::from_str(&answer).unwrap_or(Value::Null);
    // That there was one, not its text: it can name what the caller asked for.
    let error = v.get("error").is_some_and(|e| !e.is_null());
    let method = v.get("verifyMethod").cloned().unwrap_or(Value::Null);
    // An account or slot answer without a verdict proves nothing yet.
    let ok = v.is_object() && !error && (v.get("verifyMethod").is_none() || !method.is_null());
    emit(json!({
        "e": "read", "name": name, "ok": ok, "took": asked.elapsed().as_millis() as u64,
        "verifyMethod": method, "failReason": v.get("failReason"), "error": error,
        "answerBytes": answer.len(),
    }));
    answer
}

/// The log targets this needs on top of the engine's own: ant names its hive and pricing
/// messages nowhere but in its trace log.
pub(crate) const LOG_TARGETS: &str = "ant_p2p::hive=trace,ant_p2p::pricing=trace";

/// Counts such a log line. True when it was one, and is not for the host's log.
pub(crate) fn log_line(line: &str) -> bool {
    let kind = if line.contains("ant_p2p::hive") {
        "swarm/hive/peers"
    } else if line.contains("ant_p2p::pricing") {
        "swarm/pricing/announce"
    } else {
        return false;
    };
    if line.contains("drained") {
        let bytes = field(line, "headers").unwrap_or(0) + field(line, "body").unwrap_or(0);
        with_tap(|t| {
            t.count(kind.into(), false, bytes);
            if let Some(peers) = field(line, "peers") {
                t.kinds.entry("swarm/hive/entries".into()).or_default()[0] += peers as u64;
            }
        });
    }
    line.contains("TRACE")
}

/// `key=value` out of a formatted log line.
fn field(line: &str, key: &str) -> Option<usize> {
    let rest = &line[line.find(&format!("{key}="))? + key.len() + 1..];
    rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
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
                1..=68 => 0x21,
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

#[cfg(feature = "swarm")]
fn on_chunk(read: myotis_swarm::ChunkRead) {
    let address: String = read.address.iter().map(|b| format!("{b:02x}")).collect();
    with_tap(|t| {
        let cached = read.bytes.is_some() && !t.chunks.insert(read.address);
        // A node without peers answers at once: nothing was asked of anybody.
        if !read.not_ready && !cached {
            t.count("swarm/chunk/request".into(), true, 0);
        }
        if let (Some(bytes), false) = (read.bytes, cached) {
            t.count("swarm/chunk/delivery".into(), false, bytes);
        }
        t.line(json!({
            "e": "chunk", "addr": address, "bytes": read.bytes, "notReady": read.not_ready,
            "cached": cached, "took": read.took.as_millis() as u64,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_mode_is_enforced_only_with_its_file_and_only_as_asked() {
        let plain = quiet::Config::default();
        assert_eq!(quiet_config(None), Some(plain));
        assert_eq!(quiet_config(Some("\n")), Some(quiet::Config { enforce: true, ..plain }));
        assert_eq!(
            quiet_config(Some(r#"{"afterSecs": 60, "elPeers": 1, "clPeers": 4, "misses": 3}"#)),
            Some(quiet::Config { enforce: true, after: Duration::from_secs(60), el_peers: 1, cl_peers: 4, misses: 3 })
        );
        for wrong in ["on", "[]", r#"{"peers": 2}"#, r#"{"elPeers": 0}"#, r#"{"elPeers": "2"}"#] {
            assert_eq!(quiet_config(Some(wrong)), None, "{wrong}");
        }
    }
}
}
