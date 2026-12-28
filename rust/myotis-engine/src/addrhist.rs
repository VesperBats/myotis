//! An address's history from the addr1 index on Swarm (`.claude/agent/data-sources.md`, the
//! carve-out for Swarm reads of the address index; part 5 of #899).
//!
//! The reader is the embedded `ant` node (`myotis-swarm`), linked in only with the `swarm`
//! feature, and the lookup is `myotis_addr1::client`'s, which checks every chunk. The
//! entries are candidates: each one is `"unverified"` until the per-entry check against
//! verified chain data (part 6) says otherwise.
//!
//! **Refused with the permanent `-32602`, never an empty list** (the carve-out):
//! - a build without the reader (no `swarm` feature), and iOS (Android reads it: owner's
//!   decision, 2026-11-24);
//! - without an importer key for the chain read (an experimental setting: the user trusts
//!   that importer; one key for every chain, or one per chain);
//! - while Tor routing is on (the embedded node does not route through Tor).
//!
//! The settings are engine-wide ([`set_config_json`]); the node starts on the first read, is
//! replaced when the Swarm network changes, and stops when no chain runs any more
//! ([`chains_idle`]: the last running handle paused or stopped), so an idle-slept engine
//! keeps no Swarm connection open. The next read starts it again, with its cold start.

use crate::eljson;

/// Why every read is refused in a build like this one, if it is.
fn build_refusal() -> Option<&'static str> {
    if cfg!(target_os = "ios") {
        return Some("the address history is not available on iOS in this version");
    }
    if !cfg!(feature = "swarm") {
        return Some("the address history needs the Swarm reader, which this build does not include");
    }
    None
}

/// Whether Tor routing is on (the reader would bypass it).
pub(crate) fn tor_on() -> bool {
    #[cfg(feature = "tor")]
    {
        myotis_net::el::tor::is_enabled()
    }
    #[cfg(not(feature = "tor"))]
    {
        false
    }
}

/// Whose index is read, per chain.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Importers {
    /// No key (`"importer": null`, or neither field): every read is refused.
    #[default]
    None,
    /// `"importer"`: one key for every chain.
    All([u8; 20]),
    /// `"importers"`: a key per chain id; a read on a chain not in it is refused.
    PerChain(std::collections::BTreeMap<u64, [u8; 20]>),
}

impl Importers {
    /// The importer whose index is read on `chain_id`, if any.
    pub fn for_chain(&self, chain_id: u64) -> Option<[u8; 20]> {
        match self {
            Importers::None => None,
            Importers::All(key) => Some(*key),
            Importers::PerChain(keys) => keys.get(&chain_id).copied(),
        }
    }

    /// Whether no chain may be read at all.
    pub fn is_empty(&self) -> bool {
        match self {
            Importers::None => true,
            Importers::All(_) => false,
            Importers::PerChain(keys) => keys.is_empty(),
        }
    }
}

/// The settings, as the host sets them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    /// The importer whose index is read, per chain: [`Importers::None`] refuses every read.
    pub importers: Importers,
    /// The Swarm network the reader joins.
    pub network: Network,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Network {
    /// Swarm mainnet, through its published bootnodes.
    #[default]
    Mainnet,
    /// A local network: its network id and the multiaddrs of its nodes.
    Dev { network_id: u64, bootnodes: Vec<String> },
}

/// Parse `{"importer": "0x…" | null, "importers": {"<chain id>": "0x…", …},
/// "swarm": {"network": "mainnet"} | {"network": "dev", "networkId": N, "bootnodes": ["/ip4/…", …]}}`.
/// `importer` is one key for every chain, `importers` one per chain (decimal chain ids); at
/// most one of the two. Every field is applied or the whole request refused; unknown fields
/// and a key given twice are refused too.
pub fn parse_config(json: &str) -> Result<Config, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("invalid settings JSON: {e}"))?;
    let obj = v.as_object().ok_or("settings must be a JSON object")?;
    for k in obj.keys() {
        if !matches!(k.as_str(), "importer" | "importers" | "swarm") {
            return Err(format!("unknown setting '{k}'"));
        }
    }
    let importers = match (obj.get("importer"), obj.get("importers")) {
        (None | Some(serde_json::Value::Null), None) => Importers::None,
        (Some(serde_json::Value::String(s)), None) => {
            Importers::All(parse_address(s).ok_or("invalid importer (expected a 20-byte 0x address)")?)
        }
        (Some(_), None) => return Err("invalid importer (expected a 20-byte 0x address or null)".into()),
        (None, Some(serde_json::Value::Object(m))) => {
            let mut keys = std::collections::BTreeMap::new();
            for (chain, key) in m {
                let chain_id = parse_chain_id(chain)
                    .ok_or_else(|| format!("invalid chain id '{chain}' in importers (expected a decimal chain id)"))?;
                let key = key
                    .as_str()
                    .and_then(parse_address)
                    .ok_or_else(|| format!("invalid importer for chain {chain_id} (expected a 20-byte 0x address)"))?;
                keys.insert(chain_id, key);
            }
            Importers::PerChain(keys)
        }
        (None, Some(_)) => return Err("importers must be an object of chain id to importer address".into()),
        (Some(_), Some(_)) => {
            return Err("give either 'importer' (one key for every chain) or 'importers' (a key per chain), not both".into())
        }
    };
    let network = match obj.get("swarm") {
        None | Some(serde_json::Value::Null) => Network::Mainnet,
        Some(serde_json::Value::Object(s)) => {
            for k in s.keys() {
                if !matches!(k.as_str(), "network" | "networkId" | "bootnodes") {
                    return Err(format!("unknown swarm setting '{k}'"));
                }
            }
            match s.get("network").and_then(|n| n.as_str()) {
                Some("mainnet") if s.len() == 1 => Network::Mainnet,
                Some("mainnet") => return Err("swarm network 'mainnet' takes no other settings".into()),
                Some("dev") => {
                    let network_id = s
                        .get("networkId")
                        .and_then(|n| n.as_u64())
                        .ok_or("swarm network 'dev' needs a numeric networkId")?;
                    let bootnodes: Vec<String> = s
                        .get("bootnodes")
                        .and_then(|b| b.as_array())
                        .ok_or("swarm network 'dev' needs a bootnodes array")?
                        .iter()
                        .map(|b| b.as_str().map(str::to_string).ok_or("a bootnode must be a multiaddr string"))
                        .collect::<Result<_, _>>()?;
                    if bootnodes.is_empty() {
                        return Err("swarm network 'dev' needs at least one bootnode".into());
                    }
                    #[cfg(feature = "swarm")]
                    for b in &bootnodes {
                        let addr = b
                            .parse::<myotis_swarm::Multiaddr>()
                            .map_err(|_| format!("invalid bootnode multiaddr '{b}'"))?;
                        // The reader resolves no names (ant's `dnsaddr` feature is off).
                        if myotis_swarm::needs_dns(&addr) {
                            return Err(format!("bootnode '{b}' names a host by DNS: give an /ip4/ or /ip6/ multiaddr"));
                        }
                    }
                    Network::Dev { network_id, bootnodes }
                }
                _ => return Err("swarm network must be 'mainnet' or 'dev'".into()),
            }
        }
        Some(_) => return Err("swarm must be an object".into()),
    };
    // serde_json keeps the last of two equal keys without a word: refuse a key given twice,
    // at the top, in `importers` and in `swarm` (the checks above have seen the types).
    serde_json::from_str::<NoDuplicates>(json).map_err(|e| format!("invalid settings JSON: {e}"))?;
    Ok(Config { importers, network })
}

/// The settings' fields, read only to refuse one given twice (serde's derive refuses a
/// duplicate field; [`UniqueKeys`] a duplicate chain id or swarm setting).
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct NoDuplicates {
    importer: Option<serde::de::IgnoredAny>,
    importers: Option<UniqueKeys>,
    swarm: Option<UniqueKeys>,
}

/// An object whose keys are all distinct.
struct UniqueKeys;

impl<'de> serde::Deserialize<'de> for UniqueKeys {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = UniqueKeys;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<UniqueKeys, A::Error> {
                let mut seen = std::collections::BTreeSet::new();
                while let Some(k) = map.next_key::<String>()? {
                    if !seen.insert(k.clone()) {
                        return Err(serde::de::Error::custom(format!("'{k}' given twice")));
                    }
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
                Ok(UniqueKeys)
            }
        }
        d.deserialize_map(V)
    }
}

/// A chain id as `importers` keys it: decimal digits, no sign, no leading zero, not 0, a u64.
fn parse_chain_id(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

fn parse_address(s: &str) -> Option<[u8; 20]> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    // from_str_radix takes a leading '+': check the digits first.
    if h.len() != 40 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::from("0x");
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// A page's cursor as the API carries it: `"<head update>:<block>:<slot>"`, exclusive in
/// `(block, slot)`. The head update is the one the page was read at: a later page is read at
/// that head or a newer one, never an older (which would miss entries between its end and
/// the cursor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub head_update: u64,
    pub before: (u64, u32),
}

pub fn parse_cursor(s: &str) -> Option<Cursor> {
    let mut f = s.split(':');
    let (u, b, slot) = (f.next()?, f.next()?, f.next()?);
    let digits = |x: &str| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit());
    if f.next().is_some() || !digits(u) || !digits(b) || !digits(slot) {
        return None;
    }
    Some(Cursor { head_update: u.parse().ok()?, before: (b.parse().ok()?, slot.parse().ok()?) })
}

/// The most entries one page returns.
pub const MAX_PAGE: usize = 500;

static CONFIG: std::sync::Mutex<Option<Config>> = std::sync::Mutex::new(None);

/// `set_address_history_config_json`: apply the settings, or refuse them whole with the
/// permanent `{"error","code":-32602}`. `{}` on success.
pub fn set_config_json(json: &str) -> String {
    match parse_config(json) {
        Ok(cfg) => {
            let Ok(mut c) = CONFIG.lock() else {
                return eljson::error_json("address history settings lock poisoned");
            };
            // No importer for any chain: nothing may be read, so no node keeps running for it.
            if cfg.importers.is_empty() {
                reader::stop();
            }
            *c = Some(cfg);
            "{}".to_string()
        }
        Err(msg) => eljson::invalid_params_json(&msg),
    }
}

fn config() -> Config {
    CONFIG.lock().ok().and_then(|c| c.clone()).unwrap_or_default()
}

/// The refusal of a build without the reader, before the chain handle is even looked up.
pub fn early_refusal() -> Option<String> {
    build_refusal().map(|why| eljson::invalid_params_json(why))
}

/// No chain handle runs any more (the last one paused for idle sleep, or stopped): the
/// reader's node stops with them, so no Swarm connection, ping or timer outlives the chains'
/// networking (a read needs a running handle anyway). The next read starts a new node and pays
/// its cold start (about 10 s to the first peer).
pub fn chains_idle() {
    reader::stop();
}

/// Tor routing was turned on: the reader stops, so no Swarm connection outlives the switch
/// (refusing the next read alone would leave the node connected, outside Tor).
pub fn tor_switched_on() {
    reader::stop();
}

/// The refusal a read on `chain_id` gets before any I/O, if any.
fn refusal(cfg: &Config, chain_id: u64) -> Option<String> {
    if let Some(why) = build_refusal() {
        return Some(why.to_string());
    }
    match &cfg.importers {
        Importers::None => {
            return Some("no importer key is set for the address history (an experimental setting)".to_string());
        }
        Importers::PerChain(_) if cfg.importers.for_chain(chain_id).is_none() => {
            return Some(format!(
                "no importer key is set for the address history on chain {chain_id} (an experimental setting)"
            ));
        }
        _ => {}
    }
    if tor_on() {
        reader::stop();
        return Some(
            "the address history is not available while Tor routing is on: the Swarm reader does not route through Tor"
                .to_string(),
        );
    }
    None
}

/// `address_history_json`: one page of `address`'s history on chain `chain_id`, newest
/// first, from the index of that chain's importer. `options_json`
/// (`{"cursor","limit","roles","fromBlock","toBlock"}`, each optional, each applied:
/// [`parse_options`]) picks the page; `chain_head` is the node's verified head
/// (for the head gap); `trust` decides whether kept verdicts may show. The answer:
///
/// ```json
/// {"importer":"0x…","headUpdate":<n>,"coveredFrom":<first block>,"coveredTo":<last block>,
///  "headGap":{"fromBlock":…,"toBlock":<verified head or toBlock> | null} | null,
///  "tailGap":{"fromBlock":<fromBlock>,"toBlock":…} | null,
///  "gaps":[{"fromBlock":…,"toBlock":…}],
///  "fromBlock":<as applied>,"toBlock":<as applied> | null,"roles":[<as applied>],
///  "entries":[{"block":…,"slot":…,"roles":[…],"state":"unverified"} | a kept verdict],
///  "next":"<head update>:<block>:<slot>" | null}
/// ```
///
/// Every gap is clipped to the range asked: the head gap above the index (open while the node
/// has no verified head), the tail gap below an index that starts late, and the slices Swarm
/// did not deliver. A refusal is the permanent `-32602`; Swarm not delivering what the read
/// needs is the retryable `{"error"}`.
pub fn history_json(
    rt: &tokio::runtime::Runtime,
    chain_id: u64,
    chain_head: Option<u64>,
    trust: Trust,
    address: &str,
    options_json: &str,
) -> String {
    let cfg = config();
    if let Some(why) = refusal(&cfg, chain_id) {
        return eljson::invalid_params_json(&why);
    }
    let Some(address) = parse_address(address) else {
        return eljson::invalid_params_json("invalid address (expected 20-byte hex)");
    };
    let opts = match parse_options(options_json) {
        Ok(o) => o,
        Err(msg) => return eljson::invalid_params_json(&msg),
    };
    let Some(importer) = cfg.importers.for_chain(chain_id) else {
        return eljson::invalid_params_json("no importer key is set for the address history on this chain");
    };
    match reader::page(rt, &cfg, chain_id, importer, &address, &opts) {
        Ok(read) => page_json(&read, importer, chain_head, (chain_id, address), trust, &opts),
        Err(reader::Failure::Refused(msg)) => eljson::invalid_params_json(&msg),
        Err(reader::Failure::Retry(msg)) => eljson::error_json(&msg),
    }
}

/// A page request's options, every one applied (`myotis_getAddressHistory`'s second
/// parameter): `{"cursor", "limit", "roles", "fromBlock", "toBlock"}`, all optional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub cursor: Option<Cursor>,
    pub limit: usize,
    /// The role bits an entry needs one of (all by default).
    pub roles: u8,
    pub from_block: u64,
    pub to_block: Option<u64>,
}

/// The page size without a `limit`.
pub const DEFAULT_PAGE: usize = 50;

// Read by the Swarm half (and the tests) only.
#[cfg_attr(not(any(feature = "swarm", test)), allow(dead_code))]
impl Options {
    /// Strictly older than this `(block, slot)`: the cursor's, or the block above `toBlock`.
    pub fn before(&self) -> Option<(u64, u32)> {
        let to = self.to_block.map(|t| (t.saturating_add(1), 0));
        match (self.cursor.map(|c| c.before), to) {
            (Some(c), Some(t)) => Some(c.min(t)),
            (c, t) => c.or(t),
        }
    }

    pub fn filter(&self) -> myotis_addr1::client::Filter {
        myotis_addr1::client::Filter { roles: self.roles, from_block: self.from_block }
    }
}

/// A block number as JSON-RPC carries one: a `0x` quantity, or a plain number.
fn block_number(v: &serde_json::Value, what: &str) -> Result<u64, String> {
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    let s = v.as_str().ok_or(format!("invalid {what} (expected a block number)"))?;
    let h = s.strip_prefix("0x").ok_or(format!("invalid {what} (expected a 0x quantity)"))?;
    if h.is_empty() || h.len() > 16 || !h.bytes().all(|b| b.is_ascii_hexdigit()) || (h.len() > 1 && h.starts_with('0')) {
        return Err(format!("invalid {what} (expected a 0x quantity)"));
    }
    u64::from_str_radix(h, 16).map_err(|_| format!("invalid {what}"))
}

pub fn parse_options(json: &str) -> Result<Options, String> {
    let json = if json.trim().is_empty() { "{}" } else { json };
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("invalid options JSON: {e}"))?;
    let o = match &v {
        serde_json::Value::Null => &serde_json::Map::new(),
        serde_json::Value::Object(o) => o,
        _ => return Err("options must be an object".into()),
    };
    for k in o.keys() {
        if !matches!(k.as_str(), "cursor" | "limit" | "roles" | "fromBlock" | "toBlock") {
            return Err(format!("unknown option '{k}'"));
        }
    }
    let cursor = match o.get("cursor") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(c)) => {
            Some(parse_cursor(c).ok_or("invalid cursor (expected the 'next' of an earlier page)")?)
        }
        Some(_) => return Err("invalid cursor (expected a string)".into()),
    };
    let limit = match o.get("limit") {
        None | Some(serde_json::Value::Null) => DEFAULT_PAGE,
        Some(l) => match l.as_u64() {
            Some(n) if (1..=MAX_PAGE as u64).contains(&n) => n as usize,
            _ => return Err(format!("invalid limit (expected 1 to {MAX_PAGE})")),
        },
    };
    let roles = match o.get("roles") {
        None | Some(serde_json::Value::Null) => 0xff,
        Some(serde_json::Value::Array(names)) => {
            let mut bits = 0u8;
            for n in names {
                let n = n.as_str().ok_or("a role must be a string")?;
                bits |= ROLE_NAMES.iter().find(|(_, name)| *name == n).ok_or(format!("unknown role '{n}'"))?.0;
            }
            if bits == 0 {
                return Err("roles must name at least one role".into());
            }
            bits
        }
        Some(_) => return Err("invalid roles (expected an array of role names)".into()),
    };
    let from_block = match o.get("fromBlock") {
        None | Some(serde_json::Value::Null) => 0,
        Some(b) => block_number(b, "fromBlock")?,
    };
    let to_block = match o.get("toBlock") {
        None | Some(serde_json::Value::Null) => None,
        Some(b) => Some(block_number(b, "toBlock")?),
    };
    if to_block.is_some_and(|t| t < from_block) {
        return Err("toBlock is below fromBlock".into());
    }
    Ok(Options { cursor, limit, roles, from_block, to_block })
}

/// A page as read, before it is rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    pub head_update: u64,
    pub page: myotis_addr1::client::Page,
}

/// The role bits and their API names, in bit order.
const ROLE_NAMES: [(u8, &str); 8] = [
    (0x01, "from"),
    (0x02, "to"),
    (0x04, "emitter"),
    (0x08, "topic"),
    (0x10, "word"),
    (0x20, "trace"),
    (0x40, "block"),
    (0x80, "auth"),
];

fn role_names(bits: u8) -> Vec<&'static str> {
    ROLE_NAMES.iter().filter(|(b, _)| bits & b != 0).map(|(_, n)| *n).collect()
}

fn page_json(
    read: &Read,
    importer: [u8; 20],
    chain_head: Option<u64>,
    who: (u64, [u8; 20]),
    trust: Trust,
    opts: &Options,
) -> String {
    let p = &read.page;
    let roles = role_names;
    // The gaps of the range asked (`fromBlock ..= toBlock`, the whole chain by default) the
    // index does not cover: above its last block up to the head (open while the node has no
    // verified head), and below its first block.
    // Every gap is clipped to the range asked; one that ends up empty is not named.
    let lo = opts.from_block;
    let head_gap = {
        let from = (p.to_block + 1).max(lo);
        match (opts.to_block, chain_head) {
            (Some(t), Some(h)) => {
                let to = t.min(h);
                (from <= to).then(|| serde_json::json!({"fromBlock": from, "toBlock": to}))
            }
            (None, Some(h)) => (from <= h).then(|| serde_json::json!({"fromBlock": from, "toBlock": h})),
            // No verified head yet: the gap above the index is open, never "none".
            (Some(t), None) => (from <= t).then(|| serde_json::json!({"fromBlock": from, "toBlock": t})),
            (None, None) => Some(serde_json::json!({"fromBlock": from, "toBlock": null})),
        }
    };
    let tail_gap = {
        let to = p.from_block.checked_sub(1).map(|t| opts.to_block.map_or(t, |hi| t.min(hi)));
        to.filter(|to| lo <= *to).map(|to| serde_json::json!({"fromBlock": lo, "toBlock": to}))
    };
    let gaps: Vec<serde_json::Value> = p
        .gaps
        .iter()
        .filter_map(|g| {
            let (from, to) = (g.from_block.max(lo), opts.to_block.map_or(g.to_block, |hi| g.to_block.min(hi)));
            (from <= to).then(|| serde_json::json!({"fromBlock": from, "toBlock": to}))
        })
        .collect();
    serde_json::json!({
        "importer": hex(&importer),
        "headUpdate": read.head_update,
        "coveredFrom": p.from_block,
        "coveredTo": p.to_block,
        "headGap": head_gap,
        "tailGap": tail_gap,
        "fromBlock": opts.from_block,
        "toBlock": opts.to_block,
        "roles": role_names(opts.roles),
        "gaps": gaps,
        // Each entry with its state so far: what an earlier verify call found for it, else
        // "unverified".
        "entries": p.entries.iter().map(|e| {
            verified::cached(trust, who.0, &who.1, e.block, e.slot, e.roles).unwrap_or_else(|| serde_json::json!({
                "block": e.block,
                "slot": e.slot,
                "roles": roles(e.roles),
                "state": "unverified",
            }))
        }).collect::<Vec<_>>(),
        "next": p.next.map(|(b, s)| format!("{}:{b}:{s}", read.head_update)),
    })
    .to_string()
}

/// What kept verdicts rest on, as the reader reports it now: the light client's anchor
/// epoch (`ElReader::anchor_epoch`, renewed by a re-anchor and by a sync start: a verdict
/// of another epoch no longer counts) and whether the checkpoint table's alarm is raised
/// (then none counts, and none is kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Trust {
    pub anchor: u64,
    pub alarm: bool,
}

impl Trust {
    pub fn of(reader: &myotis_net::el::reader::ElReader) -> Self {
        Trust { anchor: reader.anchor_epoch(), alarm: reader.checkpoint_alarm().is_some() }
    }
}

// One meaning for the role bits, in the index's reader, the checker and the API names.
const _: () = {
    use myotis_addr1::records::role as idx;
    use myotis_net::el::addrcheck::role as chk;
    assert!(idx::FROM == chk::FROM && idx::TO == chk::TO && idx::EMITTER == chk::EMITTER);
    assert!(idx::TOPIC == chk::TOPIC && idx::WORD == chk::WORD && idx::TRACE == chk::TRACE);
    assert!(idx::BLOCK == chk::BLOCK && idx::AUTH == chk::AUTH);
    assert!(ROLE_NAMES[0].0 == idx::FROM && ROLE_NAMES[1].0 == idx::TO && ROLE_NAMES[2].0 == idx::EMITTER);
    assert!(ROLE_NAMES[3].0 == idx::TOPIC && ROLE_NAMES[4].0 == idx::WORD && ROLE_NAMES[5].0 == idx::TRACE);
    assert!(ROLE_NAMES[6].0 == idx::BLOCK && ROLE_NAMES[7].0 == idx::AUTH);
};

/// The most entries one verify call checks.
pub const MAX_VERIFY: usize = 50;

/// The most one verify call takes: the blocks not reached by then come back `unavailable`.
const VERIFY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(90);

/// `verify_address_history_json`: check `entries` (a JSON array of `{"block", "slot",
/// "roles"}`, as a page returns them) of `address` against verified chain data
/// (`myotis_net::el::addrcheck`, part 6 of #899), one verified block (and, for the log
/// roles, its verified receipts) per block. Each entry comes back with its state:
///
/// ```json
/// [{"block":…,"slot":…,"roles":[…],"state":"verified"|"contradicted"|"unverified"|"unavailable",
///   "final":true,"blockHash":"0x…","blockTimestamp":…,
///   "confirmed":[…],"contradicted":[…],"unchecked":[…],
///   "txHash":"0x…","from":"0x…","to":"0x…"|null,"value":"0x…",
///   "transfer":{"token":"0x…","from":"0x…","to":"0x…","amount":"0x…"|null,"tokenId":"0x…"|null}|null,
///   "reason":"…"}]
/// ```
///
/// Every entry the check ran on (`verified`, `contradicted`, or `unverified` because a role
/// could not be checked, as for `trace`) carries the block it was checked in: `blockHash` and
/// `blockTimestamp` (unix seconds), both from that block's verified header. An entry whose
/// check did not run (`unavailable`, or `unverified` with a `reason`) carries neither, even
/// when its block was read but its receipts were not. A `transfer`'s `amount` is an ERC-20
/// one's, `tokenId` an ERC-721 one's; the other is null.
///
/// `unavailable` (with its `reason`) is a block or its receipts no peer served now: ask
/// again. `unverified` with a `reason` is a block this node cannot verify (outside what it
/// can anchor, or the checkpoint table's alarm): asking again does not help. A final, complete
/// verdict (`verified` or `contradicted` in a finalized block, every checkable role checked)
/// is kept, and later pages carry it. A refusal is the permanent `-32602`.
///
/// The entries may be sent as a page returned them: the fields a page renders (`state`,
/// `final`, `confirmed`, …) come back as they were and are not inputs, the verdict is
/// computed (or taken from the kept one) afresh; a `state` the engine never renders is
/// refused.
pub fn verify_json(
    rt: &tokio::runtime::Runtime,
    reader: &std::sync::Arc<myotis_net::el::reader::ElReader>,
    chain_id: u64,
    address: &str,
    entries_json: &str,
) -> String {
    let Some(address) = parse_address(address) else {
        return eljson::invalid_params_json("invalid address (expected 20-byte hex)");
    };
    let entries = match parse_entries(entries_json) {
        Ok(e) => e,
        Err(msg) => return eljson::invalid_params_json(&msg),
    };
    // The fetches name the blocks the address appears in to devp2p peers, from the user's
    // IP: no less telling than the Swarm bucket reads, so refused under Tor like the page.
    if tor_on() {
        return eljson::invalid_params_json(
            "the address history is not available while Tor routing is on: its block reads are not routed through Tor",
        );
    }
    let finalized = reader.finalized_block_number();
    let trust = Trust::of(reader);
    let mut out = vec![serde_json::Value::Null; entries.len()];
    // One read per block, the entries of a block together.
    let mut blocks: std::collections::BTreeMap<u64, Vec<usize>> = Default::default();
    for (i, e) in entries.iter().enumerate() {
        match verified::cached(trust, chain_id, &address, e.0, e.1, e.2) {
            Some(v) => out[i] = v,
            None => blocks.entry(e.0).or_default().push(i),
        }
    }
    use myotis_net::el::addrcheck::{check, role, State};
    let needs_receipts = |(_, slot, roles): (u64, u32, u8)| slot > 0 && roles & role::NEEDS_RECEIPTS != 0;
    let started = std::time::Instant::now();
    // Each read is bounded by what is left of the call's deadline.
    const LATE: &str = "the call's deadline passed during this block's reads";
    // Newest first, as a page lists them: the rows on top get the budget first.
    for (block, idx) in blocks.into_iter().rev() {
        if started.elapsed() >= VERIFY_DEADLINE {
            for i in idx {
                let (_, slot, roles) = entries[i];
                out[i] = verified::unavailable(block, slot, roles, "the call's deadline passed before this block");
            }
            continue;
        }
        // The light form: the check decodes only the transaction it needs.
        let fetched = rt.block_on(async {
            let left = VERIFY_DEADLINE.saturating_sub(started.elapsed());
            let read = reader.request(async { reader.get_block_by_number(Some(block), false).await });
            tokio::time::timeout(left, read).await.unwrap_or_else(|_| Err(LATE.to_string()))
        });
        let b = match fetched {
            Ok(Some(b)) => b,
            Ok(None) => {
                let why = format!(
                    "the node holds no canonical block {block} now (its verified head is {})",
                    reader.optimistic_block_number()
                );
                for i in idx {
                    let (_, slot, roles) = entries[i];
                    out[i] = verified::unavailable(block, slot, roles, &why);
                }
                continue;
            }
            Err(e) => {
                // A lasting refusal (outside what this node can verify, the checkpoint
                // table's alarm) is no "ask again".
                let lasting = e.starts_with(myotis_net::el::deep::ALARM_PREFIX)
                    || e.contains(myotis_net::el::reader::BEYOND_FINALIZED_WINDOW)
                    || e.contains(myotis_net::el::deep::BEFORE_THE_FLOOR);
                for i in idx {
                    let (_, slot, roles) = entries[i];
                    out[i] = if lasting {
                        verified::not_verifiable(block, slot, roles, &e)
                    } else {
                        verified::unavailable(block, slot, roles, &e)
                    };
                }
                continue;
            }
        };
        // The receipts on their own, only when an entry needs them, and only if they are this
        // block's (a reorg between the two reads would pair another block's logs).
        let receipts: Result<Option<Vec<_>>, String> = if idx.iter().any(|i| needs_receipts(entries[*i])) {
            match rt.block_on(async {
                let left = VERIFY_DEADLINE.saturating_sub(started.elapsed());
                let read = reader.request(async { reader.get_block_receipts(Some(block)).await });
                tokio::time::timeout(left, read).await.unwrap_or_else(|_| Err(LATE.to_string()))
            }) {
                Ok(Some(r)) if r.iter().all(|x| x.block_hash == b.hash) => Ok(Some(r)),
                Ok(Some(_)) => Err("the block's receipts came from another block (a reorg between the reads)".into()),
                Ok(None) => Err("the block's receipts were not served".into()),
                Err(e) => Err(e),
            }
        } else {
            Ok(None)
        };
        for i in idx {
            let (_, slot, roles) = entries[i];
            let r = match (&receipts, needs_receipts(entries[i])) {
                (Err(e), true) => {
                    out[i] = verified::unavailable(block, slot, roles, e);
                    continue;
                }
                (Ok(r), _) => r.as_deref(),
                (Err(_), false) => None,
            };
            let c = check(&address, slot, roles, &b, r);
            let v = verified::render(block, slot, roles, &c, block <= finalized, &b);
            // Kept only when final and complete: every role that verified data can check was
            // checked (TRACE never is).
            let complete = c.unchecked & !role::TRACE == 0;
            if block <= finalized && c.state != State::Unverified && complete {
                verified::keep(trust, chain_id, &address, block, slot, roles, &v);
            }
            out[i] = v;
        }
    }
    serde_json::Value::Array(out).to_string()
}

/// `[{"block": N, "slot": S, "roles": ["from", …]}, …]`, every field applied or the whole
/// request refused.
fn parse_entries(json: &str) -> Result<Vec<(u64, u32, u8)>, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("invalid entries JSON: {e}"))?;
    let list = v.as_array().ok_or("entries must be a JSON array")?;
    if list.is_empty() || list.len() > MAX_VERIFY {
        return Err(format!("expected 1 to {MAX_VERIFY} entries"));
    }
    list.iter()
        .map(|e| {
            let o = e.as_object().ok_or("an entry must be an object")?;
            for k in o.keys() {
                // A page's own fields are accepted back (a host may pass entries as it got
                // them); they are not inputs. Anything else is refused.
                if !matches!(
                    k.as_str(),
                    "block" | "slot" | "roles" | "state" | "final" | "blockHash" | "blockTimestamp" | "confirmed"
                        | "contradicted"
                        | "unchecked" | "txHash" | "from" | "to" | "value" | "transfer" | "reason"
                ) {
                    return Err(format!("unknown entry field '{k}'"));
                }
            }
            if let Some(state) = o.get("state") {
                let known = ["verified", "contradicted", "unverified", "unavailable"];
                if !state.as_str().is_some_and(|s| known.contains(&s)) {
                    return Err(format!("unknown entry state {state}"));
                }
            }
            let block = o.get("block").and_then(|b| b.as_u64()).ok_or("an entry needs a numeric block")?;
            let slot = o
                .get("slot")
                .and_then(|s| s.as_u64())
                .and_then(|s| u32::try_from(s).ok())
                .ok_or("an entry needs a numeric slot")?;
            let names = o.get("roles").and_then(|r| r.as_array()).ok_or("an entry needs a roles array")?;
            let mut roles = 0u8;
            for n in names {
                let n = n.as_str().ok_or("a role must be a string")?;
                let bit = ROLE_NAMES.iter().find(|(_, name)| *name == n).ok_or(format!("unknown role '{n}'"))?.0;
                roles |= bit;
            }
            if roles == 0 {
                return Err("an entry needs at least one role".to_string());
            }
            Ok((block, slot, roles))
        })
        .collect()
}

mod verified {
    //! The verdicts kept, and how an entry with one is rendered.
    use myotis_net::el::addrcheck::{Check, State};
    use myotis_net::el::reader::VerifiedBlock;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// `(address, block, slot, roles)`, within one chain's verdicts.
    type Key = ([u8; 20], u64, u32, u8);

    /// One chain's kept verdicts, all computed under the anchor epoch `anchor`: a verdict
    /// counts only under the anchor it was computed under.
    struct Chain {
        anchor: u64,
        verdicts: HashMap<Key, serde_json::Value>,
    }

    /// Final verdicts only (a finalized block's verified or contradicted entry), per chain:
    /// they never change while the trust they rest on holds. Bounded per chain: cleared whole
    /// when full, a cache, not a store. Each chain's trust is its own reader's, so one chain's
    /// re-anchor or alarm never touches another's.
    static KEPT: Mutex<Option<HashMap<u64, Chain>>> = Mutex::new(None);
    const MAX_KEPT: usize = 50_000;

    /// A kept verdict, if any, and only while no checkpoint-table alarm is raised: the alarm
    /// withdraws the trust table-verified verdicts rest on, so it also clears the chain's.
    pub(super) fn cached(
        trust: super::Trust,
        chain: u64,
        address: &[u8; 20],
        block: u64,
        slot: u32,
        roles: u8,
    ) -> Option<serde_json::Value> {
        let mut kept = KEPT.lock().ok()?;
        if trust.alarm {
            kept.as_mut().map(|k| k.remove(&chain));
            return None;
        }
        let ours = kept.as_ref()?.get(&chain).filter(|c| c.anchor == trust.anchor)?;
        ours.verdicts.get(&(*address, block, slot, roles)).cloned()
    }

    pub(super) fn keep(
        trust: super::Trust,
        chain: u64,
        address: &[u8; 20],
        block: u64,
        slot: u32,
        roles: u8,
        v: &serde_json::Value,
    ) {
        if trust.alarm {
            return;
        }
        if let Ok(mut kept) = KEPT.lock() {
            let ours = kept
                .get_or_insert_with(HashMap::new)
                .entry(chain)
                .or_insert_with(|| Chain { anchor: trust.anchor, verdicts: HashMap::new() });
            // A verdict of an earlier anchor never counts again: drop the chain's at once.
            if ours.anchor != trust.anchor || ours.verdicts.len() >= MAX_KEPT {
                ours.anchor = trust.anchor;
                ours.verdicts.clear();
            }
            ours.verdicts.insert((*address, block, slot, roles), v.clone());
        }
    }

    fn hex(b: &[u8]) -> String {
        super::hex(b)
    }

    fn scalar(b: &[u8]) -> String {
        let b = &b[b.iter().take_while(|x| **x == 0).count()..];
        if b.is_empty() {
            "0x0".to_string()
        } else {
            let s = hex(b);
            format!("0x{}", s[2..].trim_start_matches('0'))
        }
    }

    /// An entry checked in the verified block `b`: its `blockHash` and `blockTimestamp` (unix
    /// seconds) are `b`'s, from its verified header, never from a peer's word.
    pub(super) fn render(
        block: u64,
        slot: u32,
        roles: u8,
        c: &Check,
        finalized: bool,
        b: &VerifiedBlock,
    ) -> serde_json::Value {
        let state = match c.state {
            State::Verified => "verified",
            State::Contradicted => "contradicted",
            State::Unverified => "unverified",
        };
        let mut v = serde_json::json!({
            "block": block,
            "slot": slot,
            "roles": super::role_names(roles),
            "state": state,
            "final": finalized,
            // The block the verdict was checked in: above finality it can be reorganized
            // away, and a host tells by this hash.
            "blockHash": hex(&b.hash),
            // When that block was made, so a host can date the entry.
            "blockTimestamp": b.header.timestamp,
            "confirmed": super::role_names(c.confirmed),
            "contradicted": super::role_names(c.contradicted),
            "unchecked": super::role_names(c.unchecked),
        });
        if slot > 0 {
            let o = v.as_object_mut().expect("an object");
            o.insert("txHash".into(), c.tx_hash.map(|h| hex(&h)).into());
            o.insert("from".into(), c.from.map(|a| hex(&a)).into());
            o.insert("to".into(), c.to.map(|a| hex(&a)).into());
            o.insert("value".into(), c.value.as_deref().map(scalar).into());
            o.insert(
                "transfer".into(),
                c.transfer
                    .as_ref()
                    .map(|t| {
                        serde_json::json!({
                            "token": hex(&t.token),
                            "from": hex(&t.from),
                            "to": hex(&t.to),
                            "amount": t.amount.map(|a| scalar(&a)),
                            "tokenId": t.id.map(|i| scalar(&i)),
                        })
                    })
                    .unwrap_or(serde_json::Value::Null),
            );
        }
        v
    }

    /// A block this node cannot verify: asking again does not help.
    pub(super) fn not_verifiable(block: u64, slot: u32, roles: u8, reason: &str) -> serde_json::Value {
        serde_json::json!({
            "block": block,
            "slot": slot,
            "roles": super::role_names(roles),
            "state": "unverified",
            "reason": reason,
        })
    }

    pub(super) fn unavailable(block: u64, slot: u32, roles: u8, reason: &str) -> serde_json::Value {
        serde_json::json!({
            "block": block,
            "slot": slot,
            "roles": super::role_names(roles),
            "state": "unavailable",
            "reason": reason,
        })
    }
}

#[cfg(feature = "swarm")]
mod reader {
    //! The embedded node and the lookup through it.
    use super::{Config, Network, Read};
    use crate::swarmnode::{self, StartError};
    use myotis_addr1::client::{Index, ReadError};
    use myotis_swarm::SwarmNode;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    pub enum Failure {
        /// The index's data was invalid, or the settings cannot work: permanent.
        Refused(String),
        /// Swarm did not deliver, or the node is not ready: retryable.
        Retry(String),
    }

    /// The newest head update found per (chain, importer), where the next probe starts,
    /// and the start of the node they were found through: they end with that node.
    type Hints = (Option<Instant>, std::collections::HashMap<(u64, [u8; 20]), u64>);

    static HINTS: Mutex<Option<Hints>> = Mutex::new(None);

    /// How long after its start a node may answer "no usable peers" and be asked again.
    const STARTUP_WAIT: Duration = Duration::from_secs(20);
    /// The most one page may take, retries included.
    const READ_DEADLINE: Duration = Duration::from_secs(120);
    /// What a slice retry must leave of [`READ_DEADLINE`]: one chunk read's own timeout
    /// (`SwarmConfig::mainnet`). Only ant's own not-ready answer is retried, which comes at
    /// once, so the retries cost the page about their waits.
    const RETRY_MARGIN: Duration = Duration::from_secs(60);
    /// The most one page waits for a node that is not ready, all its slices together: a cold
    /// node's first ~10-30 s without usable peers (bee holds the handshake of a node that
    /// advertises no address for 10 s), and no more for a node that does not come back.
    const NOT_READY_WAIT: Duration = Duration::from_secs(30);

    /// The wait before the page's retry `attempt` (1 for the first), or `None` to give up:
    /// 1, 2, then 4 s each, while the waits together stay within [`NOT_READY_WAIT`] and the
    /// page's `deadline` leaves [`RETRY_MARGIN`] after this one.
    fn backoff_wait(attempt: u32, now: Instant, deadline: Instant) -> Option<Duration> {
        let wait_of = |a: u32| Duration::from_secs(1u64 << a.saturating_sub(1).min(2));
        let wait = wait_of(attempt);
        let waited: Duration = (1..attempt).map(wait_of).sum();
        (waited + wait <= NOT_READY_WAIT && now + wait + RETRY_MARGIN <= deadline).then_some(wait)
    }

    /// A slice read whose node was not ready (on a fresh node: "no usable peers yet", which ant
    /// answers at once for every read in its first seconds) is read again after
    /// [`backoff_wait`]. Without it, every slice read in that window became a gap (measured on
    /// Swarm mainnet, 2026-12-09: the oldest slice of a live index missing on every cold read,
    /// all of them after 30 s).
    struct Backoff {
        deadline: Instant,
    }

    impl myotis_addr1::client::Pause for Backoff {
        fn pause(&self, attempt: u32) -> impl std::future::Future<Output = bool> + Send {
            let wait = backoff_wait(attempt, Instant::now(), self.deadline);
            async move {
                match wait {
                    Some(wait) => {
                        tokio::time::sleep(wait).await;
                        true
                    }
                    None => false,
                }
            }
        }
    }

    /// Stop the engine's Swarm node, if one runs (`swarmnode::stop`).
    pub fn stop() {
        swarmnode::stop();
    }

    /// The engine's node for `network` (`swarmnode::node`), with this reader's words for
    /// why there is none.
    fn node(network: &Network) -> Result<(Arc<SwarmNode>, Instant), Failure> {
        swarmnode::node(network).map_err(|e| match e {
            StartError::Tor => {
                Failure::Refused("the address history is not available while Tor routing is on".to_string())
            }
            StartError::Refused(msg) => Failure::Refused(msg),
            StartError::Retry(msg) => Failure::Retry(msg),
        })
    }

    /// Whether a node runs.
    #[cfg(test)]
    pub fn running() -> bool {
        swarmnode::running()
    }

    /// Start the node for `network` without reading anything.
    #[cfg(test)]
    pub fn start_for_test(network: &Network) -> Arc<SwarmNode> {
        node(network).map(|(n, _)| n).unwrap_or_else(|_| panic!("the node did not start"))
    }

    /// The hint for a read through the node that started at `started`: none from a node
    /// before it.
    fn hint(started: Instant, chain_id: u64, importer: [u8; 20]) -> u64 {
        HINTS.lock().ok().and_then(|hints| hints.as_ref().map(|h| hint_in(h, started, chain_id, importer))).unwrap_or(0)
    }

    fn remember(started: Instant, chain_id: u64, importer: [u8; 20], n: u64) {
        if let Ok(mut hints) = HINTS.lock() {
            remember_in(hints.get_or_insert_with(Default::default), started, chain_id, importer, n);
        }
    }

    fn hint_in(hints: &Hints, started: Instant, chain_id: u64, importer: [u8; 20]) -> u64 {
        match hints {
            (Some(of), map) if *of == started => map.get(&(chain_id, importer)).copied().unwrap_or(0),
            _ => 0,
        }
    }

    fn remember_in((of, map): &mut Hints, started: Instant, chain_id: u64, importer: [u8; 20], n: u64) {
        match *of {
            Some(current) if current == started => {}
            // A read that ended through a node before the current one: its hint is
            // dropped, and the current node's hints stay.
            Some(current) if current > started => return,
            _ => {
                *of = Some(started);
                map.clear();
            }
        }
        map.insert((chain_id, importer), n);
    }

    #[cfg(test)]
    mod hint_tests {
        use super::*;

        #[test]
        fn hints_end_with_the_node_they_were_found_through() {
            let (a, b) = ([1u8; 20], [2u8; 20]);
            let old = Instant::now();
            let new = old + Duration::from_secs(1);
            let mut hints = Hints::default();
            assert_eq!(hint_in(&hints, old, 1, a), 0);
            remember_in(&mut hints, old, 1, a, 7);
            remember_in(&mut hints, old, 100, b, 9);
            assert_eq!((hint_in(&hints, old, 1, a), hint_in(&hints, old, 100, b)), (7, 9));
            assert_eq!(hint_in(&hints, old, 1, b), 0, "another importer's");
            assert_eq!(hint_in(&hints, new, 1, a), 0, "another node's");
            // The first hint of a newer node clears the older node's.
            remember_in(&mut hints, new, 1, a, 3);
            assert_eq!((hint_in(&hints, new, 1, a), hint_in(&hints, new, 100, b)), (3, 0));
            assert_eq!(hint_in(&hints, old, 1, a), 0);
            // A read that ends late, through the older node, changes nothing.
            remember_in(&mut hints, old, 1, a, 50);
            remember_in(&mut hints, old, 100, b, 50);
            assert_eq!((hint_in(&hints, new, 1, a), hint_in(&hints, new, 100, b)), (3, 0));
        }
    }

    fn failure(e: ReadError) -> Failure {
        match e {
            ReadError::Invalid(err) => Failure::Refused(format!("the importer's index failed its checks: {err}")),
            other => Failure::Retry(other.to_string()),
        }
    }

    /// A read that failed for now (`ReadError::NotReady`, `ReadError::Transient`) before any
    /// page could be read (the origin, the head): on a freshly started node "no usable peers
    /// yet" (`myotis_swarm::NOT_READY_TEXT`) or a stream that could not be opened yet. Worth
    /// asking again while the node is fresh, and only then; a stopped node never is.
    fn transient(e: &ReadError) -> bool {
        matches!(e, ReadError::Transient(_) | ReadError::NotReady(_))
    }

    /// One page, on the engine's runtime (as every other host read).
    pub fn page(
        rt: &tokio::runtime::Runtime,
        cfg: &Config,
        chain_id: u64,
        importer: [u8; 20],
        address: &[u8; 20],
        opts: &super::Options,
    ) -> Result<Read, Failure> {
        let (node, started) = node(&cfg.network)?;
        let floor = opts.cursor.map(|c| c.head_update).unwrap_or(0);
        let start = hint(started, chain_id, importer).max(floor);
        let before = opts.before();
        let (limit, filter) = (opts.limit, opts.filter());
        let read = rt.block_on(async {
            // The same instant the timeout below starts from.
            let pause = Backoff { deadline: Instant::now() + READ_DEADLINE };
            let index = Index::new(node.as_ref(), chain_id, importer);
            let attempts = async {
                loop {
                    let attempt = async {
                        let origin = index.origin().await?;
                        let (n, head) = index.head(&origin, start).await?;
                        let page = index.page_retrying(&head, address, before, limit, &filter, &pause).await?;
                        Ok::<_, ReadError>(Read { head_update: n, page })
                    };
                    match attempt.await {
                        // A freshly started node is connected before its peers are usable.
                        Err(e) if transient(&e) && started.elapsed() < STARTUP_WAIT => {
                            tracing::debug!(error = %e, "addr1: Swarm reader not ready yet");
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        }
                        other => break other,
                    }
                }
            };
            tokio::time::timeout(READ_DEADLINE, attempts)
                .await
                .unwrap_or_else(|_| Err(ReadError::Source(format!("no page within {READ_DEADLINE:?}"))))
        });
        let read = read.map_err(failure)?;
        if read.head_update < floor {
            // An update the cursor's page was read at was not found now: retryable, never
            // a page from an older head (it would miss entries without naming a gap).
            return Err(Failure::Retry(format!(
                "the index's head update {} was found, older than the cursor's {floor}: try again",
                read.head_update
            )));
        }
        remember(started, chain_id, importer, read.head_update);
        Ok(read)
    }

    #[cfg(test)]
    mod backoff_tests {
        use super::*;

        #[test]
        fn waits_1_2_then_4_s_within_the_page_budget() {
            let now = Instant::now();
            let roomy = now + READ_DEADLINE;
            let waits: Vec<_> = (1..=10).map_while(|a| backoff_wait(a, now, roomy)).collect();
            let s = Duration::from_secs;
            // 1 + 2 + 4 * 6 = 27 s; one more 4 s would pass NOT_READY_WAIT.
            assert_eq!(waits, vec![s(1), s(2), s(4), s(4), s(4), s(4), s(4), s(4)]);
            assert!(waits.iter().sum::<Duration>() <= NOT_READY_WAIT);
        }

        #[test]
        fn never_waits_into_the_margin_the_page_needs() {
            let now = Instant::now();
            let s = Duration::from_secs;
            // Exactly the margin and the wait left: still fits.
            assert_eq!(backoff_wait(1, now, now + RETRY_MARGIN + s(1)), Some(s(1)));
            // Less: give up, without waiting.
            assert_eq!(backoff_wait(1, now, now + RETRY_MARGIN + s(1) - Duration::from_millis(1)), None);
            assert_eq!(backoff_wait(3, now, now + RETRY_MARGIN + s(3)), None); // its wait is 4 s
            assert_eq!(backoff_wait(1, now, now), None);
        }
    }
}

#[cfg(not(feature = "swarm"))]
mod reader {
    use super::{Config, Read};

    pub enum Failure {
        Refused(String),
        #[allow(dead_code)]
        Retry(String),
    }

    pub fn stop() {}

    pub fn page(
        _rt: &tokio::runtime::Runtime,
        _cfg: &Config,
        _chain_id: u64,
        _importer: [u8; 20],
        _address: &[u8; 20],
        _opts: &super::Options,
    ) -> Result<Read, Failure> {
        Err(Failure::Refused(super::build_refusal().unwrap_or("no Swarm reader").to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A verified block `number` made at `timestamp`, every other u64 of its header distinct.
    fn block_at(number: u64, timestamp: u64) -> myotis_net::el::reader::VerifiedBlock {
        myotis_net::el::reader::VerifiedBlock {
            hash: [0xab; 32],
            header: myotis_core::header::BlockHeader {
                number,
                gas_limit: 30_000_001,
                gas_used: 15_000_002,
                timestamp,
                ..Default::default()
            },
            tx_hashes: vec![],
            full_transactions: None,
            raw_transactions: Default::default(),
            withdrawals: None,
            ommers: Default::default(),
        }
    }

    #[test]
    fn settings_are_applied_or_refused_whole() {
        let ok = parse_config(r#"{"importer":"0x1111111111111111111111111111111111111111","swarm":{"network":"dev","networkId":7,"bootnodes":["/ip4/192.0.2.1/tcp/1634"]}}"#).unwrap();
        assert_eq!(ok.importers, Importers::All([0x11; 20]));
        // The one key reads every chain, as before the per-chain map.
        assert_eq!(ok.importers.for_chain(1), Some([0x11; 20]));
        assert_eq!(ok.importers.for_chain(100), Some([0x11; 20]));
        assert!(matches!(ok.network, Network::Dev { network_id: 7, .. }));
        assert_eq!(parse_config("{}").unwrap(), Config::default());
        assert_eq!(parse_config(r#"{"importer":null,"swarm":{"network":"mainnet"}}"#).unwrap(), Config::default());
        for bad in [
            r#"{"importer":"0x12"}"#,
            r#"{"importer":5}"#,
            r#"{"other":1}"#,
            r#"{"swarm":{"network":"dev","networkId":7}}"#,
            r#"{"swarm":{"network":"dev","networkId":7,"bootnodes":[]}}"#,
            r#"{"swarm":{"network":"mainnet","networkId":1}}"#,
            r#"{"swarm":{"network":"testnet"}}"#,
            r#"{"swarm":{"network":"dev","networkId":1,"bootnodes":["x"],"extra":1}}"#,
            "[]",
            "nope",
        ] {
            assert!(parse_config(bad).is_err(), "{bad}");
            let v: serde_json::Value = serde_json::from_str(&set_config_json(bad)).unwrap();
            assert_eq!(v["code"], eljson::INVALID_PARAMS, "{bad}");
        }
        // The reader resolves no names, so a DNS bootnode is refused, not left to fail later.
        #[cfg(feature = "swarm")]
        for dns in ["/dns4/bee.local/tcp/1634", "/dnsaddr/mainnet.ethswarm.org"] {
            let bad = format!(r#"{{"swarm":{{"network":"dev","networkId":7,"bootnodes":["{dns}"]}}}}"#);
            assert!(parse_config(&bad).unwrap_err().contains("DNS"), "{dns}");
        }
    }

    #[test]
    fn importers_are_applied_per_chain() {
        let ok = parse_config(
            r#"{"importers":{"1":"0xb11B5F07FEb04076c21092A64eb827f418087241","100":"0xE7795B93916b361F1aF8610A16ef8E1190319335"},"swarm":{"network":"mainnet"}}"#,
        )
        .unwrap();
        let mainnet = parse_address("0xb11B5F07FEb04076c21092A64eb827f418087241").unwrap();
        let gnosis = parse_address("0xE7795B93916b361F1aF8610A16ef8E1190319335").unwrap();
        assert_eq!(ok.importers.for_chain(1), Some(mainnet));
        assert_eq!(ok.importers.for_chain(100), Some(gnosis));
        // A chain the map does not name has no importer: its reads are refused, the others' not.
        assert_eq!(ok.importers.for_chain(11_155_111), None);
        assert!(!ok.importers.is_empty());
        assert_eq!(ok.network, Network::Mainnet);
        // An empty map names no chain: like "importer": null, every read is refused.
        let empty = parse_config(r#"{"importers":{}}"#).unwrap();
        assert!(empty.importers.is_empty());
        assert_eq!(empty.importers.for_chain(1), None);
        // The largest u64 is a chain id like any other.
        let max = parse_config(r#"{"importers":{"18446744073709551615":"0x1111111111111111111111111111111111111111"}}"#).unwrap();
        assert_eq!(max.importers.for_chain(u64::MAX), Some([0x11; 20]));
    }

    #[test]
    fn importers_are_refused_whole_when_malformed_or_given_with_importer() {
        let key = "0x1111111111111111111111111111111111111111";
        for bad in [
            // Both forms at once, whatever their values: refused, never one of them ignored.
            format!(r#"{{"importer":"{key}","importers":{{"1":"{key}"}}}}"#),
            format!(r#"{{"importer":null,"importers":{{"1":"{key}"}}}}"#),
            format!(r#"{{"importer":"{key}","importers":{{}}}}"#),
            // Malformed chain ids.
            format!(r#"{{"importers":{{"0":"{key}"}}}}"#),
            format!(r#"{{"importers":{{"01":"{key}"}}}}"#),
            format!(r#"{{"importers":{{"+1":"{key}"}}}}"#),
            format!(r#"{{"importers":{{"-1":"{key}"}}}}"#),
            format!(r#"{{"importers":{{"0x64":"{key}"}}}}"#),
            format!(r#"{{"importers":{{" 1":"{key}"}}}}"#),
            format!(r#"{{"importers":{{"":"{key}"}}}}"#),
            format!(r#"{{"importers":{{"gnosis":"{key}"}}}}"#),
            format!(r#"{{"importers":{{"18446744073709551616":"{key}"}}}}"#),
            // Malformed keys.
            r#"{"importers":{"1":"0x12"}}"#.to_string(),
            r#"{"importers":{"1":null}}"#.to_string(),
            r#"{"importers":{"1":5}}"#.to_string(),
            format!(r#"{{"importers":{{"1":"{key}","100":"0x{}"}}}}"#, "+f".repeat(20)),
            // Not a map.
            r#"{"importers":null}"#.to_string(),
            format!(r#"{{"importers":"{key}"}}"#),
            format!(r#"{{"importers":[["1","{key}"]]}}"#),
            // A chain, or a setting, given twice: the last one would win silently.
            format!(r#"{{"importers":{{"1":"{key}","1":"0x2222222222222222222222222222222222222222"}}}}"#),
            format!(r#"{{"importers":{{"1":"{key}"}},"importers":{{"100":"{key}"}}}}"#),
            format!(r#"{{"importer":"0x2222222222222222222222222222222222222222","importer":"{key}"}}"#),
            r#"{"swarm":{"network":"dev","networkId":8,"bootnodes":["/ip4/192.0.2.1/tcp/1634"],"networkId":7}}"#
                .to_string(),
        ] {
            assert!(parse_config(&bad).is_err(), "{bad}");
            let v: serde_json::Value = serde_json::from_str(&set_config_json(&bad)).unwrap();
            assert_eq!(v["code"], eljson::INVALID_PARAMS, "{bad}");
        }
        assert!(parse_config(&format!(r#"{{"importer":"{key}","importers":{{"1":"{key}"}}}}"#))
            .unwrap_err()
            .contains("not both"));
    }

    #[test]
    fn a_read_on_a_chain_without_its_importer_is_refused_permanently() {
        let cfg = parse_config(r#"{"importers":{"1":"0x1111111111111111111111111111111111111111"}}"#).unwrap();
        let gnosis = refusal(&cfg, 100).expect("refused");
        let mainnet = refusal(&cfg, 1);
        if build_refusal().is_none() && !tor_on() {
            assert!(gnosis.contains("chain 100"), "{gnosis}");
            assert_eq!(mainnet, None);
        }
        let all = parse_config(r#"{"importer":"0x1111111111111111111111111111111111111111"}"#).unwrap();
        if build_refusal().is_none() && !tor_on() {
            assert_eq!(refusal(&all, 100), None);
        }
    }

    #[test]
    fn verify_entries_are_applied_or_refused_whole() {
        let ok = parse_entries(r#"[{"block":100,"slot":3,"roles":["from","emitter"],"state":"unverified"},{"block":101,"slot":0,"roles":["block"]}]"#).unwrap();
        assert_eq!(ok, vec![(100, 3, 0x05), (101, 0, 0x40)]);
        // A kept verdict exactly as render() writes it (and a page shows it) goes back in.
        let c = myotis_net::el::addrcheck::Check {
            state: myotis_net::el::addrcheck::State::Verified,
            confirmed: 0x01,
            contradicted: 0,
            unchecked: 0,
            tx_hash: Some([3; 32]),
            from: Some([4; 20]),
            to: None,
            value: Some(vec![1]),
            transfer: Some(myotis_net::el::addrcheck::Transfer {
                token: [5; 20],
                from: [6; 20],
                to: [7; 20],
                amount: Some([8; 32]),
                id: None,
            }),
        };
        let rendered = verified::render(1, 2, 0x01, &c, true, &block_at(1, 1_700_000_000));
        let unverifiable = verified::not_verifiable(1, 3, 0x02, "outside the window");
        let unavailable = verified::unavailable(1, 4, 0x04, "no peer");
        let echoed = serde_json::json!([rendered, unverifiable, unavailable]).to_string();
        assert_eq!(parse_entries(&echoed).unwrap(), vec![(1, 2, 0x01), (1, 3, 0x02), (1, 4, 0x04)]);
        for bad in [
            "[]",
            "{}",
            r#"[{"block":1,"slot":1}]"#,
            r#"[{"block":1,"slot":1,"roles":[]}]"#,
            r#"[{"block":1,"slot":1,"roles":["sender"]}]"#,
            r#"[{"block":1,"slot":1,"roles":["from"],"extra":1}]"#,
            r#"[{"block":"1","slot":1,"roles":["from"]}]"#,
            r#"[{"block":1,"slot":4294967296,"roles":["from"]}]"#,
            r#"[{"block":1,"slot":1,"roles":["from"],"state":"trusted"}]"#,
        ] {
            assert!(parse_entries(bad).is_err(), "{bad}");
        }
        let many = format!("[{}]", vec![r#"{"block":1,"slot":1,"roles":["from"]}"#; MAX_VERIFY + 1].join(","));
        assert!(parse_entries(&many).is_err());
    }

    #[test]
    fn a_checked_entry_carries_its_verified_blocks_hash_and_timestamp() {
        use myotis_net::el::addrcheck::{Check, State};
        let check = |state| Check {
            state,
            confirmed: 0,
            contradicted: 0,
            unchecked: 0,
            tx_hash: None,
            from: None,
            to: None,
            value: None,
            transfer: None,
        };
        for (state, name) in
            [(State::Verified, "verified"), (State::Contradicted, "contradicted"), (State::Unverified, "unverified")]
        {
            for slot in [0, 2] {
                // Every u64 of the header differs, so taking another one than the timestamp fails.
                let b = block_at(7, 1_764_000_123);
                let v = verified::render(7, slot, 0x01, &check(state), false, &b);
                assert_eq!(v["state"], name);
                assert_eq!(v["blockHash"], format!("0x{}", "ab".repeat(32)));
                assert_eq!(v["blockTimestamp"], 1_764_000_123_u64, "{name}, slot {slot}");
            }
        }
        // An entry whose check did not run has no block to date it by.
        for v in [verified::not_verifiable(7, 2, 0x01, "outside the window"), verified::unavailable(7, 2, 0x01, "no peer")] {
            assert!(v.get("blockTimestamp").is_none() && v.get("blockHash").is_none(), "{v}");
        }
    }

    #[test]
    fn a_kept_verdict_is_what_a_later_page_shows() {
        use myotis_addr1::client::Page;
        use myotis_addr1::records::{role, Entry};
        let who = (1u64, [0x42; 20]);
        // Kept as render() wrote it: the page shows it whole, its block's timestamp included.
        let c = myotis_net::el::addrcheck::Check {
            state: myotis_net::el::addrcheck::State::Verified,
            confirmed: role::FROM,
            contradicted: 0,
            unchecked: 0,
            tx_hash: Some([3; 32]),
            from: Some([0x42; 20]),
            to: None,
            value: None,
            transfer: None,
        };
        let kept = verified::render(500, 2, role::FROM, &c, true, &block_at(500, 1_764_000_456));
        let trust = Trust::default();
        verified::keep(trust, who.0, &who.1, 500, 2, role::FROM, &kept);
        let read = Read {
            head_update: 1,
            page: Page {
                entries: vec![Entry { block: 500, slot: 2, roles: role::FROM }, Entry { block: 499, slot: 1, roles: role::TO }],
                next: None,
                from_block: 0,
                to_block: 600,
                gaps: vec![],
            },
        };
        let v: serde_json::Value = serde_json::from_str(&page_json(&read, [0; 20], Some(600), who, trust, &parse_options("").unwrap())).unwrap();
        assert_eq!(v["entries"][0], kept);
        assert_eq!(v["entries"][0]["blockTimestamp"], 1_764_000_456_u64);
        assert_eq!(v["entries"][1]["state"], "unverified");
        assert!(v["entries"][1].get("blockTimestamp").is_none(), "an unchecked candidate has no verified block");
        // Another address's page does not see it.
        let v: serde_json::Value = serde_json::from_str(&page_json(&read, [0; 20], Some(600), (1, [0x43; 20]), trust, &parse_options("").unwrap())).unwrap();
        assert_eq!(v["entries"][0]["state"], "unverified");
        // After a re-anchor it no longer counts; under the alarm nothing does, and it is gone.
        let later = Trust { anchor: 1, alarm: false };
        let v: serde_json::Value = serde_json::from_str(&page_json(&read, [0; 20], Some(600), who, later, &parse_options("").unwrap())).unwrap();
        assert_eq!(v["entries"][0]["state"], "unverified");
        verified::keep(trust, who.0, &who.1, 500, 2, role::FROM, &kept);
        let alarm = Trust { anchor: 0, alarm: true };
        let v: serde_json::Value = serde_json::from_str(&page_json(&read, [0; 20], Some(600), who, alarm, &parse_options("").unwrap())).unwrap();
        assert_eq!(v["entries"][0]["state"], "unverified");
        assert!(verified::cached(trust, who.0, &who.1, 500, 2, role::FROM).is_none(), "the alarm cleared it");
    }

    #[test]
    fn one_chains_reanchor_or_alarm_leaves_anothers_verdicts() {
        use myotis_addr1::records::role;
        // Chain ids no other test uses: KEPT is one map for the process.
        let (one, two) = (0x0a11_u64, 0x0a12_u64);
        let v = serde_json::json!({"state": "verified"});
        let (t1, t2) = (Trust { anchor: 7, alarm: false }, Trust { anchor: 8, alarm: false });
        verified::keep(t1, one, &[1; 20], 10, 1, role::FROM, &v);
        verified::keep(t2, two, &[1; 20], 10, 1, role::FROM, &v);
        // The first chain re-anchors: its old verdicts no longer count, the other's do.
        let moved = Trust { anchor: 9, alarm: false };
        verified::keep(moved, one, &[2; 20], 11, 1, role::FROM, &v);
        assert!(verified::cached(t1, one, &[1; 20], 10, 1, role::FROM).is_none());
        assert!(verified::cached(moved, one, &[1; 20], 10, 1, role::FROM).is_none());
        assert!(verified::cached(moved, one, &[2; 20], 11, 1, role::FROM).is_some());
        assert!(verified::cached(t2, two, &[1; 20], 10, 1, role::FROM).is_some());
        // Its alarm clears its own verdicts only.
        assert!(verified::cached(Trust { anchor: 9, alarm: true }, one, &[2; 20], 11, 1, role::FROM).is_none());
        assert!(verified::cached(moved, one, &[2; 20], 11, 1, role::FROM).is_none());
        assert!(verified::cached(t2, two, &[1; 20], 10, 1, role::FROM).is_some());
    }

    #[test]
    fn options_are_applied_or_refused_whole() {
        let o = parse_options("").unwrap();
        assert_eq!((o.limit, o.roles, o.from_block, o.to_block, o.cursor), (DEFAULT_PAGE, 0xff, 0, None, None));
        let o = parse_options(r#"{"cursor":"3:900:2","limit":7,"roles":["from","to"],"fromBlock":"0x64","toBlock":1000}"#).unwrap();
        assert_eq!((o.limit, o.roles, o.from_block, o.to_block), (7, 0x03, 100, Some(1000)));
        // The cursor and toBlock both bound the page: the lower one wins.
        assert_eq!(o.before(), Some((900, 2)));
        assert_eq!(parse_options(r#"{"toBlock":500}"#).unwrap().before(), Some((501, 0)));
        for bad in [
            r#"{"limit":0}"#,
            r#"{"limit":501}"#,
            r#"{"roles":[]}"#,
            r#"{"roles":["sender"]}"#,
            r#"{"fromBlock":"100"}"#,
            r#"{"fromBlock":"0x064"}"#,
            r#"{"fromBlock":10,"toBlock":9}"#,
            r#"{"cursor":5}"#,
            r#"{"cursor":"1:2"}"#,
            r#"{"page":1}"#,
            "[]",
        ] {
            assert!(parse_options(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_gaps_are_those_of_the_range_asked() {
        use myotis_addr1::client::Page;
        let read = Read {
            head_update: 1,
            page: Page { entries: vec![], next: None, from_block: 64_000, to_block: 127_999, gaps: vec![] },
        };
        let render = |opts: &str, head| -> serde_json::Value {
            serde_json::from_str(&page_json(&read, [0; 20], head, (1, [0x42; 20]), Trust::default(), &parse_options(opts).unwrap())).unwrap()
        };
        // A range inside the index: no head or tail gap.
        let v = render(r#"{"fromBlock":70000,"toBlock":100000}"#, Some(200_000));
        assert!(v["headGap"].is_null() && v["tailGap"].is_null(), "{v}");
        // Reaching above it: the head gap stops at toBlock.
        let v = render(r#"{"toBlock":150000}"#, Some(200_000));
        assert_eq!(v["headGap"]["toBlock"], 150_000);
        // Below it: the tail gap starts at fromBlock.
        let v = render(r#"{"fromBlock":10000}"#, Some(200_000));
        assert_eq!((v["tailGap"]["fromBlock"].as_u64(), v["tailGap"]["toBlock"].as_u64()), (Some(10_000), Some(63_999)));
        // Wholly below the index: the tail gap ends at toBlock, and no head gap.
        let v = render(r#"{"fromBlock":10,"toBlock":100}"#, Some(200_000));
        assert_eq!(v["tailGap"]["toBlock"], 100);
        assert!(v["headGap"].is_null(), "{v}");
        // Wholly above it: the head gap starts at fromBlock, and no tail gap.
        let v = render(r#"{"fromBlock":150000}"#, Some(200_000));
        assert_eq!(v["headGap"]["fromBlock"], 150_000);
        assert!(v["tailGap"].is_null(), "{v}");
        // Above the head: nothing to name.
        assert!(render(r#"{"fromBlock":300000}"#, Some(200_000))["headGap"].is_null());
        assert_eq!(v["roles"].as_array().unwrap().len(), 8);
    }

    #[test]
    fn cursors_round_trip() {
        assert_eq!(
            parse_cursor("9:1000:5"),
            Some(Cursor { head_update: 9, before: (1000, 5) })
        );
        for bad in ["", "1", "1:2", "a:1:1", "1:b:1", "1:2:c", "1:2:3:4", "+5:+1:1", ":1:1", "1:2:"] {
            assert_eq!(parse_cursor(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_read_without_an_importer_or_bad_arguments_is_refused_permanently() {
        let code = |json: String| serde_json::from_str::<serde_json::Value>(&json).unwrap()["code"].clone();
        // Without an importer (or without the reader in this build): -32602, never [].
        let none = refusal(&Config::default(), 1).expect("refused");
        assert!(none.contains("importer") || none.contains("Swarm reader") || none.contains("iOS"), "{none}");
        // The arguments are checked once the reader may run; with the default settings the
        // refusal comes first, so check the shapes through parse_cursor/limit rules here.
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        assert_eq!(code(history_json(&rt, 1, None, Trust::default(), "0x00", "{}")), serde_json::json!(eljson::INVALID_PARAMS));
        assert_eq!(parse_address(&format!("0x{}", "+f".repeat(20))), None, "a '+' is no hex digit");
    }

    /// The last chain going idle stops the node at once, and the next read starts a new one.
    /// A dev network with one unreachable bootnode (TEST-NET-1): the node runs, dials nowhere
    /// that answers, and opens no listener.
    #[cfg(feature = "swarm")]
    #[test]
    fn the_node_stops_when_no_chain_runs() {
        let dev = Network::Dev { network_id: 4020, bootnodes: vec!["/ip4/192.0.2.1/tcp/1634".into()] };
        let first = reader::start_for_test(&dev);
        assert!(first.is_running() && reader::running());
        chains_idle();
        assert!(!reader::running(), "the node is still held after the chains went idle");
        let stopped = std::time::Instant::now();
        while first.is_running() && stopped.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!first.is_running(), "the node still runs after the chains went idle");
        let second = reader::start_for_test(&dev);
        assert!(second.is_running() && !std::sync::Arc::ptr_eq(&first, &second));
        // A node for another network replaces it, and stops it at once, also while a read
        // (here: `second`) still holds it.
        let other = Network::Dev { network_id: 4321, bootnodes: vec![] };
        assert_ne!(dev, other);
        let third = reader::start_for_test(&other);
        assert!(third.is_running() && reader::running());
        let replaced = std::time::Instant::now();
        while second.is_running() && replaced.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!second.is_running(), "the replaced node still runs");
        chains_idle();
    }

    /// Live, against a local Swarm network holding an index: `MYOTIS_ADDR1_DEV="<network id>
    /// <bootnode multiaddr> <importer> <address with at least ten entries>"`. Nothing of the
    /// setup is in the test: the same code reads any index.
    #[cfg(feature = "swarm")]
    #[test]
    #[ignore]
    fn a_live_page_through_the_embedded_node() {
        let env = std::env::var("MYOTIS_ADDR1_DEV").expect("MYOTIS_ADDR1_DEV");
        let f: Vec<&str> = env.split_whitespace().collect();
        let cfg = format!(r#"{{"importer":"{}","swarm":{{"network":"dev","networkId":{},"bootnodes":["{}"]}}}}"#, f[2], f[0], f[1]);
        assert_eq!(set_config_json(&cfg), "{}");
        let weth = f[3];
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let first: serde_json::Value = serde_json::from_str(&history_json(&rt, 1, None, Trust::default(), weth, r#"{"limit":5}"#)).unwrap();
        assert!(first["error"].is_null(), "{first}");
        assert_eq!(first["entries"].as_array().unwrap().len(), 5, "{first}");
        let next = first["next"].as_str().unwrap().to_string();
        let second: serde_json::Value = serde_json::from_str(&history_json(&rt, 1, None, Trust::default(), weth, &format!(r#"{{"limit":5,"cursor":"{next}"}}"#))).unwrap();
        let (a, b) = (&first["entries"][4], &second["entries"][0]);
        assert!((a["block"].as_u64(), a["slot"].as_u64()) > (b["block"].as_u64(), b["slot"].as_u64()));
        println!("{first}\n{second}");
    }

    #[test]
    fn a_page_renders_its_range_gaps_and_cursor() {
        use myotis_addr1::client::{Gap, Page};
        use myotis_addr1::records::{role, Entry};
        let read = Read {
            head_update: 73,
            page: Page {
                entries: vec![Entry { block: 127_999, slot: 477, roles: role::TO | role::EMITTER }],
                next: Some((127_999, 477)),
                from_block: 64_000,
                to_block: 127_999,
                gaps: vec![Gap { from_block: 10, to_block: 20 }],
            },
        };
        let v: serde_json::Value = serde_json::from_str(&page_json(&read, [0xef; 20], Some(128_100), (1, [0x42; 20]), Trust::default(), &parse_options("").unwrap())).unwrap();
        assert_eq!(v["headUpdate"], 73);
        assert_eq!(v["coveredFrom"], 64_000);
        assert_eq!(v["headGap"]["fromBlock"], 128_000);
        assert_eq!(v["headGap"]["toBlock"], 128_100);
        assert_eq!(v["gaps"][0]["toBlock"], 20);
        assert_eq!(v["entries"][0]["roles"], serde_json::json!(["to", "emitter"]));
        assert_eq!(v["entries"][0]["state"], "unverified");
        assert_eq!(v["next"], "73:127999:477");
        // An index that starts late names the blocks below it.
        assert_eq!(v["tailGap"]["toBlock"], 63_999);
        // At the head: no head gap.
        let v: serde_json::Value = serde_json::from_str(&page_json(&read, [0xef; 20], Some(127_999), (1, [0x42; 20]), Trust::default(), &parse_options("").unwrap())).unwrap();
        assert!(v["headGap"].is_null());
        // No verified head yet: an open head gap, never "none".
        let v: serde_json::Value = serde_json::from_str(&page_json(&read, [0xef; 20], None, (1, [0x42; 20]), Trust::default(), &parse_options("").unwrap())).unwrap();
        assert_eq!(v["headGap"]["fromBlock"], 128_000);
        assert!(v["headGap"]["toBlock"].is_null());
    }
}
