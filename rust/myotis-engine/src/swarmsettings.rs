//! Which datasets the engine reads from Swarm before the peers
//! (`docs/ideas/swarm-client-part7.md`): the host's setting, engine-wide, through
//! `set_swarm_settings_json`. All on until a host sets them, in a build with the Swarm
//! reader ([`Settings::INITIAL`]).
//!
//! ```json
//! {"state": true, "lightClient": true, "blocks": true, "transactions": true,
//!  "latestMaxAgeSeconds": 60}
//! ```
//!
//! `latestMaxAgeSeconds`: how old the newest block on Swarm may be that `latest` is
//! served at, 0 to 60 (60 when left out; 0: the peers alone answer the latest data; a
//! longer limit is refused, as the rule says). Each other key is optional and `false`
//! when left out; the settings are applied whole, so a
//! key left out turns its dataset off. Anything else (an unknown key, a value that is
//! not a boolean, a key given twice, a dataset turned on in a build without the Swarm
//! reader) refuses the whole settings with the permanent `-32602`, and what was set
//! before stays. A dataset turned off is not read from the next read on, and with every
//! dataset off the Swarm node is no longer wanted at once. A dataset turned on is read
//! once the node runs, which the keeper of a running mainnet chain starts within its 30
//! seconds (`swarmstate`).
//!
//! The datasets exist for Ethereum mainnet only; on another chain a dataset that is on
//! reads nothing from Swarm, and its reads go to the peers as without the setting. The
//! address history (`addr1`) has its own settings, since it needs an importer key.

use crate::eljson;
use std::sync::Mutex;

/// The datasets read from Swarm first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Accounts, storage and code (state1).
    pub state: bool,
    /// Light-client updates, finality updates and the newest head (lc1, head).
    pub light_client: bool,
    /// Block bodies and receipts (blocks1, head).
    pub blocks: bool,
    /// Where a transaction was mined (tx1).
    pub transactions: bool,
    /// How old, by its timestamp, the newest block on Swarm may be that `latest` is
    /// served at: [`MAX_LATEST_AGE_SECS`] at most, 0 for never (the peers alone answer
    /// the latest data).
    pub latest_max_age_secs: u64,
}

/// The rule's limit (`.claude/agent/data-sources.md`, *Stale*): a host may set a shorter
/// one, never a longer.
pub const MAX_LATEST_AGE_SECS: u64 = 60;

/// Every dataset off: what settings that name none say.
impl Default for Settings {
    fn default() -> Self {
        Self::all(false)
    }
}

impl Settings {
    /// Every dataset on or off, with the rule's limit.
    const fn all(on: bool) -> Self {
        Settings { state: on, light_client: on, blocks: on, transactions: on, latest_max_age_secs: MAX_LATEST_AGE_SECS }
    }

    /// The settings before a host sets any: Swarm first wherever this build can read
    /// from it (the owner's decision for v0.1.28, `docs/ideas/swarm-client-part9.md`).
    pub const INITIAL: Settings = Settings::all(reader_linked());

    /// Whether any dataset is on: the Swarm node is wanted.
    pub fn any(&self) -> bool {
        self.state || self.light_client || self.blocks || self.transactions
    }
}

/// Off in this crate's own tests: one that starts a mainnet chain must not start a
/// Swarm node on the real network beside it.
static SETTINGS: Mutex<Settings> = Mutex::new(if cfg!(test) { Settings::all(false) } else { Settings::INITIAL });

/// Runs `apply` on the settings in force while no change can come between: for the
/// readers that keep a switch of their own.
#[cfg(feature = "swarm")]
pub fn with(apply: impl FnOnce(Settings)) {
    if let Ok(current) = SETTINGS.lock() {
        apply(*current);
    }
}

/// The settings in force.
#[cfg_attr(not(any(feature = "swarm", test)), allow(dead_code))]
pub fn get() -> Settings {
    SETTINGS.lock().map(|s| *s).unwrap_or_default()
}

/// The status's `swarm` value for a chain of network `network` (the engine's canonical
/// name): `null` where nothing can be read from Swarm on that chain by this build (no
/// reader linked, or a chain without datasets), else which datasets are on and how the
/// node is:
///
/// ```json
/// {"state": true, "lightClient": true, "blocks": true, "transactions": false,
///  "node": "ready", "peers": 24,
///  "catalog": {"feed": "0x…", "update": 12, "readAt": 1798550000}}
/// ```
///
/// `node` is the Swarm-mainnet node as the dataset readers see it: `"off"` (every
/// dataset is off, so they want none; or none runs yet, the chain is paused, or it did
/// not start), `"tor"` (Tor routing is on, under which nothing is read from Swarm),
/// `"starting"` (it runs and has too few peers to be asked yet) or `"ready"`. `peers`:
/// its connected peers, 0 unless it is starting or ready. While it is not ready, every
/// read goes to the peers. A node that runs for the address history alone, or for a
/// local Swarm network, is not the readers': `"off"`.
pub fn status(network: &str) -> serde_json::Value {
    if !reader_linked() || network != "mainnet" {
        return serde_json::Value::Null;
    }
    let settings = get();
    let peers = if settings.any() { node_peers() } else { None };
    let node = match peers {
        None if settings.any() && crate::swarmnode::tor_on() => "tor",
        None => "off",
        Some(peers) if peers < READY_PEERS => "starting",
        Some(_) => "ready",
    };
    serde_json::json!({
        "state": settings.state,
        "lightClient": settings.light_client,
        "blocks": settings.blocks,
        "transactions": settings.transactions,
        "node": node,
        "peers": peers.unwrap_or(0),
        "catalog": catalog(),
    })
}

/// The status's `catalog`: which list of datasets the readers go by. `feed` is the
/// owner of the catalog feed it was read from and `update` that update's index, both
/// `null` for the copy shipped with the build; `readAt` is when the feed was last read
/// (unix seconds), `null` if never. The whole value is `null` before a mainnet chain
/// was started. Where the catalog names no dataset for what is asked, a dataset that is
/// on reads nothing from Swarm although the node is ready: a host that shows the row
/// can tell an old catalog by this.
fn catalog() -> serde_json::Value {
    #[cfg(feature = "swarm")]
    {
        match crate::swarmstate::catalog_in_use() {
            Some((feed, at)) => serde_json::json!({
                "feed": feed.as_ref().map(|(owner, _)| owner.clone()),
                "update": feed.map(|(_, index)| index),
                "readAt": at,
            }),
            None => serde_json::Value::Null,
        }
    }
    #[cfg(not(feature = "swarm"))]
    {
        serde_json::Value::Null
    }
}

/// The peers a node needs before the readers ask it (`swarmcatalog`, `swarmstate`,
/// `swarmlc`, `swarmblocks`, `swarmtx`: a node in its first seconds misses records that
/// exist). The one number for all of them and for the status.
pub const READY_PEERS: u32 = 4;

/// The connected peers of the Swarm-mainnet node that runs, if one does: the node the
/// dataset readers read through (a local network holds none of the datasets).
fn node_peers() -> Option<u32> {
    #[cfg(feature = "swarm")]
    {
        match crate::swarmnode::current() {
            // A node whose task has ended is not one that can be asked.
            Some((crate::swarmnode::Network::Mainnet, node)) if node.is_running() => Some(node.connected_peers()),
            _ => None,
        }
    }
    #[cfg(not(feature = "swarm"))]
    {
        None
    }
}

/// Whether this build reads from Swarm: the readers are linked, and it is not an iOS
/// build (the reader ships on desktop and Android, whatever features an iOS build has).
pub(crate) const fn reader_linked() -> bool {
    cfg!(feature = "swarm") && !cfg!(target_os = "ios")
}

/// An object whose keys are all distinct, in the order given.
struct Members(Vec<(String, serde_json::Value)>);

impl<'de> serde::Deserialize<'de> for Members {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Members;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members: Vec<(String, serde_json::Value)> = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, serde_json::Value>()? {
                    if members.iter().any(|(k, _)| *k == key) {
                        return Err(serde::de::Error::custom(format!("\"{key}\" is given twice")));
                    }
                    members.push((key, value));
                }
                Ok(Members(members))
            }
        }
        d.deserialize_map(Visitor)
    }
}

/// The settings `json` names, or why it is refused.
pub fn parse(json: &str) -> Result<Settings, String> {
    let Members(members) = serde_json::from_str(json).map_err(|e| format!("the Swarm settings are not an object: {e}"))?;
    let mut settings = Settings::default();
    for (key, value) in members {
        let flag = || value.as_bool().ok_or_else(|| format!("the Swarm setting \"{key}\" is not true or false"));
        match key.as_str() {
            "state" => settings.state = flag()?,
            "lightClient" => settings.light_client = flag()?,
            "blocks" => settings.blocks = flag()?,
            "transactions" => settings.transactions = flag()?,
            // A longer limit than the rule's is refused, not shortened.
            "latestMaxAgeSeconds" => {
                settings.latest_max_age_secs = value.as_u64().filter(|secs| *secs <= MAX_LATEST_AGE_SECS).ok_or_else(|| {
                    format!("the Swarm setting \"latestMaxAgeSeconds\" is not a whole number from 0 to {MAX_LATEST_AGE_SECS}")
                })?;
            }
            other => return Err(format!("unknown Swarm setting \"{other}\" (state, lightClient, blocks, transactions, latestMaxAgeSeconds)")),
        }
    }
    if settings.any() && !reader_linked() {
        return Err("this build does not read from Swarm (the Swarm reader is not linked)".to_string());
    }
    Ok(settings)
}

/// `set_swarm_settings_json`: apply the settings, or refuse them whole with the
/// permanent `{"error","code":-32602}`. `{}` on success.
pub fn set_json(json: &str) -> String {
    match parse(json) {
        Ok(settings) => {
            let Ok(mut current) = SETTINGS.lock() else {
                return eljson::error_json("Swarm settings lock poisoned");
            };
            if *current != settings {
                tracing::info!(?settings, "Swarm settings changed");
            }
            *current = settings;
            // Under the lock, so that of two changes the later one's switches stand.
            #[cfg(feature = "swarm")]
            crate::swarmstate::settings_changed(settings);
            "{}".to_string()
        }
        Err(why) => eljson::invalid_params_json(&why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stores `settings` as [`set_json`] does, without what follows from a change for
    /// the engine's one Swarm node: other tests of this binary start and stop it.
    fn store(settings: Settings) {
        *SETTINGS.lock().unwrap() = settings;
    }

    #[test]
    fn settings_are_applied_whole_or_refused() {
        let all = Settings { state: true, light_client: true, blocks: true, transactions: true, ..Settings::default() };
        assert_eq!(parse("{}"), Ok(Settings::default()));
        assert_eq!(parse(r#"{"state": false, "blocks": false}"#), Ok(Settings::default()));
        if reader_linked() {
            assert_eq!(parse(r#"{"state": true, "lightClient": true, "blocks": true, "transactions": true}"#), Ok(all));
            assert_eq!(parse(r#"{"blocks": true}"#), Ok(Settings { blocks: true, ..Settings::default() }), "a key left out is off");
        } else {
            assert!(parse(r#"{"blocks": true}"#).unwrap_err().contains("not linked"));
        }
        // The limit: 60 unless set, 0 to 60, a longer one refused and not shortened.
        assert_eq!(parse("{}").unwrap().latest_max_age_secs, 60);
        assert_eq!(parse(r#"{"latestMaxAgeSeconds": 0}"#).unwrap().latest_max_age_secs, 0);
        assert_eq!(parse(r#"{"latestMaxAgeSeconds": 24}"#).unwrap().latest_max_age_secs, 24);
        for refused in [r#"{"latestMaxAgeSeconds": 61}"#, r#"{"latestMaxAgeSeconds": -1}"#, r#"{"latestMaxAgeSeconds": 1.5}"#, r#"{"latestMaxAgeSeconds": "60"}"#, r#"{"latestMaxAgeSeconds": true}"#] {
            assert!(parse(refused).is_err(), "{refused}");
        }
        for refused in [r#"{"state": 1}"#, r#"{"State": true}"#, r#"{"addr": false}"#, r#"{"state": false, "state": false}"#, "[]", "true", "", r#"{"state": "on"}"#] {
            assert!(parse(refused).is_err(), "{refused}");
        }
        assert!(!Settings::default().any());
        // Before a host sets anything: all of it where this build can read from Swarm.
        assert_eq!(Settings::INITIAL, if reader_linked() { all } else { Settings::default() });
        assert!(Settings { transactions: true, ..Settings::default() }.any());
        // A refusal is the permanent error and changes nothing.
        let before = get();
        let answer = set_json(r#"{"nope": true}"#);
        assert!(answer.contains("-32602") && answer.contains("nope"), "{answer}");
        assert_eq!(get(), before);
        readers_follow_the_settings();
        // The status: nothing for a chain without datasets or a build without the
        // reader; else the settings and the node (none runs in a test).
        assert!(status("gnosis").is_null() && status("sepolia").is_null());
        if reader_linked() {
            store(Settings { state: true, ..Settings::default() });
            let status = status("mainnet");
            for (key, on) in [("state", true), ("lightClient", false), ("blocks", false), ("transactions", false)] {
                assert_eq!(status[key], on, "{key}");
            }
            // The node is the process's, and other tests start and stop it: whatever
            // it is now, it is one of the three and has a peer count.
            assert!(["off", "tor", "starting", "ready"].contains(&status["node"].as_str().unwrap()));
            assert!(status["peers"].is_u64());
            // With every dataset off the readers want no node, whatever runs.
            store(Settings::default());
            let off = super::status("mainnet");
            assert_eq!((off["node"].as_str(), off["peers"].as_u64()), (Some("off"), Some(0)));
            // The catalog in use: an object once a mainnet chain was started, null before.
            assert!(off["catalog"].is_null() || off["catalog"].is_object());
        } else {
            assert!(status("mainnet").is_null());
        }
    }

    /// Each reader is asked only while its dataset is on, from the call that changed the
    /// settings. In the one test that changes them: they are the process's.
    #[cfg(feature = "swarm")]
    fn readers_follow_the_settings() {
        use crate::swarmfetch::tests::Store;
        use crate::swarmfetch::Fetcher;
        use crate::swarmstate::{Slots, SwarmState};
        use myotis_net::el::blocksource::BlockSource;
        use myotis_net::el::txsource::TxSource;
        use myotis_net::lcsource::LcSource;
        use myotis_swarm_reader::catalog::{Catalogs, Source};
        use std::sync::Arc;
        let source = Source::parse(r#"{"catalog": {"schema": 1, "updated": "2026-12-28T00:00:00Z", "movedTo": null, "datasets": []}}"#).unwrap();
        let state = SwarmState::new(Fetcher::new(Arc::new(Store::default())), Slots::MAINNET, Catalogs::new(source, []));
        let (blocks, tx, lc) = (crate::swarmblocks::SwarmBlocks::new(state.clone()), crate::swarmtx::SwarmTx::new(state.clone()), crate::swarmlc::SwarmLc(state));
        let on = || (blocks.on(), tx.on(), lc.on());
        store(Settings::default());
        assert_eq!(on(), (false, false, false));
        store(parse(r#"{"blocks": true, "lightClient": true}"#).unwrap());
        assert_eq!(on(), (true, false, true));
        store(parse(r#"{"transactions": true}"#).unwrap());
        assert_eq!(on(), (false, true, false), "applied whole: what is left out is off");
        store(Settings::default());
    }

    #[cfg(not(feature = "swarm"))]
    fn readers_follow_the_settings() {}
}
