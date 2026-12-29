//! Which datasets the engine reads from Swarm before the peers
//! (`docs/ideas/swarm-client-part7.md`): the host's setting, engine-wide, through
//! `set_swarm_settings_json`. All off until a host turns one on.
//!
//! ```json
//! {"state": true, "lightClient": true, "blocks": true, "transactions": true}
//! ```
//!
//! Each key is optional and `false` when left out; the settings are applied whole, so a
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Settings {
    /// Accounts, storage and code (state1).
    pub state: bool,
    /// Light-client updates, finality updates and the newest head (lc1, head).
    pub light_client: bool,
    /// Block bodies and receipts (blocks1, head).
    pub blocks: bool,
    /// Where a transaction was mined (tx1).
    pub transactions: bool,
}

impl Settings {
    /// Whether any dataset is on: the Swarm node is wanted.
    pub fn any(&self) -> bool {
        self.state || self.light_client || self.blocks || self.transactions
    }
}

static SETTINGS: Mutex<Settings> = Mutex::new(Settings { state: false, light_client: false, blocks: false, transactions: false });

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

/// Whether this build reads from Swarm: the readers are linked, and it is not an iOS
/// build (the reader ships on desktop and Android, whatever features an iOS build has).
const fn reader_linked() -> bool {
    cfg!(feature = "swarm") && !cfg!(target_os = "ios")
}

/// An object of booleans whose keys are all distinct, in the order given.
struct Flags(Vec<(String, bool)>);

impl<'de> serde::Deserialize<'de> for Flags {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Flags;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object of booleans")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Flags, A::Error> {
                let mut flags: Vec<(String, bool)> = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, bool>()? {
                    if flags.iter().any(|(k, _)| *k == key) {
                        return Err(serde::de::Error::custom(format!("\"{key}\" is given twice")));
                    }
                    flags.push((key, value));
                }
                Ok(Flags(flags))
            }
        }
        d.deserialize_map(Visitor)
    }
}

/// The settings `json` names, or why it is refused.
pub fn parse(json: &str) -> Result<Settings, String> {
    let Flags(flags) = serde_json::from_str(json).map_err(|e| format!("the Swarm settings are not an object of booleans: {e}"))?;
    let mut settings = Settings::default();
    for (key, on) in flags {
        match key.as_str() {
            "state" => settings.state = on,
            "lightClient" => settings.light_client = on,
            "blocks" => settings.blocks = on,
            "transactions" => settings.transactions = on,
            other => return Err(format!("unknown Swarm setting \"{other}\" (state, lightClient, blocks, transactions)")),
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
        let all = Settings { state: true, light_client: true, blocks: true, transactions: true };
        assert_eq!(parse("{}"), Ok(Settings::default()));
        assert_eq!(parse(r#"{"state": false, "blocks": false}"#), Ok(Settings::default()));
        if reader_linked() {
            assert_eq!(parse(r#"{"state": true, "lightClient": true, "blocks": true, "transactions": true}"#), Ok(all));
            assert_eq!(parse(r#"{"blocks": true}"#), Ok(Settings { blocks: true, ..Settings::default() }), "a key left out is off");
        } else {
            assert!(parse(r#"{"blocks": true}"#).unwrap_err().contains("not linked"));
        }
        for refused in [r#"{"state": 1}"#, r#"{"State": true}"#, r#"{"addr": false}"#, r#"{"state": false, "state": false}"#, "[]", "true", "", r#"{"state": "on"}"#] {
            assert!(parse(refused).is_err(), "{refused}");
        }
        assert!(!Settings::default().any());
        assert!(Settings { transactions: true, ..Settings::default() }.any());
        // A refusal is the permanent error and changes nothing.
        let before = get();
        let answer = set_json(r#"{"nope": true}"#);
        assert!(answer.contains("-32602") && answer.contains("nope"), "{answer}");
        assert_eq!(get(), before);
        readers_follow_the_settings();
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
