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
//! before stays. A change takes effect at the next read: the readers look here each
//! time they are asked.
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

/// The settings in force.
pub fn get() -> Settings {
    SETTINGS.lock().map(|s| *s).unwrap_or_default()
}

/// Whether this build links the readers.
const fn reader_linked() -> bool {
    cfg!(feature = "swarm")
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
            drop(current);
            // The state reader keeps its own switch, for a read that is under way.
            #[cfg(feature = "swarm")]
            crate::swarmstate::settings_changed(settings);
            "{}".to_string()
        }
        Err(why) => eljson::invalid_params_json(&why),
    }
}

/// Sets the settings in a test, and gives back what was set.
#[cfg(test)]
pub(crate) fn set_for_test(settings: Settings) -> Settings {
    std::mem::replace(&mut *SETTINGS.lock().unwrap(), settings)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    }
}
