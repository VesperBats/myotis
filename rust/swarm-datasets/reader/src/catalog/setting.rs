//! The catalog setting as text ([`Source::parse`]). A feed's catalog is read leniently, as
//! its publisher may be ahead of this version. A setting is not: a field that would be ignored
//! is a mistake of whoever wrote it.

use crate::alloy_primitives::{Address, hex};
use crate::state1::versions;
use anyhow::{Context, Result, bail, ensure};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use super::choose::{Part, has};
use super::{Coverage, Dataset, Entry, Source, Status, parse, unknown_kinds};

impl Source {
    /// Reads the setting, a JSON object with exactly one of these:
    ///
    /// - `{"feed": "0x…"}`: the feed's owner;
    /// - `{"catalog": {…}}`: a catalog of the form of `catalog.json`;
    /// - `{"off": true}`.
    ///
    /// What could not be applied in full is refused, never left out: a field named twice or
    /// not known, and in a given catalog a `movedTo`, or an entry of a dataset, a status or a
    /// record kind this crate does not know. So is an entry that contradicts itself, as with a
    /// last block against its status, or versions whose own record its kinds lack; and a chain
    /// that has heads and none of them live.
    pub fn parse(setting: &str) -> Result<Self> {
        let Strict(v) =
            serde_json::from_str(setting).context("the catalog setting cannot be read")?;
        let mut fields = v
            .as_object()
            .context("the catalog setting is not an object")?
            .iter();
        let (Some((name, value)), None) = (fields.next(), fields.next()) else {
            bail!("the catalog setting takes exactly one of feed, catalog and off")
        };
        match name.as_str() {
            "feed" => feed(value).map(Self::Feed),
            "catalog" => given(value).map(Self::Fixed).context("the given catalog"),
            "off" if value.as_bool() == Some(true) => Ok(Self::Off),
            "off" => bail!("off: not true"),
            _ => bail!("unknown catalog setting {name:?}"),
        }
    }
}

fn feed(v: &Value) -> Result<Address> {
    v.as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|h| hex::decode(h).ok())
        .map(|b| Address::from_slice(&b))
        .context("feed: not an address")
}

fn given(v: &Value) -> Result<super::Catalog> {
    let c = parse(&serde_json::to_vec(v)?)?;
    only(v, &["schema", "updated", "movedTo", "datasets"])?;
    ensure!(
        c.moved_to.is_none(),
        "it has a movedTo: set that feed instead"
    );
    ensure!(
        c.skipped.is_empty(),
        "entries of an unknown dataset or status: {}",
        c.skipped.join(", ")
    );
    // Nothing was skipped, so these are the entries of `datasets` one for one.
    let list = v["datasets"].as_array().context("datasets: not a list")?;
    for (i, (v, e)) in list.iter().zip(&c.entries).enumerate() {
        entry(v, e).with_context(|| format!("dataset {i} ({})", e.dataset.name()))?;
    }
    // An old head beside the new one is fine; alone it would never be read.
    let heads = |live: bool| {
        let all = c.entries.iter().filter(|e| e.dataset == Dataset::Head);
        all.filter(move |e| !live || e.status == Status::Live)
            .map(|e| e.chain)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let (all, live) = (heads(false), heads(true));
    let without: Vec<_> = all.difference(&live).collect();
    ensure!(
        without.is_empty(),
        "no live head for the chains {without:?}"
    );
    Ok(c)
}

fn entry(v: &Value, e: &Entry) -> Result<()> {
    ensure!(
        e.dataset != Dataset::Control1,
        "no reader here reads control1"
    );
    let mut fields = vec![
        "dataset",
        "chain",
        "owner",
        "status",
        "kinds",
        "paidUntil",
        "rolling",
        "batches",
    ];
    fields.extend(match e.dataset {
        // control1 was refused above.
        Dataset::Blocks1 | Dataset::Tx1 | Dataset::Addr1 | Dataset::Control1 => {
            &["first", "last"][..]
        }
        Dataset::Lc1 => &["firstPeriod"],
        Dataset::State1 => &["base", "last", "versions"],
        Dataset::Head => &[],
    });
    only(v, &fields)?;
    if let Some(versions) = v.get("versions") {
        only(versions, &["accounts", "storage"]).context("versions")?;
    }
    if let Coverage::Blocks { last, .. } | Coverage::State { last, .. } = e.coverage {
        ensure!(
            last.is_none() == (e.status == Status::Live),
            "a live entry has no last block, any other one needs it"
        );
    }
    if let Coverage::State {
        accounts, storage, ..
    } = e.coverage
    {
        use versions::{KIND_CODES_VERSION, KIND_STORAGE_VERSION, KIND_VERSION};
        let any = |kinds: &[u8]| kinds.iter().any(|k| e.kinds.contains(&u64::from(*k)));
        let slots = any(&[KIND_STORAGE_VERSION, KIND_CODES_VERSION]);
        if storage {
            ensure!(accounts, "storage versions without the accounts'");
            ensure!(slots, "storage versions, but no record of one in its kinds");
            // With the storage every code has its record too.
            ensure!(
                has(e, Part::Storage) && has(e, Part::Code),
                "storage versions, but not both storage and code in its kinds"
            );
        }
        // Not the other way round: a kind may be listed before its first record.
        ensure!(
            !accounts || storage || any(&[KIND_VERSION]),
            "account versions, but no record of one in its kinds"
        );
        if let (
            false,
            Coverage::State {
                base,
                last: Some(l),
                ..
            },
        ) = (accounts, &e.coverage)
        {
            ensure!(l == base, "no versions, but a last block after its base");
        }
    }
    let unknown = unknown_kinds(e);
    ensure!(unknown.is_empty(), "unknown record kinds {unknown:?}");
    Ok(())
}

/// Refuses a field of the object `v` that is not one of `known`.
fn only(v: &Value, known: &[&str]) -> Result<()> {
    let fields = v.as_object().context("not an object")?;
    for name in fields.keys() {
        ensure!(known.contains(&name.as_str()), "unknown field {name:?}");
    }
    Ok(())
}

/// A JSON value in which no object names a field twice (`Value` keeps the last one).
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Self)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = vec![];
        while let Some(Strict(v)) = a.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some((k, Strict(v))) = a.next_entry::<String, Strict>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom(format_args!("field {k:?} twice")));
            }
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}
