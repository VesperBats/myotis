use super::*;
use crate::alloy_primitives::{B256, keccak256};
use crate::file::file_reference;
use anyhow::Result;
use ethswarm_format::{feed, manifest};
use serde_json::{Value, json};
use std::collections::HashMap;

const A: Address = Address::repeat_byte(0xa);
const B: Address = Address::repeat_byte(0xb);
const T: u64 = 1_798_000_000;

fn hex_of(a: Address) -> String {
    format!("{a:#x}")
}

/// `catalog.json` with these entries, made at `updated`.
fn file(updated: u64, moved: Value, entries: Value) -> Vec<u8> {
    let updated = ethswarm_format::catalog::format_time(updated);
    let v = json!({"schema": 1, "updated": updated, "movedTo": moved, "datasets": entries});
    serde_json::to_vec(&v).unwrap()
}

/// A manifest node: its entry, and forks of (prefix, reference).
fn node(entry: Option<B256>, forks: &[(&[u8], B256)]) -> Vec<u8> {
    let mut d = vec![0; 32];
    d.extend(&keccak256(manifest::VERSION_02)[..31]);
    d.push(32);
    d.extend(entry.unwrap_or_default());
    let mut bitmap = [0u8; 32];
    for (p, _) in forks {
        bitmap[p[0] as usize / 8] |= 1 << (p[0] % 8);
    }
    d.extend(bitmap);
    for (p, r) in forks {
        d.extend([2, p.len() as u8]);
        let mut prefix = p.to_vec();
        prefix.resize(manifest::PREFIX_MAX, 0);
        d.extend(prefix);
        d.extend(r);
    }
    d
}

/// What a node serves: updates by owner and identifier, files by reference.
#[derive(Default)]
struct Swarm {
    updates: HashMap<(Address, B256), Vec<u8>>,
    files: HashMap<B256, Vec<u8>>,
    reads: usize,
}

impl Swarm {
    fn add(&mut self, data: Vec<u8>) -> B256 {
        let r = file_reference(&data);
        self.files.insert(r, data);
        r
    }

    fn put(&mut self, owner: Address, index: u64, payload: Vec<u8>) {
        let id = feed::identifier(&keccak256(TOPIC), index);
        self.updates.insert((owner, id), payload);
    }

    /// Update `index` of `owner`'s feed, whose timestamp is `time`, naming `file`.
    fn publish(&mut self, owner: Address, index: u64, time: u64, file: Vec<u8>) {
        let f = self.add(file);
        let leaf = self.add(node(Some(f), &[]));
        // The path in two steps, as two files with a common prefix would have it.
        let mid = self.add(node(None, &[(b"log.json", leaf)]));
        let root = self.add(node(None, &[(b"/", leaf), (b"cata", mid)]));
        self.put(owner, index, feed::encode_update(time, &root));
    }

    fn run(&mut self, mut r: FeedRead) -> Result<Answer> {
        self.drive(&mut r)
    }

    fn drive(&mut self, r: &mut FeedRead) -> Result<Answer> {
        loop {
            self.reads += 1;
            let found = match r.next()? {
                Need::Done(a) => {
                    self.reads -= 1;
                    return Ok(a);
                }
                Need::Update(id) => self.updates.get(&(r.owner(), id)),
                Need::File(f) => self.files.get(&f),
            };
            match found {
                Some(d) => r.feed(d)?,
                None => r.missing()?,
            }
        }
    }

    /// Brings `c` up to date.
    fn update(&mut self, c: &mut Catalogs, now: u64) {
        let mut next = c.start(now);
        while let Some(mut r) = next {
            let _ = self.drive(&mut r);
            next = c.finish(r, now);
        }
    }
}

fn index_of(c: &Catalogs) -> Option<(Address, u64)> {
    c.current().and_then(|c| c.feed)
}

#[test]
fn the_newest_update_is_found_and_read() {
    for n in [1u64, 2, 3, 4, 5, 8, 9, 31] {
        let mut s = Swarm::default();
        for i in 0..n {
            s.publish(A, i, T + i, file(T + i, Value::Null, json!([])));
        }
        for known in (0..n).map(Some).chain([None]) {
            match s.run(FeedRead::new(A, known)).unwrap() {
                Answer::New(k) => {
                    assert_eq!((k.index, k.catalog().updated), (n - 1, T + n - 1));
                    assert_ne!(known, Some(n - 1));
                }
                a => assert_eq!((a, known), (Answer::Unchanged, Some(n - 1))),
            }
        }
        // Another owner's feed, and an index that is not there.
        assert_eq!(s.run(FeedRead::new(B, None)).unwrap(), Answer::Absent);
        assert_eq!(s.run(FeedRead::new(A, Some(n))).unwrap(), Answer::Absent);
    }
}

#[test]
fn nothing_new_costs_two_reads() {
    let mut s = Swarm::default();
    for i in 0..9 {
        s.publish(A, i, T, file(T, Value::Null, json!([])));
    }
    assert_eq!(s.run(FeedRead::new(A, Some(8))).unwrap(), Answer::Unchanged);
    assert_eq!(s.reads, 2);
}

/// Whoever holds the key may sign every number: the read ends all the same.
#[test]
fn a_feed_without_an_end_ends_the_probe() {
    let mut r = FeedRead::new(A, None);
    let payload = feed::encode_update(T, &B256::ZERO);
    let mut reads = 0;
    while let Need::Update(_) = r.next().unwrap() {
        r.feed(&payload).unwrap();
        reads += 1;
    }
    assert!(reads <= 66, "{reads}");
    assert_eq!(r.next().unwrap(), Need::File(B256::ZERO));
}

#[test]
fn a_wrong_file_may_be_fetched_again_and_a_wrong_update_not() {
    let mut s = Swarm::default();
    s.publish(A, 0, T, file(T, Value::Null, json!([])));
    let id = |i| feed::identifier(&keccak256(TOPIC), i);
    let mut r = FeedRead::new(A, None);
    assert_eq!(r.next().unwrap(), Need::Update(id(0)));
    r.feed(&s.updates[&(A, id(0))]).unwrap();
    assert_eq!(r.next().unwrap(), Need::Update(id(1)));
    r.missing().unwrap();
    // The manifest's root: other bytes, too many, or not there; then the right ones.
    let Need::File(root) = r.next().unwrap() else {
        panic!("a file")
    };
    assert!(r.feed(b"other").is_err());
    assert!(r.feed(&vec![0; MAX_FILE as usize + 1]).is_err());
    assert!(r.missing().is_err());
    assert_eq!(r.next().unwrap(), Need::File(root));
    assert!(matches!(s.run(r).unwrap(), Answer::New(_)));

    // Updates that are none: another length, another time than the file's, no such file, no
    // catalog in it.
    let short = |s: &mut Swarm| s.put(A, 0, vec![0; 39]);
    let time = |s: &mut Swarm| s.publish(A, 0, T + 1, file(T, Value::Null, json!([])));
    let path = |s: &mut Swarm| {
        let root = s.add(node(None, &[(b"index.html", B256::ZERO)]));
        s.put(A, 0, feed::encode_update(T, &root));
    };
    let junk = |s: &mut Swarm| s.publish(A, 0, T, b"{}".to_vec());
    let bad: [&dyn Fn(&mut Swarm); 4] = [&short, &time, &path, &junk];
    for (i, make) in bad.iter().enumerate() {
        let mut s = Swarm::default();
        make(&mut s);
        assert!(s.run(FeedRead::new(A, None)).is_err(), "{i}");
    }
    let mut s = Swarm::default();
    short(&mut s);
    let mut r = FeedRead::new(A, None);
    r.feed(&s.updates[&(A, id(0))]).unwrap();
    assert!(r.missing().is_err());
    assert!(r.next().is_err() && r.missing().is_err() && r.feed(b"").is_err());
}

#[test]
fn the_shipped_catalog_covers_every_dataset_read_here() {
    let c = Catalogs::new(Source::default(), []);
    let now = c.current().unwrap();
    assert_eq!((now.feed, now.at), (Some((DEFAULT_FEED, 0)), None));
    assert!(now.catalog.skipped.is_empty() && now.catalog.moved_to.is_none());
    let v = View::new(now.catalog, 1, now.catalog.updated);
    for d in Dataset::ALL {
        if d == Dataset::Control1 {
            continue; // nothing here reads it
        }
        assert!(!v.entries(d).is_empty() && !v.unread(d), "{}", d.name());
    }
    for n in [23_951_454, 26_570_379, 26_570_380, 30_000_000] {
        assert!(v.block(n).is_some(), "{n}");
    }
    assert!(v.newest_state(Part::Storage).is_some());
    assert!(v.head().is_some() && v.light_client(1_943).is_some());
    assert!(c.due(T, false), "never read");
}

#[test]
fn a_catalog_is_kept_and_never_replaced_by_an_older_one() {
    let (mut s, mut c) = (Swarm::default(), Catalogs::new(Source::Feed(A), []));
    assert_eq!(c.current(), None);
    s.update(&mut c, T);
    assert_eq!(c.current(), None, "the feed has not started");
    for i in 0..3 {
        s.publish(A, i, T + i, file(T + i, Value::Null, json!([])));
    }
    s.update(&mut c, T + 10);
    assert_eq!(index_of(&c), Some((A, 2)));
    // A node that has an older update only.
    let mut old = Swarm::default();
    old.publish(A, 0, T, file(T, Value::Null, json!([])));
    old.update(&mut c, T + 20);
    let now = c.current().unwrap();
    assert_eq!((now.feed, now.at), (Some((A, 2)), Some(T + 10)));
    // A newest one that cannot be read.
    s.put(A, 3, vec![1]);
    s.update(&mut c, T + 30);
    assert_eq!(index_of(&c), Some((A, 2)));
    // What is saved is there again, and the shipped copy does not go before a newer one.
    let saved: Vec<_> = c.kept().map(|(o, k)| (*o, k.clone())).collect();
    let k = &saved.iter().find(|(o, _)| *o == A).unwrap().1;
    let again = Kept::new(k.index, k.file().to_vec(), k.at).unwrap();
    assert_eq!(&again, k);
    assert_eq!(
        index_of(&Catalogs::new(Source::Feed(A), saved)),
        index_of(&c)
    );
    let newer = Kept::new(4, file(T, Value::Null, json!([])), Some(T)).unwrap();
    let c = Catalogs::new(Source::default(), [(DEFAULT_FEED, newer)]);
    assert_eq!(index_of(&c), Some((DEFAULT_FEED, 4)));
    assert!(Kept::new(0, b"{}".to_vec(), None).is_err());
}

#[test]
fn a_feed_that_moved_is_followed_one_step() {
    let to = |o: Address, topic: &str| json!({"owner": hex_of(o), "topic": topic});
    let mut s = Swarm::default();
    s.publish(A, 0, T, file(T, to(B, TOPIC), json!([])));
    let mut c = Catalogs::new(Source::Feed(A), []);
    // The new feed is not there yet: the old one's catalog stands.
    s.update(&mut c, T);
    assert_eq!(index_of(&c), Some((A, 0)));
    s.publish(B, 0, T + 1, file(T + 1, to(DEFAULT_FEED, TOPIC), json!([])));
    s.update(&mut c, T + 1);
    assert_eq!(index_of(&c), Some((B, 0)));
    // The old feed is gone: what is kept of it still says where it moved.
    s.publish(B, 1, T + 2, file(T + 2, Value::Null, json!([])));
    s.updates.retain(|(o, _), _| *o == B);
    s.update(&mut c, T + 2);
    assert_eq!(index_of(&c), Some((B, 1)));
    // Neither a format this crate does not know, nor itself.
    for m in [to(B, "eth2swarm-catalog/2"), to(A, TOPIC)] {
        let mut s = Swarm::default();
        s.publish(A, 0, T, file(T, m, json!([])));
        s.publish(B, 0, T, file(T, Value::Null, json!([])));
        let mut c = Catalogs::new(Source::Feed(A), []);
        s.update(&mut c, T);
        assert_eq!(index_of(&c), Some((A, 0)));
        assert_eq!(c.kept().count(), 2, "A's and the shipped one");
    }
}

#[test]
fn a_feed_moved_to_and_not_read_yet_is_tried_hourly() {
    let to = |o| json!({"owner": hex_of(o), "topic": TOPIC});
    let mut s = Swarm::default();
    s.publish(A, 0, T, file(T, to(B), json!([])));
    let mut c = Catalogs::new(Source::Feed(A), []);
    s.update(&mut c, T);
    assert!(!c.due(T + HOURLY - 1, false) && c.due(T + HOURLY, false));
    let saved: Vec<_> = c.kept().map(|(o, k)| (*o, k.clone())).collect();
    let again = Catalogs::new(Source::Feed(A), saved);
    assert!(!again.due(T + 60, false) && again.due(T + HOURLY, false));
    s.publish(B, 0, T, file(T, Value::Null, json!([])));
    s.update(&mut c, T + HOURLY);
    assert_eq!(index_of(&c), Some((B, 0)));
    assert!(!c.due(T + 2 * HOURLY, false) && c.due(T + HOURLY + DAILY, false));
}

/// A feed that names another one to move to in every update does not fill the store.
#[test]
fn the_feeds_kept_are_bounded() {
    let feed = |i: u64| Address::repeat_byte(0x20 + i as u8);
    let to = |o| json!({"owner": hex_of(o), "topic": TOPIC});
    let (mut s, mut c) = (Swarm::default(), Catalogs::new(Source::Feed(A), []));
    for i in 0..20 {
        s.publish(A, i, T + i, file(T + i, to(feed(i)), json!([])));
        s.publish(feed(i), 0, T, file(T, Value::Null, json!([])));
        s.update(&mut c, T + i);
        assert_eq!(index_of(&c), Some((feed(i), 0)));
    }
    let has = |c: &Catalogs, o| c.kept().any(|(k, _)| *k == o);
    // The default, A, the newest move, and the last ones before it.
    assert_eq!(c.kept().count(), 3 + OTHERS);
    assert!(has(&c, DEFAULT_FEED) && has(&c, A) && has(&c, feed(19)));
    assert!(has(&c, feed(11)) && !has(&c, feed(10)));
    let many = (0..20).map(|i| {
        let k = Kept::new(0, file(T, Value::Null, json!([])), Some(T + i)).unwrap();
        (feed(i), k)
    });
    let c = Catalogs::new(Source::Feed(feed(0)), many);
    assert_eq!(c.kept().count(), 2 + OTHERS);
    assert!(has(&c, feed(0)) && has(&c, feed(12)) && !has(&c, feed(11)));
}

#[test]
fn a_feed_is_read_daily_and_at_most_hourly() {
    let mut s = Swarm::default();
    s.publish(A, 0, T, file(T, Value::Null, json!([])));
    let mut c = Catalogs::new(Source::Feed(A), []);
    assert!(c.due(T, false));
    s.update(&mut c, T);
    assert!(!c.due(T + HOURLY - 1, true));
    assert!(c.due(T + HOURLY, true) && !c.due(T + HOURLY, false));
    assert!(!c.due(T + DAILY - 1, false) && c.due(T + DAILY, false));
    // A failed try counts too, for an hour.
    Swarm::default().update(&mut c, T + DAILY);
    assert!(!c.due(T + DAILY + HOURLY - 1, true) && c.due(T + DAILY + HOURLY, false));
    // After a start from the saved catalog.
    let saved: Vec<_> = c.kept().map(|(o, k)| (*o, k.clone())).collect();
    let c2 = Catalogs::new(Source::Feed(A), saved);
    assert!(!c2.due(T + 60, true) && !c2.due(T + DAILY - 1, false) && c2.due(T + DAILY, false));
    // A clock that was ahead holds nothing back.
    assert!(c2.due(T - 1, false));
}

#[test]
fn a_setting_replaces_the_default() {
    let mut s = Swarm::default();
    s.publish(A, 0, T, file(T, Value::Null, json!([])));
    let mut c = Catalogs::new(Source::default(), []);
    c.set_source(Source::Off);
    assert!(c.current().is_none() && c.start(T).is_none() && !c.due(T, true));
    c.set_source(Source::Feed(A));
    assert!(c.current().is_none(), "not the default's instead");
    s.update(&mut c, T);
    assert_eq!(index_of(&c), Some((A, 0)));
    let entry = json!([{"dataset": "head", "chain": 1, "owner": hex_of(B), "status": "live",
        "kinds": [18]}]);
    let given = parse(&file(T, Value::Null, entry)).unwrap();
    c.set_source(Source::Fixed(given.clone()));
    let now = c.current().unwrap();
    assert_eq!((now.catalog, now.feed, now.at), (&given, None, None));
    assert!(c.start(T).is_none() && !c.due(T + DAILY, true));
    // An answer that comes after the setting changed is kept, and not used.
    c.set_source(Source::Off);
    for i in 1..8 {
        s.publish(A, i, T, file(T, Value::Null, json!([])));
    }
    let mut r = FeedRead::new(A, None);
    s.drive(&mut r).unwrap();
    assert!(c.finish(r, T).is_none());
    assert!(c.current().is_none());
    c.set_source(Source::Feed(A));
    assert_eq!(index_of(&c), Some((A, 7)));
    assert!(c.due(T + DAILY, false));
}

#[test]
fn a_setting_is_applied_in_full_or_refused() {
    let head = json!({"dataset": "head", "chain": 1, "owner": hex_of(B), "status": "live",
        "kinds": [18]});
    let with = |change: &dyn Fn(&mut Value)| {
        let f = file(T, Value::Null, json!([head]));
        let mut c: Value = serde_json::from_slice(&f).unwrap();
        change(&mut c);
        json!({"catalog": c}).to_string()
    };
    let range = |more: Value| {
        let mut e = entry("blocks1", 1, "live", json!({"first": 100}));
        for (k, x) in more.as_object().unwrap() {
            e[k] = x.clone();
        }
        e
    };
    let state = |more: Value| {
        let mut v = json!({"accounts": true, "storage": true});
        for (k, x) in more.as_object().unwrap() {
            v[k] = x.clone();
        }
        entry("state1", 1, "live", json!({"base": 5, "versions": v}))
    };
    let kinds = |storage: bool, kinds: &[u64]| {
        let mut e = state(json!({"storage": storage}));
        e["kinds"] = json!(kinds);
        e
    };
    assert_eq!(Source::parse(r#"{"off": true}"#).unwrap(), Source::Off);
    let feed = json!({"feed": hex_of(A)}).to_string();
    assert_eq!(Source::parse(&feed).unwrap(), Source::Feed(A));
    let Source::Fixed(c) = Source::parse(&with(&|_| {})).unwrap() else {
        panic!("a given catalog")
    };
    assert_eq!((c.entries.len(), c.entries[0].owner), (1, B));
    // Every dataset's own fields are taken, as the shipped catalog has them, and null ones.
    let shipped: Value = serde_json::from_slice(DEFAULT_FILE).unwrap();
    let Source::Fixed(c) = Source::parse(&json!({"catalog": shipped}).to_string()).unwrap() else {
        panic!("a given catalog")
    };
    assert_eq!(c, parse(DEFAULT_FILE).unwrap());
    assert!(Source::parse(&with(&|c| c["datasets"][0] = range(json!({"last": null})))).is_ok());
    assert!(Source::parse(&with(&|c| c["datasets"][0] = state(json!({})))).is_ok());
    // A head that is being replaced, the accounts alone, a base without versions.
    let ok = [
        with(&|c| {
            let mut old = c["datasets"][0].clone();
            old["status"] = json!("retiring");
            c["datasets"].as_array_mut().unwrap().push(old);
        }),
        with(&|c| c["datasets"][0] = kinds(false, &[21, 25, 35])),
        with(&|c| c["datasets"][0] = kinds(true, &[21, 25, 38, 42, 48, 49])),
        // A base that is not extended ends where it is.
        with(&|c| {
            c["datasets"][0] = kinds(false, &[21, 25]);
            c["datasets"][0]["versions"]["accounts"] = json!(false);
            c["datasets"][0]["status"] = json!("ended");
            c["datasets"][0]["last"] = json!(5);
        }),
        // A kind listed before its first record.
        with(&|c| c["datasets"][0] = kinds(false, &[21, 25, 35, 38, 42, 43])),
        with(&|c| {
            c["datasets"][0] = kinds(false, &[21, 25, 38, 42]);
            c["datasets"][0]["versions"]["accounts"] = json!(false);
        }),
    ];
    for s in &ok {
        assert!(Source::parse(s).is_ok(), "{s}");
    }
    let no: [String; 35] = [
        String::new(),
        "[]".into(),
        "{}".into(),
        "null".into(),
        r#"{"off": false}"#.into(),
        r#"{"feeds": "0x"}"#.into(),
        r#"{"feed": "ddb31d6304da1c5c0a4df96c72ee373ea4103fdb"}"#.into(),
        r#"{"feed": "0xddb3"}"#.into(),
        json!({"feed": hex_of(A), "off": true}).to_string(),
        with(&|c| c["schema"] = json!(2)),
        with(&|c| c["movedTo"] = json!({"owner": hex_of(A), "topic": TOPIC})),
        with(&|c| c["datasets"][0]["dataset"] = json!("blocks2")),
        with(&|c| c["datasets"][0]["kinds"] = json!([18, 99])),
        // Fields that would be ignored: unknown ones, another dataset's, one named twice.
        with(&|c| c["dataset"] = json!([])),
        with(&|c| c["datasets"][0]["paid_until"] = json!("2027-01-01")),
        with(&|c| c["datasets"][0]["first"] = json!(1)),
        with(&|c| c["datasets"][0] = range(json!({"last": 199, "status": "ended", "end": 1}))),
        with(&|c| c["datasets"][0] = state(json!({"account": true}))),
        format!(r#"{{"feed": "{0}", "feed": "{0}"}}"#, hex_of(A)),
        with(&|_| {}).replace(r#""chain":1"#, r#""chain":1,"chain":2"#),
        // A range that ends though it grows, or has no end though it does not.
        with(&|c| c["datasets"][0] = range(json!({"last": 199}))),
        with(&|c| c["datasets"][0] = range(json!({"last": null, "status": "ended"}))),
        with(&|c| c["datasets"][0] = range(json!({"status": "retiring"}))),
        with(&|c| {
            c["datasets"][0] = state(json!({}));
            c["datasets"][0]["last"] = json!(6);
        }),
        r#"{"off": true} {}"#.into(),
        // Versions that the entry's kinds, or its own fields, deny.
        with(&|c| c["datasets"][0] = state(json!({"accounts": false}))),
        with(&|c| c["datasets"][0] = kinds(true, &[21, 25, 43])),
        with(&|c| c["datasets"][0] = kinds(true, &[21, 25, 35, 38, 42])),
        with(&|c| c["datasets"][0] = kinds(false, &[21, 25, 38, 42])),
        with(&|c| c["datasets"][0] = kinds(true, &[21, 25, 38, 43])),
        with(&|c| c["datasets"][0] = kinds(true, &[21, 25, 42, 43])),
        with(&|c| c["datasets"][0] = kinds(false, &[21, 25, 38, 42, 43])),
        with(&|c| c["datasets"][0] = kinds(true, &[21, 25, 38, 49])),
        with(&|c| {
            c["datasets"][0] = kinds(false, &[21, 25]);
            c["datasets"][0]["versions"]["accounts"] = json!(false);
            c["datasets"][0]["status"] = json!("ended");
            c["datasets"][0]["last"] = json!(6);
        }),
        with(&|c| c["datasets"][0]["status"] = json!("retiring")),
    ];
    for s in &no {
        assert!(Source::parse(s).is_err(), "{s}");
    }
    // A dataset the format names and no reader here reads, for that and not for its kinds.
    let control = with(&|c| {
        c["datasets"][0] = entry("control1", 1, "live", json!({"first": 100}));
        c["datasets"][0]["kinds"] = json!([50, 51, 52]);
    });
    let e = format!("{:#}", Source::parse(&control).unwrap_err());
    assert!(e.contains("no reader here reads control1"), "{e}");
}

/// Entries of chain 1; `more` is what the dataset adds.
fn entry(dataset: &str, n: u8, status: &str, more: Value) -> Value {
    let kinds = Dataset::ALL
        .into_iter()
        .find(|d| d.name() == dataset)
        .map_or(&[1][..], known_kinds);
    let mut v = json!({"dataset": dataset, "chain": 1, "owner": hex_of(Address::repeat_byte(n)),
        "status": status, "kinds": kinds});
    for (k, x) in more.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

fn catalog(entries: &[Value]) -> Catalog {
    parse(&file(T, Value::Null, json!(entries))).unwrap()
}

fn owner(e: Option<&Entry>) -> Option<u8> {
    e.map(|e| e.owner[0])
}

#[test]
fn an_entry_is_taken_by_what_it_covers() {
    let state = |base: u64, last: Value, accounts: bool, storage: bool| {
        json!({"base": base, "last": last,
            "versions": {"accounts": accounts, "storage": storage}})
    };
    let c = catalog(&[
        entry("blocks1", 1, "retiring", json!({"first": 0, "last": 300})),
        entry("blocks1", 2, "ended", json!({"first": 100, "last": 199})),
        entry("blocks1", 3, "live", json!({"first": 200, "last": null})),
        entry("state1", 4, "live", state(500, Value::Null, true, false)),
        entry("state1", 5, "live", state(400, Value::Null, true, true)),
        entry("state1", 6, "ended", state(100, json!(350), true, true)),
        entry("state1", 7, "ended", state(500, json!(500), false, false)),
        entry("lc1", 8, "ended", json!({"firstPeriod": 10})),
        entry("lc1", 9, "live", json!({"firstPeriod": 20})),
        entry("head", 10, "retiring", json!({})),
        entry("head", 11, "live", json!({})),
        entry("head", 12, "live", json!({"chain": 100})),
    ]);
    let v = View::new(&c, 1, T);
    let block = |n| owner(v.block(n));
    assert_eq!(
        (block(99), block(150), block(200)),
        (Some(1), Some(2), Some(3))
    );
    assert_eq!(block(1 << 40), Some(3));

    let at = |n, part| owner(v.state(n, part));
    use Part::{Accounts, Storage};
    assert_eq!((at(99, Accounts), at(100, Storage)), (None, Some(6)));
    assert_eq!((at(350, Storage), at(351, Accounts)), (Some(6), None));
    // At the base every part is there; after it only what is followed.
    assert_eq!((at(500, Storage), at(501, Accounts)), (Some(4), Some(4)));
    assert_eq!(at(501, Storage), Some(5));
    assert_eq!(owner(v.newest_state(Accounts)), Some(4));
    assert_eq!(owner(v.newest_state(Storage)), Some(5));

    let lc1 = |p| owner(v.light_client(p));
    assert_eq!((lc1(9), lc1(10), lc1(20)), (None, Some(8), Some(9)));
    assert_eq!(owner(v.head()), Some(11));
    assert_eq!(owner(View::new(&c, 100, T).head()), Some(12));
    assert_eq!(View::new(&c, 100, T).block(150), None);
}

#[test]
fn what_a_miss_is_about_is_said() {
    let tx1 = |status: &str, first: u64, last: Value| {
        entry("tx1", 1, status, json!({"first": first, "last": last}))
    };
    let c = catalog(&[
        tx1("ended", 50, json!(60)),
        tx1("ended", 10, json!(20)),
        tx1("retiring", 21, json!(30)),
        tx1("ended", 12, json!(15)),
        tx1("ended", 80, Value::Null),
        // Two that grow, each as far as it has got, one of them over a finished range.
        tx1("live", 55, Value::Null),
        tx1("live", 0, json!(1000)),
        entry(
            "state1",
            2,
            "live",
            json!({"base": 5,
            "versions": {"accounts": true, "storage": true}}),
        ),
    ]);
    let v = View::new(&c, 1, T);
    let covered = v.covered(Dataset::Tx1).unwrap();
    assert_eq!(covered.ranges, [(10, 30), (50, 60)]);
    let growing: Vec<_> = covered.growing.iter().map(|(first, _)| *first).collect();
    assert_eq!(growing, [55, 0]);
    // Where to look, `last` decides all the same: another entry may have what comes after.
    let c = catalog(&[
        entry("blocks1", 3, "live", json!({"first": 0, "last": 199})),
        entry("blocks1", 4, "live", json!({"first": 200, "last": null})),
    ]);
    assert_eq!(owner(View::new(&c, 1, T).block(250)), Some(4));
    let none = v.covered(Dataset::Addr1).unwrap();
    assert!(none.ranges.is_empty() && none.growing.is_empty());
    for d in [Dataset::State1, Dataset::Lc1, Dataset::Head] {
        assert_eq!(v.covered(d), None);
    }
    // The shipped tx1 starts late: an older hash is not missing, it is not covered.
    let shipped = parse(DEFAULT_FILE).unwrap();
    let v = View::new(&shipped, 1, shipped.updated);
    let covered = v.covered(Dataset::Tx1).unwrap();
    assert!(covered.ranges.is_empty());
    assert_eq!(covered.growing[0].0, 26_570_368);
}

#[test]
fn an_entry_that_needs_a_newer_reader_is_left_out_and_said() {
    let all = json!({"first": 0, "last": null});
    let newer = json!({"first": 0, "last": null, "kinds": [6, 9, 10, 99]});
    let c = catalog(&[
        entry("tx1", 1, "live", newer.clone()),
        entry("tx1", 2, "ended", json!({"first": 0, "last": 9})),
        entry("addr1", 3, "paused", all.clone()),
        entry("blocks1", 4, "live", all),
    ]);
    let v = View::new(&c, 1, T);
    let owners = |d| v.entries(d).iter().map(|e| e.owner[0]).collect::<Vec<_>>();
    assert_eq!(owners(Dataset::Tx1), [2]);
    assert!(v.unread(Dataset::Tx1) && v.unread(Dataset::Addr1));
    assert!(!v.unread(Dataset::Blocks1) && !v.unread(Dataset::Lc1));
    assert!(!View::new(&c, 100, T).unread(Dataset::Tx1));
}

#[test]
fn a_retiring_entry_is_taken_until_the_day_it_is_paid_for() {
    let day = 86_400;
    let paid = ethswarm_format::catalog::format_day(T / day);
    let range = json!({"first": 0, "last": 9, "paidUntil": paid});
    let mut newer = entry("tx1", 4, "retiring", range.clone());
    newer["kinds"] = json!([99]);
    let c = catalog(&[
        newer,
        entry("tx1", 1, "retiring", range.clone()),
        entry("tx1", 2, "ended", range),
        entry("tx1", 3, "live", json!({"first": 10, "last": null})),
    ]);
    let owners = |now| {
        let list = View::new(&c, 1, now).entries(Dataset::Tx1);
        list.iter().map(|e| e.owner[0]).collect::<Vec<_>>()
    };
    let end = (T / day + 1) * day;
    assert_eq!(owners(end - 1), [3, 2, 1]);
    assert_eq!(
        owners(end),
        [3, 2],
        "the estimate says nothing of the others"
    );
    let unread = |now| View::new(&c, 1, now).unread(Dataset::Tx1);
    assert!(unread(end - 1) && !unread(end));
}

#[test]
fn a_base_of_accounts_only_answers_for_no_storage() {
    let versions = json!({"accounts": true, "storage": true});
    let base = |n: u64, status: &str, last: Value| {
        entry(
            "state1",
            n as u8,
            status,
            json!({"base": n, "last": last, "versions": versions}),
        )
    };
    let mut accounts = base(50, "live", Value::Null);
    accounts["kinds"] = json!([21, 22, 23, 24, 25, 26]);
    // One that is retiring and does not say where it ended is not taken for later blocks.
    let c = catalog(&[
        accounts,
        base(40, "live", Value::Null),
        base(60, "retiring", Value::Null),
    ]);
    let v = View::new(&c, 1, T);
    assert_eq!(owner(v.state(50, Part::Accounts)), Some(50));
    assert_eq!(owner(v.state(50, Part::Storage)), Some(40));
    assert_eq!(owner(v.newest_state(Part::Storage)), Some(40));
    assert_eq!(owner(v.state(60, Part::Storage)), Some(60));
    assert_eq!(owner(v.state(61, Part::Accounts)), Some(50));
    // Where nothing else fits it is.
    let mut only = base(60, "retiring", Value::Null);
    only["kinds"] = json!([21, 22, 23, 24, 25, 26, 35, 36, 37, 38]);
    let blocks = entry("blocks1", 1, "retiring", json!({"first": 5, "last": null}));
    let c = catalog(&[only, blocks]);
    let v = View::new(&c, 1, T);
    assert_eq!(owner(v.state(61, Part::Storage)), Some(60));
    assert_eq!(owner(v.block(6)), Some(1));
    // Before one that says where it ended, only by a range of its own.
    let open = entry("blocks1", 1, "ended", json!({"first": 0, "last": null}));
    let closed = entry("blocks1", 2, "retiring", json!({"first": 200, "last": 300}));
    let c = catalog(&[open, closed]);
    let block = |n| owner(View::new(&c, 1, T).block(n));
    assert_eq!(
        (block(199), block(250), block(301)),
        (Some(1), Some(2), Some(1))
    );
    // A slot needs no code record, and code no companion.
    assert_eq!(owner(v.state(60, Part::Code)), None);
}

/// The kinds whose constants the format names are known, the newest ones first of all.
#[test]
fn the_kinds_the_readers_read_are_known() {
    use crate::state1::{codes, storage, versions};
    for k in [
        codes::KIND_CODE_TREE,
        versions::KIND_CODES_VERSION,
        versions::KIND_STORAGE_VERSION,
        versions::KIND_SLICE_MORE,
        storage::KIND_CODE,
    ] {
        assert!(known_kinds(Dataset::State1).contains(&u64::from(k)), "{k}");
    }
}
