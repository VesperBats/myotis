//! The reader against synthetic bases (docs/state1.md, *Testing the mainnet cut*): real
//! records for a few buckets, a filler for every other reference, and the path records,
//! crown and state root computed from them. The reader only hashes what lies on its path,
//! so it cannot tell such a base from a full one.

use super::account::{Account, EMPTY_CODE, EMPTY_ROOT};
use super::read::Base;
use super::records::{Cut, Head, crown_nibbles, id};
use super::testkit::{self, Synthetic, keys_under, six_nibbles};
use crate::alloy_primitives::{B256, U256, keccak256};
use anyhow::{Result, anyhow};
use std::collections::HashMap;

const CHAIN: u64 = 1;
const S: u64 = 21_000_000;

type TestBase = Synthetic;

/// What the tests ask of a synthetic base.
trait Reads {
    fn fetch(&self) -> impl FnMut(B256) -> Result<Vec<u8>> + '_;
    fn read(&self, key: &B256) -> Result<Option<Account>>;
    /// The same read through the step API, with the records it asked for.
    fn read_steps(&self, key: &B256) -> Result<(Option<Account>, Vec<B256>)>;
}

impl Reads for TestBase {
    fn fetch(&self) -> impl FnMut(B256) -> Result<Vec<u8>> + '_ {
        |id| {
            self.records
                .get(&id)
                .cloned()
                .ok_or_else(|| anyhow!("no record {id}"))
        }
    }

    fn read(&self, key: &B256) -> Result<Option<Account>> {
        let mut f = self.fetch();
        let base = Base::open(CHAIN, &mut f)?;
        base.account(self.root, key, &mut f)
    }

    fn read_steps(&self, key: &B256) -> Result<(Option<Account>, Vec<B256>)> {
        use super::step::{OpenBase, StateRead};
        let mut asked = Vec::new();
        let base = drive(&mut OpenBase::new(CHAIN), &self.records, &mut asked)?;
        let a = drive(
            &mut StateRead::new(base, self.root, *key),
            &self.records,
            &mut asked,
        )?;
        Ok((a, asked))
    }
}

/// The block hash of the tests' bases.
fn hash() -> B256 {
    B256::repeat_byte(0x5a)
}

fn mainnet(
    accounts: &[(B256, Account)],
    empty_buckets: &[u32],
    zero_groups: &[Vec<u8>],
) -> TestBase {
    testkit::mainnet(CHAIN, S, hash(), accounts, empty_buckets, zero_groups)
}

fn bucket_of(k: &B256) -> u32 {
    u32::from_be_bytes(k[..4].try_into().unwrap()) >> 9
}

fn flat(accounts: &[(B256, Account)]) -> TestBase {
    testkit::flat(CHAIN, S, hash(), accounts)
}

fn account(i: u64) -> Account {
    let contract = i.is_multiple_of(5);
    Account {
        nonce: i % 7,
        balance: U256::from(i) * U256::from(10u64).pow(U256::from(15u64)),
        storage_root: if contract {
            keccak256(i.to_be_bytes())
        } else {
            EMPTY_ROOT
        },
        code_hash: if contract {
            keccak256((i + 1).to_be_bytes())
        } else {
            EMPTY_CODE
        },
    }
}

fn with_accounts(keys: &[B256], from: u64) -> Vec<(B256, Account)> {
    keys.iter()
        .enumerate()
        .map(|(i, k)| (*k, account(from + i as u64)))
        .collect()
}

/// A key in the bucket of `k` that is not `k`.
fn neighbour(k: &B256) -> B256 {
    let mut n = *k;
    n.0[31] ^= 0x01;
    n
}

#[test]
fn mainnet_cut_reads_accounts_and_absences() {
    let a = keccak256(b"small bucket");
    let b = keccak256(b"split bucket");
    let c = keccak256(b"ground prefix");
    let mut accounts = with_accounts(&keys_under(&a, 23, 5, 1), 0);
    accounts.extend(with_accounts(&keys_under(&b, 23, 200, 2), 100));
    // 150 keys sharing 48 bits, 12 nibbles: a split whose top node is an extension.
    accounts.extend(with_accounts(&keys_under(&c, 48, 150, 3), 1000));
    let base = mainnet(&accounts, &[], &[]);
    assert_eq!(base.splits, 2, "the 200-key and the ground bucket split");
    for (k, acct) in &accounts {
        assert_eq!(base.read(k).unwrap().as_ref(), Some(acct), "{k}");
        assert_eq!(base.read(&neighbour(k)).unwrap(), None, "neighbour of {k}");
    }
    // Keys in the ground bucket that leave the extension at its first, a middle and its
    // last nibble (nibbles 6, 9 and 11).
    for (byte, mask) in [(3, 0x10), (4, 0x01), (5, 0x01)] {
        let mut off = c;
        off.0[byte] ^= mask;
        assert_eq!(bucket_of(&off), bucket_of(&c));
        assert_eq!(base.read(&off).unwrap(), None, "leaving at byte {byte}");
    }
}

#[test]
fn empty_buckets_and_all_zero_groups_prove_absence() {
    let a = keccak256(b"lonely");
    let accounts = with_accounts(&keys_under(&a, 23, 3, 4), 0);
    // An empty bucket in a group of random siblings, and one whose whole depth-5 group is
    // empty, so its reference above is zero.
    let e1 = keccak256(b"nobody here");
    let e2 = keccak256(b"nobody there");
    let zero = six_nibbles(bucket_of(&e2))[..5].to_vec();
    let base = mainnet(&accounts, &[bucket_of(&e1), bucket_of(&e2)], &[zero]);
    assert_eq!(base.read(&e1).unwrap(), None);
    assert_eq!(base.read(&e2).unwrap(), None);
    assert_eq!(
        base.read(&accounts[0].0).unwrap().as_ref(),
        Some(&accounts[0].1)
    );
}

#[test]
fn a_wrong_record_on_the_path_fails_the_read() {
    let a = keccak256(b"tamper");
    let b = keccak256(b"tamper split");
    let mut accounts = with_accounts(&keys_under(&a, 23, 5, 5), 0);
    accounts.extend(with_accounts(&keys_under(&b, 23, 200, 6), 100));
    let base = mainnet(&accounts, &[], &[]);
    for (k, _) in [&accounts[0], &accounts[10], &accounts[150]] {
        let honest = base.read(k).unwrap();
        // The records this read fetches.
        let mut fetched = Vec::new();
        {
            let mut f = |id: B256| {
                fetched.push(id);
                base.records
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| anyhow!("no record"))
            };
            let opened = Base::open(CHAIN, &mut f).unwrap();
            opened.account(base.root, k, &mut f).unwrap();
        }
        assert!(fetched.len() >= 7, "origin, head, crown, path, bucket");
        let (bytes, own) = tamper_positions(k, &base.records);
        for id in base.records.keys() {
            let len = base.records[id].len();
            let mut at = vec![0, 5, len - 1];
            if let Some(more) = bytes.get(id) {
                at.extend(more);
            }
            for i in at {
                let mut bad = TestBase {
                    chain: CHAIN,
                    s: S,
                    records: base.records.clone(),
                    root: base.root,
                    splits: 0,
                };
                bad.records.get_mut(id).unwrap()[i] ^= 0x01;
                if !fetched.contains(id) || own.contains(&(*id, i)) {
                    // Not on the path, or a slot the reader replaces with what it rebuilt.
                    assert_eq!(bad.read(k).unwrap(), honest, "record {id} at byte {i}");
                } else {
                    assert!(bad.read(k).is_err(), "record {id} changed at byte {i}");
                }
            }
        }
    }
    // A changed balance in the small bucket fails its read.
    let mut changed = accounts.clone();
    changed[1].1.balance += U256::from(1u64);
    let other = mainnet(&changed, &[], &[]);
    let mut records = base.records.clone();
    let id = id::bucket(CHAIN, S, bucket_of(&a));
    records.insert(id, other.records[&id].clone());
    let mixed = TestBase {
        chain: CHAIN,
        s: S,
        records,
        root: base.root,
        splits: 0,
    };
    assert!(mixed.read(&accounts[0].0).is_err());
}

/// Byte offsets to change, by record.
type Bytes = HashMap<B256, Vec<usize>>;

/// For a read of `k`, the last byte of slots in its path record and crown to change: in
/// each of the four groups and the crown, the key's own slot (which the reader replaces with
/// what it rebuilt, so a change there must not change the answer) and the one next to it
/// (which it hashes, so a change there must fail the read).
fn tamper_positions(k: &B256, records: &HashMap<B256, Vec<u8>>) -> (Bytes, Vec<(B256, usize)>) {
    let n = super::trie::nibbles(k);
    let (mut bytes, mut own) = (Bytes::new(), Vec::new());
    // A path record: 5 header bytes, the 4-byte prefix, then 4 × 16 references.
    let path = id::path(CHAIN, S, bucket_of(k) >> 3);
    assert_eq!(
        records[&path].len(),
        9 + 32 * 64,
        "the path record's layout"
    );
    let t = (bucket_of(k) & 7) as usize;
    let slot = |l: usize, i: usize| 9 + 32 * (16 * l + i) + 31;
    for l in 0..3 {
        let mine = n[l + 2] as usize;
        own.push((path, slot(l, mine)));
        bytes
            .entry(path)
            .or_default()
            .extend([slot(l, mine), slot(l, mine ^ 1)]);
    }
    own.extend([(path, slot(3, 2 * t)), (path, slot(3, 2 * t + 1))]);
    bytes.entry(path).or_default().extend([
        slot(3, 2 * t),
        slot(3, 2 * t + 1),
        slot(3, (2 * t + 2) % 16),
    ]);
    // A crown part: 5 header bytes, the part, then 16 references per depth-1 nibble.
    let part = (0..3u8)
        .find(|p| crown_nibbles(*p).contains(&(n[0] as usize)))
        .unwrap();
    let crown = id::crown(CHAIN, S, part);
    let width = crown_nibbles(part).len();
    assert_eq!(
        records[&crown].len(),
        6 + 32 * 16 * width,
        "the crown's layout"
    );
    let first = crown_nibbles(part).start;
    let at = |m: usize| 6 + 32 * (16 * (n[0] as usize - first) + m) + 31;
    own.push((crown, at(n[1] as usize)));
    bytes
        .entry(crown)
        .or_default()
        .extend([at(n[1] as usize), at(n[1] as usize ^ 1)]);
    (bytes, own)
}

#[test]
fn halves_split_a_bucket_at_its_sixth_nibble() {
    use super::build::halves;
    // Bucket 0x091a57 (0x1234ae >> 1): keys 0x1234ae… (sixth nibble 0xe) and 0x1234af… (0xf).
    let b = 0x09_1a57u32;
    let key = |sixth: u8, rest: u8| {
        let mut k = B256::repeat_byte(rest);
        k.0[..3].copy_from_slice(&[0x12, 0x34, 0xa0 | sixth]);
        k
    };
    assert_eq!(bucket_of(&key(0xe, 0)), b);
    let all = with_accounts(&[key(0xe, 1), key(0xe, 2), key(0xf, 3)], 0);
    let h = halves(Cut::Mainnet, b, &all);
    assert_eq!(h[0].0, vec![1, 2, 3, 4, 0xa, 0xe]);
    assert_eq!(h[1].0, vec![1, 2, 3, 4, 0xa, 0xf]);
    assert_eq!((h[0].1.len(), h[1].1.len()), (2, 1));
    // Either half empty.
    let h = halves(Cut::Mainnet, b, &all[2..]);
    assert_eq!((h[0].1.len(), h[1].1.len()), (0, 1));
    let h = halves(Cut::Mainnet, b, &all[..2]);
    assert_eq!((h[0].1.len(), h[1].1.len()), (2, 0));
    assert_eq!(halves(Cut::Flat, 0, &all)[0].1.len(), 3);
}

#[test]
fn an_honest_leaf_record_below_an_extension_reads() {
    use super::records::{Body, NodeRec};
    // One bucket: 150 keys in one half force the split; three keys sharing 40 bits in the
    // other half make that half's top node an extension to a branch at depth 10, whose
    // record takes the leaf form.
    let a = keccak256(b"below an extension");
    let mut b = a;
    b.0[2] ^= 0x01; // bit 23: the other depth-6 node of the same bucket
    let mut accounts = with_accounts(&keys_under(&a, 24, 150, 7), 0);
    let mut keys = keys_under(&b, 40, 3, 8);
    for (i, k) in keys.iter_mut().enumerate() {
        k.0[5] = (k.0[5] & 0x0f) | ((i as u8) << 4); // nibble 10 differs: a branch at depth 10
    }
    let few = with_accounts(&keys, 500);
    accounts.extend(few.clone());
    let base = mainnet(&accounts, &[], &[]);
    assert!(base.splits >= 1);
    let below = id::node(CHAIN, S, &super::trie::nibbles(&b)[..10]).unwrap();
    let rec = NodeRec::decode(&base.records[&below]).unwrap();
    assert!(matches!(rec.body, Body::Leaves(_)), "the leaf form");
    for (k, acct) in &few {
        assert_eq!(base.read(k).unwrap().as_ref(), Some(acct));
        assert_eq!(base.read(&neighbour(k)).unwrap(), None);
    }
    // A key of the same half that leaves the extension at nibble 6, its first.
    let mut off = b;
    off.0[3] ^= 0x10;
    assert_eq!(base.read(&off).unwrap(), None);
    assert_eq!(
        base.read(&accounts[0].0).unwrap().as_ref(),
        Some(&accounts[0].1)
    );
}

/// A step of the step API, for [`drive`].
trait Step {
    type Out;
    fn next(&self) -> Result<super::step::Need<Self::Out>>;
    fn feed(&mut self, id: B256, payload: Vec<u8>) -> Result<()>;
}

impl Step for super::step::OpenBase {
    type Out = Base;
    fn next(&self) -> Result<super::step::Need<Base>> {
        super::step::OpenBase::next(self)
    }
    fn feed(&mut self, id: B256, payload: Vec<u8>) -> Result<()> {
        super::step::OpenBase::feed(self, id, payload)
    }
}

impl Step for super::step::StateRead {
    type Out = Option<Account>;
    fn next(&self) -> Result<super::step::Need<Option<Account>>> {
        super::step::StateRead::next(self)
    }
    fn feed(&mut self, id: B256, payload: Vec<u8>) -> Result<()> {
        super::step::StateRead::feed(self, id, payload)
    }
}

/// Feeds `step` what it asks for from `records` until it is done, noting each identifier
/// in `asked`; the first refusal is returned, its record the last in `asked`.
fn drive<S: Step>(
    step: &mut S,
    records: &HashMap<B256, Vec<u8>>,
    asked: &mut Vec<B256>,
) -> Result<S::Out> {
    use super::step::Need;
    loop {
        match step.next()? {
            Need::Record(id) => {
                asked.push(id);
                let payload = records
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| anyhow!("no record {id}"))?;
                step.feed(id, payload)?;
            }
            Need::Done(out) => return Ok(out),
        }
    }
}

fn base_of(base: &TestBase) -> Base {
    drive(
        &mut super::step::OpenBase::new(CHAIN),
        &base.records,
        &mut Vec::new(),
    )
    .unwrap()
}

/// A mainnet-cut base with a small bucket and a 200-account split one.
fn step_base() -> (TestBase, Vec<(B256, Account)>) {
    let a = keccak256(b"steps");
    let b = keccak256(b"steps split");
    let mut accounts = with_accounts(&keys_under(&a, 23, 5, 9), 0);
    accounts.extend(with_accounts(&keys_under(&b, 23, 200, 10), 100));
    (mainnet(&accounts, &[], &[]), accounts)
}

#[test]
fn the_step_api_reads_what_the_callback_reads() {
    let (base, accounts) = step_base();
    for k in [accounts[0].0, accounts[150].0, neighbour(&accounts[150].0)] {
        let (got, asked) = base.read_steps(&k).unwrap();
        assert_eq!(got, base.read(&k).unwrap());
        assert!(
            asked.len() >= 7,
            "origin, head, three crown parts, path, bucket"
        );
    }
    let flat_base = flat(&accounts);
    for (k, a) in accounts.iter().step_by(37) {
        assert_eq!(flat_base.read_steps(k).unwrap().0.as_ref(), Some(a));
    }
    // By address.
    let address = [0x42u8; 20];
    let one = flat(&[(keccak256(address), account(1))]);
    let mut read = super::step::StateRead::at(base_of(&one), one.root, &address);
    assert_eq!(
        drive(&mut read, &one.records, &mut Vec::new()).unwrap(),
        Some(account(1))
    );
    assert_eq!(read.base().origin.block, S);
}

#[test]
fn a_step_takes_only_the_record_it_asks_for() {
    use super::step::{Need, OpenBase, read_over};
    let (base, _) = step_base();
    let mut open = OpenBase::new(CHAIN);
    let Need::Record(origin) = open.next().unwrap() else {
        panic!("the origin first")
    };
    assert_eq!(origin, id::origin(CHAIN));
    assert!(open.origin().is_none());
    // Another record, or an oversized one, is refused and not kept.
    for (id, payload) in [
        (id::crown(CHAIN, S, 0), base.records[&origin].clone()),
        (origin, vec![0; 4097]),
    ] {
        let err = open.feed(id, payload).unwrap_err();
        assert!(!read_over(&err), "{err}");
        assert_eq!(open.next().unwrap(), Need::Record(origin));
    }
    open.feed(origin, base.records[&origin].clone()).unwrap();
    assert_eq!(open.origin().unwrap().block, S);
    let opened = drive(&mut open, &base.records, &mut Vec::new()).unwrap();
    // A finished step takes nothing more.
    assert!(open.feed(origin, base.records[&origin].clone()).is_err());
    assert_eq!(open.next().unwrap(), Need::Done(opened));
}

#[test]
fn a_record_refused_on_arrival_is_not_kept() {
    use super::step::{Need, OpenBase, StateRead, read_over};
    let (base, accounts) = step_base();
    let k = accounts[150].0;
    // The origin, and the path record of a read, refused for their own format.
    let mut open = OpenBase::new(CHAIN);
    let err = open.feed(id::origin(CHAIN), vec![0; 10]).unwrap_err();
    assert!(!read_over(&err), "{err}");
    let opened = drive(&mut open, &base.records, &mut Vec::new()).unwrap();
    let mut read = StateRead::new(opened, base.root, k);
    let Need::Record(path) = read.next().unwrap() else {
        panic!("the path record first")
    };
    let err = read.feed(path, vec![0; 10]).unwrap_err();
    assert!(!read_over(&err), "{err}");
    assert_eq!(
        drive(&mut read, &base.records, &mut Vec::new()).unwrap(),
        base.read(&k).unwrap()
    );
    // A finished read takes nothing more.
    assert!(read.feed(path, base.records[&path].clone()).is_err());
}

#[test]
fn a_refusal_after_the_origin_ends_an_open() {
    use super::step::{OpenBase, read_over};
    let (base, _) = step_base();
    // A head refused against an origin that is not proved yet: either may be wrong.
    let mut records = base.records.clone();
    let head = id::head(CHAIN, &B256::repeat_byte(0x5a));
    records.get_mut(&head).unwrap()[6] ^= 1;
    let mut open = OpenBase::new(CHAIN);
    let mut asked = Vec::new();
    let err = drive(&mut open, &records, &mut asked).unwrap_err();
    assert!(read_over(&err), "{err}");
    assert_eq!(asked.last(), Some(&head));
    // Ended: every later call is refused, with the honest head too.
    assert!(read_over(&open.next().unwrap_err()));
    assert!(read_over(
        &open.feed(head, base.records[&head].clone()).unwrap_err()
    ));
    assert!(open.origin().is_none(), "the records are dropped");
}

#[test]
fn a_root_mismatch_ends_the_read_at_the_bucket() {
    use super::step::{StateRead, read_over};
    let (base, accounts) = step_base();
    let k = accounts[150].0; // in the split bucket
    let bucket = id::bucket(CHAIN, S, bucket_of(&k));
    // A slot of the path record next to the key's own, and a child reference in the split
    // bucket's top node: both rebuild another root, found at the bucket's feed, before
    // any node record below it is asked for.
    let (bytes, own) = tamper_positions(&k, &base.records);
    let path = id::path(CHAIN, S, bucket_of(&k) >> 3);
    let slot = *bytes[&path]
        .iter()
        .find(|i| !own.contains(&(path, **i)))
        .unwrap();
    // The child reference on k's path in the split bucket's top node for k's half.
    let child = {
        use super::records::{Body, Bucket};
        use super::trie::{Node, NodeRef, nibbles};
        let rec = &base.records[&bucket];
        let Body::Nodes(nodes) = Bucket::decode(rec, Cut::Mainnet).unwrap().body else {
            panic!("a split bucket")
        };
        let n = nibbles(&k);
        let half = (n[5] & 1) as usize;
        let Node::Branch { children, .. } = Node::decode(&nodes[half]).unwrap() else {
            panic!("a branch at depth 6")
        };
        let NodeRef::Hash(h) = children[n[6] as usize] else {
            panic!("a hashed child on k's path")
        };
        rec.windows(32).position(|w| w == h.as_slice()).unwrap() + 31
    };
    for (id, i) in [(path, slot), (bucket, child)] {
        let mut records = base.records.clone();
        records.get_mut(&id).unwrap()[i] ^= 1;
        let mut read = StateRead::new(base_of(&base), base.root, k);
        let mut asked = Vec::new();
        let err = drive(&mut read, &records, &mut asked).unwrap_err();
        assert!(read_over(&err), "record {id} at byte {i}: {err}");
        assert_eq!(asked, vec![path, bucket], "refused at the bucket");
        // Ended: the honest bucket is refused too, and the read starts with a new step.
        assert!(read_over(&read.next().unwrap_err()));
        assert!(read_over(
            &read
                .feed(bucket, base.records[&bucket].clone())
                .unwrap_err()
        ));
    }
    // A wrong crown part, kept in the base, ends every read through it.
    let crown = id::crown(CHAIN, S, 0);
    let mut records = base.records.clone();
    records.get_mut(&crown).unwrap()[6 + 31] ^= 1;
    let bad = drive(
        &mut super::step::OpenBase::new(CHAIN),
        &records,
        &mut Vec::new(),
    )
    .unwrap();
    let k0 = accounts.iter().find(|(k, _)| k[0] >> 4 != 0).unwrap().0;
    let err = drive(
        &mut StateRead::new(bad, base.root, k0),
        &records,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert!(read_over(&err), "{err}");
}

#[test]
fn a_tampered_record_fails_a_read_through_steps() {
    let (base, accounts) = step_base();
    let k = accounts[150].0;
    let (_, fetched) = base.read_steps(&k).unwrap();
    let (bytes, own) = tamper_positions(&k, &base.records);
    for id in &fetched {
        let len = base.records[id].len();
        let mut at = vec![0, len - 1];
        at.extend(bytes.get(id).into_iter().flatten());
        for i in at {
            if own.contains(&(*id, i)) {
                continue;
            }
            let mut bad = TestBase {
                chain: CHAIN,
                s: S,
                records: base.records.clone(),
                root: base.root,
                splits: 0,
            };
            bad.records.get_mut(id).unwrap()[i] ^= 1;
            assert!(bad.read_steps(&k).is_err(), "record {id} at byte {i}");
        }
    }
}

#[test]
fn flat_cut_reads_small_and_split_tries() {
    let empty = flat(&[]);
    assert_eq!(empty.root, EMPTY_ROOT);
    assert_eq!(empty.read(&keccak256(b"x")).unwrap(), None);
    for n in [1u64, 7, 300] {
        let accounts = with_accounts(&keys_under(&B256::ZERO, 0, n, 7 + n), 0);
        let base = flat(&accounts);
        assert_eq!(base.splits, (n == 300) as usize);
        for (k, acct) in &accounts {
            assert_eq!(base.read(k).unwrap().as_ref(), Some(acct));
            assert_eq!(base.read(&neighbour(k)).unwrap(), None);
        }
        // The root is the trie's: alloy-trie agrees.
        let mut hb = alloy_trie::HashBuilder::default();
        let mut sorted = accounts.clone();
        sorted.sort_by_key(|(k, _)| *k);
        for (k, a) in &sorted {
            hb.add_leaf(alloy_trie::Nibbles::unpack(k), &a.full_rlp());
        }
        assert_eq!(base.root, hb.root());
    }
}

#[test]
fn the_head_must_belong_to_the_origin() {
    let mut base = flat(&with_accounts(&keys_under(&B256::ZERO, 0, 3, 9), 0));
    let hash = B256::repeat_byte(0x5a);
    let head = Head {
        block: S + 1,
        generation_start: S + 1,
        generation_bits: 0,
        cut: Cut::Flat,
        cover: 0,
    };
    base.put(id::head(CHAIN, &hash), head.encode().unwrap());
    let mut f = base.fetch();
    assert!(Base::open(CHAIN, &mut f).is_err());
}

#[test]
fn a_record_below_an_extension_must_be_a_branch() {
    use super::records::{Body, Bucket, NodeRec};
    use super::trie::{NodeRef, extension_rlp, subtree_rlp};
    // A flat split bucket whose root is an extension to a single account's leaf: a trie no
    // builder makes (the leaf would hold the whole path), each record naming the next.
    let key = keccak256(b"one");
    let acct = account(3);
    let entries = vec![(key, acct.full_rlp())];
    let k = super::trie::nibbles(&key);
    let leaf = subtree_rlp(&entries, 2).unwrap().unwrap();
    let ext = extension_rlp(&k[..2], &NodeRef::of(&leaf));
    for body in [
        Body::Leaves(vec![(key, acct.clone())]),
        Body::Nodes(vec![leaf.clone()]),
    ] {
        let mut base = TestBase {
            chain: CHAIN,
            s: S,
            records: HashMap::new(),
            root: keccak256(&ext),
            splits: 1,
        };
        base.heads(hash(), Cut::Flat);
        let bucket = Bucket {
            prefix: 0,
            body: Body::Nodes(vec![ext.clone()]),
        };
        base.put(id::bucket(CHAIN, S, 0), bucket.encode(Cut::Flat).unwrap());
        let rec = NodeRec {
            path: k[..2].to_vec(),
            body,
        };
        base.put(id::node(CHAIN, S, &k[..2]).unwrap(), rec.encode().unwrap());
        let err = base.read(&key).unwrap_err();
        assert!(err.to_string().contains("not a branch"), "{err}");
    }
}
