//! The reader as steps, for callers that fetch on their own schedule (the tool's async
//! client, the wasm module whose JavaScript does the I/O): no callback crosses into the
//! caller. Each step asks for one record by its identifier with [`Need::Record`]; the caller
//! fetches it (checking the SOC against the dataset's owner) and hands its payload to
//! `feed`, until the step answers with [`Need::Done`].
//!
//! Two steps, as in docs/state1.md, *Reading an account*:
//! - [`OpenBase`]: the origin, the head of the origin's block and, in the mainnet cut, the
//!   crown, giving a [`Base`]. The caller verifies header `origin.block` and checks its hash
//!   is `origin.block_hash` (docs/state1.md, step 1): as soon as the origin is fed
//!   ([`OpenBase::origin`] gives it), or once the base is open. That header's state root is
//!   what the read proves against.
//! - [`StateRead`]: one account, or its absence, at that state root.
//! - [`SlotRead`]: one storage slot of an account proven at the base, and [`CodeRead`]: its
//!   code (docs/state1-storage.md, *Reading*; [`super::sread`]).
//! - [`VersionRead`]: one account, or its absence, at a version (docs/state1-versions.md,
//!   *Reading an account at a version*): the state root of any block from the base up,
//!   taken from a header the caller verified. Its first record is the version record; once
//!   that is fed, [`VersionRead::wave`] names the records the read asks for whatever they
//!   hold, which a caller may fetch at once and feed as `next` asks for them.
//!   [`SlotRead::at_version`] and [`CodeRead::on`] go on from it to the account's slots and
//!   code at that block ([`super::svread`]).
//!
//! A step keeps only the records it asked for, and runs the reader of [`super::read`] over
//! them: each run stops at the first record not fed yet, which is what `next` asks for.
//! A caller may fetch ahead once `next` has shown what exists: when it first asks for crown
//! part 0, the other two parts exist too (the flat cut has no crown, and the head that names
//! the cut is not shown before the base is open); when a mainnet-cut read asks for its path
//! record, its bucket exists (`id::bucket`). It still feeds each record when `next` asks.
//!
//! `feed` runs the read at once, so a record is checked as soon as it can be. The reader
//! checks the root before it walks below a split bucket, so every check is against records
//! already proved or against the record's own format, with these exceptions, which end the
//! step ([`read_over`]):
//! - A rebuilt root that does not match the state root (or no trie at all) cannot say which
//!   record from the bucket up was wrong, nor whether it was the base's crown.
//! - In [`OpenBase`], the origin is not proved until its header is verified, so a head or a
//!   crown part refused against it may be the origin's fault.
//! - In a [`VersionRead`], the version record is not proved until the root is rebuilt, and
//!   what the slices hold is proved only with it, so any record refused after the version
//!   record may be another's fault.
//! - In a [`SlotRead`] at a version, what the companion and the slices' section 7 say of the
//!   contract is hashed into nothing either, so every refusal that rests on more than the
//!   record just fed ends the step.
//! - In [`SlotRead`], a large contract's bucket or path record that fails any check at the
//!   bits the companion gives (its format included) may be honest under a wrong companion,
//!   which is hashed into nothing ([`super::sread::StorageMismatch`]). So a garbled bucket
//!   ends the step too, where for accounts it is refused alone.
//!
//! An ended step drops its records and refuses everything after: the caller starts again
//! from other sources, with a new [`OpenBase`] for a [`StateRead`] that ended (its crown is a
//! suspect). Any other refusal concerns the record just fed, which is not kept: the caller
//! may fetch it again elsewhere and feed that copy.
//!
//! Each `feed` runs the read from its first record, so a read of n records runs it about n
//! times; `next` answers from the last run until the read is done. Most reads are short (an
//! open is two to five records, a mainnet-cut read two and up, about ten at most), so this
//! is kept simple. The exception is a slot of a large contract at a version: a section-7
//! chunk and up to `D + 1` of the contract's own for each slice of the cover, so its work
//! grows with their square.

use super::account::Account;
use super::read::{Base, RootMismatch};
use super::records::{MAX_RECORD, Origin, id};
use super::sread::{self, Code, StorageMismatch};
use super::vread::OpenVersion;
use crate::alloy_primitives::{B256, U256, keccak256};
use anyhow::{Result, bail, ensure};
use std::collections::HashMap;

/// What a step needs next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Need<T> {
    /// The payload of the record with this identifier.
    Record(B256),
    /// The step's answer.
    Done(T),
}

/// The identifier a run of the reader stopped at: not fed yet.
#[derive(Debug)]
struct Missing(B256);

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "state1: record {} not fed yet", self.0)
    }
}

impl std::error::Error for Missing {}

/// A step that has ended: see [`read_over`].
#[derive(Debug, Clone)]
struct Ended(String);

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "state1: the read is over ({}): start again with a new step",
            self.0
        )
    }
}

impl std::error::Error for Ended {}

/// Whether an error of `feed` or `next` ended the step: it holds no record any more and
/// refuses everything, and the caller starts again with a new step (for a [`StateRead`],
/// from a newly opened base). Any other refusal of `feed` concerns the record just fed,
/// which was not kept.
pub fn read_over(e: &anyhow::Error) -> bool {
    e.is::<Ended>()
}

/// The records a step has been fed, and the reader run over them.
#[derive(Debug, Clone, Default)]
struct Fed {
    records: HashMap<B256, Vec<u8>>,
    /// The record the last run stopped at, so that asking for it again needs no run.
    want: Option<B256>,
    ended: Option<Ended>,
}

impl Fed {
    /// What the read needs next: the record its last run stopped at, else a run.
    fn next<T>(&self, run: impl FnOnce(&Self) -> Result<Need<T>>) -> Result<Need<T>> {
        match self.want {
            Some(id) => Ok(Need::Record(id)),
            None => run(self),
        }
    }

    fn run<T>(&self, read: impl FnOnce(&mut super::read::Fetch) -> Result<T>) -> Result<Need<T>> {
        if let Some(e) = &self.ended {
            return Err(e.clone().into());
        }
        let mut fetch = |id: B256| -> Result<Vec<u8>> {
            match self.records.get(&id) {
                Some(p) => Ok(p.clone()),
                None => Err(Missing(id).into()),
            }
        };
        match read(&mut fetch) {
            Ok(t) => Ok(Need::Done(t)),
            Err(e) => match e.downcast_ref::<Missing>() {
                Some(Missing(id)) => Ok(Need::Record(*id)),
                None => Err(e),
            },
        }
    }

    /// Stores `payload` as `id` if `id` is what `next` asks for, then runs the read again so
    /// that what can be checked now is. A refusal for which `ends` holds ends the step.
    fn feed<T>(
        &mut self,
        id: B256,
        payload: Vec<u8>,
        next: impl Fn(&Self) -> Result<Need<T>>,
        ends: impl Fn(&anyhow::Error) -> bool,
    ) -> Result<()> {
        // Before the read runs again: no oversized payload is held even briefly.
        ensure!(
            payload.len() <= MAX_RECORD,
            "state1: a record of {} bytes",
            payload.len()
        );
        match self.next(&next)? {
            Need::Record(want) if want == id => {}
            Need::Record(want) => bail!("state1: fed record {id}, the read needs {want}"),
            Need::Done(_) => bail!("state1: fed record {id} to a finished read"),
        }
        self.records.insert(id, payload);
        match next(self) {
            Ok(Need::Record(want)) => self.want = Some(want),
            Ok(Need::Done(_)) => self.want = None,
            Err(e) if ends(&e) => {
                let ended = Ended(format!("{e:#}"));
                self.records.clear();
                self.want = None;
                self.ended = Some(ended.clone());
                return Err(ended.into());
            }
            Err(e) => {
                self.records.remove(&id);
                return Err(e);
            }
        }
        Ok(())
    }
}

/// Opening a base, step by step ([`Base::open`]).
#[derive(Debug, Clone)]
pub struct OpenBase {
    chain: u64,
    fed: Fed,
}

impl OpenBase {
    pub fn new(chain: u64) -> Self {
        Self {
            chain,
            fed: Fed::default(),
        }
    }

    /// The next record to fetch, or the opened base.
    pub fn next(&self) -> Result<Need<Base>> {
        self.fed
            .next(|fed| fed.run(|fetch| Base::open(self.chain, fetch)))
    }

    /// The origin record, once it is fed: the block and hash whose header the caller
    /// verifies.
    pub fn origin(&self) -> Option<Origin> {
        let payload = self.fed.records.get(&id::origin(self.chain))?;
        Origin::decode(payload).ok()
    }

    /// Hands over the payload of the record `next` asked for. Fails if it is not that
    /// record, or if the read refuses it; a refusal of any record after the origin ends the
    /// step ([`read_over`]), since the origin is not proved yet. That ends it also for a
    /// head or crown part refused for its own format alone, which costs a caller the two to
    /// five records of an open again; telling the two apart is not worth a second contract.
    pub fn feed(&mut self, id: B256, payload: Vec<u8>) -> Result<()> {
        let chain = self.chain;
        let origin = id::origin(chain);
        self.fed.feed(
            id,
            payload,
            |fed| fed.run(|fetch| Base::open(chain, fetch)),
            |_| id != origin,
        )
    }
}

/// Reading one account of a base, step by step ([`Base::account`]).
#[derive(Debug, Clone)]
pub struct StateRead {
    base: Base,
    state_root: B256,
    key: B256,
    fed: Fed,
}

impl StateRead {
    /// A read of the account with this key hash, proved against `state_root`: the state
    /// root of header `base.origin.block`, which the caller has verified.
    pub fn new(base: Base, state_root: B256, key: B256) -> Self {
        Self {
            base,
            state_root,
            key,
            fed: Fed::default(),
        }
    }

    /// A read of the account at this address.
    pub fn at(base: Base, state_root: B256, address: &[u8; 20]) -> Self {
        Self::new(base, state_root, keccak256(address))
    }

    /// The base this read runs on, for the next read of the same base. Not after this read
    /// ended ([`read_over`]): its crown is then a suspect, and the next read needs a newly
    /// opened base.
    pub fn base(&self) -> &Base {
        &self.base
    }

    /// The key (keccak256 of the address) this read proves the account of.
    pub fn key(&self) -> B256 {
        self.key
    }

    /// The next record to fetch, or the account (`None`: proved absent).
    pub fn next(&self) -> Result<Need<Option<Account>>> {
        self.fed
            .next(|fed| read(&self.base, self.state_root, &self.key, fed))
    }

    /// Hands over the payload of the record `next` asked for. Fails if it is not that
    /// record, or if the read refuses it; a root that the records do not rebuild ends the
    /// step ([`read_over`]).
    pub fn feed(&mut self, id: B256, payload: Vec<u8>) -> Result<()> {
        let (base, root, key) = (&self.base, self.state_root, self.key);
        self.fed.feed(
            id,
            payload,
            |fed| read(base, root, &key, fed),
            |e| e.is::<RootMismatch>(),
        )
    }
}

fn read(base: &Base, root: B256, key: &B256, fed: &Fed) -> Result<Need<Option<Account>>> {
    fed.run(|fetch| base.account(root, key, fetch))
}

/// Reading an account at a version, step by step ([`super::vread::OpenVersion`]).
#[derive(Debug, Clone)]
pub struct VersionRead {
    chain: u64,
    state_root: B256,
    key: B256,
    fed: Fed,
}

impl VersionRead {
    /// A read of the account with this key hash at the version of `state_root`: the state
    /// root of a header the caller has verified.
    pub fn new(chain: u64, state_root: B256, key: B256) -> Self {
        Self {
            chain,
            state_root,
            key,
            fed: Fed::default(),
        }
    }

    /// The next record to fetch, or the account (`None`: proved absent).
    pub fn next(&self) -> Result<Need<Option<Account>>> {
        self.fed
            .next(|fed| vread(self.chain, self.state_root, &self.key, fed))
    }

    /// The records the read will ask for whatever they hold, once the version record is
    /// fed ([`super::vread::OpenVersion::wave`]); before that, the version record alone.
    pub fn wave(&self) -> Vec<B256> {
        match self.version() {
            Some(v) => v.wave(&self.key),
            None => vec![super::versions::id::version(self.chain, &self.state_root)],
        }
    }

    /// The version, once its record is fed: what a slot read of the account starts from
    /// ([`SlotRead::at_version`]).
    pub fn version(&self) -> Option<OpenVersion> {
        let id = super::versions::id::version(self.chain, &self.state_root);
        let (version, m7) = super::versions::decode_any_version(self.fed.records.get(&id)?).ok()?;
        Some(OpenVersion {
            chain: self.chain,
            state_root: self.state_root,
            version,
            m7,
        })
    }

    /// The key hash this read is of.
    pub fn key(&self) -> B256 {
        self.key
    }

    /// Hands over the payload of the record `next` asked for. Fails if it is not that
    /// record, or if the read refuses it. Once the version record is fed, a record the read
    /// refuses ends the step ([`read_over`]): the version record is proved only by the root
    /// check, so its cover, its cut or its chunk counts may be at fault, or a record fed
    /// before. That ends it also for a record refused for its own format alone, or below a
    /// bucket whose root is proved, which costs a caller that kept the records only feeding
    /// them again. A payload over [`MAX_RECORD`], or of a record not asked for, never gets
    /// to the read and does not end it.
    pub fn feed(&mut self, id: B256, payload: Vec<u8>) -> Result<()> {
        let (chain, root, key) = (self.chain, self.state_root, self.key);
        let version = super::versions::id::version(chain, &root);
        self.fed.feed(
            id,
            payload,
            |fed| vread(chain, root, &key, fed),
            |_| id != version,
        )
    }
}

fn vread(chain: u64, root: B256, key: &B256, fed: &Fed) -> Result<Need<Option<Account>>> {
    fed.run(|fetch| OpenVersion::open(chain, root, fetch)?.account(key, fetch))
}

/// Where an account was proved, and its slots and code are read: at the base's block, or at
/// a version.
#[derive(Debug, Clone)]
pub enum At {
    Base(Base),
    Version(OpenVersion),
}

impl At {
    fn slot(
        &self,
        key: &B256,
        account: &Account,
        slot: &B256,
        fetch: &mut super::read::Fetch,
    ) -> Result<U256> {
        match self {
            At::Base(b) => b.slot(key, account, slot, fetch),
            At::Version(v) => v.slot(key, account, slot, fetch),
        }
    }
}

/// Reading one storage slot of an account proven at the base's block or at a version, step
/// by step ([`Base::slot`], [`OpenVersion::slot`]).
#[derive(Debug, Clone)]
pub struct SlotRead {
    at: At,
    key: B256,
    account: Account,
    slot: B256,
    fed: Fed,
}

impl SlotRead {
    /// A read of `slot` of the account whose key (the keccak256 of the address) is `key`:
    /// `account` is what a [`StateRead`] of `key` on this base answered.
    pub fn new(base: Base, key: B256, account: Account, slot: B256) -> Self {
        Self::from(At::Base(base), key, account, slot)
    }

    /// The same at a version: `version` and `account` are what a done [`VersionRead`] of
    /// `key` gives. A version that publishes no storage refuses the first `next` with
    /// [`super::svread::NoStorage`], unless the account has none.
    pub fn at_version(version: OpenVersion, key: B256, account: Account, slot: B256) -> Self {
        Self::from(At::Version(version), key, account, slot)
    }

    /// Either of the two.
    pub fn from(at: At, key: B256, account: Account, slot: B256) -> Self {
        Self {
            at,
            key,
            account,
            slot,
            fed: Fed::default(),
        }
    }

    /// The records a read at a version is known to ask for, which a caller may fetch at once
    /// and feed as `next` asks for them: those it asks for whatever they hold
    /// ([`OpenVersion::storage_wave`]), and, once they are fed and the contract is large, the
    /// ones they name behind them ([`OpenVersion::large_wave`]). Empty at the base, and for
    /// an account without storage.
    pub fn wave(&self) -> Vec<B256> {
        let At::Version(v) = &self.at else {
            return vec![];
        };
        if !super::sproof::has_storage(&self.account) {
            return vec![];
        }
        let mut ids = v.storage_wave(&self.key);
        let sk = keccak256(self.slot);
        if let Ok(Need::Done(more)) = self.fed.run(|f| v.large_wave(&self.key, &sk, f)) {
            ids.extend(more);
        }
        ids
    }

    /// The next record to fetch, or the slot's value (zero when it holds none).
    pub fn next(&self) -> Result<Need<U256>> {
        let (at, key, account, slot) = (&self.at, &self.key, &self.account, &self.slot);
        self.fed
            .next(|fed| fed.run(|fetch| at.slot(key, account, slot, fetch)))
    }

    /// Hands over the payload of the record `next` asked for. Records that do not fit
    /// together ([`super::sread::StorageMismatch`]) end the step ([`read_over`]): a large
    /// contract's at the base, any contract's at a version. Any other refusal concerns the
    /// record fed, provided `key` and `account` belong together as [`SlotRead::new`] requires
    /// (nothing here checks it). A step that ended at a version starts again from a new
    /// [`VersionRead`]: the chunk counts in the version record, which an account read does
    /// not use, may be the wrong ones.
    pub fn feed(&mut self, id: B256, payload: Vec<u8>) -> Result<()> {
        let (at, key, account, slot) = (&self.at, self.key, &self.account, self.slot);
        self.fed.feed(
            id,
            payload,
            |fed| fed.run(|fetch| at.slot(&key, account, &slot, fetch)),
            |e| e.is::<StorageMismatch>(),
        )
    }
}

/// Reading the code of an account proven at any block, step by step ([`sread::code`]): at
/// most one record, checked against the code hash on its own.
#[derive(Debug, Clone)]
pub struct CodeRead {
    chain: u64,
    account: Account,
    fed: Fed,
}

impl CodeRead {
    pub fn new(base: Base, account: Account) -> Self {
        Self::on(base.chain, account)
    }

    /// The code of an account proven at a version on chain `chain`.
    pub fn on(chain: u64, account: Account) -> Self {
        Self {
            chain,
            account,
            fed: Fed::default(),
        }
    }

    /// The account whose code this read proves, as [`CodeRead::new`] took it.
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// The code record to fetch, or the code (for long code, the chunks to fetch and check
    /// with [`super::sread::check_code_chunks`]). The chunk list is tied to the code hash
    /// only by that check: if it fails, the code record or a chunk is wrong, and the read
    /// starts again with a new `CodeRead` from another source.
    pub fn next(&self) -> Result<Need<Code>> {
        self.fed
            .next(|fed| fed.run(|fetch| sread::code(self.chain, &self.account, fetch)))
    }

    /// Hands over the payload of the code record `next` asked for. A refusal concerns that
    /// record only.
    pub fn feed(&mut self, id: B256, payload: Vec<u8>) -> Result<()> {
        let (chain, account) = (self.chain, &self.account);
        self.fed.feed(
            id,
            payload,
            |fed| fed.run(|fetch| sread::code(chain, account, fetch)),
            |_| false,
        )
    }
}
