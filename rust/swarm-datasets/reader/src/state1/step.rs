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
//!   [`SlotRead::at_version`] and [`CodeRead::at_version`] go on from it to the account's
//!   slots and code at that block ([`super::svread`]).
//!
//! A step keeps only the records it asked for (and those offered ahead, below), and runs
//! the reader of [`super::read`] over them: each run stops at the first record not fed yet, which is what `next` asks for.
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
//! - In a [`CodeRead`] at a version, a record of a slice's small codes that is empty or of
//!   another height than the index above it says ([`super::codes::CodeTreeMismatch`]) may be
//!   right, and the index wrong. (An index that leads to a wrong leaf of the right height is
//!   not noticed: the code is then not in that slice, and is looked for in its record.)
//!
//! An ended step drops its records and refuses everything after: the caller starts again
//! from other sources, with a new [`OpenBase`] for a [`StateRead`] that ended (its crown is a
//! suspect). Any other refusal concerns the record just fed, which is not kept: the caller
//! may fetch it again elsewhere and feed that copy.
//!
//! Each `feed` runs the read from its first record, so a read of n records runs it about n
//! times; `next` answers from the last run until the read is done. Most reads are short (an
//! open is two to five records, a mainnet-cut read two and up, about ten at most), so this
//! is kept simple. The exception is a read at a version, whose wave is a hundred records
//! and more: its work grows with their square.
//!
//! For those, a caller that holds records of the wave already hands them over with `offer`
//! ([`VersionRead::offer`], [`SlotRead::offer`], [`CodeRead::offer`]), which stores a
//! record without a run; the step then also keeps records it has not asked for yet. An
//! offered record is checked when a run reaches it, and such a run cannot tell an offered
//! record from the fed one. So **a step that was offered any record is over at its first
//! refusal**: `feed` ends it whatever the refusal ([`read_over`] holds), and after a
//! refusal out of `next`, which cannot end a step, the caller drops it all the same. Either
//! way every record given, offered or fed, is suspect, and the read starts again from other
//! sources.

use super::account::Account;
use super::codes::CodeTreeMismatch;
use super::read::{Base, RootMismatch};
use super::records::{MAX_RECORD, Origin, id};
use super::sproof::code_needed;
use super::sread::{self, Code, StorageMismatch};
use super::storage;
use super::vread::OpenVersion;
use crate::alloy_primitives::{B256, U256, keccak256};
use anyhow::{Result, bail, ensure};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};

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
    /// A record was stored by [`Self::offer`]: a refusal can no longer be laid at the door
    /// of the record fed, and ends the step.
    offered: bool,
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

    /// Stores a record the caller holds already, before the read asks for it and without
    /// running the read: [`Self::feed`] runs it once for every record, which a caller that
    /// holds a whole wave pays for with the square of their number. Nothing is checked
    /// here. A record offered is checked when a run reaches it, and that run cannot tell it
    /// from the record fed: from the first offer on, any refusal of [`Self::feed`] ends the
    /// step, and a refusal out of `next` leaves the caller nothing but to drop it (the
    /// module's doc). An oversized payload and one for an ended step are dropped; a record
    /// already held is kept.
    fn offer(&mut self, id: B256, payload: Vec<u8>) {
        if payload.len() > MAX_RECORD || self.ended.is_some() || self.records.contains_key(&id) {
            return;
        }
        self.records.insert(id, payload);
        self.offered = true;
        // The record the last run stopped at may be this one.
        self.want = None;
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
            Err(e) if ends(&e) || self.offered => {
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
        let rec = self.fed.records.get(&id)?;
        let (version, m7, codes_from) = super::versions::decode_any_version(rec).ok()?;
        Some(OpenVersion {
            chain: self.chain,
            state_root: self.state_root,
            version,
            m7,
            codes_from,
        })
    }

    /// Hands over a record the caller holds already, one of [`Self::wave`], before the
    /// read asks for it and without running the read. It is checked when a run reaches
    /// it, and from then on the step is over at its first refusal (the module's doc):
    /// every record given, offered or fed, is suspect.
    pub fn offer(&mut self, id: B256, payload: Vec<u8>) {
        self.fed.offer(id, payload);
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

    /// Hands over a record the caller holds already, one of [`Self::wave`], before the
    /// read asks for it and without running the read. It is checked when a run reaches
    /// it, and from then on the step is over at its first refusal (the module's doc):
    /// every record given, offered or fed, is suspect.
    pub fn offer(&mut self, id: B256, payload: Vec<u8>) {
        self.fed.offer(id, payload);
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

/// Reading the code of an account proven at the base or at a version, step by step. Its code
/// record alone names it ([`sread::code`]); at a version whose slices have the small codes
/// (kind 49) those are searched before it, newest slice first ([`OpenVersion::code`]).
#[derive(Debug, Clone)]
pub struct CodeRead {
    chain: u64,
    account: Account,
    version: Option<OpenVersion>,
    /// The slices of the cover searched to their end without the code: not searched again,
    /// since every run hashes each code of the leaves it reads. And those given up
    /// ([`Self::skip`]).
    pub(super) without: BTreeSet<usize>,
    fed: Fed,
}

impl CodeRead {
    pub fn new(base: Base, account: Account) -> Self {
        Self {
            chain: base.chain,
            account,
            version: None,
            without: BTreeSet::new(),
            fed: Fed::default(),
        }
    }

    /// The code of an account proven at `version`, which a done [`VersionRead`] gives.
    pub fn at_version(version: OpenVersion, account: Account) -> Self {
        Self {
            chain: version.chain,
            account,
            version: Some(version),
            without: BTreeSet::new(),
            fed: Fed::default(),
        }
    }

    /// The account whose code this read proves, as [`CodeRead::new`] took it.
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// The slices of the cover left to search for the code, newest first.
    fn slices(&self) -> impl Iterator<Item = usize> + '_ {
        let n = match &self.version {
            Some(v) if code_needed(&self.account).is_some() => v.code_slices(),
            _ => 0,
        };
        (0..n).filter(|i| !self.without.contains(i))
    }

    /// Whether slice `i` has the code, as far as `fed` goes, and how many of its records the
    /// search has asked for.
    fn slice(&self, v: &OpenVersion, i: usize, fed: &Fed) -> Result<(Need<Option<Vec<u8>>>, u32)> {
        let mut depth = 0;
        let need = fed.run(|fetch| {
            v.small_code(i, &self.account.code_hash, &mut |id| {
                depth += 1;
                fetch(id)
            })
        })?;
        Ok((need, depth))
    }

    /// Searches the slices left as far as `fed` goes, and says which of them it searched to
    /// their end without the code. All of them go down their trees
    /// together: the records asked for next are those highest up, so that a caller that
    /// fetches them at once makes one round trip for each height, not for each slice.
    fn search(&self, fed: &Fed) -> Result<(Search, Vec<usize>)> {
        let mut asked: Vec<(u32, B256)> = vec![];
        let mut ended = vec![];
        if let Some(v) = &self.version {
            for i in self.slices() {
                match self.slice(v, i, fed)? {
                    (Need::Done(Some(c)), _) => return Ok((Search::Found(c), ended)),
                    (Need::Done(None), _) => ended.push(i),
                    (Need::Record(id), depth) => asked.push((depth, id)),
                }
            }
        }
        let depth = asked.iter().map(|(d, _)| *d).min().unwrap_or(0);
        asked.retain(|(d, _)| *d == depth);
        let ids = asked.into_iter().map(|(_, id)| id).collect();
        Ok((Search::At { ids, depth }, ended))
    }

    /// What the read needs next, and the slices [`Self::search`] ended.
    fn run(&self, fed: &Fed) -> Result<(Need<Code>, Vec<usize>)> {
        let (search, ended) = self.search(fed)?;
        let need = match search {
            Search::Found(c) => Need::Done(Code::Inline(c)),
            Search::At { ids, .. } => match ids.first() {
                Some(id) => Need::Record(*id),
                None => fed.run(|fetch| sread::code(self.chain, &self.account, fetch))?,
            },
        };
        Ok((need, ended))
    }

    /// The records of the slices' small codes a caller may fetch at once and feed as `next`
    /// asks for them, each time `next` asks for one it has not fetched: at first every
    /// slice's root ([`OpenVersion::code_wave`]). Below the roots the code record is among
    /// them: most codes are not in the slices and have one, so it does not cost those a round
    /// trip after the search. It need not be there, and may not be asked for. Empty at the
    /// base, at a version whose slices have no small codes, and once the search is over: the
    /// code record, if there is one, follows.
    pub fn wave(&self) -> Vec<B256> {
        match self.search(&self.fed) {
            Ok((Search::At { mut ids, depth }, _)) => {
                if depth > 1 {
                    ids.push(storage::id::code(self.chain, &self.account.code_hash));
                }
                ids
            }
            _ => vec![],
        }
    }

    /// Hands over a record the caller holds already, one of [`Self::wave`], before the
    /// read asks for it and without running the read. It is checked when a run reaches
    /// it, and from then on the step is over at its first refusal (the module's doc):
    /// every record given, offered or fed, is suspect.
    pub fn offer(&mut self, id: B256, payload: Vec<u8>) {
        self.fed.offer(id, payload);
    }

    /// The next record to fetch, or the code (for long code, the chunks to fetch and check
    /// with [`super::sread::check_code_chunks`]). The chunk list is tied to the code hash
    /// only by that check: if it fails, the code record or a chunk is wrong, and the read
    /// starts again with a new `CodeRead` from another source.
    pub fn next(&self) -> Result<Need<Code>> {
        self.fed.next(|fed| Ok(self.run(fed)?.0))
    }

    /// Gives up the slices whose search needs record `id`, which `next` asked for and the
    /// caller cannot get, or got only as `feed` refused it without ending the step: the code
    /// may be in another, or have a record of its own, as every code of more than 255 bytes
    /// has. Whatever is found is checked by its hash. `false`, with nothing given up, for
    /// the code record, after which there is nowhere to look. If that one is not to be had
    /// either, the code may have been in a slice given up.
    pub fn skip(&mut self, id: B256) -> Result<bool> {
        let next = self.next()?;
        ensure!(
            matches!(next, Need::Record(want) if want == id),
            "state1: record {id} given up, the read did not ask for it"
        );
        let Some(v) = &self.version else {
            return Ok(false);
        };
        let mut lost = vec![];
        for i in self.slices() {
            if matches!(self.slice(v, i, &self.fed)?.0, Need::Record(want) if want == id) {
                lost.push(i);
            }
        }
        let any = !lost.is_empty();
        self.without.extend(lost);
        // The read goes on at another record.
        self.fed.want = None;
        if let Need::Record(id) = self.next()? {
            self.fed.want = Some(id);
        }
        Ok(any)
    }

    /// Hands over the payload of the record `next` asked for. Records of a tree of small codes
    /// that do not fit together ([`CodeTreeMismatch`]) end the step ([`read_over`]); any other
    /// refusal concerns the record fed.
    pub fn feed(&mut self, id: B256, payload: Vec<u8>) -> Result<()> {
        let mut fed = std::mem::take(&mut self.fed);
        let over = |e: &anyhow::Error| e.is::<CodeTreeMismatch>();
        // Of the last run, which had the record.
        let ended = RefCell::new(vec![]);
        let run = |fed: &Fed| {
            let (need, slices) = self.run(fed)?;
            *ended.borrow_mut() = slices;
            Ok(need)
        };
        let done = fed.feed(id, payload, run, over);
        if done.is_ok() {
            self.without.extend(ended.into_inner());
        }
        self.fed = fed;
        done
    }
}

/// How far the search of the slices' small codes is.
enum Search {
    Found(Vec<u8>),
    /// The records it needs next, none when no slice has the code.
    At {
        ids: Vec<B256>,
        /// How far down the trees these are: 1 for the roots.
        depth: u32,
    },
}
