//! Where the datasets are: the catalog of a publisher (eth2swarm's docs/catalog-feed.md), a
//! JSON file in a Swarm feed. It names the owner and the range of each dataset. **It is the
//! publisher's claim of where to look, never a proof of what is there**: every record is
//! verified by its dataset's reader, whoever the catalog names. So a wrong catalog can hide
//! data; name an index (tx1, addr1) that leaves entries out, or adds ones that no block can
//! show (addr1's `TRACE`); and name batches that are not the datasets'. It cannot forge a
//! block or a balance. It holds no light-client checkpoint, on purpose: that one the reader trusts.
//!
//! - [`Source`] is the setting: the feed this crate ships ([`DEFAULT_FEED`]), another feed, a
//!   catalog given in full, or none. One replaces the other, they are never mixed.
//! - [`Catalogs`] keeps the newest catalog read of each feed, and says when to read again. It
//!   starts from the copy of the default feed's catalog shipped here.
//! - [`FeedRead`] reads a feed's newest update, step by step for a caller that fetches.
//! - [`View`] says which entry to take for what.

mod choose;
mod read;
mod setting;

pub use choose::{Covered, Part, View};
pub use read::{Answer, FeedRead, Kept, Need};

use crate::alloy_primitives::{Address, address};
pub use ethswarm_format::catalog::{
    Catalog, Coverage, Dataset, Entry, MAX_FILE, Moved, Status, TOPIC, format_day, parse,
};
use std::collections::BTreeMap;

/// The owner of the feed read when nothing else is set: eth2swarm's, for mainnet, with every
/// dataset this crate reads.
pub const DEFAULT_FEED: Address = address!("ddb31d6304da1c5c0a4df96c72ee373ea4103fdb");
/// Its newest update when this copy was made, and the file.
const DEFAULT_INDEX: u64 = 0;
const DEFAULT_FILE: &[u8] = include_bytes!("default.json");

/// How many feeds are kept beside the one set, the one it moved to and the default. A feed's
/// owner can name another one to move to in every update.
const OTHERS: usize = 8;

/// Seconds after a successful read until the feed is read again.
pub const DAILY: u64 = 24 * 3600;
/// Seconds after any try until the next one, when records are missing or a read failed.
pub const HOURLY: u64 = 3600;

/// The record kinds this crate knows in a dataset. An entry that lists another one is not
/// taken ([`View::entries`]): it needs a newer reader. Not the format crate's
/// `Entry::unknown_kinds`, whose list is of that crate's own version. A kind is added with its reader. (lc1's
/// 34 and 46 are a postage publisher's word beside its proofs, which no reader here needs.)
pub fn known_kinds(dataset: Dataset) -> &'static [u64] {
    match dataset {
        // update, finality, optimistic, summaries, bootstrap; a postage publisher's proofs,
        // fill levels and batch lists.
        Dataset::Lc1 => &[16, 17, 18, 19, 20, 31, 34, 46],
        // header, origin, group, period, end, and the header with packed files.
        Dataset::Blocks1 => &[11, 12, 13, 14, 15, 28],
        // addr1's head record, and tx1's slice and bucket.
        Dataset::Tx1 => &[6, 9, 10],
        Dataset::Addr1 => &[4, 5, 6],
        // The base, its storage and code; the versions of accounts and of storage, with the
        // small codes packed (48, 49).
        Dataset::State1 => &[
            21, 22, 23, 24, 25, 26, 30, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 47, 48, 49,
        ],
        // lc1's optimistic records, blocks1's tip records, plain and packed.
        Dataset::Head => &[18, 27, 29],
        // No reader here reads eth2swarm's control1: no entry of it is taken.
        Dataset::Control1 => &[],
    }
}

/// Which catalog to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The feed of this owner, under the topic [`TOPIC`].
    Feed(Address),
    /// This catalog, as it is: no feed is read.
    Fixed(Catalog),
    /// None: nothing is looked for on Swarm.
    Off,
}

impl Default for Source {
    fn default() -> Self {
        Self::Feed(DEFAULT_FEED)
    }
}

/// The kinds an entry lists that this crate does not know.
pub(crate) fn unknown_kinds(e: &Entry) -> Vec<u64> {
    let known = known_kinds(e.dataset);
    let mut out = e.kinds.clone();
    out.retain(|k| !known.contains(k));
    out
}

/// The catalog in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Current<'a> {
    pub catalog: &'a Catalog,
    /// The feed it is from: its owner and the update's index. `None` for a given catalog.
    pub feed: Option<(Address, u64)>,
    /// When its feed was last read, unix seconds. `None` for a given catalog, and for the
    /// shipped copy until the feed was read.
    pub at: Option<u64>,
}

/// The catalogs read so far, and which one is in use.
///
/// To bring it up to date when [`Self::due`] says so: run the read of [`Self::start`], hand
/// it to [`Self::finish`], and do the same with the read that one may give.
#[derive(Debug, Clone)]
pub struct Catalogs {
    source: Source,
    kept: BTreeMap<Address, Kept>,
    /// When the feed was last tried, unix seconds.
    tried: Option<u64>,
}

impl Catalogs {
    /// Starts from what the caller saved ([`Self::kept`]), and from the shipped copy of the
    /// default feed where that is newer.
    pub fn new(source: Source, saved: impl IntoIterator<Item = (Address, Kept)>) -> Self {
        let mut c = Self {
            source,
            kept: BTreeMap::new(),
            tried: None,
        };
        if let Ok(shipped) = Kept::new(DEFAULT_INDEX, DEFAULT_FILE.to_vec(), None) {
            c.keep(DEFAULT_FEED, shipped);
        }
        for (owner, k) in saved {
            c.keep(owner, k);
        }
        c.prune();
        c
    }

    /// Never back to an older update; the same one read again counts as read later.
    fn keep(&mut self, owner: Address, new: Kept) {
        match self.kept.get_mut(&owner) {
            Some(old) if old.index > new.index => {}
            Some(old) if old.index == new.index => old.at = old.at.max(new.at),
            _ => {
                self.kept.insert(owner, new);
            }
        }
    }

    /// Drops the feeds beyond [`OTHERS`], the one read longest ago first.
    fn prune(&mut self) {
        let mut stay = vec![DEFAULT_FEED];
        if let Source::Feed(owner) = self.source {
            stay.push(owner);
            stay.extend(self.next_of(owner));
        }
        let mut others: Vec<_> = self
            .kept
            .iter()
            .filter(|(owner, _)| !stay.contains(owner))
            .map(|(owner, k)| (k.at, *owner))
            .collect();
        others.sort();
        for (_, owner) in others.iter().rev().skip(OTHERS) {
            self.kept.remove(owner);
        }
    }

    /// The feed that the catalog kept of `owner`'s says replaces it.
    fn next_of(&self, owner: Address) -> Option<Address> {
        moved(owner, self.kept.get(&owner)?.catalog())
    }

    pub fn source(&self) -> &Source {
        &self.source
    }

    /// Changes the setting at once. What was read of other feeds stays kept,
    /// unused, but only of the last few ([`Self::kept`]).
    pub fn set_source(&mut self, source: Source) {
        if source != self.source {
            self.source = source;
            self.tried = None;
        }
    }

    /// What to save, by the feed's owner: the feed set, the one it moved to, the default, and
    /// of the others the few read last. A feed that is dropped starts again as an unknown one.
    pub fn kept(&self) -> impl Iterator<Item = (&Address, &Kept)> {
        self.kept.iter()
    }

    /// The catalog in use: the one given, or the newest known of the feed set, or of the feed
    /// that one says it moved to. `None` when off, and for a feed nothing was read of yet.
    pub fn current(&self) -> Option<Current<'_>> {
        let owner = match &self.source {
            Source::Off => return None,
            Source::Fixed(catalog) => {
                return Some(Current {
                    catalog,
                    feed: None,
                    at: None,
                });
            }
            Source::Feed(owner) => *owner,
        };
        let first = self.kept.get(&owner)?;
        let next = self
            .next_of(owner)
            .and_then(|o| Some((o, self.kept.get(&o)?)));
        let (owner, k) = next.unwrap_or((owner, first));
        Some(Current {
            catalog: k.catalog(),
            feed: Some((owner, k.index)),
            at: k.at,
        })
    }

    /// Whether to read the feed at `now` (unix seconds): when it was never read, a day after
    /// the last read, and after an hour when records are `missing` (single misses are routine:
    /// a hash tx1 does not hold) or the feed it moved to was never read. Never within an hour
    /// of the last try, as far as this value knows of one: tries are not saved, and are
    /// forgotten with a change of the setting; then only the last read that went well counts.
    pub fn due(&self, now: u64, missing: bool) -> bool {
        // A time after `now` is from a clock that was wrong: it holds nothing back.
        let within = |t: u64, s: u64| t <= now && now - t < s;
        let Source::Feed(owner) = self.source else {
            return false;
        };
        if self.tried.is_some_and(|t| within(t, HOURLY)) {
            return false;
        }
        // A move not made yet is tried again as after a read that failed.
        let next = self.next_of(owner);
        let moving = next.is_some_and(|next| !self.kept.contains_key(&next));
        let wait = if missing || moving { HOURLY } else { DAILY };
        let at = self.current().and_then(|c| c.at);
        !at.is_some_and(|t| within(t, wait))
    }

    /// The read of the feed set, from the newest update known on; `None` without a feed.
    /// `now` counts as the last try.
    pub fn start(&mut self, now: u64) -> Option<FeedRead> {
        let Source::Feed(owner) = self.source else {
            return None;
        };
        self.tried = Some(now);
        Some(self.read(owner))
    }

    fn read(&self, owner: Address) -> FeedRead {
        FeedRead::new(owner, self.kept.get(&owner).map(|k| k.index))
    }

    /// Takes a read that was run, and gives the one to run after it: that of the feed the one
    /// set has moved to, if this crate knows its format. One step only, and also when the
    /// first feed could not be read but a catalog kept of it names the move. A read that is
    /// not done counts as failed.
    pub fn finish(&mut self, read: FeedRead, now: u64) -> Option<FeedRead> {
        let owner = read.owner();
        match read.answer() {
            Some(Answer::New(mut k)) => {
                k.at = Some(now);
                self.keep(owner, k);
            }
            Some(Answer::Unchanged) => {
                if let Some(k) = self.kept.get_mut(&owner) {
                    k.at = Some(now);
                }
            }
            Some(Answer::Absent) | None => {}
        }
        self.prune();
        if self.source != Source::Feed(owner) {
            return None;
        }
        Some(self.read(self.next_of(owner)?))
    }
}

/// The feed that `owner`'s catalog says replaces it, if its topic is the one known here.
fn moved(owner: Address, catalog: &Catalog) -> Option<Address> {
    let m = catalog.moved_to.as_ref()?;
    (m.topic == TOPIC && m.owner != owner).then_some(m.owner)
}

#[cfg(test)]
mod tests;
