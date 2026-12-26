//! Which entry of a catalog to take (docs/catalog-feed.md, *An entry*).

use crate::state1::storage;

use super::{Catalog, Coverage, Dataset, Entry, Status, unknown_kinds};

/// What is read of the state at a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// An account's nonce, balance, storage root and code hash.
    Accounts,
    /// Its storage slots.
    Storage,
    /// Its code.
    Code,
}

/// The blocks that entries cover ([`View::covered`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Covered<'a> {
    /// The first and the last block of each range that is complete, in order and apart.
    pub ranges: Vec<(u64, u64)>,
    /// The entries that still grow, with their first block. Each covers what is up to the
    /// block that it has got to, which only its own records say: one that is ahead says
    /// nothing of another.
    pub growing: Vec<(u64, &'a Entry)>,
}

/// A catalog's entries for one chain, as they stand at a time.
///
/// Every answer is where to look, by the publisher's claim. Where an entry and the dataset's
/// own origin record disagree, the origin record counts. `None`, or no entry, says that this
/// catalog names no place, not that there is nothing: the caller asks its other sources.
#[derive(Debug, Clone, Copy)]
pub struct View<'a> {
    catalog: &'a Catalog,
    chain: u64,
    /// Days since 1970-01-01.
    today: u64,
}

impl<'a> View<'a> {
    /// `now`: unix seconds.
    pub fn new(catalog: &'a Catalog, chain: u64, now: u64) -> Self {
        Self {
            catalog,
            chain,
            today: now / 86_400,
        }
    }

    /// The entries of `dataset` this crate can read: live ones first, then ended, then
    /// retiring ones until the day they are paid for, each in the catalog's order.
    ///
    /// For **tx1** ask one after the other: a transaction is missing only when all miss. For
    /// **addr1** read all, join the results and keep each transaction once. Both say something
    /// of the blocks [`Self::covered`] alone, and that only if nothing is [`Self::unread`].
    pub fn entries(&self, dataset: Dataset) -> Vec<&'a Entry> {
        let mut out: Vec<&Entry> = self
            .catalog
            .entries
            .iter()
            .filter(|e| self.stands(e, dataset) && unknown_kinds(e).is_empty())
            .collect();
        out.sort_by_key(|e| match e.status {
            Status::Live => 0,
            Status::Ended => 1,
            Status::Retiring => 2,
        });
        out
    }

    /// Whether an entry is one of this chain's for `dataset`, and not retired yet.
    fn stands(&self, e: &Entry, dataset: Dataset) -> bool {
        let paid = || e.paid_until.is_none_or(|day| self.today <= day);
        e.chain == self.chain && e.dataset == dataset && (e.status != Status::Retiring || paid())
    }

    /// Whether the catalog has an entry of `dataset` that needs a newer version of this
    /// crate. A miss in the entries read, or a list joined from them, is then not complete.
    /// (An entry with an unknown status counts for every chain: the catalog's reader keeps
    /// only its name.)
    pub fn unread(&self, dataset: Dataset) -> bool {
        let skipped = format!("{} (", dataset.name());
        self.catalog
            .entries
            .iter()
            .any(|e| self.stands(e, dataset) && !unknown_kinds(e).is_empty())
            || self.catalog.skipped.iter().any(|s| s.starts_with(&skipped))
    }

    /// The blocks that the [`Self::entries`] of blocks1, tx1 or addr1 cover; `None` for the
    /// other datasets, whose entries are no ranges of blocks. A miss, or a list, says nothing
    /// of any other block: name those as not covered. An entry that is not live and does not
    /// say where it ended adds nothing here, though it is worth a read.
    pub fn covered(&self, dataset: Dataset) -> Option<Covered<'a>> {
        if !matches!(dataset, Dataset::Blocks1 | Dataset::Tx1 | Dataset::Addr1) {
            return None;
        }
        let (mut closed, mut growing) = (vec![], vec![]);
        for e in self.entries(dataset) {
            match e.coverage {
                // Also one that names a last block, against the format: it may not be there yet.
                Coverage::Blocks { first, .. } if e.status == Status::Live => {
                    growing.push((first, e));
                }
                Coverage::Blocks {
                    first,
                    last: Some(last),
                } => closed.push((first, last)),
                _ => {}
            }
        }
        closed.sort();
        let mut ranges: Vec<(u64, u64)> = vec![];
        for (first, last) in closed {
            match ranges.last_mut() {
                Some((_, end)) if first <= end.saturating_add(1) => *end = last.max(*end),
                _ => ranges.push((first, last)),
            }
        }
        Some(Covered { ranges, growing })
    }

    /// The blocks1 entry that holds block `n`. One that is not live and does not say where it
    /// ended comes after all others.
    pub fn block(&self, n: u64) -> Option<&'a Entry> {
        let list = self.entries(Dataset::Blocks1);
        let holds = |e: &&Entry| match e.coverage {
            Coverage::Blocks { first, last } => first <= n && reaches(e, last, n),
            _ => false,
        };
        let mut fit = list.into_iter().filter(holds);
        let first = fit.next()?;
        if !open_end(first) {
            return Some(first);
        }
        fit.find(|e| !open_end(e)).or(Some(first))
    }

    /// The state1 entry for `part` of the state at block `n`: the one with the newest base at
    /// or below `n` that has it. A live entry may not have reached `n` yet: only its version
    /// record says. One that is not live and does not say where it ended comes after all others,
    /// except at its base, where it ranks like them.
    pub fn state(&self, n: u64, part: Part) -> Option<&'a Entry> {
        let after = |e: &Entry, last: Option<u64>| reaches(e, last, n) && follows(e, part);
        let fits = |e: &Entry| match e.coverage {
            Coverage::State { base, last, .. } => {
                has(e, part) && (n == base || (n > base && after(e, last)))
            }
            _ => false,
        };
        let at_base = |e: &Entry| matches!(e.coverage, Coverage::State { base, .. } if base == n);
        self.newest_base(|e| fits(e) && (at_base(e) || !open_end(e)))
            .or_else(|| self.newest_base(fits))
    }

    /// The state1 entry for `part` of the newest state: the live one with the newest base,
    /// if it is followed.
    pub fn newest_state(&self, part: Part) -> Option<&'a Entry> {
        self.newest_base(|e| e.status == Status::Live && has(e, part) && follows(e, part))
    }

    fn newest_base(&self, fits: impl Fn(&Entry) -> bool) -> Option<&'a Entry> {
        let base = |e: &Entry| match e.coverage {
            Coverage::State { base, .. } => base,
            _ => 0,
        };
        self.entries(Dataset::State1)
            .into_iter()
            .filter(|e| fits(e))
            // The first among equals.
            .reduce(|a, b| if base(b) > base(a) { b } else { a })
    }

    /// The lc1 entry for a light client that starts in sync-committee period `period`.
    pub fn light_client(&self, period: u64) -> Option<&'a Entry> {
        self.entries(Dataset::Lc1)
            .into_iter()
            .find(|e| matches!(e.coverage, Coverage::Periods { first } if first <= period))
    }

    /// The entry with the newest blocks.
    pub fn head(&self) -> Option<&'a Entry> {
        self.entries(Dataset::Head)
            .into_iter()
            .find(|e| e.status == Status::Live)
    }
}

/// Whether an entry with this `last` may have block `n`, above its first. A live one grows,
/// also if it names a last block against the format.
fn reaches(e: &Entry, last: Option<u64>, n: u64) -> bool {
    e.status == Status::Live || last.is_none_or(|l| n <= l)
}

/// Whether an entry no longer grows and does not say where it ended.
fn open_end(e: &Entry) -> bool {
    e.status != Status::Live
        && matches!(
            e.coverage,
            Coverage::Blocks { last: None, .. } | Coverage::State { last: None, .. }
        )
}

/// Whether a state1 entry has records of `part` at all: a base may be the accounts' only. A
/// read of a slot starts at its account's companion record, one of code at the code's.
pub(super) fn has(e: &Entry, part: Part) -> bool {
    let kind = match part {
        Part::Accounts => return true,
        Part::Storage => storage::KIND_COMPANION,
        Part::Code => storage::KIND_CODE,
    };
    e.kinds.contains(&u64::from(kind))
}

/// Whether an entry's versions after its base have `part`. A slot and a code are proved
/// against their account, and a new code is stored by a publisher that follows storage.
fn follows(e: &Entry, part: Part) -> bool {
    match e.coverage {
        Coverage::State {
            accounts, storage, ..
        } => accounts && (storage || part == Part::Accounts),
        _ => false,
    }
}
