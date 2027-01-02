//! Verifying a blocks1 header without I/O (`docs/blocks1.md`, "Reading a header"): the
//! decisions and checks of the reader, which its callers drive with their own reads.
//!
//! A [`Trusted`] holds what every check ends at: a block the light client verified (or the
//! last block of an ended dataset), and the headers verified against it. For block `n` the
//! caller asks [`Trusted::route`]: by its period record, or by walking parent hashes. A walk
//! is a loop of [`Trusted::walk`], which says what to read next ([`Need`]), and
//! [`Trusted::feed_group`] or [`Trusted::feed_header`], which check what was read against
//! the header verified above it and keep it, until the walk reaches `n`.
//!
//! The reader never probes: it asks for a period or group record only once a record put
//! after it is known to exist.
//!
//! From Gloas on a block is proven by the entry of the **next** block's slot (`docs/blocks1.md`,
//! "Gloas"): [`Trusted::route`] then answers [`Route::Child`], the caller reads the next
//! block's header record (it exists: the block is below the trusted one, and header records
//! are put in order), and [`Trusted::route_child`] and [`Trusted::check_period_child`] take
//! it. That record only says where the entry is; what it claims is checked against the entry.

use std::collections::BTreeMap;

use crate::alloy_consensus::Header;
use crate::alloy_primitives::{B256, keccak256};
use crate::alloy_rlp::Decodable;
use anyhow::{Context, Result, ensure};

use super::beacon::{BeaconEras, ENTRY_SIZE, Entry, Fork, SLOTS_PER_PERIOD};
use super::layout::{Anchor, EndRecord, GROUP_BLOCKS, GroupRecord, HeaderRecord, PeriodRecord};
use crate::bmt::CHUNK_SIZE;

/// The most headers a [`Trusted`] keeps (a week of blocks is about 50,400); past it, the
/// highest below the trusted block go first (a walk goes down and stands on the lowest header
/// it kept), and a group just fed is kept whole, so a walk always moves on.
pub const VERIFIED_MAX: usize = 1 << 16;

/// Header record `n` decoded and checked to hold block `n` under the anchor its era needs, with
/// its block hash. Not yet tied to the chain: that is [`Trusted`]'s.
pub fn header_record(eras: &BeaconEras, n: u64, payload: &[u8]) -> Result<(HeaderRecord, B256)> {
    let rec = HeaderRecord::decode(payload, n)?;
    let anchor = eras.anchor_for(n, rec.header.timestamp)?;
    ensure!(
        rec.anchor == anchor,
        "header record {n} names anchor {:?}, its era's is {anchor:?}",
        rec.anchor
    );
    let hash = rec.hash();
    Ok((rec, hash))
}

/// The headers of group `group`'s file, oldest first, with their hashes: each in canonical
/// RLP, numbered as the record says, each the parent of the next, as many as the record says.
pub fn group_headers(group: u64, rec: &GroupRecord, file: &[u8]) -> Result<Vec<(Header, B256)>> {
    let mut buf = file;
    let mut out: Vec<(Header, B256)> = Vec::with_capacity(rec.count as usize);
    while !buf.is_empty() {
        let start = buf;
        let h = Header::decode(&mut buf).context("group file: a header")?;
        let rlp = &start[..start.len() - buf.len()];
        let hash = keccak256(rlp);
        ensure!(
            crate::alloy_rlp::encode(&h) == rlp,
            "group {group}: header {} not in canonical RLP",
            h.number
        );
        let expected = rec.first_block + out.len() as u64;
        ensure!(
            h.number == expected,
            "group {group}: block {} where {expected} belongs",
            h.number
        );
        if let Some((_, prev)) = out.last() {
            ensure!(
                h.parent_hash == *prev,
                "group {group}: block {} does not follow",
                h.number
            );
        }
        out.push((h, hash));
    }
    ensure!(
        out.len() == rec.count as usize,
        "group {group}: {} headers, its record says {}",
        out.len(),
        rec.count
    );
    Ok(out)
}

/// The leaf of a period proofs file that holds `slot`'s entry, and the entry's offset in it.
pub fn entry_leaf(slot: u64) -> (u64, usize) {
    let offset = (slot % SLOTS_PER_PERIOD) as usize * ENTRY_SIZE;
    ((offset / CHUNK_SIZE) as u64, offset % CHUNK_SIZE)
}

/// Checks that block `n` with hash `hash` at `slot` is in period record `rec`, and that the
/// entry for `slot` in `leaf` (its proofs-file leaf, [`entry_leaf`]) ties it to
/// `block_summary_root`. For a block before Gloas only: a Gloas block takes
/// [`check_child_entry`].
pub fn check_entry(
    eras: &BeaconEras,
    rec: &PeriodRecord,
    leaf: &[u8],
    n: u64,
    hash: &B256,
    slot: u64,
    block_summary_root: &B256,
) -> Result<()> {
    ensure!(
        !eras.proves_parent(slot),
        "block {n} is a Gloas block (slot {slot}): the entry of its own slot proves the block \
         before it, its own proof is the entry of the next block's slot"
    );
    check_entry_at(eras, rec, leaf, n, n, hash, slot, block_summary_root)
}

/// Checks a Gloas block `n` with hash `hash` through the entry of `child_slot`, the slot of
/// block `n + 1`: the beacon block of that slot builds on `hash` (its bid's
/// `parent_block_hash`), so `hash` is the execution block before it. `rec` is the record of
/// `child_slot`'s period, which must hold block `n + 1`, and `leaf` the proofs-file leaf of
/// `child_slot` ([`entry_leaf`]). Block `n`'s own slot must be a Gloas slot before
/// `child_slot`: a block before Gloas is proven by its own slot's entry.
#[allow(clippy::too_many_arguments)]
pub fn check_child_entry(
    eras: &BeaconEras,
    rec: &PeriodRecord,
    leaf: &[u8],
    n: u64,
    hash: &B256,
    slot: u64,
    child_slot: u64,
    block_summary_root: &B256,
) -> Result<()> {
    ensure!(
        eras.proves_parent(slot),
        "block {n} (slot {slot}) is before Gloas: its proof is the entry of its own slot"
    );
    let next = n.checked_add(1).context("no block after the last number")?;
    ensure!(
        child_slot > slot,
        "block {next}'s slot {child_slot} is not after block {n}'s slot {slot}"
    );
    check_entry_at(
        eras,
        rec,
        leaf,
        n,
        next,
        hash,
        child_slot,
        block_summary_root,
    )
}

/// Checks `hash`, block `n`'s, against the entry of `slot`, the slot of block `held` (`n`, or
/// from Gloas on `n + 1`), which period record `rec` must hold.
#[allow(clippy::too_many_arguments)]
fn check_entry_at(
    eras: &BeaconEras,
    rec: &PeriodRecord,
    leaf: &[u8],
    n: u64,
    held: u64,
    hash: &B256,
    slot: u64,
    block_summary_root: &B256,
) -> Result<()> {
    ensure!(
        rec.anchor == Anchor::HistoricalSummaries,
        "period {} names anchor {:?}, its era's is historical summaries",
        rec.period,
        rec.anchor
    );
    ensure!(
        rec.period == slot / SLOTS_PER_PERIOD,
        "period {}'s record for a block of slot {slot}",
        rec.period
    );
    ensure!(
        (rec.first_block..=rec.last_block).contains(&held),
        "period {} holds blocks {} to {}, not {held}",
        rec.period,
        rec.first_block,
        rec.last_block
    );
    let (_, at) = entry_leaf(slot);
    ensure!(
        leaf.len() >= at + ENTRY_SIZE,
        "period {} proofs file too short",
        rec.period
    );
    let fork = eras
        .fork_at(slot)
        .with_context(|| format!("slot {slot} before Bellatrix"))?;
    // The entry of a Gloas slot proves the block before the slot's own, and only that.
    ensure!(
        (fork >= Fork::Gloas) == (held.checked_sub(1) == Some(n))
            && (held == n || held.checked_sub(1) == Some(n)),
        "block {n} against the entry of block {held}'s slot {slot} ({})",
        fork.name()
    );
    let entry = Entry::decode(&leaf[at..at + ENTRY_SIZE], rec.anchor, fork)?
        .with_context(|| format!("period {} has no entry for slot {slot}", rec.period))?;
    entry
        .verify_summaries(hash, slot, fork, block_summary_root)
        .with_context(|| format!("block {n}"))
}

/// How block `n` is verified ([`Trusted::route`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// By period record `period`: read it, then leaf `leaf` of its proofs file, and call
    /// [`Trusted::check_period`].
    Period { period: u64, slot: u64, leaf: u64 },
    /// A Gloas block, proven by the entry of the next block's slot: read header record
    /// `number` (block `n + 1`) and ask [`Trusted::route_child`].
    Child { number: u64 },
    /// By walking parent hashes: [`Trusted::walk`].
    Walk,
    /// Its period's record is out, but the `historical_summaries` given do not list the
    /// period: check them again ([`Trusted::set_summaries`]) and retry. The walk would cross a
    /// period whose record is out, which it never does.
    StaleSummaries { period: u64 },
    /// Before the dataset's first block or after the trusted one: nothing to read.
    OutOfWindow,
}

/// What a walk needs next ([`Trusted::walk`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Group record `g` and its file, for [`Trusted::feed_group`].
    Group(u64),
    /// Header record `m`, for [`Trusted::feed_header`].
    Header(u64),
    /// The block is verified.
    Done,
}

/// What the light client (`lc1`) has verified, which every check ends at, and the headers
/// verified against it: number → (hash, parent hash).
#[derive(Debug, Clone)]
pub struct Trusted {
    eras: BeaconEras,
    finalized: (u64, B256),
    /// The trusted block's slot.
    slot: u64,
    /// `block_summary_root` of every `historical_summaries` entry, from Capella's period on.
    block_summary_roots: Vec<B256>,
    /// Every period up to this one has its record out (`None`: none known yet).
    periods_known: Option<u64>,
    first_block: u64,
    verified: BTreeMap<u64, (B256, B256)>,
    /// The most headers `verified` keeps ([`VERIFIED_MAX`]).
    limit: usize,
}

impl Trusted {
    /// What every check ends at: block `finalized` (number and hash), a block the light
    /// client verified that the dataset holds, or, `ended`, the last block of an ended dataset
    /// ([`check_end`]). `record` is its header record's payload, checked against the hash;
    /// `first_block` the origin's.
    pub fn new(
        eras: BeaconEras,
        finalized: (u64, B256),
        record: &[u8],
        ended: bool,
        first_block: u64,
    ) -> Result<Self> {
        let (rec, hash) = header_record(&eras, finalized.0, record)?;
        ensure!(
            hash == finalized.1,
            "header record {} hashes to {hash}, the trusted hash is {}",
            finalized.0,
            finalized.1
        );
        ensure!(
            finalized.0 >= first_block,
            "the trusted block {} is before the dataset's first block {first_block}",
            finalized.0
        );
        // A period's record is put before the header record of the next period's first block,
        // and before the end record: every period before the trusted block's has its record,
        // and the trusted block's own once the dataset has ended.
        let slot = eras.slot_of(rec.header.timestamp)?;
        let at = slot / SLOTS_PER_PERIOD;
        let periods_known = if ended { Some(at) } else { at.checked_sub(1) };
        let mut verified = BTreeMap::new();
        verified.insert(finalized.0, (hash, rec.header.parent_hash));
        Ok(Self {
            eras,
            finalized,
            slot,
            block_summary_roots: Vec::new(),
            periods_known,
            first_block,
            verified,
            limit: VERIFIED_MAX,
        })
    }

    /// Keeps at most `limit` verified headers instead of [`VERIFIED_MAX`], evicting down to it
    /// now; at least a group's headers, the trusted block and one more, so that a walk alone on
    /// this `Trusted` keeps a fed group whole and always moves on.
    pub fn set_limit(&mut self, limit: usize) {
        self.limit = limit.max(GROUP_BLOCKS as usize + 2);
        let top = self.finalized.0;
        self.evict(top);
    }

    /// Down to the limit, from above: never the trusted block or `keep`, the header just
    /// kept (a walk goes down and stands on the lowest header it kept, so it always moves on).
    fn evict(&mut self, keep: u64) {
        let top = self.finalized.0;
        while self.verified.len() > self.limit {
            let k = *self
                .verified
                .keys()
                .rev()
                .find(|k| **k != top && **k != keep)
                .expect("above the limit, there is a header besides these two");
            self.verified.remove(&k);
        }
    }

    pub fn finalized(&self) -> (u64, B256) {
        self.finalized
    }

    pub fn first_block(&self) -> u64 {
        self.first_block
    }

    pub fn eras(&self) -> &BeaconEras {
        &self.eras
    }

    /// The `block_summary_root`s of `historical_summaries`, from Capella's period on, as the
    /// light client verified them. Replaces earlier ones; the walks are kept.
    pub fn set_summaries(&mut self, roots: Vec<B256>) {
        self.block_summary_roots = roots;
    }

    /// How block `n`, whose header record is `rec`, is verified.
    pub fn route(&self, n: u64, rec: &HeaderRecord) -> Result<Route> {
        ensure!(
            rec.header.number == n,
            "header record of block {}",
            rec.header.number
        );
        if n > self.finalized.0 || n < self.first_block {
            return Ok(Route::OutOfWindow);
        }
        if rec.anchor == Anchor::HistoricalSummaries {
            let slot = self.eras.slot_of(rec.header.timestamp)?;
            let period = slot / SLOTS_PER_PERIOD;
            if self.periods_known.is_some_and(|k| period <= k) {
                if self.eras.proves_parent(slot) {
                    // Its entry is at the next block's slot, in this period or a later one.
                    // The trusted block has no next block in reach: the walk ends on it at
                    // once.
                    return Ok(if n == self.finalized.0 {
                        Route::Walk
                    } else {
                        Route::Child { number: n + 1 }
                    });
                }
                return self.period_route(n, period, slot);
            }
        }
        // Every period before the trusted block's has its record out, so only blocks of its own
        // period are walked (and from Gloas on the last one before it, whose proof is in it:
        // `route_child`).
        self.check_walkable(n, self.eras.slot_of(rec.header.timestamp)?)?;
        Ok(Route::Walk)
    }

    /// Refuses a walk down to block `n` if its record's `slot` cannot be true. A slot holds at
    /// most one block, so a record whose timestamp is of another period than the trusted
    /// block's, or leaves too few slots for the blocks between the two, is false: refused
    /// here, not after a walk down to it.
    fn check_walkable(&self, n: u64, slot: u64) -> Result<()> {
        ensure!(
            slot / SLOTS_PER_PERIOD == self.slot / SLOTS_PER_PERIOD
                && self
                    .slot
                    .checked_sub(slot)
                    .is_some_and(|slots| self.finalized.0 - n <= slots),
            "block {n}'s record is of slot {slot}, the trusted block {} of slot {}",
            self.finalized.0,
            self.slot
        );
        Ok(())
    }

    /// The route through the record of `period`, which holds the entry of `slot` and proves
    /// block `n`: by it if the summaries list the period, else stale.
    fn period_route(&self, n: u64, period: u64, slot: u64) -> Result<Route> {
        let index = period
            .checked_sub(self.eras.capella_period)
            .with_context(|| {
                format!("block {n} of period {period} is from before Capella, its record names historical summaries")
            })?;
        Ok(if (index as usize) < self.block_summary_roots.len() {
            Route::Period {
                period,
                slot,
                leaf: entry_leaf(slot).0,
            }
        } else {
            Route::StaleSummaries { period }
        })
    }

    /// The slot of block `n + 1` from its header record's payload `child`, for a Gloas block
    /// `n` (header record `rec`): the record must be block `n + 1`'s and name `n` as its
    /// parent, in a later slot. Not verified beyond that: the entry of that slot is what
    /// proves `n`.
    fn child_slot(&self, n: u64, rec: &HeaderRecord, child: &[u8]) -> Result<u64> {
        let slot = self.eras.slot_of(rec.header.timestamp)?;
        ensure!(
            self.eras.proves_parent(slot),
            "block {n} is before Gloas: it is proven by its own slot's entry"
        );
        let number = n.checked_add(1).context("no block after the last number")?;
        let (next, _) = header_record(&self.eras, number, child)?;
        ensure!(
            next.header.parent_hash == rec.hash(),
            "header record {number} names parent {}, header record {n} hashes to {}",
            next.header.parent_hash,
            rec.hash()
        );
        let child_slot = self.eras.slot_of(next.header.timestamp)?;
        ensure!(
            child_slot > slot,
            "header record {number} is of slot {child_slot}, not after block {n}'s slot {slot}"
        );
        Ok(child_slot)
    }

    /// How a Gloas block `n` (header record `rec`) is verified, after [`Route::Child`]:
    /// `child` is the payload of header record `n + 1`. [`Route::Period`] then names the
    /// record and leaf of that block's slot, for [`Trusted::check_period_child`]; a block
    /// whose next block lies in a period without a record yet (the trusted block's) is walked
    /// to, by [`Trusted::walk_child`].
    pub fn route_child(&self, n: u64, rec: &HeaderRecord, child: &[u8]) -> Result<Route> {
        match self.route(n, rec)? {
            Route::Child { .. } => {}
            other => return Ok(other),
        }
        let child_slot = self.child_slot(n, rec, child)?;
        let period = child_slot / SLOTS_PER_PERIOD;
        if self.periods_known.is_some_and(|k| period <= k) {
            return self.period_route(n, period, child_slot);
        }
        self.check_walkable(n + 1, child_slot)?;
        Ok(Route::Walk)
    }

    /// Checks the Gloas block of header record `rec` through the entry of the next block's
    /// slot: `child` is the payload of that block's header record, `period` and `leaf` the
    /// period record and proofs-file leaf [`Trusted::route_child`] named.
    pub fn check_period_child(
        &self,
        rec: &HeaderRecord,
        child: &[u8],
        period: &PeriodRecord,
        leaf: &[u8],
    ) -> Result<()> {
        let n = rec.header.number;
        let route = self.route_child(n, rec, child)?;
        let own = self.eras.slot_of(rec.header.timestamp)?;
        // A block before Gloas has a period route too, by its own slot: `check_period`'s.
        let Route::Period {
            slot, period: p, ..
        } = route
        else {
            anyhow::bail!("block {n} is not verified by the period record of the block after it");
        };
        let root = &self.block_summary_roots[(p - self.eras.capella_period) as usize];
        check_child_entry(&self.eras, period, leaf, n, &rec.hash(), own, slot, root)
    }

    /// Checks the block of header record `rec` through its period record `period` and the leaf
    /// of its proofs file [`Route::Period`] named.
    pub fn check_period(
        &self,
        rec: &HeaderRecord,
        period: &PeriodRecord,
        leaf: &[u8],
    ) -> Result<()> {
        let n = rec.header.number;
        let Route::Period {
            slot, period: p, ..
        } = self.route(n, rec)?
        else {
            anyhow::bail!("block {n} is not verified by its period record");
        };
        let root = &self.block_summary_roots[(p - self.eras.capella_period) as usize];
        check_entry(&self.eras, period, leaf, n, &rec.hash(), slot, root)
    }

    fn keep(&mut self, n: u64, hash: B256, parent: B256) {
        self.verified.insert(n, (hash, parent));
        self.evict(n);
    }

    /// The next step of the walk that verifies the block of header record `rec`, from the
    /// nearest verified header above it: [`Need::Done`] once the block is tied to the trusted
    /// one (and kept), else the record to read next. It takes the record, not a hash and a
    /// parent, so that the parent hash kept is the one the verified hash covers. Refused
    /// unless [`Trusted::route`] says [`Route::Walk`] for it, which bounds the walk.
    pub fn walk(&mut self, rec: &HeaderRecord) -> Result<Need> {
        let route = self.route(rec.header.number, rec)?;
        self.walk_by(rec, route, false)
    }

    /// As [`Trusted::walk`], for a Gloas block that [`Trusted::route_child`] said to walk to:
    /// the last one of a closed period, whose next block (`child`, its header record's
    /// payload) is in the trusted block's. Refused unless it says so still. The walk ends on
    /// that next block, whose parent the block is, so it asks for no record below it: where a
    /// newer dataset starts there, its records are enough.
    pub fn walk_child(&mut self, rec: &HeaderRecord, child: &[u8]) -> Result<Need> {
        let route = self.route_child(rec.header.number, rec, child)?;
        self.walk_by(rec, route, true)
    }

    /// The walk's next step, if `route` is a walk. `to_child`: it ends on the next block also
    /// where that one is the first of a group, instead of reading the block's group.
    fn walk_by(&mut self, rec: &HeaderRecord, route: Route, to_child: bool) -> Result<Need> {
        let n = rec.header.number;
        ensure!(
            route == Route::Walk,
            "block {n} is not verified by a walk: {route:?}"
        );
        let top = self.finalized.0;
        ensure!(
            (self.first_block..=top).contains(&n),
            "a walk from block {top} back to {n}"
        );
        let (at, (hash, at_parent)) = self
            .verified
            .range(n..=top)
            .next()
            .map(|(m, v)| (*m, *v))
            .context("no verified header above the block: the trusted block was evicted")?;
        let chain = if at == n {
            hash
        } else if (to_child || !at.is_multiple_of(GROUP_BLOCKS)) && at - 1 == n {
            // Block `n`'s own record is the caller's: compared, not read again.
            at_parent
        } else if at.is_multiple_of(GROUP_BLOCKS) {
            // A group's record is put before the header record of the next group's first
            // block, so it exists once the walk stands on a later group: no probe.
            return Ok(Need::Group((at - 1) / GROUP_BLOCKS));
        } else {
            return Ok(Need::Header(at - 1));
        };
        let want = rec.hash();
        ensure!(
            chain == want,
            "block {n}: header record hashes to {want}, the chain from the finalized block \
             says {chain}"
        );
        self.keep(n, want, rec.header.parent_hash);
        Ok(Need::Done)
    }

    /// Whether the header above `m` (a header, or a group's last block), which the walk that
    /// asked for `m` stood on, is no longer kept: evicted by another walk on this `Trusted`
    /// with a full cache, or never kept (a feed no walk asked for). Then what was read is not
    /// kept, nothing unverified is, and the next [`Trusted::walk`] decides again. Concurrent
    /// walks under a full cache can redo reads that way; a walk alone never does.
    fn stale_step(&self, m: u64) -> bool {
        m < self.finalized.0 && !self.verified.contains_key(&(m + 1))
    }

    /// The child of block `m` that a walk stands on: its parent hash.
    fn parent_of_child(&self, m: u64) -> Result<B256> {
        self.verified
            .get(&(m + 1))
            .map(|(_, p)| *p)
            .with_context(|| format!("block {} is not verified: no walk asked for {m}", m + 1))
    }

    /// Group `g`'s record and file, which [`Need::Group`] asked for: checked to be the chain
    /// below the verified block after the group, and kept.
    pub fn feed_group(&mut self, g: u64, record: &GroupRecord, file: &[u8]) -> Result<()> {
        let headers = group_headers(g, record, file)?;
        let (last, last_hash) = headers.last().context("an empty group file")?;
        ensure!(
            last.number / GROUP_BLOCKS == g && (last.number + 1).is_multiple_of(GROUP_BLOCKS),
            "group {g} ends at block {}",
            last.number
        );
        if self.stale_step(last.number) {
            return Ok(());
        }
        let parent = self.parent_of_child(last.number)?;
        ensure!(
            *last_hash == parent,
            "group {g}: block {} hashes to {last_hash}, its child names {parent}",
            last.number
        );
        // The whole group, then down to the limit around it: the walk goes on from inside it.
        for (h, hash) in &headers {
            self.verified.insert(h.number, (*hash, h.parent_hash));
        }
        let (lo, hi) = (headers[0].0.number, last.number);
        let top = self.finalized.0;
        while self.verified.len() > self.limit {
            // A range whose start is past its end would panic: none then.
            let above = (hi < top)
                .then(|| {
                    self.verified
                        .range(hi + 1..top)
                        .next_back()
                        .map(|(k, _)| *k)
                })
                .flatten();
            let k = match above {
                Some(k) => k,
                None => match self.verified.range(..lo).next().map(|(k, _)| *k) {
                    Some(k) => k,
                    None => break,
                },
            };
            self.verified.remove(&k);
        }
        Ok(())
    }

    /// Header record `m`'s payload, which [`Need::Header`] asked for: checked to be the
    /// parent of the verified block above it, and kept.
    pub fn feed_header(&mut self, m: u64, payload: &[u8]) -> Result<()> {
        let (rec, hash) = header_record(&self.eras, m, payload)?;
        if self.stale_step(m) {
            return Ok(());
        }
        let parent = self.parent_of_child(m)?;
        ensure!(
            hash == parent,
            "header record {m} hashes to {hash}, its child names {parent}"
        );
        self.keep(m, hash, rec.header.parent_hash);
        Ok(())
    }
}

/// An ended dataset's last block, verified through its last period's record (`docs/blocks1.md`,
/// "An ended dataset"): `end`, the header record of its last block (`header`), the record of
/// its last period and the leaf of its proofs file for that block's slot ([`entry_leaf`]).
/// `None` while `block_summary_roots` do not list that period yet (try again with newer ones).
pub fn check_end(
    eras: &BeaconEras,
    end: &EndRecord,
    header: &[u8],
    period: &PeriodRecord,
    leaf: &[u8],
    block_summary_roots: &[B256],
) -> Result<Option<(u64, B256)>> {
    let (rec, hash) = header_record(eras, end.last_block, header)?;
    let slot = eras.slot_of(rec.header.timestamp)?;
    let p = slot / SLOTS_PER_PERIOD;
    ensure!(
        p == end.last_period,
        "the end record names period {} for block {}, which is in period {p}",
        end.last_period,
        end.last_block
    );
    // No dataset ends after a Gloas block yet (`docs/blocks1.md`, open point 1): its last
    // period's record cannot prove it.
    ensure!(
        !eras.proves_parent(slot),
        "the end record names block {}, a Gloas block: its last period's record cannot prove it",
        end.last_block
    );
    let Some(root) = p
        .checked_sub(eras.capella_period)
        .and_then(|i| block_summary_roots.get(i as usize))
    else {
        return Ok(None);
    };
    check_entry(eras, period, leaf, end.last_block, &hash, slot, root)?;
    end.check(period, hash)?;
    Ok(Some((end.last_block, hash)))
}
