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

use std::collections::BTreeMap;

use crate::alloy_consensus::Header;
use crate::alloy_primitives::{B256, keccak256};
use crate::alloy_rlp::Decodable;
use anyhow::{Context, Result, ensure};

use super::beacon::{BeaconEras, ENTRY_SIZE, Entry, SLOTS_PER_PERIOD};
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
/// `block_summary_root`.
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
        (rec.first_block..=rec.last_block).contains(&n),
        "period {} holds blocks {} to {}, not {n}",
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
                let index = period
                    .checked_sub(self.eras.capella_period)
                    .with_context(|| {
                        format!("block {n} of period {period} is from before Capella, its record names historical summaries")
                    })?;
                return Ok(if (index as usize) < self.block_summary_roots.len() {
                    Route::Period {
                        period,
                        slot,
                        leaf: entry_leaf(slot).0,
                    }
                } else {
                    Route::StaleSummaries { period }
                });
            }
        }
        // Every period before the trusted block's has its record out, so only blocks of its own
        // period are walked. A slot holds at most one block, so a record whose timestamp
        // leaves too few slots for the blocks between it and the trusted one is false:
        // refused here, not after a walk down to it.
        let slot = self.eras.slot_of(rec.header.timestamp)?;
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
        Ok(Route::Walk)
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
        let n = rec.header.number;
        let route = self.route(n, rec)?;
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
        } else if !at.is_multiple_of(GROUP_BLOCKS) && at - 1 == n {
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
