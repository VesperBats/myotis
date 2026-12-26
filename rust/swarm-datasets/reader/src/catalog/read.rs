//! Reading a catalog feed's newest update, step by step: the caller fetches, this decides
//! what to read next and checks what it got.
//!
//! The updates are numbered from 0 without a gap, so the newest is the last one before the
//! first that is missing: found by doubling the step from the newest one known, then halving
//! it. A node that withholds an update cannot be told from there being none.

use crate::alloy_primitives::{Address, B256, keccak256};
use crate::file::file_reference;
use anyhow::{Context, Result, bail, ensure};
use ethswarm_format::{catalog as format, feed, manifest};

use super::Catalog;

/// A catalog read from a feed: what a caller saves and gives back at its next start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// The update's index in its feed.
    pub index: u64,
    file: Vec<u8>,
    /// When the feed was last read with this one as its newest, unix seconds.
    pub at: Option<u64>,
    catalog: Catalog,
}

impl Kept {
    /// Fails for a file this version does not read: treat it as nothing kept.
    pub fn new(index: u64, file: Vec<u8>, at: Option<u64>) -> Result<Self> {
        Ok(Self {
            index,
            catalog: format::parse(&file)?,
            file,
            at,
        })
    }

    /// The bytes of `catalog.json`.
    pub fn file(&self) -> &[u8] {
        &self.file
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }
}

/// What a read needs next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Need {
    /// The payload of the feed owner's single-owner chunk with this identifier, its signature
    /// checked ([`crate::soc::verify`]).
    Update(B256),
    /// The file with this reference, a plain chunk tree, at most [`super::MAX_FILE`] bytes:
    /// refuse a larger one by the span of its root chunk.
    File(B256),
    Done(Answer),
}

/// What a read found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The update the read starts from is not there: the feed has not started, or the node
    /// does not have it.
    Absent,
    /// The newest update is the one known.
    Unchanged,
    New(Kept),
}

/// Reading one feed's newest update after the one known.
#[derive(Debug, Clone)]
pub struct FeedRead {
    owner: Address,
    topic: B256,
    known: Option<u64>,
    state: State,
}

#[derive(Debug, Clone)]
enum State {
    /// Looking for the newest index.
    Probe {
        /// The newest update found, with its payload.
        found: Option<(u64, Vec<u8>)>,
        /// The lowest index found missing.
        missing: Option<u64>,
        step: u64,
        ask: u64,
    },
    /// At a manifest node, with the rest of the path.
    Node(Update, B256, &'static [u8]),
    /// At the file.
    File(Update, B256),
    Done(Answer),
    /// The update is not one, and why.
    Over(String),
}

#[derive(Debug, Clone, Copy)]
struct Update {
    index: u64,
    timestamp: u64,
}

impl FeedRead {
    /// A read of `owner`'s feed. `known`: the newest index read of it before, so that an older
    /// update is never taken for the newest.
    pub fn new(owner: Address, known: Option<u64>) -> Self {
        Self {
            owner,
            topic: keccak256(format::TOPIC),
            known,
            state: State::Probe {
                found: None,
                missing: None,
                step: 1,
                ask: known.unwrap_or(0),
            },
        }
    }

    /// The feed's owner, who signs its updates.
    pub fn owner(&self) -> Address {
        self.owner
    }

    /// What the read found, if it is done.
    pub(super) fn answer(self) -> Option<Answer> {
        match self.state {
            State::Done(a) => Some(a),
            _ => None,
        }
    }

    /// What to fetch next, or the answer. Fails once the update turned out not to be one.
    pub fn next(&self) -> Result<Need> {
        Ok(match &self.state {
            State::Probe { ask, .. } => Need::Update(feed::identifier(&self.topic, *ask)),
            State::Node(_, r, _) | State::File(_, r) => Need::File(*r),
            State::Done(a) => Need::Done(a.clone()),
            State::Over(why) => bail!("catalog: the read is over: {why}"),
        })
    }

    /// Hands over the payload, or the file, that `next` asked for. A file that is not the one
    /// of its reference is refused, and may be fetched elsewhere; any other refusal is the
    /// publisher's fault and ends the read.
    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        if let State::Node(_, r, _) | State::File(_, r) = &self.state {
            ensure!(
                data.len() as u64 <= format::MAX_FILE,
                "catalog: a file of {} bytes",
                data.len()
            );
            ensure!(
                file_reference(data) == *r,
                "catalog: not the file of reference {r}"
            );
        }
        self.advance(|state| match state {
            State::Probe {
                found,
                missing,
                step,
                ask,
            } => {
                // One on from the first, then each step twice the last, until one is missing.
                if found.is_some() && missing.is_none() {
                    *step = step.saturating_mul(2);
                }
                *found = Some((*ask, data.to_vec()));
                Ok(None)
            }
            State::Node(u, _, path) => match manifest::step(data, path)? {
                manifest::Step::Absent => bail!("update {} names no {}", u.index, format::FILE),
                manifest::Step::File(r) => Ok(Some(State::File(*u, r))),
                manifest::Step::Next { reference, rest } => {
                    let at = path.len().checked_sub(rest);
                    let rest = at.and_then(|at| path.get(at..));
                    let rest = rest.context("a manifest step beyond its path")?;
                    Ok(Some(State::Node(*u, reference, rest)))
                }
            },
            State::File(u, _) => {
                let k = Kept::new(u.index, data.to_vec(), None)?;
                ensure!(
                    k.catalog.updated == u.timestamp,
                    "update {} is not of the time its file states",
                    u.index
                );
                Ok(Some(State::Done(Answer::New(k))))
            }
            // `advance` refuses these.
            State::Done(_) | State::Over(_) => Ok(None),
        })
    }

    /// Says that what `next` asked for is not there. For an update that is an answer; without
    /// a file of the newest update the catalog cannot be read now, which is an error, and the
    /// read may go on with another source.
    pub fn missing(&mut self) -> Result<()> {
        ensure!(
            matches!(self.state, State::Probe { .. }),
            "catalog: a file of the newest update is not there"
        );
        self.advance(|state| {
            if let State::Probe { missing, ask, .. } = state {
                *missing = Some(*ask);
            }
            Ok(None)
        })
    }

    /// Applies `change`, which may give a new state, then takes the next probe. A refusal
    /// ends the read.
    fn advance(&mut self, change: impl FnOnce(&mut State) -> Result<Option<State>>) -> Result<()> {
        match &self.state {
            State::Done(_) => bail!("catalog: the read is done"),
            State::Over(why) => bail!("catalog: the read is over: {why}"),
            _ => {}
        }
        let next = change(&mut self.state).and_then(|s| match s {
            Some(s) => Ok(Some(s)),
            None => self.probed(),
        });
        match next {
            Ok(Some(s)) => self.state = s,
            Ok(None) => {}
            Err(e) => {
                self.state = State::Over(format!("{e:#}"));
                return Err(e.context("catalog"));
            }
        }
        Ok(())
    }

    /// The next index to ask for, or the state after the newest one was found.
    fn probed(&mut self) -> Result<Option<State>> {
        let State::Probe {
            found,
            missing,
            step,
            ask,
        } = &mut self.state
        else {
            return Ok(None);
        };
        let Some((index, payload)) = found else {
            return Ok(Some(State::Done(Answer::Absent)));
        };
        let next = match missing {
            // Up to the last number there is: a publisher may sign as many as it likes.
            None => index.saturating_add(*step),
            Some(m) => *index + (*m - *index) / 2,
        };
        if next != *index {
            *ask = next;
            return Ok(None);
        }
        if self.known == Some(*index) {
            return Ok(Some(State::Done(Answer::Unchanged)));
        }
        let (timestamp, reference) = feed::decode_update(payload)?;
        let u = Update {
            index: *index,
            timestamp,
        };
        Ok(Some(State::Node(u, reference, format::FILE.as_bytes())))
    }
}
