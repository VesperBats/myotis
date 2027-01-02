# The Swarm client, part 4: lc1 into the sync loop

Status: built, 2026-12-28, behind the Swarm setting `lightClient` (mainnet, off by default; an environment switch until part 7). Part
of [swarm-client-plan.md](swarm-client-plan.md). `N` is `rust/myotis-net/src`, `E` is
`rust/myotis-engine/src`, `R` is `rust/swarm-datasets/reader/src`.

## The rule it follows

The light client verifies what it is given, whoever gives it. lc1 is a second transport
for the objects the sync loop asks libp2p peers for, and nothing more: an object read
from Swarm goes through the loop's own `LightClientProcessor`, with the committee the
loop holds, exactly as a peer's response chunk does. What does not decode or verify is
dropped, and the peers are asked as if Swarm had said nothing. The dataset's publisher
and the catalog only say where to look. Never under Tor (the node does not route
through it, and neither does the consensus layer).

## What lc1 holds, and what the loop takes from it

Every record is a single-owner chunk of the dataset's owner, found from the clock alone:
`keccak256("eth:<chain>:lc1:<label>:<key>")`. Its object is plain beacon-API SSZ, in the
record (a finality update, about 2 KB) or in a file the record names by address and
length (an update, about 27 KB).

| Record | Key | The loop |
|---|---|---|
| `update:p` (16) | period | **taken**: catch-up |
| `finality:e` (17) | clock epoch | **taken**, when the store's finality is old |
| `optimistic:s` (18) | slot, in the head dataset | not yet: the loop has no consumer for it (part 5) |
| `summaries:p` (19) | period | not needed by the loop |
| `bootstrap:p` (20) | period | **not taken**, see below |

## The seam

`N/lcsource.rs`: `trait LcSource { fn update(&self, period) -> Answer; fn
finality(&self, epoch) -> Answer; }`, raw SSZ or `None`. `ChainConfig::lc_source` is a
slot the host fills once (`lcsource::Slot`), shared by the clones of a config.
`myotis-net` gets no new dependency.

`N/sync.rs`, two call sites in `run_sync`:

- **`source_ready`**, before that: a source that is still coming up (`LcSource::ready`,
  for Swarm a node with fewer than four peers) is not asked, and its silence is not
  counted against it. When more than one period is missing the loop waits up to twenty
  seconds for it: after a resume the node starts with the loop, and the peers' walk,
  once started, does not come back to ask the source until it ends.
- **`source_catch_up`**, before `catch_up`: asks the source for up to eight periods
  between the store's and the clock's, three at a time, each read with eight seconds of
  its own (one that hangs costs the pass that period, not what the others brought), and
  again while a pass applies a whole span. After a pass that brought nothing the
  source is left alone for a minute, so the peers' rounds do not each wait behind it;
  when it moved the walk, a hunt raised for the peers' throughput is released. Each update
  is decoded in the shape its size names, refused if signed after the clock, staged in a
  buffer of its own under a key no peer has, and applied by `apply_staged_step`, which
  is what applies a peer's. The first that applies confirms a restored snapshot. A
  reject is no verdict on a snapshot and charges no peer. `catch_up` then runs only if
  the store is still behind.
- **`source_finality`**, before `poll_finality`: only when the store's finalized slot is
  more than four epochs behind the clock (after a start, a pause, or rounds in which no
  peer served one). Not again in a clock epoch it gave one in, and three times at most
  in one it gave none in (a node still finding its peers, a record not written yet). It
  asks for `finality:E-1` and `finality:E-2` at once, three seconds each, and applies
  them with
  `apply_finality_update`. The peers are polled right after all the same: lc1 writes a
  finality record about an epoch after the fact, so a peer's is newer.

`E/swarmlc.rs`: `SwarmLc`, the `LcSource` over the engine's catalogs and node (held by
the state reader, `E/swarmstate.rs`): the owner from `View::light_client(period)`, if
its entry lists the record's kind; the record by `Fetcher::soc`; `Record::decode_expected`
(the record names the kind and key asked for); a file by `Fetcher::file`, refused if
longer than the kind allows or of another length than the record says. A node with
fewer than four peers is not ready. A lookup that failed (every peer asked failed or
closed its stream) is repeated every half second until the read's deadline; one the
network does not deliver ends the read. Every record is looked for in the node's
quick-miss mode: looked for thoroughly, the records of periods the dataset does not
hold left the node answering its next reads with failures (see *Measured*).
`swarmstate::install` now installs either reader by its own switch, with one keeper
for the node and the catalog. That keeper lives with the chain's execution reader: a
chain that runs without one (its start failed, the consensus-only mode) reads no lc1,
silently.

## Why not the bootstrap

`bootstrap:p` is the bootstrap of one block per period: the finalized block of that
period's summaries record. The loop bootstraps from the root of its trust anchor (the
bundled checkpoint, a snapshot, or a fresh checkpoint the user accepted), which is
another block of the period in almost every case, and a bootstrap of another block is
of no use to it. Reading lc1's would cost every cold start a miss. Taking it needs the
bundled checkpoints to be lc1's bootstrap blocks, which is a change to how a release
picks its checkpoints: the owner's to decide.

## What it is good for, plainly

- **Catch-up** after a pause or from an old snapshot: the updates of the missing
  periods come from one place at once, instead of from whichever peers serve
  `light_client_updates_by_range` (few do, and they ration it).
- **Not a cold start**: the Swarm node needs about twenty seconds to find peers, and a
  node with fewer than four is not asked, so the first rounds are the peers' as before.
- **Not the head**: finality from lc1 is an epoch behind a peer's.

## Tests

- `N/sync.rs`, over the mainnet light-client corpus (`rust/testdata/lc`): three periods
  in a row apply and the one past a gap waits; garbled bytes, another period's update
  and three stray bytes change nothing; an update signed after the clock is not taken;
  no source asks nothing. Finality: asked only for the last two epochs, judged exactly as
  the processor judges it, once per epoch, garbage is nothing.
- `E/swarmlc.rs`: an update from a file and a finality update from its record; a period
  without a record, a record of another period under the identifier, a file of another
  length than its record says, a period before the dataset's first, and a catalog entry
  without the kind (not asked at all). The loop's finality test walks the corpus' eighteen
  periods through the source, then: an update that verifies and advances, the same one
  again epochs later (verifies, moves nothing: still a confirmation), one the processor
  refuses, one offered a slot before it was signed (refused though it would verify),
  and a source that is not ready (not asked).
- Live (`updates_and_finality_live`, ignored): see below.

## Measured (2026-12-28, Swarm mainnet, one run, a debug build)

`swarmlc::tests::updates_and_finality_live`, from a cold node on a server, decoded as
the loop decodes them:

- `update:1948` (the last whole period): 26,923 bytes, 11.7 s after the node's start
  (not asked until it had four peers); `update:1947`: 0.9 s.
- `finality:E-1` down to `finality:E-14`: all there, 2.1 KB each, 0.1 to 0.2 s each.
  `finality:E-1` was attested in epoch E, so about an epoch behind the clock, as the
  dataset's rule says.
- **A span of eight periods (1940 to 1947), three at a time: four to five read, in 2 to
  8 s**, over several runs. At least five of the eight exist. The rest were lookups
  that failed ("all peers failed after 3 attempts", light peers that refuse), not
  records known to be missing; which of the eight the dataset holds is not known (its
  backfill may not be uploaded). Since only the periods in a row from the store's own
  apply, a failed read in the middle ends a pass there.
- What the first cuts showed: with the span's records looked for thoroughly
  (`expect_missing` false), the reads right after it failed within 0.1 s each, all
  fourteen finality records among them, with "all peers failed" or "no BZZ peers
  available". In quick-miss mode and with failed lookups repeated, they all read.

## Not known yet

- How much sooner a paused node is synced with lc1 than without: not measured end to
  end.
- Mainnet's Glamsterdam fork (epoch 505,600) does not stop this part: it does not use
  the reader's own verifier, and the loop's size rule tells the shapes apart (tested with
  objects of Gloas's sizes, not yet with a real one of mainnet). The lc1 publisher must
  write Gloas-shaped objects by then. The reader's own verifier, which others use, knows
  the epoch since the format crate's pin of 2027-01-02.
- The backfill of old periods may not be uploaded (the catalog says from period 1053):
  a missing record is a silent fall to the peers.
