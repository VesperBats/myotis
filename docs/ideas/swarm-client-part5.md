# The Swarm client, part 5: the head, blocks and transactions

Status: 2026-12-28. Built: bodies and receipts from blocks1 (PR 1 below), behind
`MYOTIS_SWARM_BLOCKS=on` (mainnet, off by default). Not built: transaction lookups from
tx1 (PR 2), the newest block from the head dataset (PR 3). Part of
[swarm-client-plan.md](swarm-client-plan.md). `N` is `rust/myotis-net/src/el`, `E` is
`rust/myotis-engine/src`, `F` is `ethswarm-format` at the pinned commit.

## The rule it follows

The engine picks the block and verifies its header as today, from its own anchored
header window. Swarm is a second transport for what hangs on that header: a body is
taken only if it verifies against the header's `transactionsRoot`, `ommersHash` and
`withdrawalsRoot`, receipts only against its `receiptsRoot`, by the very functions that
judge a peer's response (`verify_body_transactions`, `verify_block_receipts`). Bytes
that fail are dropped. Never under Tor.

## What blocks1 holds, and what is used

Every record is a single-owner chunk of a dataset owner, `keccak256("eth:<chain>:blocks1:<label>")`:

| Record | For | Used |
|---|---|---|
| `hdr:<n>` (kinds 11, 28) | a finalized block under its number: its header, and where its body and receipts files are | **yes**, to find the files |
| `tip:<hash>` (27, 29, in the head dataset) | a block above finality, under its hash | **yes**, the same |
| group, period, end, origin records | proving a header from the beacon chain's summaries | no: the engine has the header's hash from its own window |

A body file is the eth-wire body RLP, a receipts file the list of receipts in eth/69's
shape (no blooms); both may be zstd frames, with the decoded length in the record. So
the bytes go into the reader as one item of a peer's `BlockBodies` or `Receipts`
response.

## The seam

`N/blocksource.rs`: `trait BlockSource { fn body(&self, number, hash) -> Answer; fn
receipts(&self, number, hash) -> Answer; }`, the response item's bytes or `None`.
`ElReader::set_block_source`, once per reader.

`N/reader.rs`: `sourced_body(header, hash)` and `sourced_receipts(header, hash,
tx_count)` wrap the item as a response for one (`[0, [item]]`), decode it with the
wire decoders (`decode_block_bodies`, `decode_receipts69`) and verify it; anything else
is `None`. Three call sites: `get_block_from` (a block with its body),
`block_receipts_from` (a block's receipts; from the source the body first, since its
transaction count bounds the receipts) and `receipt_from` (one transaction's receipt).

**The peer is asked at once and the source 400 ms later** (`first_verified`,
`SOURCE_HEAD_START`): a peer that serves answers within that, and the source is never
started, so a read the peers serve costs Swarm nothing. After the head start, whichever
brings verified bytes first is taken; the peer's are verified inside the race, so a peer
that answers fast and wrong does not push the source aside. A peer's error ends the
attempt at once: the caller's race moves to the next peer and judges this one by its own
answer, never by the source's. Not "Swarm first": see *Measured*. The header window
still comes from the peer.

One read is rescued outright: when no peer serves a transaction's receipts
(`get_transaction_receipt`, whose block header is already verified), the source is
asked with its whole budget before the read fails.

`E/swarmblocks.rs`: `SwarmBlocks`, over the engine's catalogs and node. A block's files
are found through `hdr:<n>` (owner: `View::block(n)`) and `tip:<hash>` (owner:
`View::head()`), both asked at once; a record is taken only if the header in it hashes
to the hash asked for. Files are kept by block hash (256), so a body and its receipts
need the record once. A file's read is a task of its own, joined by everyone who asks
for the same file while it runs or within thirty seconds after (the reader asks once
for every peer it tries, and drops the question when the peer answers), and it
remembers a miss as well. A file is read by `Fetcher::file` (16 MiB at most, stored or
decoded) and decoded as its record says. Two seconds for the record and the file; a
lookup that failed is repeated (`Fetcher::soc_until`, shared with the light-client
reader). `swarmstate::install` installs it by its own switch.

## Measured (2026-12-28, Swarm mainnet, one run, a debug build)

`swarmblocks::tests::a_body_and_its_receipts_live`, a node about ten seconds old, each
read tried every half second with two seconds per try, and every file checked against
its block's header:

| Block | Body | Receipts |
|---|---|---|
| 26,700,000 (422 transactions) | 331 KB, first try, 2.3 s | 244 KB, 13th try, 7.9 s |
| 26,700,001 (264) | 200 KB, 4th try, 8.6 s | 220 KB, 4th try, 12.0 s |
| 26,650,123 (272) | 158 KB, 4th try, 9.0 s | 150 KB, first try, 1.2 s |

A full block's body or receipts is 40 to 80 chunks, and from a young node a read of
that size takes seconds and several tries: longer than a peer needs. That is why the
source is raced against the peer, behind a head start, and not asked first. What it
buys as built is modest and said plainly: an answer where a peer is slower than Swarm,
and a transaction's receipts where no peer serves them. Records are looked for in the
node's quick-miss mode, as in part 4: the newest blocks are not under `hdr:<n>` yet,
and thorough lookups of absent records left the node failing its next reads. A warm,
long-running node was not measured.

## Tests

- `N/reader.rs`: a body and receipts that verify are taken, asked for by number and
  hash; the same bytes for a header with other roots, another count than the body's,
  bytes that are no body or list, and a source with nothing are `None`;
  `first_verified`: a peer that answers within its head start (the source is not
  started), a slow peer, a source with nothing, a peer's error before and after the
  source started (reported at once).
- `E/swarmblocks.rs`: files through a header record and through a tip record; the
  record read once for body and receipts; a file read once for two who ask at once and
  for one who asks a moment later; a read that goes on when its first asker goes away;
  another block of the same number (not this hash's); a block without a record.

## Not built, and why it is separate

- **tx1 (PR 2):** a transaction older than the head's scan window reads as not seen
  today. tx1 names candidates `(block, position)` for a hash; each is proved by the
  block's verified body. It holds nothing newer than the last unit of 64 finalized
  blocks.
- **The head (PR 3):** an `optimistic:<s>` record is a light-client optimistic update.
  The loop has no consumer for one: it needs a check on the loop's own processor (the
  committee's signature, two thirds, at most eight slots back) before it may move the
  optimistic header. That is new verification code, and its own part.
- **Headers from Swarm:** the window is still the peer's. A window from `hdr:<n>`
  records would be one lookup per header.

## Not known yet

- Read times from a node that has run for minutes, and in a release build.
- After mainnet's Glamsterdam fork the publisher of blocks1 stops at the fork until its
  Gloas rule is in (eth2swarm); tip records are not affected.
- The postage batches end between 2027-01-18 and 2027-01-22 for these datasets: every
  miss stays a silent fall to the peers.
