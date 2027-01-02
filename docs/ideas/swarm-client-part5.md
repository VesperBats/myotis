# The Swarm client, part 5: the head, blocks and transactions

Status: 2026-12-29. Built: bodies and receipts from blocks1 (PR 1 below), behind
the Swarm setting `blocks`, transaction lookups from tx1 (PR 2), behind
`transactions`, and the newest block from the head dataset (PR 3), behind
`lightClient` (all mainnet, off by default; the settings are part 7's,
[swarm-client-part7.md](swarm-client-part7.md), and were environment switches before). Part of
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

`N/reader.rs`: `checked_source_body(header, item)` and `checked_source_receipts(header,
item, tx_count)` wrap the item as a response for one (`[0, [item]]`), decode it with
the wire decoders (`decode_block_bodies`, `decode_receipts69`) and verify it; anything
else is `None`.

**The source is asked first, then the peers** (the data-source rule: Swarm first, then
p2p; the owner's word on 2026-12-29, after a first cut that asked the peers first):

- `get_block_by_number_inner` (`header_then_sourced_body`),
  `block_receipts_at_inner` (`header_then_sourced_block`): the verified header window
  is fetched once, from the peers, header only. The body is asked of the source and,
  for a receipts read, the receipts at the same moment, each within the one 3 seconds
  (`SOURCE_FIRST_BUDGET`): a receipts read waits for the source no longer than a body
  read. Both are verified against that header. Where the source hands over nothing
  that verifies in time, the peers are asked for what is still missing, of the header
  already verified (`get_block_from`, `block_receipts_from` with `known`): the body,
  the body and the receipts, or with the source's body in hand the receipts alone.
  The same race, the same checks, the same bookkeeping.
- The log index's own receipts reads (its appender, and the fill an `eth_getLogs` up
  to the head waits for) are not asked of the source first: they have 5 seconds for a
  run of blocks, and stay with the peers until they are measured with a source.
- `get_transaction_receipt`: the block's header is verified already (the
  transaction's location), so the receipts are asked of the source at once, 3 seconds.

A peer is credited and charged by its own answer only: for the header window as
always, for the body if it was asked for one. Where the peers fail too, or there is no
peer to ask (a deep block none of them announces, which pruned peers still serve the
header of), the source is waited for up to 8 seconds a file (`SOURCE_LAST_BUDGET`); for
a receipt also when there is no peer at all. Without a source installed, every path is
the code from before.

What a block the source does not have costs: one lookup of its record, which a node
with peers answers in well under a second (measured: 0.4 s for a record that is not
there). The engine keeps that miss for 10 seconds, so the polls of a wallet for the
newest block, which the publisher has often not written yet, ask Swarm once. A source
that is not ready (a node in its first seconds, a catalog without the dataset)
answers at once.

Measured 2026-12-29 on Swarm mainnet (one run, a debug build, a node started for the
test): three full blocks (158 to 331 KB bodies, 150 to 244 KB receipts): a body in
1.7 to 2.1 s, receipts in 2.2 to 2.8 s; one body needed a second read (11 s in all,
the node's first seconds). So a full block's body fits the 3 seconds on a node with
peers, and its receipts mostly do; a read that does not is finished in the background
and is there when the reader asks again.

Not through the source: the bodies that the transaction scan and the fee samples read
from one peer, many blocks in a request. They stay with the peers until they are
measured.

`E/swarmblocks.rs`: `SwarmBlocks`, over the engine's catalogs and node. A block's files
are found through `hdr:<n>` (owner: `View::block(n)`, if the entry lists header
records) and `tip:<hash>` (owner: `View::head()`, if it lists tip records), both asked
at once; a record is taken only if the header in it hashes to the hash asked for. The
files of a block are kept by its hash (256), so a body and its receipts need the record
once. A file is read by `Fetcher::file` (16 MiB at most, stored or decoded) and decoded
as its record says. Eight seconds at most for the record and the file. A read runs
in its own task to its own end, whoever stops waiting: the reader waits 3 seconds
first, and a large file that needs longer is there when it asks again. At most two
reads run at once (a third is not started, and its block reads as not available):
each takes up to 16 of the node's lookups at a time, and abandoned ones would pile up
on a slow node. Eight reads are kept after they ended; a miss for 10 seconds from its
end, and a miss goes before a file does. A lookup that failed is repeated
(`Fetcher::soc_until`, shared with the light-client reader). `swarmstate::install`
installs it by its own switch.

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
source is a rescue and not asked first. With eight seconds per read (the rescue's
budget), a small block (26,700,027: 37 transactions, a body of 30 KB and receipts of
64 KB) read on the first try in about a second each. What it buys as built is modest
and said plainly: a block's body or receipts where no peer serves them. Records are
looked for in the node's quick-miss mode, as in part 4: the newest blocks are not under
`hdr:<n>` yet, and thorough lookups of absent records left the node failing its next
reads. A warm, long-running node was not measured.

## Tests

- `N/reader.rs`: a body and receipts that verify are taken, asked for by number and
  hash; the same bytes for a header with other roots, another count than the body's,
  bytes that are no body or list, and a source with nothing are `None`.
- `E/swarmblocks.rs`: files through a header record and through a tip record; the
  record read once for body and receipts; another block of the same number (not this
  hash's); a block without a record.
- **A real block through the production decoders**
  (`a_blocks1_file_is_one_item_of_a_peers_response`): mainnet block 26,700,027 as
  blocks1 holds it (`rust/testdata/swarm/blocks1`, read from Swarm by the live test),
  its header RLP, body file and receipts file, through `source_items_verify`, which is
  the reader's own decode and check; typed transactions and withdrawals among them; one
  byte off in either file fails. The live test runs the same check on every block it
  reads.
- **Not tested: the three rescue paths end to end.** Each needs a pool of peers that
  serves a header window and fails the body or the receipts, which the offline reader
  has no stand-in for. What they call is tested piece by piece.

## Transactions from tx1 (PR 2)

Without it, a transaction hash is found only by a scan of the newest blocks (eight on
the first poll, then the blocks since, at most 128 a poll): an older transaction reads
as not seen, for `eth_getTransactionByHash` and `eth_getTransactionReceipt` alike.

- **The seam** (`N/txsource.rs`): `TxSource::candidates(hash)` answers a list of
  `(block, position)`, or `None` when the source could not be read. The engine's
  `SwarmTx` (`E/swarmtx.rs`) implements it over tx1 and is installed by
  `swarmstate::install`, asked while the setting `transactions` is on.
- **When it is asked** (`locate_mined_tx`): only after the scan, for a hash the scan
  did not find, under that hash's own lock. Again for the same hash after 5 minutes
  when it answered (the index grows by a unit of 64 finalized blocks, about 13 minutes),
  after 30 seconds when it could not be read. Not for a transaction this node
  broadcast itself while the finalized block is still below the head it was broadcast
  at (the index holds finalized blocks only). Never under Tor routing. A first poll for
  a hash nobody mined now waits for the lookup, up to 8 seconds, once.
  The lookup and its candidates' block reads have 30 seconds together, and at most
  four lookups run at once (one more reads as not available).
- **Not asked when the scan itself fails** (no peer serves the header window): the
  read fails as today. A candidate's block needs a verified header window, which only
  the peers have.
- **What makes a candidate true** (`sourced_location`, `located_at`): the block at the
  candidate's number is read as `eth_getBlockByNumber` reads it (the header from the
  node's anchored window or, deeper, the checkpoint table; the body from a peer or,
  with part 5a, from blocks1, against that header's `transactionsRoot`), and the bytes
  at the candidate's position must hash to the hash asked for. Only candidates at or
  below the finalized block are looked at, the newest four. What follows (the
  transaction's fields) is today's code on a location found this way. The receipt
  read differs in one point: for a location more than 512 blocks below the finalized
  block it asks only the peers that may hold the block and does not charge one that
  answers that it has no receipts, as the reads by number do.
- **What the index cannot do:** make a wrong answer. A wrong record, a fingerprint
  shared by two hashes or a forged bucket ends in a block that does not have the hash
  at that position, and is dropped. It can leave a transaction out: that hash reads as
  not seen, as it does today.
- **What a lookup reads** (`SwarmTx::lookup`): the origin, the newest head record,
  the descriptor of every slice of the head's cover (kept, they never change; at most
  64 slices) and in each the one bucket of the hash, all slices at once. A paged
  bucket's pages file is read whole and checked whole (at most 1 MiB, one of an owner at a
  time; a slice that gives more than 64 candidates reads as not read). 7 seconds for
  all of it.
- **The head search** (`SwarmTx::search`): the clock's guess first, then below it in
  doubling steps to a record that is there, then by halves to the newest. Every clean
  answer is kept (the newest found, the lowest missing), so a search that is cut goes
  on from there; a node that cannot answer (not ready, stopped, failing) decides
  nothing. A cold index is searched inside the lookup, with half its time. A head
  found is used for 5 minutes; after that it still serves the lookups at once, and a
  newer one is looked for beside them, one search an owner at a time. Heads and
  descriptors outlive a chain's pause.
- **What the Swarm network sees:** the addresses of the buckets asked for, one per
  slice. A bucket is a range of hash prefixes and holds a few hundred transactions of
  its slice (a unit's slice has about 70 buckets for about 18,000 transactions), so
  whoever sees the requests learns that the hash is one of a few hundred of each
  slice, not which. The same kind of disclosure as an addr1 lookup, and the reason it
  stays off under Tor.

Measured 2026-12-29 on Swarm mainnet (one run, a debug build, a node started for the
test): the index's head record 2,528 found from the clock's guess, 9 slices in its
cover. Three transactions of block 26,700,027, each named at its own position and
nowhere else: the first after 16 s (the node's first seconds, the head and the
descriptors), then 0.3 s and 3.6 s. A hash no block holds: read whole in 0.4 s, no
candidate.

Tests: `E/swarmtx.rs` (candidates from every slice of the newest head's cover, newest
first, the head and descriptors read once; a paged bucket; a slice that cannot be read
says nothing unless another names a candidate; no index in the catalog, nothing asked;
the live lookup, ignored by default), `N/reader.rs` (which candidates are looked at; a
candidate holds only if the block has that hash at that position). Not tested end to
end: the path through `locate_mined_tx`, for the same reason as the rescue paths above.

## The newest block from the head dataset (PR 3)

The loop's optimistic header (the newest block every read of `latest` rests on) moves
today only with a finality update a libp2p peer serves, about once a slot. Where no
peer serves one (a start, a pause, a thin pool) it stands still. The head dataset on
Swarm holds a `LightClientOptimisticUpdate` per slot (`optimistic:<s>`, by signature
slot).

- **New verification** (`rust/myotis-consensus/src/store.rs`,
  `process_optimistic_update`): what a finality update's check is without the finality
  branch. The committee of the signature's period (the store's own, or the next one it
  holds), the header in its fork's wire shape, the aggregate signature over it under
  the signature slot's fork with two thirds at least (`verify_sync_aggregate`, the
  function every update goes through), its execution data bound to its body, and a
  signature slot after the attested one, which is after the finalized slot. It moves
  the optimistic header only, and only to a header that attests a later slot than the
  one held (the signature slot is not signed); the
  finalized header and the committees are not touched. This is the spec's
  `process_light_client_optimistic_update`, with the two-thirds bar this engine sets
  for every sync aggregate in place of the spec's lower one. The reader crate's own
  check of an optimistic record decodes with this type and shares its 8-slot bound.
- **The seam** (`rust/myotis-net/src/lcsource.rs`): `LcSource::optimistic(slot)`,
  `None` by default.
- **When the loop asks** (`source_optimistic` in `sync.rs`): after the peers' finality
  poll of the round, and only if that did not move the store (a peer's update of the
  same slot stays the peer's win). From when the store's optimistic header is more
  than 4 slots behind the clock, every clock slot, until a peer's update moves the
  store again. The records of the clock's slot and the two before it at once, 2
  seconds each; if none of them is there, those of the six slots before (a slot
  without a block has no record). After three rounds without an update that
  verified, not for a minute. An update that verified confirms a restored snapshot,
  as a finality update does.
- **What the loop takes** (`optimistic_takes`), before the processor sees it: the
  update's signature slot is the record's own slot, not after the clock's, and at most
  8 slots after the slot it attests; and the attested slot is above the one the store's
  optimistic header attests, and above the finalized slot. The signature slot is not
  signed; the store takes no older header either (#774), and this saves the signature
  check of one.
- **The engine** (`SwarmLc::optimistic`): the record of the head dataset's owner, where
  the catalog's head entry lists kind 18. Behind the setting `lightClient`, like the rest of
  the light-client reads.

Measured 2026-12-29 on Swarm mainnet (one run, a debug build): the records of the
clock's last slots each read in about 0.15 s; the newest attested slot one behind the
clock.

Tests: `myotis-consensus/tests/gloas_boundary.rs` (an optimistic update before and
after the fork moves the optimistic header only; refused: other keys, the other fork's
domain, another header than the one signed, fewer than two thirds, a signature at the
attested slot, a period the store has no committee for, a shape that is not the
slot's; the Gloas format's 664 bytes), `sync.rs` (a real mainnet update, cut from the
corpus' finality update: taken only when the store's head is old and no peer moved
it, not before its signature slot, not under another slot's record, not with a byte
changed, never an older header, once a slot, with a pause when the source is empty), `swarmlc.rs` (read from the
head dataset's owner only, and only its own slot's record; the live read).

## Not built, and why it is separate

- **Headers from Swarm:** the window is still the peer's. A window from `hdr:<n>`
  records would be one lookup per header.

## Not known yet

- Read times from a node that has run for minutes, and in a release build.
- Mainnet's Glamsterdam fork: the format and the publisher's code have the Gloas rule of
  blocks1 since 2026-12-28 (eth2swarm); a publisher that runs an older build stops at the
  fork. This part uses no period proof, so the rule changes nothing in it: it takes a
  record by its block's hash, also one whose header has the fork's new fields (tested).
  Tip records are not affected.
- The postage batches end between 2027-01-18 and 2027-01-22 for these datasets: every
  miss stays a silent fall to the peers.
