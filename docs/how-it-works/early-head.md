# The early head: the newest block, verified seconds into its slot

Status: in the Rust engine, off by default. On with `myotis-rpcd --early-head`,
or `MYOTIS_EARLY_HEAD=on` in the environment of any host on the Rust engine
(desktop, daemon). Not on mobile: it costs bandwidth and CPU a phone
should not spend. Pre-Gloas networks only (Gnosis and Chiado; mainnet
until its Gloas fork on 2027-01-26); Sepolia, past its Gloas fork, does not run it.

## What it is

The light client's optimistic head moves when a light-client update arrives,
and an update for the block of slot `s` exists only once the block of slot
`s + 1` carries the sync committee's aggregate signature over it: about 12 s
after slot `s` began, plus the time to fetch the update. The signatures that
aggregate is made of are older than that. Each of the 512 sync-committee
members signs the root of the block it sees as the head, about 4 s into the
slot at the latest, and gossips that single signature on one of four subnets
(`sync_committee_0` … `sync_committee_3`, 128 committee positions each).

The early head listens to those messages and to the `beacon_block` topic:

1. **The block.** Each gossiped block (Electra / Fulu body) is decoded and its
   root recomputed from every byte (`myotis_consensus::block`). The proposer's
   signature is not checked — a light client does not hold the proposer's key
   — so a block is only a candidate until signatures name its root.
2. **The signatures.** Each sync-committee message is verified against the
   committee key it belongs to, from the committee the light client already
   verified (`myotis_consensus::headvote`), and counted per block root by
   committee position (a validator holding several positions counts for each).
3. **The level.** Once one valid signature names a candidate's root, the block
   and its execution payload header (state, receipts and transactions roots,
   number, hash, timestamp) are the early head at level `oneSignature`; once
   256 of 512 positions do, at `halfCommittee`; once 342 do, at `twoThirds`.

| Level | What vouches for the block | Measured (median / p90 into the slot) | Verified |
|---|---|---|---|
| `oneSignature` | one sync-committee member, BLS-checked | 1.8 s | no — status only |
| `halfCommittee` | 256 or more of the 512 committee positions | 4.0 s / 5.9 s | no — status only |
| `twoThirds` | 342 or more of the 512 positions: the ≥ 2/3 bar of the light client's own update rule | 4.6 s / 6.2 s | **yes** (owner's decision, 2026-12-09) |
| optimistic head (unchanged) | the next block's aggregate, ≥ 2/3 | ~13–16 s | yes |
| finalized (unchanged) | finality update | ~13 min | final |

**Two thirds is verified.** The aggregate in the next block that moves the
optimistic head is made of exactly these messages: the same committee, the
same signing root, the same ≥ 2/3 bar. Counting 342 individually verified
signatures is the same evidence, only before it is aggregated, so a block at
`twoThirds` counts as verified, as the optimistic head does (owner's decision,
2026-12-09, recorded under *Trust* in `CLAUDE.md` and in
`.claude/agent/data-sources.md`). The two lower levels are status signals and
never serve a read.

The `early head` log line (below) measures the times. The measured column is
a 74-minute mainnet run on 2026-12-09 (366 slots; `halfCommittee` reached in
329 of them, `twoThirds` in 306). A first, shorter live run (mainnet, about
12 minutes from a cold start,
2026-12-09) measured: the block arriving a median 1.7 s into its slot;
`halfCommittee` reached from the 16th slot after start, once enough
validators were placed, and from then on in every one of the 42 slots, a median 3.7 s
and at the 90th percentile 5.0 s into the slot. The first slots stay at
`oneSignature` because placing a validator in its subnet costs trial
verifications (*Costs*).

## What it is not

**Never final.** A sync-committee member that signs a root says it saw that
block as the head; a reorg can still drop it — at `twoThirds` exactly as it can
drop the optimistic head. The level is reported with every early head, and a
block becomes final only through the ordinary finality updates.

**Not the optimistic head.** The early head is kept apart
(`ExecAnchor::set_early_head`): it does not move the optimistic head, `latest`,
`eth_blockNumber`, the finality, or the `stateRootMatch` window. The two lower
levels are below the light client's ≥ 2/3 rule, so feeding them in would
silently weaken every read. A `twoThirds` block meets the rule; it serves
`eth_getProof` for its own number and hash, and moving `latest` to it is a
possible follow-up, not part of this change.

**One signature is one key.** One member out of 512 is cheap to corrupt
compared with half the committee: `oneSignature` is a liveness signal more than
a safety one.

## Where it shows

- **Status.** The engine's status JSON (`myotis_status` on myotis-rpcd) carries
  `earlyHead`: `null`, or `{slot, blockRoot, level, verified, signatures,
  blockNumber, blockHash, stateRoot, receiptsRoot, transactionsRoot,
  timestamp, blockMs, levelMs}`, the newest early head whatever its level.
  `verified` is true from `twoThirds` on. `blockMs` / `levelMs` are
  milliseconds into the slot when the block arrived and the level was
  reached.
- **`eth_getProof`.** A block above the optimistic head that is one of the
  kept early heads at `twoThirds` answers for its
  own number and its own hash, at its state root, until the optimistic head
  reaches it. While two kept early heads carry the same number on different
  blocks (a fork across slots), neither answers. `latest` stays the optimistic
  head. A proof is still pinned to exactly the block it names — a client checks
  it against that block's `stateRoot` — so nothing here serves a proof at a
  root that is not the named block's (el/getproof.rs, *The pin rules*).
- **The log.** Every time the early head moves to a new block or level, one
  INFO line `early head` with the slot, block number, root, level, signature
  count, `block_ms` and `level_ms`: a day of those is the measured delay budget.

## How the index problem is solved

A message names its signer by validator index, and the light client knows the
committee's keys, not the validators' indices (that map is in the beacon
state). The first message of a validator in a period is therefore tried
against the distinct keys of its subnet's 128 positions until one verifies;
the matching key is then remembered for that index, and each later message
costs one verification. What counts is always the positions of the key that
verified, whatever index the message names: the signature covers the block
root, not the index, so anyone can resend a member's message under another
index. The remembered key is therefore a cache, never a claim. A key can be
remembered for several indices, an index for two keys, and a remembered key
that fails falls back to the search, so a relabelled message can neither
block the real member nor count a position twice. Nothing is answered from
the cache without a verification: a message whose positions are already
counted is still checked before it is called a duplicate, and a key that
keeps failing for an index is replaced by the one that verifies.

Verifications are capped per slot in two pools of 1024 each (~1 ms apiece):
one for messages checked against a remembered key, so the 512 honest
messages of a slot fit whatever else arrives, and one for the search that
places validators. Both refill when the wall clock moves to a new slot,
never on a message's own slot, so messages labelled with a future slot cannot
spend or refill a budget out of turn. A message that verifies under no key of
its subnet cannot have come from an honest forwarder, which checks the
signature first, so the peer that sent it is skipped for two slots. The first
minutes of a period learn the map gradually: `oneSignature` arrives at once,
`halfCommittee` once enough of the map is known. A message the budget cannot
place is not counted, never guessed.

## Gossip conduct

Subscribing to topics means taking part in their meshes, but this node
relays nothing: every message is ignored, never accepted or rejected. It
cannot check a block's proposer signature, and a sync-committee signature
proves the KEY that signed, not the validator index the message names (that
binding is inferred, see the index problem above), so a peer that relabels a
member's message would make an accept forward one the network rejects; and a
decoding gap on our side must not cost an honest peer its score. A light
client in the mesh that forwards nothing is a leecher; that is the price of
not vouching for what it cannot check.

What a peer can make this node do is bounded per peer. A `sync_committee_*`
message over 256 bytes on the wire is dropped before it is queued, and the
queue to the counting thread holds at most 64 MiB of payload besides its
4096 messages. A peer may have two blocks per slot decoded, failed decodes
included, and a slot keeps at most 16 candidate blocks. A block is read for
its slot from the SSZ prefix before anything is hashed, and its transactions
are hashed last, after cheap checks: at most 32,768 transactions (a block of
over 680M gas) and none empty. That keeps a crafted list of a million empty
transactions (about 200 KB compressed) from costing millions of hashes.

While the early head runs, the sync loop keeps dialing pool peers up to 40
connections, each over its addresses TCP first where the peer is known to
stall on QUIC, one address at a time as requests dial. Gossipsub keeps a
connection open while its peer is in one of our meshes. The message id, the
10 MiB frame cap and the heartbeat are the consensus spec's, and only a host
running the early head uses them; every other host keeps gossipsub's
defaults.

## Costs

About one block (~100–300 KB compressed on mainnet) and ~512 messages of 144
bytes per slot, times the mesh's duplication, and one BLS verification per
counted message (~1 ms), plus the placement trials at the start of each
period.

## Limits and follow-ups

- Gloas (EIP-7732) blocks carry a payload bid, not the payload: the state root
  comes with the separate execution payload envelope. The early head does not
  run from a network's Gloas fork on until that is added: a host started past
  the fork leaves it off with a warning.
- Placement by trial could become one pairing per message with a per-root
  table of `e(H(m), pk)` for the 512 keys.
- Peers are dialed from the light-client pool as they come; preferring peers
  whose ENR `syncnets` field says they hold the sync-committee subnets would
  fill the meshes faster.
- The JVM hosts and the iOS host ignore `earlyHead` for now; showing it on the
  Status screen is a host change of its own.
