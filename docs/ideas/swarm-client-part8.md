# The Swarm client, part 8: the panic audit

Status: 2026-12-30. Read as the table below says; hardening built. The owner accepted
this reading as the audit the rule asks for before a default, for v0.1.28 (2026-12-30:
"Accept the risk for now"). The full audit is VesperBats/myotis#1015. Open there: the
rest of the node's `behaviour.rs` and fuzzing. Part of
[swarm-client-plan.md](swarm-client-plan.md).

## Why

The Rust engine is built with `panic = "abort"`: a panic anywhere takes the whole app
down, on desktop and Android alike. With Swarm on, the engine decodes bytes that a
dataset's publisher chose and that any Swarm peer delivered. A publisher's signature
says whose record it is, not that it is well formed. So every decoder on those paths
has to refuse malformed input with an error, never with a panic.

## What was read

Four passes, by reading (nothing was fuzzed or run), each looking for: indexing and
slicing without a length check, `unwrap`/`expect` on input-derived values, integer
arithmetic that reaches an index, a shift or an allocation, allocation sizes the input
names, division by an input-derived zero, recursion, reachable assertions, and
`tokio::spawn` or blocking calls outside a runtime.

| Pass | Scope | Result |
|---|---|---|
| Reader | `rust/swarm-datasets/reader/src`, and the format crate at the pinned commit (`ethswarm-format`: every `decode`, the `Reader` helper, pages and varints, the file tree, the zstd call) | No reachable panic. Five spots safe only through a check in another function: guarded here (below) |
| Engine | `rust/myotis-engine/src/swarm*.rs`, the Swarm part of `addrhist.rs`, `rust/swarm/src` (the node's wrapper), the functions of `reader.rs` that decode a source's bytes | No reachable panic. Two ways to make it hold much memory: bounded (below) |
| Light-client decoders | `rust/myotis-consensus/src` (`types.rs`, `ssz.rs`, `store.rs`, `verify.rs`, `spec.rs`, `fork.rs`), `rust/myotis-bls/src`, the loop's source functions in `sync.rs` | No reachable panic: every offset read from the bytes is bounded before it slices |
| The node | `rust/vendor/ant`, on what this host runs: outbound only, swap off, the one command `GetChunkRaw` (handshake, framing, hive, pseudosettle, accounting, routing, chunk validation, the event loop's bookkeeping) | No reachable panic found. About 1,200 lines read line by line, the rest by pattern |

Two more passes on 2026-12-30, after the review of myotis#1013, again by reading:

- **The node's retrieval path, end to end** (outside test modules):
  `ant-retrieval/src/fetcher.rs` lines 1 to 2998 (all of it), `ant-p2p/src/handshake.rs`
  (all), `ant-crypto/src/lib.rs` (all), and of `ant-p2p/src/behaviour.rs` lines 8479 to
  9970 (every swarm event handler, ping and liveness, the handshake driver, the dial
  helpers), 1219 to 1650, 2070 to 2378 (the main loop) and 3252 to 3307 (`GetChunkRaw`).
  No panic, no loop that does not end and no unbounded growth reachable from a peer was
  found on what this host runs. The first pass had read these by pattern; its "about
  900 lines" for `fetcher.rs` was wrong.
- **`rust/myotis-addr1`** (`records.rs`, `client.rs`, `swarm.rs`, `lookup.rs`,
  `cover.rs`, `lib.rs`; the decoder of the address history, the one Swarm reader in a
  release today), end to end: no panic and no loop that does not advance reachable
  from Swarm bytes. The crate is on `main`: anything else about it goes to the owner
  first (`.claude/agent/security-fixes.md`), not into this document.

- **The node's accounting and free refresh**, which run on this host only since
  `rust/vendor/ant-patches/0004` (part 9): `ant-retrieval/src/accounting.rs` and
  `ant-p2p/src/pseudosettle.rs` whole, `fetcher.rs` 1690 to 2998 again with them attached,
  `sinks.rs` 50 to 429, `swap.rs` 3034 to 3105, and the parts of `behaviour.rs` that make
  and drop them. No panic, busy loop, deadlock or underflow reachable from a peer. One slow
  growth: a peer that disconnects while it is being asked can leave an entry in the
  accounting map (an estimated few hundred bytes for each such peer) until the node
  stops. The refresh sends an accounting message and never money: a cheque needs a
  payer, which exists only with SWAP on and a chequebook, and this host has neither.

Three spots of the node are safe only through a check in another function, and are
listed so that a re-vendoring is read against them: the 20-byte chequebook copy behind
a `debug_assert_eq!` (`ant-crypto/src/lib.rs` 128-130; the length check is its one
caller's, `ant-p2p/src/handshake.rs` 479-487), the span slice of a delivered chunk
(`ant-retrieval/src/lib.rs` 372 and 381; the length check is at 451-455), and the
single-owner chunk's slices (`ant-crypto/src/soc.rs` 87-96; the minimum length is at 84).

The release profile has no overflow checks, so plain `+` and `-` wrap there; a wrapped
value was reported only where it then reaches an index, a slice, a shift or an
allocation. None does.

## What was changed

**Memory** (an allocation that fails aborts like a panic):

- `swarmtx.rs`: a bucket's pages file is the publisher's word for up to its size, and a
  file of one repeated chunk costs a publisher nothing. The cap is 1 MiB (was 16), and
  one pages file of an owner is read at a time, whatever lookups and slices run (was
  up to 64 a lookup, four lookups at once). Per owner: a pages file one publisher does
  not deliver holds up no other publisher's index. A slice that gives more than 64
  candidates for one hash reads as not read (the reader tries four).
- `swarmblocks.rs`: the files kept after their reads are bounded by bytes (32 MiB) as
  well as by number; a file is unverified until the reader has checked it. The bound
  is held where a read ends and where one starts; the file a read just gave is kept
  even if it alone is larger, and the two reads that may run hold up to 16 MiB each
  until they end.

**Guards where safety rested on another function's check:**

- Reader, `blocks1/read.rs`: no range whose start is past its end.
- Reader, `state1/svread.rs`: a storage bucket's top nodes are counted before one is
  taken by its index.
- Reader, `state1/sread.rs`: a storage node record without a slot is an error, and a
  split served past a key's 64 nibbles names no child.
- Reader, after the review: a child change below the bucket's top, a child nibble past
  15 and a large contract's change without all its sections are errors
  (`svread.rs`, `vread.rs`); a large contract's path without a group, or top nodes
  past nibble 15, are errors (`sread.rs`, `check_large_root`); and the two walks down
  an older source's nodes (`held_at`, `holds`) refuse a node that does not go down.
  The format crate's `Node::decode` already refuses an extension with an empty path
  (`trie.rs`, "trie: extension with an empty path"), which is what would have kept
  those loops at one node; the reader no longer relies on that alone. A slice's
  `bucket_count` of zero needs no guard: `bucket_of` multiplies and shifts, and
  divides by nothing.
- Engine, `swarmtx.rs` and `addrhist.rs`: saturating arithmetic on record numbers.
- Node wrapper, `rust/swarm/src/lib.rs`: `SwarmNode::shutdown` called from inside an
  async task no longer drops its runtime blocking (which panics); production uses
  `stop()`, tests used `shutdown`.

## Not covered, and what follows from it

- **Inside dependencies:** `ruzstd` (block files), the alloy decoders (headers, bodies,
  logs), `serde_json` (the catalog), `blst`, libp2p. The engine bounds what it hands
  them (sizes, counts, a zstd window no larger than the decoded length), and the alloy
  decoders already face every devp2p peer. A panic inside one would still abort.
  Fuzzing `ruzstd` on publisher bytes is the one worth doing first. It was not done
  before the default of v0.1.28 (the owner's acceptance above) and is part of
  VesperBats/myotis#1015.
- **The rest of the node's `behaviour.rs`** was read by pattern only: lines 1 to 1218,
  1651 to 2069, 2379 to 3251 and 3308 to 8478 (external addresses and UPnP, which
  outbound-only turns off; the status builders; every control command but
  `GetChunkRaw`). Not read at all: `routing.rs` beyond its proximity
  functions, `peerstore.rs`, `pullsync.rs`, `swap.rs` outside lines 3034 to 3105 (the
  inbound handlers for pricing and pseudosettle are in `sinks.rs`, which was read). One bound was not verified: each inbound hive or
  pricing stream gets a task that buffers up to 128 KiB for 15 seconds, and how many a
  peer may open rests on the yamux and libp2p-stream limits, which were not read.
- **Whether reading is the audit the rule asks for** ("the code that `ant` runs on
  input from a Swarm peer is audited for panics", `data-sources.md`): the owner accepted
  it for v0.1.28, and asked for the full audit afterwards (VesperBats/myotis#1015).
- **A loop that does not end** was not among the patterns of the first four passes.
  The two later passes and the review looked for it.
- **The node's other commands** (the joiner, manifests, feeds, uploads, swap): this
  host never sends them. They become attack surface the moment it uses any command
  but `GetChunkRaw`, and need their own audit then.
- **The format crate** has three fragile spots that are not reachable from Swarm
  bytes today (a `Deserialize` that bypasses `HeadRecord::decode`, an assert and an
  index on fields only their decoder bounds, an allocation of the decoded length
  before the first byte is checked). They are eth2swarm's to change; listed for it.
- **Debug builds** check overflow: a host that ships a non-release Rust build would
  turn the wrapping arithmetic above into panics.
