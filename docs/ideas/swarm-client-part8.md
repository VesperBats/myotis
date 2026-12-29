# The Swarm client, part 8: the panic audit

Status: 2026-12-29. Done for the code the readers run; hardening built. Part of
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

The release profile has no overflow checks, so plain `+` and `-` wrap there; a wrapped
value was reported only where it then reaches an index, a slice, a shift or an
allocation. None does.

## What was changed

**Memory** (an allocation that fails aborts like a panic):

- `swarmtx.rs`: a bucket's pages file is the publisher's word for up to its size, and a
  file of one repeated chunk costs a publisher nothing. The cap is 1 MiB (was 16), and
  one pages file is read at a time, whatever lookups and slices run (was up to 64 a
  lookup, four lookups at once).
- `swarmblocks.rs`: the files kept after their reads are bounded by bytes (32 MiB) as
  well as by number; a file is unverified until the reader has checked it.

**Guards where safety rested on another function's check:**

- Reader, `blocks1/read.rs`: no range whose start is past its end.
- Reader, `state1/svread.rs`: a storage bucket's top nodes are counted before one is
  taken by its index.
- Reader, `state1/sread.rs`: a storage node record without a slot is an error, and a
  split served past a key's 64 nibbles names no child.
- Engine, `swarmtx.rs` and `addrhist.rs`: saturating arithmetic on record numbers.
- Node wrapper, `rust/swarm/src/lib.rs`: `SwarmNode::shutdown` called from inside an
  async task no longer drops its runtime blocking (which panics); production uses
  `stop()`, tests used `shutdown`.

## Not covered, and what follows from it

- **Inside dependencies:** `ruzstd` (block files), the alloy decoders (headers, bodies,
  logs), `serde_json` (the catalog), `blst`, libp2p. The engine bounds what it hands
  them (sizes, counts, a zstd window no larger than the decoded length), and the alloy
  decoders already face every devp2p peer. A panic inside one would still abort.
  Fuzzing `ruzstd` on publisher bytes is the one worth doing before Swarm is on by
  default; noted for part 9.
- **The node's retrieval loop** (`ant-retrieval/src/fetcher.rs`, about 900 lines of
  hedged retrieval) and its swarm event handlers were read by pattern, not end to end.
- **The node's other commands** (the joiner, manifests, feeds, uploads, swap): this
  host never sends them. They become attack surface the moment it uses any command
  but `GetChunkRaw`, and need their own audit then.
- **The format crate** has three fragile spots that are not reachable from Swarm
  bytes today (a `Deserialize` that bypasses `HeadRecord::decode`, an assert and an
  index on fields only their decoder bounds, an allocation of the decoded length
  before the first byte is checked). They are eth2swarm's to change; listed for it.
- **Debug builds** check overflow: a host that ships a non-release Rust build would
  turn the wrapping arithmetic above into panics.
