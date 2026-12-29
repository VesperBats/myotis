# The Swarm client, part 3: state1 in front of the snap reads (design)

Status: design, 2026-12-28. Built: the node's ownership, the seam, its install behind
the Swarm setting `state` (part 7; an environment switch before), the three reads: accounts (PR 1 below), slots and code
(PR 2), and the EVM's oracle (PR 3). Part of
[swarm-client-plan.md](swarm-client-plan.md). `R` is `rust/swarm-datasets/reader/src`,
`N` is `rust/myotis-net/src/el`, `E` is `rust/myotis-engine/src`; `F` is
`ethswarm-format` at the pinned commit.

## The rule it follows

The engine picks the block, as today: the anchor's head for `latest`, its finalized
block, or a block the caller names. Swarm answers a read only if all of these hold,
otherwise the p2p path answers for the same state root:

- the catalog names a state1 entry for chain 1 whose range holds the block:
  `entry.base < n <= ready.block`;
- at `n == ready.block`, the ready record's state root is the root asked for;
- the read ends within its budget.

So the source never chooses the block: `latest` is the same block whoever answers,
and cannot go back. The 60-second rule is applied all the same, to head reads: a head
whose own timestamp is more than 60 s old is not asked of Swarm (`STALE_AFTER_SECS`),
which is also where a host's shorter limit lands with part 7. The pre-broadcast
check's read, which has two seconds in all, never asks Swarm. Mainnet only. Off unless switched on
(the Swarm setting `state`, part 7; an environment switch before).

## What "verified" means

The root is the anchor's own (`optimistic_execution()`, `anchor.rs:661`, or
`FinalizedExecution.state_root`), attested by the sync committee; the Swarm path is
skipped unless `anchor.find_state_root(&root)` knows it. The reader then checks
everything else: the version record is found by that root, and base records, crown
and slices rebuild exactly that root or the step ends (`RootMismatch`); a slot
against the proven `storage_root`; code against `code_hash`. The ready record and
the catalog only locate. `OpenBase` and a verified header for the base's block are
needed only for a read at the base block itself, which part 3 leaves to p2p.

## The reader's steps (`R/state1/step.rs`, its module doc is the contract)

- `Need<T> { Record(B256), Done(T) }`; `read_over(&e)`: the step ended, start anew.
- Account at block n: `VersionRead::new(1, state_root, keccak(address))`. Round 1:
  the version record. Round 2: `wave()`, all in parallel (path, bucket, three crown
  parts, five chunks per cover slice). Then none to a few serial records. A cold
  read is about 6 + 5 × cover records: 55 to 105.
- Slot: `SlotRead::at_version(vr.version().unwrap(), key, account, slot)`; its
  `wave()` depends on the address only, so it can go with the account's round 2. A
  large contract adds one round.
- Code: `CodeRead::at_version(version, account)`: one code record, then for
  `Code::Chunks` parallel content-addressed chunks and
  `sread::check_code_chunks(code_hash, length, &chunks, &data)`.
- Every record is a single-owner chunk of the catalog entry's owner:
  `View::new(catalog, 1, now).state(n, Part::Accounts | Storage | Code)`.
- The newest readable block: `versions::Ready { block, block_hash, state_root }` at
  `versions::id::ready(chain, slot)`, signed, not proved. Ask slots `s..s-8` at once
  and take the newest; versions exist from base + 1 to `ready.block`.
- The reference driver is the wasm crate (`rust/swarm-datasets/wasm/src/state1.rs`,
  `s1v_read`, `s1v_wave`, `s1s_read`, `s1c_read`).

## The seam

`myotis-net` gets no new dependency. New `N/statesource.rs`:

```rust
pub const VERIFY_SWARM_STATE: &str = "swarmState";
/// `None`: not available, ask the peers.
pub type Answer<T> = Pin<Box<dyn Future<Output = Option<T>> + Send>>;
pub trait StateSource: Send + Sync + 'static {
    fn account(&self, root: [u8; 32], block: u64, address: [u8; 20]) -> Answer<AccountValues>;
    /// The slot's value without leading zeros, and the account it was proved against.
    fn storage(&self, root: [u8; 32], block: u64, address: [u8; 20], position: [u8; 32])
        -> Answer<(AccountValues, Vec<u8>)>;
    /// The account's code; the caller checks it against the code hash it holds.
    fn code(&self, root: [u8; 32], block: u64, address: [u8; 20]) -> Answer<Vec<u8>>;
}
```

Installed like the fork watch (`set_fork_watch`, `reader.rs`; a `OnceLock` field on
`ElReader`): `set_state_source(Arc<dyn StateSource>)`, called by the host after the
chain starts, for chain 1 with the `swarm` feature and the switch on.

Call sites in `N/reader.rs`: in `get_account_following` after `followed_account`
(the precedent: it answers before any peer) and before `get_account_proven`; at the top
of `get_storage_keyed` (`sourced_storage`); in `get_code_pinned` before
`fetch_bytecode` (`sourced_code`). Account and slot share `source_point`: never under
Tor, only while the anchor follows the network, a head at most 60 s old. Code is asked
for at the block and root its account was verified at, only when that account is the
source's own answer (after an account the peers answered, the source would spend a
second budget proving it again), and taken only if it hashes to that account's code
hash: a code record is found by the hash, so
the source proves the account again (kept, see below) only to find the version whose
slices may hold a small code. `get_proof` stays p2p (state1 gives values, not node
lists).

Results are built as `followed_account` builds them, with
`verify_method: Some(VERIFY_SWARM_STATE)`; the caller checks
`keccak256(code) == code_hash` itself.

Where verify methods are listed, for the new one: `rust/include/myotis_engine.h`,
`myotis-api` (`AccountProofResult.java`, `StorageProofResult.java`),
`ui/.../NodeController.kt`, `docs/how-it-works/verification.md`,
`docs/spec/04-engine-and-hosts.md`, `docs/ideas/state-on-swarm.md`; a golden test
in `E/eljson.rs`; `rust/myotis-rpcd/src/rpc/tests.rs`;
`RustVerifiedReadJsonTest.java`.

## Budgets and the node

(As built for accounts; where this section and the code differ, the code is newer.)

- A read's budget: 2 s, below the peers' hedge delay (3 s), then the p2p path
  unchanged. In the EVM's oracle, the first miss or timeout of a call switches
  Swarm off for that call.
- The node cannot cancel a lookup (60 s timeout). So every fetch is a detached task
  that holds a permit of one semaphore (96) until the node returns, and writes into
  a cache of records (id to payload, about 4,096 entries); a read waits for the
  cache until its deadline. No permit free: `None` at once. A late answer is not
  wasted: base records and slices never change.
- Also cached: the catalog's entry; `Ready` per slot, with at most one probe per
  slot, run in the background and never awaited by a read (`n > cached.block`:
  `None`, and start a probe).
- The node starts when the source is installed, off the read path. Not ready,
  stopped, no peers: `None` at once.

## Who decides about the node

`swarmnode` owns the network: `set_network(Network)`, and `node()` takes no
argument. `addrhist`'s config forwards its network there and no longer stops the
node when it names no importer. `host.rs` calls `swarmnode::stop()` directly for
Tor and idle chains; `tor_on()` moves to `swarmnode`. A dev network switches the
state reader off (the catalog names mainnet only).

## Three PRs

1. **The source, the seam and the account read.** `E/swarmnode.rs`, `E/addrhist.rs`,
   `E/host.rs` (above); a reader-crate feature `testkit` exporting the synthetic
   history of `R/state1/vtests.rs`; `N/statesource.rs` and its call site;
   `E/swarmstate.rs` (`SwarmState<S: RawChunks>`: fetcher, catalogs, record cache,
   permits, ready cache; `impl StateSource`; `install(reader, rt, chain_id, dir)`); the
   docs and API comments for the new verify method.
2. **Slots and code.** The seam's `storage` and `code` with their call sites; in
   `E/swarmstate.rs` one driver for the reader crate's three steps (`drive` over a
   private `Step` trait: fetch the step's wave at once, hand over what is held of it
   ahead (`offer`, new on the reader crate's three steps), feed what it asks for, give
   up a code slice whose record is not to be had; after a refusal every record given is
   dropped from the cache, since nothing says which was wrong, and the reader crate
   ends a step at its first refusal once a record was offered), `slot_at` and `code_at`, a second
   shelf for the content-addressed chunks of a long code, and the accounts proved kept
   by `(state root, key)` with their version (256), so that a slot or code read after
   an account read does not prove the account again. One budget covers the account and
   what is read under it. Where the catalog names another dataset for storage or code
   than for the accounts at that block, the read is left to the peers. A slot or code step that is refused also drops the accounts
   proved under that root and the version record: what such a step uses of it (chunk
   counts, where the small codes start) no account read checks.
3. **The EVM's oracle.** `PoolOracle::with_state(source, block, state_root)`, set by
   `evm_executor_for` through `evm_state`: only for a run at the very block
   `source_point` names (the anchor's head or finalized block, under its attested
   root), so a run at an older block or a root that moved on uses the peers alone. The
   source is asked first in `leaf()`, `fetch_storage` and `fetch_bytecode` (for an
   account this call read with that code hash; the bytes are hashed in the oracle), and
   the first of these it cannot answer switches it off for the rest of the call.
   `prefetch_batch` asks it for every item at once (accounts, their slots, then the
   codes of the accounts it answered) under one two-second budget before the peers'
   wave, which skips what it answered; a single miss there does not switch it off, a
   wave that asked it something and got no answer does. All of a call's waiting for the source, answered or
   not, is capped at four seconds (`SOURCE_PER_CALL`). An account with a balance over
   32 bytes is no answer. A run may start without a snap peer when a source is set. As
   built, each item is its own read of the source: they share its records, its version
   and its accounts proved, not a batched
   entry. An answer from the source is not counted in the shadow-cache statistics.

## Tests without a network

The synthetic history served through `swarmfetch::tests::Store`, with a
`Source::Fixed` catalog of the test key: an account present and absent; a slot;
inline and chunked code; a tampered record (`None`, and not reused); a block above
the ready record; a ready root that differs; a node that is not ready; no permit
free; the budget, with paused time. A slot of an account without storage and of no
account; a contract's slot where the version publishes no storage (`None`, never a zero
for want of records); inline and chunked code, a code record whose chunks are another
code's (`None`, not kept, read again once right), a catalog entry without code
records. A small and a large contract's slots, changed, unchanged and never written, over the
reader crate's storage history joined with its account history (`R/state1/shistory.rs`,
`History::join`, feature `testkit`); a companion the publisher signed wrong (`None`,
nothing given to the read kept, nor the version record and the accounts proved with it,
and answered once it is right). **Not covered offline:** a small code found in a slice
(the histories write no code slices), so `skip` is reached only on mainnet.

For the oracle (`N/evm.rs`, `tests::sourced`), with no peer at all: account, slot and
code from the source; an absent account; the first miss ends it for the call; another
root is not asked; bytes that are not the code are refused; the prefetch wave fills the
caches and its misses do not end it. `evm_state` gives the source only for the anchor's
own block and root. **Not tested: an `eth_call` end to end over Swarm**, which needs a
running engine on mainnet with the switch on (part 9's live tests).

## Measured (2026-12-28, Swarm mainnet, one run, a debug build)

`swarmstate::tests::accounts_live`, from a cold node on a server: the dataset's `ready`
record was found 21.5 s after the node's start (block 26,728,077). Then three accounts
at that block, each read until it came out, with 2 s per try:

| Account | First answer | Read again |
|---|---|---|
| vitalik.eth | first try, 2.6 s | 1.5 s |
| WETH | tenth try, 9.6 s | 1.8 s |
| an address nobody uses | ninth try, 7.8 s | 1.8 s |

About 92 records per account. What it shows:

- **A cold read rarely ends within 2 s.** Many lookups of a young node fail ("all
  peers failed", streams closed, light peers that refuse), and are asked again a second
  later. So at first the peers answer, and Swarm answers once the records have arrived.
  With the first cut (96 lookups at once, a failed lookup not asked again for 20 s) no
  read came out at all; 32 at once and a retry after 1 s gave the table above.
- **A warm read is computation, not network:** all records were held, and the read still
  took 1.5 to 1.8 s in a debug build. The reader runs the whole read again for every
  record it is fed, so its work grows with the square of the records. A release build
  is not measured yet; if it is not far below the budget, the step needs a way to take
  many records at once.

### Slots and code (the same day, one run, a debug build)

`swarmstate::tests::slots_and_code_live`, the node again about 20 s old:

| Read | First answer | Read again |
|---|---|---|
| WETH `decimals` (slot 2), 18 | 27th try, 18.5 s | 71 ms |
| USDT total supply (slot 1) | 18th try, 15.8 s | 77 ms |
| WETH code, 3,124 bytes (its account proved before) | first try, 0.2 s | 4 ms |
| USDT code, 11,075 bytes in three chunks | first try, 0.4 s | 61 ms |

A slot's wave at a version is about 115 records. The first cut of this read never came
out, with every record held: the step ran once for each record fed, and two seconds
were not enough for that in a debug build. The steps now take the held records of their
wave ahead (`offer`), so a read runs the step once per round of fetching and a warm read
takes milliseconds. That also answers the warm account read measured above (1.5 to
1.8 s), which went through the same loop.

## Not known yet

- A cold read's time from a node that has run for minutes (above: a node 20 s old),
  and any read's in a release build.
- How soon after a block its ready record appears, which decides the hit rate at
  `latest`.
- The cost of the node's start on Android.
- The postage batches end between 2027-01-18 and 2027-02-07: every miss stays a
  silent fall to p2p.
- Lookups a read left behind hold their permits until the node gives up (60 s), so a
  burst of cold reads can leave none for about a minute.
- The `ready` record is probed only by a read that misses, never by the keeper: with a
  publisher one block ahead of the head, a client that reads once per block is answered
  from Swarm at most every second time. A probe per slot in the keeper would remove that.
- The decoders of `ethswarm-format` now run in the engine on bytes a publisher wrote,
  under `panic = "abort"`: the audit of part 8 covers them as well as the node.
  With slots and code, `R/state1/svread.rs`, `sread.rs` and `codes.rs` run there too. Sites
  the review of that part could not trace to a decoder's bound, for the audit:
  `svread.rs` `groups[t - 1]` (an inline child change's depth), `m[t]` and `m[0]` (a
  section-7 entry's chunk counts), `tops.swap_remove(mine)` on every source where only
  the newest's count is checked; `sread.rs` `k[depth - 1]` as a split group goes down.
- A slot's wave is about 115 lookups against 32 permits that account reads share: a
  burst of slot reads (a token list, an `eth_call`'s prefetch wave) can take the Swarm
  answer from account reads. **Not measured, and the EVM's oracle uses this driver
  since PR 3**, while the reader is off by default. Whether that order stands is the
  owner's to say; the measurement is due before the reader is switched on by default
  (plan, part 9).