# The Swarm client: plan

Status: 2026-12-30. Built for v0.1.28 and on by default: parts 1 to 5, 7 (all but the source
on results), 8 and 9. After the release: part 6, the source on results, the full audit of
the node and fuzzing (VesperBats/myotis#1015). The rule this implements is
`.claude/agent/data-sources.md` (*Data from Swarm*); where the two differ, the rule
holds. Branch: parts into `feature/swarm-datasets`.

## Goal

The Rust engine on desktop and Android reads lc1, state1, blocks1, tx1 and addr1 from
Swarm first, through the embedded node, and falls back to p2p (devp2p, libp2p) when
Swarm is stale, has no data, does not answer or fails a check. Mainnet only: the
shipped catalog names no other chain, so every other chain stays on p2p.

## Owner's decisions this builds on

- 2026-12-26: Swarm data is allowed where the light client can verify it. Stale means,
  for latest-data requests only, that the newest usable Swarm block is older than 60 s
  by its timestamp. A host may set a shorter limit, down to 0, never a longer one.
  `latest` never goes back to an older block. The vendored ant is audited for panics on
  peer input, and reachable ones are patched, before a release reads Swarm by default.
- 2026-12-28: `:myotis-api` gets (1) a runtime setting: Swarm reads on or off, the
  staleness limit (0 to 60 s), and optionally another catalog feed or fixed dataset
  owners, which replace the default; (2) a status field with the active catalog and
  settings; (3) a field on read results naming the source, Swarm or p2p. A setting the
  engine cannot apply is refused with a permanent error. New engine ABI number.

## What exists

- `rust/swarm` (`myotis-swarm`): the embedded node. One read, `SwarmNode::chunk`, raw
  wire bytes; `None` is "not delivered", never "absent".
- `rust/swarm-datasets/reader` (`myotis-swarm-reader`): the datasets' checks, without
  I/O. Step machines (`next()` asks for a record, `feed()` takes it) for state1 and the
  catalog; pure check functions for blocks1, tx1, addr and lc1. Linked into the engine
  by #987 and called by nothing.
- `rust/myotis-engine/src/addrhist.rs`: the only Swarm reader in the engine today
  (addr1, through the older `rust/myotis-addr1`).
- Part 1: `swarmnode.rs`, the engine's one node, and `swarmfetch.rs`, checked reads of
  a SOC, a chunk and a file (the file with a size limit and a deadline).

## What is missing

1. A node the whole engine decides about. Part 1 moved it out of `addrhist`, but the
   address history's settings still choose its network and stop it when they name no
   importer, and `host.rs` stops it through `addrhist`. With a second reader that has to
   move: one place for the network, and a stop only on Tor or idle chains.
2. Deadlines and retries around single reads (a SOC, a chunk): the fetch layer bounds
   a file read, a single chunk only by the node's 60 s timeout. The "not ready yet" wait
   still lives inside `addrhist`.
3. Drivers the reader does not have: the newest `ready:<slot>` of state1, the newest
   `optimistic:<slot>` of the head with the tip records below it, blocks1's newest
   finalized header, the head feed of tx1.
4. A way for lc1 records to reach the sync loop's own processor (`sync.rs` has no hook
   for an update that does not come from a libp2p peer), behind the same anchor-age
   bound (`ws_anchor_stale`).
5. One place that decides what `latest` is, so that it never goes back when the source
   changes.
6. Settings, status and the source of a result, through `:myotis-api`.

## Parts

Each part was one or more PRs into `feature/swarm-datasets`. Until part 9, Swarm reads other
than addr1 were off unless the host turned them on.

1. **The shared node and the fetch layer (built).** `swarmnode` (the node, moved out
   of `addrhist`; one change: a node replaced for another network is stopped at once)
   and `swarmfetch` (checked SOC, chunk and file reads). addr1 keeps working through
   the shared node.
2. **The catalog (built, `swarmcatalog.rs`).** A feed's newest catalog read through
   the checked reads, brought up to date when the reader crate says it is due, and kept
   across restarts (`swarm-catalogs.json`). Not yet: the engine holding one, the setting
   reaching it, and who decides the node's network and its stops; they come with the
   first reader that needs them, part 3. As planned at first: the default
   catalog and the feed, kept across restarts; the
   setting (`Source`); which entry answers which block.
3. **state1 in front of the snap reads (built, [swarm-client-part3.md](swarm-client-part3.md)).** The `ready` probe; account, storage and code
   reads at a block the engine already verified (`StateRead`/`VersionRead`,
   `SlotRead`, `CodeRead`), tried before the peers in `get_account`, `get_storage`,
   `get_code` and in the EVM's oracle; a deadline, then p2p. A new `verifyMethod`.
4. **lc1 into the sync loop (built, [swarm-client-part4.md](swarm-client-part4.md)).**
   Updates and finality from lc1 records, fed to the loop's processor; p2p for what
   lc1 does not bring. Not the bootstrap: lc1 holds one block's per period, the loop
   needs its trust anchor's.
5. **The head, blocks1 and tx1 (built, [swarm-client-part5.md](swarm-client-part5.md)).** The newest block from the head's optimistic records
   and tip records; headers, bodies, receipts and transaction lookups from blocks1 and
   tx1, each checked against a verified header.
6. **addr1 through the reader crate, with its tip index (after v0.1.28).** Retires the second copy of
   the format in `rust/myotis-addr1`.
7. **The API (built but for the source on results, [swarm-client-part7.md](swarm-client-part7.md)).** Settings, the status field, the source on results, the 60 s rule and
   the single `latest`, in `:myotis-api`, the C ABI, UniFFI, the JVM and iOS hosts;
   Java and Go engines refuse the setting by name. ABI bump.
8. **The panic audit (read and hardened, accepted by the owner for v0.1.28; the full audit is VesperBats/myotis#1015; [swarm-client-part8.md](swarm-client-part8.md))** of the vendored ant, the reader, `ethswarm-format`, `ruzstd`
   and the alloy decoders on peer input, with patches.
9. **On by default (built, [swarm-client-part9.md](swarm-client-part9.md)),** with live tests (done on a server; a phone is still to come): stale, unreachable and
   missing data, and `eth_call` speed over state1.

## Risks seen while mapping

- The EVM's oracle is synchronous and a cold state1 read is 55 to 105 chunks, so a
  read needs a tight overall deadline and parallel fetches, or the fallback comes too
  late.
- A read dropped at its deadline ends the engine's tasks, but the node goes on with
  every lookup it was sent (nothing cancels one whose answer is no longer awaited): up
  to 16 per file read. With tight deadlines in front of the EVM's oracle, abandoned
  lookups can pile up in the node; part 3 has to bound or cancel them.
- The node does not route through Tor, and iOS has no node: both read p2p only, and
  silently so (not the `-32602` the address history gives there).
- The postage batches run out between 2027-01-18 and 2027-02-07: missing data must
  read as "fall back", never as an error.
- From mainnet's Glamsterdam fork (2027-01-26) a block of blocks1 is proven by the entry
  of the next block's slot; `rust/swarm-datasets` has that rule since 2027-01-02. An lc1
  header then names an execution block by hash only, which its browser reader cannot
  start from yet (`rust/swarm-datasets/wasm/README.md`).
