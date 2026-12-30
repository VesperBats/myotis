# The Swarm client, part 9: on by default

Status: 2026-12-30. Built: the default, and the waits while Swarm does not deliver. Live
tests: see the end. Part of [swarm-client-plan.md](swarm-client-plan.md).

## What the owner asked for (2026-12-30, for v0.1.28)

- The desktop and the Android app serve Swarm data through the JSON-RPC, by default,
  except where it is stale or not available. The same when the engine is embedded as the
  Android library (Punicus), and in the daemon and `myotis-rpcd`.
- While Swarm fails, it is asked again after an increasing wait, not on every call.
- No difference between metered and unmetered connections for now.

## The default

`swarmsettings::Settings::INITIAL`: every dataset is on before a host sets anything, in a
build that can read from Swarm (the `swarm` feature, not iOS). So an embedder gets it
without a call. A host that wants the peers alone sets `{}` before it starts a chain; a
host that sets anything gets exactly what it sets, as before (a key left out is off).

The switch "Read from Swarm first" of the desktop and the Android app is on until the user
turns it off. An engine that refuses it (a build without the reader) changes nothing
stored.

Nothing else moved: mainnet only, nothing under Tor routing, 60 seconds for the latest
data, every answer checked on the device against a block verified through a trust anchor.

## While Swarm does not deliver

**A gate between the reader and the source** (`myotis-net/src/el/sourcegate.rs`): one for
state, one for the newest blocks (up to three minutes old, often asked for before their
publisher has written them) and one for all older blocks.

- Open: every read asks Swarm first, within the budgets it had (2 seconds for state, 3
  for a block's files).
- Three reads one after the other that took at least half a second and brought nothing
  close it. From then on reads go to the peers at once.
- After 5 seconds, then 10, 20, 40, up to 5 minutes, the next read is tried on Swarm
  **beside** its caller, who gets the peers' answer without waiting. An answer within the
  time a caller would wait opens the gate, and the waits start over. A slower one does
  not, or every reopening would cost three callers their full wait.
- A block's file that does not verify against the header is a miss.
- Not counted: a miss that comes back at once (it costs nobody anything), a read whose
  caller left early, and all but one of the misses of reads that ran together (one call
  may read many slots).
- The last resort goes past the gates: a block no peer serves is still asked of Swarm.

**The transaction index has no gate.** It is asked only for a hash the peers' scan did not
find, so there is nobody to ask in its place, and once in 30 seconds for each hash.

**The newest block Swarm holds** (`SwarmState::look`): after 12 lookups in a row without a
record, rounds of lookups are made with the same growing wait. So a publisher that stopped
costs one round every five minutes and not one every few seconds, and one that is back is
found within five minutes. Lookups of a node that has too few peers do not count.

**Light-client updates** are read by the sync loop and not by calls. They keep the fixed
pauses of part 4 (a minute after a miss).

**`latest` while the state gate is closed** is the light client's head: the peers answer
then, and could answer nothing newer at Swarm's older block. The source is tried at the
newest block it holds itself (`StateSource::try_at`, from the follower every three seconds,
at the gate's waits), since reads at the head cannot be the try.

**Starting over.** A new node (after a pause, Tor routing or an ended node) and any change of
the settings open the gates and end the waits at once.

**Stale is not a failure.** Whether Swarm's newest block may serve `latest` is decided for
each read from what is known then (part 7: 60 seconds), at no cost.

## Not decided here

- Fixed numbers: three misses, half a second, 5 seconds to 5 minutes. They rest on
  judgement, not on measurements.
- A dataset whose records usually take longer than a read's budget keeps its gate shut
  although it delivers. The live tests look for that.

## Live test, 2026-12-30, Ethereum mainnet

`myotis-rpcd` with no Swarm setting, a fresh data directory, on a server; one read a
second in a wallet's mix (balances of three accounts again and again, balances of others,
ERC-20 `balanceOf`, the newest block whole, blocks 300 to 150,000 back whole). Every answer
was compared with a Geth node of the owner's: none differed for a block that node had.

**What it found.** The vendored node never asked its peers for the free refresh of its
debt, because the one command `rust/swarm` uses kept no account of it
(`rust/vendor/ant-patches/0004`). After a few chunks every peer refused with "debt limit
reached". The same load, before and after that patch:

| Asked of Swarm first | before: answered / not | after: answered / not |
|---|---|---|
| state | 12 / 44 | 202 / 22 |
| older blocks | 11 / 14 | 31 / 0 |
| newest blocks | 21 / 16 | 31 / 0 |
| refusals by peers | thousands | 0 |

Before it, the gates closed again and again; after it, none closed. The 22 misses are reads
that ran out of their 2 seconds.

| Read, after the patch | median | 9 of 10 within | longest |
|---|---|---|---|
| balance, account seen before | 0.3 s | 0.8 s | 2.2 s |
| balance, other account | 0.7 s | 1.1 s | 2.1 s |
| ERC-20 `balanceOf` | 1.2 to 1.8 s | 2.9 to 3.5 s | 5.0 s |
| newest block, whole | 0.8 s | 1.8 s | 2.1 s |
| older block, whole | 1.3 s | 2.5 s | 2.7 s |

`latest` was 24 to 25 seconds old in the median and 50 at most, by its timestamp. The Swarm
node was ready within 75 seconds of the start. A transaction 1,000 and one 30,000 blocks
back were found through the index in 15 to 16 seconds each; one 400,000 back was not found
(the index does not reach it).

**Bursts.** Four times 44 reads at once (25 balances and 15 `balanceOf` of accounts not seen
before, 4 whole blocks), 2 to 15 seconds apart, on a node 75 seconds old: every read
answered, no error, 2.4 to 7.9 seconds for all 44. Swarm answered 65 state reads and gave
nothing for 130, and 10 block files against 6; the peers served the rest. The free allowance
is what limits it: chunk reads waited for credit 675 times, and no peer refused. No gate
closed (the misses of reads that ran together count once).

Not tested yet: a phone, a metered or slow connection, the data used. Two things to look at
there: the node is stopped at every pause and joins Swarm again from the pinned bootnodes at
every resume (it keeps no list of peers), and what its 24 peers and the lookup in every slot
cost in data and battery.
