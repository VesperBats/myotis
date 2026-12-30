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

**Per kind of data** (state, blocks, transactions): `myotis-net/src/el/sourcegate.rs`, a
gate between the reader and the source.

- Open: every read asks Swarm first, within the budgets it had (2 seconds for state, 3
  for a block's files, 8 for a transaction the scan did not find).
- Three reads in a row that took at least half a second and brought nothing close it.
  From then on reads go to the peers at once.
- After 5 seconds, then 10, 20, 40, up to 5 minutes, the next read is tried on Swarm
  **beside** its caller, who gets the peers' answer without waiting. The first answer
  opens the gate, and the waits start over.
- A miss that comes back at once (the block is not in the dataset, the node has too few
  peers yet) neither closes nor opens it: it costs nobody anything.
- The last resort goes past the gate: a block no peer serves is still asked of Swarm.

**The newest block Swarm holds** (`SwarmState::look`): after 12 lookups in a row without a
record, rounds of lookups are made with the same growing wait. So a publisher that stopped
costs one round every five minutes and not one every few seconds, and one that is back is
found within five minutes.

**Light-client updates** are read by the sync loop and not by calls. They keep the fixed
pauses of part 4 (a minute after a miss).

**Stale is not a failure.** Whether Swarm's newest block may serve `latest` is decided for
each read from what is known then (part 7: 60 seconds), at no cost.

## Not decided here

- Fixed numbers: three misses, half a second, 5 seconds to 5 minutes. They rest on
  judgement, not on measurements.
- A dataset whose records usually take longer than a read's budget would keep its gate
  shut although it delivers. The live tests look for that.
