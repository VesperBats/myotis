# Measuring the P2P overhead

What the engine's peer-to-peer traffic is spent on, how long a cold start takes, and how many
peers come and go. [data-usage.md](data-usage.md) counts how many bytes each layer moves and is
in every host; this page is about a **measuring tool** that says what they were for. No release
host runs any of it.

The recorder (`rust/myotis-engine/src/measure.rs`) is part of the engine library behind the
cargo feature `measure`, which is off in every release build: its file names the peers and
chunks a device talked to.

## Running it

Linux with glibc, a C compiler and the Rust toolchain, on a network that lets a process reach
peers (any TCP port, and UDP):

```bash
rust/bench/overhead/run.sh ~/overhead pilot     # 5 minutes: does everything get through?
rust/bench/overhead/run.sh ~/overhead all       # about two and a half hours
rust/bench/overhead/reprobe.py ~/overhead       # churn: a day, in rounds; start it after the runs
rust/bench/overhead/gateway.py ~/overhead/cold-default-1.jsonl --gateway https://…
rust/bench/overhead/analyse.py ~/overhead > summary.json
```

The runs differ in what the engine reads from:

| Mode | What runs |
|---|---|
| `default` | what a release does on mainnet: Swarm first, then the peers; all three networks are up |
| `p2p` | nothing read from Swarm, no Swarm node: EL and CL peers only |
| `swarm` | the embedded Swarm node alone, asked for one known chunk |

`cold` starts each from an empty data directory, `warm` from the one the cold run left.
DNS discovery is off, as on a phone. The first verified account read is asked for from the
first moment on, twice a second, so its time is the time to a usable answer.

## What is counted, and where

- **By message**: `myotis_net::observe` hands every EL message (discv4 packet, RLPx frame) and
  CL message (req/resp, gossip) to one observer, which only the recorder installs. Without one
  it costs an atomic load per message. It also reports each peer that connects, fails or leaves.
  `myotis_swarm::observe_reads` does the same for chunk reads.
- **By socket**: `rust/bench/overhead/netshim.c`, preloaded, counts every byte and packet of
  every socket. That covers what the engine cannot see: the vendored Swarm node, QUIC below its
  streams, and the kernel's packet counts, from which the IP and TCP/UDP headers are estimated.
- Swarm's hive gossip is read from the vendored node's trace log.

`analyse.py` sorts every byte into one purpose: `discovery`, `upkeep`, `gossip`, `data`,
`serving` or `headers` (defined at its top). `upkeep` of CL and Swarm is what the sockets moved
beyond the messages counted: handshakes, encryption and multiplexer framing, identify, pings,
and on Swarm also pricing, settlement and the requests themselves.

## In an app

An app is measured with its own code unchanged: build the engine with `--features measure`
(Gradle: `-PmeasureEngine`, for the host, Android and iOS libraries alike) and
put an empty file `measure.on` into the data directory of the network to measure. The next
handle created there is recorded to `measure-<unix ms>.jsonl` beside it. One network at a time:
messages are observed process-wide.

The Android app, built apart from the installed ones (`com.jaeckel.ethp2p.android.measure`):

```bash
./gradlew :android-app:assembleDebug -PmeasureEngine
app=com.jaeckel.ethp2p.android.measure
adb install android-app/build/outputs/apk/debug/android-app-debug.apk
adb shell run-as $app mkdir -p cache              # where Myotis keeps the engine's state
adb shell run-as $app touch cache/measure.on      # before the first start: a cold one
adb exec-out run-as $app cat cache/measure-<unix ms>.jsonl > phone-cold-1.jsonl
```

An app that embeds the engine takes it from `./gradlew publishToMavenLocal -PmeasureEngine`; a
release (`-PpublishRelease`), the Android app's release build, the desktop installers and the iOS
release framework refuse the flag. A library built with it and staged by hand is not caught.

One JSON object a line, `e` its kind and `ms` the milliseconds since the record began (a
monotonic clock; `unixMs` in the first line is the wall clock). The file is flushed every
second.

| `e` | Fields |
|---|---|
| `start` | `mode` (`app` in an app), `warm` (the directory held a peer cache), `unixMs`, `abi` |
| `started`, `pausing`, `paused`, `resumed`, `stopped` | the handle's lifecycle. `pausing` and `stopped` are written before the peers are let go, so that `analyse.py` does not count them as having left |
| `peer` | `layer` (`el`, `cl`), `change` (`connected`, `dialfailed`, `unusable`, `disconnected`), `addr`, `id` |
| `chunk` | a Swarm read: `addr`, `bytes` (null: not delivered), `took` ms, `notReady`, `cached` |
| `read` | a read the host made: `name` (`account`, `storage`, `call`, `block`, `fees`, `receipt`; never its arguments), `ok`, `took` ms, `answerBytes`, `verifyMethod` and `failReason` (the engine's fixed words), `error` (whether there was one, not its text). The first with `ok` is the first verified answer |
| `sample` | `status`, `kinds` (since the start, per message: messages in, messages out, bytes in, bytes out), `net` (sockets; null without the shim). Every second for three minutes after a start or resume, then every ten; none while paused |

`analyse.py` reads these files too. Without the shim it has no packet headers, CL has only its
messages (no framing, no discv5) and Swarm only its chunks and hive gossip.

## Limits

- A peer's session length is known only for sessions that ended within a run; of the others,
  only a minimum.
- `reprobe.py` asks whether a peer's TCP port still accepts. A node that is full still counts as
  there, and one that moved to another address counts as gone.
- Gossip is counted once per message: libp2p drops further copies before anyone sees them, so
  their bytes are in CL `upkeep`. The engine subscribes to no topic by default (the early head
  is off), so this matters only with it on.
- A chunk delivered twice in a run is taken for a hit in the Swarm node's memory and counted
  once.
- `discovery` for Swarm is hive gossip alone. Dials to peers it named are `upkeep`.
- A computer's connection is not a phone's: byte counts carry over, times do not (a mobile
  network adds round-trip time, and its NAT drops idle UDP mappings sooner).
- `ms` stands still while a phone is suspended, so times and session lengths leave that out.
- The gateway comparison is a measurement only. No release reads from a gateway, and whether
  one may is a rule (`.claude/agent/data-sources.md`).
