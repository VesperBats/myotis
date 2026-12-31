# Measuring the P2P overhead

What the engine's peer-to-peer traffic is spent on, how long a cold start takes, and how many
peers come and go. [data-usage.md](data-usage.md) counts how many bytes each layer moves and is
in every host; this page is about a **measuring tool** that says what they were for. No release
host runs any of it.

## Running it

Linux with glibc, a C compiler and the Rust toolchain, on a network that lets a process reach
peers (any TCP port, and UDP):

```bash
rust/bench/overhead/run.sh ~/overhead pilot     # 5 minutes: does everything get through?
rust/bench/overhead/run.sh ~/overhead all       # about two hours
rust/bench/overhead/reprobe.py ~/overhead       # churn: a day, in rounds; let it run beside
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
  CL message (req/resp, gossip) to one observer, which only the measuring program
  (`rust/myotis-engine/examples/p2p_overhead.rs`) installs. Without one it costs an atomic load
  per message. It also reports each peer that connects, fails or leaves.
  `myotis_swarm::observe_reads` does the same for chunk reads.
- **By socket**: `rust/bench/overhead/netshim.c`, preloaded, counts every byte and packet of
  every socket. That covers what the engine cannot see: the vendored Swarm node, QUIC below its
  streams, and the kernel's packet counts, from which the IP and TCP/UDP headers are estimated.
- Swarm's hive gossip is read from the vendored node's trace log.

`analyse.py` sorts every byte into one purpose: `discovery`, `upkeep`, `gossip`, `data`,
`serving` or `headers` (defined at its top). `upkeep` of CL and Swarm is what the sockets moved
beyond the messages counted: handshakes, encryption and multiplexer framing, identify, pings,
and on Swarm also pricing, settlement and the requests themselves.

## Limits

- A peer's session length is known only for sessions that ended within a run; of the others,
  only a minimum.
- `reprobe.py` asks whether a peer's TCP port still accepts. A node that is full still counts as
  there, and one that moved to another address counts as gone.
- `discovery` for Swarm is hive gossip alone. Dials to peers it named are `upkeep`.
- A computer's connection is not a phone's: byte counts carry over, times do not (a mobile
  network adds round-trip time, and its NAT drops idle UDP mappings sooner).
- The gateway comparison is a measurement only. No release reads from a gateway, and whether
  one may is a rule (`.claude/agent/data-sources.md`).
