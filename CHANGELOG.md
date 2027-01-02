# Changelog

Every release of Myotis, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Each release's installers, engine
libraries and checksums are on its
[GitHub release](https://github.com/biafra23/myotis/releases); every release so
far is a pre-release. The release PR adds its entry here
(`.claude/agent/releases.md`, step 7); numbers in parentheses are pull requests
and issues of this repository.

A release candidate's entry lists what it adds over the release before it; the
final release lists only what came after its last candidate. The **engine ABI**
is the number an embedder gates on (`init()` in the Node addon,
`myotis_init()` over the C ABI): from 0.1.3 on, each entry names the one it
ships when it moved. The entries up to 0.1.20 were written after the fact from the GitHub
release notes; those notes stay the full record of each release, including
its trust anchors and release checks.

## [Unreleased]

### Changed

- **The Swarm dataset readers know mainnet's Glamsterdam fork** (epoch 505,600,
  2027-01-26). The `rust/swarm-datasets` readers now accept light-client
  objects in the fork's shape, and prove a block after the fork by the entry
  of the next block's slot, as eth2swarm publishes it. The desktop and
  Android apps check Swarm's data another way and did not depend on this;
  new tests cover their reads past the fork. The browser reader cannot use a
  finalized block after the fork yet: it goes on from the newest older block it
  can verify, and about a day after the fork it can no longer verify new
  summaries of closed periods (`rust/swarm-datasets/wasm/README.md`).

## [0.1.28] - 2026-12-31

Desktop and Android now read Ethereum mainnet from the Swarm network first, and
from their peers where Swarm does not deliver. The engine ABI is 65.

### Security

- **The publisher of an address index could crash the apps that read it.** The
  address history on Swarm (off unless the user configures an importer key)
  read a bucket's pages file of up to 256 MiB whole. A file of that size,
  signed by the configured importer, would take an estimated 2 GB of memory and
  so could end the app. Only the holder of that key could do it, not a Swarm
  peer. A file above 1 MiB is now searched page by page for the one address
  asked for, with one page in memory at a time. Affected: 0.1.23 to 0.1.27 on
  desktop and Android, with an importer key set (#1016).

### Added

- **Ethereum mainnet is read from Swarm first**, on desktop and Android and in the
  Android and desktop engine library, the daemon, and `myotis-rpcd` built with
  `--features swarm` (Rust engine). Account state, storage and code, light-client
  updates, and block bodies and receipts are asked of the Swarm network before the
  node's peers, through the embedded Swarm light node. Every answer is
  checked on the device against a block the light client verified, as a peer's
  answer is. Where Swarm lacks the data, is too slow or fails the check, the
  peers are asked; while it does not deliver, it is left alone for 5 seconds,
  then for longer and longer up to 5 minutes. On by default. Off: in the
  apps, Settings → Expert mode → "Read from Swarm first";
  `-PswarmSettings='{}'` for the daemon,
  `myotis-rpcd --swarm-settings '{}'`, `setSwarmSettingsJson("{}")` for an
  embedder. Nothing is read from Swarm while Tor routing is on. Not on iOS, in the
  Node.js addon, or in the Java and Go engines (#976 to #979, #981, #984, #985,
  #987, #990 to #992, #994 to #999, #1001, #1004 to #1006, #1008, #1010, #1011,
  #1013, #1017 to #1021).
- What that means for users: the node connects to Swarm peers from the user's IP,
  on mobile data too, and what it asks for narrows down which accounts the user
  looks at, as asking a peer does (`docs/how-it-works/privacy-and-tor.md`). Its
  traffic is not in the data usage the apps show.
- What the default rests on: a review, by reading, of the code the embedded Swarm
  node (`ant`) runs on what a Swarm peer sends. It found no panic that a peer can
  cause. A full audit is still to come (#1015); a panic there would end the app, or
  an embedder's process.
- Older transactions are found by their hash, as far back as the index on Swarm
  reaches (block 26,570,368 in the catalog shipped): it is asked when the scan of
  the newest blocks did not find the hash. Before, `eth_getTransactionByHash` and
  the receipt answered `null` for them. For a transaction older than the index,
  `null` still means not found by this node.
- A Swarm row on the Status screen (in Expert mode), and `swarm` in `myotis_status` and the
  daemon's `status`: what is read from Swarm, whether the node is ready, its
  peers, and the catalog of datasets in use.
- For embedders (engine ABI 65): `MyotisEngine.setSwarmSettingsJson`,
  `StatusSnapshot.swarm`, and `verifyMethod` `"swarmState"` on account and storage
  reads answered from Swarm.

### Changed

- `latest` is the newest block Swarm holds while that is at most 60 seconds old,
  the same block for every method (`eth_blockNumber` included), so it can be a
  block or two behind the light client's head; it never goes back to an older
  block. `"latestMaxAgeSeconds"` in the Swarm settings sets a shorter limit.
  While Swarm does not deliver, `latest` is the light client's head.
- The embedded Swarm node asks its peers for the free allowance they grant a
  light node. Before, a peer refused after a few chunks, which could slow
  or fail reads of the address history too.
- The mainnet checkpoint table reaches block 26,744,789. The embedded checkpoints
  and bootnodes are those of 0.1.27.

## [0.1.27] - 2026-12-30

Update now: this release closes a way for a consensus peer to hold a node's head
on an old block (see Security). Besides that fix and refreshed trust anchors
nothing changes; the engine ABI stays 64.

### Security

- **A light-client server could take a node's head back to an older block and
  hold it there.** A light-client update carries the slot it was signed at, and
  that slot is not covered by the sync committee's signature. All three engines
  (Rust, Java, Go) took an update's attested header as the newest head whenever
  its signature slot was higher than the last one, and never compared that slot
  with the slot the header attests. So one of the consensus peers a node polls
  could serve a genuine older finality update with its signature slot raised:
  the node's head went back to that older block, and every honest update after
  it was turned away as older, until the clock passed the raised slot (at most
  the rest of the sync-committee period, about 27 hours on mainnet). What the
  node served stayed cryptographically verified throughout; it was no longer
  the latest: `latest`, balances and nonces could be shown as of an old block,
  and reads at the head could fail once peers had pruned that block's state.
  Finalized data was not affected. Affected: every release so far, on every
  network, on desktop, Android and iOS, and embedders of any engine. Now the
  head moves only to a header that attests a later slot than the one held, as
  the consensus specification has it, and an update whose slots are out of
  order (`signature_slot > attested slot >= finalized slot`) is refused
  (#1009, #774).

### Changed

- Trust anchors: the embedded checkpoints of mainnet, Gnosis, Sepolia and
  Chiado moved to 2026-12-29 (mainnet slot 15,978,240, Gnosis slot 31,914,144,
  Sepolia slot 11,902,624, Chiado slot 26,633,984) in the Java and Rust
  engines, and mainnet's in the Go engine too. The mainnet checkpoint table
  reaches block 26,737,486, and Gnosis Chain's block 50,043,324 (it ended at
  49,469,393, of 2026-11-26).

## [0.1.26] - 2026-12-28

Update before 2027-01-26: from that day on, earlier releases no longer follow
Ethereum mainnet (see the first entry).

### Added

- Ethereum mainnet's Glamsterdam fork, scheduled for 2027-01-26 14:40:23 UTC
  (epoch 505600; Gloas on the consensus layer, Amsterdam on the execution
  layer), as Sepolia's has been since 0.1.13. The Rust and the Java engine
  carry its schedule: the Gloas light client from that epoch on, and the
  execution-layer fork id that announces Amsterdam beforehand and becomes
  `0xb58019c7` at the fork. The Rust engine's EVM runs Amsterdam blocks. A
  release before this one cannot read the light-client data mainnet serves
  after the fork and loses its execution peers there, so it stops verifying
  mainnet. Two limits remain on mainnet from the fork on:
  - **Java engine:** it follows the chain, but `eth_call` and
    `eth_estimateGas` on an Amsterdam block are refused (`-32602`), as on
    Sepolia: its Besu cannot price the fork. The apps use the Rust engine by
    default.
  - **Go engine** (desktop, chosen explicitly): it has no Gloas light client
    and stops verifying mainnet at the fork. Its fork id follows the fork.
- The early head, off by default (#959): a desktop or daemon host on the Rust
  engine can verify the newest block seconds into its slot, from the sync
  committee's gossiped signatures, instead of waiting for the next block. On
  with `myotis-rpcd --early-head` or `MYOTIS_EARLY_HEAD=on`. The status JSON
  gains an `earlyHead` object (`null` when off), and `eth_getProof` may answer
  at an early head once two thirds of the committee have signed it. Not on
  mobile, and not on a network past its Gloas fork (Sepolia now, mainnet from
  2027-01-26).
- EIP-1459 DNS discovery on every platform (#809). The engine walks the ENR
  trees through the host's own DNS TXT lookup — `DnsResolver.rawQuery` on
  Android, `DNSServiceQueryRecord` on iOS — so Private DNS, VPN DNS and
  per-app network rules apply; on the desktop, where there is no such port,
  it reads the system's resolver configuration itself. Only the resolvers the
  device is configured with are ever asked: the public fallbacks
  (`1.1.1.1`/`8.8.8.8`) are gone from the Java engine, so a
  DNS-over-TLS/`dnscrypt-proxy`/Tor `DNSPort` set-up is not routed around. A
  resolver that answers no TXT is respected — discovery stays off, the reason
  is logged once and reported as the status JSON's `dnsDiscovery` (shown by
  the apps) — and the walk still stays off under Tor.
- Logs and activity touches carry their block's timestamp (#940). Every log
  of `eth_getLogs` and of a receipt (`eth_getTransactionReceipt`,
  `eth_getBlockReceipts`) has `blockTimestamp` (a hex quantity, after
  `blockHash`, as geth writes it), and every touch of the address activity
  has `blockTimestamp` (unix seconds), each from the block's verified header,
  so a wallet can date the rows it builds from them. The Java engine's
  receipts carry it too.
- The log index dates the logs it already holds: a log indexed before this
  release, or restored from a seed, has no timestamp, and neither has a log
  of an imported or dropped-in file (its dates are only its writer's word,
  so they are dropped on load). The engine now reads the header of the block
  each one names in the background (headers by number from the snap pool,
  newest blocks first, held on a metered network and while the backfill
  walk is paused) and takes the timestamp of the one whose hash is the log's
  stored `blockHash`. Until then such a log leaves the field out; a block
  before Gnosis Chain's merge (an AuRa header) stays undated. Myotis never
  guesses a date.

### Changed

- Trust anchors: the embedded checkpoints of mainnet, Gnosis, Sepolia and
  Chiado moved to 2026-12-28 (mainnet slot 15,967,616, Gnosis slot 31,888,704,
  Sepolia slot 11,891,904, Chiado slot 26,608,368) in the Java and Rust
  engines, and mainnet's in the Go engine too. The mainnet checkpoint table extends to
  block 26,726,488, cross-checked against a second node. The mainnet
  bootnodes, devp2p's and Swarm's, were compared with their sources and are
  unchanged.
- Engine ABI 64 (0.1.25 shipped 62): the host's TXT lookup
  (`set_dns_txt_lookup`, and `myotis_set_dns_txt_lookup` with its release
  callback — a replaced lookup's `user_data` may be freed only once the engine
  says so) and the status JSON's `dnsDiscovery` reason (#809); ABI 63's
  `blockTimestamp` on logs and activity touches (#940).
- The log index's snapshot is written as MLIX v4 once a log in it carries a
  timestamp; v1-v3 files still load. An engine before ABI 63 does not load a
  v4 file (it re-indexes).
- **Breaking for embedders of the engine libraries** (#809): a host that wants
  its own resolver asked (Android, iOS) now hands the engine a
  `DnsTxtLookup` port — `EnginePorts` gains a `dnsTxtLookup` component, and
  `DnsServers`/`DnsServerProvider` are gone (a host no longer supplies server
  addresses). `StatusSnapshot` gains `dnsDiscoveryWarning` (the status JSON's
  `dnsDiscovery`). Recompile against `myotis-api`; a host that supplies no
  port still walks on the desktop, through the system's configured servers.

### Fixed

- Rust engine: a snap peer that keeps going silent between the reads it
  answers is no longer kept for good. Every answer used to reset its failure
  count, so it never reached the three in a row that evict a peer, and after
  each 30 s bench it was asked first again. On a Gnosis Bee node one such
  peer held `eth_call` p99 at 6–13 s for four days. The pool now also counts
  its lapses over the last hour: reads it timed out on, or sat on, while
  another peer answered them. A fast "no" is not a lapse. Lapses are counted
  in episodes of 30 s, so a stall counts once for every 30 s it lasts. After
  two episodes the peer is asked after the other peers that have the head.
  After four it is evicted and saved as `snapbad`, which puts it last in the
  dial order until it serves again. The count is kept by address, so a peer
  re-dialed within the hour comes back with it, and its next lapse evicts it
  again (#955).
- ENS ownership on mainnet: ENSv2 has been live there since block 26,284,289
  (2026-10-27), and every mainnet name's ownership was refused since ("ENSv2
  decides this name's ownership…"). Both engines now pin mainnet's ENSv1
  mirror, so a name not migrated to ENSv2 (vitalik.eth) shows its v1 owner
  again, and a name ENSv2 names no resolver for (its own or a parent's) and
  that neither ENSv2's registries nor v1 hold reads as nothing on chain
  instead of the refusal. Names registered in ENSv2 stay refused until the
  engine reads ENSv2's registries (#937, #671).
- `eth_call` and `eth_estimateGas`, and on the Rust engine
  `eth_createAccessList` and `debug_traceCall`, answer a contract that reads
  the blob base fee (`BLOBBASEFEE`) with the block's own fee (#982). They
  answered with a made-up one before: 1 wei on the Rust engine, 0 on the Java
  engine. The fee follows from the verified header's `excessBlobGas`, as
  `eth_blobBaseFee` computes it; where it is not known, the call is refused
  (`-32602`). `eth_simulateV1` still needs the `blobBaseFee` override.
- Address history: a read in the first seconds after start no longer shows
  gaps only because the embedded Swarm node had no peers yet. Such a slice is
  read again, up to three times within the page's time limit; a timeout or a
  missing chunk is still a gap at once (#962).

### Security

- ruint, the big-integer library of the Rust engine's EVM, moves to 1.20.0, which
  fixes RUSTSEC-2026-0220 (wrong results of some shifts). No use in the engine
  was found that the fault reaches (#988).
- hickory-resolver 0.26.4, for its security release: unbounded memory
  allocation when parsing a question section, a UDP client that stops
  listening for the answer after a malformed message, and DNSSEC validation
  and cache fixes. It is used by the EIP-1459 DNS walk on desktop, the daemon,
  `myotis-rpcd` and the Node addon, not on Android or iOS (#965).

## [0.1.25] - 2026-11-26

### Added

- Address history: the settings take an importer key per chain,
  `"importers": {"1": "0x…", "100": "0x…"}` keyed by the decimal chain id, so
  one engine reads Ethereum's and Gnosis Chain's addr1 indexes, each under its
  own importer. A read on a chain the map does not name is refused with
  `-32602`, for that chain only. `"importer"` (one key for every chain) is
  unchanged; both at once are refused, and so is a malformed chain id or key,
  or a chain id or setting given twice. The daemon and `myotis-rpcd` log at
  start the importer they trust on each chain (#933).
- Deep blocks on Gnosis Chain: the bundled checkpoint table (D1) now covers
  Gnosis Chain too (owner's decision, 2026-11-25), so a block or its receipts
  deeper than the 512-block window verifies there as on mainnet, and the
  address history's per-entry check verifies Gnosis entries of any age after
  the merge (block 25,349,537 on). The table is the hash of every 1024th block
  from genesis to block 49,469,393, about 1.55 MB in every app that embeds the
  Rust engine; its top is a beacon-attested finalized block. A block from
  before the merge (an AuRa header) is still refused, now in words that say
  so (#934).

### Changed

- Engine ABI 62 (0.1.24 shipped 61): the per-chain importer keys (#933).
- Trust anchors: the embedded checkpoints of mainnet, Gnosis, Sepolia and
  Chiado moved to 2026-11-26 (mainnet slot 15,737,664, Gnosis slot
  31,336,704, Sepolia slot 11,661,888, Chiado slot 26,056,176) in the Java and
  Rust engines, and mainnet's in the Go engine too. The mainnet checkpoint
  table extends to block 26,497,669, cross-checked against a second node.

## [0.1.24] - 2026-11-25

### Added

- Address history: every entry `myotis_verifyAddressHistoryEntries` checked
  (`verified`, `contradicted`, or `unverified` from the check) carries
  `blockTimestamp`, the unix time of the block it was checked in, from the
  same verified header as its `blockHash`, so a host can date the row. A kept
  verdict, and so a later page that shows it, carries it too. An entry that
  was not checked carries neither (#924, #899).

### Changed

- Engine ABI 61 (0.1.23 shipped 60): the verdicts' `blockTimestamp` (#924).
- Trust anchors: the embedded checkpoints of mainnet, Gnosis and Sepolia
  moved to 2026-11-25 (mainnet slot 15,731,456, Gnosis slot 31,321,840,
  Sepolia slot 11,655,680) in the Java and Rust engines, and mainnet's in the
  Go engine too. The checkpoint table extends to block 26,491,578,
  cross-checked against a second node. The mainnet bootnodes still equal
  go-ethereum's, and the seven pinned Swarm bootnodes still equal what
  `/dnsaddr/mainnet.ethswarm.org` resolves to in every region.

## [0.1.23] - 2026-11-24

### Changed

- Engine ABI 60 (unchanged from 0.1.22).
- Address history: the Swarm reader ships in the desktop and Android builds
  (owner's decision, 2026-11-24): the daemon, the desktop installers, the
  engine library's desktop natives and Android AAR, and the Android app
  (`-PswarmEngine` is on by default; `-PswarmEngine=false` opts out). iOS, the
  Java and Go engines, and every engine while Tor routing is on still refuse
  the history with `-32602` (#920). The reader adds about 5.2 MB to
  `libmyotis_engine` on Android arm64-v8a and about 6.0 MB on x86_64 (#920);
  the published engine library (AAR and desktop natives) always includes it,
  as `-PswarmEngine=false` exists only for a build from source.
- Trust anchors: the embedded checkpoints of mainnet, Gnosis and Sepolia
  moved to 2026-11-24 (mainnet slot 15,725,824, Gnosis slot 31,308,384,
  Sepolia slot 11,650,048) in the Java and Rust engines, and mainnet's in the
  Go engine too. `refreshCheckpoint` now writes only a root the pinned CL
  servers serve a light-client bootstrap for (#918). The checkpoint table
  extends to block 26,485,995, cross-checked against a second node. The
  mainnet bootnodes still equal go-ethereum's, and the seven pinned Swarm
  bootnodes still equal what `/dnsaddr/mainnet.ethswarm.org` resolves to in
  every region.
- Go engine: go-ethereum 1.17.0 (from 1.16.9), with pion/dtls 3.1.4 and
  pion/stun 3.1.5 (#921).

### Security

- Swarm reader (the embedded `ant` node behind the address history): it is
  outbound only, with no listener, no UPnP port mapping on the user's router
  and no external address in identify, and it makes no DNS query. A peer it
  dials still learns the public IP and port it sees the connection come from:
  each BZZ handshake echoes that address back to the peer, signed with the
  session's fresh key, as for any node behind NAT. It dials globally routable
  addresses only: a private address a peer names, even one on the user's own
  LAN, is never dialed. It joins Swarm mainnet through seven pinned IP
  bootnodes, and hickory-resolver 0.25 and libp2p-dns are no longer built. A
  cold start takes about 10 s longer before the first read, the time bee
  waits for the identify addresses of a peer that advertises none. Three
  patches to the vendored ant (`rust/vendor/ant-patches`), sent upstream as
  freedom-hq/ant#276, #277 and #278. ant is vendored at 0.5.79 (commit
  45732f9), with upstream's fix for a crash on a malformed underlay list
  from a peer (freedom-hq/ant#279) and checked bounds in chunk encryption.
  Any other panic in ant still ends the host process (freedom-hq/ant#271,
  accepted for now) (#920). No earlier release shipped the reader (before
  0.1.23 it was in development builds only, `-PswarmEngine` or `--features
  swarm`), so no released build was affected.

## [0.1.22] - 2026-11-23

### Fixed

- Engine library: v0.1.21 shipped without it. Its publish to GitHub Packages
  failed with HTTP 404 after the repository moved to `VesperBats/myotis`, and
  that failure also kept it off the `maven-repo` branch and the release. The
  publish URL now comes from the repository the build runs in, lowercased
  (#916). A build that resolves the library from GitHub Packages changes its
  repository URL to `https://maven.pkg.github.com/vesperbats/myotis` too, as
  the Android library guide now shows. 0.1.22 is the first engine library
  since 0.1.21-rc1.
- Published POMs name the repository as `VesperBats/myotis` (`url`, `scm`),
  and the release notes' `gh attestation verify` hint uses `--repo
  VesperBats/myotis`: v0.1.21's attestations verify under that name and not
  under the old one.

### Changed

- Engine ABI 60 (unchanged from 0.1.21).
- Trust anchors: the embedded checkpoints of mainnet and Gnosis moved to
  2026-11-23 (mainnet slot 15,716,544) in the Java and Rust engines, and
  mainnet's in the Go engine too. Sepolia keeps v0.1.21's anchor (slot
  11,632,064): neither pinned Sepolia server served the newer one. The
  checkpoint table extends to block
  26,476,643, cross-checked against a second node. The mainnet bootnodes still
  equal go-ethereum's.

## [0.1.21] - 2026-11-23

### Added

- Query tab: a block number fetches that block from the EL peers and shows how
  long it took, which engine path answered, and whether it could be verified. A
  block the peers served but the node could not tie to the beacon chain reads as
  "fetched, unverified", not as a failed fetch. The Java engine fetches any
  height; the Rust engine (and so iOS) answers only for blocks near the head
  (#898).
- Docs: verifying deep blocks, an analysis of reads beyond the 512-block
  window with a measured survey of which peers still serve old blocks
  (#882).
- Rust engine, mainnet: blocks below the 512-block window verify through a
  bundled checkpoint table, the hash of every 1024th block up to 26,467,996,
  pinned by keccak256 (rule D1, a new trust anchor). Above the table's top, a
  block verifies by a walk down from an attested finalized block. Deep bodies
  and receipts come from the peers whose eth/69 `earliestBlock` covers the
  block. If a walk finds another hash at the table's top, an alarm refuses
  every read resting on the table (`-32602`), is kept across restarts, and
  every host shows it as "Trust anchors disagree" (#900–#904, #908).
- Address history, in development builds only (`-PswarmEngine`, `myotis-rpcd
  --features swarm`): `myotis_getAddressHistory` reads an address's entries
  from the addr1 index on Swarm through an embedded `ant` light node, and
  `myotis_verifyAddressHistoryEntries` checks each against verified chain data.
  Also on the daemon's IPC. Every shipped build refuses both with `-32602`.
  Guide: `docs/guides/address-history.md` (#891–#907).
- API: `StatusSnapshot.checkpointAlarm`; `VerifiedReads` gains the address
  history calls and `MyotisEngine.setAddressHistoryConfigJson`, refusing by
  default (#906, #908).

### Changed

- Engine ABI 60 (0.1.21-rc1 shipped 59).
- Trust anchors: the embedded checkpoints of mainnet, Gnosis and Sepolia
  moved to 2026-11-22 (mainnet slot 15,707,840) in the Java and Rust engines,
  and mainnet's in the Go engine too (it ships mainnet only); the checkpoint
  table extends to block 26,467,996, cross-checked against a second node. The
  mainnet bootnodes still equal go-ethereum's.
- The RAILGUN PoC and Bee PoC demo installers are no longer built or
  released, and their log-index seeds no longer refreshed: nobody uses them.
  They come back with the general log index on Swarm.
- `StatusSnapshot` (`:myotis-api`) has a new last component,
  `checkpointAlarm`: a consumer that constructs it passes one more argument
  (#908).
- Block bodies: the Rust engine checks `ommersHash` and `withdrawalsRoot`
  too, and refuses a body with more than 2 ommers or 16 withdrawals (#904).
- Releases: a new step 6 extends the checkpoint tables with `ethswarm
  --extend` (`.claude/agent/releases.md`, #901).
- Rust: the minimum version is 1.99, for the engine workspace and every
  standalone crate (roost, tor-poc, the tour's workbook); the pinned toolchain
  is 1.99.1 (#897).
- Engine library: the shared `LoopbackRpc` JSON-RPC listener port moved from
  `:myotis-engine-rust` to `:myotis-engine-common`, so the Go engine
  (`:myotis-engine-go`) takes the same loopback listener without either engine
  module depending on the other. Both modules are published, so a consumer that
  reached `LoopbackRpc` through `:myotis-engine-rust` now gets it through
  `:myotis-engine-common` (the Go-engine embed, #832).
- Go engine: verified reads now run at the optimistic head, as the Rust
  engine does. The default (empty/`latest`) account, storage and
  `eth_*`-adapter reads verify against the light client's BLS-ATTESTED
  head state root instead of the beacon-finalized one — the trust
  position moves from the finality checkpoint to the sync-committee
  attestation of the head. Both anchors come from the same signed
  update and their bytes are no peer claim, but WHICH attested header
  counts as the head is ordered by the unauthenticated `signature_slot`
  (#774): one polled CL pin can roll the head side back to an earlier
  header of the current committee period and hold it there until the
  period rolls — staleness or denial of the default read, never
  forgery, and the finalized side keeps advancing beside it; the
  spec-style guards that would close it change all three engines'
  comparator and are the owner's call. Read freshness improves from
  ~13–19 minutes to near-slot freshness: the head is the attested
  header of the finality update polled once per slot, which CL servers
  answer freshly (same mechanism and the same bound as the Rust twin —
  ~1–2 slots behind wall clock), with the finalized side of every
  result staying honest at the last proven checkpoint.
  `finalized` stays APPLIED as its own read (never mapped to the head);
  a near-head number is served from head state inside the shared
  `RpcBlockWindow` (±64/16, checked in the JVM adapter and again in the
  engine; a refused number reaches a wallet as the typed channels'
  retryable null until the `:myotis-api` refused-channel exists — the
  engine's own permanent −32602 answers direct C-ABI callers);
  `safe`/`earliest` stay refused (#366). `eth_getStorageAt` gained the
  twin's dedicated export (`myotis_get_storage_at_json`: full 32-byte
  positions with the selector APPLIED — hashed mapping slots ≥2^64 are
  servable again; the int64 slot stays only on the operator
  mapping-proof path). Results report `anchor:"head"` with the attested
  slot's `matchedBeaconSlot` and the head block's proven coordinates;
  `eth_blockNumber` answers the optimistic head; the readiness dot
  ages from the attested slot. Remaining divergence from the Rust
  twin, documented: no `fresh_head`/header-chain fallback (the Go
  engine never reads at a root only a peer names, even a
  header-chain-verified one). Both engines source the head the same
  way — the attested header of the once-per-slot finality poll — so
  neither runs a separate per-slot optimistic-update poll (neither
  ever requested, per `docs/how-it-works/verification.md`); polling
  one is a possible future improvement for BOTH engines, not a gap of
  Go against the twin (#889).

### Fixed

- `scripts/verify_release.sh` resolves the commit of a release tag again.
  Its copy in v0.1.21-rc1 stops at the attestation step with HTTP 422
  ("No commit found for SHA: tags/…"); use the one on `main` (#878).

## [0.1.21-rc1] - 2026-11-15

### Added

- Stale anchor: at a `STALE_ANCHOR` park, the user can re-anchor on a fresh
  checkpoint that every answering checkpoint-sync server names and a
  long-known peer confirms; the choice can be remembered and is applied
  headless. New in `:myotis-api` and on the iOS `ChainHandle`:
  `refreshAnchorFromCheckpointz`, `setStaleAnchorPolicy`, `AnchorRefresh`,
  `StaleAnchorPolicy` (#761).
- The Go engine: a minimal Myotis engine in Go with discovery, RLPx + eth, the
  light client and snap reads (#773), on go-ethereum v1.16.9, where a crafted
  discovery reply can no longer panic the host process (#838). No release
  carried the Go engine before this one.
- Log index: predefined contracts (RAILGUN, Swarm, Privacy Pools, Tornado
  Cash) with download and disk estimates, downloaded on unmetered networks
  only by default (#753).
- `myotis-rpcd`: a command-line switch for every P2P port (#775).
- Reproducible builds: every Gradle dependency pinned by version and hash, a
  pinned builder image, and the `reproducible builds`, `verify release` and
  `release rehearsal` workflows (#734, #771); the Go engine joins the Linux
  gate (#813).
- `eez_probe`, a compatibility probe for a foreign-chain snap peer (#768).
- Docs: Scaffold-ETH 2 dApps on Myotis (#735); the Myotis Rust Tour (#738);
  `SECURITY.md`, how to report a vulnerability privately (#870).
- This changelog.

### Changed

- Rust engine: each address gets its own snap peers. Account, storage,
  `eth_getProof` and address-keyed `eth_call` / `eth_estimateGas` reads rank
  the peers in each health tier by a salted per-address hash, so a wallet's
  addresses are spread over its peers instead of all leading with the same
  one (#863, biafra23/punicus#253; limits, such as a cold start, in
  docs/how-it-works/privacy-and-tor.md).
- Log index: backfill batches are fetched from several peers at once (#743).
- Build: AGP 9.5.1, Kotlin 2.4.21, Compose Multiplatform 1.12.2 and
  compileSdk 37 (#837, #808); Gradle 9.9.0 (#814).
- Rust: the minimum version is 1.92 (#860). Tor runs on Arti 0.48 (#860,
  #867).
- One netty, one BouncyCastle and Ktor 3.6 across the build (#864).
- Engine ABI 59 (0.1.20 shipped 55).

### Fixed

- `myotis-node`: a use-after-free at teardown (#455, #852).
- The loopback JSON-RPC server of the Android app, the desktop app and the
  daemon read a request body whole, so one oversized request could exhaust
  the memory of the app hosting the node. A body is now capped at 5 MiB (413)
  and must arrive within 10 s (408), the limits `myotis-rpcd` already had.
  Any local process (on Android, any app with network access) or a web origin
  the user allowed could send it (#667, #852).
- The light client could rotate its sync committee twice after a catch-up
  force-rotation and then refuse updates signed in the real period; fixed in
  the Java, Rust and Go engines (#737, #852).
- `myotis-rpcd` exits non-zero when its listener thread dies, so a supervisor
  restarts it (#737, #852).
- A result that arrives on the same poll as a late cancellation is returned,
  not reported as a failure (#737, #852).
- myotis-evm: a verified account is banked before its read completes, so a
  read right after it no longer re-proves it from a peer (#849).
- A missing entropy source fails the RLPx dial, not the process (#826).

### Security

- Tor mode on a host without OS entropy (early boot, a seccomp sandbox): the
  Tor reserve's fill salt and per-read seed fell back to zeros, which made the
  order of Tor peers computable. The Tor path now fails closed instead (#823,
  #829).
- hickory-resolver 0.26.3, for its 0.26.2 security release (DNS response
  parsing panics, UDP spoofing, resource exhaustion). It is used by the
  EIP-1459 DNS walk on desktop, the daemon and `myotis-rpcd`, not on Android
  or iOS. Also rustls 0.23.46, and libp2p is built without its DNS transport
  (#806).

## [0.1.20] - 2026-11-07

Everything in 0.1.20-rc1, and:

### Added

- Chiado, the Gnosis testnet (chain id 10200), on both engines (#724).
- `eth_simulateV1`: blocks of calls over proof-served state, as geth
  simulates them (#716, #723).
- `snap_probe`, a snap/1 census example for Bor, Scroll and Mantle peers
  (#729).

### Changed

- CL transport: QUIC first, in the spec's order, and QUIC-only peers are
  dialable (#731).
- Rust engine: the EL reconnects faster after an idle-pause wake (#728).
- Engine ABI 55.

## [0.1.20-rc1] - 2026-11-04

### Added

- Rust engine: watched accounts are answered from verified block-access-list
  post-values (#685, #711).
- JSON-RPC: the polled filter family over the log index (#714, #718);
  `eth_blobBaseFee`, `eth_getAccount` and `eth_getRawTransaction*` (#715,
  #719); `debug_traceCall` with geth's callTracer and prestateTracer (#716,
  #721).
- Docs: Myotis headless on Linux as Swarm Bee's RPC node (#709).

### Changed

- Engine ABI 54.

## [0.1.19] - 2026-11-01

Everything in 0.1.19-rc1 and 0.1.19-rc2, with fresh trust checkpoints and
PoC seeds (#706).

## [0.1.19-rc2] - 2026-10-22

### Changed

- A proof names its block's hash (#701). Engine ABI 52.

## [0.1.19-rc1] - 2026-10-22

### Added

- Address activity: which watched addresses each verified block touched, from
  the logs bloom and from block access lists over snap/2 (#691, #692, #693,
  #695).
- eth/70 and eth/71 on the Rust engine, with block access lists from every
  geth peer and a BAL server kept in the pool (#694).

### Changed

- The cold-start checks run the EL reader, so they can pass on Gloas chains
  (#690).
- Engine ABI 51.

## [0.1.18] - 2026-10-20

### Added

- Each network's data usage is counted and reported on the status call
  (#686).
- iOS engine library: the log index in the typed API (#687).

### Changed

- One source for the release notes, with a self-repairing section append
  (#684).
- Engine ABI 50.

## [0.1.17] - 2026-10-20

### Added

- The iOS engine library, `eth.myotis:myotis-engine-ios`, with a typed Kotlin
  API over the Rust engine's C ABI (#678, #680, #681).
- The engine's desktop host library as per-platform natives jars (#674).
- Log index: watch a topic value from any emitter (#673, #675).
- ENSv2, part 1: reverse resolution finds primary names without their own
  resolver, and refuses ownership where ENSv2 decides (#671, #672). A reverse
  claim whose address record is off chain is verified over CCIP (#677).

### Changed

- Engine ABI 49.

### Fixed

- `optimisticSlot` reports the head block's own slot, not the signature slot
  (#658, #660).
- `eth_call` / `eth_estimateGas` serve `BLOCKHASH` from verified data (#664,
  #669).
- `eth_sendRawTransaction` refuses a transaction signed for another chain
  (#665, #668).

## [0.1.16] - 2026-10-15

### Added

- Myotis as an engine library: the Android AAR and the desktop jar of the
  Rust engine, published as `io.myotis` Maven artifacts with default ports
  (#644 to #648, #654).
- `eth_getProof` (EIP-1186) on the Rust engine, pinned to attested roots
  (#637, #651).
- ERC-20 token balances in the query result, with a token list in Settings
  (#639).
- The Watch tab: a verified native and ERC-20 balance watch with change
  notifications (#640).
- Genome `.gno` names on Gnosis Chain, on both engines (#650).
- State reads and `eth_call` accept a block hash inside the verified window
  (#643, #649).
- A Windows `.msi` of the desktop app, built and smoke-tested in CI (not yet
  published) (#630, #633).
- `scripts/refresh_poc_seeds.py`: the PoC seeds are refreshed incrementally
  for every release (#634).

### Changed

- Engine ABI 47.

## [0.1.15] - 2026-10-12

### Security

- A single malicious peer could forge verified account and storage reads. The
  `headerChain` check walked the header chain upward from the finalized block,
  which pins nothing above it; both engines now walk down from an attested
  block (#611). Affected: the Java engine in every earlier release; the Rust
  engine in every earlier release that carried it, on every read up to 0.1.6
  and, since 0.1.7, when a peer claimed it could not serve the attested root;
  Rust Tor account reads since 0.1.3.
- The Java engine's `get-storage` / `get-account` report only what the proof
  proves (#626).

### Added

- A release-signed Android app, `Myotis-v<version>-android.apk`, next to a
  separate debug app (#618, #627). An earlier, debug-signed install has to be
  uninstalled first.
- A new home screen: normal mode (Status, Query, Settings) and Expert mode
  (Logs, Index, node tuning) (#593 to #597); peer rows grouped by layer
  (#586).
- Query tab: decoded ENS contenthash and profile records (#603), ENS ownership
  (#607), the chain's native currency (#601), block numbers with their
  verified age (#602).
- Tor on Android behind `-PtorEngine` (#609); in Tor mode the wallet's
  transactions are broadcast over Tor and every Tor read and send is logged
  (#612); a persisted Tor reserve (#615).
- An operator policy gates which web pages may use the JSON-RPC, and sites can
  be allowed from the app (#502, #605); a refused page is announced on
  Android, desktop and macOS (#608, #610, #613).
- `eth_createAccessList` on the Rust engine (#599).
- EL discovery: re-dialing when peers are scarce, the ENR fork-id filter and
  EIP-1459 DNS trees on desktop and the daemon (#539, #567).
- The Rust engine speaks mplex and QUIC, and both engines answer what a
  post-Fulu Nimbus asks of a peer (#588).
- `myotis-rpcd --boot-enodes` (#575); Logs tab Copy and Save… (#600); a
  user-facing website (#614, #620); a verification walkthrough (#624).

### Changed

- `eth_sendRawTransaction` relays only a transaction and refuses anything else
  with `-32602`, on both engines and every host (#616, #621).
- The light client polls finality a third of the way into each slot (#617).
- Android: the log index catches up while charging on an unmetered network
  (#574), and the node sleeps while charging otherwise (#619).
- Sepolia pins are roost-led with zbox's Nimbus second (#573, #581).
- Engine ABI 45.

### Fixed

- Rust `eth_feeHistory` accepts Amsterdam gas accounting (#578).
- A burst past the EVM slot cap waits for a slot instead of failing (#577).

## [0.1.14] - 2026-10-06

### Added

- Fork watch on every network from consensus-layer signals: discv5 ENR `eth2`
  fields and peers' Status fork digests (#561).
- snap/2 (EIP-8189) next to snap/1 on both engines (#554).
- `myotis-rpcd`, a standalone JSON-RPC daemon over the Rust engine (#542).
- Log index: Remove on the Index tab unsubscribes the contract (#550).

### Changed

- Log index: receipts are fetched first, and the body only for a block with a
  watched log (#549).
- The mainnet and Sepolia discv4 bootnodes follow go-ethereum's NodeOps fleet
  (#555).
- Engine ABI 38.

### Fixed

- Sepolia kept syncing only until Glamsterdam: a verified update that moves
  nothing no longer wins a finality round over a current one, on both engines
  (#562). A fresh Sepolia install depends on roost alone until a second
  Gloas-capable light-client server exists (#566).

## [0.1.13] - 2026-10-03

### Added

- Sepolia Glamsterdam on both engines: the fork schedule, the Gloas light
  client (EIP-7732) and, on the Rust engine, the Amsterdam EVM. The Java
  engine refuses post-fork calls with `-32602` instead of guessing (#491,
  #501).
- The Status screen guide, with in-app help (#507, #508).
- The RAILGUN PoC bundles a Sepolia seed beside mainnet's (#530).
- `myotis-core` builds `no_std` + `alloc` for firmware targets (#487).
- Node/Electron hosts get the remaining verified reads (#503, #538).

### Changed

- `eth_call` applies the whole transaction object, and `eth_estimateGas`
  searches for the lowest gas limit that works (#509, #514, #523, #524).
- Every JSON-RPC parameter is applied or refused, never silently ignored
  (#316, #366, #533).
- Sending refuses a transaction that can never be mined (#531, #537).
- Log index: completeness is tracked per watched entry (#506); catching up to
  the head shows in the top bar (#529).
- The Java engine's SYNCED requires a finality from the last five epochs
  (#490).
- The minimum Rust version is 1.91 (#511).
- Engine ABI 36.

### Fixed

- Fee reads no longer stall a polling wallet (#532, #512, #535), reads stop
  waiting out a silent peer (#320, #534), and `eth_call` and
  `eth_estimateGas` read their state in parallel (#536).
- CCIP-Read gateways get one deadline per request (#528).

### Security

- devp2p frames and responses are read in place and bounded by what was asked
  for; a crafted 10 MiB frame used to cost hundreds of MB (#454, #495, #515,
  #517).

## [0.1.12] - 2026-09-24

### Added

- A RAILGUN PoC desktop flavour beside the Bee one (#477).
- The EL knows each peer's head and admits, ranks and strikes by it (#465,
  #480); hosts see the serving snap peers, readiness is gated on them, and
  hosts can supply EL seed pins (#482, #483).

### Changed

- By-number windows are anchored at the finalized block, and the `finalized`
  tag is honoured (#481, #483).
- Every dmg and deb release asset carries the version in its name (#476).
- Engine ABI 32.

## [0.1.11] - 2026-09-21

### Added

- Hedged verified reads: block, receipt and `eth_call` state reads race a
  second peer after 3 s near the head, and peers that keep losing are evicted
  (#457).
- `read-stats`, a shadow cache that measures what a state-read cache would
  save (#466).
- An off switch for the log-index backfill in the daemon and the apps, off by
  default in the Bee PoC (#468, #471).

### Changed

- `eth_call` enforces its `block` argument: outside the head window it is
  refused, never answered from the head (#452, #456).
- The Status tab's maintenance actions are offered only while the network is
  stopped (#451).
- Engine ABI 29.

### Fixed

- Log index: a stalled appender hands its gap to the bridge, the backfill
  yields to head-follow, and checkpointed coverage survives a restart (#450,
  #458, #460, #469, #474).

### Security

- `myotis_eth_call_json` refuses a NULL `to`, which a plain-C host could pass
  to have its calldata run as init code (#470).

## [0.1.10] - 2026-09-16

### Added

- The Bee PoC desktop flavour: a separate app that a Swarm Bee full node can
  use as its Gnosis RPC from the first minute, with a bundled PostageStamp
  log-index seed and warm peer caches (#443, #444, #445).
- `myotis-node`: a caller-supplied checkpoint bootstrap (#441, #442).

### Changed

- `refreshCheckpoint` records the oldest-servable test anchors (#439).
- Engine ABI 26.

### Fixed

- The desktop app opts out of macOS App Nap, which had made the localhost RPC
  accept connections seconds late (#445).

## [0.1.9] - 2026-09-13

### Fixed

- Cold starts catch up again (#422): both engines speak gossipsub so
  Lighthouse stops banning the wallet (#425), Lighthouse is asked for one
  period per request (#424), discovery feeds the sync pool from every peer it
  hears about (#427), and catch-up is pipelined across peers (#431).
- A next-period signature is verified with the next sync committee (#423,
  #429), and each update under the fork active at its signature slot (#295,
  #430).
- Concurrent light-client requests can no longer complete the wrong caller
  (#438).
- Verified reads are held only while a node is waking up (#312, #432).

### Changed

- Android 10 to 12 (API 29 to 32) runs the Rust engine only (#433).
- The Sepolia, mainnet and Gnosis light-client pins follow a two-vantage
  census (#426, #437).
- Cold-start regression checks run before every release (#434).

## [0.1.8] - 2026-09-10

### Added

- The weak-subjectivity anchor-age gate on every engine (#383).
- `myotis_pause` / `myotis_wakeup` JSON-RPC lifecycle methods (#381).
- `MyotisEngine.xcframework` and `MyotisKit.xcframework` as release assets
  (#373, #377).
- Log index: generic builds, portable snapshots and import everywhere (#369).

### Changed

- The Rust engine is primary, and the log index is generic (#384).
- The app runs at minSdk 29, gated by a post-desugaring dex check and a
  minSdk-29 emulator boot in CI (#397, #398, #403).
- A reverting `eth_call` or `eth_estimateGas` answers code 3 with the revert
  data (#363, #364).
- Verified-read failure reasons reach the caller (#412); read-failing snap
  peers are rotated away and evicted (#413, #417).
- The mainnet discv4 bootnodes match go-ethereum (#414).
- Engine ABI 25.

## [0.1.7] - 2026-08-12

### Added

- Targeted discv5 lookups toward the pinned servers on the Java engine (#351).
- An on-demand log-index tail fill for head-edge `eth_getLogs` (#354).

### Fixed

- Snap queries take their roots from the beacon anchor, not stale handshake
  heads (#355, #356).
- RLPx: every Nethermind peer rejected the first frame (#291, #361).

## [0.1.6] - 2026-08-10

### Added

- roost, a dedicated light-client server for all three networks, pinned as
  Sepolia's first CL peer (#327 to #337, #345, #348).
- One `refreshCheckpoint` task for all three networks, writing both engines
  (#340, #341, #343).
- The release is refused when the pushed `v*` tag disagrees with the tree's
  version (#308).

### Changed

- Android builds the Rust engine from source by default (#324).

### Fixed

- The EL pool always re-dials pinned boot enodes (#321).

## [0.1.5] - 2026-08-08

### Added

- `eth_call` state overrides and the contract-creation form (#315, #318,
  #319).
- The build's version under the app name (#309).

### Fixed

- Android: the Rust engine was missing JNA from the APK (#307).
- The log index bridges the head gap and follows the optimistic tail (#306).
- CL sync: the no-light-client verdict is reversible, and pinned peers are
  never evicted (#291, #322).

## [0.1.4] - 2026-08-07

### Added

- Header backfill on both engines, and Rust genesis seeding, so serving
  blocks to peers is real (#285).
- Log index: a backfill speed setting with progress and ETA (#293).

### Changed

- Gnosis catch-up: 23 LC-serving peers pinned (#302).
- Engine ABI 22.

### Fixed

- eth/69 `BlockRangeUpdate` is sent at wire code 0x21 (#287).

## [0.1.3] - 2026-08-03

### Added

- `eth_getLogs` over a verified watch-list log index on the Rust engine
  (#269 to #272, #275).
- Rust engine: verified `eth_getTransactionReceipt`, `eth_getTransactionByHash`,
  `eth_getBlockByHash`, `eth_feeHistory`, `eth_getBlockReceipts` and full
  transaction blocks (#234, #237, #242, #247, #248), with 12 more JSON-RPC
  methods at the router (#249).
- The iOS target, the shared Compose UI over the Rust engine (#235, #244).
- `myotis-node`, the napi-rs Node.js binding over the C ABI, with prebuilt
  release assets (#261, #262, #282).
- Privacy & Tor: a PoC with a desktop opt-in on the Rust engine (#268).
- Rust engine: real idle sleep on Android (#231); LC and EL hunt modes when
  starved of peers (#230, #233).
- TrueBlocks transaction history (debug only) (#258, #259).
- The Apache 2.0 license (#263).

### Changed

- The Rust engine moved from hand-written JNI to UniFFI bindings (#264).
- Engine ABI 21.
- Back to upstream Tuweni 2.7.2 and Netty 4.2.10 (#227).

## [0.1.2] - 2026-07-12

### Fixed

- Desktop settings persist across restarts (#220).
- eth/69 advertises an honest served-block range (#221).

## [0.1.1] - 2026-07-11

### Added

- The Rust engine behind the `:myotis-engines` selector: CL light client,
  discv4/discv5, RLPx, eth/66-69, snap/1, verified reads, the revm EVM, ENS
  and CCIP-Read, on mainnet, Sepolia and Gnosis (#124 to #206).
- Sepolia (#192, #197) and Gnosis Chain (#198) on the Rust engine.
- Idle sleep with wake-on-RPC (#161, #177).
- A Linux `.deb` of the desktop app (#126), and the Rust engine bundled in the
  packaged desktop apps (#212).
- The Osaka (Fusaka) EVM on both engines, with Besu 26.4.0 (#208, #209).

## [0.1.0] - 2026-07-05

The first public build of the Myotis apps: the Java engine with snap sync,
the beacon light client and a Besu EVM; a verified JSON-RPC endpoint for
MetaMask; ENS with CCIP-Read; mainnet and Gnosis Chain; the Android app, the
shared Compose Multiplatform UI and the macOS dmg; and `:myotis-api`, the
engine contract (#1 to #123).

[Unreleased]: https://github.com/biafra23/myotis/compare/v0.1.28...HEAD
[0.1.28]: https://github.com/biafra23/myotis/compare/v0.1.27...v0.1.28
[0.1.27]: https://github.com/biafra23/myotis/compare/v0.1.26...v0.1.27
[0.1.26]: https://github.com/biafra23/myotis/compare/v0.1.25...v0.1.26
[0.1.25]: https://github.com/biafra23/myotis/compare/v0.1.24...v0.1.25
[0.1.24]: https://github.com/biafra23/myotis/compare/v0.1.23...v0.1.24
[0.1.23]: https://github.com/biafra23/myotis/compare/v0.1.22...v0.1.23
[0.1.22]: https://github.com/biafra23/myotis/compare/v0.1.21...v0.1.22
[0.1.21]: https://github.com/biafra23/myotis/compare/v0.1.21-rc1...v0.1.21
[0.1.21-rc1]: https://github.com/biafra23/myotis/compare/v0.1.20...v0.1.21-rc1
[0.1.20]: https://github.com/biafra23/myotis/compare/v0.1.20-rc1...v0.1.20
[0.1.20-rc1]: https://github.com/biafra23/myotis/compare/v0.1.19...v0.1.20-rc1
[0.1.19]: https://github.com/biafra23/myotis/compare/v0.1.19-rc2...v0.1.19
[0.1.19-rc2]: https://github.com/biafra23/myotis/compare/v0.1.19-rc1...v0.1.19-rc2
[0.1.19-rc1]: https://github.com/biafra23/myotis/compare/v0.1.18...v0.1.19-rc1
[0.1.18]: https://github.com/biafra23/myotis/compare/v0.1.17...v0.1.18
[0.1.17]: https://github.com/biafra23/myotis/compare/v0.1.16...v0.1.17
[0.1.16]: https://github.com/biafra23/myotis/compare/v0.1.15...v0.1.16
[0.1.15]: https://github.com/biafra23/myotis/compare/v0.1.14...v0.1.15
[0.1.14]: https://github.com/biafra23/myotis/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/biafra23/myotis/compare/v0.1.12...v0.1.13
[0.1.12]: https://github.com/biafra23/myotis/compare/v0.1.11...v0.1.12
[0.1.11]: https://github.com/biafra23/myotis/compare/v0.1.10...v0.1.11
[0.1.10]: https://github.com/biafra23/myotis/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/biafra23/myotis/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/biafra23/myotis/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/biafra23/myotis/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/biafra23/myotis/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/biafra23/myotis/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/biafra23/myotis/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/biafra23/myotis/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/biafra23/myotis/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/biafra23/myotis/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/biafra23/myotis/releases/tag/v0.1.0
