# Trust and data sources

> Moved verbatim from `CLAUDE.md` (the always-loaded core keeps a summary and points here).
> Read before adding any data source or touching roost, log-index seeds, `:tx-history`, the Swarm readers (`ant`, lc1, blocks1, state1, tx1, head, the addr1 index, the catalog, the importer-key setting), or anything Portal would have solved.

## Trust

- Peer trusted is never an option everything has to be cryptographically verified
- The only trust anchors are sync committee signatures, the embedded
  pre-Merge historical hashes accumulator, the Bellatrix-era historical
  roots accumulator and the bundled checkpoint table (below)
- **How the sync-committee anchor is met (owner's decision, 2026-12-09):** a
  block is verified once at least two thirds of the current sync committee
  (342 of 512 positions) signed its root. That is the light client's update
  rule for the aggregate in the next block, and it holds equally for the
  same committee's individually gossiped `SyncCommitteeMessage`s, each
  BLS-verified against its committee key under the same signing root and
  counted once per position (the early head, Rust engine,
  docs/how-it-works/early-head.md). At two thirds the early head serves
  `eth_getProof` for its own number and hash. Limits:
  - **Below two thirds is never a read.** The `oneSignature` and
    `halfCommittee` levels are status signals only, shown as unverified.
  - **Verified, not final.** As with the optimistic head, a reorg can drop
    the block; finality comes only from finality updates.
  - **Not `latest`.** The early head does not move the optimistic head,
    `latest`, `eth_blockNumber` or the `stateRootMatch` window; a block at two
    thirds answers only when a request names it.
  - **Two kept early heads on one number** (a fork across slots) serve
    neither.
- **One bounded exception to the two rules above (owner's decision,
  2026-09-25):** a seeded log history of a root-committing protocol is served
  on its publisher's word. The client's on-chain root check keeps forged
  leaves out of its tree; it does not surface a withheld or altered one, so
  the wallet's displayed balance rests on the publisher. Scope and limits: the
  carve-out under *Data sources*.
- **One more, on the owner's request (2026-11-10), Rust engine (its persisted
  store is the snapshot the Java engine also resumes):** only at a
  `STALE_ANCHOR` park and only on the user's request (explicit, or a choice
  the user told the app to remember), a fresh checkpoint that every answering
  checkpoint-sync server names (at least two independent operators). Scope and
  limits: the carve-out under *Data sources*.
- **And one more (owner's decision, 2026-11-19):** the entries of an address's
  history read from the addr1 index on Swarm are candidates; each is shown as
  verified only after it is checked against verified chain data, and the
  list's completeness (and `TRACE` entries) rests on the importer, the catalog's
  or the one the user configured, and for blocks not final yet on the head
  publisher. Scope and limits: the carve-out under *Data sources*.
- **The bundled checkpoint table (owner's decision D1, 2026-11-20;
  docs/ideas/deep-block-verification.md), Rust engine.** Per network,
  the hash of every 1024th block (entry i = block i*1024) from genesis
  up to a finalized block, committed as an asset whose keccak256 is
  pinned in the source; the loader refuses a table that does not match.
  It is built off-line by hashing every header and linking each by
  parentHash from that finalized block down to the network's genesis
  hash (an extension: down to the previous table's last entry), its top
  cross-checked against a second client implementation.
  It is the release's word, as the embedded checkpoint is.
  - A block at or below the top is canonical when the headers from it
    up to the first entry at or above it (one GetBlockHeaders, at most
    1024) hash-link to that entry. Until a walk has checked the top
    (next bullet), such a read rests on the build's cross-check alone
    (owner's ruling, 2026-11-20).
  - Above the top, a block verifies through today's window, or by the
    same walk up to a hash this node linked down from an attested
    finalized block: through the sync-committee anchor, not the table.
  - A walk from an attested finalized block that reaches the top must
    find the top's hash there. A mismatch is an alarm that refuses
    every read resting on the table (-32602), never outvoted. The
    check and the alarm are kept per table (keyed by its pin) across
    restarts, and the host is told. After a STALE_ANCHOR re-anchor the
    alarm names both anchors as in doubt.
  - The table changes only in a release PR that names its build (tool,
    source node, top, cross-check). Each release extends it
    (releases.md). A running node never writes into it; the hashes it
    linked are kept beside it.
- **A parameter that can change the answer must be APPLIED or REFUSED — never
  accepted and silently ignored.** A well-formed result computed against
  something other than what the caller asked for is indistinguishable from a
  correct one, so the caller cannot detect it, retry it, or work around it. This
  is the same rule the log index applies to an out-of-coverage range (an error,
  never a misleading `[]`). It was learned the hard way: `eth_call` accepted the
  state-override parameter and dropped it, which silently broke a wallet's
  account-state reads and cost hours to trace back (#314). When refusing, use a
  PERMANENT error code (`-32602`) — `-32000` is documented as retryable and a
  client will spin on it.

## Data sources
- the only sources for data are devp2p, libp2p and Swarm; calling a local client via http may only be used for debugging purposes, it is not an option for production (one exception, for Swarm chunks only: a path an embedding developer explicitly sets, below)
- **Data from Swarm must be verifiable through the light client (owner's
  decision, 2026-12-26).** The Rust engine MAY answer from data it read on
  Swarm once it has checked that data, on the device, against a block its light
  client verified or, for an older block, one that another trust anchor under
  *Trust* verifies. The light client's updates may come from Swarm (eth2swarm's
  lc1 dataset) or from libp2p: the same rules check both, from the same trust
  anchor. No publisher on Swarm is trusted for an answer. The datasets and their
  formats are eth2swarm's (`docs/` in https://github.com/VesperBats/eth2swarm),
  at the commit to which the Rust readers pin its format crate.
  - **Every chunk is checked before use**: a content-addressed chunk against its
    address, a SOC against its address (`keccak256(identifier ‖ owner)`) and its
    signature by the owner's key.
  - **How each dataset is checked.** lc1: by the light client's own rules, the
    sync committee signatures included; it never supplies the trust anchor.
    blocks1: a header by its link to a block the light client verified, by a
    proof against a beacon state it verified (`historical_summaries`) or, for
    an older block, through another trust anchor under *Trust*; bodies and
    receipts against the roots in that header. state1: accounts, slots and code by proof
    against such a header's state root. tx1: it only says where a transaction
    is, and the answer is the transaction found in the verified block. head: the
    newest blocks, as blocks1, against a header that the light client's
    optimistic updates verify; verified, not final. Its address entries: see the
    address index below.
  - **Missing is not an answer.** That a dataset lacks something proves
    nothing: a hash missing from tx1 is never reported as a transaction that
    does not exist. A proof against a verified state root that an account or
    slot does not exist is an answer.
  - **Swarm first, then p2p.** Where Swarm is stale, lacks the data, does not
    answer, or delivers something that fails its check, the engine asks devp2p
    or libp2p. If p2p has none either, it answers as it does without Swarm.
  - **Stale** is a matter of requests for the latest data only: Swarm is stale
    when the newest block it can answer from is more than 60 seconds old, by
    that block's timestamp. A client that prefers p2p data can set a shorter
    limit at run time, down to 0 (p2p only for the latest data). A longer one is
    refused (`-32602`), not shortened. The host sets it through `:myotis-api`; a
    JSON-RPC caller cannot. A request for a given block has no staleness:
    Swarm has that block or it does not.
  - **`latest` is one block for every method**, the one `eth_blockNumber`
    reports: the newest block that Swarm can answer from while it is not stale,
    else the head from p2p. So it may be older than the light client's head, by
    no more than the limit. It never goes back to an older block because the
    source changed: until Swarm has reached the block last reported, p2p
    answers. Only a reorg takes it back. The exception, as today: `eth_getLogs`
    from the log index takes the index's top for `latest` while that is at most
    4 blocks behind.
  - **An index that ends before the head** (tx1, addr1) still answers for the
    blocks it covers. The newer blocks come from eth2swarm's `head` dataset
    (blocks and address entries not final yet) or from p2p. What neither covers
    is a named gap in an address's history. For a transaction looked up by its
    hash it is `null`, as today: not found by this node, which does not say that
    the transaction does not exist.
  - **The anchor's age.** The engine's bound holds for lc1 as it does for
    libp2p: an anchor older than 13 sync committee periods on mainnet and
    Sepolia, 3 on Gnosis or 1 on Chiado is refused, unless the app explicitly
    sets another bound or passes on the user's consent to continue, as at a
    `STALE_ANCHOR` park.
  - **The catalog locates.** The list of datasets and their publishers is read
    from a feed on Swarm, checked against the feed owner's signature. The
    release ships the default feed, which an app can replace or turn off at run
    time. The catalog never makes data verified. The engine never goes back
    behind the newest update it has seen. The default feed's key changes only in
    a release; what follows if that key is lost or stolen is open. Only for the
    address index does the catalog also choose whose word counts, the importer's
    and the head publisher's (below).
  - **Without the embedded Swarm node** (the Java and Go engines, iOS, a build
    without `ant`) and while Tor routing is on, the engine uses p2p only; the
    address history is refused there (below). One exception: a Rust engine,
    in any build, whose embedder has set another path (below) reads through
    that path.
  - Other data on Swarm that cannot be checked this way needs its own decision.
    There is one so far, the address index below. Its points on the embedded
    node and on who watches ant hold for every read from Swarm.
  - **No default without a panic audit (owner's decision, 2026-12-26).** Before a
    release reads from Swarm by default, the code that `ant` runs on input from
    a Swarm peer is audited for panics, and every one a peer can reach is fixed
    by a patch in `rust/vendor/ant-patches`. A re-vendoring repeats the audit for
    what changed. The acceptance of 2026-11-24 below covers only users who
    turned the reader on themselves.
    **Exception (owner's decision, 2026-12-30, "Accept the risk for
    now"):** from v0.1.28 on, releases read from Swarm by default on
    the audit by reading recorded in docs/ideas/swarm-client-part8.md,
    which found no panic a peer can reach and did not read all of
    `ant`. The full audit, with fuzzing, is VesperBats/myotis#1015.
    Until it is closed, a panic a peer can reach is fixed in the next
    release, and the accepted risk covers every user.
- **Carve-out for myotis-operated serving infrastructure (owner's decision,
  2026-08-08).** The rules above govern the **wallet**. `roost`, the dedicated
  light-client server (`rust/roost`, docs/design-history/lc-server-design.md), MAY source
  *self-verifying* consensus objects — LC bootstrap, updates, finality and
  optimistic updates — from a local beacon node over loopback REST, and does
  NOT verify them itself. The verification happens in myotis: a bootstrap is
  anchored to the checkpoint root the wallet already pins, and every update is
  checked against sync-committee BLS signatures by the wallet receiving it. A
  relay can withhold, but it cannot forge.
  Two boundaries this carve-out does **not** cross:
  - **"Self-verifying" is load-bearing.** It does not widen into "roost may
    serve anything it read over REST". Any path relaying something a wallet
    cannot check against sync-committee signatures — proxying
    `beacon_blocks_by_range` is the live example — needs its own decision.
  - **Withholding is a liveness attack and this concentrates it.** It is
    *detected*, not silently wrong: both engines' SYNCED gate needs the
    finalized header within 5 epochs of the wall clock
    (`SYNCED_SLOT_SLACK_EPOCHS` in `BeaconSyncState` and `sync.rs`), so a
    stalled relay drops the beacon status to `CATCHING_UP` once its last
    finality is more than 5 epochs old (32 min on mainnet, ~7 min on gnosis)
    and the hosts show "not ready". Reads do NOT start failing with
    `beaconNotSynced` — that token only fires before the first finalized root
    lands after a start — they keep answering against the last anchor until
    peers can no longer prove against it or the header chain passes 8192
    blocks (`headerChainGapTooLarge`). The signal is the beacon status, not a
    read error.
- **Carve-out for seeded log histories of root-committing protocols (owner's
  decision, 2026-09-25).** The log index MAY serve a contract's history from an
  imported seed myotis did not walk, on the word of the protocol maintainers
  who publish and vouch for it, when the protocol's client rebuilds its
  note-commitment tree from the logs and checks the root on-chain. Myotis
  walks and verifies everything above the seed's top, as for any import. This
  is publisher trust for the DISPLAYED BALANCE, with one hard bound: a client
  that inserts leaves only under a root the contract held never holds a
  forged leaf, so no spend is built on a fake tree. It does not make tampering
  visible. RAILGUN's contract keeps every root a tree ever had (`rootHistory`)
  and its stock engine stops quietly at the first bad or missing leaf, so a
  seed that withholds or alters a commitment understates the balance with no
  error; a replaced Shield ciphertext or a withheld nullifier overstates it.
  Detail, the client-side checks that would close most of it, and the
  preconditions: docs/how-it-works/seeded-log-histories.md.
  Two boundaries this carve-out does **not** cross:
  - **The client's root check is load-bearing, and must actually run.** No
    on-chain root, or a client that skips the check, keeps the walk — kohaku's
    Tornado Cash client ships with it off.
  - **The check is the client's, not the index's.** Any other consumer reading
    the span over `eth_getLogs` cannot tell seeded logs from walked ones, so a
    seed is not a production path until the index marks its provenance. Nor
    does this rule let this repo's own tooling GENERATE a seed from a node
    over JSON-RPC — that stays open, and the RAILGUN PoC's seed stays DEBUG /
    DEMO (docs/guides/railgun-poc.md).
- **Carve-out for fresh checkpoints at a stale anchor (owner's request,
  2026-11-10; docs/how-it-works/stale-anchor.md).** The Rust engine reads one
  HTTPS source beside its peers, through its one HTTP client
  (`rust/myotis-net/src/https.rs`: pinned URLs, no redirects, Mozilla roots).
  (Colibri's ZK proofs of the committee chain were in an earlier revision of
  #761 and removed before merging, owner's decision 2026-11-13: they attest the
  walk from Colibri's pinned anchor committee, older than the weak-subjectivity
  bound, so they add no answer to a stale anchor — the doc's last section.)
  - **Checkpointz finalized roots**, ONLY at a `STALE_ANCHOR` park and ONLY
    on the user's request: the explicit "Fetch fresh checkpoint"
    (`refreshAnchorFromCheckpointz`), or that choice remembered by the user and
    then applied by the engine itself at each park, also headless, but never
    unattended under Tor (owner's request, 2026-11-11). Never otherwise
    automatic, and never applied to a store that is not parked. The root is
    accepted only when the vote is UNANIMOUS: every server that answers names
    the same finalized epoch and root, spanning at least 2 operators
    (registrable domains). One differing answer (another root or epoch, an
    `execution_optimistic` or malformed answer) is an alarm: the fetch is
    refused and the outlier named, never outvoted (owner's ruling, #761,
    2026-11-11). It is their word, as the embedded anchor is the release's,
    and the host must say so. It must ALSO be confirmed by at least one
    LONG-KNOWN libp2p peer — pinned by peer ID in the release, or in this
    device's CL peer cache for at least a week — naming the same epoch and root
    in its Status (the eclipse guard; owner's ruling, #761, 2026-11-13). One
    naming another root for that epoch, or long-known peers that answer but
    never at the servers' epoch, refuse with no override. Only when no
    long-known peer answered at all is it refused as UNCONFIRMED and flagged;
    then only the user's explicit "use it anyway", every time, applies it —
    never a remembered choice.

  It does not change the **transport** of the wallet's reads: account, storage
  and call data still come only from devp2p peers or, verified, from Swarm. But every one of them is
  verified against the store this source initializes, so for the root of
  trust it does count.
- **Carve-out for Swarm reads of the address index (owner's decision,
  2026-11-19, the tracer bullet of docs/ideas/address-history-plan.md).** The
  Rust engine MAY read the published addr1 address index from Swarm, although
  only its entries can be verified, not that the list is complete. The format is
  eth2swarm's `docs/address-index.md` at commit `a1b3923` (`rust/myotis-addr1`)
  and at commit `28c8746` (the reader that replaces it), and its *Tip index* for
  blocks not final yet at commit `f24bc38`. A later revision of the format needs
  this rule read again, it is not covered by it automatically.
  - **The reader is an embedded Swarm light node**: `ant`
    (https://github.com/freedom-hq/ant), linked into the engine, which reaches
    Swarm over libp2p. By default neither a separate Swarm process, nor a local
    Bee/ant HTTP API (without the embedder's setting below it stays the
    debug-only "local client over HTTP" of the rule above, usable for
    debugging as before), nor a Swarm HTTP gateway
    (one operator's server, which sees every request with the user's IP).
    Shipped in the desktop and Android builds (owner's decision, 2026-11-24).
    That is the default, as decentralised as possible. An embedding
    developer may set another path: below.
    - **Outbound only**: no listener, no UPnP port mapping, no address of its
      own advertised to peers.
    - **No DNS**: no DNS query at run time. It joins Swarm through bootnodes
      pinned as IP multiaddrs in the release (`MAINNET_BOOTNODES`,
      `rust/swarm`), refreshed in a release PR. A bootnode named by DNS is
      refused.
    - **Vendored with a patch series**: ant is upstream's commit
      (`rust/vendor/ant`) plus the patches in `rust/vendor/ant-patches`
      (owner's decision, 2026-11-24). Upstream should get a patch where
      it fits there, but a patch may be carried without that, and
      nothing is sent upstream without the owner's word (owner's
      decision, 2026-12-30). A patch that upstream has is dropped at
      the next re-vendoring.
    - **A panic in ant ends the host process**: on input from any Swarm peer,
      under `panic = "abort"`. Accepted for now (freedom-hq/ant#271, open;
      owner's decision, 2026-11-24).
    - **Another path, when the embedding developer sets it (owner's
      decision, 2026-12-30; not built before v0.1.28 is out).** The
      developer who embeds the Rust engine MAY explicitly set where it gets
      Swarm chunks from in place of the embedded node, and then any path
      is allowed: a Swarm node the host runs itself (the Freedom
      browser's `ant`), a Bee or ant API, a gateway. Never a default,
      never chosen by the engine or by a release of Myotis's own apps,
      and never taken from data the engine reads: only from the
      embedder's explicit setting. The engine checks every chunk it is
      given as it checks the embedded node's (a content-addressed chunk
      against its address, a SOC against its address and its owner's
      signature, every record by the decoder's checks), so whatever the
      path, it is transport only and trusted for nothing. A single path
      can still withhold a chunk, or hold back the newer update of a
      feed: it cannot forge, but it is then one operator and not the
      peers asked. The limits that bound a peer doing so (the 60
      seconds, a miss is not an answer, named gaps) bound it too. What the
      embedded node guarantees (outbound only, no DNS, pinned bootnodes,
      public dials only, nothing under Tor routing) is on such a path
      the embedder's to decide and to tell its users. A set path is
      read through while Tor routing is on as well: the engine's
      refusal under Tor is for the embedded node only. The engine's
      status names the path in use. The setting in the engine contract
      is an architecture change and gets its own sign-off with its
      design.
  - **Who watches ant (owner's decision, 2026-11-24).** ant is on no registry, so
    no advisory database names it. `.github/workflows/ant-upstream-watch.yml`
    compares upstream ant daily with the commit `rust/vendor/ant/VENDORED.md`
    records and reports what is beyond it (commits, tags and releases, published
    security advisories) in one issue labelled `ant-upstream`, assigned to the
    owner. The owner, acting on it, decides on re-vendoring and on a release; the
    workflow never re-vendors and never closes the issue.
  - **Only where the reader runs.** Any engine or build without it (the Java
    and Go engines; a Rust engine built without `ant`; iOS), the Rust engine without an importer for the chain, and
    the Rust engine while Tor routing is on (the embedded node does not route
    through Tor, so its requests would carry the user's IP past the Tor
    setting) refuse the address history with the permanent `-32602`: never an
    empty list, never a reader of their own.
    A Rust engine whose embedder has set another path (above) is a
    build with a reader: the path takes the embedded node's place.
    The Java and Go engines read nothing from Swarm on any path.
  - **What may be read**, in the spec's terms: `HeadRecord`s (the head feed's
    updates and the origin), `SliceRecord`s (slice descriptors) and
    `BucketRecord`s (buckets, inline or paged), all SOCs of the importer; and
    the content-addressed spill files and bucket pages files they reference.
    That is everything a lookup in the finalized index reads (the cover and the pending merges come
    from the head). Every chunk is checked before use: a content-addressed
    chunk against its address, a SOC against its address
    (`keccak256(identifier ‖ importer)`, so a peer cannot answer one request
    with another validly signed record) and its signature by the importer
    key, and every record by the decoder's canonical checks. Swarm is
    transport only.
  - **Blocks not final yet**: the anchors and buckets of the tip index, SOCs of
    the head publisher, checked the same way. Their entries are candidates like
    the others, shown as not final and with their block's hash; the answer names
    the head publisher for that range, whose completeness rests on its word. The
    tip index leaves roles out by design (`TRACE`, `EMITTER`, `WORD`), so the
    answer also names the roles missing for that range.
  - **What it is trusted for**: an entry is a candidate, and has one of three
    states. *Verified* once Myotis has checked it against verified chain data
    (a header verified through the existing trust anchors, and the body or
    receipts, per role). *Contradicted* when that check fails (the address is
    not where its role says): shown as such, never as unverified and never
    dropped, and the answer says the importer key was contradicted. Else
    *unverified*. A header verified through the bundled checkpoint table
    (D1 of the plan, decided 2026-11-20: the anchor under *Trust*) counts as
    verified through the existing trust anchors. Completeness (an entry left out) and `TRACE` entries
    rest on the importer's word, as the seed carve-out's displayed balance
    rests on its publisher's; the answer says which block range rests on
    which importer key and names every range nobody covered as a gap, never a
    shorter list.
  - **Whose index**: the catalog's importers, or the one the user configured,
    which then replaces them (owner's decision, 2026-12-25), the head publisher
    of the address entries included: the newest blocks are then a named gap,
    unless p2p covers them. Several importers in
    the catalog are joined, each for its block range; every answer names them. An update of the
    catalog can name another importer, but never replaces the user's own. A key
    rotation, and what follows a contradicted entry beyond showing it (stop
    trusting the key, warn, report), are open (D3/D4 of the plan).

  Two boundaries this carve-out does **not** cross:
  - **The history list only.** The address history may list entries that are
    still unverified, labelled as such. No other read the engine serves (an
    account, a log, a block, a receipt) is answered from the index, or steered by
    it in which blocks it fetches or skips: a log-index backfill that used it would make its completeness rest on the
    importer, in a method with no field to say so.
  - **Not a decision on the TrueBlocks plan below** (D5 of the plan stays
    open), and no sanction for an IPFS reader.
- **TrueBlocks Unchained Index mainnet publishing appears stalled.** The designated
  publisher (`publisher.unchainedindex.eth`) last published a mainnet manifest indexed
  to ~block 23.0M (mid-2025); as of mid-2026 that is ~a year behind the head, and the
  only newer on-chain entry is from an undesignated wallet whose content is not
  retrievable from IPFS. The `:tx-history` scan (debug-only) therefore misses all
  recent history — both its surfaces warn loudly about the gap. PLAN: the user intends
  to run their own index (TrueBlocks scraper) and add its IPFS peer address to Myotis;
  if you find evidence upstream publishing has resumed (a fresh manifest under the
  ENS-designated publisher), flag it to the user.
- **Portal Network is effectively dead.** Its reference clients are abandoned:
  the EF's own Trin client README states "THIS PROJECT IS NO LONGER ACTIVELY
  MAINTAINED" (https://github.com/ethereum/trin), and no one is actively
  continuing the network. (Note: ethereum.org docs may still list Trin/Fluffy as
  active — that is stale and not reliable.) Do NOT treat Portal as available
  infrastructure — anything Portal would have solved (deep historical
  state/blocks, a distributed state network as a SNAP fallback, etc.) must be
  solved another way. If you ever come across credible evidence that Portal has
  been revived or that someone is actively continuing it, FLAG IT TO THE USER
  IMMEDIATELY and prominently — the user wants to know right away because it would
  cover a lot of wallet needs.
