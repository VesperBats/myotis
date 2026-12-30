# The Swarm client, part 7: the API

Status: 2026-12-29. Built: the settings (PR 1 below) and the status field (PR 2),
the 60-second rule with the single `latest` (PR 3), the switch in the desktop and
Android apps (PR 4). Not built: the source on results. Part of [swarm-client-plan.md](swarm-client-plan.md).

## The settings (PR 1)

Until this part the readers of parts 3 to 5 were switched by environment variables of
the engine's process (`MYOTIS_SWARM_STATE`, `_LC`, `_BLOCKS`, `_TX`), which no host
could set for a user and no app can set at all. They are gone. The host sets:

```json
{"state": true, "lightClient": true, "blocks": true, "transactions": true,
 "latestMaxAgeSeconds": 60}
```

- `latestMaxAgeSeconds`: see *The 60-second rule* below; 0 to 60, 60 when left out.
- `state`: accounts, storage and code from state1, before the peers.
- `lightClient`: light-client updates and finality updates from lc1, and the newest
  head from the head dataset's optimistic updates.
- `blocks`: block bodies and receipts from blocks1 and the head dataset, before the
  peers.
- `transactions`: where a transaction was mined, from tx1, for a hash the scan of the
  newest blocks does not find.

Each key is a boolean, `false` when left out. The settings are **applied whole or
refused**: an unknown key, a value that is not a boolean, a key given twice, or a
dataset turned on in a build without the Swarm reader gives the permanent `-32602`
and leaves what was set before. Until a host sets them, all are on in a build with the
Swarm reader and off in any other (part 9,
[swarm-client-part9.md](swarm-client-part9.md)). The address history keeps its own settings, because
it needs an importer key.

**Engine-wide, and from the call on.** The readers are installed on every mainnet
chain that starts and ask the settings each time they are asked (`BlockSource::on`,
`TxSource::on`, `LcSource::on`, the state reader's own switch, set under the settings'
lock). A dataset turned off is not read from the next read on; with every dataset off
the reader's paths are the code without a source, the sync loop waits for no source,
and the Swarm node is no longer wanted (it stops, unless the address history wants
it). A dataset turned on is read once the node runs, which the keeper of a running
chain starts within its 30 seconds.

**Mainnet only.** The datasets are Ethereum mainnet's. On another chain a dataset that
is on reads nothing from Swarm and its reads go to the peers, as the rule's "lacks the
data" says; the status field of PR 2 will say so per chain.

**Where it travels:**

| Layer | Name |
|---|---|
| Rust engine | `swarmsettings` (`rust/myotis-engine/src/swarmsettings.rs`), `host::set_swarm_settings_json` |
| UniFFI | `set_swarm_settings_json(settings_json) -> String` |
| C ABI | `char *myotis_set_swarm_settings_json(const char *)`, ABI 65 |
| Contract | `MyotisEngine.setSwarmSettingsJson(String)`, default: refused |
| Rust wrapper, selector | `RustMyotisEngine`, `SelectorEngine` (to the engine it serves chains with) |
| Java engine, Go engine | the contract's refusal; the Go library exports the symbol as unsupported |
| Daemon | `-Dmyotis.swarm.settings=<json>` (Gradle `-PswarmSettings`), a refusal stops the start |
| `myotis-rpcd` | `--swarm-settings <json>`, a refusal stops the start |

The control in the desktop and Android apps is PR 4 below. Not yet: the Node addon
(iOS links no Swarm reader and will refuse a dataset turned on).

## The status (PR 2)

A chain's status says what it reads from Swarm before its peers and how the engine's
Swarm node is. In the engine's status JSON:

```json
"swarm": {"state": true, "lightClient": true, "blocks": true, "transactions": false,
          "node": "ready", "peers": 24,
          "catalog": {"feed": "0x…", "update": 12, "readAt": 1798550000}}
```

`catalog` is the list of datasets the readers go by (the owner's decision of
2026-12-28: "a status field with the active catalog and settings"): the owner of the
catalog feed it was read from and that update's index, both `null` for the copy
shipped with the build, and when the feed was last read (`null` if never); the whole
value is `null` before a mainnet chain was started. It matters because the catalog
decides whether a dataset that is on has anything to read: where it names no entry for
what is asked, every read goes to the peers although the node is ready. Not in it yet:
which datasets the catalog covers for the chain's head (that needs each reader's own
answer, and comes with the source on results).

`null` where nothing can be read from Swarm on that chain: any chain but Ethereum
mainnet, a build without the Swarm reader, and (absent) the Java and Go engines.
`node` is the Swarm-mainnet node as the dataset readers see it: `off` (every dataset
is off, or none runs: not started yet, the chain is paused, or it did not start),
`tor` (Tor routing is on), `starting` (it runs and has fewer than the 4 peers the
readers ask it from) or `ready`. A node that runs for the address history alone, or
for a local Swarm network, is not the readers' and reads as `off`. While it is not ready every read goes to the peers, which is what a host
should say rather than "reading from Swarm".

It says where reads are tried first, not what an answer rested on: that is the source
on results (PR 3).

| Layer | Name |
|---|---|
| Rust engine | `swarmsettings::status(network)`, key `swarm` of `status_json` |
| Contract | `StatusSnapshot.swarm()`, a `SwarmStatus` record or null |
| Rust wrapper | `RustChainHandle` (`swarmOf`); Java and Go engines: null |
| JSON-RPC, daemon | `myotis_status` and the daemon's `status` carry the same object |
| Apps | Status screen row "Swarm" on desktop and Android (`swarmLabel`), e.g. "state, blocks first; node ready (24 Swarm peers)" |

Same ABI 65 as the settings (neither is in a release). Not yet: the row on iOS (its
engine links no reader and reports null), the catalog in the apps' row (the status
and the RPC carry it). The control to change the settings from the apps is PR 4
below.

## The 60-second rule, and one `latest` (PR 3)

The rule (`.claude/agent/data-sources.md`): Swarm is stale when the newest block it can
answer from is more than 60 seconds old by that block's timestamp; `latest` is one
block for every method, the newest block Swarm can answer from while it is not stale,
else the head from p2p; it never goes back because the source changed.

Before this part a read of the latest state was always at the light client's head. The
state dataset is a slot or two behind that head, so Swarm almost never had the block
asked for and the peers answered: "Swarm first" did nothing for the latest state.

**Where it is decided: the anchor** (`rust/myotis-net/src/el/anchor.rs`,
`served_below_head`). The anchor already remembers its last 128 optimistic heads, each
attested by the sync committee when it was the head, with the proven parent links
between them. A source of state may ask for `latest` to be served at one of them
(`ExecAnchor::serve_latest_at(number, hash, state_root, max age)`). While that holds,
every getter of the optimistic head answers with that block: its number, hash, state
root, timestamp and slot. So `eth_blockNumber`, blocks and receipts by `latest`,
account, storage and code reads, calls, the scan for a transaction and the header
windows all name the same block, by construction, and a peer asked for the same read
proves at that block's root. To the reader it is as if the light client were a slot or
two behind, which it handles every day.

**What is taken from the source: only which attested block is asked for.** The block
must be in the ring with that hash and state root, linked to the current head by
proven parent hashes, above the finalized block, and its timestamp no older than the
limit. Anything else (another hash, a block above the head, a gap in the ring, an old
block) is not served, and `latest` is the light client's head.

**Never back.** If the block last served is above the one the source asks for and is
still an ancestor of the head, `latest` stays at that block, answered by the peers,
until the source has reached it; if it grows older than the limit meanwhile, the head
is served. A block last served that a reorg replaced holds nothing back.

**Who asks** (`swarmstate::follow_latest`): every 3 seconds, for as long as a mainnet
reader lives, the engine tells the reader the newest `ready` record of the state
dataset that it knows, and looks for newer ones beside it (`SwarmState::look`): one
lookup per slot, from the slot after the newest record found, at most 8 before the
clock's, up to the clock's. Nothing waits for a lookup, and none holds back another: a
record that is not written yet can take the node half a minute to miss. A slot that
was missed is asked for again after 4 seconds if it is the clock's or the one before,
after 30 seconds if it is older (a publisher catching up), and never once a newer
record was found. What this costs in lookups on a running node is not measured yet
(part 9). Not while `state` is off, the limit is 0,
Tor routing is on or the node has too few peers: then the light client's head is
asked for. A change of the settings reaches the anchor in the same call
(`settings_changed`): the limit in force, and the light client's head again at once
where Swarm's block may no longer be served.

**What keeps the light client's own head:** the anchor of a verification's header
walk (`ExecAnchor::optimistic_anchor`: a walk is sound from any attested block at or
above the block it verifies, and a peer's block between the block served and the head
must still find its anchor), and everything the sync loop itself does.

**The send check** (the verdict on a transaction before it is broadcast) reads the
sender at the block served and judges that block by its own timestamp and by when it
was learned. Its freshness bound is about 30 seconds: a block served that is older
leaves the send unjudged ("head not fresh"), as a stalled head does today.

**The limit** is part of the settings: `"latestMaxAgeSeconds"`, 0 to 60, 60 when left
out. 0: `latest` is the light client's head always, and Swarm is not asked for the
latest state at all. More than 60 is refused, not shortened.

**What a user sees:** with `state` on, `eth_blockNumber` is a block or two behind what
it was (the status's `optimisticBlockNumber`, which every host reports, follows the
anchor), and latest reads are answered from Swarm. With it off, or the limit 0,
nothing changes.

Three things stay at the light client's own head while `latest` is served below it
(review of myotis#1010):

- **The pre-send check** (#531). Its bound on a head's age (30 s on mainnet) was sized
  for the light client's head, which is itself 13 to 28 s old; a block below it is a
  slot or more older and would leave most sends unjudged. So a send is judged at the
  light client's head, by an account read the peers prove at that head's root
  (`account_at_own_head`); with `latest` at the head the read is the one it was.
- **`eth_gasPrice`.** The fee estimate is computed at the block served, and its gas
  price is raised by 12.5 % for every block `latest` is below the light client's head
  (`FeeEstimate::raised_for`, as for a stale memo), so that a legacy transaction is not
  left under the base fee. `eth_feeHistory` at `latest` names the block served, as the
  one-block rule asks.
- **`optimisticSlot`** of a proof result is the light client's head slot: a header walk
  ends at that head, so `matchedBeaconSlot` never exceeds it. A read at the block served
  reports a slot below it.

Tests: `anchor.rs` (`latest_is_served_at_a_sources_block_only_while_fresh_attested_and_never_back`:
every getter agrees; hold at the block last served until the source reaches it;
refused: another hash, another state root, a block above the head, the finalized
block, a block older than the limit by the clock or by the head's own timestamp, a
gap in the ring; a reorg; a limit of 0; the walk's anchor stays the light client's), the
settings test (the limit's range), `swarmstate.rs` (a lookup that never returns holds
back no later slot; a missed record is asked for again, a late one is found). Not tested end to end: the follower against a
running node (part 9's live tests).

Not in it: the `eth_getLogs` exception of the rule (the log index's top for `latest`
while at most 4 blocks behind) is unchanged and now measured against the block served.

## The switch in the apps (PR 4)

One preference, "Read from Swarm first (experimental)", in Settings (expert mode) on
desktop and Android, on by default since part 9. On: all four datasets, with the rule's 60-second
limit. Off: none.

- **Shared UI** (`ui`): `Settings.swarmFirst` / `setSwarmFirst`,
  `NodeController.applySwarmSettings` and `supportsSwarm`, all with defaults that do
  nothing, so iOS and the test fakes are untouched; a `SwitchRow` with its note in
  `NodeTuning`, disabled while the Java engine is preferred.
- **Desktop** (`DesktopSettings`, key `swarm.first` in `settings.properties`;
  `DesktopNodeController.applySwarmSettings`, called from `Main.kt` before any network
  starts and on every flip).
- **Android** (`NodeService`, key `swarm.first` in the app's preferences;
  `applySwarmSettings` on every network boot, under its own lock, and on every flip).
- **What is pushed:** the preference as it is, all four datasets or none; never
  all-off first as a probe, since in the engine all-off stops the Swarm node a running
  chain reads through. One push at a time, under a lock. A push that cannot be made (no
  engine for the launch's choice, a library that does not load) is logged and never a
  reason not to start.
- **A refusal** of the datasets by the Rust engine (a build without the reader) is
  logged and leaves the stored preference as it is: it is on unless the user turned it
  off, so a build that has the reader reads from Swarm again. The switch shows what was
  applied: `applySwarmSettings` tells the row whether the preference is in force.
- **Under the Java or Go engine nothing is pushed** and the stored preference is left
  as it is (the Settings toggle, or a launch with `-Dmyotis.engine`): those engines
  refuse every value, and their refusal says nothing about what the user chose. A
  look at the Java engine does not cost the preference.
- **Where the row is shown:** on desktop, where the Rust engine took the last push of
  this run; on Android, in an APK whose engine library carries the Rust engine with
  the reader (`BuildConfig.SWARM_ENGINE`, from `-PswarmEngine` and `-PskipRustEngine`,
  answered without loading the library). While the Java engine is preferred the row
  is shown disabled, as the Tor row is.
- **The engine choice.** The settings are the engine's, and a running network keeps its
  engine. Before the choice turns to Java, the engine that serves now is told to read
  nothing from Swarm (the row is disabled while Java is preferred, so the user could
  not stop it otherwise); after a turn back, the kept preference is pushed again at
  once, on desktop and on Android. The choice changes under the lock of the pushes, so
  that none of them lands on the Rust engine after the all-off.
- **Not on iOS:** its engine links no Swarm reader.

One switch and not four: a user decides whether the node talks to Swarm at all (its
own peers, its own disclosure), not which dataset. The four keys stay in the engine
setting for the daemon, `myotis-rpcd` and library users.

## Decisions made here, for the owner

- One setting per group of datasets a user can reason about, not one per dataset
  name: the head dataset has no key of its own (its optimistic updates go with
  `lightClient`, its tip records with `blocks`).
- The Java and Go engines refuse every value, also all-off: the contract has no JSON
  parser, and a host only sets what a user chose.
- The environment switches are removed without a fallback, and a variable still set
  is not warned about (they were never in a release).
- The apps have one switch for all four datasets, not four (reasons under PR 4).
- The apps have no control for the staleness limit: the rule's 60 seconds apply. The
  engine setting `latestMaxAgeSeconds` stays for the daemon, `myotis-rpcd` and library
  users.
- When the Rust engine refuses the datasets (a build without the reader), that is
  logged and the switch shows off; the stored preference stays, and the user is not
  told in a dialog.
- No changelog entry yet, although from the status part on a build shows something
  new: a "Swarm" row reading "off" on mainnet (desktop, Android, Rust engine) and a
  `swarm` key in `myotis_status` and the daemon's `status`. The entry is written with
  the final PR into `main`, for everything the feature branch brings.
