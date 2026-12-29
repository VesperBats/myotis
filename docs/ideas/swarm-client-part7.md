# The Swarm client, part 7: the API

Status: 2026-12-29. Built: the settings (PR 1 below). Not built: the status field
(PR 2), the source on results (PR 3), the 60-second rule with the single `latest`
(PR 4). Part of [swarm-client-plan.md](swarm-client-plan.md).

## The settings (PR 1)

Until this part the readers of parts 3 to 5 were switched by environment variables of
the engine's process (`MYOTIS_SWARM_STATE`, `_LC`, `_BLOCKS`, `_TX`), which no host
could set for a user and no app can set at all. They are gone. The host sets:

```json
{"state": true, "lightClient": true, "blocks": true, "transactions": true}
```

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
and leaves what was set before. All off until a host sets them: nothing is read from
Swarm by default before part 9. The address history keeps its own settings, because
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

Not yet: a control in the desktop, Android and iOS apps (with the status field, PR 2;
iOS links no Swarm reader and will refuse a dataset turned on), and the Node addon.

## Decisions made here, for the owner

- One setting per group of datasets a user can reason about, not one per dataset
  name: the head dataset has no key of its own (its optimistic updates go with
  `lightClient`, its tip records with `blocks`).
- The Java and Go engines refuse every value, also all-off: the contract has no JSON
  parser, and a host only sets what a user chose.
- The environment switches are removed without a fallback, and a variable still set
  is not warned about (they were never in a release).
- No changelog entry yet: nothing a released build does changes until part 9 turns a
  dataset on by default or an app shows the setting.
