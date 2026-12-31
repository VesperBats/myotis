# The bundled checkpoint tables

The hash of every 1024th block per network, a trust anchor: the rule is in
`.claude/agent/data-sources.md` (Trust, "The bundled checkpoint table"), the design in
`docs/ideas/deep-block-verification.md`, the loader in `../src/checkpoints.rs`.

| File | What |
|---|---|
| `mainnet-1024.hashes` | 32 bytes per entry; entry *i* is the hash of block *i*·1024, from block 0 up to the last multiple of 1024 at or below the top |
| `mainnet-1024.hashes.json` | the build's sidecar: entries, last entry, top block and hash, genesis hash, keccak256, source client, cross-check |
| `gnosis-1024.hashes` | the same for Gnosis Chain (chain 100) |
| `gnosis-1024.hashes.json` | its sidecar |

The loader does not read the sidecars. It checks each table against its pin in
`../src/checkpoints.rs` (`MAINNET_PIN`, `GNOSIS_PIN`): the keccak256, the number of entries,
entry 0 against the genesis hash, and the top. A table that does not match is refused.

## The mainnet table

- **Built** 2026-11-20 by eth2swarm's `ethswarm checkpoint-table` (VesperBats/eth2swarm#32)
  from Erigon 3.8.1. The tool hashed every header itself and linked each one by `parentHash`
  down to the genesis hash `0xd4e56740…8fa3`.
- **Top, as first built:** block 26,457,537 (`0x229a7a21…85fc`), the source node's finalized block. It was
  cross-checked against Geth 1.17.7: 203 entries and the top block were equal. The owner ruled
  on 2026-11-20 that this suffices for the first table. The running node's gap walk, from its
  beacon-attested finalized block down to the top, checks the top again.
- **Why every entry counts as checked:** the walk linked each header to its parent, from
  the top all the way down to the genesis hash. So every entry sits on one hash chain whose
  two ends are checked: the genesis hash, and the cross-checked top. An entry off that chain
  would have broken the walk. The 203 sampled entries are a check of the tool, not the whole
  check.
- **Size (as first built):** 25,838 entries, 826,816 bytes. keccak256 `0xccf5ad88…03d0`.
- **Extended for v0.1.21** (2026-11-22, release step 6) by `ethswarm checkpoint-table --extend`
  (VesperBats/eth2swarm#33; eth2swarm at `2707995`) from the nuc's Erigon 3.8.1, cross-checked
  against Geth 1.17.7 on zbox: 203 entries and the top block were equal. The walk started at the
  old last entry, reproduced it, passed through the old top (block 26,457,537) and went up to the
  new top: block **26,467,996** (`0x2a207fd0…01f6`), the source node's finalized block. The old
  826,816 bytes are kept byte for byte (`cmp -n`). Now 25,848 entries, 827,136 bytes, keccak256
  `0x2e243c40…2778`.
- **Extended for v0.1.22** (2026-11-23, release step 6) the same way: the same `ethswarm` build
  (eth2swarm at `2707995`), the nuc's Erigon 3.8.1, cross-checked against Geth 1.17.7 on zbox
  (203 entries and the top block equal). The walk started at the old last entry (block
  26,467,328), passed through the old top (block 26,467,996) and went up to the new top: block
  **26,476,643** (`0xd9871937…eec2`), the source node's finalized block. The old 827,136 bytes
  are kept byte for byte (`cmp -n`). Now 25,857 entries, 827,424 bytes, keccak256
  `0xe6cbcf47…013f`.
- **Extended for v0.1.23** (2026-11-24, release step 6) the same way: the same `ethswarm` build
  (eth2swarm at `2707995`), the nuc's Erigon 3.8.1, cross-checked against Geth 1.17.7 on zbox
  (203 entries and the top block equal). The walk started at the old last entry (block
  26,476,544), passed through the old top (block 26,476,643) and went up to the new top: block
  **26,485,995** (`0x3d84b431…a6a5`), the source node's finalized block. The old 827,424 bytes
  are kept byte for byte (`cmp -n`). Now 25,866 entries, 827,712 bytes, keccak256
  `0xcb318629…523a`.
- **Extended for v0.1.24** (2026-11-25, release step 6) the same way: the same `ethswarm` build
  (eth2swarm at `2707995`), the nuc's Erigon 3.8.1, cross-checked against Geth 1.17.7 on zbox
  (203 entries and the top block equal). The walk started at the old last entry (block
  26,485,760), passed through the old top (block 26,485,995) and went up to the new top: block
  **26,491,578** (`0x3a2aa218…313a`), the source node's finalized block. The old 827,712 bytes
  are kept byte for byte (`cmp -n`). Now 25,871 entries, 827,872 bytes, keccak256
  `0x010a1eb4…f9be`.
- **Extended for v0.1.25** (2026-11-26, release step 6) the same way: the same `ethswarm` build
  (eth2swarm at `2707995`), the nuc's Erigon 3.8.1, cross-checked against Geth 1.17.7 on zbox
  (203 entries and the top block equal). The walk started at the old last entry (block
  26,490,880), passed through the old top (block 26,491,578) and went up to the new top: block
  **26,497,669** (`0xb0400176…68a9`), the source node's finalized block. The old 827,872 bytes
  are kept byte for byte (`cmp -n`). Now 25,877 entries, 828,064 bytes, keccak256
  `0xc4845cbe…7ff1`.
- **Extended for v0.1.26** (2026-12-28, release step 6) the same way: `ethswarm` 0.1.0
  (eth2swarm at `2e77849`), the nuc's Erigon 3.8.1, cross-checked against Geth 1.17.7 on zbox
  (203 entries and the top block equal). The walk started at the old last entry (block
  26,497,024), passed through the old top (block 26,497,669) and went up to the new top: block
  **26,726,488** (`0xb1c2c3e1…3c60`), the source node's finalized block. The old 828,064 bytes
  are kept byte for byte (`cmp -n`). Now 26,101 entries, 835,232 bytes, keccak256
  `0x98afa51c…c751`.
- **Extended for v0.1.27** (2026-12-29, release step 6) the same way: the same `ethswarm`
  0.1.0 binary, the nuc's Erigon 3.8.1, cross-checked against Geth 1.17.7 on zbox (203
  entries and the top block equal). The walk started at the old last entry (block
  26,726,400), passed through the old top (block 26,726,488) and went up to the new top: block
  **26,737,486** (`0xc4f96630…3d3d`), the source node's finalized block. The old 835,232 bytes
  are kept byte for byte (`cmp -n`). Now 26,111 entries, 835,552 bytes, keccak256
  `0xb040c6ea…fad3`.
- **Extended for v0.1.28** (2026-12-30, release step 6) the same way: `ethswarm` 0.1.0, the
  binary in the nuc's `~/bin` with sha256 `1519049e…8af8`, unchanged there since 2026-11-22
  (so not a build of `2e77849`, of 2026-12-07, which the entry for v0.1.26 names), the nuc's
  Erigon 3.8.1, cross-checked against Geth 1.17.7 on zbox (203 entries and the top block equal). The walk started at the old last entry (block 26,736,640), passed through the
  old top (block 26,737,486) and went up to the new top: block **26,744,789**
  (`0x493c6c91…96b7`), the source node's finalized block. The old 835,552 bytes are kept byte
  for byte (`cmp -n`). Now 26,118 entries, 835,776 bytes, keccak256 `0x326b8395…cf0f`.

## The Gnosis Chain table

The owner's decision of 2026-11-25 extends D1 to Gnosis Chain (chain 100): a table built from
the owner's own Gnosis archive node, pinned like mainnet's.

- **Built** 2026-11-26 by `ethswarm checkpoint-table` at eth2swarm `4936aea`, from Erigon
  3.8.1 (`--chain=gnosis`, archive). That commit teaches the tool the AuRa headers of Gnosis
  Chain before its merge (block 25,349,536 and below): their RLP carries the AuRa step and
  signature where `mixHash` and `nonce` stand. The tool hashed every header itself (the hash
  had to equal the node's) and linked each one by `parentHash` down to the genesis hash
  `0x4f1dd231…9756`.
- **Top:** block **49,469,393** (`0x432535a0…90e0`), passed as `--top`/`--top-hash` (the
  sidecar can only say "the caller"). What it rests on:
  - It was the finalized block of Myotis's own Gnosis light client on 2026-11-26:
    `myotis-rpcd --network gnosis` built from Myotis `ae4dcd2d` (on `main`), its execution
    block checked against a sync-committee-signed finalized header.
  - That light client was anchored with `--checkpoint-root 0x6bed064e…4a0e --checkpoint-slot
    31328048`, not the release's embedded Gnosis checkpoint (slot 31,321,840). Two operators,
    gnosischain.com (`rpc-gbc`) and publicnode.com, report that root as the finalized,
    canonical block of slot 31,328,048.
  - The beacon block that carries the top is slot **31,331,072** (an epoch boundary), root
    `0x9278d150de40dd53569f4df80f04f97ad5b7e25934509aa4908d01d543829768`. Both operators
    report it finalized, with execution payload block 49,469,393 and hash `0x432535a0…90e0`.
    The pair can be checked against the beacon chain later, without an execution node.
  - **Checked by a running node.** On 2026-11-26 a `myotis-rpcd --network gnosis` built from
    this table's branch, anchored on the release's embedded Gnosis checkpoint (slot
    31,321,840, root `0x61302d86…8a05`, independent of the anchor above), was asked for block
    49,469,400. Its gap walk from its attested finalized block (49,470,648) reached the top and
    found `0x432535a0…90e0` there: its kept state says `checked`, no alarm. It then served
    blocks 45,000,701 and 25,349,537 through the table, with the hashes the source node gives,
    and refused block 25,349,536 as before the merge.
  - The source node's finalized block was the same block with the same hash. That adds
    little: an execution node's finalized block is what its consensus client tells it.
  - No second Gnosis execution client was at hand, so the 200-entry cross-check of mainnet's
    builds was not run. Four entries (blocks 1024, 25,349,120, 25,350,144 and 45,000,704)
    were hashed from the node's raw headers by a keccak apart from the tool, and the test
    `gnosis_known_entries` pins them. They come from the same node, so this checks the tool,
    not the source.
- **Size, as first built:** 48,310 entries, 1,545,920 bytes (about 1.55 MB in every app
  that embeds the Rust engine). keccak256 `0xaf23cdad…45eb`.
- **What it serves:** blocks after the merge only (`first_served(100)`, block 25,349,537 up).
  The engine's header decoder does not read AuRa headers, so a deep read of an earlier block
  keeps the refusal it had without a table. The entries below the merge are there because the
  format starts at genesis, and they are checked by the same walk.
- **Above the top** the running node walks the gap down from its attested finalized block,
  as on mainnet. Gnosis Chain makes a block every 5 s, so the gap grows by about 17,000 blocks
  (17 walks of 1024 headers) a day until the next release extends the table.
- **Extended for v0.1.27** (2026-12-29, on the owner's request of that day) by `ethswarm`
  0.1.0 `checkpoint-table --extend`, run on the nuc against **Geth 1.17.5 on zbox**
  (chain 100; the nuc's Gnosis Erigon is gone). The walk started at the old last entry
  (block 49,468,416), which it reproduced, passed through the old top (block 49,469,393,
  `0x432535a0…90e0`) and went up to the new top. So the old table's end, built from Erigon,
  is now also confirmed by a second client. The old 1,545,920 bytes are kept byte for byte
  (`cmp -n`).
  - **New top:** block **50,043,324** (`0x1e14944b…51e7`), passed as `--top`/`--top-hash`.
    It was the finalized block of Myotis's own Gnosis light client on 2026-12-29 at 20:13
    UTC: `myotis-rpcd --network gnosis` (a release build from this worktree), anchored with
    `--checkpoint-root 0x9950f489…a700 --checkpoint-slot 31914144`, the checkpoint this
    release embeds (two operators agreed on it in `refreshCheckpoint`). Its sync-committee-
    signed finalized header was slot **31,916,336**, and `eth_getBlockByNumber("finalized")`
    gave this block and hash. zbox's Geth has the same hash at that number (the tool checks
    the top against the node before it writes).
  - No 200-entry cross-check against a second client, as before: one Gnosis execution node
    was at hand. The 561 new entries rest on the hash chain from the attested top down to
    the old last entry.
  - The beacon block that carries the top is slot **31,916,336** (an epoch boundary), root
    `0x4631845d0b587c359664d23fdf016e160319d689e59bcd7e838bba2ed55138a9`. Two operators,
    gnosischain.com (`rpc-gbc`) and publicnode.com, report it finalized and canonical, with
    execution payload block 50,043,324 and hash `0x1e14944b…51e7` (asked on 2026-12-30). The
    pair can be checked against the beacon chain later, without an execution node. The
    commit of the light client that first gave the top was not recorded (a release build
    made in this worktree on 2026-12-29).
  - **The chain under the node's head.** On 2026-12-29, minutes after the build, a
    `myotis-rpcd --network gnosis` built from this release's branch (`8601da69`), on its
    embedded checkpoint, served block 50,043,324 with the pin's hash. That read was within
    512 blocks of the node's finalized block, so it was verified through that window and
    not through the table: the chain under the node's attested head has the pin's hash at
    the top. The same node served blocks 49,913,856 and 49,468,120 through the table, with
    the hashes zbox's Geth gives.
  - **Checked by a running node.** On 2026-12-30 a `myotis-rpcd --network gnosis` built
    from this release's branch (`db08eb06`), on its embedded checkpoint, was asked for
    block 50,043,900, above the top. Its gap walk from its attested finalized block
    (50,047,326, `0x20614ac6…c8b0`) reached the top and found `0x1e14944b…51e7` there: its
    kept state (`deep-anchors-gnosis.txt`) says `checked`, no alarm. The block came back
    with the hash zbox's Geth gives.
  - Now 48,871 entries, 1,563,872 bytes, keccak256 `0xa408c450…fcb7`.

## Changing a table

A table changes only in a release PR that names its build: the tool, the source node, the
top, and the cross-check. Each release extends it (`.claude/agent/releases.md`, step 6):
replace the file and the sidecar, and move the pin in `../src/checkpoints.rs` in the same
commit: `MAINNET_PIN`, plus the new pin appended to `MAINNET_SHIPPED` (for Gnosis Chain,
`GNOSIS_PIN` and `GNOSIS_SHIPPED`). How a release extends the Gnosis table, and what its top
rests on without a second Gnosis client, is rule text that awaits the owner's sign-off
(`.claude/agent/releases.md`, step 6, names mainnet's only). The new table's bytes
up to the old last entry must equal the old table's, so a release only appends. The test
`every_shipped_table_is_a_prefix` checks that in CI, since GitHub shows a changed table only
as "Binary files differ". A running node never writes here.
A table is committed, never generated at build time, so release outputs stay byte-identical.
Even so, a PR into `main` that changes one needs a green `reproducible builds` run
(`.claude/agent/reproducibility.md`), because the table is embedded in the engine.
