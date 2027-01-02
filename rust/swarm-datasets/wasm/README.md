# The dataset readers in the browser

Reads the eth2swarm datasets (Ethereum's history and state on Swarm) and checks every record's
signature or hash, and what it says of the chain against the chain. Some answers are only the
publisher's signed claims, which the code says where it returns them: how far a dataset reaches
(`origin()`, `ready()`, `published()`, `base()`), which batches pay for it (`batchList()`,
`fill()`), tx1's `candidates()` and addr1's entries until they are checked against their
blocks, and everything in the catalog. Two WebAssembly modules and the JavaScript around them:

- `myotis_swarm_wasm.wasm` (this crate): the readers of `../reader`.
- `myotis_swarm_evm.wasm` (`../evm`): Myotis's EVM, for `eth_call` over state read from state1.
  A page loads it only if it runs calls.
- `js/`: ES modules without dependencies. `e2s.mjs` loads the first module, `evm.mjs` the
  second; `lc1.mjs`, `blocks1.mjs`, `tx1.mjs`, `addr1.mjs`, `state1.mjs` and `catalog.mjs`
  read the datasets.

The modules import nothing and do no I/O. The caller passes a source with two functions,
`chunk(address)` and `bytes(reference, length)`, which ask a Swarm node; nothing it returns is
trusted. How to use each reader is in eth2swarm's
[wasm-readers.md](https://github.com/VesperBats/eth2swarm/blob/0a84f94bcf8cbfb2055166256575399d74cd0933/docs/wasm-readers.md),
at the commit this code was moved from. What differs:

- The module files have the names above, not `ethswarm_wasm.wasm` and `ethswarm_evm.wasm`.
- `lc1.mjs`'s `checkSummaries` also takes `now` (unix seconds), and `LightClient`'s
  methods take the clock's slot, `applyUpdate(period, nowSlot, ssz)` and
  `checkSummaries(period, nowSlot, object)`: an object signed after it is refused.
- `Addr1.verify` is planned there and not written: an address's entries are the index
  publisher's claims until the caller checks them against their blocks (`blocks1.mjs`). Even
  then, no block shows a `TRACE` role, and nothing shows that the list is complete: both rest
  on the publisher's word.

- `evm.mjs` needs the header's `difficulty` and refuses a block before the Merge. It takes the
  header's `excessBlobGas` too, for `BLOBBASEFEE`: a call that reads the opcode at a header
  without it fails with an `EvmError`.

A `docs/…` path in the code's comments is a file of eth2swarm at that commit, except what they
say of Gloas: that is in `docs/blocks1.md` at the commit of the format crate's pin
(`../reader/Cargo.toml`).

## From mainnet's Glamsterdam (Gloas) fork on

From epoch 505,600 (2027-01-26) a block is proven by the entry of the **next** block's slot:
`Blocks1.header` reads that block's header record too, and the last block of a period is walked
to while the next period is open. The last block a dataset holds is proven with the records of
the newer reader given to `_under`; without the next block's record, `header` throws `Missing`
and names it.

What does not work past the fork yet:

- `Blocks1.trust` cannot use a finalized header of Gloas: it names its execution block by hash
  only, and no record here leads from the hash to the number. It goes on to an older block
  (`behind: true`): the newest finality record from before the fork, then the block that the
  period walk finalized, then an ended dataset; with none of them it throws. Finality records
  from before the fork are in its reach only while the walk ends in period 1,974.
- lc1's summaries record of a Gloas state is not specified. For a finalized header of Gloas
  `checkSummaries` reads the last one before the fork, `summaries:1974`, and answers with that
  `period`. It is signed by period 1,974's committee, so it verifies only while the walk ends in
  that period, about a day; after it `checkSummaries` throws a `VerifyError` that says so.
  A caller that kept the summaries it verified can go on using them.
- Those summaries list the periods up to 1,973. For blocks proven in period 1,974 or a later one
  `header` throws `StaleSummaries` once that period's record is out.

## Build and test

From `rust/swarm-datasets`, each module by a build of its own:

```bash
cargo build --locked -p myotis-swarm-wasm --target wasm32-unknown-unknown --profile wasm
cargo build --locked -p myotis-swarm-evm --target wasm32-unknown-unknown --profile wasm
node --test wasm/js/test/*.test.mjs
```

`blst`'s C code needs clang. `E2S_WASM` and `E2S_EVM_WASM` name other module files for the tests.

## Where it comes from

Moved from eth2swarm (`crates/wasm`, `crates/evm`, `testdata/`) at commit
0a84f94bcf8cbfb2055166256575399d74cd0933. `tests/*-store.bin` and `tests/blocks1-mainnet*.bin`
are datasets that eth2swarm's own writers made (`tests/blocks1-gloas-store.bin` at commit
2afbb8d85ccd6d94556100e5c884f33a3b78b481), and `testdata/` its reader vectors: they cannot
be made again here. They show that this reader reads what the publisher writes; after a change
of the format, copy them again from eth2swarm. The others are made here:
`E2S_REGENERATE=1 cargo test -p myotis-swarm-wasm` writes `tests/lc1*-socs.bin`, and the same
with `-p myotis-swarm-evm` writes `../evm/tests/world.json`. `tests/lc1-gloas-socs.bin` and
`tests/blocks1-gloas-forged.bin` are made by the first command too: a made-up light client across
the Gloas fork, and a forged header record. `../evm/tests/ens-mainnet.json` was
recorded from a node (`../evm/src/ens_tests.rs`).
