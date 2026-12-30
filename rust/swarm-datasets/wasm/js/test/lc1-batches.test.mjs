// The batch-list reader (`decodeBatches` and `batchList()` in lc1.mjs, docs/lc1-postage.md,
// *Batch lists*) in Node. Run after building the module:
//
//   cargo build -p myotis-swarm-wasm --target wasm32-unknown-unknown --profile wasm
//   node --test wasm/js/test/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { load } from '../e2s.mjs';
import { decodeBatches, batchList, KIND, Missing } from '../lc1.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_wasm.wasm`;
const e2s = await load(readFileSync(wasmPath));

// The bytes the Rust encoder writes for its test object (eth2swarm's crates/format/src/lc1/batches.rs, `GOLDEN`).
const GOLDEN = '0299999999999999999999999999999999999999999999999999999999999999990004686561643f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f010a6c633120476e6f736973';
const bytes = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));

test('a batch list decodes as the Rust encoder wrote it', () => {
  assert.deepEqual(decodeBatches(bytes(GOLDEN)), {
    batches: [
      { id: '99'.repeat(32), label: 'head', rolling: false },
      { id: '3f'.repeat(32), label: 'lc1 Gnosis', rolling: true },
    ],
  });
  assert.deepEqual(decodeBatches(Uint8Array.of(0)), { batches: [] });
});

test('a batch list the format does not allow is refused', () => {
  const good = bytes(GOLDEN);
  const changed = (at, value) => {
    const b = good.slice();
    b[at] = value;
    return b;
  };
  assert.throws(() => decodeBatches(good.slice(0, good.length - 1)));
  assert.throws(() => decodeBatches(Uint8Array.of(...good, 0)));
  assert.throws(() => decodeBatches(new Uint8Array()));
  assert.throws(() => decodeBatches(changed(1 + 32, 2))); // a flag bit that means nothing
  assert.throws(() => decodeBatches(changed(1 + 34, 0x2f))); // a '/' in the label
  assert.throws(() => decodeBatches(changed(0, 49))); // 49 batches
  // The same ID twice.
  const twice = good.slice();
  twice.set(good.subarray(1, 33), 1 + 38);
  assert.throws(() => decodeBatches(twice), /twice/);
});

test('batchList() takes the newest interval with a record, and steps back past misses only', async () => {
  const spec = e2s.chain(100);
  const now = spec.genesisTime + 10_000 * spec.slotsPerEpoch * spec.secondsPerSlot + 7;
  const h = Math.floor(10_000 / spec.postageInterval) * spec.postageInterval;
  const asked = [];
  const read = (have) => async (_e2s, _src, who, kind, key) => {
    assert.equal(kind, KIND.batches);
    assert.deepEqual(who, { chainId: 100, owner: 'o' });
    asked.push(key);
    if (have.includes(key)) return bytes(GOLDEN);
    throw new Missing(`batches:${key}`);
  };
  const r = await batchList(e2s, null, { chainId: 100, owner: 'o', now }, read([h - spec.postageInterval]));
  assert.deepEqual(asked, [h, h - spec.postageInterval]);
  assert.equal(r.interval, h - spec.postageInterval);
  assert.equal(r.batches[1].label, 'lc1 Gnosis');
  asked.length = 0;
  assert.equal(await batchList(e2s, null, { chainId: 100, owner: 'o', now }, read([])), null);
  assert.equal(asked.length, 3);
  // A record that does not decode is passed over for an older one; with none, its error is thrown.
  const brokenNewest = async (_e, _s, _w, _k, key) => (key === h ? bytes(GOLDEN.slice(0, -2)) : bytes(GOLDEN));
  assert.equal((await batchList(e2s, null, { chainId: 100, owner: 'o', now }, brokenNewest)).interval, h - spec.postageInterval);
  await assert.rejects(batchList(e2s, null, { chainId: 100, owner: 'o', now }, async () => bytes(GOLDEN.slice(0, -2))), /truncated/);
});

test('the batch-list kind has an identifier', () => {
  // The wasm module knows kind 46 (eth2swarm's crates/format/src/lc1/record.rs).
  assert.ok(e2s.lc1Identifier(100, KIND.batches, 45));
});
