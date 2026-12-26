// The fill reader (`decodeFill` and `fill()` in lc1.mjs, docs/lc1-postage.md, *Fill
// records*) in Node. Run after building the module:
//
//   cargo build -p myotis-swarm-wasm --target wasm32-unknown-unknown --profile wasm
//   node --test wasm/js/test/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { load } from '../e2s.mjs';
import { decodeFill, fill, KIND, Missing } from '../lc1.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_wasm.wasm`;
const e2s = await load(readFileSync(wasmPath));

// The bytes the Rust encoder writes for its test object (eth2swarm's crates/format/src/lc1/fill.rs, `GOLDEN`).
const GOLDEN = '0000000069391a700002636363636363636363636363636363636363636363636363636363636363636316100100000031e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e014100000000010';
const bytes = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));

test('a fill object decodes as the Rust encoder wrote it', () => {
  assert.deepEqual(decodeFill(bytes(GOLDEN)), {
    at: 1765350000,
    batches: [
      { id: '63'.repeat(32), depth: 22, bucketDepth: 16, immutable: true, utilization: 49, capacity: 64 },
      { id: 'e0'.repeat(32), depth: 20, bucketDepth: 16, immutable: false, utilization: 16, capacity: 16 },
    ],
  });
});

test('a fill object the format does not allow is refused', () => {
  const good = bytes(GOLDEN);
  const changed = (at, value) => {
    const b = good.slice();
    b[at] = value;
    return b;
  };
  assert.throws(() => decodeFill(good.slice(0, good.length - 1)));
  assert.throws(() => decodeFill(good.slice(0, 9)));
  assert.throws(() => decodeFill(changed(10 + 38, 65))); // 65 chunks in a bucket of 64
  assert.throws(() => decodeFill(changed(10 + 33, 22))); // bucket depth not below the depth
  assert.throws(() => decodeFill(changed(10 + 34, 2))); // immutable flag 2
  assert.throws(() => decodeFill(changed(9, 101))); // 101 batches
});

test('fill() takes the newest interval with a record, and steps back past misses only', async () => {
  const spec = e2s.chain(100);
  const now = spec.genesisTime + 10_000 * spec.slotsPerEpoch * spec.secondsPerSlot + 7;
  const h = Math.floor(10_000 / spec.postageInterval) * spec.postageInterval;
  const asked = [];
  const read = (have) => async (_e2s, _src, who, kind, key) => {
    assert.equal(kind, KIND.fill);
    assert.deepEqual(who, { chainId: 100, owner: 'o' });
    asked.push(key);
    if (have.includes(key)) return bytes(GOLDEN);
    throw new Missing(`fill:${key}`);
  };
  const r = await fill(e2s, null, { chainId: 100, owner: 'o', now }, read([h - spec.postageInterval]));
  assert.deepEqual(asked, [h, h - spec.postageInterval]);
  assert.equal(r.interval, h - spec.postageInterval);
  assert.equal(r.batches[0].utilization, 49);
  asked.length = 0;
  assert.equal(await fill(e2s, null, { chainId: 100, owner: 'o', now }, read([])), null);
  assert.equal(asked.length, 3);
  // A record that is there but does not decode is not stepped past.
  const broken = async () => bytes(GOLDEN.slice(0, -2));
  await assert.rejects(fill(e2s, null, { chainId: 100, owner: 'o', now }, broken));
});
