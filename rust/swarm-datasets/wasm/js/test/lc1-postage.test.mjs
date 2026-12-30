// The postage reader (`postage()` in lc1.mjs, docs/lc1-postage.md) in Node, on Gnosis
// Chain's objects (testdata/lc1/gnosis, captured 2026-12-09 from the owner's nodes)
// published as SOCs by a test key (wasm/tests/lc1-gnosis-socs.bin, which the Rust
// test `the_gnosis_node_fixture_is_current` keeps in step). Run after building the module:
//
//   cargo build -p myotis-swarm-wasm --target wasm32-unknown-unknown --profile wasm
//   node --test wasm/js/test/*.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { load, hex } from '../e2s.mjs';
import { sync, postage, KIND } from '../lc1.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_wasm.wasm`;
const e2s = await load(readFileSync(wasmPath));
const gnosis = (name) => new Uint8Array(readFileSync(`${repo}reader/testdata/lc1/gnosis/${name}`));

// The SOCs: `address ‖ length (u32 LE) ‖ wire` each, the owner, then the postage object's
// length (u32 LE) and the object.
const fixture = new Uint8Array(readFileSync(`${repo}wasm/tests/lc1-gnosis-socs.bin`));
const view = new DataView(fixture.buffer, fixture.byteOffset, fixture.byteLength);
const chunks = new Map();
let at = 0;
for (let i = 0; i < 3; i++) {
  const len = view.getUint32(at + 32, true);
  chunks.set(hex(fixture.slice(at, at + 32)), fixture.slice(at + 36, at + 36 + len));
  at += 36 + len;
}
const owner = fixture.slice(at, at + 20);
const object = fixture.slice(at + 24, at + 24 + view.getUint32(at + 20, true));
const files = new Map([gnosis('bootstrap.ssz'), object].map((f) => [hex(e2s.fileReference(f)), f]));

const proof = JSON.parse(new TextDecoder().decode(gnosis('proof.json')));
const batches = proof.batches;
const attested = Number(JSON.parse(new TextDecoder().decode(gnosis('finality.json'))).data.attested_header.beacon.slot);
const root = new TextDecoder().decode(gnosis('bootstrap.root')).trim();

const spec = e2s.chain(100);
const EPOCH = 16;
const period = Math.floor(attested / (EPOCH * 512));
const epoch = Math.floor(attested / EPOCH);
const key = Math.floor(epoch / spec.postageInterval) * spec.postageInterval;
const address = (kind, k) => hex(e2s.socAddress(e2s.lc1Identifier(100, kind, k), owner));
// One epoch after the finality record's: the reader looks at `finality:<E − 1>` first.
const now = spec.genesisTime + ((epoch + 1) * EPOCH + 2) * spec.secondsPerSlot;
const anchor = { period, root };

function source({ drop = [], tamper = [] } = {}) {
  return {
    async chunk(a) {
      const x = hex(a);
      if (drop.includes(x)) return null;
      return chunks.get(x) ?? null;
    },
    async bytes(reference, length) {
      const f = files.get(hex(reference));
      if (!f) return null;
      if (!tamper.includes(hex(reference))) return f.slice(0, length);
      const t = f.slice(0, length);
      t[t.length - 1] ^= 1;
      return t;
    },
  };
}

const synced = async (src, saved = null) => sync(e2s, src, { chainId: 100, owner, anchor, saved, now });

test('the fixture: three records of chain 100, the postage one under its interval', () => {
  assert.equal(chunks.size, 3);
  assert.equal(spec.postageInterval, 45);
  assert.ok(chunks.has(address(KIND.postage, key)));
});

test('the newest postage record verifies, and gives every batch it proves', async () => {
  const src = source();
  const s = await synced(src);
  assert.equal(s.behind, false);
  const r = await postage(e2s, src, s, { chainId: 100, owner, now, batches });
  s.client.drop();
  assert.equal(r.interval, key);
  assert.equal(r.blockNumber, proof.block);
  assert.equal(r.batches.length, batches.length);
  assert.deepEqual(r.unproven, []);
  assert.ok(BigInt(r.lastPrice) > 0n);
});

test('a later sync in the same period, from the walked state, still verifies it', async () => {
  const src = source();
  const first = await synced(src);
  const again = await synced(src, first.walked);
  first.client.drop();
  assert.equal(again.from, 'saved');
  const r = await postage(e2s, src, again, { chainId: 100, owner, now: now + 600, batches });
  again.client.drop();
  assert.equal(r.interval, key);
});

test('a later interval with no record is stepped back over; past the lookback, none', async () => {
  const src = source();
  const s = await synced(src);
  const later = now + 2 * spec.postageInterval * EPOCH * spec.secondsPerSlot;
  assert.equal((await postage(e2s, src, s, { chainId: 100, owner, now: later, batches })).interval, key);
  const tooLate = now + 4 * spec.postageInterval * EPOCH * spec.secondsPerSlot;
  assert.equal(await postage(e2s, src, s, { chainId: 100, owner, now: tooLate, batches }), null);
  s.client.drop();
});

test('a changed file is thrown; a missing record leaves null', async () => {
  const s = await synced(source());
  const src = source({ tamper: [hex(e2s.fileReference(object))] });
  // A changed file is not the one the record names: the node's error, thrown.
  await assert.rejects(postage(e2s, src, s, { chainId: 100, owner, now, batches }));
  // Missing altogether: null, the publisher is behind.
  const none = source({ drop: [address(KIND.postage, key)] });
  assert.equal(await postage(e2s, none, s, { chainId: 100, owner, now, batches }), null);
  s.client.drop();
});

test('a batch the record does not prove is thrown, not stepped back over', async () => {
  const src = source();
  const s = await synced(src);
  const other = `0x${'07'.repeat(32)}`;
  await assert.rejects(postage(e2s, src, s, { chainId: 100, owner, now, batches: [...batches, other] }), /do not prove batch/);
  s.client.drop();
});

test('not strict (a batch list), a record that does not prove a batch is passed over; with none older, thrown', async () => {
  const src = source();
  const s = await synced(src);
  const other = `0x${'07'.repeat(32)}`;
  await assert.rejects(postage(e2s, src, s, { chainId: 100, owner, now, batches: [...batches, other], strict: false }), /prove/);
  // The batches it does prove: read as when strict.
  assert.ok(await postage(e2s, src, s, { chainId: 100, owner, now, batches, strict: false }));
  s.client.drop();
});

test('the interval the release names is used: another one finds no record', async () => {
  const src = source();
  const s = await synced(src);
  const r = await postage(e2s, src, s, { chainId: 100, owner, now, batches, interval: 7 });
  // Keys of 7 epochs: the record's key is one of them only by chance.
  if (key % 7 !== 0) assert.equal(r, null);
  await assert.rejects(postage(e2s, src, s, { chainId: 100, owner, now, batches, interval: 0 }), /not a postage interval: 0/);
  s.client.drop();
});

test('with `fast`, the epochs before the clock come first, newest first, then the intervals', async () => {
  const base = source();
  const s = await synced(base);
  const asked = [];
  const src = { ...base, async chunk(a) { asked.push(hex(a)); return base.chunk(a); } };
  const t = Math.floor((now - spec.genesisTime) / spec.secondsPerSlot / EPOCH);
  // Two epochs: none has a record (the fixture's is under its interval's key), so the
  // interval's record is found after them.
  const r = await postage(e2s, src, s, { chainId: 100, owner, now, batches, fast: 2 });
  assert.equal(r.interval, key);
  assert.deepEqual(asked.slice(0, 3), [address(KIND.postage, t - 1), address(KIND.postage, t - 2), address(KIND.postage, key)]);
  // Far enough back, the fast epochs reach the record's own key, before any interval's.
  asked.length = 0;
  const reach = t - key;
  assert.ok(reach <= 64, `the fixture's record is ${reach} epochs back`);
  assert.equal((await postage(e2s, src, s, { chainId: 100, owner, now, batches, fast: reach })).interval, key);
  assert.equal(asked.length, reach);
  for (const bad of [-1, 65, 1.5]) {
    await assert.rejects(postage(e2s, src, s, { chainId: 100, owner, now, batches, fast: bad }), /look back/);
  }
  s.client.drop();
});
