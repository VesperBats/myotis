// catalog.mjs in Node: the feeds eth2swarm's Rust tests write
// (wasm/tests/catalog-store.bin, eth2swarm's src/catalog/node_fixture.rs), and which entry is taken
// for what. Run after building the module, as lc1.test.mjs says.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { load, bytes, hex, VerifyError } from '../e2s.mjs';
import * as C from '../catalog.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_wasm.wasm`;
const e2s = await load(readFileSync(wasmPath));

const fixture = new Uint8Array(readFileSync(`${repo}wasm/tests/catalog-store.bin`));
const view = new DataView(fixture.buffer, fixture.byteOffset);
const chunks = new Map();
let at = 4;
for (let k = view.getUint32(0, true); k > 0; k--) {
  const len = view.getUint32(at + 32, true);
  chunks.set(hex(fixture.slice(at, at + 32)), fixture.slice(at + 36, at + 36 + len));
  at += 36 + len;
}
const meta = JSON.parse(new TextDecoder().decode(fixture.slice(at + 4, at + 4 + view.getUint32(at, true))));

const topic = e2s.keccak256(new TextEncoder().encode(C.TOPIC));
const updateAddress = (owner, i) => hex(e2s.socAddress(e2s._call([topic], (t) => e2s.x.feed_identifier(t, BigInt(i))), owner));

function join(address) {
  const wire = chunks.get(hex(address));
  if (!wire) return null;
  const span = Number(new DataView(wire.buffer, wire.byteOffset, 8).getBigUint64(0, true));
  const payload = wire.slice(8);
  if (span <= 4096) return payload;
  const parts = [];
  for (let i = 0; i < payload.length; i += 32) parts.push(...join(payload.slice(i, i + 32)));
  return new Uint8Array(parts);
}

/** The store as a node: `drop` addresses it does not have, a changed last byte in `tamper`. */
function source({ drop = [], tamper = [], reads = [] } = {}) {
  const get = (a, v) => {
    reads.push(a);
    if (!v || drop.includes(a)) return null;
    const out = v.slice();
    if (tamper.includes(a)) out[out.length - 1] ^= 1;
    return out;
  };
  return {
    chunk: async (a) => get(hex(a), chunks.get(hex(a))),
    bytes: async (r, length) => {
      const f = get(hex(r), join(r));
      if (f) assert.equal(f.length, length);
      return f;
    },
  };
}

function memory() {
  const m = new Map();
  return { m, get: async (k) => m.get(k), put: async (k, v) => void m.set(k, structuredClone(v)) };
}

const upTo = (n) => Array.from({ length: 7 - n }, (_, i) => updateAddress(meta.main, n + i));

test('the newest update of a feed is found and read', async () => {
  for (let n = 1; n <= 7; n++) {
    const r = await C.readCatalog(e2s, source({ drop: upTo(n) }), { owner: meta.main });
    assert.equal(r.index, n - 1);
    assert.equal(r.catalog.datasets.length, n);
  }
  const r = await C.readCatalog(e2s, source(), { owner: meta.main, from: 5 });
  assert.equal(r.index, 6);
  assert.equal(new TextDecoder().decode(r.file), meta.file);
  assert.equal(r.catalog.updated, meta.updated);
  assert.deepEqual(r.catalog.skipped, []);
  const e = r.catalog.datasets[1];
  assert.deepEqual([e.dataset, e.first, e.last, e.status, e.unknownKinds, e.batches.length], ['blocks1', 100, 199, 'ended', [], 8]);
  assert.match(e.paidUntil, /^2027-\d\d-\d\d$/);
  // Not there from the kept index on: nothing said, never an older one.
  assert.equal(await C.readCatalog(e2s, source({ drop: upTo(6) }), { owner: meta.main, from: 6 }), null);
  assert.equal(await C.readCatalog(e2s, source(), { owner: '0x' + '11'.repeat(20) }), null);
});

test('a chunk that is not what it was asked for is refused', async () => {
  const reads = [];
  await C.readCatalog(e2s, source({ reads }), { owner: meta.main, from: 6 });
  // The update, the manifest nodes, the file's root chunk and the file.
  const used = [...new Set(reads)].filter((a) => chunks.has(a));
  assert.ok(used.length >= 4, `${used.length} chunks`);
  for (const a of used) {
    await assert.rejects(C.readCatalog(e2s, source({ tamper: [a] }), { owner: meta.main, from: 6 }), VerifyError, a);
  }
});

test('the kept catalog stands in for one that cannot be read', async () => {
  const store = memory();
  const owner = meta.main;
  assert.equal(await C.keptCatalog(e2s, store, { owner }), null);
  const none = await C.currentCatalog(e2s, source({ drop: upTo(0) }), store, { owner, now: 1 });
  assert.equal(none.catalog, null);
  assert.equal(none.error.name, 'Missing');
  const five = await C.currentCatalog(e2s, source({ drop: upTo(6) }), store, { owner, now: 2 });
  assert.deepEqual([five.index, five.at, five.error, five.owner], [5, 2, null, owner]);
  // Update 6 is there, its file is not: what was kept, and why.
  const reads = [];
  await C.readCatalog(e2s, source({ reads }), { owner, from: 6 });
  const file = reads.filter((a) => chunks.has(a)).at(-1);
  const r = await C.currentCatalog(e2s, source({ drop: [file] }), store, { owner, now: 3 });
  assert.deepEqual([r.index, r.at, r.error.name], [5, 2, 'Missing']);
  // A node that has none of it.
  const gone = await C.currentCatalog(e2s, source({ drop: upTo(0) }), store, { owner, now: 4 });
  assert.deepEqual([gone.index, gone.at], [5, 2]);
  const six = await C.currentCatalog(e2s, source(), store, { owner, now: 5 });
  assert.deepEqual([six.index, six.at], [6, 5]);
  // Read again without a newer one: the update and the next index only.
  const again = [];
  await C.currentCatalog(e2s, source({ reads: again }), store, { owner, now: 6 });
  assert.equal(again.length, 2);
  const kept = await C.keptCatalog(e2s, store, { owner });
  assert.deepEqual([kept.index, kept.at, kept.catalog.datasets.length], [6, 6, 7]);
  // Another tab keeps update 6 while this one reads 5 from a node behind.
  const two = memory();
  const behind = source({ drop: upTo(6) });
  const racing = { ...behind, chunk: async (a) => {
    if (!two.m.size) await C.currentCatalog(e2s, source(), two, { owner, now: 7 });
    return behind.chunk(a);
  } };
  assert.equal((await C.currentCatalog(e2s, racing, two, { owner, now: 8 })).index, 6);
  assert.equal((await C.keptCatalog(e2s, two, { owner })).index, 6);
  // A file this version does not read is as none.
  for (const v of store.m.values()) v.file = new TextEncoder().encode('{"schema": 2}');
  assert.equal(await C.keptCatalog(e2s, store, { owner }), null);
});

test('movedTo is followed one step', async () => {
  const store = memory();
  const r = await C.currentCatalog(e2s, source(), store, { owner: meta.moved, now: 1 });
  assert.deepEqual([r.owner, r.index], [meta.main, 6]);
  assert.equal((await C.keptCatalog(e2s, store, { owner: meta.moved })).owner, meta.main);
  const two = await C.currentCatalog(e2s, source(), store, { owner: meta.loop, now: 1 });
  assert.deepEqual([two.owner, two.index], [meta.moved, 0]);
  // The new feed is not there: the old one goes on.
  const old = await C.currentCatalog(e2s, source({ drop: upTo(0) }), memory(), { owner: meta.moved, now: 1 });
  assert.deepEqual([old.owner, old.error.name], [meta.moved, 'Missing']);
  assert.equal(old.catalog.datasets.length, 1);
});

test('which entry is taken for what', () => {
  const o = (n) => '0x' + String(n).repeat(40);
  const base = { chain: 1, status: 'live', rolling: true };
  const blocks = (n, first, last, status) => ({ ...base, dataset: 'blocks1', owner: o(n), first, last, status, kinds: [11] });
  const state = (n, b, last, status) => ({ ...base, dataset: 'state1', owner: o(n), base: b, last, status, versions: { accounts: true, storage: false }, kinds: [21] });
  const file = {
    schema: 1, updated: '2026-12-25T00:00:00Z', movedTo: null, datasets: [
      blocks(1, 0, 500, 'retiring'), blocks(2, 100, 199, 'ended'), blocks(3, 200, null, 'live'),
      { ...blocks(4, 0, null, 'live'), chain: 100 },
      { ...blocks(5, 0, null, 'live'), kinds: [11, 99] },
      state(1, 1000, null, 'live'), state(2, 2000, null, 'live'), state(3, 3000, 3500, 'ended'),
      { ...base, dataset: 'lc1', owner: o(1), firstPeriod: 1900, kinds: [16] },
      { ...base, dataset: 'lc1', owner: o(2), firstPeriod: 1000, kinds: [16] },
      { ...base, dataset: 'head', owner: o(1), status: 'retiring', kinds: [18] },
      { ...base, dataset: 'head', owner: o(2), kinds: [18] },
      { ...base, dataset: 'blocks2', owner: 7 },
    ],
  };
  const c = e2s._json(e2s._call([new TextEncoder().encode(JSON.stringify(file))], (p, n) => e2s.x.catalog_parse(p, n)));
  assert.deepEqual(c.skipped, ['blocks2 (live)']);
  assert.deepEqual(C.needsNewer(c, 1), ['blocks1']);
  assert.deepEqual(C.entriesOf(c, 1, 'blocks1').map((e) => e.owner), [o(3), o(2), o(1)]);
  const owner = (e) => e?.owner ?? null;
  assert.deepEqual([50, 150, 300, 5000].map((n) => owner(C.blockEntry(c, 1, n))), [o(1), o(2), o(3), o(3)]);
  assert.equal(owner(C.blockEntry(c, 5, 1)), null);
  assert.deepEqual([999, 1500, 2500, 3200, 3600].map((n) => owner(C.stateEntry(c, 1, n))), [null, o(1), o(2), o(3), o(2)]);
  assert.equal(owner(C.newestStateEntry(c, 1)), o(2));
  assert.deepEqual([999, 1500, 1900].map((p) => owner(C.lc1Entry(c, 1, p))), [null, o(2), o(1)]);
  assert.equal(owner(C.headEntry(c, 1)), o(2));
});

test('an owner given as bytes, or in another case, keeps and follows as its hex does', async () => {
  for (const form of [(o) => bytes(o, 20), (o) => '0x' + o.slice(2).toUpperCase(), (o) => o.slice(2)]) {
    const store = memory();
    const r = await C.currentCatalog(e2s, source(), store, { owner: form(meta.moved), now: 1 });
    assert.deepEqual([r.owner, r.index, r.error], [meta.main, 6, null]);
    assert.equal((await C.keptCatalog(e2s, store, { owner: meta.moved })).owner, meta.main);
    // Kept: an older update is not taken for the newest.
    const old = await C.currentCatalog(e2s, source({ drop: upTo(6) }), store, { owner: form(meta.main), now: 2 });
    assert.equal(old.index, 6);
  }
});
