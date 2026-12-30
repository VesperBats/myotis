// tx1.mjs in Node: the reader conformance vectors (testdata/tx1-reader-vectors.txt, written
// by eth2swarm's src/tx/vectors.rs) decoded by the module, and lookups on a made-up chain eth2swarm's
// Rust tests publish to blocks1 and tx1 (wasm/tests/tx1-store.bin,
// `the_node_fixture_is_current` in eth2swarm's src/tx/node_fixture.rs). Run after building the module, as
// lc1.test.mjs says.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { load, bytes, hex, VerifyError } from '../e2s.mjs';
import { Blocks1 } from '../blocks1.mjs';
import { Missing, Tx1, searchPages } from '../tx1.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_wasm.wasm`;
const e2s = await load(readFileSync(wasmPath));

const call = (inputs, f) => e2s._json(e2s._call(inputs, f));

// ---- the conformance vectors ----

function vectors() {
  const cases = [];
  let c = null;
  for (const line of readFileSync(`${repo}wasm/testdata/tx1-reader-vectors.txt`, 'utf8').split('\n')) {
    if (!line || line.startsWith('#')) continue;
    const [what, ...f] = line.split(' ');
    if (what === 'case') cases.push((c = { name: f[0], buckets: [], files: new Map(), txs: [], absent: [] }));
    else if (what === 'slice') c.slice = { level: +f[0], index: +f[1], firstUnit: +f[2], payload: bytes(f[3]) };
    else if (what === 'bucket') c.buckets[+f[0]] = bytes(f[1]);
    else if (what === 'file') c.files.set('0x' + f[0], bytes(f[1]));
    else if (what === 'tx') c.txs.push({ hash: bytes(f[0], 32), form: f[1], want: f[2] ? f[2].split(',') : [] });
    else if (what === 'absent') c.absent.push(bytes(f[0], 32));
    else throw new Error(`unknown line ${what}`);
  }
  return cases;
}

/** What the module reads for `t` in a vector's slice, with how the bucket is stored. */
async function lookup(c, t) {
  const { level, index, firstUnit, payload } = c.slice;
  const s = call([t, payload], (h, _, p, n) => e2s.x.tx1_slice(level, index, BigInt(firstUnit), h, p, n));
  const hit = call([payload, t, c.buckets[s.bucket]], (sp, sn, h, _, p, n) => e2s.x.tx1_candidates(sp, sn, h, p, n));
  if (hit.candidates) return { form: 'inline', found: hit.candidates };
  const file = c.files.get(hit.pagesRef);
  assert.equal(hex(e2s.fileReference(file)), hit.pagesRef);
  const pages = [];
  for (let i = 0; i < file.length; i += 4096) pages.push(file.slice(i, i + 4096));
  assert.equal(pages.length, hit.pages);
  const read = new Set();
  const found = await searchPages(e2s, payload, t, hit.pages, async (i) => {
    read.add(i);
    return pages[i];
  });
  // A binary search, then the pages the hash runs over.
  assert.ok(read.size <= Math.ceil(Math.log2(hit.pages + 1)) + 2, `${read.size} of ${hit.pages} pages read`);
  return { form: 'paged', found };
}

const sorted = (list) => list.map(({ block, position }) => `${block}.${position}`).sort();

test('the tx1 reader vectors', async () => {
  const cases = vectors();
  assert.equal(cases.length, 9);
  let lookups = 0;
  for (const c of cases) {
    for (const tx of c.txs) {
      const { form, found } = await lookup(c, tx.hash);
      assert.equal(form, tx.form, `${c.name}: ${hex(tx.hash)}`);
      assert.deepEqual(sorted(found), [...tx.want].sort(), `${c.name}: ${hex(tx.hash)}`);
      lookups++;
    }
    for (const t of c.absent) assert.deepEqual((await lookup(c, t)).found, [], `${c.name}: absent`);
  }
  assert.ok(lookups > 1000, `${lookups} lookups`);
});

test('a vector slice read for another slice or index start is refused', () => {
  const c = vectors().find((x) => x.name === 'late-start');
  const t = new Uint8Array(32);
  const { level, index, payload } = c.slice;
  const slice = (l, i, s) => () => call([t, payload], (h, _, p, n) => e2s.x.tx1_slice(l, i, BigInt(s), h, p, n));
  assert.doesNotThrow(slice(level, index, 5));
  assert.throws(slice(level, index + 1, 5), VerifyError);
  assert.throws(slice(level, index, 4), VerifyError);
});

// ---- the store: blocks1 and tx1 over one made-up chain ----

const fixture = new Uint8Array(readFileSync(`${repo}wasm/tests/tx1-store.bin`));
const view = new DataView(fixture.buffer, fixture.byteOffset);
const chunks = new Map();
let at = 4;
for (let k = view.getUint32(0, true); k > 0; k--) {
  const len = view.getUint32(at + 32, true);
  chunks.set(hex(fixture.slice(at, at + 32)), fixture.slice(at + 36, at + 36 + len));
  at += 36 + len;
}
const meta = JSON.parse(new TextDecoder().decode(fixture.slice(at + 4, at + 4 + view.getUint32(at, true))));
const hashOf = (n) => meta.hashes[n - meta.first];

/** A file's bytes, joined from its chunk tree (`GET /bytes`). */
function join(address) {
  const wire = chunks.get(hex(address));
  if (!wire) return null;
  const span = Number(new DataView(wire.buffer, wire.byteOffset, 8).getBigUint64(0, true));
  const payload = wire.slice(8);
  if (span <= 4096) return payload;
  const out = new Uint8Array(span);
  let o = 0;
  for (let i = 0; i < payload.length; i += 32) {
    const part = join(payload.slice(i, i + 32));
    if (!part) return null;
    out.set(part, o);
    o += part.length;
  }
  return out;
}

/** `src` over the store, without the chunks at `drop`, the chunks and files at `tamper` changed. */
function source({ drop = [], tamper = [], seen } = {}) {
  return {
    async chunk(address) {
      const a = hex(address);
      seen?.add(a);
      if (drop.includes(a)) return null;
      const c = chunks.get(a);
      if (!c || !tamper.includes(a)) return c ?? null;
      const t = c.slice();
      t[t.length - 1] ^= 1;
      return t;
    },
    async bytes(reference, length) {
      const f = join(reference);
      if (!f) return null;
      assert.equal(length, f.length, `the length asked for ${hex(reference)}`);
      if (tamper.includes(hex(reference))) f[f.length - 1] ^= 1;
      return f;
    },
  };
}

const tx1Address = (kind, { n = 0, level = 0, index = 0, bucket = 0 } = {}) => {
  const id = e2s._call([], () => e2s.x.tx1_identifier(1n, kind, BigInt(n), level, index, bucket));
  return hex(e2s.socAddress(id, meta.tx1Owner));
};

const readers = (opts) => {
  const src = source(opts);
  return {
    tx1: new Tx1(e2s, src, { chainId: 1, owner: meta.tx1Owner }),
    blocks: new Blocks1(e2s, src, { chainId: 1, owner: meta.blocks1Owner }),
  };
};

test('the origin and the newest head', async () => {
  const { tx1 } = readers();
  assert.deepEqual(await tx1.origin(), { firstUnit: 375_000, firstBlock: 24_000_000, n0: 375_001 });
  const head = await tx1.head(meta.last);
  assert.equal(head.n, 2);
  assert.equal(head.units, 375_003);
  assert.equal(head.lastBlock, 24_000_191);
  assert.equal(head.lastBlockHash, hashOf(24_000_191));
  assert.equal(head.settled, null);
  assert.deepEqual(head.pending, []);
  assert.deepEqual(head.slices, [
    [0, 375_002],
    [1, 187_500],
  ]);
  // An aim past the newest head settles on it; one below the last head found searches again.
  const past = await tx1.head(meta.last + 640);
  assert.equal(past.n, 2);
  assert.notEqual(past.settled, null);
  assert.equal((await tx1.head(24_000_127)).n, 1);
  assert.equal((await tx1.head(24_000_126)).n, 0);
});

test('a head not published yet: the search settles below it', async () => {
  const { tx1 } = readers({ drop: [tx1Address(1, { n: 2 })] });
  const head = await tx1.head(meta.last);
  assert.equal(head.n, 1);
  assert.equal(head.lastBlock, 24_000_127);
  assert.match(head.settled, /not there/);
});

test('nothing published: Missing', async () => {
  const { tx1 } = readers({ drop: [tx1Address(0)] });
  await assert.rejects(tx1.head(meta.last), Missing);
});

test('every transaction found and verified with blocks1', async () => {
  const { tx1, blocks } = readers();
  const head = await tx1.head(meta.last);
  const trusted = await blocks._fromFinalized(meta.last, hashOf(meta.last));
  assert.ok(meta.transactions.length >= 9);
  for (const want of meta.transactions) {
    const found = await tx1.find(want.hash, head, blocks, trusted);
    assert.ok(found?.tx, `${want.hash}: ${found === null ? "null" : Object.keys(found)}`);
    assert.equal(found.tx.hash, want.hash);
    assert.equal(found.header.number, want.block);
    assert.equal(found.header.hash, hashOf(want.block));
    assert.equal(found.position, want.position);
  }
  trusted.drop();
});

test('a candidate whose block holds another transaction, or none, there is dropped', async () => {
  const { tx1, blocks } = readers();
  const head = await tx1.head(meta.last);
  const { twice } = meta;
  const c = await tx1.candidates(twice.hash, head);
  assert.deepEqual(
    c.map((x) => x.block),
    [...twice.dropped, twice.block],
  );
  const trusted = await blocks._fromFinalized(meta.last, hashOf(meta.last));
  // The newest candidate's block holds a transaction at that position: another one.
  const other = await blocks.body(await blocks.header(twice.dropped[0], trusted));
  assert.notEqual(other.transactions[0].hash, twice.hash);
  const found = await tx1.find(twice.hash, head, blocks, trusted);
  assert.deepEqual([found.header.number, found.position], [twice.block, twice.position]);
  assert.equal(found.tx.hash, twice.hash);
  trusted.drop();
});

test('a candidate whose block cannot be checked is passed over, and listed with its error', async () => {
  const { twice } = meta;
  const bodyRef = async (n) => {
    const { blocks } = readers();
    const trusted = await blocks._fromFinalized(meta.last, hashOf(meta.last));
    const ref = (await blocks.header(n, trusted)).bodyRef;
    trusted.drop();
    return ref;
  };
  const [newer, real] = [await bodyRef(twice.dropped[0]), await bodyRef(twice.block)];
  for (const [drop, ok] of [
    [[newer], true],
    [[real], false],
  ]) {
    const { tx1, blocks } = readers({ drop });
    const head = await tx1.head(meta.last);
    const trusted = await blocks._fromFinalized(meta.last, hashOf(meta.last));
    const found = tx1.find(twice.hash, head, blocks, trusted);
    if (ok) assert.equal((await found).header.number, twice.block);
    else {
      const { unverified, outside, unreadable } = await found;
      assert.deepEqual([unverified, outside], [[], []]);
      assert.deepEqual(
        unreadable.map((u) => [u.block, u.position, u.error instanceof Missing]),
        [[twice.block, twice.position, true]],
      );
    }
    trusted.drop();
  }
  // A forged body of a wrong candidate: passed over, the real one found.
  {
    const { tx1, blocks } = readers({ tamper: [newer] });
    const trusted = await blocks._fromFinalized(meta.last, hashOf(meta.last));
    const head = await tx1.head(meta.last);
    const found = await tx1.find(twice.hash, head, blocks, trusted);
    assert.equal(found.header.number, twice.block);
    // That block's own transaction: its forged body is listed, not thrown.
    const own = meta.transactions.find((t) => t.block === twice.dropped[0] && t.position === 0);
    const { unreadable } = await tx1.find(own.hash, head, blocks, trusted);
    assert.deepEqual(
      unreadable.map((u) => [u.block, u.error instanceof VerifyError]),
      [[twice.dropped[0], true]],
    );
    trusted.drop();
  }
  const { tx1, blocks } = readers();
  await assert.rejects(tx1.find(twice.hash, await tx1.head(meta.last), blocks, null), TypeError);
});

test('a block below the first head: the origin, settled', async () => {
  const { tx1 } = readers();
  const head = await tx1.head(24_000_010);
  assert.equal(head.n, 0);
  assert.match(head.settled, /reaches block 24000063/);
});

test('candidates above the trusted block are unverified, below blocks1 outside', async () => {
  const { tx1, blocks } = readers();
  const head = await tx1.head(meta.last);
  const late = meta.transactions.at(-1);
  const trusted = await blocks._fromFinalized(24_000_120, hashOf(24_000_120));
  assert.deepEqual(await tx1.find(late.hash, head, blocks, trusted), {
    unverified: [{ block: late.block, position: late.position }],
    outside: [],
    unreadable: [],
  });
  const { outside } = meta;
  assert.deepEqual(await tx1.find(outside.hash, head, blocks, trusted), {
    unverified: [],
    outside: [{ block: outside.block, position: outside.position }],
    unreadable: [],
  });
  assert.equal(await tx1.find(meta.absent, head, blocks, trusted), null);
  trusted.drop();
});

test('a paged bucket is searched leaf by leaf, never read whole', async () => {
  const seen = new Set();
  const src = source({ seen });
  src.bytes = async () => assert.fail('a pages file read whole');
  const tx1 = new Tx1(e2s, src, { chainId: 1, owner: meta.tx1Owner });
  const head = await tx1.head(meta.last);
  seen.clear();
  const { outside } = meta;
  assert.deepEqual(await tx1.candidates(outside.hash, head), [{ block: outside.block, position: outside.position }]);
  // Per slice its descriptor and its bucket; for the paged one, the pages file's root chunk
  // and the leaves of a binary search, plus the pages the hash's records run over: fewer than
  // a walk over the pages.
  assert.deepEqual(Object.keys(meta.pages), ['0:375000', '1:187500'], 'the paged slices');
  // One bucket per slice (the fixture forces it), so bucket 0 is the one read.
  assert.equal(meta.bucketsPerSlice, 1);
  assert.ok(head.slices.some(([l, i]) => l === 1 && i === 187_500));
  const pages = meta.pages['1:187500'];
  assert.ok(pages >= 12, `${pages} pages`);
  const socs = head.slices.flatMap(([level, index]) => [
    tx1Address(2, { level, index }),
    tx1Address(3, { level, index, bucket: 0 }),
  ]);
  // Every chunk read but the SOCs is the pages file's: its root, then leaves.
  const leaves = [...seen].filter((a) => !socs.includes(a)).length - 1;
  assert.ok(leaves >= 1, 'a pages file read');
  assert.ok(leaves <= Math.ceil(Math.log2(pages)) + 2, `${leaves} of ${pages} pages read`);
});

test('a forged bucket or slice record is refused', async () => {
  const late = meta.transactions.at(-1);
  for (const tamper of [
    tx1Address(2, { level: 0, index: 375_002 }),
    tx1Address(3, { level: 0, index: 375_002, bucket: 0 }),
    tx1Address(1, { n: 2 }),
  ]) {
    const { tx1 } = readers({ tamper: [tamper] });
    await assert.rejects(
      (async () => tx1.candidates(late.hash, await tx1.head(meta.last)))(),
      VerifyError,
      tamper,
    );
  }
});
