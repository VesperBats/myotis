// addr1.mjs in Node: the reader conformance vectors (testdata/addr1-reader-vectors.txt,
// written by eth2swarm's src/addr/vectors.rs) decoded by the module, and lookups on an index of made-up
// appearances eth2swarm's Rust tests publish (wasm/tests/addr1-store.bin,
// `the_node_fixture_is_current` in eth2swarm's src/addr/node_fixture.rs). Run after building the module,
// as lc1.test.mjs says.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { load, bytes, hex, VerifyError } from '../e2s.mjs';
import { Addr1, Missing, ROLES, merge } from '../addr1.mjs';
import { RUN_MAX, searchSorted } from '../sliced.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_wasm.wasm`;
const e2s = await load(readFileSync(wasmPath));

const call = (inputs, f) => e2s._json(e2s._call(inputs, f));

// ---- the conformance vectors ----

function vectors() {
  const cases = [];
  let c = null;
  for (const line of readFileSync(`${repo}wasm/testdata/addr1-reader-vectors.txt`, 'utf8').split('\n')) {
    if (!line || line.startsWith('#')) continue;
    const [what, ...f] = line.split(' ');
    if (what === 'case') cases.push((c = { name: f[0], buckets: [], files: new Map(), addresses: [], absent: [] }));
    else if (what === 'slice') c.slice = { level: +f[0], index: +f[1], firstUnit: +f[2], payload: bytes(f[3]) };
    else if (what === 'bucket') c.buckets[+f[0]] = bytes(f[1]);
    else if (what === 'file') c.files.set('0x' + f[0], bytes(f[1]));
    else if (what === 'address') {
      c.addresses.push({ address: bytes(f[0], 20), record: f[1], bucket: f[2], count: +f[3], want: f[4].split(',') });
    } else if (what === 'absent') c.absent.push(bytes(f[0], 20));
    else throw new Error(`unknown line ${what}`);
  }
  return cases;
}

const pagesOf = (file) => {
  const pages = [];
  for (let i = 0; i < file.length; i += 4096) pages.push(file.slice(i, i + 4096));
  return pages;
};

/** What the module reads for address `a` in a vector's slice, with the forms it met. */
async function lookup(c, a) {
  const { level, index, firstUnit, payload } = c.slice;
  const s = call([a, payload], (x, _, p, n) => e2s.x.addr1_slice(level, index, BigInt(firstUnit), x, p, n));
  const hit = call([payload, a, c.buckets[s.bucket]], (sp, sn, x, _, p, n) => e2s.x.addr1_records(sp, sn, x, p, n));
  let records = hit.records;
  const bucket = records ? 'inline' : 'paged';
  if (!records) {
    const file = c.files.get(hit.pagesRef);
    assert.equal(hex(e2s.fileReference(file)), hit.pagesRef);
    const pages = pagesOf(file);
    assert.equal(pages.length, hit.pages);
    records = await searchSorted(hit.pages, async (i) => {
      const { first, records: found } = call([payload, a, pages[i]], (sp, sn, x, _, p, n) => e2s.x.addr1_page(sp, sn, x, p, n));
      return { first, found };
    });
  }
  const entries = [];
  const forms = [];
  for (const r of records) {
    if (r.entries) {
      forms.push('inline');
      entries.push(...r.entries);
      continue;
    }
    forms.push('spilled');
    const file = c.files.get(r.spill.ref);
    assert.equal(hex(e2s.fileReference(file)), r.spill.ref);
    const pages = pagesOf(file);
    const spilled = pages.flatMap((p, i) => {
      const last = i === pages.length - 1 ? 1 : 0;
      return call([payload, p], (sp, sn, q, n) => e2s.x.addr1_spill_page(sp, sn, last, q, n));
    });
    assert.equal(spilled.length, r.spill.count);
    entries.push(...spilled);
  }
  return { bucket, forms, entries };
}

test('the addr1 reader vectors', async () => {
  const cases = vectors();
  assert.equal(cases.length, 9);
  let lookups = 0;
  for (const c of cases) {
    for (const x of c.addresses) {
      const { bucket, forms, entries } = await lookup(c, x.address);
      const name = `${c.name}: ${hex(x.address)}`;
      assert.equal(bucket, x.bucket, name);
      assert.deepEqual(forms, [x.record], name);
      assert.equal(entries.length, x.count, name);
      assert.deepEqual(
        entries.map((e) => `${e.block}.${e.slot}.${e.roles}`),
        x.want,
        name,
      );
      lookups++;
    }
    for (const a of c.absent) assert.deepEqual((await lookup(c, a)).entries, [], `${c.name}: absent`);
  }
  assert.ok(lookups >= 50, `${lookups} lookups`);
});

test('a vector slice read for another slice or index start is refused', () => {
  const c = vectors().find((x) => x.name === 'late-start');
  const a = new Uint8Array(20);
  const { level, index, firstUnit, payload } = c.slice;
  const slice = (l, i, s) => () => call([a, payload], (x, _, p, n) => e2s.x.addr1_slice(l, i, BigInt(s), x, p, n));
  assert.doesNotThrow(slice(level, index, firstUnit));
  assert.throws(slice(level, index + 1, firstUnit), VerifyError);
  assert.throws(slice(level, index, firstUnit - 1), VerifyError);
});

// ---- the store ----

const fixture = new Uint8Array(readFileSync(`${repo}wasm/tests/addr1-store.bin`));
const view = new DataView(fixture.buffer, fixture.byteOffset);
const chunks = new Map();
let at = 4;
for (let k = view.getUint32(0, true); k > 0; k--) {
  const len = view.getUint32(at + 32, true);
  chunks.set(hex(fixture.slice(at, at + 32)), fixture.slice(at + 36, at + 36 + len));
  at += 36 + len;
}
const meta = JSON.parse(new TextDecoder().decode(fixture.slice(at + 4, at + 4 + view.getUint32(at, true))));
const LAST = 639;

/** `src` over the store, without the chunks at `drop`, the chunks at `tamper` changed. */
function source({ drop = [], tamper = [], seen } = {}) {
  return {
    async chunk(address) {
      const a = hex(address);
      seen?.push(a);
      if (drop.includes(a)) return null;
      const c = chunks.get(a);
      if (!c || !tamper.includes(a)) return c ?? null;
      const t = c.slice();
      t[t.length - 1] ^= 1;
      return t;
    },
    async bytes() {
      assert.fail('addr1 reads files leaf by leaf');
    },
  };
}

const socAddress = (kind, { n = 0, level = 0, index = 0, bucket = 0 } = {}) => {
  const id = e2s._call([], () => e2s.x.addr1_identifier(1n, kind, BigInt(n), level, index, bucket));
  return hex(e2s.socAddress(id, meta.owner));
};

const reader = (opts, owner = meta.owner) => new Addr1(e2s, source(opts), { chainId: 1, owner });

test('the origin and the newest head', async () => {
  const r = reader();
  assert.deepEqual(await r.origin(), { firstUnit: 5, firstBlock: 320, n0: 6 });
  const head = await r.head(LAST);
  assert.equal(head.n, 4);
  assert.equal(head.lastBlock, LAST);
  assert.equal(head.settled, null);
  assert.deepEqual(head.slices, [
    [1, 4],
    [3, 0],
  ]);
  // (1, 4) on the grid; (3, 0) cut by the index's start at block 320.
  assert.deepEqual(head.sliceFirstBlocks, [512, 320]);
  assert.equal((await r.head(LAST - 64)).n, 3);
  const missing = reader({ drop: [socAddress(1, { n: 4 })] });
  const h = await missing.head(LAST);
  assert.equal(h.n, 3);
  assert.match(h.settled, /not there/);
  await assert.rejects(reader({ drop: [socAddress(0)] }).head(LAST), Missing);
});

/** Every entry of `address`, paged through `limit` at a time. */
async function all(r, address, head, limit, { roles = meta.roles, records = 1 } = {}) {
  const out = [];
  let before = null;
  for (;;) {
    const page = await r.entries(address, head, { before, limit });
    assert.equal(page.firstBlock, 320);
    assert.equal(page.roles, roles);
    // Past `limit` only by entries at the last one's slot.
    const extra = page.entries.slice(limit);
    assert.ok(extra.every((e) => e.block === page.entries[limit - 1].block && e.slot === page.entries[limit - 1].slot));
    // One more at most per further record of the address's fingerprint.
    assert.ok(extra.length < records, `${extra.length} past the limit`);
    out.push(...page.entries);
    if (!page.more) return out;
    assert.ok(page.entries.length >= limit);
    before = page.entries.at(-1);
  }
}

test('every entry, newest first, page by page', async () => {
  const r = reader();
  const head = await r.head(LAST);
  assert.deepEqual(await all(r, meta.quiet.address, head, 2), meta.quiet.entries);
  assert.deepEqual(await all(r, meta.busy.address, head, 1000), meta.busy.entries);
  const first = await r.entries(meta.busy.address, head);
  assert.deepEqual(first.entries, meta.busy.entries.slice(0, 25));
  assert.equal(first.more, true);
  const once = await r.entries(meta.once, head);
  assert.equal(once.entries.length, 1);
  assert.equal(once.entries[0].roles, ROLES.TOPIC);
  assert.deepEqual(await r.entries(meta.absent, head), { entries: [], firstBlock: 320, roles: meta.roles, more: false });
  // Past the oldest entry: nothing; below the index's first block: not an entry it returned.
  const oldest = meta.busy.entries.at(-1);
  assert.equal(oldest.block, 320);
  const past = await r.entries(meta.busy.address, head, { before: oldest });
  assert.deepEqual(past, { entries: [], firstBlock: 320, roles: meta.roles, more: false });
  await assert.rejects(r.entries(meta.busy.address, head, { before: { block: 319, slot: 0 } }), TypeError);
  await assert.rejects(r.entries(meta.busy.address, head, { limit: 0 }), TypeError);
  await assert.rejects(r.entries(meta.busy.address, { ...head, slices: [] }), TypeError);
  await assert.rejects(r.entries(meta.busy.address, { slices: head.slices }), TypeError);
  for (const before of [{ block: 400 }, { block: '400', slot: 1 }, { slot: 1 }]) {
    await assert.rejects(r.entries(meta.busy.address, head, { before }), TypeError);
  }
});

test('a page deep in a spill file is found by a binary search, not a walk', async () => {
  // The head whose one slice, (3, 0), holds blocks 320 to 511: `busy`'s spill file there has
  // 3 pages. The newest entry is read from the last page, which is the last chunk read.
  const head = await reader().head(LAST - 2 * 64);
  const newest = [];
  const first = await reader({ seen: newest }).entries(meta.busy.address, head, { limit: 1 });
  assert.deepEqual(first.entries, meta.busy.entries.filter((e) => e.block <= 511).slice(0, 1));
  const lastPage = newest.at(-1);
  // An entry on the first page: the search reads the middle page and the first, never the last.
  const at = meta.busy.entries.findIndex((e) => e.block === 330);
  const before = meta.busy.entries[at];
  const seen = [];
  const page = await reader({ seen }).entries(meta.busy.address, head, { before, limit: 5 });
  assert.deepEqual(page.entries, meta.busy.entries.slice(at + 1, at + 6));
  assert.ok(!seen.includes(lastPage), 'the last spill page was read');
});

test('a paged bucket is searched for the address', async () => {
  const r = reader();
  assert.deepEqual(meta.paged, [
    [1, 2],
    [3, 0],
  ]);
  const head = await r.head(LAST - 2 * 64);
  assert.deepEqual(head.slices, [[3, 0]]);
  const { entries } = await r.entries(meta.quiet.address, head, { limit: 100 });
  assert.deepEqual(
    entries,
    meta.quiet.entries.filter((e) => e.block <= 511),
  );
});

test('forged records are refused', async () => {
  for (const tamper of [
    socAddress(2, { level: 1, index: 4 }),
    socAddress(3, { level: 1, index: 4, bucket: 0 }),
    socAddress(1, { n: 4 }),
  ]) {
    const r = reader({ tamper: [tamper] });
    await assert.rejects(
      (async () => r.entries(meta.quiet.address, await r.head(LAST)))(),
      VerifyError,
      tamper,
    );
  }
});

test('a full page at the end of the entries: more, then an empty page', async () => {
  const r = reader();
  const head = await r.head(LAST);
  assert.deepEqual(head.slices, [
    [1, 4],
    [3, 0],
  ]);
  // Both of `late`'s entries are in (1, 4): the page is full there, (3, 0) is left to read.
  const page = await r.entries(meta.late.address, head, { limit: 2 });
  assert.deepEqual(page.entries, meta.late.entries);
  assert.equal(page.more, true);
  const next = await r.entries(meta.late.address, head, { before: page.entries.at(-1), limit: 2 });
  assert.deepEqual(next, { entries: [], firstBlock: 320, roles: meta.roles, more: false });
});

test('an older slice is read from its spill file\'s last page, without a search', async () => {
  const head = await reader().head(LAST);
  const head30 = await reader().head(LAST - 2 * 64);
  // The pages of (3, 0)'s spill file other than its last: what a search deep in it reads
  // that reading its newest entry does not.
  const newest = [];
  await reader({ seen: newest }).entries(meta.busy.address, head30, { limit: 1 });
  const deep = [];
  const at330 = meta.busy.entries.find((e) => e.block === 330);
  await reader({ seen: deep }).entries(meta.busy.address, head30, { before: at330, limit: 1 });
  const others = new Set(deep.filter((a) => !newest.includes(a)));
  // Of its 6 pages, the search reads 3, 1 and 0: 1 and 3 with a gap between them.
  assert.equal(others.size, 3, 'pages 3, 1 and 0');
  // A page that starts at the oldest entry of (1, 4) and goes on into (3, 0): `before` lies
  // past (3, 0), whose entries are read from its last page.
  const at = meta.busy.entries.findIndex((e) => e.block === 511);
  const seen = [];
  const page = await reader({ seen }).entries(meta.busy.address, head, { before: meta.busy.entries[at - 1], limit: 3 });
  assert.deepEqual(page.entries, meta.busy.entries.slice(at, at + 3));
  assert.deepEqual(
    seen.filter((a) => others.has(a)),
    [],
  );
});

test('a forged spill file or record is refused', async () => {
  const f = meta.forged;
  const all = async (owner, opts = {}) => {
    const r = reader({}, owner);
    return r.entries(meta.busy.address, await r.head(LAST), { limit: 100_000, ...opts });
  };
  // Its pages swapped: the walk meets them out of order, from the last page and from where a
  // search starts it. (Only the pages read are checked: a search that never reaches page 0
  // cannot see it.)
  await assert.rejects(all(f.swapped), (e) => e instanceof VerifyError && /not ascending/.test(e.message));
  const deep = meta.busy.entries.find((e) => e.block === 330);
  assert.ok(deep, 'an entry at block 330');
  await assert.rejects(all(f.swapped, { before: deep }), (e) => e instanceof VerifyError && /not ascending/.test(e.message));
  // Its first page cut one entry early: the walk, and the search (pages 3, 1, then 0 next to
  // 1), find it.
  const early = (e) => e instanceof VerifyError && /a page ends early/.test(e.message);
  await assert.rejects(all(f.early), early);
  await assert.rejects(all(f.early, { before: deep, limit: 1 }), early);
  // One entry more than the file holds: found once every page is read.
  await assert.rejects(all(f.countUp), (e) => e instanceof VerifyError && /holds 7680 entries, the record states 7681/.test(e.message));
  const r = reader({}, f.countUp);
  const first = await r.entries(meta.busy.address, await r.head(LAST - 2 * 64), { limit: 5 });
  assert.equal(first.entries.length, 5, 'a few pages read: not refused yet');
  // Fewer entries than the file has pages, and more read than it states.
  await assert.rejects(all(f.countLow, { limit: 1, before: deep }), (e) => e instanceof VerifyError && /6 pages for the 2 entries/.test(e.message));
  // Slices that detect different roles: refused on every page, one that reads (1, 4) alone
  // or (3, 0) alone too.
  const differ = (e) => e instanceof VerifyError && /different roles: 0x9f and 0xdf/.test(e.message);
  await assert.rejects(all(f.roles), differ);
  await assert.rejects(all(f.roles, { limit: 1 }), differ);
  await assert.rejects(all(f.roles, { before: deep, limit: 1 }), differ);
  // One reader, one head, page after page: refused each time.
  const mixed = reader({}, f.roles);
  const h = await mixed.head(LAST);
  await assert.rejects(mixed.entries(meta.busy.address, h, { limit: 1 }), differ);
  await assert.rejects(mixed.entries(meta.busy.address, h, { before: deep, limit: 1 }), differ);
  await assert.rejects(mixed.entries(meta.quiet.address, h), differ);
  // The well-formed index under the same reader code passes all of it.
  assert.equal((await all(meta.owner)).entries.length, meta.busy.entries.length);
});

test('streams merged newest first, as on a fingerprint collision', async () => {
  const stream = async function* (list) {
    yield* list.map(([block, slot]) => ({ block, slot }));
  };
  const out = [];
  for await (const e of merge([stream([[9, 1], [5, 2], [5, 0]]), stream([[9, 0], [7, 3], [5, 1]]), stream([])])) {
    out.push([e.block, e.slot]);
  }
  assert.deepEqual(out, [[9, 1], [9, 0], [7, 3], [5, 2], [5, 1], [5, 0]]);
});

test('a slice descriptor is asked for once, by a page and its roles check together', async () => {
  const seen = [];
  const r = reader({ seen });
  const head = await r.head(LAST);
  const once = () => {
    for (const [level, index] of head.slices) {
      const a = socAddress(2, { level, index });
      assert.equal(seen.filter((x) => x === a).length, 1, `${level}:${index}`);
    }
  };
  await r.entries(meta.quiet.address, head);
  once();
  // A page back into (3, 0) alone, by a new reader: the roles check reads (1, 4)'s descriptor.
  seen.length = 0;
  const deep = meta.busy.entries.find((e) => e.block === 330);
  assert.ok(deep);
  await reader({ seen }).entries(meta.busy.address, head, { before: deep, limit: 1 });
  once();
});

test('two spill pages read apart: in order, and filled greedily when adjacent', () => {
  const c = vectors().find((x) => x.name === 'spill-pages');
  const { payload } = c.slice;
  const [p0, p1] = pagesOf([...c.files.values()][0]);
  const pair = (lo, hi, adjacent, upperLast = 1) => () =>
    call([payload, lo, hi], (sp, sn, lp, ln, up, un) => e2s.x.addr1_spill_pages(sp, sn, lp, ln, up, un, upperLast, adjacent));
  assert.doesNotThrow(pair(p0, p1, 1));
  assert.throws(pair(p0, p0, 0, 0), /not ascending/);
  // Page 0 without its last entry: adjacent to page 1 it ends early, with a gap it may.
  const short = p0.slice();
  const end = short.findLastIndex((b) => b !== 0) + 1;
  const entries = call([payload, p0], (sp, sn, q, n) => e2s.x.addr1_spill_page(sp, sn, 0, q, n));
  const [prev, lastEntry] = entries.slice(-2);
  const varint = (v) => (v < 128 ? 1 : v < 16384 ? 2 : 3);
  const len = varint(lastEntry.block - prev.block) + varint(lastEntry.slot) + 1;
  short.fill(0, end - len, end);
  new DataView(short.buffer).setUint16(0, entries.length - 1);
  assert.equal(call([payload, short], (sp, sn, q, n) => e2s.x.addr1_spill_page(sp, sn, 0, q, n)).length, entries.length - 1);
  assert.throws(pair(short, p1, 1), /a page ends early/);
  assert.doesNotThrow(pair(short, p1, 0));
});

test('a fingerprint collision: both records merged, no entry lost at a page boundary', async () => {
  const r = reader({}, meta.forged.collision);
  const head = await r.head(LAST);
  const key = (e) => `${e.block}.${e.slot}.${e.roles}`;
  const want = [...meta.busy.entries, ...meta.collision].sort((a, b) => b.block - a.block || b.slot - a.slot);
  const slot = (e) => [e.block, e.slot];
  const got = await all(r, meta.busy.address, head, 1000, { records: 2 });
  // Newest first across both records (the order within a slot is either), and every entry.
  assert.deepEqual(got.map(slot), want.map(slot));
  assert.deepEqual(got.map(key).sort(), want.map(key).sort());
  // A page of 1 that ends at each shared slot: both entries come along, and the next page
  // goes on with the entry below them.
  for (const c of meta.collision) {
    const at = want.findIndex((e) => e.block === c.block && e.slot === c.slot);
    assert.ok(at > 0 && at + 2 < want.length, `${c.block}.${c.slot}: entries above and below`);
    assert.deepEqual(slot(want[at + 1]), slot(c), `${c.block}.${c.slot}: busy's entry at that slot`);
    const page = await r.entries(meta.busy.address, head, { before: want[at - 1], limit: 1 });
    assert.deepEqual(page.entries.map(slot), [slot(c), slot(c)], `${c.block}.${c.slot}`);
    assert.equal(page.more, true);
    const next = await r.entries(meta.busy.address, head, { before: page.entries.at(-1), limit: 1 });
    assert.deepEqual(slot(next.entries[0]), slot(want[at + 2]));
  }
});

test('a paged bucket that repeats one page is refused, not read to its end', async () => {
  // The most pages a record can name (a u32), every one starting with the key, or below it.
  const pages = 2 ** 32 - 1;
  const read = [];
  const all = (first) => async (i) => (read.push(i), { first, found: [i] });
  await assert.rejects(searchSorted(pages, all(0)), VerifyError);
  // The binary search's 32 pages, the last of them page 0, then the run's.
  assert.equal(read[0], 2 ** 31 - 1);
  assert.ok(read.length > 32 && read.length <= 32 + RUN_MAX, `${read.length} pages read`);
  assert.ok(read.every((i) => i >= 0 && i < pages));
  read.length = 0;
  assert.deepEqual(await searchSorted(pages, all(-1)), [pages - 1]);
  assert.ok(read.length <= 32 && read.every((i) => i >= 0 && i < pages));
  // The longest run taken, after the page that starts below the key.
  const run = async (i) => ({ first: i === 0 ? -1 : i <= RUN_MAX ? 0 : 1, found: [i] });
  assert.equal((await searchSorted(100, run)).length, RUN_MAX + 1);
});
