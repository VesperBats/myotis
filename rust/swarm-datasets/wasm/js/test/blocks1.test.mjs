// blocks1.mjs in Node, on a made-up chain eth2swarm's Rust tests publish
// (wasm/tests/blocks1-store.bin, `the_node_fixture_is_current` in eth2swarm's src/blocks1/read.rs),
// and on mainnet block 26,547,105's body and receipts (wasm/tests/blocks1-mainnet.bin,
// `the_node_mainnet_fixture_is_current` in eth2swarm's crates/format/src/blocks1/receipts.rs). Run after
// building the module, as lc1.test.mjs says.
//
// The `F_k` search of `trust()` needs lc1 finality records over a walked light client: gloas.test.mjs
// has them, here are the steps it ends in (`_fromFinalized`, `_ended`).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { load, hex, VerifyError } from '../e2s.mjs';
import { Blocks1, Missing, OutOfWindow, StaleSummaries } from '../blocks1.mjs';
import { context } from '../evm.mjs';
import { FileTooLarge, readFile } from '../swarm.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_wasm.wasm`;
const e2s = await load(readFileSync(wasmPath));

// The store: `tag ‖ address ‖ length (u32 LE) ‖ wire` per chunk (tag 0 the open chain, 1 the
// closed chain only, 2 the ended one only, 3 both, 4 the tip records of blocks 200 to 203
// and a forged one), then 0xff, the owner, the period's `block_summary_root`, the hashes of
// blocks FIRST..=FIRST+200 and the five tip records' hashes.
const fixture = new Uint8Array(readFileSync(`${repo}wasm/tests/blocks1-store.bin`));
const tagged = [[], [], [], [], []];
let at = 0;
while (fixture[at] !== 0xff) {
  const tag = fixture[at];
  const address = hex(fixture.slice(at + 1, at + 33));
  const len = new DataView(fixture.buffer, fixture.byteOffset + at + 33, 4).getUint32(0, true);
  tagged[tag].push([address, fixture.slice(at + 37, at + 37 + len)]);
  at += 37 + len;
}
const owner = fixture.slice(at + 1, at + 21);
const root = hex(fixture.slice(at + 21, at + 53));
const hashes = [];
for (let i = at + 53; i < fixture.length; i += 32) hashes.push(hex(fixture.slice(i, i + 32)));
// The tip records' blocks, 200 to 203 above block 199, then a forged one's hash (tag 4).
const tipHashes = hashes.splice(201);
assert.equal(hashes.length, 201);
assert.equal(tipHashes.length, 5);

const FIRST = 24_000_030;
const PERIOD = 1_700;
// `historical_summaries` from Capella (period 758) on: only period 1,700's root matters here.
const summaries = [...Array(PERIOD - 758).fill('0x' + '00'.repeat(32)), root];

const stores = {
  open: new Map(tagged[0]),
  closed: new Map([...tagged[0], ...tagged[1], ...tagged[3]]),
  ended: new Map([...tagged[0], ...tagged[2], ...tagged[3]]),
  head: new Map([...tagged[0], ...tagged[4]]),
};

/** A file's bytes, joined from its chunk tree in `chunks` (`GET /bytes`). */
function join(chunks, address) {
  const wire = chunks.get(hex(address));
  if (!wire) return null;
  const span = Number(new DataView(wire.buffer, wire.byteOffset, 8).getBigUint64(0, true));
  const payload = wire.slice(8);
  if (span <= 4096) return payload;
  const parts = [];
  for (let i = 0; i < payload.length; i += 32) {
    const part = join(chunks, payload.slice(i, i + 32));
    if (!part) return null;
    parts.push(part);
  }
  const out = new Uint8Array(span);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** `src` over a store; `tamper` flips the last byte of the chunks at those addresses. */
function source(chunks, { tamper = [], tamperBytes = [], files = new Map(), seen } = {}) {
  return {
    async chunk(address) {
      const a = hex(address);
      seen?.add(a);
      const c = chunks.get(a);
      if (!c) return null;
      if (!tamper.includes(a)) return c;
      const t = c.slice();
      t[t.length - 1] ^= 1;
      return t;
    },
    async bytes(reference, length) {
      const f = files.get(hex(reference)) ?? join(chunks, reference);
      if (!f) return null;
      // The readers ask for a file's exact size, proven by its root chunk.
      assert.equal(length, f.length, `the length asked for ${hex(reference)}`);
      const out = f.slice(0, length);
      if ([...tamper, ...tamperBytes].includes(hex(reference))) out[out.length - 1] ^= 1;
      return out;
    },
  };
}

const KIND = { header: 11, group: 13, period: 14, end: 15 };
const address = (kind, key) => {
  const id = e2s._call([], () => e2s.x.blocks1_identifier(1n, kind, BigInt(key)));
  return hex(e2s.socAddress(id, owner));
};

const reader = (chunks, opts) => new Blocks1(e2s, source(chunks, opts), { chainId: 1, owner });
const top = FIRST + 199;

test('the origin', async () => {
  assert.deepEqual((await reader(stores.open).origin()).firstBlock, FIRST);
});

test('headers walked down from the trusted block, through group files', async () => {
  const b = reader(stores.open);
  const trusted = await b._fromFinalized(top, hashes[199]);
  assert.equal(trusted.number, top);
  const h = await b.header(top, trusted);
  assert.equal(h.hash, hashes[199]);
  assert.equal(h.by, 'walk');
  // Before Amsterdam a header has no slot number (the EVM's context sends none then).
  assert.equal(h.slotNumber, null);
  // Its excess blob gas reaches the EVM's context under the name that takes it: 0 here, not left out.
  assert.equal(h.excessBlobGas, 0);
  const ctx = context(h, 1);
  assert.equal(ctx.excessBlobGas, '0x0');
  assert.equal('slotNumber' in ctx, false);
  for (const n of [FIRST + 198, FIRST + 128, FIRST + 40, FIRST]) {
    const x = await b.header(n, trusted);
    assert.equal(x.hash, hashes[n - FIRST], `block ${n}`);
    assert.equal(x.number, n);
    assert.equal(x.by, 'walk');
  }
  const recent = await b.recent(10, trusted);
  assert.deepEqual(
    recent.map((x) => x.hash),
    hashes.slice(190, 200).reverse(),
  );
  // Near the window's start: fewer.
  const t2 = await b._fromFinalized(FIRST + 3, hashes[3]);
  assert.equal((await b.recent(10, t2)).length, 4);
  for (const n of [FIRST - 1, top + 1]) {
    await assert.rejects(b.header(n, trusted), OutOfWindow, `block ${n}`);
  }
  // A Trusted serves only the reader that made it.
  await assert.rejects(reader(stores.open).header(top, trusted), TypeError);
  trusted.drop();
});

test('how far the publisher has got: the newest header record, by bisection', async () => {
  const seen = new Set();
  const all = new Blocks1(e2s, source(stores.open, { seen }), { chainId: 1, owner });
  const p = await all.published(top + 5000);
  assert.equal(p.number, top);
  assert.equal(typeof p.timestamp, 'number');
  assert.ok(seen.size < 30, `a bisection, not a scan: ${seen.size} reads`);
  // Records put in block order, cut at FIRST + 120.
  const cut = new Map(stores.open);
  for (let n = FIRST + 121; n <= top; n++) cut.delete(address(KIND.header, n));
  const b = reader(cut);
  assert.equal((await b.published(top + 5000)).number, FIRST + 120);
  assert.equal((await b.published(top, FIRST + 100)).number, FIRST + 120, 'from an earlier answer');
  assert.equal((await b.published(top, FIRST + 150)).number, FIRST + 120, 'a from past the cut falls back to the first block');
  assert.equal((await b.published(FIRST + 50)).number, FIRST + 50, 'never past `to`');
  assert.equal((await b.published(FIRST + 50, FIRST + 100)).number, FIRST + 50, 'a from above `to`');
  assert.equal(await b.published(FIRST - 1), null);
  assert.equal(await reader(new Map()).published(top), null, 'no origin');
});

test('a block blocks1 does not hold is not trusted', async () => {
  assert.equal(await reader(stores.open)._fromFinalized(top + 1, hashes[200]), null);
});

test('forged records are refused', async () => {
  // The trusted hash is not the header record's.
  await assert.rejects(reader(stores.open)._fromFinalized(top, hashes[198]), VerifyError);
  // A changed header record, below the trusted block or the trusted one itself.
  const b = reader(stores.open, { tamper: [address(KIND.header, top - 1)] });
  const trusted = await b._fromFinalized(top, hashes[199]);
  await assert.rejects(b.header(top - 1, trusted), VerifyError);
  await assert.rejects(
    reader(stores.open, { tamper: [address(KIND.header, top)] })._fromFinalized(top, hashes[199]),
    VerifyError,
  );
  // A changed group record, and a group file that is not the one its record names.
  const g = Math.floor((FIRST + 40) / 64);
  const bg = reader(stores.open, { tamper: [address(KIND.group, g)] });
  await assert.rejects(bg.header(FIRST + 40, await bg._fromFinalized(top, hashes[199])), VerifyError);
});

test('a closed period: its record, once the summaries list it', async () => {
  const b = reader(stores.closed);
  const trusted = await b._fromFinalized(FIRST + 200, hashes[200]);
  // Period 1,700's record is out: the reader does not walk into it.
  await assert.rejects(b.header(FIRST + 40, trusted), (e) => e instanceof StaleSummaries && e.period === PERIOD);
  await assert.rejects(b.recent(3, trusted), StaleSummaries);
  trusted.summaries(summaries);
  const h = await b.header(FIRST + 40, trusted);
  assert.equal(h.hash, hashes[40]);
  assert.equal(h.by, 'period');
  assert.deepEqual(
    (await b.recent(3, trusted)).map((x) => [x.hash, x.by]),
    [
      [hashes[200], 'walk'],
      [hashes[199], 'period'],
      [hashes[198], 'period'],
    ],
  );
  // Summaries that name another root for the period.
  const wrong = reader(stores.closed);
  const t2 = await wrong._fromFinalized(FIRST + 200, hashes[200]);
  t2.summaries([...summaries.slice(0, -1), hashes[0]]);
  await assert.rejects(wrong.header(FIRST + 40, t2), VerifyError);
  // A changed chunk of the proofs file's tree.
  const seen = new Set();
  const probe = reader(stores.closed, { seen });
  const t3 = await probe._fromFinalized(FIRST + 200, hashes[200]);
  t3.summaries(summaries);
  seen.clear();
  await probe.header(FIRST + 41, t3);
  const proofs = [...seen].filter((a) => a !== address(KIND.header, FIRST + 41) && a !== address(KIND.period, PERIOD));
  assert.ok(proofs.length >= 2, 'the proofs file is read chunk by chunk');
  for (const a of proofs) {
    const tampered = reader(stores.closed, { tamper: [a] });
    const t4 = await tampered._fromFinalized(FIRST + 200, hashes[200]);
    t4.summaries(summaries);
    await assert.rejects(tampered.header(FIRST + 41, t4), VerifyError, a);
  }
});

test('an ended dataset: its end record, through its period record', async () => {
  const b = reader(stores.ended);
  // The light client has not finalized past the end's period: not usable yet.
  await assert.rejects(b._ended(summaries, PERIOD), (e) => e instanceof Missing && e.end?.lastPeriod === PERIOD && !e.noEnd);
  // Past it, but no summaries, or summaries that do not reach it.
  await assert.rejects(b._ended(undefined, PERIOD + 1), (e) => e instanceof StaleSummaries && e.period === PERIOD);
  await assert.rejects(b._ended(summaries.slice(0, -1), PERIOD + 1), StaleSummaries);
  const trusted = await b._ended(summaries, PERIOD + 1);
  assert.deepEqual([trusted.number, trusted.hash], [top, hashes[199]]);
  // Its period's record is known to exist: headers by their period entries.
  const h = await b.header(FIRST + 7, trusted);
  assert.deepEqual([h.hash, h.by], [hashes[7], 'period']);
  assert.equal((await b.recent(5, trusted)).length, 5);
  await assert.rejects(b.header(top + 1, trusted), OutOfWindow);
  // Another root for the period, or a changed end record.
  await assert.rejects(reader(stores.ended)._ended([...summaries.slice(0, -1), hashes[0]], PERIOD + 1), VerifyError);
  await assert.rejects(reader(stores.ended, { tamper: [address(KIND.end, 0)] })._ended(summaries, PERIOD + 1), VerifyError);
  // No end record: not published.
  await assert.rejects(reader(stores.open)._ended(summaries, PERIOD + 1), (e) => e instanceof Missing && e.noEnd === true);
});

test('a dataset without an end record yet: closed periods under another reader\'s trusted block', async () => {
  const newer = reader(stores.closed);
  const top = await newer._fromFinalized(FIRST + 200, hashes[200]);
  // Neither an origin, nor an end record, nor the trusted block.
  const partial = new Map(stores.closed);
  for (const a of [address(12, 0), address(KIND.header, FIRST + 200)]) partial.delete(a);
  const b = reader(partial);
  const h = await b.header(FIRST + 7, await b._under(newer, top, summaries, FIRST));
  assert.deepEqual([h.hash, h.by], [hashes[7], 'period']);
  await assert.rejects(b.header(FIRST - 1, await b._under(newer, top, summaries, FIRST)), OutOfWindow);
  // Not uploaded yet, or summaries that name another root for the period.
  partial.delete(address(KIND.header, FIRST + 8));
  await assert.rejects(b.header(FIRST + 8, await b._under(newer, top, summaries, FIRST)), Missing);
  const lying = await b._under(newer, top, [...summaries.slice(0, -1), hashes[0]], FIRST);
  await assert.rejects(b.header(FIRST + 7, lying), VerifyError);
});

// Mainnet block 26,547,105: types 0, 2, 3 and 4, 139 transactions, 16 withdrawals.
const main = new Uint8Array(readFileSync(`${repo}wasm/tests/blocks1-mainnet.bin`));
// Each part its length (u32 LE) first: the header's RLP, the receipts file, the root chunks
// of the body and receipts files.
const parts = [];
for (let i = 0; i < main.length; ) {
  const len = new DataView(main.buffer, main.byteOffset + i, 4).getUint32(0, true);
  parts.push(main.slice(i + 4, i + 4 + len));
  i += 4 + len;
}
const [mainRlp, mainReceipts, bodyRoot, receiptsRoot] = parts;
const mainBody = new Uint8Array(readFileSync(`${repo}wasm/testdata/blocks1/body-26547105.rlp`));
const mainBlock = JSON.parse(readFileSync(`${repo}wasm/testdata/blocks1/block-26547105.json`, 'utf8'));

test('a mainnet body and its receipts', async () => {
  const files = new Map([
    [hex(e2s.fileReference(mainBody)), mainBody],
    [hex(e2s.fileReference(mainReceipts)), mainReceipts],
  ]);
  const header = {
    number: 26_547_105,
    rlp: hex(mainRlp),
    bodyRef: hex(e2s.fileReference(mainBody)),
    receiptsRef: hex(e2s.fileReference(mainReceipts)),
  };
  const roots = new Map([
    [header.bodyRef, bodyRoot],
    [header.receiptsRef, receiptsRoot],
  ]);
  const b = new Blocks1(e2s, source(roots, { files }), { chainId: 1, owner });
  const body = await b.body(header);
  assert.equal(body.transactions.length, 139);
  assert.equal(body.withdrawals.length, 16);
  assert.equal(typeof body.withdrawals[0].amount, 'bigint');
  assert.deepEqual([...new Set(body.transactions.map((t) => t.type))].sort(), [0, 2, 3, 4]);
  for (const t of body.transactions) {
    assert.match(t.from, /^0x[0-9a-f]{40}$/);
    assert.equal(typeof t.value, 'bigint');
    assert.equal(typeof t.nonce, 'bigint');
  }
  const auth = body.transactions.find((t) => t.type === 4);
  assert.ok(auth.authorizations.length > 0);
  // The body file is a copy of its own, and survives structured cloning.
  assert.equal(body.file.buffer.byteLength, body.file.byteLength);
  const cloned = structuredClone(body);
  const { receipts, file } = await b.receipts(header, cloned);
  assert.equal(file.buffer.byteLength, file.byteLength);
  assert.equal(receipts.length, 139);
  assert.equal(
    receipts.reduce((s, r) => s + r.gasUsed, 0),
    Number(mainBlock.gasUsed),
  );
  assert.deepEqual(
    receipts.map((r) => r.index),
    receipts.map((_, i) => i),
  );
  // Log indexes run over the block.
  const logs = receipts.flatMap((r) => r.logs.map((l) => l.index));
  assert.deepEqual(
    logs,
    logs.map((_, i) => i),
  );
  // One transaction alone: the same as from both lists, a creation's address and log indexes too.
  const picks = [0, auth.index, 138, ...body.transactions.filter((t) => t.to === null).map((t) => t.index)];
  for (const i of picks) {
    const one = await b.transactionAt(header, i);
    assert.deepEqual(one, { transaction: body.transactions[i], receipt: receipts[i] });
  }
  await assert.rejects(b.transactionAt(header, 139), /no transaction 139/);
  for (const i of [undefined, NaN, 1.5, -1, '1', 2 ** 32]) await assert.rejects(b.transactionAt(header, i), TypeError, String(i));
  // A body file from the cache is checked again: one byte changed is refused.
  const bad = structuredClone(body);
  bad.file[bad.file.length - 1] ^= 1;
  await assert.rejects(b.receipts(header, bad), VerifyError);
  // A body or receipts file that is not the one the header names.
  const swapped = new Blocks1(
    e2s,
    source(roots, { files, tamperBytes: [header.bodyRef, header.receiptsRef] }),
    { chainId: 1, owner },
  );
  await assert.rejects(swapped.body(header), VerifyError);
  await assert.rejects(swapped.receipts(header, body), VerifyError);
  await assert.rejects(swapped.transactionAt(header, 0), VerifyError);
});


// The same block's files as a zstd dataset stores them (wasm/tests/blocks1-mainnet-zstd.bin,
// `the_node_zstd_fixture_is_current` in eth2swarm's src/blocks1/pack.rs): each part its length (u32 LE)
// first, the body's zstd file, the receipts' zstd file, and the root chunk of each.
const zParts = [];
const zMain = new Uint8Array(readFileSync(`${repo}wasm/tests/blocks1-mainnet-zstd.bin`));
for (let i = 0; i < zMain.length; ) {
  const len = new DataView(zMain.buffer, zMain.byteOffset + i, 4).getUint32(0, true);
  zParts.push(zMain.slice(i + 4, i + 4 + len));
  i += 4 + len;
}
const [zBody, zReceipts, zBodyRoot, zReceiptsRoot] = zParts;

test('zstd body and receipts files are unpacked to exactly their length, then checked', async () => {
  const files = new Map([
    [hex(e2s.fileReference(zBody)), zBody],
    [hex(e2s.fileReference(zReceipts)), zReceipts],
  ]);
  const header = {
    number: 26_547_105,
    rlp: hex(mainRlp),
    bodyRef: hex(e2s.fileReference(zBody)),
    bodyCodec: 1,
    bodyLength: mainBody.length,
    receiptsRef: hex(e2s.fileReference(zReceipts)),
    receiptsCodec: 1,
    receiptsLength: mainReceipts.length,
  };
  assert.ok(zBody.length < mainBody.length / 2 && zReceipts.length < mainReceipts.length);
  const roots = new Map([
    [header.bodyRef, zBodyRoot],
    [header.receiptsRef, zReceiptsRoot],
  ]);
  const b = new Blocks1(e2s, source(roots, { files }), { chainId: 1, owner });
  const body = await b.body(header);
  assert.equal(body.transactions.length, 139);
  // The body kept is the unpacked one, as for a file stored as it is.
  assert.deepEqual(body.file, mainBody);
  const { receipts, file } = await b.receipts(header, body);
  assert.equal(receipts.length, 139);
  assert.deepEqual(file, mainReceipts);
  // A length other than the record's, either way, or a codec the module does not know.
  for (const h of [
    { ...header, bodyLength: mainBody.length - 1 },
    { ...header, bodyLength: mainBody.length + 1 },
    { ...header, bodyCodec: 2 },
    { ...header, bodyCodec: 0 },
  ]) {
    await assert.rejects(b.body(h), VerifyError, JSON.stringify(h.bodyCodec) + ' ' + h.bodyLength);
  }
  await assert.rejects(b.receipts({ ...header, receiptsLength: 5 }, body), VerifyError);
});

test('a packed tip record goes through the module to body() and receipts()', async () => {
  // Kind 29 by hand: the header RLP, then for the body and the receipts their reference,
  // codec 1 and decoded length (docs/blocks1.md, *Compression*).
  const be = (n, len) => {
    const out = new Uint8Array(len);
    for (let i = len - 1; i >= 0; i--, n = Math.floor(n / 256)) out[i] = n % 256;
    return out;
  };
  const file = (data, length) => [e2s.fileReference(data), Uint8Array.of(1), be(length, 4)];
  const parts = [
    new TextEncoder().encode('E2S'),
    Uint8Array.of(1, 29),
    be(mainRlp.length, 2),
    mainRlp,
    ...file(zBody, mainBody.length),
    ...file(zReceipts, mainReceipts.length),
  ];
  const payload = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  parts.reduce((at, p) => (payload.set(p, at), at + p.length), 0);
  const hash = e2s.keccak256(mainRlp);
  const header = e2s._json(e2s._call([hash, payload], (hp, _, p, n) => e2s.x.blocks1_tip(hp, p, n)));
  assert.deepEqual(
    [header.bodyCodec, header.bodyLength, header.receiptsCodec, header.receiptsLength],
    [1, mainBody.length, 1, mainReceipts.length],
  );
  const files = new Map([
    [hex(e2s.fileReference(zBody)), zBody],
    [hex(e2s.fileReference(zReceipts)), zReceipts],
  ]);
  const roots = new Map([
    [header.bodyRef, zBodyRoot],
    [header.receiptsRef, zReceiptsRoot],
  ]);
  const b = new Blocks1(e2s, source(roots, { files }), { chainId: 1, owner });
  const body = await b.body({ ...header, number: 26_547_105 });
  assert.equal(body.transactions.length, 139);
  const { receipts } = await b.receipts({ ...header, number: 26_547_105 }, body);
  assert.equal(receipts.length, 139);
  // The same record as kind 27 is refused: its files are not stored as they are.
  payload[4] = 27;
  assert.throws(() => e2s._call([hash, payload], (hp, _, p, n) => e2s.x.blocks1_tip(hp, p, n)), VerifyError);
});


test('a file is read at the size its root chunk proves, and refused above the cap of its kind', async () => {
  const data = new Uint8Array(200).map((_, i) => i);
  const ref = e2s.fileReference(data);
  const wire = new Uint8Array(8 + data.length);
  new DataView(wire.buffer).setBigUint64(0, 200n, true);
  wire.set(data, 8);
  const asked = [];
  const src = (answer, root = wire) => ({
    async chunk(a, kind) {
      assert.equal(kind, 'cac');
      return hex(a) === hex(ref) ? root : null;
    },
    async bytes(_, length) {
      asked.push(length);
      return answer.slice(0, length);
    },
  });
  // One chunk: the root chunk is the file, nothing more is read.
  assert.deepEqual(await readFile(e2s, src(data), ref, { max: 1 << 20 }, 'f'), data);
  assert.deepEqual(asked, []);
  await assert.rejects(readFile(e2s, src(data), ref, { max: 100 }, 'f'), FileTooLarge);
  assert.deepEqual(asked, [], 'nothing read past the root chunk');
  // A root chunk that is not the reference's; none.
  const forged = wire.slice();
  forged[20] ^= 1;
  await assert.rejects(readFile(e2s, src(data, forged), ref, { max: 1 << 20 }, 'f'), VerifyError);
  await assert.rejects(readFile(e2s, src(data, null), ref, { max: 1 << 20 }, 'f'), Missing);
});

test('head blocks: tip records walked down by parent hash to the finalized block', async () => {
  const r = reader(stores.head);
  const top = { blockNumber: FIRST + 203, blockHash: tipHashes[3] };
  const t = await r.tip(tipHashes[3]);
  assert.equal(t.number, FIRST + 203);
  assert.equal(t.by, 'tip');
  assert.equal(t.parentHash, tipHashes[2]);
  // Down to block 196: 203 to 200 by their tip records, 199 to 197 by their finalized
  // records (no tip record, the hash matches), and 197's parent is 196's hash.
  const stopAt = { number: FIRST + 196, hash: hashes[196] };
  const { headers, reaches } = await r.tips(top, 20, stopAt);
  assert.deepEqual(headers.map((h) => h.number), [203, 202, 201, 200, 199, 198, 197].map((i) => FIRST + i));
  assert.ok(headers.every((h) => h.by === 'tip'));
  assert.equal(reaches, true);
  // Fewer than the way down: stops at the count, not reached.
  const few = await r.tips(top, 3, stopAt);
  assert.equal(few.headers.length, 3);
  assert.equal(few.reaches, false);
  // Another block's hash as the finalized one: the walk does not reach it.
  const off = await r.tips(top, 20, { number: FIRST + 196, hash: hashes[195] });
  assert.equal(off.reaches, false);
});

test('a tip record that is not the block of its hash is refused', async () => {
  // Signed by the owner under the hash 0xf0…, holding block 203's header.
  await assert.rejects(reader(stores.head).tip(tipHashes[4]), VerifyError);
  // A walk that meets it stops with an error, never shows it.
  await assert.rejects(reader(stores.head).tips({ blockNumber: FIRST + 203, blockHash: tipHashes[4] }, 5), VerifyError);
  // None published: Missing.
  await assert.rejects(reader(stores.open).tip(tipHashes[3]), Missing);
});

// A Gloas chain that eth2swarm's writers made (tests/blocks1-gloas-store.bin): sixty blocks at
// the end of period 1,975, its record out, then three in period 1,976. The chunks, then 0xff,
// the owner, period 1,975's `block_summary_root` and the hashes of blocks FIRST..=FIRST+62.
const gloas = (() => {
  const f = new Uint8Array(readFileSync(`${repo}wasm/tests/blocks1-gloas-store.bin`));
  const chunks = new Map();
  let p = 0;
  while (f[p] !== 0xff) {
    const len = new DataView(f.buffer, f.byteOffset + p + 33, 4).getUint32(0, true);
    chunks.set(hex(f.slice(p + 1, p + 33)), f.slice(p + 37, p + 37 + len));
    p += 37 + len;
  }
  const h = [];
  for (let i = p + 53; i < f.length; i += 32) h.push(hex(f.slice(i, i + 32)));
  assert.equal(h.length, 63);
  const summaries = [...Array(1_975 - 758).fill('0x' + '00'.repeat(32)), hex(f.slice(p + 21, p + 53))];
  const owner = f.slice(p + 1, p + 21);
  const address = (n) => hex(e2s.socAddress(e2s._call([], () => e2s.x.blocks1_identifier(1n, 11, BigInt(n))), owner));
  return { chunks, owner, h, summaries, address };
})();

test('a Gloas block is proven by the entry of the next block', async () => {
  const { chunks, owner: gloasOwner, h, summaries: gloasSummaries } = gloas;
  const seen = new Set();
  const b = new Blocks1(e2s, source(chunks, { seen }), { chainId: 1, owner: gloasOwner });
  const trusted = await b._fromFinalized(FIRST + 62, h[62]);
  trusted.summaries(gloasSummaries);
  // Blocks whose next block is in period 1,975: by that block's entry, with one more header
  // record read (block n + 1's) and no walk.
  for (const i of [0, 9, 10, 58]) {
    seen.clear();
    const x = await b.header(FIRST + i, trusted);
    assert.equal(x.hash, h[i], `block ${i}`);
    assert.equal(x.by, 'period', `block ${i}`);
    assert.ok(seen.has(gloas.address(FIRST + i + 1)), `header record ${i + 1} was read`);
  }
  // The period's last block is proven in period 1,976, whose record is not out: walked to,
  // as that period's blocks are.
  for (const i of [59, 60, 62]) {
    const x = await b.header(FIRST + i, trusted);
    assert.equal(x.hash, h[i], `block ${i}`);
    assert.equal(x.by, 'walk', `block ${i}`);
  }
  // Another summary root is refused; summaries without the period are stale.
  const t2 = await b._fromFinalized(FIRST + 62, h[62]);
  t2.summaries([...gloasSummaries.slice(0, -1), h[0]]);
  await assert.rejects(b.header(FIRST + 9, t2), VerifyError);
  const t3 = await b._fromFinalized(FIRST + 62, h[62]);
  t3.summaries(gloasSummaries.slice(0, -1));
  await assert.rejects(b.header(FIRST + 9, t3), StaleSummaries);
  for (const t of [trusted, t2, t3]) t.drop();
});

test('a header record that is not the next Gloas block is refused, not walked around', async () => {
  const next = gloas.address(FIRST + 10);
  const read = async (chunks, opts) => {
    const b = new Blocks1(e2s, source(chunks, opts), { chainId: 1, owner: gloas.owner });
    const t = await b._fromFinalized(FIRST + 62, gloas.h[62]);
    t.summaries(gloas.summaries);
    try {
      return await b.header(FIRST + 9, t);
    } finally {
      t.drop();
    }
  };
  // A changed chunk: not the owner's record.
  await assert.rejects(read(gloas.chunks, { tamper: [next] }), (e) => e instanceof VerifyError && !/names parent/.test(e.message));
  // The owner's record of that number, with another parent (tests/blocks1-gloas-forged.bin, its
  // address, length (u32 LE) and wire): what its slot says is not used.
  const f = new Uint8Array(readFileSync(`${repo}wasm/tests/blocks1-gloas-forged.bin`));
  assert.equal(hex(f.slice(0, 32)), next);
  const forged = new Map(gloas.chunks).set(next, f.slice(36));
  await assert.rejects(read(forged), (e) => e instanceof VerifyError && /header record 24000040 names parent 0x0909/.test(e.message));
});

test('recent() reads each header record once, over Gloas blocks too', async () => {
  const asked = [];
  const src = source(gloas.chunks);
  const counting = { ...src, chunk: (a) => (asked.push(hex(a)), src.chunk(a)) };
  const b = new Blocks1(e2s, counting, { chainId: 1, owner: gloas.owner });
  const t = await b._fromFinalized(FIRST + 62, gloas.h[62]);
  t.summaries(gloas.summaries);
  asked.length = 0;
  const blocks = await b.recent(8, t);
  assert.deepEqual(blocks.map((x) => x.hash), gloas.h.slice(55).reverse());
  assert.deepEqual(blocks.map((x) => x.by), ['walk', 'walk', 'walk', 'walk', 'period', 'period', 'period', 'period']);
  for (let n = FIRST + 55; n < FIRST + 60; n++) {
    assert.equal(asked.filter((a) => a === gloas.address(n)).length, 1, `header record ${n}`);
  }
  t.drop();
});

test('the last Gloas block a dataset holds is proven through the newer reader', async () => {
  const gloasReader = (chunks) => new Blocks1(e2s, source(chunks), { chainId: 1, owner: gloas.owner });
  const upTo = (last) => {
    const chunks = new Map(gloas.chunks);
    for (let n = last + 1; n <= FIRST + 62; n++) chunks.delete(gloas.address(n));
    return chunks;
  };
  const newer = gloasReader(gloas.chunks);
  const top = await newer._fromFinalized(FIRST + 62, gloas.h[62]);
  // Period 1,975's last block, whose next one is in the open period; and one whose next block's
  // entry is in a record the newer reader has.
  for (const [i, by] of [[59, 'walk'], [20, 'period']]) {
    const older = gloasReader(upTo(FIRST + i));
    const t = await older._under(newer, top, gloas.summaries, FIRST);
    const x = await older.header(FIRST + i, t);
    assert.deepEqual([x.hash, x.by], [gloas.h[i], by]);
    t.drop();
  }
  // Nobody has the next block's record: the error names it.
  const cut = new Map(gloas.chunks);
  cut.delete(gloas.address(FIRST + 21));
  const holed = gloasReader(cut);
  const alone = await holed._fromFinalized(FIRST + 62, gloas.h[62]);
  const under = await gloasReader(cut)._under(holed, alone, gloas.summaries, FIRST);
  for (const t of [alone, under]) {
    await assert.rejects(t.reader.header(FIRST + 20, t), (e) => e instanceof Missing && e.message.includes(`header record ${FIRST + 21}`));
  }
  for (const t of [top, alone, under]) t.drop();
});
