// The wasm module in Node, on mainnet's lc1 objects (testdata/lc1, measured 2026-12-03)
// published as SOCs by a test key (wasm/tests/lc1-socs.bin, which the Rust test
// `the_node_fixture_is_current` keeps in step). Run after building the module:
//
//   cargo build -p myotis-swarm-wasm --target wasm32-unknown-unknown --profile wasm
//   node --test wasm/js/test/*.test.mjs
//
// E2S_WASM names another module file.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { load, hex, VerifyError } from '../e2s.mjs';
import { Trusted } from '../blocks1.mjs';
import { sync, checkSummaries, readObject, head, KIND, Stale, Missing } from '../lc1.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_wasm.wasm`;
const e2s = await load(readFileSync(wasmPath));
const testdata = (name) => new Uint8Array(readFileSync(`${repo}reader/testdata/lc1/${name}`));

const ROOT_1925 = '0x3a7148994e64106d40403b4639a49f6a8f1da5cec1b26051ec38459c73666839';
const ROOT_1927 = '0x5e82a5a6d5933f32454a3caff6cffa33f60f39c7178d058bda2d61d0cfb43ef2';

// The SOCs: `address ‖ length (u32 LE) ‖ wire` each, then the owner.
const fixture = new Uint8Array(readFileSync(`${repo}wasm/tests/lc1-socs.bin`));
const chunks = new Map();
let at = 0;
while (fixture.length - at > 20) {
  const address = hex(fixture.slice(at, at + 32));
  const len = new DataView(fixture.buffer, fixture.byteOffset + at + 32, 4).getUint32(0, true);
  chunks.set(address, fixture.slice(at + 36, at + 36 + len));
  at += 36 + len;
}
const owner = fixture.slice(at);
assert.equal(chunks.size, 8);

// The files the records name, served by their reference, as `GET /bytes` does.
function splitUpdates(body) {
  const out = [];
  const view = new DataView(body.buffer, body.byteOffset, body.byteLength);
  for (let i = 0; i < body.length; ) {
    const len = Number(view.getBigUint64(i, true));
    out.push(body.slice(i + 12, i + 8 + len));
    i += 8 + len;
  }
  return out;
}
const files = new Map(
  [
    testdata('bootstrap-mainnet-0x3a714899.ssz'),
    ...splitUpdates(testdata('updates-mainnet-1925-1926.bin')),
    testdata('summaries-mainnet-15788992.bin'),
  ].map((f) => [hex(e2s.fileReference(f)), f]),
);

function source({ drop = [], tamper = [] } = {}) {
  return {
    async chunk(address) {
      const a = hex(address);
      if (drop.includes(a)) return null;
      const c = chunks.get(a);
      if (!c) return null;
      if (!tamper.includes(a)) return c;
      const t = c.slice();
      t[t.length - 1] ^= 1;
      return t;
    },
    async bytes(reference, length) {
      const f = files.get(hex(reference));
      return f ? f.slice(0, length) : null;
    },
  };
}

const mainnet = e2s.chain(1);
const address = (kind, key) => hex(e2s.socAddress(e2s.lc1Identifier(1, kind, key), owner));
// The finality record's epoch: the one key of kind 17 among the fixture's SOCs.
const finalityEpoch = (() => {
  for (let e = 15_788_992 / 32; e < 15_788_992 / 32 + 64; e++) {
    if (chunks.has(address(KIND.finality, e))) return e;
  }
  throw new Error('no finality record in the fixture');
})();
// One epoch after the record's: the reader looks at `finality:<E − 1>` first.
const now = mainnet.genesisTime + ((finalityEpoch + 1) * 32 + 3) * mainnet.secondsPerSlot;
const opts = { chainId: 1, owner, anchor: { period: 1925, root: ROOT_1925 }, now };

test('the chain table', () => {
  assert.equal(mainnet.slotsPerPeriod, 8192);
  assert.equal(mainnet.capellaPeriod, 758);
  assert.equal(mainnet.weakSubjectivityPeriods, 13);
  assert.equal(mainnet.gloasEpoch, 505_600);
  assert.equal(e2s.chain(100).gloasEpoch, null);
  assert.equal(e2s.chain(100).weakSubjectivityPeriods, 3);
  assert.throws(() => e2s.chain(5), VerifyError);
});

test('a Bee reference, and a chunk checked under it', () => {
  // Bee 2.8.3's reference for "hello swarm" (eth2swarm's crates/format/src/bmt.rs).
  const data = new TextEncoder().encode('hello swarm');
  const r = e2s.fileReference(data);
  assert.equal(hex(r), '0xf9335c1f06d729ae3e725352a445fa01a1e9dc20e937f0ef19ab199b1fb2827b');
  const wire = new Uint8Array(8 + data.length);
  new DataView(wire.buffer).setBigUint64(0, BigInt(data.length), true);
  wire.set(data, 8);
  assert.deepEqual(e2s.checkedFileChunk(wire, r).payload, data);
  assert.deepEqual(e2s.checkedFileChunk(wire, r, null).payload, data);
  assert.throws(() => e2s.checkedFileChunk(wire, r, 12), VerifyError);
});

test('a first visit walks from the anchor to the newest finality record', async () => {
  const starts = [];
  const r = await sync(e2s, source(), { ...opts, onStart: (...a) => starts.push(a) });
  assert.deepEqual(starts, [['anchor', 1925]], 'onStart hears the start once, before the reads');
  assert.equal(r.from, 'anchor');
  assert.equal(r.behind, false);
  assert.equal(r.finality.epoch, finalityEpoch);
  assert.equal(r.state.period, 1927);
  assert.equal(r.state.finalizedSlot, 15_788_992);
  assert.equal(r.state.finalizedRoot, ROOT_1927);
  assert.ok(r.state.blockNumber > 24_000_000);
  const s = await checkSummaries(e2s, source(), r, opts);
  assert.equal(s.period, 1927);
  assert.equal(s.summaries, 1927 - 758);
  // The clock is needed, and a record signed after it is refused.
  await assert.rejects(checkSummaries(e2s, source(), r, { ...opts, now: undefined }), TypeError);
  await assert.rejects(checkSummaries(e2s, source(), r, { ...opts, now: opts.now - 8192 * 12 }), VerifyError);
  r.client.drop();
});

test('a returning visit starts from its saved state and reads only what is new', async () => {
  const first = await sync(e2s, source(), opts);
  const saved = first.client.save();
  first.client.drop();
  // Without the bootstrap and the period updates: the saved state does not need them.
  const drop = [address(KIND.bootstrap, 1925), address(KIND.update, 1925), address(KIND.update, 1926)];
  const starts = [];
  const r = await sync(e2s, source({ drop }), { ...opts, saved, onStart: (...a) => starts.push(a) });
  assert.deepEqual(starts, [['saved', 1927]]);
  assert.equal(r.from, 'saved');
  assert.equal(r.state.finalizedRoot, ROOT_1927);
  r.client.drop();
});

test('a missing finality record is stepped back over, and the reader says it is behind', async () => {
  const later = opts.now + 3 * 32 * 12;
  const r = await sync(e2s, source(), { ...opts, now: later });
  assert.equal(r.finality.epoch, finalityEpoch);
  const none = await sync(e2s, source({ drop: [address(KIND.finality, finalityEpoch)] }), opts);
  assert.equal(none.behind, true);
  assert.equal(none.state.period, 1926);
  none.client.drop();
  r.client.drop();
});

test('anything not signed by the owner at its address is refused', async () => {
  await assert.rejects(sync(e2s, source({ tamper: [address(KIND.update, 1925)] }), opts), VerifyError);
  // A forged finality record is the node's doing, not a late publisher: an error, not "behind".
  await assert.rejects(sync(e2s, source({ tamper: [address(KIND.finality, finalityEpoch)] }), opts), VerifyError);
  await assert.rejects(sync(e2s, source(), { ...opts, owner: new Uint8Array(20).fill(7) }), Missing);
  await assert.rejects(sync(e2s, source(), { ...opts, anchor: { period: 1925, root: ROOT_1927 } }), VerifyError);
  // A record read under another key is refused by the module.
  const raw = chunks.get(address(KIND.update, 1926));
  const wrong = { ...source(), chunk: async () => raw };
  await assert.rejects(readObject(e2s, wrong, opts, KIND.update, 1925), VerifyError);
});

// The head (docs/explorer-live.md): a light client anchored in period 1,929, and the
// optimistic update signed at slot 15,805,532 (block 26,565,361), also filed under 533.
const OPTIMISTIC = 15_805_532;
const headClient = () =>
  e2s.bootstrap(
    1,
    '0x8fca0358556a29306b47583d45af54a87f230875c810282a7586a8ba676ccd3d',
    testdata('bootstrap-mainnet-0x8fca0358.ssz'),
  );
const atSlot = (slot) => mainnet.genesisTime + slot * mainnet.secondsPerSlot + 1;

test('the head: the newest optimistic record that verifies, over missing and misfiled ones', async () => {
  const client = headClient();
  const hopts = { chainId: 1, owner, now: atSlot(OPTIMISTIC + 3) };
  // 535 and 534 are missing, 533 holds the update of 532: stepped back over.
  const h = await head(e2s, source(), client, hopts);
  assert.equal(h.signatureSlot, OPTIMISTIC);
  assert.equal(h.attestedSlot, OPTIMISTIC - 1);
  assert.equal(h.blockNumber, 26_565_361);
  assert.ok(h.participants * 3 >= 512 * 2);
  // Eight slots on, out of reach: no head.
  assert.equal(await head(e2s, source(), client, { ...hopts, now: atSlot(OPTIMISTIC + 8) }), null);
  // A record not signed by the owner at its address is an error, not a missing slot.
  await assert.rejects(head(e2s, source({ tamper: [address(KIND.optimistic, OPTIMISTIC)] }), client, hopts), VerifyError);
  client.drop();
});

test('an anchor past the weak-subjectivity bound is refused, and so is a clock that is not one', async () => {
  const late = opts.now + 14 * 8192 * 12;
  await assert.rejects(sync(e2s, source(), { ...opts, now: late }), Stale);
  // With no bound (the Gnosis demo client) the anchor is used and the walk goes on: here
  // to the first period update the fixture lacks.
  await assert.rejects(sync(e2s, source(), { ...opts, now: late, bound: Infinity }), Missing);
  await assert.rejects(sync(e2s, source(), { ...opts, now: late, bound: 20 }), Missing);
  await assert.rejects(sync(e2s, source(), { ...opts, now: undefined }), TypeError);
  // An anchor whose period is not its block's: the age it was judged by would be wrong.
  await assert.rejects(
    sync(e2s, source(), { ...opts, anchor: { period: 1926, root: ROOT_1925 } }),
    /is for a block in period 1925/,
  );
});

test('a long walk hands its progress over as it goes', async () => {
  const states = [];
  const r = await sync(e2s, source(), { ...opts, onWalked: (b) => states.push(b), saveEvery: 1 });
  r.client.drop();
  assert.equal(states.length, 2, 'one state after each of the two period updates');
  // Each restores, and a sync from the last one reads no update again.
  const c = e2s.restore(1, states[1]);
  assert.equal(c.state().period, 1926);
  assert.equal(c.state().nextKnown, true);
  c.drop();
  const again = await sync(e2s, source({ drop: [address(KIND.update, 1925), address(KIND.update, 1926)] }), { ...opts, saved: states[1] });
  assert.equal(again.from, 'saved');
  assert.equal(again.behind, false);
  assert.equal(again.state.finalizedRoot, ROOT_1927);
  again.client.drop();
  await assert.rejects(sync(e2s, source(), { ...opts, bound: NaN }), TypeError);
  await assert.rejects(sync(e2s, source(), { ...opts, bound: -1 }), TypeError);
});

test('a file longer than an object of its kind is refused before it is fetched', () => {
  // A finality record (inline) is fine; a record naming a 1 MiB update file is not.
  const payload = new Uint8Array(22 + 32);
  payload.set([0x45, 0x32, 0x53, 1, KIND.update]);
  new DataView(payload.buffer).setBigUint64(5, 1925n);
  payload[17] = 1;
  new DataView(payload.buffer).setUint32(18, 1 << 20);
  assert.throws(() => e2s.lc1Record(payload, KIND.update, 1925), /more than the 65536/);
  new DataView(payload.buffer).setUint32(18, 30000);
  assert.equal(e2s.lc1Record(payload, KIND.update, 1925).length, 30000);
});

test('after a trap, drop() is silent, so that a cleanup does not replace the error', async () => {
  // A module of its own, marked trapped with a client open.
  const own = await load(readFileSync(wasmPath));
  const client = own.bootstrap(
    1,
    '0x8fca0358556a29306b47583d45af54a87f230875c810282a7586a8ba676ccd3d',
    testdata('bootstrap-mainnet-0x8fca0358.ssz'),
  );
  const trusted = new Trusted({ e2s: own }, 0, 0, null);
  own.trapped = 'a test';
  assert.doesNotThrow(() => client.drop());
  assert.doesNotThrow(() => trusted.drop());
  assert.throws(() => client.state(), /trapped earlier/);
});
