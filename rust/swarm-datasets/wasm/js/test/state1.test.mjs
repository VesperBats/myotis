// state1.mjs in Node: accounts read from two bases eth2swarm's Rust tests publish over
// a made-up chain (wasm/tests/state1-store.bin, `the_node_fixture_is_current`
// in eth2swarm's src/state1/node_fixture.rs), each proved against its block's header from blocks1. Run
// after building the module, as lc1.test.mjs says.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { load, bytes, hex, VerifyError } from '../e2s.mjs';
import { Blocks1 } from '../blocks1.mjs';
import { Missing, NoParts, NoStorage, State1 } from '../state1.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_wasm.wasm`;
const e2s = await load(readFileSync(wasmPath));

const fixture = new Uint8Array(readFileSync(`${repo}wasm/tests/state1-store.bin`));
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
    async bytes(reference, length) {
      const f = join(reference);
      if (!f) return null;
      assert.equal(length, f.length);
      return f;
    },
  };
}

const ownerOf = (cut) => (cut === 'mainnet' ? meta.mainnetOwner : meta.flatOwner);
const blockOf = (cut) => (cut === 'mainnet' ? meta.mainnetAt : meta.flatAt);

/** The SOC address of the record `kind` (`state1_identifier`) of a base (under `owner`). */
function recordAddress(cut, kind, n, owner = ownerOf(cut)) {
  const id = e2s._call([], () => e2s.x.state1_identifier(1n, kind, BigInt(blockOf(cut)), n));
  return hex(e2s.socAddress(id, owner));
}

function prefixOf(state, address) {
  const k = state.key(address);
  return ((k[0] << 24) | (k[1] << 16) | (k[2] << 8) | k[3]) >>> 0;
}

async function setup(cut, opts = {}, nibble) {
  const src = source(opts);
  const blocks = new Blocks1(e2s, src, { chainId: 1, owner: meta.blocks1Owner });
  const trusted = await blocks._fromFinalized(meta.last, hashOf(meta.last));
  const state = new State1(e2s, src, { chainId: 1, owner: opts.owner ?? ownerOf(cut), nibble });
  const header = await blocks.header(blockOf(cut), trusted);
  return { state, header, blocks, trusted };
}

const expected = (a) => ({
  nonce: BigInt(a.nonce),
  balance: BigInt(a.balance),
  storageRoot: a.storageRoot,
  codeHash: a.codeHash,
});

for (const cut of ['mainnet', 'flat']) {
  test(`${cut} cut: every account and an absent one, proved against the header`, async () => {
    const { state, header } = await setup(cut);
    const base = await state.base();
    assert.deepEqual(base, { block: blockOf(cut), blockHash: hashOf(blockOf(cut)), cut });
    for (const a of meta.accounts.filter((x) => x.base === cut)) {
      const got = await state.account(a.address, header);
      assert.deepEqual(got, { block: base.block, blockHash: base.blockHash, account: expected(a) }, a.address);
    }
    // Balances past 2^64 come back whole, in each cut (in the mainnet cut, through split
    // buckets' node records too).
    assert.ok(meta.accounts.filter((a) => a.base === cut).every((a) => BigInt(a.balance) > 2n ** 64n));
    const absent = await state.account(meta.absent[cut], header);
    assert.equal(absent.account, null);
    state.close();
  });
}

test('the mainnet cut fetches the crown and the bucket ahead, and walks a split bucket', async () => {
  const seen = [];
  const { state, header } = await setup('mainnet', { seen });
  await state.base();
  const crown = [0, 1, 2].map((j) => recordAddress('mainnet', 1, j));
  for (const c of crown) assert.ok(seen.includes(c), 'every crown part');
  const small = meta.accounts.find((a) => a.base === 'mainnet').address;
  seen.length = 0;
  await state.account(small, header);
  // The path record, then its bucket fetched ahead: two records, no split below.
  const p = prefixOf(state, small);
  assert.deepEqual(new Set(seen), new Set([recordAddress('mainnet', 2, p >>> 12), recordAddress('mainnet', 3, p >>> 9)]));
  // A split bucket reads node records below it; the base is not read again.
  for (const address of [meta.split, meta.deep]) {
    seen.length = 0;
    const got = await state.account(address, header);
    assert.notEqual(got.account, null);
    assert.ok(seen.length > 2, `${address}: ${seen.length} records`);
    for (const c of crown) assert.ok(!seen.includes(c));
  }
});

test('a part of the base answers outside for an address of another nibble, reading nothing', async () => {
  const seen = [];
  const accounts = meta.accounts.filter((a) => a.base === 'mainnet');
  const probe = new State1(e2s, source(), { chainId: 1, owner: meta.mainnetOwner });
  const nibble = probe.key(accounts[0].address)[0] >> 4;
  const { state, header } = await setup('mainnet', { seen }, nibble);
  await state.base();
  let outside = 0;
  for (const a of accounts) {
    const inPart = probe.key(a.address)[0] >> 4 === nibble;
    assert.equal(state.covers(a.address), inPart);
    seen.length = 0;
    const got = await state.account(a.address, header);
    if (inPart) {
      assert.deepEqual(got.account, expected(a));
    } else {
      outside++;
      assert.deepEqual(got, { block: meta.mainnetAt, blockHash: hashOf(meta.mainnetAt), outside: true });
      assert.equal(seen.length, 0);
    }
  }
  assert.ok(outside > 0, 'the fixture has an address outside the part');
  assert.throws(() => new State1(e2s, source(), { chainId: 1, owner: meta.mainnetOwner, nibble: 16 }), TypeError);
  // A flat base has no parts.
  const flatSeen = [];
  const flat = await setup('flat', { seen: flatSeen }, 0);
  await assert.rejects(flat.state.base(), NoParts);
  flatSeen.length = 0;
  await assert.rejects(flat.state.base(), NoParts);
  assert.deepEqual(flatSeen, [], 'refused again without a read');
  await assert.rejects(flat.state.account(meta.absent.flat, flat.header), NoParts);
  assert.deepEqual(flatSeen, [], 'account() too');
});

test('close() drops the base, pending or open, and the next read opens it again', async () => {
  const rejected = [];
  const onRejection = (e) => rejected.push(e);
  process.on('unhandledRejection', onRejection);
  try {
    const a = meta.accounts.find((x) => x.base === 'flat');
    const origin = recordAddress('flat', 0, 0);
    // Closed while the open is pending, the open failing: nothing left unhandled.
    const failing = new State1(e2s, source({ drop: [origin] }), { chainId: 1, owner: meta.flatOwner });
    const pending = failing.base();
    const pendingOrigin = failing.origin();
    failing.close();
    await assert.rejects(pending, Missing);
    // origin() rejects with the open that failed before its origin was read.
    await assert.rejects(pendingOrigin, Missing);
    // A new call is the next open's.
    const next = failing.origin();
    assert.notEqual(next, pendingOrigin);
    await assert.rejects(next, Missing);
    // Closed before it opened: a no-op.
    const seen = [];
    const { state, header } = await setup('flat', { seen });
    state.close();
    assert.ok(!seen.includes(origin), 'close() reads nothing');
    // Closed after a read, and closed twice: the next read fetches the origin again.
    assert.deepEqual((await state.account(a.address, header)).account, expected(a));
    seen.length = 0;
    assert.deepEqual((await state.account(a.address, header)).account, expected(a));
    assert.ok(!seen.includes(origin), 'the base is kept between reads');
    state.close();
    state.close();
    seen.length = 0;
    assert.deepEqual((await state.account(a.address, header)).account, expected(a));
    assert.ok(seen.includes(origin), 'the base is opened again after close()');
    // Closed while pending, the open succeeding: the next read opens it again too.
    state.close();
    const p = state.base();
    state.close();
    await p;
    seen.length = 0;
    assert.deepEqual((await state.account(a.address, header)).account, expected(a));
    assert.ok(seen.includes(origin));
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(rejected, []);
  } finally {
    process.off('unhandledRejection', onRejection);
  }
});

test('a header of another block is a TypeError; a base at another hash is forgotten', async () => {
  const { state, header, blocks, trusted } = await setup('flat');
  const other = await blocks.header(meta.flatAt - 1, trusted);
  await assert.rejects(state.account(meta.absent.flat, other), TypeError);
  await assert.rejects(state.account(meta.absent.flat, { ...header, rlp: undefined }), TypeError);
  // RLP that is not a header of the block: refused, the base kept.
  const seenOwn = [];
  const plain = await setup('flat', { seen: seenOwn });
  await plain.state.base();
  await assert.rejects(plain.state.account(meta.absent.flat, { ...plain.header, rlp: '0xc0' }), VerifyError);
  await assert.rejects(plain.state.account(meta.absent.flat, { ...plain.header, rlp: other.rlp }), VerifyError);
  seenOwn.length = 0;
  assert.equal((await plain.state.account(meta.absent.flat, plain.header)).account, null);
  assert.ok(!seenOwn.includes(recordAddress('flat', 0, 0)), 'the base is kept');
  // A base whose origin names another hash for the block: the module compares the header's.
  const seen = [];
  const forged = await setup('flat', { seen, owner: meta.forged.hash });
  const origin = recordAddress('flat', 0, 0, meta.forged.hash);
  await assert.rejects(forged.state.account(meta.absent.flat, forged.header), (e) => {
    assert.ok(e instanceof VerifyError, e);
    assert.match(e.message, /verified header has/);
    return true;
  });
  seen.length = 0;
  await assert.rejects(forged.state.account(meta.absent.flat, forged.header), VerifyError);
  assert.ok(seen.includes(origin), 'the base is opened again');
});

test('a missing record is Missing; a forged SOC is a VerifyError', async () => {
  const small = meta.accounts.filter((a) => a.base === 'mainnet')[1];
  const probe = new State1(e2s, source(), { chainId: 1, owner: meta.mainnetOwner });
  const p = prefixOf(probe, small.address);
  const path = recordAddress('mainnet', 2, p >>> 12);
  const bucket = recordAddress('mainnet', 3, p >>> 9);
  {
    const { state, header } = await setup('mainnet', { drop: [path] });
    await assert.rejects(state.account(small.address, header), Missing);
  }
  {
    // A SOC that does not verify: its signature, before anything is fed.
    const { state, header } = await setup('mainnet', { tamper: [bucket] });
    await assert.rejects(state.account(small.address, header), VerifyError);
  }
});

test('a signed crown that rebuilds another root ends the read and forgets the base', async () => {
  const small = meta.accounts.filter((a) => a.base === 'mainnet')[1];
  const seen = [];
  const owner = meta.forged.crown;
  const { state, header } = await setup('mainnet', { seen, owner });
  // The base opens: the crown is refused only once a read rebuilds the root through it.
  await state.base();
  for (let i = 0; i < 2; i++) {
    seen.length = 0;
    await assert.rejects(state.account(small.address, header), (e) => {
      assert.ok(e instanceof VerifyError, e);
      assert.equal(e.over, true);
      return true;
    });
    if (i === 1) assert.ok(seen.includes(recordAddress('mainnet', 1, 0, owner)), 'the crown is read again');
  }
});

test('a signed node record refused below a split: the read fails, the base is kept', async () => {
  const seen = [];
  const owner = meta.forged.node;
  const { state, header } = await setup('mainnet', { seen, owner });
  await state.base();
  await assert.rejects(state.account(meta.split, header), (e) => {
    assert.ok(e instanceof VerifyError, e);
    assert.equal(e.over, false);
    return true;
  });
  seen.length = 0;
  const small = meta.accounts.find((a) => a.base === 'mainnet');
  assert.deepEqual((await state.account(small.address, header)).account, expected(small));
  assert.ok(!seen.includes(recordAddress('mainnet', 0, 0, owner)), 'the base is kept');
});

test('a head of another block ends the open, and the next call opens again', async () => {
  const seen = [];
  const owner = meta.forged.head;
  const { state } = await setup('flat', { seen, owner });
  for (let i = 0; i < 2; i++) {
    seen.length = 0;
    await assert.rejects(state.base(), (e) => {
      assert.ok(e instanceof VerifyError, e);
      assert.equal(e.over, true);
      return true;
    });
    assert.ok(seen.includes(recordAddress('flat', 0, 0, owner)), 'the origin is read');
  }
});

test('an open that failed is tried again, a network TypeError included', async () => {
  const origin = recordAddress('flat', 0, 0);
  const inner = source();
  let fail = true;
  const src = {
    ...inner,
    async chunk(address, kind) {
      if (fail && hex(address) === origin) {
        fail = false;
        throw new TypeError('Failed to fetch');
      }
      return inner.chunk(address, kind);
    },
  };
  const state = new State1(e2s, src, { chainId: 1, owner: meta.flatOwner });
  await assert.rejects(state.base(), { name: 'TypeError', message: 'Failed to fetch' });
  assert.deepEqual(await state.base(), { block: meta.flatAt, blockHash: hashOf(meta.flatAt), cut: 'flat' });
});

/**
 * `src` whose chunks answer only when `release()` is called: `waiting` holds the addresses
 * asked for and not answered yet, so a test sees which requests were out at once.
 */
function held() {
  const inner = source();
  const waiting = new Map();
  return {
    waiting,
    src: {
      ...inner,
      chunk(address, kind) {
        const a = hex(address);
        return new Promise((resolve) => waiting.set(a, () => resolve(inner.chunk(address, kind))));
      },
    },
    release() {
      const now = [...waiting.values()];
      waiting.clear();
      for (const r of now) r();
    },
  };
}

/** Runs `promise` against `h`, releasing what waits at each turn; the sets of requests out at once. */
async function waves(h, promise) {
  let done = false;
  const settled = promise.finally(() => {
    done = true;
  });
  const out = [];
  while (!done) {
    await new Promise((r) => setTimeout(r, 1));
    if (h.waiting.size) out.push(new Set(h.waiting.keys()));
    h.release();
  }
  return { result: await settled, waves: out };
}

test('the crown parts go out together, and the bucket with its path record', async () => {
  const h = held();
  const state = new State1(e2s, h.src, { chainId: 1, owner: meta.mainnetOwner });
  const crown = [0, 1, 2].map((j) => recordAddress('mainnet', 1, j));
  const open = await waves(h, state.base());
  assert.ok(open.waves.some((w) => crown.every((c) => w.has(c))), 'the three crown parts in one wave');
  // The header from the plain store, the read through the held one.
  const { header } = await setup('mainnet');
  // The first mainnet account is alone in its bucket (eth2swarm's src/state1/node_fixture.rs).
  const small = meta.accounts.find((a) => a.base === 'mainnet');
  const p = prefixOf(state, small.address);
  for (const other of [meta.split, meta.deep, ...meta.accounts.filter((a) => a.base === 'mainnet' && a !== small).map((a) => a.address)]) {
    assert.notEqual(prefixOf(state, other) >>> 9, p >>> 9, 'alone in its bucket');
  }
  const read = await waves(h, state.account(small.address, header));
  assert.deepEqual(read.result.account, expected(small));
  assert.deepEqual(read.waves, [new Set([recordAddress('mainnet', 2, p >>> 12), recordAddress('mainnet', 3, p >>> 9)])]);
});

test('a base forgotten while reads are under way hurts none of them', async () => {
  const accounts = meta.accounts.filter((x) => x.base === 'flat');
  assert.ok(accounts.length >= 3, 'three flat accounts');
  const { state, header } = await setup('flat');
  await state.base();
  // close() right after the call: the read already holds its copy of the base.
  const r = state.account(accounts[0].address, header);
  state.close();
  assert.deepEqual((await r).account, expected(accounts[0]));
  // Two reads waiting on the base when it is forgotten: both have their copy.
  const both = Promise.all([state.account(accounts[1].address, header), state.account(accounts[2].address, header)]);
  state.close();
  const [one, two] = await both;
  assert.deepEqual(one.account, expected(accounts[1]));
  assert.deepEqual(two.account, expected(accounts[2]));
});

test('origin() answers before the rest of the base is read', async () => {
  const h = held();
  const state = new State1(e2s, h.src, { chainId: 1, owner: meta.mainnetOwner });
  let based = false;
  const b = state.base().then(() => {
    based = true;
  });
  const o = state.origin();
  let origin = null;
  let failed = null;
  o.then(
    (v) => {
      origin = v;
    },
    (e) => {
      failed = e;
    },
  );
  // Release one wave at a time until the origin is in: the crown is not read yet then.
  for (let i = 0; origin === null && failed === null && i < 20; i++) {
    await new Promise((r) => setTimeout(r, 1));
    h.release();
    await new Promise((r) => setTimeout(r, 1));
  }
  assert.equal(failed, null);
  assert.equal(based, false);
  assert.deepEqual(origin, { block: meta.mainnetAt, blockHash: hashOf(meta.mainnetAt) });
  await waves(h, b);
  assert.equal(based, true);
});

test('an address outside the part: the header is checked when given', async () => {
  const accounts = meta.accounts.filter((a) => a.base === 'mainnet');
  const probe = new State1(e2s, source(), { chainId: 1, owner: meta.mainnetOwner });
  const nibble = probe.key(accounts[0].address)[0] >> 4;
  const out = accounts.find((a) => probe.key(a.address)[0] >> 4 !== nibble);
  assert.ok(out, 'the fixture has an address outside the part');
  const seen = [];
  const { state, header } = await setup('mainnet', { seen }, nibble);
  assert.equal((await state.account(out.address)).outside, true);
  assert.equal((await state.account(out.address, null)).outside, true);
  await assert.rejects(state.account(out.address, { ...header, rlp: undefined }), TypeError);
  const flat = await setup('flat');
  await assert.rejects(state.account(out.address, flat.header), TypeError);
  assert.equal((await state.account(out.address, header)).outside, true);
  assert.ok(seen.includes(recordAddress('mainnet', 0, 0)), 'the origin has been read');
  // The module's check too: RLP that is not a header of the base's block, refused before the answer.
  seen.length = 0;
  await assert.rejects(state.account(out.address, { ...header, rlp: flat.header.rlp }), (e) => {
    assert.ok(e instanceof VerifyError, e);
    assert.match(e.message, /a header of block/);
    return true;
  });
  assert.equal((await state.account(out.address, header)).outside, true);
  assert.ok(!seen.includes(recordAddress('mainnet', 0, 0)), 'the base is kept');
  await assert.rejects(state.account(accounts[0].address), TypeError);
});

test('after a trap, close() leaves nothing unhandled', async () => {
  const rejected = [];
  const onRejection = (e) => rejected.push(e);
  process.on('unhandledRejection', onRejection);
  try {
    // A module of its own, marked trapped once the base is open.
    const own = await load(readFileSync(wasmPath));
    const src = source();
    const state = new State1(own, src, { chainId: 1, owner: meta.flatOwner });
    const { header } = await setup('flat');
    await state.base();
    own.trapped = 'a test';
    state.close();
    await assert.rejects(state.account(meta.absent.flat, header), /trapped earlier/);
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(rejected, []);
  } finally {
    process.off('unhandledRejection', onRejection);
  }
});

test('versions: the newest ready record, and every account at every version, proved against its header', async () => {
  const seen = [];
  const { state, blocks, trusted } = await setup('mainnet', { seen }, 0);
  const last = Math.max(...meta.versions.map((v) => v.block));
  // A few slots past the newest ready record: stepped back to it.
  const ready = await state.ready(meta.slot0 + (last - meta.first) + 3);
  assert.deepEqual(
    { slot: ready.slot, block: ready.block, blockHash: ready.blockHash },
    { slot: meta.slot0 + (last - meta.first), block: last, blockHash: hashOf(last) },
  );
  // Before any record: none within reach.
  assert.equal(await state.ready(meta.slot0 - 20), null);
  for (const v of meta.versions) {
    const header = await blocks.header(v.block, trusted);
    seen.length = 0;
    const got = await state.accountAt(v.address, header);
    assert.equal(got.block, v.block);
    assert.equal(got.blockHash, hashOf(v.block));
    assert.deepEqual(got.account, v.account && expected(v.account), `${v.address} at ${v.block}`);
    // Every address, whatever the part says: versions stand on the whole base.
    assert.ok(seen.length > 0);
  }
  // The base's own block has no version (the follower publishes the blocks after it):
  // `account()` reads it.
  await assert.rejects(state.accountAt(meta.split, await blocks.header(meta.mainnetAt, trusted)), Missing);
  state.close();
});

test('versions: a block without a version is Missing, a header that is not one refused', async () => {
  const { state, blocks, trusted } = await setup('mainnet');
  // A block past the versions: its version record was never published.
  const past = Math.max(...meta.versions.map((v) => v.block)) + 2;
  await assert.rejects(state.accountAt(meta.split, await blocks.header(past, trusted)), Missing);
  // A header of another block (the flat base's) names a root no version has.
  await assert.rejects(state.accountAt(meta.split, await blocks.header(meta.flatAt, trusted)), Missing);
  // RLP that is not a header.
  await assert.rejects(state.accountAt(meta.split, { number: 1, rlp: '0x01' }), VerifyError);
  // A header object whose number or hash is not its RLP's: refused before any read.
  const v = meta.versions[0];
  const h = await blocks.header(v.block, trusted);
  await assert.rejects(state.accountAt(meta.split, { ...h, number: v.block + 1 }), /a header of block/);
  await assert.rejects(state.accountAt(meta.split, { ...h, hash: hashOf(v.block + 1) }), TypeError);
  await assert.rejects(state.accountAt(meta.split, { number: 1 }), TypeError);
  state.close();
});

test('storage slots and code of a contract, each proved', async () => {
  const seen = [];
  const { state, header } = await setup('flat', { seen });
  const [token, long] = meta.contracts;
  const asked = token.slots.map(([p]) => p);
  const unset = '0x' + '00'.repeat(31) + '09';
  await state.account(token.address, header);
  seen.length = 0;
  const got = await state.storage(token.address, [...asked, unset], header);
  // The account's two reads, then the companion once for all four slots.
  const companion = hex(e2s.socAddress(meta.companion, meta.flatOwner));
  assert.equal(seen.filter((a) => a === companion).length, 1, 'the companion, once');
  assert.equal(got.block, meta.flatAt);
  assert.equal(got.account.codeHash, token.codeHash);
  for (const [p, v] of token.slots) assert.equal(got.slots.get(p), BigInt(v), p);
  assert.equal(got.slots.get(unset), 0n, 'a slot the contract does not hold');
  // The balance mapping's slot as a page computes it, keccak256(holder ‖ 0): the one proved.
  const key = new Uint8Array(64);
  key.set(bytes(meta.holder, 20), 12);
  const mapped = hex(e2s.keccak256(key));
  assert.equal((await state.storage(token.address, [mapped], header)).slots.get(mapped), BigInt(token.slots[0][1]));
  // Past one batch of eight: every slot answered, the companion still read once.
  const many = Array.from({ length: 19 }, (_, i) => word(i));
  seen.length = 0;
  const all = await state.storage(token.address, many, header);
  assert.equal(all.slots.size, 19);
  assert.equal(all.slots.get(word(2)), BigInt(token.slots[1][1]));
  assert.equal(all.slots.get(word(3)), BigInt(token.slots[2][1]));
  assert.equal(all.slots.get(word(5)), 0n);
  assert.equal(seen.filter((a) => a === companion).length, 1, 'the companion, once for 19');
  // A position asked twice, once in capitals, is answered under each key as given.
  const twice = [word(2), word(2), word(2).toUpperCase().replace('0X', '0x')];
  const dup = await state.storage(token.address, twice, header);
  for (const k of twice) assert.equal(dup.slots.get(k), BigInt(token.slots[1][1]));
  // No slots asked: the account alone.
  const none0 = await state.storage(token.address, [], header);
  assert.equal(none0.slots.size, 0);
  assert.equal(none0.account.codeHash, token.codeHash);
  // A contract without storage: every slot zero, no record read for it.
  seen.length = 0;
  const none = await state.storage(long.address, [unset], header);
  assert.equal(none.slots.get(unset), 0n);
  assert.ok(!seen.includes(companion), 'no storage record read');
  // Inline code, then code in three chunks.
  assert.equal(hex((await state.code(token.address, header)).code), token.code);
  assert.equal(hex((await state.code(long.address, header)).code), long.code);
  // An account without code has empty code; an absent one neither slots nor code.
  const eoa = meta.accounts.find((a) => a.base === 'flat' && a.codeHash === '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.ok(eoa, 'a flat account without code');
  assert.equal((await state.code(eoa.address, header)).code.length, 0);
  const absent = await state.storage(meta.absent.flat, [unset], header);
  assert.equal(absent.account, null);
  assert.equal(absent.slots, undefined);
  assert.equal((await state.code(meta.absent.flat, header)).code, undefined);
  state.close();
});

test('a changed code chunk is a VerifyError, a missing one Missing; the base is kept', async () => {
  const [, long] = meta.contracts;
  const chunk = meta.codeChunks.at(-1);
  const seen = [];
  const tampered = await setup('flat', { tamper: [chunk], seen });
  await assert.rejects(tampered.state.code(long.address, tampered.header), VerifyError);
  seen.length = 0;
  // The base stays open: the next read reads no base record again.
  await tampered.state.account(long.address, tampered.header);
  assert.ok(!seen.includes(recordAddress('flat', 0, 0)), 'the base is kept');
  await assert.rejects(tampered.state.code(long.address, tampered.header), (e) => e instanceof VerifyError && e.over === true);
  tampered.state.close();
  const dropped = await setup('flat', { drop: [chunk] });
  await assert.rejects(dropped.state.code(long.address, dropped.header), Missing);
  dropped.state.close();
});

const EMPTY_ROOT = BigInt('0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421');
const word = (n) => '0x' + n.toString(16).padStart(64, '0');

test('a changed or missing companion fails storage(); the base is kept', async () => {
  const [token] = meta.contracts;
  const companion = hex(e2s.socAddress(meta.companion, meta.flatOwner));
  const slots = token.slots.map(([p]) => p);
  for (const [opts, error] of [
    [{ tamper: [companion] }, VerifyError],
    [{ drop: [companion] }, Missing],
  ]) {
    const seen = [];
    const { state, header } = await setup('flat', { ...opts, seen });
    await assert.rejects(state.storage(token.address, slots, header), error);
    seen.length = 0;
    await state.account(token.address, header);
    assert.ok(!seen.includes(recordAddress('flat', 0, 0)), 'the base is kept');
    state.close();
  }
});

test('versions: slots and code at each block, proved against its header', async () => {
  const seen = [];
  const { state, blocks, trusted } = await setup('mainnet', { seen });
  const { address, slots, code } = meta.vault;
  const asked = [1, 2, 3, 4].map(word);
  // The first version publishes accounts only.
  const first = await blocks.header(meta.mainnetAt + 1, trusted);
  await assert.rejects(state.storageAt(address, asked, first), NoStorage);
  assert.equal((await state.storageAt(address, [], first)).slots.size, 0);
  // The slots are those of the call, whatever becomes of the array.
  const mine = [...asked];
  const read = state.storageAt(address, mine, first);
  mine.length = 0;
  await assert.rejects(read, NoStorage);
  // An account without storage has none to publish.
  const eoa = meta.versions.find((v) => v.block === first.number && v.account && BigInt(v.account.storageRoot) === EMPTY_ROOT);
  assert.ok(eoa, 'an account without storage');
  assert.equal((await state.storageAt(eoa.address, [word(1)], first)).slots.get(word(1)), 0n);
  for (let i = 2; i < slots.length; i++) {
    const header = await blocks.header(meta.mainnetAt + i, trusted);
    const want = new Map(slots[i].map(([p, v]) => [p, BigInt(v)]));
    const got = await state.storageAt(address, asked, header);
    assert.equal(got.block, meta.mainnetAt + i);
    assert.equal(got.blockHash, hashOf(meta.mainnetAt + i));
    for (const p of asked) assert.equal(got.slots.get(p), want.get(p) ?? 0n, `slot ${p} at ${got.block}`);
  }
  // The slots differ between the blocks, so the versions were read, not the base.
  assert.notDeepEqual(slots[2], slots[4]);
  // The code, at a version that publishes storage and at one that does not.
  for (const n of [1, 4]) {
    const got = await state.codeAt(address, await blocks.header(meta.mainnetAt + n, trusted));
    assert.equal(hex(got.code), code);
  }
  // The base's own block still reads its own slots.
  const base = await state.storage(address, asked, await blocks.header(meta.mainnetAt, trusted));
  assert.equal(base.slots.get(word(1)), BigInt(slots[0][0][1]));
  // An absent account has neither.
  const absent = await state.storageAt(meta.absent.mainnet, asked, first);
  assert.equal(absent.account, null);
  assert.equal(absent.slots, undefined);
  await assert.rejects(state.storageAt(address, asked, { number: 1 }), TypeError);
  state.close();
});

/** Counts `state`'s round trips: every request made before the network answers belongs to one. */
function counted(state) {
  const src = state.src;
  const count = { rounds: 0 };
  let trip = null;
  state.src = {
    chunk: async (...args) => {
      trip ??= new Promise((done) => {
        count.rounds++;
        setTimeout(() => {
          trip = null;
          done();
        }, 5);
      });
      await trip;
      return src.chunk(...args);
    },
  };
  return count;
}

test('versions: a small code is read from its record (kind 43) or from the slices (kind 49)', async () => {
  const { state, blocks, trusted } = await setup('mainnet');
  const count = counted(state);
  const [one, many] = meta.delegated;
  const at = async (address, block) => {
    const header = await blocks.header(block, trusted);
    count.rounds = 0;
    return state.codeAt(address, header);
  };
  for (const n of [one.block, one.block + 1, many.block]) {
    assert.equal(hex((await at(one.address, n)).code), one.code, `at ${n}`);
  }
  // Kind 43: the version record, the account's records, the code record.
  assert.equal(hex((await at(one.address, one.block)).code), one.code);
  assert.equal(count.rounds, 3);
  // Kind 49, among 401 codes: the slices' roots with the account's records, then a leaf.
  assert.equal(hex((await at(many.address, many.block)).code), many.code);
  assert.equal(count.rounds, 3);
  // Before the block it had none.
  assert.equal((await at(many.address, one.block)).code.length, 0);
  assert.equal(count.rounds, 2);
  // At kind 49 the roots come with the account's records: one without code takes no more.
  const plain = meta.accounts.find((a) => a.base === 'mainnet');
  assert.equal((await at(plain.address, many.block)).code.length, 0);
  assert.equal(count.rounds, 2);
  // A longer code is not in the slices: its record, then its chunks.
  assert.equal(hex((await at(meta.vault.address, many.block)).code), meta.vault.code);
  state.close();
});

test('versions: a changed or missing small-code record fails the read of that code alone', async () => {
  const [, many] = meta.delegated;
  const seen = [];
  const whole = await setup('mainnet', { seen });
  const header = await whole.blocks.header(many.block, whole.trusted);
  await whole.state.accountAt(many.address, header);
  const before = new Set(seen);
  await whole.state.codeAt(many.address, header);
  // Its code record is asked for beside the leaf, and is not there: the read did not need it.
  const asked = [...new Set(seen)].filter((a) => !before.has(a));
  const own = asked.filter((a) => chunks.has(a));
  assert.equal(asked.length, own.length + 1);
  assert.ok(own.length >= 2, 'a root and a leaf');
  whole.state.close();
  for (const a of own) {
    for (const [opts, error] of [
      [{ tamper: [a] }, VerifyError],
      [{ drop: [a] }, Missing],
    ]) {
      const { state, blocks, trusted } = await setup('mainnet', opts);
      const read = async () => state.codeAt(many.address, await blocks.header(many.block, trusted));
      await assert.rejects(read(), error);
      // A longer code has a record of its own: the slices are not needed for it.
      const { code } = await state.codeAt(meta.vault.address, await blocks.header(many.block, trusted));
      assert.equal(hex(code), meta.vault.code);
      state.close();
    }
  }
});

test('versions: a wrong code record is told, not the small codes missing before it', async () => {
  const [, many] = meta.delegated;
  const seen = [];
  const { state, blocks, trusted } = await setup('mainnet', { seen });
  const header = await blocks.header(many.block, trusted);
  /** What a code read of `address` asks for beyond the account's records, as far as it is there. */
  const asked = async (address) => {
    await state.accountAt(address, header);
    seen.length = 0;
    await state.codeAt(address, header);
    const all = new Set(seen);
    seen.length = 0;
    await state.accountAt(address, header);
    return [...all].filter((a) => !seen.includes(a) && chunks.has(a));
  };
  const drop = await asked(many.address);
  const own = (await asked(meta.vault.address)).filter((a) => !drop.includes(a));
  state.close();
  assert.ok(own.length > 0, 'the code record');
  // One of them is the code record, which is fetched with the small codes given up.
  let refused = 0;
  for (const a of own) {
    const s = await setup('mainnet', { drop, tamper: [a] });
    try {
      await s.state.codeAt(meta.vault.address, await s.blocks.header(many.block, s.trusted));
    } catch (e) {
      assert.ok(e instanceof VerifyError, String(e));
      refused++;
    }
    s.state.close();
  }
  assert.ok(refused > 0);
});

test('versions: signed small-code records that do not fit together end the read, with over', async () => {
  const [, many] = meta.delegated;
  const { state, blocks, trusted } = await setup('mainnet', { owner: meta.forged.companion });
  const header = await blocks.header(many.block, trusted);
  assert.notEqual((await state.accountAt(many.address, header)).account, null);
  await assert.rejects(state.codeAt(many.address, header), (e) => {
    assert.ok(e instanceof VerifyError, String(e));
    assert.equal(e.over, true);
    return true;
  });
  state.close();
});

test('versions: slots take the round trips the format names', async () => {
  const { state, blocks, trusted } = await setup('mainnet');
  const { address, slots } = meta.vault;
  const count = counted(state);
  const taken = [];
  for (let i = 2; i < slots.length; i++) {
    const header = await blocks.header(meta.mainnetAt + i, trusted);
    count.rounds = 0;
    await state.storageAt(address, [1, 2, 3, 4].map(word), header);
    taken.push(count.rounds);
  }
  // The version record, then the account's records with the storage's first: all that a small
  // contract needs. The last version makes it large: its own records are a third round trip.
  assert.deepEqual(taken, [2, 2, 3]);
  state.close();
});

test('versions: a signed companion that does not fit ends the read, with over', async () => {
  const { address, forgedAt } = meta.vault;
  const { state, blocks, trusted } = await setup('mainnet', { owner: meta.forged.companion });
  const header = await blocks.header(forgedAt, trusted);
  // The account reads: its records are the honest ones.
  assert.notEqual((await state.accountAt(address, header)).account, null);
  await assert.rejects(state.storageAt(address, [word(1)], header), (e) => {
    assert.ok(e instanceof VerifyError, String(e));
    assert.equal(e.over, true);
    return true;
  });
  state.close();
});

test('versions: a changed storage record is a VerifyError, a missing one Missing', async () => {
  const { address } = meta.vault;
  const block = meta.mainnetAt + 4;
  const seen = [];
  const whole = await setup('mainnet', { seen });
  const header = await whole.blocks.header(block, whole.trusted);
  await whole.state.accountAt(address, header);
  const before = new Set(seen);
  await whole.state.storageAt(address, [word(1)], header);
  // What the slot read asked for beyond the account's own records.
  const own = [...new Set(seen)].filter((a) => !before.has(a));
  assert.ok(own.length >= 2, 'the companion and a chunk of a slice');
  whole.state.close();
  for (const a of own) {
    for (const [opts, error] of [
      [{ tamper: [a] }, VerifyError],
      [{ drop: [a] }, Missing],
    ]) {
      const { state, blocks, trusted } = await setup('mainnet', opts);
      await assert.rejects(state.storageAt(address, [word(1)], await blocks.header(block, trusted)), error);
      state.close();
    }
  }
});
