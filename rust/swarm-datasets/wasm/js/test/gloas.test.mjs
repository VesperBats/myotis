// lc1.mjs and blocks1.mjs across mainnet's Gloas fork (epoch 505,600), over a made-up light client
// with real signatures (wasm/tests/lc1-gloas-socs.bin: the Rust test
// `the_gloas_node_fixtures_are_current` in wasm/src/tests/gloas.rs says what is in it and keeps
// it in step). Run after building the module, as lc1.test.mjs says.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { load, hex, VerifyError } from '../e2s.mjs';
import { Blocks1, Missing } from '../blocks1.mjs';
import { KIND, checkSummaries, sync } from '../lc1.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_wasm.wasm`;
const e2s = await load(readFileSync(wasmPath));

const fixture = new Uint8Array(readFileSync(`${repo}wasm/tests/lc1-gloas-socs.bin`));
const view = new DataView(fixture.buffer, fixture.byteOffset, fixture.byteLength);
let at = 0;
const take = (n) => fixture.slice(at, (at += n));
const u32 = () => view.getUint32((at += 4) - 4, true);
const u64 = () => Number(view.getBigUint64((at += 8) - 8, true));
const chunks = new Map();
for (let n = u32(); n > 0; n--) {
  const address = hex(take(32));
  chunks.set(address, take(u32()));
}
const owner = take(20);
const root = hex(take(32));
const [walkedBlock, olderBlock] = [u64(), u64()];
const files = new Map();
while (at < fixture.length) {
  const file = take(u32());
  files.set(hex(e2s.fileReference(file)), file);
}

const source = (drop = []) => ({
  chunk: async (address) => (drop.includes(hex(address)) ? null : (chunks.get(hex(address)) ?? null)),
  bytes: async (reference, length) => files.get(hex(reference))?.slice(0, length) ?? null,
});
const lc1Address = (kind, key) => hex(e2s.socAddress(e2s.lc1Identifier(1, kind, key), owner));
const blockAddress = (kind, key) => hex(e2s.socAddress(e2s._call([], () => e2s.x.blocks1_identifier(1n, kind, BigInt(key))), owner));
const [HEADER, END] = [11, 15];

const mainnet = e2s.chain(1);
// The finality record of epoch 505,602 finalizes the fork's first slot: read an epoch later.
const now = mainnet.genesisTime + (505_603 * 32 + 3) * mainnet.secondsPerSlot;
const opts = { chainId: 1, owner, anchor: { period: 1_974, root }, now };
const synced = async () => {
  const s = await sync(e2s, source(), opts);
  assert.deepEqual([s.finality.epoch, s.state.finalizedSlot, s.state.blockNumber], [505_602, 505_600 * 32, null]);
  return s;
};

test('trust() goes past the finality records of Gloas to an older block', async () => {
  const s = await synced();
  const trust = (drop) => new Blocks1(e2s, source(drop), { chainId: 1, owner }).trust(s, { lc1Owner: owner, now });
  const end = blockAddress(END, 0);
  // The newest finality record from before the fork.
  const r = await trust([end]);
  assert.deepEqual([r.trusted.number, r.behind, r.ended], [olderBlock, true, false]);
  r.trusted.drop();
  // Its block is not held: the one the period walk finalized.
  const older = blockAddress(HEADER, olderBlock);
  const own = await trust([older, end]);
  assert.deepEqual([own.trusted.number, own.behind, own.ended], [walkedBlock, true, false]);
  own.trusted.drop();
  // Neither: an end record is looked at, and what it says is the answer.
  const neither = [older, blockAddress(HEADER, walkedBlock)];
  await assert.rejects(trust(neither), (e) => e instanceof Missing && e.end?.lastPeriod === 1_975);
  // None of them: now Gloas is the reason.
  await assert.rejects(trust([...neither, end]), (e) => !(e instanceof Missing) && /\(Gloas\), which is not supported yet/.test(e.message));
  // A changed record is an error of its own, never stepped over.
  const bad = source();
  const wire = chunks.get(older).slice();
  wire[wire.length - 1] ^= 1;
  const forged = { ...bad, chunk: async (a) => (hex(a) === older ? wire : bad.chunk(a)) };
  await assert.rejects(new Blocks1(e2s, forged, { chainId: 1, owner }).trust(s, { lc1Owner: owner, now }), VerifyError);
  s.client.drop();
});

test('the summaries of the last period before Gloas, while the light client can verify them', async () => {
  const s = await synced();
  const r = await checkSummaries(e2s, source(), s, opts);
  assert.equal(r.period, 1_974);
  assert.equal(r.summaries, 1_974 - 758);
  assert.equal(r.blockSummaryRoots.length, 1_974 - 758);
  // Their record not there is not another error.
  await assert.rejects(checkSummaries(e2s, source([lc1Address(KIND.summaries, 1_974)]), s, opts), Missing);
  // A light client that has left period 1,974 no longer holds the committee that signed them:
  // refused, as any signature it cannot check.
  const past = s.client.save();
  assert.equal(s.client.state().period, 1_975);
  await assert.rejects(
    checkSummaries(e2s, source(), { ...s, walked: past }, opts),
    (e) => e instanceof VerifyError && /summaries:1974, the last before Gloas, does not verify with the light client at period 1975/.test(e.message),
  );
  s.client.drop();
});
