// evm.mjs in Node: the calls of evm's tests (a token, and a proxy in front of it),
// run in the EVM module over the world they write (evm/tests/world.json,
// `the_node_fixture_is_current` in evm/src/tests.rs), `read` answering from it.
// Run after building the module:
//   cargo build -p myotis-swarm-evm --target wasm32-unknown-unknown --profile wasm

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { EvmError, context, load } from '../evm.mjs';

const repo = fileURLToPath(new URL('../../../', import.meta.url));
const wasmPath = process.env.E2S_EVM_WASM ?? `${repo}target/wasm32-unknown-unknown/wasm/myotis_swarm_evm.wasm`;
const evm = await load(readFileSync(wasmPath));
const world = JSON.parse(readFileSync(`${repo}evm/tests/world.json`, 'utf8'));

const accounts = new Map(world.accounts.map((a) => [a.address, a.account]));
const storage = new Map(world.storage.map((s) => [`${s.address}:${s.slot}`, s.value]));
const code = new Map(world.code.map((c) => [c.hash, c.code]));

/** `read` over the world, keeping what it is asked for in `log`. */
function reader(log = [], change = (x) => x) {
  return async (needs) => {
    log.push(needs);
    const got = needs.accounts.map((address) => ({ address, account: accounts.get(address) ?? null }));
    // As the explorer reads (State1.code()): a contract's code comes with its account.
    const hashes = new Set(got.filter((a) => a.account && code.has(a.account.codeHash)).map((a) => a.account.codeHash));
    for (const { hash, from } of needs.code) {
      assert.ok(from.length > 0, 'code is asked for through an account that has it');
      hashes.add(hash);
    }
    return change({
      stateRoot: world.header.stateRoot,
      accounts: got,
      slots: needs.slots.map(({ address, slot }) => ({ address, slot, value: BigInt(storage.get(`${address}:${slot}`) ?? 0) })),
      code: [...hashes].map((h) => code.get(h)),
    });
  };
}

test('addresses as bytes or as hex without 0x are one address', async () => {
  const w = evm.world(world.header, world.chainId);
  const c = world.calls[0];
  const log = [];
  const to = Uint8Array.from(Buffer.from(c.to.slice(2), 'hex'));
  assert.deepEqual(await w.call(to, c.data, reader(log), { from: '00'.repeat(20) }), c.outcome);
  // The same call by hex: nothing new to read.
  log.length = 0;
  assert.deepEqual(await w.call(c.to, c.data, reader(log)), c.outcome);
  assert.equal(log.length, 0);
  w.close();
});

test('every call of the Rust tests gives the same answer here', async () => {
  const w = evm.world(world.header, world.chainId);
  for (const c of world.calls) {
    const log = [];
    const got = await w.call(c.to, c.data, reader(log));
    assert.deepEqual(got, c.outcome, `${c.to} ${c.data}`);
  }
  // Asked again, a call reads nothing: the world holds it all.
  const log = [];
  const again = world.calls[1];
  assert.deepEqual(await w.call(again.to, again.data, reader(log)), again.outcome);
  assert.equal(log.length, 0);
  w.close();
});

test('BLOBBASEFEE is the fee of the block, and an EvmError at a header without excess blob gas', async () => {
  // The contract of evm's tests that returns the opcode (`BLOB`).
  const c = world.calls.find((x) => x.to === '0x' + '16'.repeat(20));
  const w = evm.world(world.header, world.chainId);
  // Mainnet block 24,000,000's fee (rust/testdata/evm/blob-base-fees.txt).
  assert.equal(BigInt((await w.call(c.to, c.data, reader())).output), 1_331_338n);
  w.close();
  const without = evm.world({ ...world.header, excessBlobGas: null }, world.chainId);
  await assert.rejects(without.call(c.to, c.data, reader()), (e) => e instanceof EvmError && /blob base fee/.test(e.message));
  without.close();
});

test('the first round asks for the caller, the target and the coinbase at once', async () => {
  const w = evm.world(world.header, world.chainId);
  const log = [];
  const c = world.calls[0];
  await w.call(c.to, c.data, reader(log));
  assert.deepEqual(new Set(log[0].accounts), new Set(['0x' + '00'.repeat(20), c.to, world.header.beneficiary]));
  // Then the token's slot: no read asked twice, two rounds in all.
  const seen = log.flatMap((n) => [...n.accounts, ...n.slots.map((s) => `${s.address}:${s.slot}`), ...n.code.map((x) => x.hash)]);
  assert.equal(new Set(seen).size, seen.length);
  assert.equal(log.length, 2);
  w.close();
});

test('code of no account, or an account read without one, is refused; too few rounds is an EvmError', async () => {
  const c = world.calls[0];
  const w = evm.world(world.header, world.chainId);
  const forged = reader([], (s) => ({ ...s, code: s.code.map((x) => x.slice(0, -2) + '00') }));
  await assert.rejects(w.call(c.to, c.data, forged), (e) => e instanceof EvmError && /no account handed in has/.test(e.message));
  const blank = reader([], (s) => ({ ...s, accounts: s.accounts.map(({ address }) => ({ address })) }));
  await assert.rejects(w.call(c.to, c.data, blank), TypeError);
  w.close();
  // A read that answers nothing: ended at the second round that asks the same, not after
  // every round; a read of another root, refused.
  const quiet = evm.world(world.header, world.chainId);
  let reads = 0;
  const nothing = async () => {
    reads++;
    return { stateRoot: world.header.stateRoot, accounts: [], slots: [], code: [] };
  };
  await assert.rejects(quiet.call(c.to, c.data, nothing), /did not answer/);
  assert.ok(reads <= 3, `${reads} reads`);
  await assert.rejects(quiet.call(c.to, c.data, reader([], (s) => ({ ...s, stateRoot: '0x' + '00'.repeat(32) }))), (e) => e instanceof EvmError && /handed to a world at/.test(e.message));
  await assert.rejects(quiet.call(c.to, c.data, reader([], (s) => ({ ...s, stateRoot: undefined }))), TypeError);
  await assert.rejects(quiet.call(c.to, c.data, reader(), { rounds: NaN }), TypeError);
  // A read that answers another slot than the one asked for: the same ask again ends it.
  const wrongSlot = evm.world(world.header, world.chainId);
  const swapped = reader([], (s) => ({ ...s, slots: s.slots.map((x) => ({ ...x, slot: '0x' + '00'.repeat(31) + '01' })) }));
  await wrongSlot.call(c.to, '0x313ce567', reader()).catch(() => {});
  await assert.rejects(wrongSlot.call(world.calls[1].to, world.calls[1].data, swapped), /did not answer/);
  wrongSlot.close();
  await assert.rejects(quiet.call(c.to, c.data, reader(), { rounds: 0 }), TypeError);
  quiet.close();
  const short = evm.world(world.header, world.chainId);
  await assert.rejects(short.call(world.calls[1].to, world.calls[1].data, reader(), { rounds: 1 }), EvmError);
  short.close();
});

test('the context comes from a verified header; a header without its fields is refused', () => {
  const ctx = context(world.header, 1);
  assert.equal(ctx.stateRoot, world.header.stateRoot);
  assert.equal(ctx.coinbase, world.header.beneficiary);
  assert.equal(ctx.prevRandao, world.header.mixHash);
  assert.throws(() => context({ ...world.header, stateRoot: undefined }, 1), TypeError);
  // blocks1.mjs gives the base fee as a bigint: carried as hex, and the world opens.
  const big = { ...world.header, baseFeePerGas: BigInt(world.header.baseFeePerGas) };
  assert.equal(context(big, 1).baseFee, world.header.baseFeePerGas);
  evm.world(big, world.chainId).close();
  // The slot number goes only with a header that has one (from Amsterdam on).
  assert.equal('slotNumber' in ctx, false);
  assert.equal('slotNumber' in context({ ...world.header, slotNumber: null }, 1), false);
  // The page's end of the handoff only (the module's end: `context` in evm's tests).
  // The fixture's block is before Amsterdam, where the pinned executor takes no slot number,
  // so no call is made in this world.
  const withSlot = { ...world.header, slotNumber: 13_000_000 };
  assert.equal(context(withSlot, 1).slotNumber, '0xc65d40');
  evm.world(withSlot, world.chainId).close();
  assert.throws(() => context({ ...world.header, slotNumber: 'x' }, 1), TypeError);
  // The excess blob gas likewise, from Cancun on.
  assert.equal(ctx.excessBlobGas, '0x' + world.header.excessBlobGas.toString(16));
  for (const none of [null, undefined]) {
    assert.equal('excessBlobGas' in context({ ...world.header, excessBlobGas: none }, 1), false);
  }
  assert.throws(() => context({ ...world.header, excessBlobGas: 'x' }, 1), TypeError);
  // A block before the Merge: its DIFFICULTY could not be answered.
  assert.throws(() => evm.world({ ...world.header, difficulty: 1n }, 1), EvmError);
  for (const k of ['difficulty', 'baseFeePerGas']) {
    assert.throws(() => context({ ...world.header, [k]: undefined }, 1), TypeError, k);
  }
  // The chain ID in any form BigInt takes, as the other readers.
  for (const id of [100, 100n, '100']) assert.equal(context(world.header, id).chainId, '0x64');
  // A context the module cannot read is refused.
  assert.throws(() => evm.world({ ...world.header, number: 'x' }, 1));
});

// ENS lookups (evm/src/ens.rs) over mainnet state recorded at one block
// (evm/tests/ens-mainnet.json, `record_ens_fixture` in evm/src/ens_tests.rs):
// each comes to what the Rust replay of the same fixture comes to.
const ens = JSON.parse(readFileSync(`${repo}evm/tests/ens-mainnet.json`, 'utf8'));

function ensReader(log = []) {
  const acc = new Map(ens.accounts.map((a) => [a.address, a.account]));
  const sto = new Map(ens.storage.map((s) => [`${s.address}:${s.slot}`, s.value]));
  const cod = new Map(ens.code.map((c) => [c.hash, c.code]));
  return async (needs) => {
    log.push(needs);
    const got = needs.accounts.map((address) => {
      assert.ok(acc.has(address), `the fixture holds ${address}`);
      return { address, account: acc.get(address) };
    });
    const hashes = new Set(got.filter((a) => a.account && cod.has(a.account.codeHash)).map((a) => a.account.codeHash));
    for (const { hash } of needs.code) hashes.add(hash);
    return {
      stateRoot: ens.header.stateRoot,
      accounts: got,
      slots: needs.slots.map(({ address, slot }) => {
        assert.ok(sto.has(`${address}:${slot}`), `the fixture holds ${address}:${slot}`);
        return { address, slot, value: BigInt(sto.get(`${address}:${slot}`)) };
      }),
      code: [...hashes].map((h) => cod.get(h)),
    };
  };
}

test('ENS lookups give what the Rust replay of the same mainnet state gives', async () => {
  const w = evm.world(ens.header, ens.chainId);
  for (const { lookup, outcome } of ens.lookups) {
    const got = lookup.kind === 'address' ? await w.ensAddress(lookup.name, ensReader())
      : lookup.kind === 'name' ? await w.ensName(lookup.address, ensReader())
        : await w.ensRecord(lookup.name, { kind: lookup.kind, key: lookup.key }, ensReader());
    assert.deepEqual(got, outcome, JSON.stringify(lookup));
  }
  // Asked again, a lookup reads nothing.
  const log = [];
  assert.deepEqual(await w.ensAddress('vitalik.eth', ensReader(log)), { status: 'done', address: '0xd8da6bf26964af9d7eed9e03e53415d37aa96045' });
  assert.equal(log.length, 0);
  w.close();
});

test('an ENS lookup on a chain without a name tree, or with too few rounds, is an EvmError', async () => {
  const other = evm.world(ens.header, 1337);
  await assert.rejects(other.ensAddress('vitalik.eth', ensReader()), (e) => e instanceof EvmError && /no name service/.test(e.message));
  await assert.rejects(other.ensName('0x' + '11'.repeat(20), ensReader()), (e) => e instanceof EvmError && /no name service/.test(e.message));
  other.close();
  const short = evm.world(ens.header, ens.chainId);
  await assert.rejects(short.ensAddress('nick.eth', ensReader(), { rounds: 2 }), (e) => e instanceof EvmError && /no answer in 2 runs/.test(e.message));
  await assert.rejects(short.ensAddress('', ensReader()), TypeError);
  await assert.rejects(short.ensName('0x12', ensReader()), TypeError);
  await assert.rejects(short.ensRecord('x.eth', { kind: 'text' }, ensReader()), TypeError);
  await assert.rejects(short.ensRecord('x.eth', { kind: 'abi' }, ensReader()), TypeError);
  short.close();
});
