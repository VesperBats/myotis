// The browser's EVM (evm, docs/wasm-evm.md): `eth_call` run locally over state the
// page proved, in a wasm module of its own that the page loads only when it runs a call.
// The module answers a call, or names the accounts, slots and code it needs; `call()` asks
// `read` for them, hands them in and runs the call again. It contacts no node and no RPC:
// `read` decides where state comes from (state1, proved against the block's state root).

import { load as loadModule, bytes, hex } from './e2s.mjs';

export { hex };

const u32 = (out) => new DataView(out.buffer).getUint32(0, true);
const ZERO = '0x' + '00'.repeat(20);

/** A call that the module could not run: not a revert, which is an answer. */
export class EvmError extends Error {
  constructor(message) {
    super(message);
    this.name = 'EvmError';
  }
}

/** Loads the EVM module from its bytes, a fetch Response, or a URL. */
export async function load(source) {
  return new Evm(await loadModule(source));
}

/**
 * The module's block context from `header`, a verified header as blocks1.mjs gives it:
 * its state root, number, parent hash, timestamp, base fee, beneficiary, mixHash
 * (PREVRANDAO) and gas limit; from Cancun on its excess blob gas (BLOBBASEFEE follows from
 * it) and from Amsterdam on its slot number (EIP-7843's SLOTNUM), each sent only when the
 * header has one. A call that reads BLOBBASEFEE at a header without it is an `EvmError`.
 * Its difficulty goes along too: the module refuses a block before the Merge, whose
 * DIFFICULTY it cannot answer.
 */
export function context(header, chainId) {
  for (const k of ['stateRoot', 'parentHash', 'beneficiary', 'mixHash']) {
    if (typeof header?.[k] !== 'string') throw new TypeError(`a header without ${k}`);
  }
  // Numbers as 0x hex: blocks1.mjs gives some as bigint, which JSON cannot carry.
  const num = (v, k) => {
    if (typeof v === 'string' && /^0x[0-9a-fA-F]*$/.test(v)) return v;
    if (typeof v === 'bigint' || Number.isSafeInteger(v)) return '0x' + BigInt(v).toString(16);
    throw new TypeError(`a header whose ${k} is not a number`);
  };
  return {
    stateRoot: header.stateRoot,
    number: num(header.number, 'number'),
    parentHash: header.parentHash,
    timestamp: num(header.timestamp, 'timestamp'),
    baseFee: num(header.baseFeePerGas, 'baseFeePerGas'),
    coinbase: header.beneficiary,
    prevRandao: header.mixHash,
    gasLimit: num(header.gasLimit, 'gasLimit'),
    chainId: '0x' + BigInt(chainId).toString(16),
    difficulty: num(header.difficulty, 'difficulty'),
    ...(header.excessBlobGas == null ? {} : { excessBlobGas: num(header.excessBlobGas, 'excessBlobGas') }),
    ...(header.slotNumber == null ? {} : { slotNumber: num(header.slotNumber, 'slotNumber') }),
  };
}

/** The module, and the worlds (one block's state each) made in it. */
export class Evm {
  constructor(e2s) {
    this.e2s = e2s;
  }

  #x() {
    return this.e2s.x;
  }

  /**
   * A world at the block of `header` (a verified header, `context()`), on chain `chainId`:
   * it holds what calls in it were handed, until `close()`. Throws `EvmError` for a block
   * the module cannot run calls at (one before the Merge).
   */
  world(header, chainId) {
    const c = context(header, chainId);
    const ctx = new TextEncoder().encode(JSON.stringify(c));
    let h;
    try {
      h = u32(this.e2s._call([ctx], (p, n) => this.#x().evm_new(p, n)));
    } catch (e) {
      if (e.name === 'VerifyError') throw new EvmError(e.message);
      throw e;
    }
    return new World(this, h, c.coinbase);
  }
}

/** Accounts, slots and code that `read` returns, as the module takes them. */
function items(state) {
  const account = (a) => {
    // `null` proves the account absent; anything else missing is a reader's mistake.
    if (a === undefined) throw new TypeError('an account read gave no account: null for a proved absence');
    return (
      a && {
        nonce: '0x' + BigInt(a.nonce).toString(16),
        balance: '0x' + BigInt(a.balance).toString(16),
        storageRoot: a.storageRoot,
        codeHash: a.codeHash,
      }
    );
  };
  if (typeof state?.stateRoot !== 'string') throw new TypeError('a read without the state root it was proved at');
  return {
    stateRoot: state.stateRoot,
    accounts: (state.accounts ?? []).map(({ address, account: a }) => ({ address: addr(address), account: account(a) })),
    slots: (state.slots ?? []).map(({ address, slot, value }) => ({ address: addr(address), slot: hex(bytes(slot, 32)), value: '0x' + BigInt(value).toString(16) })),
    code: (state.code ?? []).map((c) => (typeof c === 'string' ? c : hex(c))),
  };
}

/** An address in the one form the module names it: `0x`, lower-case hex. */
const addr = (a) => hex(bytes(a, 20));

/** What a round asks for, as a string to compare rounds by. */
const asked = (n) =>
  JSON.stringify([n.accounts, n.slots.map((x) => [x.address, x.slot]), n.code.map((x) => x.hash)]);

export class World {
  constructor(evm, h, coinbase) {
    this.evm = evm;
    this.h = h;
    this.coinbase = addr(coinbase);
    this.known = new Set();
    this.slots = new Set();
  }

  #x() {
    return this.evm.e2s.x;
  }

  /**
   * Hands in proved state (`read`'s answer, below), with `stateRoot`, the root it was
   * proved at: the world's, or the module refuses it. All of it or none. A refusal is an
   * `EvmError`; a read without an account or a state root a `TypeError`.
   */
  put(state) {
    const it = items(state);
    const json = new TextEncoder().encode(JSON.stringify(it));
    try {
      this.evm.e2s._call([json], (p, n) => this.#x().evm_put(this.h, p, n));
    } catch (e) {
      if (e.name === 'VerifyError') throw new EvmError(e.message);
      throw e;
    }
    for (const { address } of it.accounts) this.known.add(address);
    for (const { address, slot } of it.slots) this.slots.add(`${address}:${slot}`);
  }

  /**
   * `eth_call` of `data` to `to`, from `from` (default the zero address; both as bytes or
   * hex), over this world's state: `{status: 'done' | 'reverted', output}` (`output` `0x`
   * hex). When the module needs state it does not hold, `read(needs)` is asked for it and
   * the call runs again, at most `rounds` runs. `needs` is `{accounts, slots: [{address,
   * slot}], code: [{hash, from}]}` (read code `hash` through any account in `from`); `read`
   * resolves to `{stateRoot, accounts: [{address, account}], slots: [{address, slot,
   * value}], code: [bytes or 0x hex]}`: `stateRoot` the root it proved them at (the
   * world's), `account` `{nonce, balance, storageRoot, codeHash}` or `null` (proved
   * absent). The module takes code only for a code hash an account handed in has. `read`
   * may hand in a contract's code with its account (`State1.code()` reads both): a call
   * mostly runs the contracts it reaches, so that saves a round per contract. The first
   * round asks for the caller, the target and the block's coinbase.
   * Throws `EvmError` for a call the module cannot run, state it refuses, a round that asks
   * for what the round before asked or for an account or slot already handed in (the read
   * did not answer it), or more runs than `rounds`; `TypeError` for a read without an
   * account or a state root, or `rounds` that is not a whole number from 1.
   */
  async call(to, data, read, { from = ZERO, rounds = 16 } = {}) {
    const input = new Uint8Array(40 + bytes(data).length);
    input.set(bytes(from, 20), 0);
    input.set(bytes(to, 20), 20);
    input.set(bytes(data), 40);
    // The caller, the target and the coinbase are read by every call: ask for them at once.
    return this.#drive((p, n) => this.#x().evm_call(this.h, p, n), input, [addr(from), addr(to), this.coinbase], read, rounds);
  }

  /**
   * The address record of the ENS name `name` (normalized, ENSIP-15; the page's to do),
   * looked up in this world with Myotis's resolver walk (evm/src/ens.rs): the
   * registry, an ancestor's wildcard resolver (ENSIP-10), the resolver's `addr`. `read` and
   * `rounds` as `call()`, where a round is a run of the whole walk. Resolves to
   * `{status: 'done', address}` (`0x` hex, or null: no record), `{status: 'offchain',
   * lookup, claim}` (the resolver answers through a CCIP-Read gateway, EIP-3668: `lookup`
   * is what its `OffchainLookup` names, `{sender, urls, callData, callback, extraData}`, or
   * null; nothing is fetched), or `{status: 'invalid', reason}` (a name Myotis's walk
   * cannot DNS-encode: an empty label, a label over 63 bytes).
   * Throws as `call()`, and `EvmError` for a chain the module knows no name tree on.
   */
  async ensAddress(name, read, { rounds = 64 } = {}) {
    if (typeof name !== 'string' || name === '') throw new TypeError('a name is a non-empty string');
    const input = new TextEncoder().encode(name);
    return this.#drive((p, n) => this.#x().evm_ens_address(this.h, p, n), input, [ZERO, this.coinbase], read, rounds);
  }

  /**
   * The primary ENS name of `address` in this world: its reverse record, kept only when
   * the name's own address record is `address` again (the forward check), as Myotis's
   * `reverse_resolve` does. `{status: 'done', name}` (null: none, or a failed forward
   * check), or `{status: 'offchain', lookup, claim}` (`claim` the name whose forward check
   * went off-chain, null when the reverse record itself did). As `ensAddress()` otherwise.
   */
  async ensName(address, read, { rounds = 64 } = {}) {
    // `bytes()` refuses anything but 20 bytes or 40 hex digits, with a TypeError.
    return this.#drive((p, n) => this.#x().evm_ens_name(this.h, p, n), bytes(address, 20), [ZERO, this.coinbase], read, rounds);
  }

  /**
   * Another record of the ENS name `name` (normalized), by the same walk as
   * `ensAddress()`: `{kind: 'text', key}` for a text record (ENSIP-5), `{kind:
   * 'contenthash'}` for the content hash (ENSIP-7). `{status: 'done', text}` (a string,
   * or null: none) or `{status: 'done', contenthash}` (`0x` hex of its multicodec bytes,
   * or null), else as `ensAddress()`.
   */
  async ensRecord(name, { kind, key }, read, { rounds = 64 } = {}) {
    if (typeof name !== 'string' || name === '') throw new TypeError('a name is a non-empty string');
    if (kind !== 'contenthash' && !(kind === 'text' && typeof key === 'string' && key !== '')) {
      throw new TypeError('a record is {kind: "contenthash"} or {kind: "text", key}');
    }
    const input = new TextEncoder().encode(JSON.stringify(kind === 'text' ? { kind, name, key } : { kind, name }));
    return this.#drive((p, n) => this.#x().evm_ens_record(this.h, p, n), input, [ZERO, this.coinbase], read, rounds);
  }

  // Runs `run` on `input` until it answers, handing in what each run needs through `read`
  // (`call()`); `first` the accounts every run reads, asked for at once.
  async #drive(run, input, first, read, rounds) {
    if (!Number.isInteger(rounds) || rounds < 1) throw new TypeError(`rounds must be a whole number from 1, not ${rounds}`);
    const ask = [...new Set(first)].filter((a) => !this.known.has(a));
    if (ask.length) this.put(await read({ accounts: ask, slots: [], code: [] }));
    let last = null;
    for (let n = 1; ; n++) {
      let out;
      try {
        out = this.evm.e2s._json(this.evm.e2s._call([input], run));
      } catch (e) {
        if (e.name === 'VerifyError') throw new EvmError(e.message);
        throw e;
      }
      if (out.status !== 'needs') return out;
      // No read for a run that will not be made.
      if (n >= rounds) throw new EvmError(`no answer in ${rounds} runs`);
      // A read that does not answer: the same ask again, or an account or slot it handed in
      // already asked for once more (the module holds what it was handed).
      const now = asked(out);
      const again = [...out.accounts.filter((a) => this.known.has(a)), ...out.slots.map((x) => `${x.address}:${x.slot}`).filter((k) => this.slots.has(k))];
      if (now === last || again.length) throw new EvmError(`the read did not answer what the call asks for: ${again.length ? again.join(', ') : now}`);
      last = now;
      this.put(await read({ accounts: out.accounts, slots: out.slots, code: out.code }));
    }
  }

  /** Drops the world from the module. */
  close() {
    if (!this.evm.e2s.trapped) this.evm.e2s._call([], () => this.#x().evm_drop(this.h));
  }
}
