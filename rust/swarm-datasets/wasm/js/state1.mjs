// state1 in the browser (docs/wasm-readers.md, *state1*): an account at the base's block, or
// its absence, proved against the state root of that block's verified header; and, where a
// follower publishes versions (docs/state1-versions.md), the same at any later block. At the
// base's block, and at a version that publishes them, also a contract's storage slots and its
// code (docs/state1-storage.md). The module
// runs the reader of `myotis_swarm_reader::state1::step` and asks for one record at a time; this
// file fetches each (a SOC of the dataset's owner, checked by the module) and fetches ahead
// where the step API allows it (the crown's other two parts, the bucket beside the path).

import { VerifyError, bytes, hex } from './e2s.mjs';
import { Missing, readSoc } from './swarm.mjs';

export { Missing };

const decoder = new TextDecoder();
const u32 = (out) => new DataView(out.buffer).getUint32(0, true);

/**
 * A `nibble` on a flat-cut base, which has no parts: a `TypeError` of the page's
 * configuration, and the one failed open that is kept (another try repeats it).
 */
export class NoParts extends TypeError {
  constructor(message) {
    super(message);
    this.name = 'NoParts';
  }
}

/**
 * The version at a block publishes no storage (its kind 35 record: a follower of accounts
 * only wrote it): `accountAt` reads there, `storageAt` does not. No record is missing, and
 * another source does not help; `storage()` still reads at the base's block.
 */
export class NoStorage extends Error {
  constructor(message) {
    super(message);
    this.name = 'NoStorage';
  }
}

/** The storage root of an account without storage: keccak256(rlp('')). */
const EMPTY_ROOT = '0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421';

/** The most slot reads of one `storage()` call under way at once. */
const SLOT_STEPS = 8;

/** Kinds of `state1_identifier`. */
const KIND = { crown: 1, path: 2, bucket: 3 };

export class State1 {
  /**
   * `nibble` (0 to 15, optional): the base is a part of one, holding only the keys
   * (keccak256 of the address) whose first nibble is `nibble` (docs/state1.md, *A part of the
   * base*). An address outside it is not read: a record that is not there would look the
   * same as one not stored yet.
   */
  constructor(e2s, src, { chainId, owner, nibble }) {
    if (nibble !== undefined && nibble !== null && !(Number.isInteger(nibble) && nibble >= 0 && nibble < 16)) {
      throw new TypeError(`nibble must be 0 to 15, not ${nibble}`);
    }
    this.e2s = e2s;
    this.src = src;
    this.chainId = chainId;
    this.owner = bytes(owner, 20);
    this.nibble = nibble ?? null;
    // The open base: a promise of `{h, base}`, kept until `close()`, or until the header
    // shows it wrong (another hash, or a root its records do not rebuild). A failed open is
    // forgotten too, but for `NoParts` (a nibble on a flat cut), which another try repeats.
    this.opened = null;
  }

  #x() {
    return this.e2s.x;
  }

  #json(inputs, f) {
    return this.e2s._json(this.e2s._call(inputs, f));
  }

  #id(kind, s, n) {
    return hex(this.e2s._call([], () => this.#x().state1_identifier(BigInt(this.chainId), kind, BigInt(s), n)));
  }

  /** The key of `address`: keccak256 of its 20 bytes. */
  key(address) {
    return this.e2s.keccak256(bytes(address, 20));
  }

  /** Whether the base holds `address`'s key: always, unless it is a part (`nibble`). */
  covers(address) {
    return this.#holds(this.key(address));
  }

  #holds(key) {
    return this.nibble === null || key[0] >> 4 === this.nibble;
  }

  /**
   * Runs step `h` until it is done, fetching what it asks for. `ahead(id, get)` may start
   * fetches of records the step will ask for next. Steps that share `fetched` (identifier →
   * the promise of its payload) fetch a record they all ask for once; steps that share
   * `stop` end at their next record once `stop.failed` is set. A refusal throws `VerifyError`, with
   * `over` true when it ended the step. Where a record is not there or is refused alone, the
   * step goes on if `without(id, error)` says it can.
   */
  async #drive(h, ahead, fetched = new Map(), stop = null, without = null) {
    const get = (id) => {
      let p = fetched.get(id);
      if (!p) {
        p = readSoc(this.e2s, this.src, bytes(id, 32), this.owner, `state1 record ${id}`);
        // Fetched ahead and never asked for: no unhandled rejection.
        p.catch(() => {});
        fetched.set(id, p);
      }
      return p;
    };
    for (;;) {
      // A step run beside others stops once one of them failed.
      if (stop?.failed) throw stop.error;
      const step = this.#json([], () => this.#x().s1_next(h));
      if (step.need === 'done') return step.done;
      ahead?.(step.id, get);
      try {
        const payload = await get(step.id);
        try {
          this.e2s._call([bytes(step.id, 32), payload], (i, _, p, n) => this.#x().s1_feed(h, i, p, n));
        } catch (e) {
          if (e instanceof VerifyError) e.over = this.e2s._call([], () => this.#x().s1_over(h))[0] === 1;
          throw e;
        }
      } catch (e) {
        if (!(e instanceof Missing || (e instanceof VerifyError && !e.over)) || !without?.(step.id, e)) throw e;
      }
    }
  }

  /** Drops step `h`; after a trap nothing is left to drop, and the error in flight stays. */
  #drop(h) {
    if (!this.e2s.trapped) this.e2s._call([], () => this.#x().s1_drop(h));
  }

  /** Opens the base; `onOrigin({block, blockHash})` as soon as the origin is fed. */
  async #open(onOrigin) {
    const h = u32(this.e2s._call([], () => this.#x().s1_open(BigInt(this.chainId))));
    try {
      let crown = null;
      const base = await this.#drive(h, (id, get) => {
        if (crown === null) {
          const o = this.#json([], () => this.#x().s1_origin(h));
          if (o === null) return;
          onOrigin(o);
          crown = [0, 1, 2].map((j) => this.#id(KIND.crown, o.block, j));
        }
        // Asking for crown part 0 means all three are there (the mainnet cut).
        if (id === crown[0]) for (const c of crown.slice(1)) get(c);
      });
      if (base.cut === 'flat' && this.nibble !== null) {
        throw new NoParts('a flat-cut base has no parts: leave nibble out');
      }
      return { h, base };
    } catch (e) {
      this.#drop(h);
      throw e;
    }
  }

  #opened() {
    if (!this.opened) {
      let origin;
      const o = new Promise((resolve, reject) => {
        origin = { resolve, reject };
      });
      o.catch(() => {});
      const p = this.#open(origin.resolve);
      // A later resolve does nothing: the origin came first, or the open failed before it.
      p.then(({ base }) => origin.resolve({ block: base.block, blockHash: base.blockHash }), origin.reject);
      p.origin = o;
      this.opened = p;
      p.catch((e) => {
        if (this.opened === p && !(e instanceof NoParts)) this.opened = null;
      });
    }
    return this.opened;
  }

  /**
   * The base's block and hash, `{block, blockHash}`, as soon as its origin record is read:
   * the page can ask blocks1 for that header while the rest of the base is read. Not proved
   * (as `base()`), and of the open under way: when `base()` or `account()` then fails, call
   * `origin()` again, for the next open's.
   */
  origin() {
    return this.#opened().origin;
  }

  /**
   * Forgets the open base and drops it in the module. A read under way is not hurt: `s1_read`
   * copied the base into its own step, and `account()` calls it in the same turn as it gets
   * the base, so before this drop runs (a test holds it).
   */
  #forget(p) {
    if (this.opened !== p) return;
    this.opened = null;
    // A failed open dropped its handle already. A drop that fails here is a bug nobody could
    // catch: it is logged.
    p.then(
      ({ h }) => this.#drop(h),
      () => {},
    ).catch((e) => console.error('state1: dropping a base failed', e));
  }

  /**
   * The base: `{block, blockHash, cut}` (`cut` `'mainnet'` or `'flat'`), from its origin and
   * head records and, in the mainnet cut, its crown. Not proved until `account` checks it
   * against the verified header of `block`, which the page gets with
   * `blocks1.header(block, trusted)`.
   */
  async base() {
    return (await this.#opened()).base;
  }

  /**
   * The account at `address` at the base's block, proved against `header`, the verified
   * header of that block (`blocks1.header(base.block, trusted)`, taken whole: the module
   * checks its RLP's hash against the base's and takes the state root from the same bytes):
   * `{block, blockHash, account}`, `account` `{nonce, balance, storageRoot, codeHash}`
   * (`nonce` and `balance` `bigint`) or `null` when the state proves the address absent.
   *
   * An address the base does not hold (a part, `covers`) is `{block, blockHash, outside:
   * true}`, read from nothing but the base: `header` is checked as for any address when it
   * is given, and may be left out (`null` or `undefined`; the base is then not proved).
   *
   * A record that does not verify is a `VerifyError`, and the base is kept, as for a header
   * whose RLP is not a header of the base's block. Whatever shows the base wrong forgets it,
   * so the next call opens it again: a header whose hash is not the base's (`VerifyError`),
   * a read whose records rebuilt another state root, and an open that a refused record
   * ended (both a `VerifyError` with `over`: any record from the bucket up, the crown
   * included, may be the wrong one). A record not there is `Missing`.
   * `base()` and `account()` refuse a `nibble` on a flat-cut base, which has no parts, with
   * `NoParts`.
   */
  async account(address, header) {
    return this.#account(address, header, null);
  }

  /**
   * `account()`, then, for a present account, `then(h, at)` with the done read `h`, before it
   * is dropped: slot and code reads start from it (`s1s_read`, `s1c_read`).
   */
  async #account(address, header, then) {
    const key = this.key(address);
    const p = this.#opened();
    const { h: open, base } = await p;
    const at = { block: base.block, blockHash: base.blockHash };
    if (header == null && !this.#holds(key)) return { ...at, outside: true };
    if (header?.number !== base.block || typeof header.rlp !== 'string') {
      throw new TypeError(`account() needs the verified header of block ${base.block}`);
    }
    // The module checks the header's hash against the base's and takes the state root from
    // the same bytes; another hash shows the base wrong, and the next call opens it again.
    const out = this.e2s._call([bytes(header.rlp), key], (r, rn, k) => this.#x().s1_read(open, r, rn, k));
    if (out[0] === 1) {
      this.#forget(p);
      throw new VerifyError(decoder.decode(out.slice(1)));
    }
    const h = u32(out.slice(1));
    if (!this.#holds(key)) {
      this.#drop(h);
      return { ...at, outside: true };
    }
    let reading = true;
    try {
      const prefix = ((key[0] << 24) | (key[1] << 16) | (key[2] << 8) | key[3]) >>> 0;
      const path = base.cut === 'mainnet' ? this.#id(KIND.path, base.block, prefix >>> 12) : null;
      const a = await this.#drive(h, (id, get) => {
        // A mainnet-cut read that asks for its path record reads its bucket next.
        if (id === path) get(this.#id(KIND.bucket, base.block, prefix >>> 9));
      });
      const result = {
        ...at,
        account: a && {
          nonce: BigInt(a.nonce),
          balance: BigInt(a.balance),
          storageRoot: a.storageRoot,
          codeHash: a.codeHash,
        },
      };
      // A slot or code read that ends says nothing about the base: it is not forgotten.
      if (then && a) {
        reading = false;
        Object.assign(result, await then(h, result));
      }
      return result;
    } catch (e) {
      if (reading && e.over) this.#forget(p);
      throw e;
    } finally {
      this.#drop(h);
    }
  }

  /** Runs the new step whose handle `out` holds to its end, and drops it. */
  async #step(out, f) {
    const h = u32(out);
    try {
      return await f(h);
    } finally {
      this.#drop(h);
    }
  }

  /**
   * Storage slots of the contract at `address` at the base's block (docs/state1-storage.md,
   * *Reading*): `account()`'s answer, with `slots`, a `Map` from each slot asked for (`0x`
   * hex, 32 bytes, as given) to its value (`bigint`, `0n` when it holds none), each proved
   * against the account's storage root. An absent account, or one outside a part, has no
   * `slots`: it holds no storage. Each position is read once, a step of its own, at most
   * eight at a time, fetching a record they share once; the first failure ends the rest,
   * and the base is kept whatever they find. A record that does not verify is a `VerifyError` (with
   * `over` when a large contract's records do not fit together: read the slots again from
   * another source; unlike `account()`'s, this `over` does not forget the base), one not
   * there `Missing`.
   */
  async storage(address, slots, header) {
    const asked = this.#asked(slots);
    return this.#account(address, header, (read) => this.#slots(read, asked));
  }

  /** The positions of `slots`, checked and each once: `{asked, unique}` for `#slots`. */
  #asked(slots) {
    // The positions are copied now (a caller that changes `slots` or its bytes meanwhile
    // changes nothing), and each is read once however often it is asked for.
    const unique = new Map();
    const asked = slots.map((s) => {
      const b = bytes(s, 32).slice();
      const k = hex(b);
      if (!unique.has(k)) unique.set(k, b);
      return [s, k];
    });
    return { asked, unique };
  }

  /** `{slots}` of the account that the done read `read` proved, at the block it is of. */
  async #slots(read, { asked, unique }, fetched = new Map()) {
    // One fetch per record the slots share: a small contract's companion, say. At most
    // SLOT_STEPS steps live at once (each holds a copy of the base or version and of every
    // record it is fed), a new one made as soon as one ends; the first failure ends the
    // rest at their next record. `read` is alive for the whole of this function.
    const stop = { failed: false, error: null };
    const values = new Map();
    const todo = [...unique];
    let next = 0;
    const worker = async () => {
      while (next < todo.length && !stop.failed) {
        const [k, pos] = todo[next++];
        let h;
        try {
          h = u32(this.e2s._call([pos], (p, n) => this.#x().s1s_read(read, p, n)));
          // At a version two waves, each at once: the companion and a chunk of every slice,
          // then the records of a large contract that these name.
          const known = new Set();
          let both = false;
          const ahead = (need, get) => {
            if (both || known.has(need)) return;
            const first = known.size;
            for (const id of this.#json([], () => this.#x().s1v_wave(h))) {
              known.add(id);
              get(id);
            }
            // None at the base; a second time more: the second wave.
            both = known.size === 0 || (first > 0 && known.size > first);
          };
          values.set(k, BigInt(await this.#drive(h, ahead, fetched, stop)));
        } catch (e) {
          if (!stop.failed) Object.assign(stop, { failed: true, error: e });
        } finally {
          // Its step has settled: nothing calls the module with it any more.
          if (h !== undefined) this.#drop(h);
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(SLOT_STEPS, todo.length) }, worker));
    if (stop.failed) throw stop.error;
    return { slots: new Map(asked.map(([s, k]) => [s, values.get(k)])) };
  }

  /**
   * The code of the account at `address` at the base's block: `account()`'s answer, with
   * `code` (`Uint8Array`, empty for an account without code), proved against its code hash:
   * an inline code record, or the record and the data chunks it names (one more round
   * trip), checked together. An absent account, or one outside a part, has no `code`.
   * A code record or chunk that does not verify is a `VerifyError` (with `over` when the
   * chunks do not fit the record: either may be wrong), one not there `Missing`. The base
   * is kept.
   */
  async code(address, header) {
    return this.#account(address, header, (read) => this.#code(read));
  }

  /** `{code}` of the account that the done read `read` proved. */
  #code(read, fetched = new Map()) {
    return this.#step(
      this.e2s._call([], () => this.#x().s1c_read(read)),
      async (h) => {
        // At a version the slices' small codes are searched side by side, a wave for each
        // height of their trees; at the base every wave is empty.
        const known = new Set();
        // A slice's small codes that cannot be read are given up: the code may be elsewhere. If
        // it is not, it may have been there, so that is the error to tell.
        let lost = null;
        const without = (id, e) => {
          if (this.e2s._call([bytes(id, 32)], (i) => this.#x().s1c_skip(h, i))[0] === 0) {
            // Unless the code record is a wrong one: then that is.
            if (lost && !(e instanceof VerifyError)) throw lost;
            return false;
          }
          lost ??= e;
          return true;
        };
        const c = await this.#drive(h, (need, get) => {
          if (known.has(need)) return;
          for (const id of this.#json([], () => this.#x().s1v_wave(h))) {
            known.add(id);
            get(id);
          }
        }, fetched, null, without);
        if (c.kind === 'empty') return { code: new Uint8Array(0) };
        if (c.kind === 'inline') return { code: bytes(c.code) };
        const parts = await Promise.all(
          c.chunks.map(async (address) => {
            const wire = await this.src.chunk(bytes(address, 32), 'cac');
            if (!wire) throw new Missing(`a code chunk (${address}) is not there`);
            return wire.subarray(8);
          }),
        );
        const data = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
        let o = 0;
        for (const part of parts) {
          data.set(part, o);
          o += part.length;
        }
        try {
          return { code: this.e2s._call([data], (p, n) => this.#x().s1c_chunks(h, p, n)) };
        } catch (e) {
          // The code record or a chunk is wrong, and nothing says which: read the code
          // again from another source.
          if (e instanceof VerifyError) e.over = true;
          throw e;
        }
      },
    );
  }

  /**
   * The newest ready record at or below beacon slot `slot`, stepping back at most `back`
   * slots (docs/state1-versions.md, *Which versions exist*): `{slot, block, blockHash,
   * stateRoot}`, the newest block whose version is stored (every version from the base up to
   * it included), or null when none of those slots has one. Signed by the owner, not proved:
   * a version is read only from a header the caller verified (`accountAt`).
   */
  async ready(slot, back = 8) {
    // Every slot at once: on a node without them, misses take a while each.
    const slots = [];
    for (let s = slot; s >= Math.max(0, slot - back); s--) slots.push(s);
    const reads = slots.map((s) => {
      const id = hex(this.e2s._call([], () => this.#x().s1v_ready_id(BigInt(this.chainId), BigInt(s))));
      const p = readSoc(this.e2s, this.src, bytes(id, 32), this.owner, `state1 ready record of slot ${s}`).catch((e) => {
        if (e instanceof Missing) return null;
        throw e;
      });
      p.catch(() => {});
      return p;
    });
    // The newest slot that has one; an error of a newer slot than that is thrown.
    for (const [i, s] of slots.entries()) {
      const payload = await reads[i];
      if (payload) return { slot: s, ...this.#json([payload], (p, n) => this.#x().s1v_ready(p, n)) };
    }
    return null;
  }

  /**
   * The account at `address` at the block of `header`, a header the caller verified (taken
   * whole: the state root comes from its RLP), read from that block's version
   * (docs/state1-versions.md, *Reading an account at a version*): `{block, blockHash,
   * account}` as `account()` gives it. Ask only for a block at or below a ready record's:
   * a version above it may not be stored yet. One record, the version, then one wave of
   * records fetched at once, then a few more below a split bucket. A record that does not
   * verify is a `VerifyError` (with `over` when the records rebuilt another state root); a
   * record not there is `Missing`. Reads every address, whatever `nibble` says: versions
   * stand on the whole base.
   */
  async accountAt(address, header) {
    return this.#accountAt(address, header, 'accountAt', null);
  }

  /**
   * Storage slots of the contract at `address` at the block of `header`, as `accountAt()`
   * takes it: its answer, with `slots` as `storage()` gives them, each proved against the
   * account's storage root at that block (docs/state1-storage.md, *Reading*). A version
   * that publishes no storage is `NoStorage`, unless the account has none. A record that
   * does not verify is a `VerifyError`, most often with `over`: read again from another
   * source. One not there is `Missing`.
   */
  async storageAt(address, slots, header) {
    const asked = this.#asked(slots);
    return this.#accountAt(address, header, 'storageAt', async (read, { block, account }, fetched) => {
      const has = this.e2s._call([], () => this.#x().s1v_storage(read))[0] === 1;
      if (!has && asked.unique.size > 0 && account.storageRoot.toLowerCase() !== EMPTY_ROOT) {
        throw new NoStorage(`the version of block ${block} publishes accounts only, no storage`);
      }
      return this.#slots(read, asked, fetched);
    }, asked.unique.size > 0 ? 's1v_storage_wave' : null);
  }

  /**
   * The code of the account at `address` at the block of `header`, as `accountAt()` takes
   * it: its answer, with `code` as `code()` gives it. The code of a contract created after
   * the base is there only if a follower that writes storage published the block that
   * created it: `Missing` otherwise. A code of at most 255 bytes that a block after the
   * base gave an account is in that block's slice, whose tree of small codes is searched
   * (docs/state1-storage.md, *Small codes*); any other has a code record.
   */
  async codeAt(address, header) {
    return this.#accountAt(address, header, 'codeAt', (read, _, fetched) => this.#code(read, fetched), 's1v_code_wave');
  }

  /**
   * `accountAt()`, then `then(h, at, fetched)` for a present account, as `#account` does;
   * `fetched` holds the records fetched so far, those that the module's export `ahead` lists
   * (the first a slot or code read asks for) among them.
   */
  async #accountAt(address, header, name, then, ahead = null) {
    if (!Number.isInteger(header?.number) || typeof header.rlp !== 'string') {
      throw new TypeError(`${name}() needs a verified header`);
    }
    const key = this.key(address);
    const rlp = bytes(header.rlp);
    // The block's hash from the bytes the state root comes from, never from the object.
    const blockHash = hex(this.e2s.keccak256(rlp));
    if (header.hash !== undefined && header.hash.toLowerCase() !== blockHash) {
      throw new TypeError(`${name}(): the header's hash is not its RLP's (${blockHash})`);
    }
    const h = u32(this.e2s._call([rlp, key], (r, rn, k) => this.#x().s1v_read(BigInt(this.chainId), BigInt(header.number), r, rn, k)));
    try {
      const fetched = new Map();
      let waved = false;
      const a = await this.#drive(h, (_, get) => {
        if (waved) return;
        const wave = this.#json([], () => this.#x().s1v_wave(h));
        // Before the version record is fed the wave is that record alone.
        if (wave.length < 2) return;
        waved = true;
        for (const id of wave) get(id);
        // Named by the version and the address alone: in the account's round trip.
        if (ahead) for (const id of this.#json([], () => this.#x()[ahead](h))) get(id);
      }, fetched);
      const result = {
        block: header.number,
        blockHash,
        account: a && {
          nonce: BigInt(a.nonce),
          balance: BigInt(a.balance),
          storageRoot: a.storageRoot,
          codeHash: a.codeHash,
        },
      };
      return then && a ? Object.assign(result, await then(h, result, fetched)) : result;
    } finally {
      this.#drop(h);
    }
  }

  /** Drops the open base from the module. */
  close() {
    if (this.opened) this.#forget(this.opened);
  }
}

export { VerifyError, hex };
