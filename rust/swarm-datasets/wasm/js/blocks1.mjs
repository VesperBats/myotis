// blocks1 in the browser (docs/wasm-readers.md, *blocks1*): headers verified against what
// the light client verified, bodies and receipts against their headers. The module decides
// and checks (`myotis_swarm_reader::blocks1::read`); this file reads what it asks for.

import { bytes, hex, VerifyError } from './e2s.mjs';
import { FINALITY_LOOKBACK, KIND as LC1, clock, readObject } from './lc1.mjs';
import { FileTooLarge, Missing, newestUpdate, readFile, readLeaf, readSoc } from './swarm.mjs';

export { FileTooLarge, Missing };

const KIND = { header: 11, origin: 12, group: 13, period: 14, end: 15 };

/** The largest body, receipts or group file read whole (`MAX_FILE` of eth2swarm's `src/blocks1/read.rs`). */
const MAX_FILE = 64 << 20;

/** A block before the dataset's first block, or after the trusted one. */
export class OutOfWindow extends Error {
  constructor(message) {
    super(message);
    this.name = 'OutOfWindow';
  }
}

/**
 * A period whose record is out (or in which the dataset ended) that the `historical_summaries`
 * handed over do not list yet: check them again and retry.
 */
export class StaleSummaries extends Error {
  constructor(message, period) {
    super(message);
    this.name = 'StaleSummaries';
    this.period = period;
  }
}

// The module writes values that can pass 2^53 as `0x` hex; these turn them into `bigint`.
const big = (x) => (typeof x === 'string' ? BigInt(x) : x);
const toBig = (o, keys) => {
  for (const k of keys) if (k in o) o[k] = big(o[k]);
  return o;
};
const headerOut = (h) => toBig(h, ['difficulty', 'baseFeePerGas']);
const txOut = (t) => {
  toBig(t, ['nonce', 'value', 'gasPrice', 'maxFeePerGas', 'maxPriorityFeePerGas', 'maxFeePerBlobGas', 'chainId']);
  t.authorizations?.forEach((a) => toBig(a, ['chainId', 'nonce']));
  return t;
};
const bodyOut = (b) => {
  b.transactions.forEach(txOut);
  b.withdrawals.forEach((w) => toBig(w, ['index', 'validatorIndex', 'amount']));
  return b;
};
const receiptOut = (r) => toBig(r, ['effectiveGasPrice']);

const u32 = (out) => new DataView(out.buffer).getUint32(0, true);

/** What every check of one `Blocks1` ends at (`Blocks1.trust`). */
export class Trusted {
  constructor(reader, handle, number, hash) {
    this.reader = reader;
    this.h = handle;
    this.number = number;
    this.hash = hash;
    /** The reader that holds the trusted block, if another one (`Blocks1._under`). */
    this.newer = null;
  }

  /** Newer `blockSummaryRoots` (from `checkSummaries`), after a `StaleSummaries`. */
  summaries(roots) {
    const e2s = this.reader.e2s;
    const flat = new Uint8Array(32 * roots.length);
    roots.forEach((r, i) => flat.set(bytes(r, 32), 32 * i));
    e2s._call([flat], (p, n) => e2s.x.b1_summaries(this.h, p, n));
  }

  /** Frees it in the module; nothing after a trap, whose error a caller's cleanup must not replace. */
  drop() {
    const e2s = this.reader.e2s;
    if (e2s.trapped) return;
    e2s._call([], () => e2s.x.b1_drop(this.h));
  }
}

export class Blocks1 {
  constructor(e2s, src, { chainId, owner }) {
    this.e2s = e2s;
    this.src = src;
    this.chainId = chainId;
    this.owner = owner;
    this._origin = null;
  }

  #id(kind, key = 0) {
    return this.e2s._call([], () => this.e2s.x.blocks1_identifier(BigInt(this.chainId), kind, BigInt(key)));
  }

  /** A `Trusted` serves only the reader that made it (another owner's or chain's records). */
  #mine(trusted) {
    if (trusted?.reader !== this) throw new TypeError('a Trusted made by another Blocks1');
  }

  #json(inputs, f) {
    return this.e2s._json(this.e2s._call(inputs, f));
  }

  #soc(kind, key, name) {
    return readSoc(this.e2s, this.src, this.#id(kind, key), this.owner, `blocks1 ${name}`);
  }

  #headerPayload(n) {
    return this.#soc(KIND.header, n, `hdr:${n}`);
  }

  /** `{firstBlock, firstBlockHash}`, read once. */
  async origin() {
    if (!this._origin) {
      const p = await this.#soc(KIND.origin, 0, 'origin');
      this._origin = this.#json([p], (a, n) => this.e2s.x.blocks1_origin(a, n));
    }
    return this._origin;
  }

  async #trusted(number, hash, ended, payload) {
    const { firstBlock } = await this.origin();
    const out = this.e2s._call([bytes(hash, 32), payload], (hp, _, p, n) =>
      this.e2s.x.b1_trust(BigInt(this.chainId), BigInt(number), hp, ended ? 1 : 0, BigInt(firstBlock), p, n),
    );
    return new Trusted(this, u32(out), number, hash);
  }

  /** The block `F` the light client's state names, if blocks1 holds it; else `null`. */
  async _fromFinalized(number, hash) {
    if (number === null || number === undefined) return null;
    let payload;
    try {
      payload = await this.#headerPayload(number);
    } catch (e) {
      if (e instanceof Missing) return null;
      throw e;
    }
    return this.#trusted(number, hash, false, payload);
  }

  /**
   * What every check ends at (docs/wasm-readers.md, `trust`): `synced` is `sync()`'s answer
   * from lc1.mjs. Returns `{trusted, behind, ended}`.
   *
   * A finalized header of Gloas names its execution block by hash only, and no record here
   * leads from the hash to the number: it is passed over, as a block that is not held, for an
   * older finality record, then the walked state's own block, then an ended dataset. An error
   * says so when there is none of them.
   */
  async trust(synced, { lc1Owner, summaries, now }) {
    const t0 = await this._fromFinalized(synced.state.blockNumber, synced.state.blockHash);
    if (t0) {
      if (summaries) keepOrDrop(t0, () => t0.summaries(summaries));
      return { trusted: t0, behind: false, ended: false };
    }
    const e2s = this.e2s;
    const spec = e2s.chain(this.chainId);
    const t = clock(spec, now);
    // Older finality records, each checked by a light client restored afresh from the walked
    // state (applying a newer one would rotate the store away from an older one's committee);
    // the record's own finalized block is taken from what the module verified of it.
    const walked = (() => {
      const c = e2s.restore(this.chainId, synced.walked);
      try {
        return c.state();
      } finally {
        c.drop();
      }
    })();
    const epochsPerPeriod = spec.slotsPerPeriod / spec.slotsPerEpoch;
    // Below the record `sync()` applied, whose block was just found missing; without one,
    // below the records `sync()` already found wanting (docs/wasm-readers.md, `trust`). The
    // floor is the first epoch of the walked state's period: it verifies every record from
    // there to the aim, so a miss within is "not held", never a refusal stepped past.
    const aim = synced.finality ? synced.finality.epoch - 1 : t.epoch - FINALITY_LOOKBACK - 1;
    const floor = Math.min(walked.period * epochsPerPeriod, aim);
    const lc1 = { chainId: this.chainId, owner: lc1Owner };
    let hashOnly = synced.state.blockNumber === null || walked.blockNumber === null;
    const found = await newestUpdate(aim, floor, async (epoch) => {
      let f;
      try {
        f = await readObject(e2s, this.src, lc1, LC1.finality, epoch);
      } catch (err) {
        if (err instanceof Missing) return null;
        throw err;
      }
      const c = e2s.restore(this.chainId, synced.walked);
      let fin;
      try {
        fin = c.applyFinality(epoch, t.slot, f);
      } catch (err) {
        if (err.name === 'VerifyError') return null;
        throw err;
      } finally {
        c.drop();
      }
      if (fin.blockNumber === null) {
        hashOnly = true;
        return null;
      }
      try {
        return { number: fin.blockNumber, hash: fin.blockHash, payload: await this.#headerPayload(fin.blockNumber) };
      } catch (err) {
        if (err instanceof Missing) return null;
        throw err;
      }
    });
    const behind = async (tr) => {
      if (summaries) keepOrDrop(tr, () => tr.summaries(summaries));
      return { trusted: tr, behind: true, ended: false };
    };
    if (found) return behind(await this.#trusted(found.value.number, found.value.hash, false, found.value.payload));
    // The block the walked state itself finalized (a returning visit's saved one): verified
    // already, no record to read.
    const own = await this._fromFinalized(walked.blockNumber, walked.blockHash);
    if (own) return behind(own);
    const q = Math.floor(synced.state.finalizedSlot / spec.slotsPerPeriod);
    try {
      return { trusted: await this._ended(summaries, q), behind: true, ended: true };
    } catch (err) {
      // Only "no end record" leaves Gloas as the reason; an end record that is there says more.
      if (!hashOnly || !err.noEnd) throw err;
      throw new Error('the light client names its execution block by hash only (Gloas), which is not supported yet, and no older block it verified is held', { cause: err });
    }
  }

  /**
   * A `Trusted` for this owner's records of closed periods, from the block `{number, hash}` that
   * another blocks1 reader (`newer`) holds and the light client verified, for a dataset that is
   * still being uploaded and has no end record yet. Those records are checked as always,
   * through their period record against `summaries`; the block only says which periods are
   * closed. `firstBlock`: where the dataset starts, as it may have no origin record yet.
   * From Gloas on the proof of the last block held here lies with `newer`, which has the next
   * block: `header()` reads it there.
   */
  async _under(newer, { number, hash }, summaries, firstBlock) {
    this._origin ??= { firstBlock, firstBlockHash: null };
    const tr = await this.#trusted(number, hash, false, await newer._headerPayload(number));
    tr.newer = newer;
    keepOrDrop(tr, () => tr.summaries(summaries));
    return tr;
  }

  /** Header record `n`'s payload: the owner's (its signature is checked), and no more than that. */
  _headerPayload(n) {
    return this.#headerPayload(n);
  }

  /** An ended dataset's last block, through its period record and the summaries. */
  async _ended(summaries, q) {
    const e2s = this.e2s;
    let endPayload;
    try {
      endPayload = await this.#soc(KIND.end, 0, 'end');
    } catch (e) {
      // `noEnd`: no end record either, the last thing `trust()` reads; a caller tells this
      // "not there yet" from the other misses of a dataset that is there.
      if (e instanceof Missing) e.noEnd = true;
      throw e;
    }
    const end = this.#json([endPayload], (p, n) => e2s.x.blocks1_end(p, n));
    // The summaries of the light client's finalized period `q` list the periods before it.
    if (q <= end.lastPeriod) {
      // `end`: what the record names, for a page that says when it can verify it.
      throw Object.assign(
        new Missing(`blocks1 ended in period ${end.lastPeriod}, which the light client has not finalized past yet: sync again later`),
        { end: { lastBlock: end.lastBlock, lastPeriod: end.lastPeriod } },
      );
    }
    if (!summaries) throw new StaleSummaries(`blocks1 ended in period ${end.lastPeriod}: the summaries are needed`, end.lastPeriod);
    const header = await this.#headerPayload(end.lastBlock);
    const view = this.#json([header], (p, n) => e2s.x.blocks1_header(BigInt(this.chainId), BigInt(end.lastBlock), p, n));
    // As the tool's reader: the end record's period is its last block's, before it decides
    // anything. Before Capella no summaries list it, ever; past the summaries given, they are
    // stale, said before the period record is read.
    if (view.period !== end.lastPeriod) {
      throw new VerifyError(`the end record names period ${end.lastPeriod} for block ${end.lastBlock}, which is in period ${view.period}`);
    }
    const capella = e2s.chain(this.chainId).capellaPeriod;
    if (end.lastPeriod < capella) throw new VerifyError(`blocks1 ended in period ${end.lastPeriod}, before Capella`);
    if (end.lastPeriod - capella >= summaries.length) {
      throw new StaleSummaries(`blocks1 ended in period ${end.lastPeriod}, which the summaries do not list yet`, end.lastPeriod);
    }
    const periodPayload = await this.#soc(KIND.period, end.lastPeriod, `period:${end.lastPeriod}`);
    const period = this.#json([periodPayload], (p, n) => e2s.x.blocks1_period(BigInt(end.lastPeriod), p, n));
    const leafIndex = new DataView(e2s._call([], () => e2s.x.blocks1_entry_leaf(BigInt(view.slot))).buffer).getBigUint64(0, true);
    const leaf = await readLeaf(e2s, this.src, bytes(period.proofsRef, 32), leafIndex, `blocks1 period ${end.lastPeriod} proofs`);
    const flat = new Uint8Array(32 * summaries.length);
    summaries.forEach((r, i) => flat.set(bytes(r, 32), 32 * i));
    const r = this.#json([endPayload, header, periodPayload, leaf, flat], (a, an, b, bn, c, cn, d, dn, f, fn) =>
      e2s.x.blocks1_check_end(BigInt(this.chainId), a, an, b, bn, c, cn, d, dn, f, fn),
    );
    if (r.stale) throw new StaleSummaries(`blocks1 ended in period ${end.lastPeriod}, which the summaries do not list yet`, end.lastPeriod);
    const tr = await this.#trusted(r.blockNumber, r.blockHash, true, header);
    keepOrDrop(tr, () => tr.summaries(summaries));
    return tr;
  }

  /**
   * Header record `n + 1`'s payload, which a Gloas block `n` is proven through, and the reader
   * whose records the proof goes on with: this one, or the trusted block's if only it holds
   * the record.
   */
  async #child(n, trusted) {
    try {
      return { payload: await this.#headerPayload(n + 1), from: this };
    } catch (e) {
      if (!(e instanceof Missing)) throw e;
      if (trusted.newer) {
        try {
          return { payload: await trusted.newer.#headerPayload(n + 1), from: trusted.newer };
        } catch (e2) {
          if (!(e2 instanceof Missing)) throw e2;
        }
      }
      throw new Missing(`block ${n} is a Gloas block, proven through header record ${n + 1}, which is not there (${e.message})`);
    }
  }

  /**
   * Block `n`'s header, verified against `trusted` (docs/wasm-readers.md, `Header`). `payload`
   * and `childPayload`: header records `n`'s and `n + 1`'s, if the caller has read them.
   */
  async header(n, trusted, payload, childPayload) {
    this.#mine(trusted);
    const e2s = this.e2s;
    const { firstBlock } = await this.origin();
    if (n < firstBlock || n > trusted.number) {
      throw new OutOfWindow(`block ${n} is outside blocks ${firstBlock} to ${trusted.number}`);
    }
    payload ??= await this.#headerPayload(n);
    const view = this.#json([payload], (p, len) => e2s.x.blocks1_header(BigInt(this.chainId), BigInt(n), p, len));
    let route = this.#json([payload], (p, len) => e2s.x.b1_route(trusted.h, BigInt(n), p, len));
    // A Gloas block is proven by the entry of the next block's slot (docs/blocks1.md,
    // "Gloas"): that block's header record, which exists below the trusted block, says where.
    let child = null;
    // Whose records the proof is read from. Every one is checked the same, whoever's it is.
    let from = this;
    if (route.route === 'child') {
      if (childPayload) child = childPayload;
      else ({ payload: child, from } = await this.#child(n, trusted));
      route = this.#json([payload, child], (a, an, b, bn) => e2s.x.b1_route_child(trusted.h, BigInt(n), a, an, b, bn));
    }
    let by;
    if (route.route === 'period') {
      const pp = await from.#soc(KIND.period, route.period, `period:${route.period}`);
      const period = this.#json([pp], (p, len) => e2s.x.blocks1_period(BigInt(route.period), p, len));
      const leaf = await readLeaf(e2s, from.src, bytes(period.proofsRef, 32), route.leaf, `blocks1 period ${route.period} proofs`);
      if (child) {
        e2s._call([payload, child, pp, leaf], (a, an, b, bn, c, cn, d, dn) =>
          e2s.x.b1_check_period_child(trusted.h, BigInt(n), a, an, b, bn, c, cn, d, dn),
        );
      } else {
        e2s._call([payload, pp, leaf], (a, an, b, bn, c, cn) => e2s.x.b1_check_period(trusted.h, BigInt(n), a, an, b, bn, c, cn));
      }
      by = 'period';
    } else if (route.route === 'stale') {
      throw new StaleSummaries(`period ${route.period}, whose record proves block ${n}, has its record out, but the summaries do not list it`, route.period);
    } else if (route.route === 'outOfWindow') {
      throw new OutOfWindow(`block ${n} is outside the window`);
    } else {
      for (;;) {
        const step = child
          ? this.#json([payload, child], (a, an, b, bn) => e2s.x.b1_walk_child(trusted.h, BigInt(n), a, an, b, bn))
          : this.#json([payload], (p, len) => e2s.x.b1_walk(trusted.h, BigInt(n), p, len));
        if (step.need === 'done') break;
        if (step.need === 'group') {
          const g = step.group;
          const gp = await from.#soc(KIND.group, g, `group:${g}`);
          const group = this.#json([gp], (p, len) => e2s.x.blocks1_group(BigInt(g), p, len));
          const file = await readFile(e2s, from.src, bytes(group.headersRef, 32), { max: MAX_FILE }, `blocks1 group ${g}`);
          e2s._call([gp, file], (a, an, b, bn) => e2s.x.b1_feed_group(trusted.h, BigInt(g), a, an, b, bn));
        } else {
          const m = step.number;
          const hp = await from.#headerPayload(m);
          e2s._call([hp], (p, len) => e2s.x.b1_feed_header(trusted.h, BigInt(m), p, len));
        }
      }
      by = 'walk';
    }
    return { ...headerOut(view), by };
  }

  /**
   * How far the publisher has got, for a page that waits on blocks1: a guess, not a
   * verified value. The newest block in `[from, to]` whose header record is there, found
   * by bisection on the assumption that header records are put in block order (the
   * follower and an export's upload both do). Each record read is the owner's (its
   * signature is checked) and names the block asked for, but its header is not checked
   * against the chain. `from` defaults to the window's first block; a `from` whose record
   * is not there falls back to it. Answers `{number, timestamp}`, or null when no record
   * in the range is there (or the origin is not).
   */
  async published(to, from) {
    let first;
    try {
      first = (await this.origin()).firstBlock;
    } catch (e) {
      if (e instanceof Missing) return null;
      throw e;
    }
    const at = async (n) => {
      try {
        return await this.#headerPayload(n);
      } catch (e) {
        if (e instanceof Missing) return null;
        throw e;
      }
    };
    const view = (n, p) => this.#json([p], (a, len) => this.e2s.x.blocks1_header(BigInt(this.chainId), BigInt(n), a, len));
    let hi = to;
    let lo = Math.max(Math.min(from ?? first, hi), first);
    if (hi < lo) return null;
    let p = await at(lo);
    if (!p && lo > first) {
      lo = first;
      p = await at(lo);
    }
    if (!p) return null;
    const top = hi === lo ? p : await at(hi);
    if (top) return { number: hi, timestamp: view(hi, top).timestamp };
    hi--;
    while (lo < hi) {
      const mid = lo + Math.ceil((hi - lo) / 2);
      const q = await at(mid);
      if (q) {
        lo = mid;
        p = q;
      } else {
        hi = mid - 1;
      }
    }
    return { number: lo, timestamp: view(lo, p).timestamp };
  }

  /** The trusted block and up to `count − 1` below it, newest first, never below the first block. */
  async recent(count, trusted) {
    this.#mine(trusted);
    const { firstBlock } = await this.origin();
    const from = Math.max(firstBlock, trusted.number - count + 1);
    const ns = [];
    for (let n = trusted.number; n >= from; n--) ns.push(n);
    const payloads = await Promise.all(ns.map((n) => this.#headerPayload(n)));
    const out = [];
    for (let i = 0; i < ns.length; i++) out.push(await this.header(ns[i], trusted, payloads[i], payloads[i - 1]));
    return out;
  }

  /**
   * The tip record of the block with hash `hash` (docs/explorer-live.md, *Head blocks*):
   * its header, refused unless it hashes to `hash`. Verified only as far as `hash` is: take
   * it from a verified optimistic update (`lc1.head()`) or a verified child's `parentHash`.
   * `body()` and `receipts()` read its body and receipts as for any header.
   */
  async tip(hash) {
    const e2s = this.e2s;
    const h = bytes(hash, 32);
    const id = e2s._call([h], (hp) => e2s.x.blocks1_tip_identifier(BigInt(this.chainId), hp));
    const payload = await readSoc(e2s, this.src, id, this.owner, `blocks1 tip:${hex(h)}`);
    return { ...headerOut(this.#json([h, payload], (hp, _, p, n) => e2s.x.blocks1_tip(hp, p, n))), by: 'tip' };
  }

  /**
   * Up to `count` blocks from the head `{blockNumber, blockHash}` (from `lc1.head()`) down,
   * newest first, each by its parent hash, stopping above `stopAt` (the newest finalized
   * block shown, whose hash the walk must reach: else a reorg or a gap, and the walk stops
   * where it is). Returns `{headers, reaches}`: `reaches` is true when the walk met
   * `stopAt`'s hash.
   */
  async tips(top, count, stopAt) {
    const out = [];
    let hash = top.blockHash;
    let reaches = false;
    while (out.length < count) {
      if (stopAt && out.length && out[out.length - 1].number === stopAt.number + 1) {
        reaches = out[out.length - 1].parentHash === stopAt.hash;
        break;
      }
      let h;
      try {
        h = await this.tip(hash);
      } catch (e) {
        if (!(e instanceof Missing)) throw e;
        // A block final by the publisher's node before the head publisher reached it has
        // no tip record, but may have its finalized one: taken if it is the block of this
        // hash. (The number follows from the child walked from.)
        const n = out.length ? out[out.length - 1].number - 1 : top.blockNumber;
        h = n === null || n === undefined ? null : await this.#byHash(n, hash);
        if (!h) break;
      }
      if (stopAt && h.number <= stopAt.number) {
        reaches = h.hash === stopAt.hash;
        break;
      }
      out.push(h);
      hash = h.parentHash;
    }
    // `count` ran out at `stopAt`'s child: its parent hash says whether the walk reaches.
    const last = out[out.length - 1];
    if (stopAt && !reaches && last?.number === stopAt.number + 1) reaches = last.parentHash === stopAt.hash;
    return { headers: out, reaches };
  }

  // `hdr:<n>` if it is there and holds the block of `hash`, as a tip; else null. Still
  // `by: 'tip'`: it is verified by the hash chain from the optimistic head, not by a
  // finality the reader verified (it is above `stopAt`).
  async #byHash(n, hash) {
    let payload;
    try {
      payload = await this.#headerPayload(n);
    } catch (e) {
      if (e instanceof Missing) return null;
      throw e;
    }
    const view = this.#json([payload], (p, len) => this.e2s.x.blocks1_header(BigInt(this.chainId), BigInt(n), p, len));
    return view.hash === hash ? { ...headerOut(view), by: 'tip' } : null;
  }

  /** The body of a verified header, checked against it; senders recovered. */
  async body(header) {
    const stored = await readFile(this.e2s, this.src, bytes(header.bodyRef, 32), { max: MAX_FILE }, `the body of block ${header.number}`);
    const file = unpack(this.e2s, header, 'body', stored);
    const body = bodyOut(this.#json([bytes(header.rlp), file], (a, an, b, bn) => this.e2s.x.blocks1_body(a, an, b, bn)));
    body.file = own(file);
    return body;
  }

  /**
   * The receipts of a verified header, with its `body` (from `body()`, or the cache: its
   * `file` is checked against the header again), as `{receipts, file}`.
   */
  async receipts(header, body) {
    if (!(body?.file instanceof Uint8Array)) throw new TypeError('receipts() takes a body body() returned');
    const stored = await readFile(this.e2s, this.src, bytes(header.receiptsRef, 32), { max: MAX_FILE }, `the receipts of block ${header.number}`);
    const file = unpack(this.e2s, header, 'receipts', stored);
    const receipts = this.#json([bytes(header.rlp), body.file, file], (a, an, b, bn, c, cn) =>
      this.e2s.x.blocks1_receipts(a, an, b, bn, c, cn),
    ).map(receiptOut);
    return { receipts, file: own(file) };
  }

  /**
   * One transaction of a verified header's block and its receipt, `{transaction, receipt}`, as
   * `body()` and `receipts()` give them: both files are read at once and checked whole, but
   * no other transaction's sender is recovered.
   */
  async transactionAt(header, index) {
    // The module's u32 would turn anything else into some position.
    if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) throw new TypeError(`a transaction's position is a whole number from 0, not ${index}`);
    const [body, receipts] = await Promise.all(
      ['body', 'receipts'].map(async (name) => {
        const what = `the ${name} of block ${header.number}`;
        return unpack(this.e2s, header, name, await readFile(this.e2s, this.src, bytes(header[`${name}Ref`], 32), { max: MAX_FILE }, what));
      }),
    );
    const out = this.#json([bytes(header.rlp), body, receipts], (a, an, b, bn, c, cn) => this.e2s.x.blocks1_tx(a, an, b, bn, c, cn, index));
    return { transaction: txOut(out.transaction), receipt: receiptOut(out.receipt) };
  }
}

/**
 * A body or receipts file as the header's record stores it, unpacked (docs/blocks1.md,
 * *Compression*): `<name>Codec` 0 is the file itself, 1 zstd frames that the module decodes to
 * exactly `<name>Length` bytes (at most 64 MiB) or refuses. A header without a codec (one held
 * from before codecs) is stored as it is. What comes out is checked against the header next.
 */
function unpack(e2s, header, name, file) {
  const codec = header[`${name}Codec`] ?? 0;
  if (codec === 0) return file;
  const length = header[`${name}Length`];
  // At most 64 MiB, as the module refuses above: never a value a u32 parameter would wrap.
  if (!Number.isInteger(length) || length < 0 || length > MAX_FILE) throw new TypeError(`${name}Length ${length} with codec ${codec}`);
  return e2s._call([file], (p, n) => e2s.x.blocks1_unpack(codec, length, p, n));
}

/** Runs `f` on a new `Trusted`, freeing it in the module if `f` throws. */
function keepOrDrop(trusted, f) {
  try {
    f();
  } catch (e) {
    try {
      trusted.drop();
    } catch {
      // The first error is the one to report.
    }
    throw e;
  }
}

/** `b` as a `Uint8Array` that owns exactly its bytes (survives structured cloning at its size). */
function own(b) {
  return b.byteOffset === 0 && b.buffer.byteLength === b.byteLength ? b : b.slice();
}

export { VerifyError, hex };
