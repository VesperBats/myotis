// What tx1.mjs and addr1.mjs share: the two indexes have the same heads, slices and paged
// buckets (docs/address-index.md, docs/tx-index.md). `SlicedIndex` reads the origin and
// heads and caches slice descriptors; `searchSorted` is the binary search over a paged bucket.
// The module checks every record (`myotis_swarm_reader::addr::read`, `tx1::read`).

import { VerifyError, bytes } from './e2s.mjs';
import { Missing, newestUpdate, readSoc } from './swarm.mjs';

const KIND = { origin: 0, head: 1, slice: 2, bucket: 3 };
const UNIT_BLOCKS = 64;
/** Slice descriptors kept (a head reads a few dozen at most). */
const SLICES_KEPT = 512;
/**
 * The most pages of a paged bucket read for one key. A page follows only while it starts with
 * the key's 8-byte fingerprint, so an honest bucket gives two or three; without a bound, a
 * bucket naming a file of one page repeated would be read to its end. The order of the pages
 * would not show it: addr1 records of one fingerprint may follow each other.
 */
export const RUN_MAX = 16;

export class SlicedIndex {
  /** `name` is the dataset, `'tx1'` or `'addr1'`: its exports are `<name>_identifier`, …. */
  constructor(e2s, src, { chainId, owner }, name) {
    this.e2s = e2s;
    this.src = src;
    this.chainId = chainId;
    this.owner = owner;
    this.name = name;
    this._origin = null;
    this._head = null;
    // Slice descriptors' payloads by `level:index`, as promises (reads made together share
    // one): signed and immutable, the same for every head of the index; the module checks
    // one against the index's start and the key at every use.
    this._slices = new Map();
  }

  _json(inputs, f) {
    return this.e2s._json(this.e2s._call(inputs, f));
  }

  _x(f) {
    return this.e2s.x[`${this.name}_${f}`];
  }

  _soc(kind, { n = 0, level = 0, index = 0, bucket = 0 }, what) {
    const id = this.e2s._call([], () =>
      this._x('identifier')(BigInt(this.chainId), KIND[kind], BigInt(n), level, index, bucket),
    );
    return readSoc(this.e2s, this.src, id, this.owner, `${this.name} ${what}`);
  }

  /** The origin, read once: calls made together share the read; a failed one is read again. */
  #originRecord() {
    this._origin ??= (async () => {
      const payload = await this._soc('origin', {}, 'origin');
      const o = this._json([payload], (p, n) => this._x('origin')(p, n));
      return { payload, head: { ...o, settled: null } };
    })().catch((e) => {
      this._origin = null;
      throw e;
    });
    return this._origin;
  }

  /** `{ firstUnit, firstBlock, n0 }`, read once. */
  async origin() {
    const { head } = await this.#originRecord();
    return { firstUnit: head.firstUnit, firstBlock: head.firstBlock, n0: head.units };
  }

  /** Head update `n` checked against the origin, or `null` when it is not there. */
  async #probe(n) {
    const origin = await this.#originRecord();
    if (n === 0) return origin;
    let payload;
    try {
      payload = await this._soc('head', { n }, `head:${n}`);
    } catch (e) {
      if (e instanceof Missing) return null;
      throw e;
    }
    const head = this._json([origin.payload, payload], (o, ol, p, pl) => this._x('head')(o, ol, BigInt(n), p, pl));
    return { payload, head };
  }

  /**
   * The newest head at or below the aim for block `n` (docs/wasm-readers.md, *tx1*: the light
   * client's finalized block, or `trusted.number` for an ended dataset): update
   * `⌊(n + 1) / 64⌋ − N0`, searched back as `newest_update` does, never below the last head
   * this object found. `settled` says why it stopped below the aim (`null` at the aim), or,
   * for a block below the origin's last, that the origin reaches past it.
   */
  async head(n) {
    const origin = await this.#originRecord();
    const units = Math.floor((n + 1) / UNIT_BLOCKS);
    if (units < origin.head.units) {
      return { ...origin.head, settled: `the index's first head reaches block ${origin.head.lastBlock}, past block ${n}` };
    }
    const aim = units - origin.head.units;
    const last = this._head && this._head.head.n <= aim ? this._head : null;
    const floor = last ? last.head.n : 0;
    const found = await newestUpdate(aim, floor, (k) => (last && k === last.head.n ? last : this.#probe(k)));
    // Update 0 is the origin, which exists: the search ends there at the latest.
    const { value } = found;
    const settled = found.missed ? `head update ${aim} is not there yet` : null;
    if (!this._head || value.head.n >= this._head.head.n) this._head = value;
    return { ...value.head, settled };
  }

  /**
   * Slice `[level, index]`'s descriptor for an index from `firstUnit`, checked by the module
   * with `key` (the hash or address looked up, whose bucket it adds): `{ ...fields, payload }`.
   */
  async _slice([level, index], firstUnit, key) {
    const id = `${level}:${index}`;
    let read = this._slices.get(id);
    if (read) {
      // Most recently used last: a slice every head keeps is not the first dropped.
      this._slices.delete(id);
      this._slices.set(id, read);
    } else {
      // A reader following new heads meets new slices without end: keep a bounded number,
      // dropping the least recently used.
      if (this._slices.size >= SLICES_KEPT) this._slices.delete(this._slices.keys().next().value);
      read = this._soc('slice', { level, index }, `slice:${id}`);
      this._slices.set(id, read);
      read.catch(() => {
        if (this._slices.get(id) === read) this._slices.delete(id);
      });
    }
    const payload = await read;
    const s = this._json([key, payload], (k, _, p, n) => this._x('slice')(level, index, BigInt(firstUnit), k, p, n));
    return { ...s, payload };
  }

  /** Bucket `s.bucket` of slice `s` (from `_slice`), its verified payload. */
  _bucket(s) {
    return this._soc('bucket', { level: s.level, index: s.index, bucket: s.bucket }, `bucket:${s.level}:${s.index}:${s.bucket}`);
  }

  /**
   * The root of a file a record names, checked to hold `pages` pages (by the size its root
   * chunk proves): a mismatch is the publisher's bug, not "nothing found". With `pages`
   * `null`, returns the page count the size gives.
   */
  async _pagesFile(ref, pages, what) {
    const root = bytes(ref, 32);
    const wire = await this.src.chunk(root, 'cac');
    if (!wire) throw new Missing(`the root chunk of ${what} (${ref}) is not there`);
    const span = this.e2s.checkedFileChunk(wire, root).span;
    const count = Number((span + 4095n) / 4096n);
    if (span === 0n) throw new VerifyError(`${what} (${ref}) is empty`);
    if (pages !== null && count !== pages) {
      throw new VerifyError(`${what} (${ref}) is ${span} bytes, its record says ${pages} pages`);
    }
    return { root, pages: count };
  }
}

/**
 * The binary search over the `pages` pages of a paged bucket: `at(i)` reads and checks page
 * `i` and returns `{ first, found }`, `first` (from the module) −1, 0 or 1 as the page's first
 * fingerprint is below, equal to or above the key's. Finds the last page that starts below
 * the key (or page 0), then reads it and the following pages while they start with the key's
 * fingerprint, and returns what they found, in page order. A run of more than `RUN_MAX` such
 * pages is refused.
 */
export async function searchSorted(pages, at) {
  const seen = new Map();
  const page = async (i) => {
    if (!seen.has(i)) seen.set(i, await at(i));
    return seen.get(i);
  };
  // Invariant: every page below `lo` starts below the key, every page from `hi` on does not.
  let lo = 0;
  let hi = pages;
  while (lo < hi) {
    // Not `>> 1`: a record's page count is a u32, and that shift is signed 32-bit.
    const mid = Math.floor((lo + hi) / 2);
    if ((await page(mid)).first < 0) lo = mid + 1;
    else hi = mid;
  }
  const out = [];
  for (let i = Math.max(lo - 1, 0); i < pages; i++) {
    const p = await page(i);
    if (i >= lo && p.first !== 0) break;
    if (i - lo >= RUN_MAX) throw new VerifyError(`more than ${RUN_MAX} pages of a bucket start with one fingerprint`);
    out.push(...p.found);
  }
  return out;
}
