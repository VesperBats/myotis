// tx1 in the browser (docs/wasm-readers.md, *tx1*): which block holds a transaction, as the
// index claims it, then verified with blocks1. The module checks and decodes every record
// (`myotis_swarm_reader::tx1`); this file reads what the lookup needs and chooses the order.

import { VerifyError, bytes, hex } from './e2s.mjs';
import { StaleSummaries } from './blocks1.mjs';
import { SlicedIndex, searchSorted } from './sliced.mjs';
import { FileTooLarge, Missing, readLeaf } from './swarm.mjs';

export { Missing };

/** `origin()` and `head(n)` are `SlicedIndex`'s, shared with addr1. */
export class Tx1 extends SlicedIndex {
  constructor(e2s, src, { chainId, owner }) {
    super(e2s, src, { chainId, owner }, 'tx1');
  }

  /** The candidates of one slice for `t`: its bucket, and for a paged one its pages. */
  async #sliceCandidates(id, firstUnit, t) {
    const s = await this._slice(id, firstUnit, t);
    const payload = await this._bucket(s);
    const hit = this._json([s.payload, t, payload], (sp, sn, h, _, p, n) => this.e2s.x.tx1_candidates(sp, sn, h, p, n));
    if (hit.candidates) return hit.candidates;
    // The file's size against the bucket's page count, as the tool's `lookup::find` checks it.
    const name = `tx1 pages of slice ${s.level}:${s.index}`;
    const { root } = await this._pagesFile(hit.pagesRef, hit.pages, name);
    return searchPages(this.e2s, s.payload, t, hit.pages, (i) => readLeaf(this.e2s, this.src, root, i, name));
  }

  /**
   * Where the index says transaction `hash` is: `[{ block, position }]`, newest first, from
   * every slice `head` reads (in parallel). Index claims, not verified: `find()` verifies them.
   */
  async candidates(hash, head) {
    const t = bytes(hash, 32);
    const per = await Promise.all(head.slices.map((id) => this.#sliceCandidates(id, head.firstUnit, t)));
    return per.flat().sort((a, b) => b.block - a.block || b.position - a.position);
  }

  /**
   * Transaction `hash` verified with blocks1: `{ header, body, tx, position }` for the newest
   * candidate whose block's transaction at its position hashes to `hash`; else `{ unverified,
   * outside, unreadable }` when candidates were skipped (above `trusted.number`, below
   * blocks1's first block, or whose block could not be checked: `Missing`, `StaleSummaries`,
   * `VerifyError`, `FileTooLarge`, each with its `error`), or `null` (not in
   * this window; not a proof of absence). A transaction hash is in one block only, so any
   * candidate that verifies is the answer, whatever happened to the others; none of their
   * errors is lost when nothing verifies.
   */
  async find(hash, head, blocks1, trusted) {
    if (typeof trusted?.number !== 'number') throw new TypeError('find() needs a Trusted');
    const want = hex(bytes(hash, 32));
    const { firstBlock } = await blocks1.origin();
    const unverified = [];
    const outside = [];
    const unreadable = [];
    for (const c of await this.candidates(hash, head)) {
      if (c.block > trusted.number) {
        unverified.push(c);
        continue;
      }
      if (c.block < firstBlock) {
        outside.push(c);
        continue;
      }
      let header;
      let body;
      try {
        header = await blocks1.header(c.block, trusted);
        body = await blocks1.body(header);
      } catch (e) {
        // The readers' own errors about this block; anything else (`src`'s, a trap) ends the
        // lookup. (`OutOfWindow` cannot come: the window is checked above.)
        const kinds = [Missing, StaleSummaries, VerifyError, FileTooLarge];
        if (!kinds.some((k) => e instanceof k)) throw e;
        unreadable.push({ ...c, error: e });
        continue;
      }
      // The module verified the body against the header and hashed each transaction; a
      // candidate whose transaction is another one (a fingerprint collision, a wrong record)
      // is dropped.
      const tx = body.transactions[c.position];
      if (tx && tx.hash === want) return { header, body, tx, position: c.position };
    }
    return unverified.length || outside.length || unreadable.length ? { unverified, outside, unreadable } : null;
  }
}

/**
 * The candidates for `t` in a paged bucket of the slice whose descriptor is `slicePayload`,
 * from its `pages` pages, page `i` read (and checked against the pages file) by `page(i)`:
 * a binary search for the last page whose first fingerprint is below `t`'s (or page 0), then
 * that page and the following ones while their first fingerprint equals `t`'s. The module
 * compares and decodes each page.
 */
export async function searchPages(e2s, slicePayload, t, pages, page) {
  return searchSorted(pages, async (i) => {
    const p = await page(i);
    const { first, candidates } = e2s._json(
      e2s._call([slicePayload, t, p], (sp, sn, h, _, q, n) => e2s.x.tx1_page(sp, sn, h, q, n)),
    );
    return { first, found: candidates };
  });
}
