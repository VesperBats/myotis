// Reads every dataset reader shares: a SOC of a dataset's owner, a whole file, one leaf of a
// file. `src` is the caller's I/O (docs/wasm-readers.md, *The I/O*):
//
//   src.chunk(address, kind?)     -> Uint8Array | null   GET /chunks/<address>; null when not found;
//                                                        `kind` 'cac' for a file's chunk (a hint)
//   src.bytes(reference, length)  -> Uint8Array | null   GET /bytes/<reference>: the file, which
//                                                        the reader knows is `length` bytes
//
// Every answer is checked by the module before it is used; one that does not check throws
// `VerifyError`, one that is not there `Missing`.

import { VerifyError, hex } from './e2s.mjs';

/** A record or file that is not there (yet). */
export class Missing extends Error {
  constructor(message) {
    super(message);
    this.name = 'Missing';
  }
}

/**
 * A file larger than an object of its kind can be, its size proven by its root chunk: a
 * dataset bug, not a forged answer. (A transport's own error for an answer longer than it
 * asked for is another matter: the node's.)
 */
export class FileTooLarge extends Error {
  constructor(message) {
    super(message);
    this.name = 'FileTooLarge';
  }
}

const equal = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** The payload of `owner`'s SOC `id`, its address and signature checked. */
export async function readSoc(e2s, src, id, owner, name) {
  const address = e2s.socAddress(id, owner);
  const raw = await src.chunk(address);
  if (!raw) throw new Missing(`${name} is not there`);
  return e2s.verifySoc(raw, address, owner);
}

/**
 * The file `reference` names, checked against it. `length` is its exact size when the
 * caller knows it (a record names it); else the file's root chunk is read first and its span,
 * which the chunk's address proves, is the size: above `max` (the largest object of its kind)
 * it is refused before anything else is read, and `src.bytes` is asked for exactly that many
 * bytes, so a read queue reserves only what the file needs.
 */
export async function readFile(e2s, src, reference, { length, max }, name) {
  let size = length;
  if (size === undefined) {
    const wire = await src.chunk(reference, 'cac');
    if (!wire) throw new Missing(`the root chunk of ${name} (${hex(reference)}) is not there`);
    const span = e2s.checkedFileChunk(wire, reference).span;
    if (span > BigInt(max)) {
      throw new FileTooLarge(`${name} (${hex(reference)}) is ${span} bytes, above the ${max} an object of its kind can be`);
    }
    // A file of one chunk is all in its root chunk, checked already.
    if (span <= 4096n) return e2s.checkedFileChunk(wire, reference).payload;
    size = Number(span);
  }
  const data = await src.bytes(reference, size);
  if (!data) throw new Missing(`${name} (${hex(reference)}) is not there`);
  if (data.length !== size || !equal(e2s.fileReference(data), reference)) {
    throw new VerifyError(`${name} is not the file ${hex(reference)}`);
  }
  return data;
}

/** Leaf `index` of the file under `root`, read chunk by chunk down its tree, each checked. */
export async function readLeaf(e2s, src, root, index, name) {
  let address = root;
  let span = null;
  let offset = BigInt(index) * 4096n;
  for (;;) {
    const wire = await src.chunk(address, 'cac');
    if (!wire) throw new Missing(`a chunk of ${name} (${hex(address)}) is not there`);
    const step = e2s.fileDescend(wire, address, span, offset);
    if (step.leaf) return step.leaf;
    ({ address, span, offset } = step);
  }
}

/**
 * The newest `n` in `floor..=aim` for which `exists(n)` gives a value (not `null`), as
 * `newest_update` searches (eth2swarm's `src/addr/lookup.rs`): first `aim`, then stepping back (`aim − 1`,
 * `aim − 2`, `aim − 4`, …, never below `floor`), then bisecting the last gap. Returns `{n,
 * value, missed}` (`missed`: whether `aim` was a miss), or `null` when nothing down to
 * `floor` exists.
 */
export async function newestUpdate(aim, floor, exists) {
  let value = await exists(aim);
  if (value !== null) return { n: aim, value, missed: false };
  let missing = aim;
  let found = null;
  for (let step = 1; found === null; step *= 2) {
    const n = Math.max(aim - step, floor);
    const v = n < missing ? await exists(n) : null;
    if (v !== null) found = { n, value: v };
    else if (n <= floor) return null;
    else missing = n;
  }
  while (missing - found.n > 1) {
    const mid = found.n + Math.floor((missing - found.n) / 2);
    const v = await exists(mid);
    if (v !== null) found = { n: mid, value: v };
    else missing = mid;
  }
  return { ...found, missed: true };
}
