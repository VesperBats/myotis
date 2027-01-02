// Syncing a light client from lc1's records on Swarm, as docs/lc1.md's reader does
// (*What a reader does with it*, steps 1 to 4). The module verifies; this file decides
// what to read next. `src` is the I/O, supplied by the caller:
//
//   src.chunk(address, kind?)     -> Uint8Array | null   GET /chunks/<address>; null when not found
//   src.bytes(reference, length)  -> Uint8Array | null   GET /bytes/<reference>, a file of `length`
//                                                        bytes (swarm.mjs, docs/wasm-readers.md)
//
// Nothing `src` returns is trusted: every chunk is checked against the owner and the
// address it was asked for, every file against its reference.

import { VerifyError } from './e2s.mjs';
import { Missing, readFile, readSoc } from './swarm.mjs';

export { Missing };

export const KIND = { update: 16, finality: 17, optimistic: 18, summaries: 19, bootstrap: 20, postage: 31, fill: 34, batches: 46 };

/** How many postage intervals `postage()` steps back from the clock's (docs/lc1-postage.md). */
export const POSTAGE_LOOKBACK = 2;

/** How many epochs the freshness step steps back over before calling the publisher behind. */
export const FINALITY_LOOKBACK = 8;

/** How many slots `head()` steps back over: missed slots and a publisher a little behind. */
export const OPTIMISTIC_LOOKBACK = 8;

/** An anchor or a stored state older than the chain's weak-subjectivity bound. */
export class Stale extends Error {
  constructor(message) {
    super(message);
    this.name = 'Stale';
  }
}

/** The verified object of the lc1 record `kind` with `key`; throws `Missing` if it is not there. */
export async function readObject(e2s, src, { chainId, owner }, kind, key) {
  const id = e2s.lc1Identifier(chainId, kind, key);
  const name = `lc1 ${Object.keys(KIND).find((k) => KIND[k] === kind)}:${key}`;
  const record = e2s.lc1Record(await readSoc(e2s, src, id, owner, name), kind, key);
  if (record.object) return record.object;
  return readFile(e2s, src, record.reference, { length: record.length }, `the file of ${name}`);
}

/** The clock of `spec` (from `E2S.chain`) at unix time `now` (seconds). */
export function clock(spec, now) {
  if (!Number.isFinite(now)) throw new TypeError(`the clock is not a number: ${now}`);
  if (now < spec.genesisTime) throw new Error('the clock is before genesis');
  const slot = Math.floor((now - spec.genesisTime) / spec.secondsPerSlot);
  return {
    slot,
    epoch: Math.floor(slot / spec.slotsPerEpoch),
    period: Math.floor(slot / spec.slotsPerPeriod),
  };
}

/** Period updates between two states handed to `sync`'s `onWalked`. */
export const WALK_SAVE_EVERY = 8;

/**
 * Brings a light client to the newest finalized header lc1 holds.
 *
 * - `anchor`: `{period, root}` from the HTML (or pasted by the user), used when there is no
 *   usable `saved` state.
 * - `saved`: bytes from an earlier `LightClient.save()` (IndexedDB), or nothing.
 * - `now`: unix seconds.
 * - `onStart(from, period)`: optional, told the start picked (`saved` or `anchor`, and its
 *   period) before the first read; a loading line, nothing depends on it.
 * - `bound`: optional, the weak-subjectivity bound in periods instead of the chain's
 *   (`Infinity`: none). Only for the Gnosis demo client (docs/lc1-postage.md, *Anchor age*):
 *   past the bound the walk from an old anchor still checks every committee handover, but
 *   an attacker holding old committees' keys could forge it.
 * - `onWalked(saved)`: optional, handed the client's state every `saveEvery` (default
 *   `WALK_SAVE_EVERY`) period
 *   updates of the walk, so a long walk that fails part way is resumed, not redone (a
 *   listener's failure is not the sync's).
 *
 * Returns `{client, state, from, finality, behind, walked}`: `from` says which start was
 * used (`saved` or `anchor`), `finality` the finality record applied (or null), `behind`
 * that no finality record verified within `FINALITY_LOOKBACK` epochs (publisher behind, or
 * finality stalled); the client then holds the newest header it could verify. `walked` is
 * the state after the period walk, before the finality record: what `checkSummaries`
 * checks with.
 */
export async function sync(e2s, src, { chainId, owner, anchor, saved, now, onStart = null, onWalked = null, saveEvery = WALK_SAVE_EVERY, bound: given }) {
  const spec = e2s.chain(chainId);
  if (given != null && given !== Infinity && !(Number.isSafeInteger(given) && given >= 0)) {
    throw new TypeError(`not a weak-subjectivity bound: ${given}`);
  }
  const bound = given ?? spec.weakSubjectivityPeriods;
  if (bound === null) throw new Error(`no weak-subjectivity bound for chain ${chainId}`);
  const t = clock(spec, now);
  const ctx = { chainId, owner };

  // 1. Start: the stored state if it is within the bound, else the anchor.
  let client = null;
  let from = 'saved';
  if (saved) {
    try {
      client = e2s.restore(chainId, saved);
      if (t.period - client.state().period > bound) {
        client.drop();
        client = null;
      }
    } catch (e) {
      // A state that does not restore is not used; anything else (a trapped module) is
      // not a reason to fall back.
      if (e.name !== 'VerifyError') throw e;
      if (client) client.drop();
      client = null;
    }
  }
  // `onStart(from, period)`, if given, hears which start was picked, before any read.
  const started = (p) => {
    try {
      onStart?.(from, p);
    } catch {
      // a listener's failure is not the sync's
    }
  };
  if (client) started(client.state().period);
  if (!client) {
    from = 'anchor';
    started(anchor?.period ?? null);
    if (!anchor) throw new Error('no stored state and no anchor');
    if (t.period - anchor.period > bound) {
      throw new Stale(
        `the anchor of period ${anchor.period} is ${t.period - anchor.period} periods old, ` +
          `past the weak-subjectivity bound of ${bound}`,
      );
    }
    const boot = await readObject(e2s, src, ctx, KIND.bootstrap, anchor.period);
    client = e2s.bootstrap(chainId, anchor.root, boot);
    // The age was judged by the anchor's period: it must be the block's.
    const period = client.state().period;
    if (period !== anchor.period) {
      client.drop();
      throw new Error(`the bootstrap of period ${anchor.period} is for a block in period ${period}`);
    }
  }

  try {
    // 2. Walk the periods up to P − 1. `update:<P − 1>` is written one epoch into P, so
    // only its absence may end the walk early.
    let s = client.state();
    let walkedSince = 0;
    for (let p = s.nextKnown ? s.period + 1 : s.period; p < t.period; p++) {
      let u;
      try {
        u = await readObject(e2s, src, ctx, KIND.update, p);
      } catch (e) {
        if (e instanceof Missing && p === t.period - 1) break;
        // Only this node's miss: the publisher writes the updates in order, so it is behind,
        // or the node could not retrieve it; another node or a later try may get past.
        if (e instanceof Missing) throw new Missing(`this node did not return update:${p} (the publisher is behind, or the node could not retrieve it): the light client cannot walk past period ${p} from it (${e.message})`);
        throw e;
      }
      client.applyUpdate(p, t.slot, u);
      if (onWalked && ++walkedSince % saveEvery === 0) {
        try {
          onWalked(client.save());
        } catch {
          // only a head start for the next sync
        }
      }
    }

    // The summaries are checked on the store as the period walk left it: the newest
    // finality record may rotate it to a committee that no longer verifies the records of
    // the period before (as `lc1-check` does, eth2swarm's src/lc1/read.rs).
    const walked = client.save();

    // 3. Freshness: the newest finality record that verifies, stepping back over missing
    // ones and ones the light client cannot verify (yet), at most FINALITY_LOOKBACK
    // epochs. A record that is not the owner's SOC, or a file that is not the one it
    // names, is an error of the node that served it, not a late publisher: it is thrown.
    let finality = null;
    for (let k = 1; k <= FINALITY_LOOKBACK && t.epoch - k >= 0; k++) {
      const e = t.epoch - k;
      let f;
      try {
        f = await readObject(e2s, src, ctx, KIND.finality, e);
      } catch (err) {
        if (err instanceof Missing) continue;
        throw err;
      }
      try {
        finality = { epoch: e, ...client.applyFinality(e, t.slot, f) };
        break;
      } catch (err) {
        if (err.name !== 'VerifyError') throw err;
      }
    }
    return { client, state: client.state(), from, finality, behind: finality === null, walked };
  } catch (e) {
    client.drop();
    throw e;
  }
}

/**
 * 4. The `historical_summaries` for the finalized header `sync()` reached: reads and checks
 * `summaries:<q>`, `q` the period of that header, at unix time `now`, on a light client restored from
 * `synced.walked` (dropped afterwards). Returns the module's answer (`summaries` is the
 * number of closed periods since Capella) with `period`, the record's.
 *
 * The record of a Gloas state is not specified yet: for a finalized header of Gloas this reads
 * the last period before it instead (`period` is then older than the header's). Its finality
 * update is checked as any other, so it verifies only while `synced.walked` still holds the
 * committee that signed it: on mainnet until the walk leaves period 1,974. After that no
 * summaries verify, and the error says so.
 */
export async function checkSummaries(e2s, src, synced, { chainId, owner, now }) {
  const spec = e2s.chain(chainId);
  const { slot } = clock(spec, now);
  const { finalizedSlot } = synced.state;
  const gloas = spec.gloasEpoch === null ? Infinity : spec.gloasEpoch * spec.slotsPerEpoch;
  const older = finalizedSlot >= gloas;
  const q = Math.floor((older ? gloas - 1 : finalizedSlot) / spec.slotsPerPeriod);
  const object = await readObject(e2s, src, { chainId, owner }, KIND.summaries, q);
  const walked = e2s.restore(chainId, synced.walked);
  try {
    return { period: q, ...walked.checkSummaries(q, slot, object) };
  } catch (e) {
    if (!older || e.name !== 'VerifyError') throw e;
    throw new VerifyError(`summaries:${q}, the last before Gloas, does not verify with the light client at period ${walked.state().period}, and none of a Gloas state is specified yet: ${e.message}`);
  } finally {
    walked.drop();
  }
}

/**
 * The head: the newest optimistic record that verifies with `client` (a synced
 * `LightClient`), stepping back from the clock's slot at most `OPTIMISTIC_LOOKBACK` slots
 * (docs/explorer-live.md, *Head blocks*). Returns the module's answer
 * (`{signatureSlot, blockNumber, blockHash, participants, …}`), or `null` when none is
 * within reach: no head publisher, one that is behind, or the first minutes of a period,
 * before `update:<P − 1>` names the committee that signs them (the app then shows the
 * finalized blocks alone; docs/explorer-live.md). Signed by the sync committee, not
 * final: a reorg can still replace it. A record that is not the owner's SOC is thrown, as
 * in `sync()`.
 */
export async function head(e2s, src, client, { chainId, owner, now }) {
  const t = clock(e2s.chain(chainId), now);
  for (let k = 0; k < OPTIMISTIC_LOOKBACK && t.slot - k >= 0; k++) {
    const s = t.slot - k;
    let o;
    try {
      o = await readObject(e2s, src, { chainId, owner }, KIND.optimistic, s);
    } catch (err) {
      if (err instanceof Missing) continue;
      throw err;
    }
    try {
      return client.checkOptimistic(s, t.slot, o);
    } catch (err) {
      if (err.name !== 'VerifyError') throw err;
    }
  }
  return null;
}

/**
 * The newest postage record that verifies (docs/lc1-postage.md, *What a reader does*): from
 * the clock's interval of `interval` epochs (default: the chain's, an hour) back
 * `POSTAGE_LOOKBACK` more, `postage:<e>` named by each interval's first epoch `e`; with `fast`,
 * first the records of each of the `fast` epochs before the clock's (a publisher with a record
 * every epoch, docs/lc1-postage.md, *Every epoch*). Each is checked on a light client restored
 * from `synced.walked` (the state after the period walk; dropped afterwards). Returns the
 * module's answer with `interval`, or `null` when none is within reach (the publisher is
 * behind). `batches` are the ids (hex) the record must prove; one it does not prove, or a
 * record that is not the owner's SOC, is thrown. With `strict` false, a record that does not
 * prove them all is passed over for an older one, and the error thrown only when none
 * within reach does: for a list read from a batch-list record (`batchList`), which the
 * record of its own interval proves, while a newer record may prove a newer list.
 */
export async function postage(e2s, src, synced, { chainId, owner, now, batches, interval = null, fast = 0, strict = true }) {
  const spec = e2s.chain(chainId);
  const t = clock(spec, now);
  const every = interval ?? spec.postageInterval;
  if (!Number.isSafeInteger(every) || every < 1) throw new Error(`not a postage interval: ${every}`);
  if (!Number.isSafeInteger(fast) || fast < 0 || fast > 64) throw new Error(`not a number of epochs to look back: ${fast}`);
  // A publisher with a record every epoch (docs/lc1-postage.md, *Every epoch*): the `fast`
  // epochs before the clock's, newest first, then the intervals' records.
  const keys = [];
  // The clock's own epoch has no record yet (its finality comes later): from the one before.
  for (let e = t.epoch - 1; e >= 0 && e >= t.epoch - fast; e--) keys.push(e);
  const nFast = keys.length;
  const first = Math.floor(t.epoch / every);
  for (let i = first; i >= 0 && i >= first - POSTAGE_LOOKBACK; i--) {
    if (!keys.includes(i * every)) keys.push(i * every);
  }
  const read = (h) => readObject(e2s, src, { chainId, owner }, KIND.postage, h);
  // The per-epoch keys are asked for at once: once those records are gone (their batch
  // expired), the misses then cost about one round trip, not `fast`. Checked newest first.
  const early = keys.slice(0, nFast).map((h) => read(h).then((o) => ({ o }), (err) => ({ err })));
  let unproven = null; // the first verified record's missing batches, with `strict` false
  for (const [i, h] of keys.entries()) {
    let object;
    try {
      if (i < nFast) {
        const { o, err } = await early[i];
        if (err) throw err;
        object = o;
      } else {
        object = await read(h);
      }
    } catch (err) {
      if (err instanceof Missing) continue;
      throw err;
    }
    const walked = e2s.restore(chainId, synced.walked);
    let answer;
    try {
      answer = walked.checkPostage(h, t.slot, object, batches);
    } catch (err) {
      if (err.name !== 'VerifyError') throw err;
      continue;
    } finally {
      walked.drop();
    }
    // A verified record without a batch the release lists: the publisher's list lags the
    // release's, which an older record will not mend.
    if (answer.unproven.length) {
      if (!strict) {
        unproven ??= answer.unproven;
        continue;
      }
      throw new Error(`the Gnosis publisher's postage records do not prove batch ${answer.unproven.join(', ')}`);
    }
    return { interval: h, ...answer };
  }
  if (unproven) throw new Error(`the Gnosis publisher's postage records do not prove batch ${unproven.join(', ')}`);
  return null;
}

/** The most batches a batch-list record lists (eth2swarm's crates/format/src/lc1/batches.rs, `BATCHES_MAX`). */
const LIST_BATCHES_MAX = 48;
const LIST_LABEL = /^[A-Za-z0-9_ .-]{1,40}$/;

/**
 * Decodes the object of a batch-list record (kind 46, docs/lc1-postage.md, *Batch lists*):
 * `count (1) ‖ (id (32) ‖ flags (1) ‖ label length (1) ‖ label) · count`, flags bit 0 a
 * rolling batch. Returns `{batches: [{id, label, rolling}]}`, `id` lowercase hex. Throws on
 * anything the format does not allow, as the Rust decoder does.
 */
export function decodeBatches(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 1) throw new Error('an empty batch list object');
  const count = bytes[0];
  if (count > LIST_BATCHES_MAX) throw new Error(`a batch list of ${count} batches, at most ${LIST_BATCHES_MAX}`);
  const batches = [];
  const seen = new Set();
  let o = 1;
  for (let i = 0; i < count; i++) {
    if (bytes.length < o + 34) throw new Error(`batch list entry ${i} truncated`);
    const id = Array.from(bytes.subarray(o, o + 32), (b) => b.toString(16).padStart(2, '0')).join('');
    const flags = bytes[o + 32];
    const len = bytes[o + 33];
    if (flags & ~1) throw new Error(`batch list entry ${i}: flags ${flags}`);
    if (bytes.length < o + 34 + len) throw new Error(`batch list entry ${i}: label truncated`);
    const label = String.fromCharCode(...bytes.subarray(o + 34, o + 34 + len));
    if (!LIST_LABEL.test(label)) throw new Error(`batch list entry ${i}: a label the format does not allow`);
    if (seen.has(id)) throw new Error(`batch ${id} is listed twice`);
    seen.add(id);
    batches.push({ id, label, rolling: (flags & 1) === 1 });
    o += 34 + len;
  }
  if (o !== bytes.length) throw new Error(`${bytes.length - o} bytes after the batch list's ${count} entries`);
  return { batches };
}

/**
 * The newest batch-list record of `owner` (docs/lc1-postage.md, *Batch lists*): the batches
 * the publisher's funding table should show, each with its dataset. Signed, not proven: the
 * publisher's word, like a fill record; their balances come from the postage record of the
 * same key, which proves them. Read under the postage intervals' keys, from the clock's back
 * over `POSTAGE_LOOKBACK` more. Returns `{interval, batches}` (`decodeBatches`), or `null`
 * when none is within reach (a publisher that writes none). A record that is there but
 * cannot be read, is not the owner's or not well formed is passed over for an older one, as
 * `lc1-check --postage-list` does; the first such error is thrown when no older one reads.
 * `read` is `readObject`'s shape, for tests.
 */
export async function batchList(e2s, src, { chainId, owner, now, interval = null }, read = readObject) {
  const spec = e2s.chain(chainId);
  const t = clock(spec, now);
  const every = interval ?? spec.postageInterval;
  if (!Number.isSafeInteger(every) || every < 1) throw new Error(`not a postage interval: ${every}`);
  const first = Math.floor(t.epoch / every);
  let failed = null;
  for (let i = first; i >= 0 && i >= first - POSTAGE_LOOKBACK; i--) {
    try {
      const object = await read(e2s, src, { chainId, owner }, KIND.batches, i * every);
      return { interval: i * every, ...decodeBatches(object) };
    } catch (err) {
      if (!(err instanceof Missing)) failed ??= err;
    }
  }
  if (failed) throw failed;
  return null;
}

/** The most batches a fill record lists (eth2swarm's crates/format/src/lc1/fill.rs, `BATCHES_MAX`). */
const FILL_BATCHES_MAX = 100;

/**
 * Decodes the object of a fill record (kind 34, docs/lc1-postage.md, *Fill records*):
 * `at (8) ‖ count (2) ‖ (id (32) ‖ depth (1) ‖ bucket depth (1) ‖ immutable (1) ‖
 * utilization (4)) · count`, big-endian. Returns `{at, batches: [{id, depth, bucketDepth,
 * immutable, utilization, capacity}]}`, `id` lowercase hex, `utilization` the chunks in the
 * fullest bucket and `capacity` what a bucket holds. Throws on anything the format does not
 * allow, as the Rust decoder does.
 */
export function decodeFill(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 10) throw new Error('a fill object too short');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const at = Number(view.getBigUint64(0));
  const count = view.getUint16(8);
  if (count > FILL_BATCHES_MAX) throw new Error(`a fill record of ${count} batches, at most ${FILL_BATCHES_MAX}`);
  if (bytes.length !== 10 + 39 * count) throw new Error(`a fill record of ${count} batches in ${bytes.length - 10} bytes`);
  const batches = [];
  for (let i = 0; i < count; i++) {
    const o = 10 + 39 * i;
    const id = Array.from(bytes.subarray(o, o + 32), (b) => b.toString(16).padStart(2, '0')).join('');
    const [depth, bucketDepth, flag] = [bytes[o + 32], bytes[o + 33], bytes[o + 34]];
    const utilization = view.getUint32(o + 35);
    if (flag > 1) throw new Error(`batch ${id}: an immutable flag of ${flag}`);
    if (!(bucketDepth < depth && depth - bucketDepth <= 32)) throw new Error(`batch ${id}: depth ${depth} with bucket depth ${bucketDepth}`);
    const capacity = 2 ** (depth - bucketDepth);
    if (utilization > capacity) throw new Error(`batch ${id}: ${utilization} chunks in a bucket of ${capacity}`);
    batches.push({ id, depth, bucketDepth, immutable: flag === 1, utilization, capacity });
  }
  return { at, batches };
}

/**
 * The newest fill record of `owner` (docs/lc1-postage.md, *Fill records*): how full each
 * postage batch is, as the publisher's Bee node reported it. Not proven, only signed: no
 * contract holds it. Read under the postage intervals' keys, from the clock's back over
 * `POSTAGE_LOOKBACK` more. Returns `{interval, at, batches}` (`decodeFill`), or `null` when
 * none is within reach. A record that is there but not the owner's or not well formed is
 * thrown. `read` is `readObject`'s shape, for tests.
 */
export async function fill(e2s, src, { chainId, owner, now, interval = null }, read = readObject) {
  const spec = e2s.chain(chainId);
  const t = clock(spec, now);
  const every = interval ?? spec.postageInterval;
  if (!Number.isSafeInteger(every) || every < 1) throw new Error(`not a postage interval: ${every}`);
  const first = Math.floor(t.epoch / every);
  for (let i = first; i >= 0 && i >= first - POSTAGE_LOOKBACK; i--) {
    let object;
    try {
      object = await read(e2s, src, { chainId, owner }, KIND.fill, i * every);
    } catch (err) {
      if (err instanceof Missing) continue;
      throw err;
    }
    return { interval: i * every, ...decodeFill(object) };
  }
  return null;
}
