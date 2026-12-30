// The catalog feed in the browser (docs/catalog-feed.md, *Reading it*): the JSON file that says
// where the datasets are, read from its feed, every chunk checked, and which entry to take for
// what. It is the publisher's claim of where to look, never a proof of what is there. The
// module checks and decodes (`myotis_swarm_reader::{feed, manifest, catalog}`); this file reads.

import { VerifyError, bytes, hex } from './e2s.mjs';
import { Missing, readFile, readSoc } from './swarm.mjs';

export { Missing };

/** The topics whose format this reader knows (a `movedTo` to any other is not followed). */
export const TOPIC = 'eth2swarm-catalog/1';
const FILE = new TextEncoder().encode('catalog.json');
/** The largest `catalog.json`, and the largest manifest node, in bytes. */
const MAX_FILE = 64 * 1024;

const parse = (e2s, file) => e2s._json(e2s._call([file], (p, n) => e2s.x.catalog_parse(p, n)));

/**
 * The newest update at or after `from` (a kept index; 0 to start with), `{index, payload}`,
 * or `null` when `from` itself is not there: the last index before the first missing one,
 * found by doubling the step and halving it again, as updates are written without gaps.
 */
async function newestUpdate(e2s, src, owner, topic, from) {
  const topicHash = e2s.keccak256(new TextEncoder().encode(topic));
  const read = async (i) => {
    const id = e2s._call([topicHash], (t) => e2s.x.feed_identifier(t, BigInt(i)));
    try {
      return await readSoc(e2s, src, id, owner, `catalog update ${i}`);
    } catch (e) {
      if (e instanceof Missing) return null;
      throw e;
    }
  };
  let payload = await read(from);
  if (!payload) return null;
  let index = from;
  let missing = null;
  for (let step = 1; missing === null || missing - index > 1; ) {
    const i = missing === null ? index + step : index + Math.floor((missing - index) / 2);
    const p = await read(i);
    if (p) {
      [index, payload] = [i, p];
      step *= 2;
    } else missing = i;
  }
  return { index, payload };
}

/** The bytes of `catalog.json` that an update's payload names, checked down from it. */
async function readUpdate(e2s, src, { index, payload }) {
  const { timestamp, reference } = e2s._json(e2s._call([payload], (p, n) => e2s.x.feed_update(p, n)));
  let node = reference;
  let path = FILE;
  for (;;) {
    const data = await readFile(e2s, src, bytes(node, 32), { max: MAX_FILE }, `a manifest node of catalog update ${index}`);
    const s = e2s._json(e2s._call([data, path], (d, n, p, m) => e2s.x.manifest_step(d, n, p, m)));
    if (s.file) {
      const file = await readFile(e2s, src, bytes(s.file, 32), { max: MAX_FILE }, `catalog.json of update ${index}`);
      const catalog = parse(e2s, file);
      if (catalog.updated !== timestamp) throw new VerifyError(`catalog update ${index} is not of the time its file states`);
      return { index, file, catalog };
    }
    // Every step takes at least one byte of the path, so this ends.
    if (!s.next) throw new VerifyError(`catalog update ${index} names no catalog.json`);
    node = s.next;
    path = path.slice(path.length - s.rest);
  }
}

/**
 * The newest catalog of `owner`'s feed: `{index, file, catalog}` (`file`: the bytes, to keep),
 * or `null` when update `from` is not there (the feed has not started, or the node does not
 * have it: the two look alike). `from`: the newest index seen before, so an older update is
 * never taken for the newest.
 */
export async function readCatalog(e2s, src, { owner, topic = TOPIC, from = 0 }) {
  const u = await newestUpdate(e2s, src, owner, topic, from);
  return u && readUpdate(e2s, src, u);
}

// An owner as every reader takes it, bytes or hex, in the one form kept and compared: `0x`,
// lower-case hex.
const ownerHex = (owner) => hex(bytes(owner, 20));

const keepKey = (owner, topic) => `catalog:${ownerHex(owner)}:${topic}`;

/** What `store` keeps of a feed: `{index, file, catalog, at}`, or `null`. */
async function kept(e2s, store, feed) {
  try {
    const k = await store.get(keepKey(feed.owner, feed.topic));
    return k ? { index: k.index, file: k.file, at: k.at, catalog: parse(e2s, k.file) } : null;
  } catch {
    // An unreadable store, or a file this version does not read: as nothing kept.
    return null;
  }
}

// One feed brought up to date: what it had (`had`) where nothing newer can be read, with why.
async function current(e2s, src, store, feed, now) {
  const had = await kept(e2s, store, feed);
  let r;
  try {
    const u = await newestUpdate(e2s, src, feed.owner, feed.topic, had?.index ?? 0);
    if (!u) throw new Missing(`the catalog feed of ${feed.owner} is not there`);
    r = had && u.index === had.index ? had : await readUpdate(e2s, src, u);
  } catch (error) {
    return had ? { ...had, error } : { catalog: null, error };
  }
  try {
    // Another tab may have kept a newer one meanwhile: never back to an older one.
    const other = await kept(e2s, store, feed);
    if (other && other.index > r.index) return { ...other, error: null };
    await store.put(keepKey(feed.owner, feed.topic), { index: r.index, file: r.file, at: now });
  } catch {
    // A full store loses the next start's copy, not this answer.
  }
  return { ...r, at: now, error: null };
}

// The feed a catalog names in its `movedTo`, if this reader knows its format.
function moved(feed, catalog) {
  const m = catalog?.movedTo;
  return m && m.topic === TOPIC && m.owner !== feed.owner ? m : null;
}

/**
 * The catalog to use, for an app that ships the feed's `owner`: the newest that can be read,
 * else the one kept in `store` (`{get(key), put(key, value)}`), else none (the app goes on
 * with its shipped copy). `movedTo` is followed one step. Answers `{owner, index, catalog, at,
 * error}`: `owner` as lower-case `0x` hex; `at`, when it was last read (`now`, unix seconds); `catalog` null when there is
 * none; `error`, why the feed could not be read this time, or null. Never throws for what a
 * node serves. Call it once a day, and at most once an hour when records are missing.
 */
export async function currentCatalog(e2s, src, store, { owner: given, now }) {
  const owner = ownerHex(given);
  const feed = { owner, topic: TOPIC };
  const first = await current(e2s, src, store, feed, now);
  const next = moved(feed, first.catalog);
  if (!next) return { owner, ...first };
  const second = await current(e2s, src, store, next, now);
  return second.catalog ? { owner: next.owner, ...second } : { owner, ...first, error: second.error };
}

/** The catalog `store` keeps, as `currentCatalog` answers, without a read: for an app's start. */
export async function keptCatalog(e2s, store, { owner: given }) {
  const owner = ownerHex(given);
  const feed = { owner, topic: TOPIC };
  const first = await kept(e2s, store, feed);
  if (!first) return null;
  const next = moved(feed, first.catalog);
  const second = next && (await kept(e2s, store, next));
  return second ? { owner: next.owner, ...second, error: null } : { owner, ...first, error: null };
}

// ---- which entry to take (docs/catalog-feed.md, *An entry*) ----

const RANK = { live: 0, ended: 1, retiring: 2 };

/**
 * A chain's entries of `dataset` this version can read, `live` before `ended` before
 * `retiring`, the first listed first among equals.
 */
export function entriesOf(catalog, chain, dataset) {
  return catalog.datasets
    .filter((e) => e.chain === chain && e.dataset === dataset && !e.unknownKinds.length)
    .sort((a, b) => RANK[a.status] - RANK[b.status]);
}

/** The datasets of a chain with an entry this version cannot read: a newer one is needed. */
export function needsNewer(catalog, chain) {
  return [...new Set(catalog.datasets.filter((e) => e.chain === chain && e.unknownKinds.length).map((e) => e.dataset))];
}

/** The blocks1 entry for block `n`, or `null`. */
export function blockEntry(catalog, chain, n) {
  return entriesOf(catalog, chain, 'blocks1').find((e) => e.first <= n && (e.last === null || n <= e.last)) ?? null;
}

const byNewestBase = (list) => [...list].sort((a, b) => b.base - a.base);

/** The state1 entry for the state at block `n`, or `null`. */
export function stateEntry(catalog, chain, n) {
  return byNewestBase(entriesOf(catalog, chain, 'state1')).find((e) => e.base <= n && (e.last === null || n <= e.last)) ?? null;
}

/** The state1 entry for the newest state, or `null`. */
export function newestStateEntry(catalog, chain) {
  return byNewestBase(entriesOf(catalog, chain, 'state1').filter((e) => e.status === 'live'))[0] ?? null;
}

/** The lc1 entry for a light client that starts in `period`, or `null`. */
export function lc1Entry(catalog, chain, period) {
  return entriesOf(catalog, chain, 'lc1').find((e) => e.firstPeriod <= period) ?? null;
}

/** The head's entry, or `null`. */
export function headEntry(catalog, chain) {
  return entriesOf(catalog, chain, 'head').find((e) => e.status === 'live') ?? null;
}
