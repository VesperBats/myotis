// The browser's verifier (wasm), wrapped for JavaScript: bytes in, verified values
// out, an exception for anything that does not verify. The module imports nothing and
// does no I/O (docs/wasm-verifier.md).

/** Loads the module from its bytes, a fetch Response, or a URL. */
export async function load(source) {
  let instance;
  if (source instanceof Response || (typeof source === 'string' || source instanceof URL)) {
    const response = source instanceof Response ? source : await fetch(source);
    ({ instance } = await WebAssembly.instantiateStreaming(response, {}));
  } else {
    ({ instance } = await WebAssembly.instantiate(source, {}));
  }
  return new E2S(instance);
}

/** A call the module refused; `message` says why. */
export class VerifyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'VerifyError';
  }
}

const hex = (b) => '0x' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** `0x…` hex or bytes, as bytes of `len` (if given). */
export function bytes(v, len) {
  let b = v;
  if (typeof v === 'string') {
    const s = v.startsWith('0x') ? v.slice(2) : v;
    if (s.length % 2 !== 0 || /[^0-9a-fA-F]/.test(s)) throw new TypeError(`not hex: ${v}`);
    b = new Uint8Array(s.length / 2);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  }
  if (!(b instanceof Uint8Array)) throw new TypeError('expected bytes or hex');
  if (len !== undefined && b.length !== len) throw new TypeError(`expected ${len} bytes, got ${b.length}`);
  return b;
}

export { hex };

const decoder = new TextDecoder();

export class E2S {
  constructor(instance) {
    this.x = instance.exports;
    this.trapped = null;
  }

  // Copies the inputs into the module, calls `f` with their pointers and lengths, frees
  // them, and returns the output (or throws its error).
  #call(inputs, f) {
    if (this.trapped) throw new Error(`the module trapped earlier (${this.trapped}): load it again`);
    try {
      return this.#run(inputs, f);
    } catch (e) {
      // A panic aborts inside the module: its state is not to be trusted after that.
      if (e instanceof WebAssembly.RuntimeError) this.trapped = e.message;
      throw e;
    }
  }

  #run(inputs, f) {
    const held = inputs.map((b) => {
      const p = this.x.e2s_alloc(b.length);
      new Uint8Array(this.x.memory.buffer, p, b.length).set(b);
      return [p, b.length];
    });
    try {
      const status = f(...held.flat());
      // A view made after the call: the memory may have grown during it.
      const out = new Uint8Array(this.x.memory.buffer, this.x.e2s_out_ptr(), this.x.e2s_out_len()).slice();
      if (status !== 0) throw new VerifyError(decoder.decode(out));
      return out;
    } finally {
      for (const [p, n] of held) this.x.e2s_free(p, n);
    }
  }

  #json(out) {
    return JSON.parse(decoder.decode(out));
  }

  /** Parameters of a chain the module knows (1 mainnet, 100 Gnosis Chain). */
  chain(chainId) {
    return this.#json(this.#call([], () => this.x.e2s_chain(BigInt(chainId))));
  }

  keccak256(data) {
    return this.#call([bytes(data)], (p, n) => this.x.e2s_keccak256(p, n));
  }

  socAddress(identifier, owner) {
    return this.#call([bytes(identifier, 32), bytes(owner, 20)], (i, _, o) => this.x.soc_address(i, o));
  }

  /** The payload of a SOC (as `GET /chunks/<address>` returns it) signed by `owner` at `address`. */
  verifySoc(raw, address, owner) {
    return this.#call([bytes(raw), bytes(address, 32), bytes(owner, 20)], (r, n, a, _, o) =>
      this.x.verify_soc(r, n, a, o),
    );
  }

  /** The Swarm reference of a file holding exactly `data` (`POST /bytes`). */
  fileReference(data) {
    return this.#call([bytes(data)], (p, n) => this.x.file_reference_of(p, n));
  }

  /** `{span, payload}` of a file-tree chunk checked against `address` and the span its parent states. */
  checkedFileChunk(wire, address, expectedSpan) {
    const span = expectedSpan == null ? 0xffffffffffffffffn : BigInt(expectedSpan);
    const out = this.#call([bytes(wire), bytes(address, 32)], (w, n, a) => this.x.checked_file_chunk(w, n, a, span));
    return { span: new DataView(out.buffer).getBigUint64(0, true), payload: out.slice(8) };
  }

  /**
   * One step down a file's tree towards byte `offset`: checks the chunk (`GET /chunks`) as
   * `checkedFileChunk` does; `{leaf}` (its payload) at a leaf, else `{address, span,
   * offset}` of the child to read next.
   */
  fileDescend(wire, address, expectedSpan, offset) {
    const span = expectedSpan == null ? 0xffffffffffffffffn : BigInt(expectedSpan);
    const out = this.#call([bytes(wire), bytes(address, 32)], (w, n, a) =>
      this.x.file_descend(w, n, a, span, BigInt(offset)),
    );
    if (out[0] === 0) return { leaf: out.slice(1) };
    const v = new DataView(out.buffer);
    return { address: out.slice(1, 33), span: v.getBigUint64(33, true), offset: v.getBigUint64(41, true) };
  }

  lc1Identifier(chainId, kind, key) {
    return this.#call([], () => this.x.lc1_identifier(BigInt(chainId), kind, BigInt(key)));
  }

  /**
   * A verified SOC payload decoded as the lc1 record `kind` with `key`:
   * `{forkVersion, object}` for an inline object, `{forkVersion, reference, length}` for a file.
   */
  lc1Record(payload, kind, key) {
    const out = this.#call([bytes(payload)], (p, n) => this.x.lc1_record(p, n, kind, BigInt(key)));
    const forkVersion = out.slice(1, 5);
    const length = new DataView(out.buffer).getUint32(5, true);
    return out[0] === 0
      ? { forkVersion, object: out.slice(9) }
      : { forkVersion, reference: out.slice(9, 41), length };
  }

  /** A light client started from the bootstrap of the block `root`, the anchor the caller trusts. */
  bootstrap(chainId, root, ssz) {
    const h = this.#call([bytes(root, 32), bytes(ssz)], (r, _, s, n) => this.x.lc_bootstrap(BigInt(chainId), r, s, n));
    return new LightClient(this, new DataView(h.buffer).getUint32(0, true));
  }

  /** A light client from `LightClient.save()`. Check its age before trusting it. */
  restore(chainId, saved) {
    const h = this.#call([bytes(saved)], (p, n) => this.x.lc_restore(BigInt(chainId), p, n));
    return new LightClient(this, new DataView(h.buffer).getUint32(0, true));
  }

  _lc(inputs, f) {
    return this.#call(inputs, f);
  }

  /** For the dataset readers (`blocks1.mjs`, …): a call of export `f` on `inputs`. */
  _call(inputs, f) {
    return this.#call(inputs, f);
  }

  _json(out) {
    return this.#json(out);
  }
}

/** A light client inside the module. A call that fails leaves it as it was. */
export class LightClient {
  constructor(e2s, handle) {
    this.e2s = e2s;
    this.h = handle;
  }

  /** `{period, nextKnown, finalizedSlot, finalizedRoot, stateRoot, blockNumber, blockHash}`. */
  state() {
    return this.e2s._json(this.e2s._lc([], () => this.e2s.x.lc_state(this.h)));
  }

  /** Bytes to keep (IndexedDB) and give to `E2S.restore`. */
  save() {
    return this.e2s._lc([], () => this.e2s.x.lc_save(this.h));
  }

  /** Frees it in the module; nothing after a trap, whose error a caller's cleanup must not replace. */
  drop() {
    if (this.e2s.trapped) return;
    this.e2s._lc([], () => this.e2s.x.lc_drop(this.h));
  }

  /** Applies `update:<period>`'s object read at clock slot `nowSlot`; returns its attested slot. */
  applyUpdate(period, nowSlot, ssz) {
    const out = this.e2s._lc([bytes(ssz)], (p, n) => this.e2s.x.lc_apply_update(this.h, BigInt(period), BigInt(nowSlot), p, n));
    return new DataView(out.buffer).getBigUint64(0, true);
  }

  /** Applies `finality:<epoch>`'s object read at clock slot `nowSlot`. */
  applyFinality(epoch, nowSlot, ssz) {
    return this.e2s._json(
      this.e2s._lc([bytes(ssz)], (p, n) => this.e2s.x.lc_apply_finality(this.h, BigInt(epoch), BigInt(nowSlot), p, n)),
    );
  }

  /**
   * Checks `optimistic:<slot>`'s object at the clock slot `nowSlot`, leaving the client as
   * it was: `{signatureSlot, attestedSlot, attestedRoot, blockNumber, blockHash,
   * participants}`. Signed, not final (docs/explorer-live.md, *Head blocks*).
   */
  checkOptimistic(slot, nowSlot, ssz) {
    return this.e2s._json(
      this.e2s._lc([bytes(ssz)], (p, n) => this.e2s.x.lc_check_optimistic(this.h, BigInt(slot), BigInt(nowSlot), p, n)),
    );
  }

  /**
   * Checks `postage:<epoch>`'s object (`interval`: that epoch) at the clock slot `nowSlot` and reads PostageStamp's
   * figures for `ids` (batch ids, hex), docs/lc1-postage.md: the finality fields, the proven
   * block's `blockNumber` and `timestamp`, `paused`, `lastPrice`, `totalOutPayment` and
   * `batches` (`{id, owner, depth, immutable, normalisedBalance, remaining}`, balances as
   * decimal strings). Applies the finality update inside if it is newer.
   */
  checkPostage(interval, nowSlot, object, ids) {
    const joined = new Uint8Array(32 * ids.length);
    ids.forEach((id, i) => joined.set(bytes(id, 32), 32 * i));
    return this.e2s._json(
      this.e2s._lc([bytes(object), joined], (p, n, q, m) =>
        this.e2s.x.lc_check_postage(this.h, BigInt(interval), BigInt(nowSlot), p, n, q, m),
      ),
    );
  }

  /** Checks `summaries:<period>`'s object read at clock slot `nowSlot` and applies the finality update inside. */
  checkSummaries(period, nowSlot, object) {
    return this.e2s._json(
      this.e2s._lc([bytes(object)], (p, n) => this.e2s.x.lc_check_summaries(this.h, BigInt(period), BigInt(nowSlot), p, n)),
    );
  }
}
