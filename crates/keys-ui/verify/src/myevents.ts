// FORMATS 71.146: checks a My events bundle in the browser. Built into crates/keys-ui/assets/verify.js
// (esbuild, pinned; see ../build.sh). The ledger maths are pb-ledger's own code, vendored unchanged from
// pb-ledger dca8b86 (vendor/): the leaf rebuild (§13), the Merkle fold, and the ML-DSA-65 root signature
// (@noble/post-quantum, pinned). Nothing here fetches anything: every input comes from the sealed bundle,
// opened by the page, and the root-key pin from the measured image.
//
// A record is "ok" only when every check passed in this call: leaf from salt + event (+ tag from the tag key),
// the chain to the previous record, the Merkle path to its epoch's root, the root's signature under the pinned
// key for that epoch, and the record's anchor naming exactly that root. Anything else, including a record not in
// an epoch yet, is ok: false with the reason. Records keep the ledger's order (by seq within each stream).

import { canonicalize } from "../vendor/ledger-core/jcs.ts";
import { parseStrictCanonical } from "../vendor/ledger-core/json.ts";
import { equal, fromB64u, fromHex, fromHex32, toHex, utf8 } from "../vendor/ledger-core/bytes.ts";
import { LEAF_DOMAIN, commitment, leafOf, tagOf, verifyProof } from "../vendor/ledger-core/ledger.ts";
import { type EpochRoot, type LedgerRootKeyPin, parseEpochRoot, parseRootKeyPin, verifyEpochRoot } from "../vendor/ledger-verify/root.ts";

export interface Item {
  stream: string;
  ok: boolean;
  /** Not in an anchored epoch yet: its leaf and chain checked, but never shown as checked. */
  pending?: boolean;
  reason?: string;
  record: unknown;
  epoch?: number;
  tx?: { chain_id: number; tx: string };
}
/** Per stream, what an older page must link to (71.149): the oldest seq shown so far and that record's prev. */
export interface Newer {
  before: number;
  /** The shown oldest record's prev ("0x" + 64 hex), when before > 1. */
  prev: string | null;
}
export interface Result {
  items: Item[];
  truncated: boolean;
  /** 71.149: the next (older) read's cursor, only on a truncated read: before = the oldest seq shown per stream. */
  next: { before: Record<string, number>; newer: Record<string, Newer> } | null;
}
export interface Options {
  /** The per-read cap (71.146: 2,000). Lowered only by tests. */
  cap?: number;
  /** 71.149: this page answers a read with `before`; each stream links to the newer page here. */
  newer?: Record<string, Newer>;
}

const B64U = /^[A-Za-z0-9_-]+$/;
const TX = /^0x[0-9a-f]{64}$/;

/** True when `hex` is "0x" + 64 hex naming exactly these 32 bytes; never throws. */
function sameHex32(b: Uint8Array, hex: string | null): boolean {
  if (hex === null) return false;
  try {
    return equal(b, fromHex32(hex));
  } catch {
    return false;
  }
}

function fail(reason: string): never {
  throw new Error(reason);
}

function exactKeys(o: unknown, keys: string[], optional: string[] = []): Record<string, unknown> {
  if (typeof o !== "object" || o === null || Array.isArray(o)) fail("not an object");
  const got = Object.keys(o as object);
  for (const k of got) if (!keys.includes(k) && !optional.includes(k)) fail("unknown field " + k);
  for (const k of keys) if (!got.includes(k)) fail("missing field " + k);
  return o as Record<string, unknown>;
}

/** Strict standard base64 (the ledger's salt encoding). */
function b64(s: unknown): Uint8Array {
  if (typeof s !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) fail("salt");
  const out = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  if (btoa(String.fromCharCode(...out)) !== s) fail("salt");
  return out;
}

/** The root-key pin (LedgerRootKeyPin JSON) shipped in the measured image; parsed strictly by pb-ledger's code. */
export function parsePin(raw: string | Uint8Array): LedgerRootKeyPin {
  return parseRootKeyPin(raw);
}

/**
 * The bundle plaintext (JCS { v:1, nonce, streams:[{stream, tag_key, records, from_seq?}], epochs, truncated }),
 * checked against the answer the box relayed (`nonce`, `streams`) and the pin.
 */
export function verifyMyEvents(
  plaintext: Uint8Array,
  answer: { nonce: string; streams: string[] },
  pin: LedgerRootKeyPin,
  opts: Options = {},
): Result {
  const cap = opts.cap ?? 2000;
  if (!Number.isSafeInteger(cap) || cap < 1 || cap > 2000) fail("cap");
  const newer = opts.newer;
  const b = exactKeys(parseStrictCanonical(plaintext), ["v", "nonce", "streams", "epochs", "truncated"]);
  if (b.v !== 1) fail("bundle version");
  if (b.nonce !== answer.nonce) fail("the bundle is for another read");
  if (typeof b.truncated !== "boolean") fail("truncated");
  if (!Array.isArray(b.streams) || b.streams.length > 16) fail("streams");
  if (typeof b.epochs !== "object" || b.epochs === null || Array.isArray(b.epochs)) fail("epochs");
  const epochsRaw = b.epochs as Record<string, unknown>;
  // Every stream the box named is present exactly once, and nothing else.
  const names = (b.streams as unknown[]).map((s) => (s && typeof s === "object" ? (s as { stream?: unknown }).stream : null));
  // Names are the box's (core.myEventsResponse checked their form); here each must be one the box granted.
  if (names.some((n) => typeof n !== "string")) fail("stream name");
  if (new Set(names).size !== names.length) fail("a stream twice");
  for (const n of names) if (!answer.streams.includes(n as string)) fail("a stream the box didn't grant");
  if (names.length !== answer.streams.length) fail("a granted stream is missing");
  // Cap 2,000 across all streams; from_seq only on a truncated read (71.146).
  let total = 0;
  for (const s of b.streams as { records?: unknown; from_seq?: unknown }[]) {
    if (Array.isArray(s.records)) total += s.records.length;
    if (s.from_seq !== undefined && b.truncated !== true) fail("from_seq on a read that isn't truncated");
  }
  if (total > cap) fail("more than " + cap + " records");
  // Truncated only at the cap, with a stream that really starts later (else the oldest were dropped silently).
  if (b.truncated === true && (total !== cap || !(b.streams as { from_seq?: unknown }[]).some((s) => typeof s.from_seq === "number" && s.from_seq > 1))) {
    fail("truncated below the cap");
  }

  // Epoch roots: parsed strictly and verified once each (ML-DSA-65 under the pinned key for that epoch).
  const roots = new Map<number, EpochRoot | string>();
  const rootOf = (n: number): EpochRoot => {
    if (!roots.has(n)) {
      const raw = epochsRaw[String(n)];
      try {
        if (raw === undefined) fail("no root for epoch " + n);
        const r = parseEpochRoot(canonicalize(raw));
        if (r.statement.epoch !== n) fail("the root is for another epoch");
        verifyEpochRoot(r, pin);
        roots.set(n, r);
      } catch (e) {
        roots.set(n, "root: " + (e instanceof Error ? e.message : String(e)));
      }
    }
    const r = roots.get(n)!;
    if (typeof r === "string") fail(r);
    return r;
  };

  const BROKEN = new Uint8Array(0);
  const items: Item[] = [];
  const next: { before: Record<string, number>; newer: Record<string, Newer> } = { before: {}, newer: {} };
  for (const s of b.streams as unknown[]) {
    const st = exactKeys(s, ["stream", "tag_key", "records"], ["from_seq"]);
    const stream = st.stream as string;
    let tagKey: Uint8Array | null = null;
    try {
      tagKey = fromHex32(st.tag_key as string);
    } catch {
      tagKey = null;
    }
    if (!Array.isArray(st.records)) fail("records");
    const fromSeq = st.from_seq === undefined ? 1 : st.from_seq;
    if (!Number.isSafeInteger(fromSeq) || (fromSeq as number) < 1) fail("from_seq");
    let prevLeaf: Uint8Array | null = fromSeq === 1 ? new Uint8Array(32) : null;
    let wantSeq = fromSeq as number;
    // Unanchored records may only be the newest: once one is pending, every later one must be too.
    let sawPending = false;
    let lastItem: Item | null = null;
    let lastLeaf: Uint8Array | null = null;
    let lastSeq = 0;
    const bound = newer ? newer[stream] : undefined;
    if (newer && !bound) fail("a stream the newer page didn't have");
    // The oldest record shown for this stream, for the next older read.
    let oldest: { seq: number; prev: string; item: Item } | null = null;
    for (const rec of st.records as unknown[]) {
      const item: Item = { stream, ok: false, record: rec };
      items.push(item);
      let thisLeaf: Uint8Array | null = null;
      lastItem = item;
      lastLeaf = null;
      try {
        if (!tagKey) fail("tag key");
        const r = exactKeys(rec, ["event", "event_jcs_b64u", "seq", "prev", "salt", "tag", "leaf", "index"], ["epoch", "proof", "anchor"]);
        if (r.seq !== wantSeq) fail("seq " + String(r.seq) + ", want " + wantSeq);
        wantSeq++;
        lastSeq = r.seq as number;
        if (oldest === null) oldest = { seq: lastSeq, prev: String(r.prev), item };
        // 71.149: an older page holds only records before the newer page's oldest.
        if (bound && lastSeq >= bound.before) fail("page: seq " + lastSeq + " isn't before " + bound.before);
        // §13 step 1: the exact event bytes, the leaf from salt + event, the tag from the tag key.
        const jcs = canonicalize(r.event);
        if (typeof r.event_jcs_b64u !== "string" || !B64U.test(r.event_jcs_b64u)) fail("event bytes");
        const exact = fromB64u(r.event_jcs_b64u);
        if (!exact) fail("event bytes");
        if (!equal(exact, utf8(jcs))) fail("event differs from its hashed bytes");
        if ((JSON.parse(jcs) as { stream?: unknown }).stream !== stream) fail("event of another stream");
        const prev = fromHex32(r.prev as string);
        if (prevLeaf === BROKEN) fail("chain: the previous record didn't check");
        if (prevLeaf && !equal(prev, prevLeaf)) fail("chain: prev isn't the previous leaf");
        const tag = tagOf(tagKey, r.seq as number);
        if (!equal(tag, fromHex32(r.tag as string))) fail("tag");
        const leaf = leafOf(LEAF_DOMAIN, tag, commitment(b64(r.salt), utf8(jcs), r.seq as number, prev));
        if (!equal(leaf, fromHex32(r.leaf as string))) fail("leaf: recomputed leaf differs");
        thisLeaf = leaf;
        lastLeaf = leaf;
        prevLeaf = leaf;
        // Steps 2–3: in an epoch, the Merkle path folds to that epoch's signed root.
        if (r.epoch === undefined) {
          if (r.proof !== undefined || r.anchor !== undefined) fail("a pending record with a proof or anchor");
          sawPending = true;
          item.pending = true;
          item.reason = "pending: not in an anchored epoch yet";
          continue;
        }
        if (sawPending) fail("an anchored record after a pending one");
        if (!Number.isSafeInteger(r.epoch) || (r.epoch as number) < 1) fail("epoch");
        const n = r.epoch as number;
        item.epoch = n;
        const root = rootOf(n);
        if (!Number.isSafeInteger(r.index) || (r.index as number) < 0) fail("index");
        if (!Array.isArray(r.proof)) fail("proof");
        const path = (r.proof as unknown[]).map((p) => fromHex32(p as string));
        if (!verifyProof(fromHex("0x" + root.statement.epoch_root), leaf, r.index as number, root.statement.leaf_count, path)) {
          fail("proof: the Merkle path doesn't reach the epoch root");
        }
        // The anchor: the record names exactly the signed root's epoch root and anchor hash, and its tx.
        const a = exactKeys(r.anchor, ["chain_id", "tx", "epochRoot", "anchorHash"]);
        if (a.epochRoot !== "0x" + root.statement.epoch_root || a.anchorHash !== "0x" + root.statement.anchor_hash) {
          fail("anchor: differs from the signed root");
        }
        if (!Number.isSafeInteger(a.chain_id) || typeof a.tx !== "string" || !TX.test(a.tx)) fail("anchor tx");
        item.tx = { chain_id: a.chain_id as number, tx: a.tx };
        item.ok = true;
      } catch (e) {
        item.ok = false;
        item.reason = e instanceof Error ? e.message : String(e);
        // The next record's prev is compared with this leaf only if this leaf was rebuilt; else it can't check.
        prevLeaf = thisLeaf ?? BROKEN;
      }
    }
    // 71.149 page-to-page link: the newest record here is seq before−1 and its leaf is the newer page's oldest prev.
    if (bound && bound.before > 1) {
      let why: string | null = null;
      if (!lastItem) why = "page: no record " + (bound.before - 1) + " to link to the newer page";
      else if (lastSeq !== bound.before - 1) why = "page: a gap before seq " + bound.before;
      else if (!lastLeaf || !sameHex32(lastLeaf, bound.prev)) why = "page: the newer page's prev isn't this leaf";
      if (why) {
        if (lastItem) {
          delete lastItem.pending;
          lastItem.reason = lastItem.ok === false && lastItem.reason && !lastItem.reason.startsWith("pending") ? lastItem.reason + "; " + why : why;
          lastItem.ok = false;
        } else {
          items.push({ stream, ok: false, reason: why, record: null });
        }
      }
    }
    // The next read's cursor (71.149): before = this stream's from_seq; without one the stream is shown down to seq 1
    // (complete: before 1, nothing older may come back), or, with no records, it keeps the newer page's bound.
    const recs = (st.records as unknown[]).length;
    if (st.from_seq !== undefined && recs === 0) {
      items.push({ stream, ok: false, reason: "page: from_seq " + String(st.from_seq) + " but no records", record: null });
    }
    const shown = st.from_seq !== undefined ? (fromSeq as number) : recs > 0 ? 1 : bound ? bound.before : 1;
    next.before[stream] = shown;
    // The link value is the oldest record's prev only if that record's leaf was rebuilt from its own bytes (checked
    // or PENDING); else null, so the older page's link FAILS rather than resting on unverified data.
    const linkable = oldest !== null && oldest.seq === shown && (oldest.item.ok === true || oldest.item.pending === true);
    next.newer[stream] = { before: shown, prev: shown > 1 && linkable ? oldest!.prev : null };
  }
  void toHex;
  // 71.149: every stream the newer page left older records for must come back; one missing is FAILED, not hidden.
  if (newer) {
    for (const [stream, nb] of Object.entries(newer)) {
      if (nb.before > 1 && !names.includes(stream)) {
        items.push({ stream, ok: false, reason: "page: stream missing (older records before " + nb.before + ")", record: null });
      }
    }
  }
  return { items, truncated: b.truncated as boolean, next: b.truncated === true ? next : null };
}

/** One published epoch root (epochs/<n>.root.json bytes) checked against a pin; returns its statement or throws. */
export function verifyRootFile(raw: string | Uint8Array, pin: LedgerRootKeyPin) {
  const r = parseEpochRoot(raw);
  verifyEpochRoot(r, pin);
  return r.statement;
}
