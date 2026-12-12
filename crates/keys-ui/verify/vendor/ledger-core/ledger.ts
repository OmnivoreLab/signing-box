// Commitment, tag, leaf, padding, Merkle tree, root chain and leaf-set file
// (spec 06 §5, §6, §18). Mirrors the Go package core.

import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { type Bytes, compare, concat, equal, u16be, u32be, u64be, utf8 } from "./bytes.ts";

export interface Pair {
  tag: Bytes;
  leaf: Bytes;
}

const hmac256 = (key: Bytes, ...parts: Bytes[]) => hmac(sha256, key, concat(...parts));
const sha = (...parts: Bytes[]) => sha256(concat(...parts));

function seqOk(seq: number | bigint) {
  if (BigInt(seq) < 1n) throw new RangeError("ledger: seq starts at 1");
}

/** c = HMAC-SHA256(key = salt, msg = JCS(event) ‖ u64be(seq) ‖ prev). */
export function commitment(salt: Bytes, eventJCS: Bytes, seq: number | bigint, prev: Bytes): Bytes {
  if (salt.length !== 32) throw new RangeError("ledger: salt must be 32 bytes");
  if (prev.length !== 32) throw new RangeError("ledger: prev must be 32 bytes");
  seqOk(seq);
  return hmac256(salt, eventJCS, u64be(seq), prev);
}

/** tag = HMAC-SHA256(key = stream_tag_key, msg = u64be(seq)). */
export const tagOf = (tagKey: Bytes, seq: number | bigint): Bytes => hmac256(tagKey, u64be(seq));

/** The leaf domain, a contract constant (FORMATS §49.3; pb-formats LEAF_DOMAIN). */
export const LEAF_DOMAIN = "pb-ledger-leaf-v1";

/** leaf = SHA-256(0x00 ‖ domain ‖ tag ‖ c), domain LEAF_DOMAIN. */
export const leafOf = (domain: string, tag: Bytes, c: Bytes): Bytes =>
  sha(Uint8Array.of(0x00), utf8(domain), tag, c);

/** pad_key_n = HMAC-SHA256(padding_secret, "pad" ‖ u64be(n)). */
export const padKey = (paddingSecret: Bytes, n: number | bigint): Bytes => hmac256(paddingSecret, utf8("pad"), u64be(n));

/** Padding pair i (FORMATS §49.3): leaf = SHA-256(0x02 ‖ HMAC(pad_key_n, "leaf" ‖ u32be(i))). */
export const padPair = (padKeyN: Bytes, i: number): Pair => ({
  tag: hmac256(padKeyN, utf8("tag"), u32be(i)),
  leaf: sha(Uint8Array.of(0x02), hmac256(padKeyN, utf8("leaf"), u32be(i))),
});

/** node = SHA-256(0x01 ‖ left ‖ right). */
export const node = (l: Bytes, r: Bytes): Bytes => sha(Uint8Array.of(0x01), l, r);

const isPow2 = (n: number) => Number.isInteger(n) && n > 0 && n <= 2 ** 31 && (n & (n - 1)) === 0;

export function merkleRoot(leaves: Bytes[]): Bytes {
  if (!isPow2(leaves.length)) throw new RangeError("ledger: tree size must be a power of two");
  let level = leaves;
  while (level.length > 1) {
    const next: Bytes[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(node(level[i]!, level[i + 1]!));
    level = next;
  }
  return level[0]!;
}

export function merkleProof(leaves: Bytes[], index: number): Bytes[] {
  if (!isPow2(leaves.length)) throw new RangeError("ledger: tree size must be a power of two");
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) throw new RangeError("ledger: index out of range");
  const proof: Bytes[] = [];
  let level = leaves;
  while (level.length > 1) {
    proof.push(level[index ^ 1]!);
    const next: Bytes[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(node(level[i]!, level[i + 1]!));
    level = next;
    index >>= 1;
  }
  return proof;
}

/** Folds bottom-up; bit i of index (LSB first) set means the node is the right child. */
export function foldProof(leaf: Bytes, index: number, proof: Bytes[]): Bytes {
  // As in Go: the index must fit the proof's height, so no two indices fold alike.
  if (!Number.isInteger(index) || index < 0 || proof.length > 32 || index >= 2 ** proof.length) {
    throw new RangeError("ledger: proof index out of range");
  }
  let cur = leaf;
  proof.forEach((sib, i) => {
    cur = Math.floor(index / 2 ** i) % 2 === 1 ? node(sib, cur) : node(cur, sib);
  });
  return cur;
}

/** True if leaf sits at index in a tree of leafCount leaves with this root; the proof length must equal the height. */
export function verifyProof(root: Bytes, leaf: Bytes, index: number, leafCount: number, proof: Bytes[]): boolean {
  if (!isPow2(leafCount) || !Number.isInteger(index) || index < 0 || index >= leafCount) return false;
  if (proof.length !== Math.log2(leafCount)) return false;
  return equal(foldProof(leaf, index, proof), root);
}

export function validateBuckets(buckets: readonly number[]): void {
  if (buckets.length === 0 || buckets.length > 255) throw new RangeError("ledger: buckets must be ascending powers of two");
  buckets.forEach((b, i) => {
    if (!isPow2(b) || (i > 0 && b <= buckets[i - 1]!)) throw new RangeError("ledger: buckets must be ascending powers of two");
  });
}

/** The smallest bucket that holds count records (§18). */
export function bucketFor(count: number, buckets: readonly number[]): number {
  validateBuckets(buckets);
  const b = buckets.find((x) => count <= x);
  if (b === undefined) throw new RangeError("ledger: more records than the largest bucket");
  return b;
}

/** anchorHash_n = SHA-256(0x03 ‖ prev ‖ epochRoot ‖ u64be(n) ‖ u32be(leafCount)). */
export const anchorHash = (prev: Bytes, epochRoot: Bytes, n: number | bigint, leafCount: number): Bytes =>
  sha(Uint8Array.of(0x03), prev, epochRoot, u64be(n), u32be(leafCount));

/** Sorts by tag and refuses duplicates. */
export function sortPairs(pairs: Pair[]): Pair[] {
  const out = [...pairs].sort((a, b) => compare(a.tag, b.tag));
  for (let i = 1; i < out.length; i++) {
    if (compare(out[i - 1]!.tag, out[i]!.tag) === 0) throw new Error("ledger: duplicate tag in epoch");
  }
  return out;
}

export interface Epoch {
  n: bigint;
  pairs: Pair[];
  root: Bytes;
  leafCount: number;
}

/** Pads the real pairs of epoch n to their bucket, sorts by tag and builds the tree. */
export function buildEpoch(n: number | bigint, real: Pair[], paddingSecret: Bytes, buckets: readonly number[]): Epoch {
  if (BigInt(n) < 1n) throw new RangeError("ledger: epochs are numbered from 1");
  const size = bucketFor(real.length, buckets);
  const pk = padKey(paddingSecret, n);
  const all = [...real];
  for (let i = 0; all.length < size; i++) all.push(padPair(pk, i));
  const pairs = sortPairs(all);
  return { n: BigInt(n), pairs, root: merkleRoot(pairs.map((p) => p.leaf)), leafCount: size };
}

export function indexOf(pairs: Pair[], tag: Bytes): number {
  let lo = 0, hi = pairs.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (compare(pairs[mid]!.tag, tag) < 0) lo = mid + 1;
    else hi = mid;
  }
  return lo < pairs.length && equal(pairs[lo]!.tag, tag) ? lo : -1;
}

export interface LeafSet {
  n: bigint;
  epochSeconds: number;
  buckets: number[];
  pairs: Pair[];
}

const MAGIC = "LSET";

/** "LSET" ‖ u8 1 ‖ u64 n ‖ u32 leafCount ‖ u32 epoch_seconds ‖ u8 k ‖ k × u32 buckets ‖ sorted (tag ‖ leaf)… */
export function encodeLeafSet(ls: LeafSet): Bytes {
  checkLeafSet(ls);
  return concat(
    utf8(MAGIC), Uint8Array.of(1), u64be(ls.n), u32be(ls.pairs.length), u32be(ls.epochSeconds),
    Uint8Array.of(ls.buckets.length), ...ls.buckets.map((b) => u32be(b)),
    ...ls.pairs.flatMap((p) => [p.tag, p.leaf]),
  );
}

function checkLeafSet(ls: LeafSet): void {
  if (ls.n < 1n) throw new Error("leafset: epoch 0");
  if (!(ls.epochSeconds > 0)) throw new Error("leafset: epoch_seconds 0");
  validateBuckets(ls.buckets);
  if (!ls.buckets.includes(ls.pairs.length)) throw new Error("leafset: leafCount is not a bucket size");
  for (let i = 1; i < ls.pairs.length; i++) {
    if (compare(ls.pairs[i - 1]!.tag, ls.pairs[i]!.tag) >= 0) throw new Error("leafset: pairs not strictly ascending by tag");
  }
}

/** Parses and checks a leaf-set file (header, buckets, exact length, strict order). */
export function decodeLeafSet(file: Bytes): LeafSet {
  const fixed = 22;
  if (file.length < fixed || new TextDecoder().decode(file.subarray(0, 4)) !== MAGIC) throw new Error("leafset: bad magic");
  if (file[4] !== 1) throw new Error(`leafset: unsupported version ${file[4]}`);
  const dv = new DataView(file.buffer, file.byteOffset, file.byteLength);
  const n = dv.getBigUint64(5, false);
  const leafCount = dv.getUint32(13, false);
  const epochSeconds = dv.getUint32(17, false);
  const k = file[21]!;
  let off = fixed;
  if (file.length < off + 4 * k) throw new Error("leafset: truncated buckets");
  const buckets: number[] = [];
  for (let i = 0; i < k; i++, off += 4) buckets.push(dv.getUint32(off, false));
  if (file.length - off !== 64 * leafCount) throw new Error("leafset: length doesn't match leafCount");
  const pairs: Pair[] = [];
  for (let i = 0; i < leafCount; i++, off += 64) {
    pairs.push({ tag: file.slice(off, off + 32), leaf: file.slice(off + 32, off + 64) });
  }
  const ls = { n, epochSeconds, buckets, pairs };
  checkLeafSet(ls);
  return ls;
}

export const leafSetHash = (file: Bytes): Bytes => sha256(file);

export const leafSetRoot = (ls: LeafSet): Bytes => merkleRoot(ls.pairs.map((p) => p.leaf));

/** 0x05 ‖ "ledger-relay-v1" ‖ JCS(envelope). */
export const relayMessage = (envelopeJCS: Bytes): Bytes => concat(Uint8Array.of(0x05), utf8("ledger-relay-v1"), envelopeJCS);

/** AES-GCM associated data: u16be(len stream) ‖ stream ‖ u64be(seq). */
export function sealAD(stream: string, seq: number | bigint): Bytes {
  const s = utf8(stream);
  return concat(u16be(s.length), s, u64be(seq));
}
