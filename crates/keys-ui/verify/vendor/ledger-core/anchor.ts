// LedgerRootAnchor (FORMATS §49.7): commit calldata, selectors and the
// RootAnchored topic; plus secp256k1 recovery as the EVM does it (used for
// app keys). Mirrors the Go package anchor.

import { keccak_256 } from "@noble/hashes/sha3.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { type Bytes, concat, fromHex, toHex, u64be, utf8 } from "./bytes.ts";

/** keccak256 (Ethereum's, the pre-standard Keccak padding) of the parts concatenated. */
export const keccak256 = (...parts: Bytes[]): Bytes => keccak_256(concat(...parts));

/** A uint as one 32-byte ABI word (u64 range, as Go's word). */
const word = (v: number | bigint): Bytes => concat(new Uint8Array(24), u64be(v));

/** "0x" + 40 hex digits to 20 bytes. */
export function parseAddress(s: string): Bytes {
  if (!/^0x[0-9a-fA-F]{40}$/.test(s)) throw new Error(`anchor: bad address ${s.slice(0, 50)}`);
  return fromHex(s);
}

function b32(b: Bytes, what: string): Bytes {
  if (b.length !== 32) throw new RangeError(`anchor: ${what} must be 32 bytes`);
  return b;
}

function u32(v: number): number {
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new RangeError(`anchor: ${v} doesn't fit u32`);
  return v;
}

/** One epoch's anchor. */
export interface AnchorData {
  n: number | bigint;
  epochRoot: Bytes;
  anchorHash: Bytes;
  leafCount: number;
  leafSetHash: Bytes;
}

/** The EVM address ("0x" + 40 lowercase hex) of a secp256k1 public key (compressed or uncompressed). */
export function addressOf(publicKey: Bytes): string {
  const uncompressed = secp256k1.Point.fromBytes(publicKey).toBytes(false);
  return toHex(keccak256(uncompressed.subarray(1)).subarray(12));
}

const HALF_N = secp256k1.Point.CURVE().n >> 1n;

/**
 * The signer of digest from a 65-byte r ‖ s ‖ v signature, refusing high-s
 * signatures and v other than 27 or 28 exactly like the contract.
 */
export function recoverAddress(digest: Bytes, sig: Bytes): string {
  b32(digest, "digest");
  if (sig.length !== 65 || (sig[64] !== 27 && sig[64] !== 28)) throw new Error("anchor: want a 65-byte signature with v 27 or 28");
  const r = BigInt(toHex(sig.subarray(0, 32))), s = BigInt(toHex(sig.subarray(32, 64)));
  if (s > HALF_N) throw new Error("anchor: high-s signature");
  // The constructor refuses r or s outside [1, n-1], as Go and ecrecover do.
  const parsed = new secp256k1.Signature(r, s, sig[64]! - 27);
  return addressOf(parsed.recoverPublicKey(digest).toBytes(false));
}

/** The first 4 bytes of keccak256(signature). */
export const selectorOf = (signature: string): Bytes => keccak256(utf8(signature)).subarray(0, 4);

/** LedgerRootAnchor's commit. */
export const ROOT_COMMIT_SIGNATURE = "commit(uint64,bytes32,bytes32,uint32,bytes32,bytes32)";
/** RootAnchored(n indexed; epochRoot, anchorHash, leafCount, leafSetHash, statementHash). */
export const ROOT_ANCHORED_SIGNATURE = "RootAnchored(uint64,bytes32,bytes32,uint32,bytes32,bytes32)";
export const rootAnchoredTopic = (): Bytes => keccak256(utf8(ROOT_ANCHORED_SIGNATURE));

/** ABI-encodes commit(n, epochRoot, anchorHash, leafCount, leafSetHash, statementHash): six static words. */
export function rootCommitCalldata(a: AnchorData, statementHash: Bytes): Bytes {
  return concat(selectorOf(ROOT_COMMIT_SIGNATURE), word(a.n), b32(a.epochRoot, "epochRoot"), b32(a.anchorHash, "anchorHash"),
    word(u32(a.leafCount)), b32(a.leafSetHash, "leafSetHash"), b32(statementHash, "statementHash"));
}
