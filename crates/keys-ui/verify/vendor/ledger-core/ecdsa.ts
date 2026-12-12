// SHA-256 and P-256 ECDSA for app report attestations (spec 06 §16, §18),
// so packages depending on ledger-core need no curve library of their own.
// secp256k1 recovery is recoverAddress (anchor.ts).

import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { type Bytes, toHex } from "./bytes.ts";

export const sha256Of = (b: Bytes): Bytes => sha256(b);

const P256_HALF_N = p256.Point.CURVE().n >> 1n;

/**
 * ECDSA P-256 over a 32-byte digest (no further hashing), as Go's
 * ecdsa.Verify: pub is 65-byte uncompressed SEC1, sig a 64-byte r ‖ s with
 * low s (s ≤ n/2) and r, s in [1, n-1].
 */
export function verifyP256(pub: Bytes, digest: Bytes, sig: Bytes): boolean {
  if (pub.length !== 65 || pub[0] !== 0x04 || digest.length !== 32 || sig.length !== 64) return false;
  if (BigInt(toHex(sig.subarray(32))) > P256_HALF_N) return false;
  try {
    p256.Point.fromBytes(pub).assertValidity();
    return p256.verify(sig, digest, pub, { prehash: false, lowS: true, format: "compact" });
  } catch {
    return false;
  }
}
