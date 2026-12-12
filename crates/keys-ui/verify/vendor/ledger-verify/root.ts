// Signed epoch roots (FORMATS §49.6): EpochRoot { statement, sig }, sig =
// ML-DSA-65 (FIPS 204 pure, empty context) over "pb-ledger-root-v1\n" ‖
// RFC 8785 statement. pb-formats conventions: Hash32 is 64 lowercase hex
// without "0x"; sig and public_key are base64url without padding.

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { canonicalize, concat, fromB64u, parseStrictCanonical, utf8, type Bytes } from "@omnivorelab/ledger-core";

export const ROOT_SIGNING_PREFIX = "pb-ledger-root-v1\n";
const PUBLIC_KEY_SIZE = 1952;
const SIGNATURE_SIZE = 3309;
const MAX_SAFE = Number.MAX_SAFE_INTEGER;

/** Refusal classes, as in vectors/epoch-root-vectors.json. */
export class RootError extends Error {
  readonly kind: "parse" | "key" | "signature";
  constructor(kind: "parse" | "key" | "signature", detail: string) {
    super(`root: ${kind}: ${detail}`);
    this.kind = kind;
  }
}

export interface EpochRootStatement {
  v: number; log_id: string; epoch: number; epoch_root: string; anchor_hash: string;
  leaf_count: number; leaf_set_hash: string; closed_at: number; root_key_id: string;
}
export interface EpochRoot { statement: EpochRootStatement; sig: Bytes }
/** One key of a LedgerRootKeyPin: the key for the epochs from from_epoch to the next key's (FORMATS §71.49). */
export interface LedgerRootKey { from_epoch: number; root_key_id: string; public_key: Bytes; kms_key_arn: string }
/** LedgerRootKeyPin (contracts-v0.41): every key the log has used, oldest first. */
export interface LedgerRootKeyPin { v: number; log_id: string; keys: LedgerRootKey[] }

const HASH32 = /^[0-9a-f]{64}$/;
const LOG_ID = /^pb-ledger-[a-z][a-z0-9-]{0,30}$/;
const STATEMENT_KEYS = ["anchor_hash", "closed_at", "epoch", "epoch_root", "leaf_count", "leaf_set_hash", "log_id", "root_key_id", "v"];

const bad = (d: string): never => { throw new RootError("parse", d); };
function exactKeys(o: unknown, keys: string[], what: string): Record<string, unknown> {
  if (typeof o !== "object" || o === null || Array.isArray(o)) bad(`${what} is not an object`);
  const got = Object.keys(o as object).sort();
  if (got.length !== keys.length || got.some((k, i) => k !== [...keys].sort()[i])) bad(`${what} keys ${got.join(",")}`);
  return o as Record<string, unknown>;
}
const int = (v: unknown, what: string, max = MAX_SAFE) =>
  (Number.isSafeInteger(v) && (v as number) >= 0 && (v as number) <= max ? (v as number) : bad(`${what} out of range`));
const hash = (v: unknown, what: string) => (typeof v === "string" && HASH32.test(v) ? v : bad(`${what} is not 64 lowercase hex`));
const b64u = (v: unknown, what: string) => (typeof v === "string" ? fromB64u(v) : null) ?? bad(`${what} is not canonical base64url`);

function statementOf(o: unknown): EpochRootStatement {
  const s = exactKeys(o, STATEMENT_KEYS, "statement");
  if (s.v !== 1) bad(`v ${String(s.v)}`);
  if (typeof s.log_id !== "string" || !LOG_ID.test(s.log_id)) bad("log_id");
  const leaf_count = int(s.leaf_count, "leaf_count", 0xffffffff);
  if (leaf_count === 0 || (leaf_count & (leaf_count - 1)) !== 0) bad(`leaf_count ${leaf_count} is not a power of two`);
  return {
    v: 1, log_id: s.log_id as string, epoch: int(s.epoch, "epoch") || bad("epoch 0 (epochs start at 1)"), epoch_root: hash(s.epoch_root, "epoch_root"),
    anchor_hash: hash(s.anchor_hash, "anchor_hash"), leaf_count, leaf_set_hash: hash(s.leaf_set_hash, "leaf_set_hash"),
    closed_at: int(s.closed_at, "closed_at"), root_key_id: hash(s.root_key_id, "root_key_id"),
  };
}

function strict(raw: string | Bytes): unknown {
  try {
    return parseStrictCanonical(raw);
  } catch (e) {
    return bad(String(e));
  }
}

/** Parses an epochs/<n>.root.json (shape only; see verifyEpochRoot). */
export function parseEpochRoot(raw: string | Bytes): EpochRoot {
  const o = exactKeys(strict(raw), ["sig", "statement"], "epoch root");
  const sig = b64u(o.sig, "sig");
  if (sig.length !== SIGNATURE_SIZE) bad(`sig is ${sig.length} bytes`);
  return { statement: statementOf(o.statement), sig };
}

export function rootKeyId(pub: Bytes): string {
  return Array.from(sha256(pub), (x) => x.toString(16).padStart(2, "0")).join("");
}

const PIN_KEY_KEYS = ["from_epoch", "kms_key_arn", "public_key", "root_key_id"];

/**
 * Parses and checks a LedgerRootKeyPin (contracts-v0.41, FORMATS §71.49).
 * Shape errors are "parse"; a pin whose keys can't be used is "key": no keys,
 * the first not from epoch 1, from_epoch not strictly increasing, a key of the
 * wrong size, or a root_key_id that isn't its key. The single-key shape from
 * before v0.41 is refused (hard cut).
 */
export function parseRootKeyPin(raw: string | Bytes): LedgerRootKeyPin {
  const o = exactKeys(strict(raw), ["keys", "log_id", "v"], "pin");
  if (!Array.isArray(o.keys)) bad("pin keys is not an array");
  const keys = (o.keys as unknown[]).map((k, i) => {
    const e = exactKeys(k, PIN_KEY_KEYS, `pin key ${i}`);
    if (typeof e.kms_key_arn !== "string") bad(`pin key ${i} kms_key_arn`);
    return {
      from_epoch: int(e.from_epoch, `pin key ${i} from_epoch`), root_key_id: hash(e.root_key_id, `pin key ${i} root_key_id`),
      public_key: b64u(e.public_key, `pin key ${i} public_key`), kms_key_arn: e.kms_key_arn as string,
    };
  });
  if (typeof o.v !== "number" || typeof o.log_id !== "string") bad("pin fields");
  const key = (d: string): never => { throw new RootError("key", d); };
  if (o.v !== 1) key(`pin v ${String(o.v)}`);
  if (!LOG_ID.test(o.log_id as string)) key(`pin log_id ${String(o.log_id)}`);
  if (keys.length === 0) key("pin has no keys");
  if (keys[0]!.from_epoch !== 1) key(`the first pinned key starts at epoch ${keys[0]!.from_epoch}, not 1`);
  keys.forEach((k, i) => {
    if (i > 0 && k.from_epoch <= keys[i - 1]!.from_epoch) key(`pin key ${i} from_epoch ${k.from_epoch} doesn't increase`);
    if (k.public_key.length !== PUBLIC_KEY_SIZE) key(`pin key ${i} is ${k.public_key.length} bytes`);
    if (k.root_key_id !== rootKeyId(k.public_key)) key(`pin key ${i} root_key_id doesn't match its key`);
    // §71.54: keys must be distinct, so a rotated-out key can't come back.
    if (keys.findIndex((o) => o.root_key_id === k.root_key_id) !== i) key(`pin key ${i} repeats an earlier key`);
  });
  return { v: 1, log_id: o.log_id as string, keys };
}

/** The key epoch n verifies under: the one with the largest from_epoch <= n. */
export function rootKeyFor(pin: LedgerRootKeyPin, n: number): LedgerRootKey {
  // Re-check the order (as Go's KeyFor does): a hand-built pin must not
  // let an older key answer for a newer epoch.
  pin.keys.forEach((e, i) => {
    if (i === 0 ? e.from_epoch !== 1 : e.from_epoch <= pin.keys[i - 1]!.from_epoch) throw new RootError("key", `pin key ${i} out of order`);
  });
  let k: LedgerRootKey | undefined;
  for (const e of pin.keys) if (e.from_epoch <= n) k = e;
  if (k === undefined) throw new RootError("key", `no pinned key for epoch ${n}`);
  return k;
}

export function rootSigningBytes(s: EpochRootStatement): Bytes {
  return concat(utf8(ROOT_SIGNING_PREFIX), utf8(canonicalize(s)));
}

/** SHA-256 of the signing bytes: what LedgerRootAnchor stores as statementHash. */
export function rootStatementHash(s: EpochRootStatement): Bytes {
  return sha256(rootSigningBytes(s));
}

/**
 * Checks a root against the pin: same log, the key for the root's own epoch
 * (FORMATS §71.49) named by its root_key_id, and a valid signature by it.
 */
export function verifyEpochRoot(r: EpochRoot, pin: LedgerRootKeyPin): void {
  if (r.statement.log_id !== pin.log_id) throw new RootError("key", `log_id ${r.statement.log_id}, pinned ${pin.log_id}`);
  const k = rootKeyFor(pin, r.statement.epoch);
  if (r.statement.root_key_id !== k.root_key_id || rootKeyId(k.public_key) !== k.root_key_id) {
    throw new RootError("key", `root_key_id isn't the pinned key for epoch ${r.statement.epoch}`);
  }
  if (!ml_dsa65.verify(r.sig, rootSigningBytes(r.statement), k.public_key)) throw new RootError("signature", "invalid");
}

/** Root authenticity in a stream report (FORMATS §49.10). "not available" is never a pass. */
export type RootAuthenticity = "not available" | "verified";
export const ROOT_NOT_AVAILABLE: RootAuthenticity = "not available";
export const ROOT_VERIFIED: RootAuthenticity = "verified";
