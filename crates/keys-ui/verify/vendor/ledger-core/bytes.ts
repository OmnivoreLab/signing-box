// Byte helpers. 32-byte values travel as "0x" + lowercase hex (§18).

export type Bytes = Uint8Array;

const HEX = /^0x([0-9a-fA-F]{2})*$/;

export function fromHex(s: string): Bytes {
  if (!HEX.test(s)) throw new Error(`ledger: want 0x-prefixed hex, got ${s.slice(0, 20)}`);
  const out = new Uint8Array((s.length - 2) / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 + 2 * i, 4 + 2 * i), 16);
  return out;
}

/** A 32-byte value from "0x" + 64 hex digits. */
export function fromHex32(s: string): Bytes {
  const b = fromHex(s);
  if (b.length !== 32) throw new Error("ledger: want 32 bytes");
  return b;
}

export function toHex(b: Bytes): string {
  let s = "0x";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

export function concat(...parts: Bytes[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function equal(a: Bytes, b: Bytes): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

/** Unsigned bytewise order, as used to sort pairs by tag. */
export function compare(a: Bytes, b: Bytes): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

export const utf8 = (s: string): Bytes => new TextEncoder().encode(s);

function uint(v: number | bigint, size: 2 | 4 | 8): Bytes {
  const n = BigInt(v);
  if (n < 0n || n >= 1n << BigInt(8 * size)) throw new RangeError(`ledger: ${v} doesn't fit u${8 * size}`);
  const out = new Uint8Array(size);
  const dv = new DataView(out.buffer);
  if (size === 2) dv.setUint16(0, Number(n), false);
  else if (size === 4) dv.setUint32(0, Number(n), false);
  else dv.setBigUint64(0, n, false);
  return out;
}

export const u16be = (v: number | bigint) => uint(v, 2);
export const u32be = (v: number | bigint) => uint(v, 4);
export const u64be = (v: number | bigint) => uint(v, 8);

/** base64url without padding (pb-formats B64u). */
export function toB64u(b: Bytes): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Strict base64url without padding: canonical only (as Go's RawURLEncoding.Strict()), else null. */
export function fromB64u(s: string): Bytes | null {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  const std = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  let bin: string;
  try {
    bin = atob(std);
  } catch {
    return null;
  }
  const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return toB64u(out) === s ? out : null;
}
