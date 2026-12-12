// RFC 8785 (JCS) with the event rules of §18: numbers must be integers
// within ±(2^53-1) and strings well-formed UTF-16 (no lone surrogates).
//
// Verifiers must canonicalize the event's raw text with canonicalizeText,
// which uses the strict parser (json.ts): JSON.parse would silently drop
// duplicate keys and round numbers, and the operator's write gate is not
// something a verifier can rely on.

import { JCSError } from "./errors.ts";
import { parseStrict } from "./json.ts";

const MAX_DEPTH = 64;

export function canonicalize(value: unknown): string {
  return write(value, 0);
}

/** Parses JSON text strictly (as the Go verifier does) and canonicalizes it. */
export function canonicalizeText(text: string | Uint8Array): string {
  return canonicalize(parseStrict(text));
}

function write(v: unknown, depth: number): string {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean":
      return v ? "true" : "false";
    case "number":
      if (!Number.isSafeInteger(v)) throw new JCSError(`jcs: number ${v} is not an integer within ±(2^53-1)`);
      return String(v); // -0 becomes "0"
    case "string":
      if (!v.isWellFormed()) throw new JCSError("jcs: lone surrogate in string");
      // For well-formed strings JSON.stringify escapes exactly as RFC 8785 requires.
      return JSON.stringify(v);
    case "object": {
      if (depth >= MAX_DEPTH) throw new JCSError("jcs: nesting too deep");
      if (Array.isArray(v)) return "[" + v.map((e) => write(e, depth + 1)).join(",") + "]";
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) throw new JCSError("jcs: only plain objects");
      const obj = v as Record<string, unknown>;
      // Default sort compares UTF-16 code units, as RFC 8785 §3.2.3 requires.
      const keys = Object.keys(obj).sort();
      return "{" + keys.map((k) => {
        if (!k.isWellFormed()) throw new JCSError("jcs: lone surrogate in key");
        return JSON.stringify(k) + ":" + write(obj[k], depth + 1);
      }).join(",") + "}";
    }
    default:
      throw new JCSError(`jcs: ${typeof v} is not JSON`);
  }
}
