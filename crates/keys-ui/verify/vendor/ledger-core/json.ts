// Strict I-JSON parser mirroring the Go one (core/jcs.go), so both
// verifiers accept and refuse exactly the same inputs: no duplicate keys, no
// invalid UTF-8, no lone surrogates, numbers only as integers within
// ±(2^53-1) (any notation whose value is exactly such an integer), and, with
// parseStrictLimit, the same value count as ParseJSONLimit.

import { JCSError, JSONValuesError } from "./errors.ts";

const MAX_DEPTH = 64;
const SAFE = (1n << 53n) - 1n;

export function parseStrict(input: string | Uint8Array): unknown {
  return parseStrictLimit(input, 0);
}

/**
 * parseStrict refusing more than maxValues values in all (0 or less: no cap),
 * as Go's core.ParseJSONLimit: every object, array, string, number, bool and
 * null counts; object keys do not (each is followed by a counted value) but
 * cost memory too. The count is taken as each value starts, before it is
 * parsed, so the tree never grows past the cap; past it, JSONValuesError.
 */
/**
 * parseStrict for pb-formats types (FORMATS §49.6 EpochRoot, LedgerRootKeyPin): integers only in canonical form
 * (0 or -?[1-9][0-9]*; never 1.0, 1e0 or -0), as Rust serde and the Go root package refuse them.
 */
export function parseStrictCanonical(input: string | Uint8Array): unknown {
  return parseStrictLimit(input, 0, true);
}

export function parseStrictLimit(input: string | Uint8Array, maxValues: number, canonicalIntegers = false): unknown {
  if (!Number.isSafeInteger(maxValues)) throw new RangeError("json: maxValues must be a safe integer");
  let text: string;
  if (typeof input === "string") {
    if (!input.isWellFormed()) throw new JCSError("json: lone surrogate in input");
    text = input;
  } else {
    try {
      text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(input);
    } catch {
      throw new JCSError("json: invalid UTF-8");
    }
  }
  const p = new Parser(text, maxValues);
  p.canonicalIntegers = canonicalIntegers;
  p.ws();
  const v = p.value(0);
  p.ws();
  if (p.i !== text.length) p.fail("trailing data");
  return v;
}

class Parser {
  i = 0;
  /** Values so far, against max (0: no cap). */
  n = 0;
  readonly s: string;
  canonicalIntegers = false;
  readonly max: number;
  constructor(s: string, max: number) {
    this.s = s;
    this.max = max;
  }

  fail(why: string): never {
    throw new JCSError(`json: ${why} at offset ${this.i}`);
  }

  ws() {
    while (this.i < this.s.length) {
      const c = this.s[this.i];
      if (c === " " || c === "\t" || c === "\n" || c === "\r") this.i++;
      else return;
    }
  }

  lit(word: string): boolean {
    if (this.s.startsWith(word, this.i)) {
      this.i += word.length;
      return true;
    }
    return false;
  }

  value(depth: number): unknown {
    if (this.i >= this.s.length) this.fail("unexpected end");
    if (++this.n > this.max && this.max > 0) throw new JSONValuesError("json: too many values");
    const c = this.s[this.i]!;
    if ((c === "{" || c === "[") && depth >= MAX_DEPTH) throw new JCSError("json: nesting too deep");
    if (c === "{") return this.object(depth);
    if (c === "[") return this.array(depth);
    if (c === '"') return this.str();
    if (c === "-" || (c >= "0" && c <= "9")) return this.number();
    if (this.lit("true")) return true;
    if (this.lit("false")) return false;
    if (this.lit("null")) return null;
    return this.fail(`unexpected ${JSON.stringify(c)}`);
  }

  object(depth: number): Record<string, unknown> {
    this.i++;
    const obj: Record<string, unknown> = Object.create(null);
    this.ws();
    if (this.s[this.i] === "}") {
      this.i++;
      return obj;
    }
    for (;;) {
      this.ws();
      if (this.s[this.i] !== '"') this.fail("expected object key");
      const k = this.str();
      if (Object.hasOwn(obj, k)) throw new JCSError(`json: duplicate key ${JSON.stringify(k)}`);
      this.ws();
      if (this.s[this.i] !== ":") this.fail("expected ':'");
      this.i++;
      this.ws();
      obj[k] = this.value(depth + 1);
      this.ws();
      const c = this.s[this.i];
      this.i++;
      if (c === ",") continue;
      if (c === "}") return obj;
      this.i--;
      this.fail("expected ',' or '}'");
    }
  }

  array(depth: number): unknown[] {
    this.i++;
    const arr: unknown[] = [];
    this.ws();
    if (this.s[this.i] === "]") {
      this.i++;
      return arr;
    }
    for (;;) {
      this.ws();
      arr.push(this.value(depth + 1));
      this.ws();
      const c = this.s[this.i];
      this.i++;
      if (c === ",") continue;
      if (c === "]") return arr;
      this.i--;
      this.fail("expected ',' or ']'");
    }
  }

  hex4(): number {
    const h = this.s.slice(this.i, this.i + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(h)) throw new JCSError("json: bad \\u escape");
    this.i += 4;
    return parseInt(h, 16);
  }

  str(): string {
    this.i++;
    let out = "";
    for (;;) {
      if (this.i >= this.s.length) throw new JCSError("json: unterminated string");
      const c = this.s[this.i]!;
      const code = c.charCodeAt(0);
      if (c === '"') {
        this.i++;
        if (!out.isWellFormed()) throw new JCSError("json: lone surrogate");
        return out;
      }
      if (code < 0x20) throw new JCSError("json: unescaped control character");
      if (c !== "\\") {
        out += c;
        this.i++;
        continue;
      }
      this.i++;
      const e = this.s[this.i++];
      switch (e) {
        case '"': out += '"'; break;
        case "\\": out += "\\"; break;
        case "/": out += "/"; break;
        case "b": out += "\b"; break;
        case "f": out += "\f"; break;
        case "n": out += "\n"; break;
        case "r": out += "\r"; break;
        case "t": out += "\t"; break;
        case "u": {
          const u = this.hex4();
          if (u >= 0xd800 && u <= 0xdfff) {
            if (u >= 0xdc00 || !this.lit("\\u")) throw new JCSError("json: lone surrogate");
            const lo = this.hex4();
            if (lo < 0xdc00 || lo > 0xdfff) throw new JCSError("json: lone surrogate");
            out += String.fromCharCode(u, lo);
          } else out += String.fromCharCode(u);
          break;
        }
        default:
          throw new JCSError("json: bad escape");
      }
    }
  }

  number(): number {
    const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(this.s.slice(this.i, this.i + 512));
    if (!m) this.fail("bad number");
    const text = m[0];
    this.i += text.length;
    if (this.canonicalIntegers && (m[2] || m[3] || text === "-0")) throw new JCSError("json: integer not in canonical form");
    const neg = text.startsWith("-");
    const intPart = m[1]!;
    const frac = m[2] ? m[2].slice(1) : "";
    const expText = m[3] ? m[3].slice(1) : "";
    if (text.length > 40 || expText.replace(/^[+-]/, "").length > 3) throw new JCSError("json: number is not an integer within ±(2^53-1)");
    const exp = expText ? parseInt(expText, 10) : 0;
    let digits = (intPart + frac).replace(/^0+(?=.)/, "");
    let shift = exp - frac.length;
    if (shift < 0) {
      // The value is an integer only if the last -shift digits are zeros.
      const cut = -shift;
      const tail = digits.length >= cut ? digits.slice(digits.length - cut) : digits;
      if (!/^0*$/.test(tail)) throw new JCSError("json: number is not an integer within ±(2^53-1)");
      digits = digits.length > cut ? digits.slice(0, digits.length - cut) : "0";
      shift = 0;
    }
    let v = BigInt(digits) * 10n ** BigInt(shift);
    if (v > SAFE) throw new JCSError("json: number is not an integer within ±(2^53-1)");
    if (neg) v = -v;
    return v === 0n ? 0 : Number(v);
  }
}
