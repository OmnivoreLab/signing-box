// FORMATS 71.146: the page's HPKE opener (RFC 9180 base, X25519/HKDF-SHA256/AES-256-GCM over WebCrypto) against a
// vector sealed by Go's cloudflare/circl (the library the ledger seals with), and refusals.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as core from "../../assets/core.js";

const v = JSON.parse(readFileSync(new URL("./vectors/hpke_circl.json", import.meta.url), "utf8"));
const b = (s) => Uint8Array.from(Buffer.from(s, "base64url"));
const subtle = globalThis.crypto.subtle;
const readerKey = (sk, pk) =>
  subtle.importKey("jwk", { kty: "OKP", crv: "X25519", d: sk, x: pk, ext: false }, { name: "X25519" }, false, ["deriveBits"]);
const args = async (o = {}) => ({
  privateKey: await readerKey(v.sk, v.pk),
  readerPub: b(v.pk),
  enc: b(v.enc),
  ct: b(v.ct),
  info: b(v.info),
  aad: b(v.aad),
  ...o,
});

test("formats_71_146_hpke_opens_a_circl_sealed_vector", async () => {
  assert.equal(new TextDecoder().decode(b(v.info)), "caphub-ledger-my-events-v1");
  assert.deepEqual(await core.hpkeOpen(await args()), b(v.pt));
});

test("formats_71_146_hpke_refuses_tampering_and_another_reader_key", async () => {
  const flip = (x, i = 0) => {
    const y = Uint8Array.from(x);
    y[i] ^= 1;
    return y;
  };
  const other = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
  const otherPub = new Uint8Array(await subtle.exportKey("raw", other.publicKey));
  const cases = {
    "tampered ct": { ct: flip(b(v.ct)) },
    "tampered tag": { ct: flip(b(v.ct), b(v.ct).length - 1) },
    "another aad (nonce)": { aad: flip(b(v.aad)) },
    "another info": { info: new TextEncoder().encode("caphub-ledger-my-events-v2") },
    "tampered enc": { enc: flip(b(v.enc), 5) },
    "another reader key": { privateKey: other.privateKey, readerPub: otherPub },
    "wrong reader pub in the context": { readerPub: otherPub },
    "short enc": { enc: b(v.enc).slice(1) },
  };
  for (const [name, o] of Object.entries(cases)) {
    await assert.rejects(core.hpkeOpen(await args(o)), undefined, name);
  }
});
