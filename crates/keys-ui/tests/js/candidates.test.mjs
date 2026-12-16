// FORMATS 71.148(a): PB as an untrusted key directory. The page resolves a first-registration passkey on a browser
// without hints only from a candidate it verifies itself; every other case stays NOT_MADE_HERE.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as core from "../../assets/core.js";

const subtle = globalThis.crypto.subtle;
const HOST = "keys.example.org";
const utf8 = new TextEncoder();
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) (out.set(p, i), (i += p.length));
  return out;
};
const sha = async (b) => new Uint8Array(await subtle.digest("SHA-256", b));

// Canonical CBOR, enough for COSE keys.
const head = (major, v) =>
  v < 24 ? Uint8Array.of((major << 5) | v) : v < 256 ? Uint8Array.of((major << 5) | 24, v) : Uint8Array.of((major << 5) | 25, v >> 8, v & 255);
const int = (v) => (v >= 0 ? head(0, v) : head(1, -1 - v));
const bstr = (b) => cat(head(2, b.length), b);
const map = (pairs) => cat(head(5, pairs.length), ...pairs.flatMap(([k, v]) => [int(k), typeof v === "number" ? int(v) : bstr(v)]));
const b64uBytes = (s) => Uint8Array.from(Buffer.from(s, "base64url"));

function rawToDer(raw) {
  const intDer = (b) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    let v = b.slice(i);
    if (v[0] & 0x80) v = cat(Uint8Array.of(0), v);
    return cat(Uint8Array.of(2, v.length), v);
  };
  const body = cat(intDer(raw.slice(0, 32)), intDer(raw.slice(32)));
  return cat(Uint8Array.of(0x30, body.length), body);
}

async function makeKey(alg) {
  if (alg === -7) {
    const k = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const raw = new Uint8Array(await subtle.exportKey("raw", k.publicKey));
    const cose = map([[1, 2], [3, -7], [-1, 1], [-2, raw.slice(1, 33)], [-3, raw.slice(33)]]);
    return { cose, sign: async (m) => rawToDer(new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k.privateKey, m))) };
  }
  if (alg === -8) {
    const k = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const x = new Uint8Array(await subtle.exportKey("raw", k.publicKey));
    return { cose: map([[1, 1], [3, -8], [-1, 6], [-2, x]]), sign: async (m) => new Uint8Array(await subtle.sign({ name: "Ed25519" }, k.privateKey, m)) };
  }
  const k = await subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  );
  const jwk = await subtle.exportKey("jwk", k.publicKey);
  const cose = map([[1, 3], [3, -257], [-1, b64uBytes(jwk.n)], [-2, Uint8Array.of(1, 0, 1)]]);
  return { cose, sign: async (m) => new Uint8Array(await subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, k.privateKey, m)) };
}

/** An honest assertion by `key` over `challenge` at `host`, with overrides for the negative cases. */
async function assertion(key, rawId, challenge, o = {}) {
  const cd = utf8.encode(
    JSON.stringify({
      type: o.type ?? "webauthn.get",
      challenge: Buffer.from(o.challenge ?? challenge).toString("base64url"),
      origin: o.origin ?? "https://" + HOST,
      ...(o.extra ?? {}),
    }),
  );
  const ad = cat(await sha(utf8.encode(o.rpId ?? HOST)), Uint8Array.of(o.flags ?? 0x05), Uint8Array.of(0, 0, 0, 7));
  const signer = o.signer ?? key;
  return { rawId, authenticatorData: ad, clientDataJSON: cd, signature: await signer.sign(cat(ad, await sha(cd))) };
}

const CRED = "Y3JlZGVudGlhbC1pZC1vbmU";
const cand = (key, id = CRED) => [{ credentialId: id, cose: core.b64u(key.cose) }];
const challenge = Uint8Array.from({ length: 32 }, (_, i) => i);
const refused = async (p) => assert.rejects(p, { message: core.NOT_MADE_HERE });

test("formats_71_148_a_first_registration_passkey_resolves_to_the_same_identity_as_on_its_home_device", async () => {
  for (const alg of [-7, -8, -257]) {
    const key = await makeKey(alg);
    // Home device: identity = SHA-256 of the registered COSE bytes (FORMATS line 16), kept as this browser's hint.
    const home = core.hex(await sha(key.cose));
    const hinted = core.pickedIdentity(core.addKnown(core.parseKnown(""), CRED, home), CRED, null);
    // Fresh browser: no hint, no userHandle; PB's candidate, verified here.
    const fresh = await core.identityFromCandidate(cand(key), await assertion(key, CRED, challenge), challenge, HOST, subtle);
    assert.equal(fresh, home, `alg ${alg}`);
    assert.equal(fresh, hinted);
  }
});

test("formats_71_148_a_wrong_key_or_mismatched_rawId_grants_nothing", async () => {
  const key = await makeKey(-7);
  const other = await makeKey(-7);
  // PB offers a different key for this credential id: the signature fails.
  await refused(core.identityFromCandidate(cand(other), await assertion(key, CRED, challenge), challenge, HOST, subtle));
  // Signed by another authenticator than the candidate's key.
  await refused(core.identityFromCandidate(cand(key), await assertion(key, CRED, challenge, { signer: other }), challenge, HOST, subtle));
  // The candidate is for another credential id.
  await refused(core.identityFromCandidate(cand(key, "b3RoZXItY3JlZGVudGlhbA"), await assertion(key, CRED, challenge), challenge, HOST, subtle));
  await refused(core.identityFromCandidate([], await assertion(key, CRED, challenge), challenge, HOST, subtle));
  await refused(core.identityFromCandidate(undefined, await assertion(key, CRED, challenge), challenge, HOST, subtle));
});

test("formats_71_148_a_the_page_checks_the_whole_assertion", async () => {
  const key = await makeKey(-7);
  const cases = {
    "another challenge": { challenge: new Uint8Array(32) },
    "another origin": { origin: "https://keys.caphub.app" },
    "near-miss origin": { origin: "https://" + HOST + ":443" },
    "another rpId": { rpId: "keys.caphub.app" },
    "type create": { type: "webauthn.create" },
    "cross-origin": { extra: { crossOrigin: true } },
    "cross-origin as a string": { extra: { crossOrigin: "true" } },
    "a top origin": { extra: { topOrigin: "https://evil.example" } },
    "no UV": { flags: 0x01 },
    "no UP": { flags: 0x04 },
  };
  for (const [name, o] of Object.entries(cases)) {
    await assert.rejects(
      core.identityFromCandidate(cand(key), await assertion(key, CRED, challenge, o), challenge, HOST, subtle),
      { message: core.NOT_MADE_HERE },
      name,
    );
  }
});

test("formats_71_148_a_a_re_encoded_or_non_box_cose_key_fails_closed", async () => {
  const key = await makeKey(-7);
  const k = core.parseCoseKey(key.cose);
  const variants = {
    "labels reordered": map([[3, -7], [1, 2], [-1, 1], [-2, k.x], [-3, k.y]]),
    "extra label": map([[1, 2], [3, -7], [-1, 1], [-2, k.x], [-3, k.y], [-4, 0]]),
    "non-shortest map head": cat(Uint8Array.of(0xb8, 5), key.cose.slice(1)),
    "non-shortest x length": cat(key.cose.slice(0, 7), Uint8Array.of(0x58, 32), key.cose.slice(8)),
    "trailing byte": cat(key.cose, Uint8Array.of(0)),
    "alg does not match kty": map([[1, 2], [3, -8], [-1, 1], [-2, k.x], [-3, k.y]]),
    "short x": map([[1, 2], [3, -7], [-1, 1], [-2, k.x.slice(1)], [-3, k.y]]),
  };
  for (const [name, cose] of Object.entries(variants)) {
    assert.throws(() => core.parseCoseKey(cose), undefined, name);
    await assert.rejects(
      core.identityFromCandidate([{ credentialId: CRED, cose: core.b64u(cose) }], await assertion(key, CRED, challenge), challenge, HOST, subtle),
      { message: core.NOT_MADE_HERE },
      name,
    );
  }
  // Ed25519 small order and non-canonical; RSA too small, wrong exponent.
  for (const y of ["0100000000000000000000000000000000000000000000000000000000000000", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"]) {
    assert.throws(() => core.parseCoseKey(map([[1, 1], [3, -8], [-1, 6], [-2, Uint8Array.from(Buffer.from(y, "hex"))]])));
  }
  const rsa = core.parseCoseKey((await makeKey(-257)).cose);
  assert.throws(() => core.parseCoseKey(map([[1, 3], [3, -257], [-1, rsa.n.slice(0, 128)], [-2, Uint8Array.of(1, 0, 1)]])));
  assert.throws(() => core.parseCoseKey(map([[1, 3], [3, -257], [-1, rsa.n], [-2, Uint8Array.of(3)]])));
});

test("formats_71_148_a_the_passkey_list_is_strict_on_every_link", () => {
  const enc = (v) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const good = [{ credential_id: CRED, cose_public_key: "p".repeat(100) }];
  assert.deepEqual(core.parsePasskeyCandidates(enc(good)), [{ credentialId: CRED, cose: "p".repeat(100) }]);
  for (const bad of [
    [],
    Array(5).fill(good[0]),
    [good[0], good[0]],
    [{ ...good[0], identity: "a".repeat(64) }],
    [{ credential_id: CRED }],
    [{ credential_id: "short", cose_public_key: "p".repeat(100) }],
    [{ credential_id: CRED, cose_public_key: "not base64url!" }],
    { credential_id: CRED, cose_public_key: "p".repeat(100) },
  ]) {
    assert.throws(() => core.parsePasskeyCandidates(enc(bad)), undefined, JSON.stringify(bad));
  }
  assert.throws(() => core.parsePasskeyCandidates("x".repeat(6001)));
  assert.throws(() => core.parsePasskeyCandidates("!!"));

  const cb = core.configCallbacks(["https://pb.example.org/box-link/callback"]);
  const base = `state=${"s".repeat(43)}&return_to=${encodeURIComponent(cb[0])}`;
  const p = enc(good);
  const id = core.parseLink(`#link?op=identity&${base}&link_challenge=${"c".repeat(43)}&passkeys=${p}`, cb);
  assert.deepEqual(id.passkeys, [{ credentialId: CRED, cose: "p".repeat(100) }]);
  // Without the parameter the link is exactly as before (no passkeys member).
  assert.equal("passkeys" in core.parseLink(`#link?op=identity&${base}&challenge=${"c".repeat(43)}`, cb), false);
  // An empty list says nothing about the account (new or known): refused on every link, never read as "new".
  const t = "a".repeat(64);
  const rec = `op=recover&identity=${t}&challenge=${"c".repeat(43)}`;
  for (const q of ["op=identity", `op=link&tenant=${t}`, `tenant=${t}`, `op=unlink&tenant=${t}&key_ref=${t}`, rec]) {
    assert.throws(() => core.parseLink(`#link?${q}&${base}&passkeys=${enc([])}`, cb), /bad passkey list/, q);
  }
  // Connecting, removing and recovering a key carry the account's list too.
  for (const q of [`op=link&tenant=${t}`, `tenant=${t}`, `op=unlink&tenant=${t}&key_ref=${t}`, rec]) {
    assert.deepEqual(core.parseLink(`#link?${q}&${base}&passkeys=${p}`, cb).passkeys, id.passkeys, q);
    assert.equal("passkeys" in core.parseLink(`#link?${q}&${base}`, cb), false);
  }
  assert.throws(() => core.parseLink(`#link?op=identity&${base}&passkeys=${p}&passkeys=${p}`, cb), /repeated/);
  // A rule book and a statement carry it behind them; nothing else is accepted there.
  for (const kind of ["rulebook", "sign"]) {
    assert.deepEqual(core.parseHandoff(`#${kind}=abc`, kind), { value: "abc", passkeys: null });
    assert.deepEqual(core.parseHandoff(`#${kind}=abc&passkeys=${p}`, kind), { value: "abc", passkeys: id.passkeys });
    for (const bad of ["", "a.b", `abc&passkeys=${enc([])}`, "abc&passkeys=", "abc&x=1", `abc&passkeys=${p}&x=1`, `abc&passkeys=${p}&passkeys=${p}`, "abc&"]) {
      assert.throws(() => core.parseHandoff(`#${kind}=${bad}`, kind), undefined, bad);
    }
  }
});

test("formats_71_148_a_candidates_are_tried_only_when_hint_and_userHandle_both_fail", () => {
  // The 32-byte userHandle (recovery) path is unchanged: pickedIdentity answers before any candidate.
  const id = "b".repeat(64);
  assert.equal(core.pickedIdentity(core.parseKnown(""), CRED, Buffer.from(id, "hex")), id);
  const keys = [{ credentialId: CRED, cose: "p".repeat(100) }];
  const none = core.parseKnown("");
  const h16 = new Uint8Array(16).buffer;
  assert.deepEqual(core.pickStep(none, CRED, Buffer.from(id, "hex"), keys, true), { identity: id });
  assert.deepEqual(core.pickStep(core.addKnown(none, CRED, id), CRED, null, keys, true), { identity: id });
  assert.deepEqual(core.pickStep(none, CRED, h16, keys, true), { verify: true });
  // No user handle after asking for named keys: it could be a recovered key, so nothing is concluded; asked again.
  for (const uh of [null, undefined, new ArrayBuffer(0)]) {
    assert.deepEqual(core.pickStep(none, CRED, uh, keys, true), { again: true });
    assert.deepEqual(core.pickStep(none, CRED, uh, keys, false), { verify: true });
    assert.throws(() => core.pickStep(none, CRED, uh, null, false), { message: core.NOT_MADE_HERE });
  }
  // A key PB didn't name for this account is refused, even one this browser knows.
  assert.throws(() => core.pickStep(core.addKnown(none, "x".repeat(22), id), "x".repeat(22), null, keys, false), { message: core.OTHER_ACCOUNT });
  const app = readFileSync(new URL("../../assets/app.js", import.meta.url), "utf8");
  assert.equal(app.split("core.identityFromCandidate(").length, 2, "one call site");
  assert.ok(app.indexOf("core.pickStep(") > 0 && app.indexOf("core.pickStep(") < app.indexOf("core.identityFromCandidate("));
});

test("formats_71_148_a_ecdsa_der_is_strict", () => {
  const raw = Uint8Array.from({ length: 64 }, (_, i) => i + 1);
  assert.deepEqual(core.ecdsaDerToRaw(rawToDer(raw)), raw);
  const der = rawToDer(raw);
  // A 33-byte INTEGER must be a 0x00 sign pad before a high byte, never another lead byte.
  const r33 = cat(Uint8Array.of(2, 33, 1), raw.slice(0, 32));
  const s = cat(Uint8Array.of(2, 32), raw.slice(32));
  const lead1 = cat(Uint8Array.of(0x30, r33.length + s.length), r33, s);
  for (const bad of [der.slice(0, -1), cat(der, Uint8Array.of(0)), lead1, Uint8Array.of(0x31, ...der.slice(1))]) {
    assert.throws(() => core.ecdsaDerToRaw(bad));
  }
});

test("formats_71_148_a_a_browser_without_the_algorithm_or_a_huge_cbor_head_is_not_made_here", async () => {
  const key = await makeKey(-8);
  // A browser whose WebCrypto has no Ed25519: the import throws, the page shows the message.
  const noEd = { importKey: async () => { throw new Error("NotSupportedError"); }, verify: subtle.verify.bind(subtle) };
  await refused(core.identityFromCandidate(cand(key), await assertion(key, CRED, challenge), challenge, HOST, noEd));
  // A map head claiming 2^32-1 entries, and a byte string claiming more bytes than are present: refused, bounded.
  assert.throws(() => core.parseCoseKey(Uint8Array.of(0xba, 0xff, 0xff, 0xff, 0xff, 0x01, 0x02)));
  assert.throws(() => core.parseCoseKey(Uint8Array.of(0xa1, 0x21, 0x5a, 0xff, 0xff, 0xff, 0xff, 0x00)));
  assert.throws(() => core.parseCoseKey(Uint8Array.of(0xbb, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2)));
});
