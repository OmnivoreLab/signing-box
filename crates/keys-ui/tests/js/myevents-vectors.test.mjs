// FORMATS 71.146: pb-ledger's My events vectors (pb-ledger 8dc4605, vectors/my-events-vectors.json, a real pb-ledger
// run re-sealed with fixed randomness; the reference check order is Go myevents.CheckBundle), replayed through the
// page's own path: core.hpkeOpen with the reader key, then verify.js under the vectors' pin.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import * as core from "../../assets/core.js";
import * as verify from "../../assets/verify.js";

const raw = readFileSync(new URL("./vectors/my-events-vectors.json", import.meta.url));
const v = JSON.parse(raw);
const subtle = globalThis.crypto.subtle;
const b = (s) => Uint8Array.from(Buffer.from(s, "base64url"));
const reader = (sk, pk) =>
  subtle.importKey("jwk", { kty: "OKP", crv: "X25519", d: sk, x: pk, ext: false }, { name: "X25519" }, false, ["deriveBits"]);
const pin = verify.parsePin(core.canonical(v.root_key_pin));

async function open(c, sk = v.reader_private_key) {
  return core.hpkeOpen({
    privateKey: await reader(sk, v.reader_public_key),
    readerPub: b(v.reader_public_key),
    enc: b(c.sealed.enc),
    ct: b(c.sealed.ct),
    info: new TextEncoder().encode(core.MY_EVENTS_HPKE_INFO),
    aad: b(v.nonce),
  });
}
const answerOf = (pt) => ({ nonce: v.nonce, streams: JSON.parse(new TextDecoder().decode(pt)).streams.map((s) => s.stream) });

test("my_events_vectors_file_is_the_pinned_one", () => {
  assert.equal(createHash("sha256").update(raw).digest("hex"), "ca505b09d862e46bc594bd2c1cad716a28dc38f5ba9637e26e1343a07c0e8896");
  assert.equal(v.hpke.info, core.MY_EVENTS_HPKE_INFO);
  assert.equal(v.cases.length, 7);
});

test("my_events_vectors_every_sealed_case_opens_to_its_exact_plaintext", async () => {
  for (const c of v.cases) {
    const pt = await open(c);
    if (c.plaintext !== undefined) assert.equal(new TextDecoder().decode(pt), c.plaintext, c.name);
    assert.equal(createHash("sha256").update(pt).digest("hex"), c.plaintext_sha256, c.name);
  }
});

// The failing check each case expects (CheckBundle's names) → the verifier's reason.
const REASON = { leaf: /leaf/, event: /event/, merkle: /proof/, root_key: /root/, anchor: /anchor/ };

test("my_events_vectors_replay_valid_and_each_tamper_case", async () => {
  for (const c of v.cases) {
    const pt = await open(c);
    const r = verify.verifyMyEvents(pt, answerOf(pt), pin);
    const anchored = r.items.filter((i) => !i.pending);
    if (c.expect === "ok") {
      for (const i of anchored) assert.equal(i.ok, true, `${c.name}: ${i.reason}`);
      // Records not in an anchored epoch yet are never shown as checked.
      for (const i of r.items.filter((i) => i.pending)) assert.equal(i.ok, false);
      assert.ok(anchored.length > 0);
    } else {
      const bad = r.items.filter((i) => !i.ok && !i.pending);
      assert.ok(bad.length > 0, c.name);
      assert.match(bad.map((i) => i.reason).join(" | "), REASON[c.expect], c.name);
      assert.equal(core.eventsSummary(r).failed, true, c.name);
    }
  }
});

test("my_events_vectors_another_reader_key_cannot_open", async () => {
  const c = v.cases.find((x) => x.name === v.wrong_reader.case);
  await assert.rejects(open(c, v.wrong_reader_private_key));
});

test("my_events_vectors_an_explorer_pin_that_differs_from_the_image_is_refused", async () => {
  // The image's pin decides; a differing (explorer) pin never verifies the real roots.
  const c = v.cases.find((x) => x.expect === "ok");
  const other = verify.parsePin(core.canonical(v.root_key_pin_mismatch.explorer_pin));
  const pt = await open(c);
  const r = verify.verifyMyEvents(pt, answerOf(pt), other);
  assert.ok(r.items.filter((i) => !i.pending).every((i) => !i.ok && /root/.test(i.reason)));
});

// 71.146 (f8a7362): checked records link the explorer epoch and the anchor tx; bases only as strict https prefixes.
test("my_events_links_exact_hrefs_and_only_from_strict_https_bases", async () => {
  const EXPLORER = "https://ledger.example/explorer/epoch/";
  const TX = "https://amoy.polygonscan.com/tx/";
  const bases = { explorer: core.linkBase(EXPLORER), tx: core.linkBase(TX) };
  assert.deepEqual(bases, { explorer: EXPLORER, tx: TX });
  const c = v.cases.find((x) => x.expect === "ok");
  const pt = await open(c);
  const r = verify.verifyMyEvents(pt, answerOf(pt), pin);
  const first = r.items.find((i) => i.ok);
  const rec = first.record;
  assert.deepEqual(core.eventLinks(first, bases), [
    ["Epoch on the explorer", EXPLORER + rec.epoch + ".html", "epoch " + rec.epoch],
    ["Anchor transaction (look up; not checked here)", TX + rec.anchor.tx, rec.anchor.tx],
  ]);
  // Never for a record that isn't checked (pending or failed).
  for (const i of r.items.filter((x) => !x.ok)) assert.deepEqual(core.eventLinks(i, bases), []);
  // Bad bases: no link at all, the checks unchanged.
  for (const bad of [
    "javascript:alert(1)/",
    "http://ledger.example/explorer/epoch/",
    "https://u:p@ledger.example/explorer/epoch/",
    "https://ledger.example:8443/explorer/epoch/",
    "https://ledger.example/explorer/epoch",
    "https://ledger.example/x/?a=/",
    "https://ledger.example/x/#/",
    "https://LEDGER.example/x/",
    "//ledger.example/x/",
    undefined,
    42,
  ]) {
    assert.equal(core.linkBase(bad), null, String(bad));
  }
  assert.deepEqual(core.eventLinks(first, { explorer: null, tx: null }), []);
});
