// FORMATS 71.43: a new person's two links. PB's first link carries no challenge; after the recovery code is saved the
// page goes (same tab, top level) to PB's challenge page, and PB's second link brings the challenge. These tests use
// PB's exact URL shapes (PB BoxLinkChallenge.tsx / boxLink.service.ts).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as core from "../../assets/core.js";

const PB = "https://dev.example.org";
const R = PB + "/box-link/callback";
const CALLBACKS = [R];
const S = "s".repeat(42) + "A";
const C = "c".repeat(42) + "Q";
const HASH = "ab".repeat(32);
// PB builds both links with URLSearchParams, in this order.
const hop1 = "#link?" + new URLSearchParams({ op: "identity", state: S, return_to: R });
const hop2 = "#link?" + new URLSearchParams({ op: "identity", state: S, return_to: R, challenge: C });

test("round trip: first link → PB's challenge page → second link, state and return_to unchanged", () => {
  const first = core.parseLink(hop1, CALLBACKS);
  assert.deepEqual([first.newUser, first.challenge, first.state, first.returnTo], [true, null, S, R]);
  assert.equal(core.challengeUrl(first, CALLBACKS), `${PB}/box-link/challenge#state=${S}`);
  const second = core.parseLink(hop2, CALLBACKS);
  assert.deepEqual([second.newUser, second.challenge, second.state, second.returnTo], [true, C, S, R]);
  // The second link has its challenge: no second hop.
  assert.throws(() => core.challengeUrl(second, CALLBACKS), /no challenge hop/);
});

test("the hop goes only to the origin of a return_to on the pinned list, and carries only the state", () => {
  const first = core.parseLink(hop1, CALLBACKS);
  const url = new URL(core.challengeUrl(first, CALLBACKS));
  assert.equal(url.origin, PB);
  assert.equal(url.pathname, "/box-link/challenge");
  assert.equal(url.search, "");
  assert.equal(url.hash, "#state=" + S);
  // A link whose return_to is not on the list never gets a hop URL (parseLink refuses it first, too).
  assert.throws(() => core.challengeUrl({ ...first, returnTo: "https://evil.example/box-link/callback" }, CALLBACKS));
  assert.throws(() => core.challengeUrl({ ...first, state: "short" }, CALLBACKS), /bad link state/);
  assert.throws(() => core.challengeUrl({ ...first, newUser: false }, CALLBACKS));
  assert.throws(() => core.challengeUrl({ ...first, op: "recover" }, CALLBACKS));
});

test("the kept hop is exactly {state, code_hash}; anything else counts as nothing kept", () => {
  assert.deepEqual(core.parseHop(JSON.stringify({ state: S, code_hash: HASH })), { state: S, code_hash: HASH });
  for (const bad of [
    "null",
    "not json",
    JSON.stringify({ state: S }),
    JSON.stringify({ state: S, code_hash: HASH, code: "ABCD-EFGH" }),
    JSON.stringify({ state: S, code_hash: HASH.toUpperCase() }),
    JSON.stringify({ state: S, code_hash: HASH.slice(2) }),
    JSON.stringify({ state: "x", code_hash: HASH }),
    JSON.stringify([S, HASH]),
  ]) {
    assert.equal(core.parseHop(bad), null, bad);
  }
  assert.equal(core.LINK_EXPIRED, "This link has expired. Start again.");
});

test("app.js: the hop keeps only state + code hash, refuses a second link it didn't start, and clears everywhere", () => {
  const app = readFileSync(new URL("../../assets/app.js", import.meta.url), "utf8");
  const sets = app.split("\n").filter((l) => l.includes("sessionStorage.setItem(HOP_STORE"));
  assert.deepEqual(sets.map((l) => l.trim()), [
    "sessionStorage.setItem(HOP_STORE, JSON.stringify({ state: link.state, code_hash: codeHash }));",
  ]);
  // Navigation to PB only through leave() (location.replace) with challengeUrl's result, after the hash is kept.
  assert.match(app, /const url = core\.challengeUrl\(link, linkCallbacks\);\n    const codeHash = await core\.recoveryCodeHash\(pendingCode\);\n    sessionStorage\.setItem\(HOP_STORE[^\n]*\n    pendingCode = null;\n    leave\(url\);/);
  assert.match(app, /function leave\(url\) \{\n  sessionStorage\.removeItem\(LINK_STORE\);\n  link = null;\n  location\.replace\(url\);/);
  // Second link: only with a kept hop for the same state; else the one refusal, no registration.
  assert.match(app, /const hop = core\.parseHop\(sessionStorage\.getItem\(HOP_STORE\) \|\| "null"\);\n    show\("register-step"\);\n    if \(!hop \|\| hop\.state !== link\.state\) \{\n      offerStartAgain\(\);/);
  assert.ok(app.includes("recovery_code_hash: hopHash || (await core.recoveryCodeHash(pendingCode)),"));
  // Cleared: on a fresh code (restart), Start again, success, and both failure paths.
  const body = (name) => app.slice(app.indexOf("function " + name + "("), app.indexOf("\n}\n", app.indexOf("function " + name + "(")));
  for (const f of ["newCode", "offerStartAgain", "clearHop"]) assert.ok(body(f).includes(f === "clearHop" ? "sessionStorage.removeItem(HOP_STORE);" : "clearHop();"), f);
  assert.ok(body("confirmRegistration").includes("    pendingCode = null;\n    clearHop();"), "success");
  assert.ok(body("confirmRegistration").includes("  })().catch((e) => {\n    clearHop();"), "confirm failure");
  assert.ok(body("register").includes("  })().catch((e) => {\n    clearHop();"), "create failure");
  // The code itself is never kept in any storage.
  for (const line of app.split("\n").filter((l) => /Storage\./.test(l))) {
    assert.ok(!/pendingCode|recovery-code|oldCode/.test(line), line.trim());
  }
});
