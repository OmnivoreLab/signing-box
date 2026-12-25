// The page itself (app.js), run against a stand-in browser: a known account is only asked to use its trading key, a new
// one only creates it, and PB's list never opens anything the key's own signature doesn't.
import { test } from "node:test";
import assert from "node:assert/strict";
import { webcrypto as wc } from "node:crypto";
import * as core from "../../assets/core.js";

const HOST = "keys.example.com";
const CB = "https://pb.example.com/box-link/callback";
const S = "s".repeat(43);
const T = "a".repeat(64);
const utf8 = new TextEncoder();
const b64u = core.b64u;

/** A P-256 passkey: `handle` null leaves the user handle out. */
async function passkey(name, handle) {
  const k = await wc.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const raw = new Uint8Array(await wc.subtle.exportKey("raw", k.publicKey));
  const cose = new Uint8Array([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32, ...raw.slice(1, 33), 0x22, 0x58, 32, ...raw.slice(33)]);
  const rawId = utf8.encode(name.padEnd(24, "-"));
  const identity = core.hex(new Uint8Array(await wc.subtle.digest("SHA-256", cose)));
  return { k, rawId, id: b64u(rawId), identity, handle, row: { credential_id: b64u(rawId), cose_public_key: b64u(cose) } };
}
const derInt = (b) => {
  let v = [...b];
  while (v.length > 1 && v[0] === 0 && !(v[1] & 0x80)) v.shift();
  if (v[0] & 0x80) v = [0, ...v];
  return [2, v.length, ...v];
};
async function assertion(p, publicKey, withHandle) {
  const clientDataJSON = utf8.encode(JSON.stringify({ type: "webauthn.get", challenge: b64u(publicKey.challenge), origin: "https://" + HOST, crossOrigin: false }));
  const rp = new Uint8Array(await wc.subtle.digest("SHA-256", utf8.encode(HOST)));
  const authenticatorData = new Uint8Array([...rp, 0x05, 0, 0, 0, 1]);
  const cd = new Uint8Array(await wc.subtle.digest("SHA-256", clientDataJSON));
  const sig = new Uint8Array(await wc.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, p.k.privateKey, new Uint8Array([...authenticatorData, ...cd])));
  const der = [...derInt(sig.slice(0, 32)), ...derInt(sig.slice(32))];
  return { rawId: p.rawId, response: { authenticatorData, clientDataJSON, signature: new Uint8Array([0x30, der.length, ...der]), userHandle: withHandle ? p.handle : null } };
}
const list = (...rows) => Buffer.from(JSON.stringify(rows)).toString("base64url");
// Lets the page's promise chains settle; generous, so a loaded machine never cuts it short.
const tick = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setTimeout(r, 5)); };

let n = 0;
/** Opens the page at `hash`. `device(publicKey)` answers get(); create() fails with `createError`. */
async function open(hash, { device = null, hints = {}, createError = "NotAllowedError", session = {} } = {}) {
  const els = new Map();
  const el = (id) => {
    if (!els.has(id)) {
      const on = {};
      els.set(id, {
        id, hidden: false, textContent: "", value: "", disabled: false, checked: false, dataset: {}, style: {}, options: [], on,
        classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
        addEventListener: (t, f) => (on[t] = f), removeEventListener() {}, setSelectionRange() {}, focus() {}, blur() {}, remove() {},
        replaceChildren() {}, append() {}, prepend() {}, appendChild() {}, setAttribute() {}, removeAttribute() {}, insertRow: () => ({ insertCell: () => ({}) }),
        querySelectorAll: () => [], querySelector: () => null,
      });
    }
    return els.get(id);
  };
  const sections = ["choose", "register-step", "connect", "review", "rulebook", "done"].map(el);
  sections.forEach((s) => (s.hidden = true));
  for (const id of ["use-existing-bar", "start-again-bar"]) el(id).hidden = true;
  const store = (init) => {
    const m = new Map(Object.entries(init));
    return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
  };
  const calls = { get: [], create: [], posts: [], left: [], fragment: [] };
  const fail = (name) => Object.assign(new Error(name), { name });
  const g = {
    document: { body: el("body"), documentElement: el("html"), getElementById: el, querySelector: (q) => el(q), querySelectorAll: (q) => (q.includes("section") ? sections : []), createElement: () => el("new" + els.size), createElementNS: () => el("new" + els.size), createTextNode: (t) => ({ textContent: t }), documentElement: el("html"), addEventListener() {} },
    location: { hash, pathname: "/", hostname: HOST, host: HOST, origin: "https://" + HOST, replace: (u) => calls.left.push(u), reload() {} },
    // v15: the page puts an announced fragment back for start(); the stand-in keeps whatever the URL names after "#".
    history: { replaceState(_s, _t, url) { const i = String(url).indexOf("#"); g.location.hash = i < 0 ? "" : String(url).slice(i); } },
    localStorage: store({ "caphub-keys-known": JSON.stringify(hints) }), sessionStorage: store(session),
    navigator: { credentials: {
      get: async ({ publicKey }) => { calls.get.push(publicKey); if (!device) throw fail("NotAllowedError"); return device(publicKey); },
      create: async ({ publicKey }) => {
        calls.create.push(publicKey);
        if (createError) throw fail(createError);
        return { rawId: utf8.encode("made-here".padEnd(24, "-")), response: { attestationObject: new Uint8Array(8), clientDataJSON: new Uint8Array(8) } };
      },
    }, clipboard: {} },
    CSS: { supports: () => true }, addEventListener() {},
    fetch: async (u, o) => {
      // v15: the box confirms the hand-over fragment it was told about (exactly {"ok": true}); kept apart from posts.
      if (u === "/v1/visit/fragment") { calls.fragment.push(o); return { ok: true, status: 200, json: async () => ({ ok: true }) }; }
      if (o && o.method === "POST") calls.posts.push(u);
      return { ok: true, status: 200, json: async () => ({ link_callbacks: [CB], door_ips: [] }) };
    },
  };
  g.window = Object.assign({ PublicKeyCredential: function () {}, addEventListener() {} }, g);
  for (const [k, v] of Object.entries(g)) Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
  await import("../../assets/app.js?" + ++n);
  await tick();
  const press = async (id) => { el(id).on.click({}); await tick(); };
  const shown = () => sections.filter((s) => !s.hidden).map((s) => s.id);
  return { el, calls, press, shown };
}
const link = (q) => "#link?" + new URLSearchParams({ state: S, return_to: CB, ...q });
const H16 = new Uint8Array(16).fill(7);

test("a new account only creates: the device is never asked for an existing key", async () => {
  const p = await open(link({ op: "identity" }));
  assert.deepEqual(p.shown(), ["register-step"]);
  assert.equal(p.calls.get.length, 0);
  // Step 3 of the account's setup: the three-step bar, and its own part 3a.
  assert.equal(p.el("progress").hidden, false);
  assert.equal(p.el("register-title").textContent, "3a · Save your recovery code");
});

test("3b, back from PB with the challenge: the same card, the bar, no banner, the saved-code line above the button", async () => {
  const p = await open(link({ op: "identity", challenge: "c".repeat(43) }), {
    session: { "caphub-keys-hop": JSON.stringify({ state: S, code_hash: "a".repeat(64) }) },
  });
  assert.deepEqual(p.shown(), ["register-step"]);
  assert.deepEqual([p.el("progress").hidden, p.el("code-block").hidden], [false, true]);
  assert.equal(p.el("register-title").textContent, "3b · Issue the trading key");
  assert.equal(p.el("code-kept").hidden, false);
  assert.equal(p.el("register-msg").textContent, "");
  assert.equal(p.el("register").disabled, false);
  assert.equal(p.el("never-stored").hidden, true, "the never-stored sentence only beside a shown code");
});

test("3c, after the device made the key: the same card, its line above the confirm button, no never-stored sentence", async () => {
  const p = await open(link({ op: "identity", challenge: "c".repeat(43) }), {
    createError: null,
    session: { "caphub-keys-hop": JSON.stringify({ state: S, code_hash: "a".repeat(64) }) },
  });
  await p.press("register");
  assert.equal(p.el("register-title").textContent, "3c · Confirm it once more");
  assert.deepEqual([p.el("confirm-hint").hidden, p.el("code-kept").hidden, p.el("never-stored").hidden], [false, true, true]);
  assert.deepEqual([p.el("register-confirm").hidden, p.el("register").hidden], [false, true]);
  assert.equal(p.el("register-msg").textContent, "");
  assert.equal(p.el("progress").hidden, false);
});

test("an expired hop offers only Start again, with no sentence about a code", async () => {
  const p = await open(link({ op: "identity", challenge: "c".repeat(43) }));
  assert.equal(p.el("register-msg").textContent, core.LINK_EXPIRED);
  assert.deepEqual([p.el("start-again-bar").hidden, p.el("never-stored").hidden, p.el("code-block").hidden], [false, true, true]);
});

test("3a keeps the never-stored sentence beside the code", async () => {
  const p = await open(link({ op: "identity" }));
  assert.equal(p.el("never-stored").hidden, false);
  assert.equal(p.el("code-block").hidden, false);
});

test("a known account only uses its key, in a browser that has never seen it, on every way", async () => {
  const a = await passkey("mine", H16);
  for (const hash of [link({ tenant: T, passkeys: list(a.row) }), link({ op: "unlink", tenant: T, key_ref: T, passkeys: list(a.row) })]) {
    const p = await open(hash, { device: (o) => assertion(a, o, true) });
    assert.deepEqual(p.shown(), ["choose"]);
    assert.equal(p.el("progress").hidden, true, "no setup bar for a known account");
    await p.press("use-passkey");
    assert.deepEqual(p.calls.get[0].allowCredentials.map((c) => b64u(c.id)), [a.id]);
    assert.equal(p.el("identity").textContent, a.identity, p.el("choose-msg").textContent);
    assert.equal(p.calls.create.length, 0);
  }
  // A rule book: the key is recognised, then the (here meaningless) rule book itself is judged.
  const r = await open("#rulebook=e30&passkeys=" + list(a.row), { device: (o) => assertion(a, o, true) });
  assert.deepEqual(r.shown(), ["choose"]);
  await r.press("use-passkey");
  assert.equal(r.el("identity").textContent, a.identity);
});

test("cancelled or not on this device: the way to recovery, never creating", async () => {
  const a = await passkey("mine", H16);
  const p = await open(link({ tenant: T, passkeys: list(a.row) }));
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["choose"]);
  // v14: the device's refusal names the way to recovery in its own words (core.withLostKey's NotAllowedError case).
  assert.equal(p.el("choose-msg").textContent, core.withLostKey(core.plainDeviceError({ name: "NotAllowedError" })));
  assert.match(p.el("choose-msg").textContent, /recover a lost trading key in Caphub's Settings\.$/);
  assert.equal(p.calls.create.length, 0);
});

test("a foreign or manipulated list opens nothing", async () => {
  const mine = await passkey("mine", H16);
  const other = await passkey("other", H16);
  const nothing = async (passkeys, device, want) => {
    const p = await open(link({ tenant: T, passkeys }), { device });
    await p.press("use-passkey");
    assert.deepEqual([p.shown(), p.el("identity").textContent, p.calls.posts], [["choose"], "", []]);
    assert.equal(p.el("choose-msg").textContent, want);
  };
  // Somebody else's list: the device's answer with my key isn't on it.
  await nothing(list(other.row), (o) => assertion(mine, o, true), core.OTHER_ACCOUNT);
  // My credential id with somebody else's public key (PB naming their identity for me): my signature doesn't fit it.
  await nothing(list({ ...mine.row, cose_public_key: other.row.cose_public_key }), (o) => assertion(mine, o, true), core.NOT_MADE_HERE);
  // Their credential id with my public key: the device answers with theirs, which doesn't fit mine.
  await nothing(list({ ...other.row, cose_public_key: mine.row.cose_public_key }), (o) => assertion(other, o, true), core.NOT_MADE_HERE);
});

test("a recovered key is never mistaken for a first one when the device leaves its user handle out", async () => {
  const identity = "b".repeat(64);
  const a = await passkey("recovered", Uint8Array.from(Buffer.from(identity, "hex")));
  const p = await open(link({ tenant: T, passkeys: list(a.row) }), { device: (o) => assertion(a, o, !o.allowCredentials) });
  await p.press("use-passkey");
  assert.deepEqual([p.shown(), p.el("identity").textContent, p.el("choose-msg").textContent], [["choose"], "", core.ONCE_MORE]);
  await p.press("use-passkey");
  assert.equal(p.calls.get[1].allowCredentials, undefined);
  assert.equal(p.el("identity").textContent, identity);
});

test("a recovery makes no second key where the account's own still is", async () => {
  const a = await passkey("mine", H16);
  const q = { op: "recover", identity: a.identity, challenge: "c".repeat(43), account: "me@example.com", passkeys: list(a.row) };
  const p = await open(link(q), { createError: "InvalidStateError" });
  assert.deepEqual(p.shown(), ["register-step"]);
  p.el("old-code").value = "x";
  await p.press("register");
  // A new recovery code is shown, so the press asks first; "Yes, continue" makes the key (in the same click).
  assert.equal(p.el("code-confirm").hidden, false);
  assert.equal(p.calls.create.length, 0, "nothing before Yes");
  await p.press("code-confirm-yes");
  const o = p.calls.create[0];
  assert.deepEqual(o.excludeCredentials.map((c) => b64u(c.id)), [a.id]);
  assert.match(o.user.name, /^me@example\.com \(recovered /);
  assert.equal(p.el("register-msg").textContent, core.STILL_HERE);
  assert.equal(p.el("use-existing-bar").hidden, false);
  await p.press("use-existing");
  assert.deepEqual(p.calls.left, [CB + "?state=" + S + "&error=cancelled"]);
});

test("after a recovery only keys proven to be the identity's are reported dead", async () => {
  const mine = await passkey("mine", H16);
  const other = await passkey("other", H16);
  const keys = core.parsePasskeyCandidates(list(mine.row, other.row));
  const map = core.addKnown(core.parseKnown(""), "x".repeat(22), "c".repeat(64));
  assert.deepEqual(await core.replacedKeys(map, mine.identity, keys, "new"), [mine.id]);
  assert.deepEqual(await core.replacedKeys(map, mine.identity, keys, mine.id), []);
  assert.deepEqual(await core.replacedKeys(map, "c".repeat(64), null, "new"), ["x".repeat(22)]);
  assert.deepEqual({ ...core.dropKnown(map, ["x".repeat(22)]) }, {});
});

// ---------------------------------------------------------------- after the passkey answered (0.15.3)

/** An unlink from PB, the known passkey proved, Review shown; `answer` is what the box's POST /v1/statements returns. */
async function atReview(answer) {
  const a = await passkey("mine", H16);
  const p = await open(link({ op: "unlink", tenant: T, key_ref: T, passkeys: list(a.row) }), { device: (o) => assertion(a, o, true) });
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["review"], p.el("choose-msg").textContent);
  const statements = [];
  globalThis.fetch = (u, o) => {
    if (o && o.method === "POST") p.calls.posts.push(u);
    if (u === "/v1/statements") statements.push(u);
    return answer(u);
  };
  return { ...p, statements };
}
const refused = async () => ({ ok: true, status: 200, json: async () => ({ outcome: "refused", refusal: { reason: "not_allowed_for_identity" } }) });

test("Review names what is done, the key, the fund and where the page returns, before the passkey is asked", async () => {
  const p = await atReview(refused);
  assert.equal(p.el("review-what").textContent, "Unlink this key from your fund.");
  assert.equal(p.calls.get.length, 1, "only the passkey that proved the visit, before Review");
  assert.equal(p.calls.get.length, 1, "Review shows without another passkey prompt");
});

test("a double click on sign sends exactly one statement", async () => {
  const p = await atReview(refused);
  p.el("sign").on.click({});
  p.el("sign").on.click({});
  await tick();
  assert.equal(p.statements.length, 1);
});

test("while the box works: the signed line, sign and Cancel off; a refusal turns them on again", async () => {
  let release;
  const slow = new Promise((r) => (release = r));
  const p = await atReview(async () => { await slow; return refused(); });
  p.el("sign").on.click({});
  await tick();
  assert.equal(p.el("review-msg").textContent, "Signed. Saving…");
  assert.deepEqual([p.el("sign").disabled, p.el("cancel").disabled], [true, true]);
  p.el("sign").on.click({});
  await tick();
  assert.equal(p.statements.length, 1, "no second statement while the first is on its way");
  release();
  await tick();
  assert.equal(p.el("review-msg").textContent, "Your trading key can't do this. Go back to Caphub.");
  assert.deepEqual([p.el("sign").disabled, p.el("cancel").disabled], [false, false]);
});

test("no answer from the box: never 'failed', and nothing can be signed again", async () => {
  const p = await atReview(async () => { throw new TypeError("Failed to fetch"); });
  p.el("sign").on.click({});
  await tick();
  assert.equal(p.el("review-msg").textContent, core.NO_ANSWER_TEXT);
  assert.equal(p.el("sign").disabled, true);
  assert.equal(p.statements.length, 1);
});

test("a passkey prompt that is cancelled sends nothing and turns the button on again", async () => {
  const a = await passkey("mine", H16);
  let n = 0;
  const p = await open(link({ op: "unlink", tenant: T, key_ref: T, passkeys: list(a.row) }), {
    device: (o) => { n++; if (n > 1) throw Object.assign(new Error("NotAllowedError"), { name: "NotAllowedError" }); return assertion(a, o, true); },
  });
  await p.press("use-passkey");
  const before = p.calls.posts.length;
  await p.press("sign");
  assert.equal(p.calls.posts.length, before, "nothing sent");
  assert.equal(p.el("sign").disabled, false);
  assert.match(p.el("review-msg").textContent, /^Not confirmed on your device\. Try again\./);
});

test("an unlink's Review names the key from the box's record; a record of someone else's key takes Sign away (v15: read as an unknown key)", async () => {
  for (const [owner, wantSign] of [["mine", true], ["other", false]]) {
    const a = await passkey("mine", H16);
    const p = await open(link({ op: "unlink", tenant: T, key_ref: T, passkeys: list(a.row) }), { device: (o) => assertion(a, o, true) });
    const reads = [];
    globalThis.fetch = async (u) => {
      reads.push(u);
      const rec = { key_ref: T, owner: owner === "mine" ? a.identity : "9".repeat(64), tenant: T, exchange: "bybit", exchange_key_id: "AbC123", status: { state: "active" } };
      return { ok: true, status: 200, json: async () => (String(u).startsWith("/v1/keys/") ? rec : { link_callbacks: [CB], door_ips: [] }) };
    };
    await p.press("use-passkey");
    assert.ok(reads.includes("/v1/keys/" + T), "the box's own record was read");
    assert.equal(p.el("sign").hidden, !wantSign, owner);
    assert.equal(p.el("review-key-note").textContent, wantSign ? "" : "This key isn't in your list. Nothing changed. Go back to Caphub.");
  }
});

test("no checkbox: the button asks first; a new code in the dialog is the one that counts; Back does nothing", async () => {
  const p = await open(link({ op: "identity" }));
  assert.equal(p.el("register").disabled, false, "the button is on without any checkbox");
  const first = p.el("recovery-code").textContent;
  await p.press("register");
  assert.equal(p.el("code-confirm").hidden, false, "the dialog asks");
  assert.equal(p.el("code-confirm-code").textContent, first, "the same code as on the page");
  assert.deepEqual([p.calls.left.length, p.calls.posts.length, p.calls.create.length], [0, 0, 0], "nothing before Yes");
  // A new code in the dialog: page and dialog together.
  await p.press("code-confirm-new");
  const second = p.el("recovery-code").textContent;
  assert.notEqual(second, first);
  assert.equal(p.el("code-confirm-code").textContent, second);
  // Back: closed, nothing happened, the code stays.
  await p.press("code-confirm-back");
  assert.equal(p.el("code-confirm").hidden, true);
  assert.deepEqual([p.calls.left.length, p.calls.posts.length], [0, 0]);
  assert.equal(sessionStorage.getItem("caphub-keys-hop"), null);
  assert.equal(p.el("recovery-code").textContent, second);
  // Yes: on with exactly the code shown at that moment (its hash goes with the hop to PB).
  await p.press("register");
  await p.press("code-confirm-yes");
  for (let i = 0; i < 5 && !p.calls.left.length; i++) await new Promise((r) => setTimeout(r, 10));
  assert.equal(p.calls.left.length, 1, "on to PB for the one-time code");
  assert.equal(JSON.parse(sessionStorage.getItem("caphub-keys-hop")).code_hash, await core.recoveryCodeHash(second));
});

test("one prompt: exactly one of PB's named keys is this browser's own: straight to the form, no prompt before signing", async () => {
  const a = await passkey("mine", H16);
  const connect = (passkeys) => link({ tenant: T, exchange: "bybit", exchange_host: "api.bybit.com", passkeys });
  const p = await open(connect(list(a.row)), { hints: { [a.id]: a.identity }, device: (o) => assertion(a, o, true) });
  assert.deepEqual(p.shown(), ["connect"], p.el("choose-msg").textContent);
  assert.equal(p.calls.get.length, 0, "no passkey prompt before signing");
  assert.equal(p.calls.posts.length, 0, "nothing sent to the box");
  assert.equal(p.el("identity").textContent, "", "the identity isn't shown before a passkey has answered for it");
});

test("one prompt, negative: none, two, or only a foreign key known; linking, recovery and unlinking: the page asks first", async () => {
  const a = await passkey("mine", H16);
  const b = await passkey("second", H16);
  const other = await passkey("other", H16);
  const connect = (passkeys) => link({ tenant: T, exchange: "bybit", exchange_host: "api.bybit.com", passkeys });
  for (const [what, hash, hints] of [
    ["none known", connect(list(a.row)), {}],
    ["two known", connect(list(a.row, b.row)), { [a.id]: a.identity, [b.id]: b.identity }],
    ["PB names a foreign key", connect(list(other.row)), { [a.id]: a.identity }],
    ["unlinking (the box's record is read first)", link({ op: "unlink", tenant: T, key_ref: T, passkeys: list(a.row) }), { [a.id]: a.identity }],
    ["recovery", link({ op: "recover", identity: a.identity, challenge: "c".repeat(43), passkeys: list(a.row) }), { [a.id]: a.identity }],
  ]) {
    const p = await open(hash, { hints });
    assert.ok(!p.shown().includes("connect") && !p.shown().includes("review"), what + ": " + p.shown().join(","));
    assert.equal(p.calls.get.length, 0, what);
  }
});

test("one prompt: only exactly the asked key may answer (another key, or a handle naming another identity, is refused)", async () => {
  const me = { credential: "Y3JlZA", identity: "a".repeat(64) };
  const map = { [me.credential]: me.identity };
  const cred = (rawId, handle) => ({ rawId: core.fromB64u(rawId), response: { userHandle: handle } });
  assert.equal(core.sameKeyAnswered(me, map, cred(me.credential, null)), true);
  assert.equal(core.sameKeyAnswered(me, map, cred(me.credential, core.fromB64u(core.b64u(new Uint8Array(32).fill(0xaa))))), true);
  assert.equal(core.sameKeyAnswered(me, map, cred("b3RoZXI", null)), false, "another key");
  assert.equal(core.sameKeyAnswered(me, map, cred(me.credential, new Uint8Array(32).fill(0xbb))), false, "a handle naming another identity");
  // PB's list only chooses among the browser's records; it never names the identity.
  assert.deepEqual(core.onlyKnownKey(map, [{ credentialId: me.credential, cose: "x" }]), me);
  assert.equal(core.onlyKnownKey({}, [{ credentialId: me.credential }]), null);
  assert.equal(core.onlyKnownKey({ ...map, Zm9v: "b".repeat(64) }, [{ credentialId: me.credential }, { credentialId: "Zm9v" }]), null);
  assert.equal(core.onlyKnownKey({ [me.credential]: "not-an-identity" }, [{ credentialId: me.credential }]), null);
});
