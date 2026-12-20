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
        replaceChildren() {}, append() {}, appendChild() {}, setAttribute() {}, removeAttribute() {}, insertRow: () => ({ insertCell: () => ({}) }),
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
  const calls = { get: [], create: [], posts: [], left: [] };
  const fail = (name) => Object.assign(new Error(name), { name });
  const g = {
    document: { getElementById: el, querySelector: (q) => el(q), querySelectorAll: (q) => (q.includes("section") ? sections : []), createElement: () => el("new" + els.size), documentElement: el("html"), addEventListener() {} },
    location: { hash, pathname: "/", hostname: HOST, host: HOST, origin: "https://" + HOST, replace: (u) => calls.left.push(u), reload() {} },
    history: { replaceState() { g.location.hash = ""; } },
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
    fetch: async (u, o) => { if (o && o.method === "POST") calls.posts.push(u); return { ok: true, status: 200, json: async () => ({ link_callbacks: [CB], door_ips: [] }) }; },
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
  // No banner over creating it (the user: "this should be removed").
  assert.equal(p.el("link-bar").hidden, true);
  assert.equal(p.el("register-title").textContent, "3a · Save your recovery code");
});

test("3b, back from PB with the challenge: the same card, the bar, no banner, the saved-code line above the button", async () => {
  const p = await open(link({ op: "identity", challenge: "c".repeat(43) }), {
    session: { "caphub-keys-hop": JSON.stringify({ state: S, code_hash: "a".repeat(64) }) },
  });
  assert.deepEqual(p.shown(), ["register-step"]);
  assert.deepEqual([p.el("progress").hidden, p.el("link-bar").hidden, p.el("code-block").hidden], [false, true, true]);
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
  assert.deepEqual([p.el("progress").hidden, p.el("link-bar").hidden], [false, true]);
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
    // Connecting or removing a key keeps the banner naming the tenant and key, and where the page returns.
    assert.equal(p.el("link-bar").hidden, false);
    assert.match(p.el("link-what").textContent, /^PB asks to (link|unlink) .* You go back to https:\/\/pb\.example\.com afterwards\.$/);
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
  assert.ok(p.el("choose-msg").textContent.endsWith(core.LOST_KEY));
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
