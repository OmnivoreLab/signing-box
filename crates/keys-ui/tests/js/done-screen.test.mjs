// The Done screen's heading and line. Where the page leaves for Caphub by itself (a connected, attached or unlinked key),
// the heading names what was done and only the moving indicator with "Taking you back to Caphub" stands under it. Where
// the page stays (approved limits, a change that isn't the one asked for, a way back that failed, no link), the heading
// is "Done" and the line is as before, also after a heading set by an earlier pass. app.js runs in a stand-in browser,
// as v15.test.mjs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { webcrypto as wc } from "node:crypto";
import * as core from "../../assets/core.js";

const A = new URL("../../assets/", import.meta.url);
const read = (f) => readFileSync(new URL(f, A), "utf8");
const v1Vector = JSON.parse(readFileSync(new URL("../../../pb-formats/vectors/rulebook.v1_no_limits.json", import.meta.url), "utf8"));

const HOST = "keys.example.com";
const CB = "https://pb.example.com/box-link/callback";
const S = "s".repeat(43);
const T = "a".repeat(64), K = "b".repeat(64);
const utf8 = new TextEncoder();
const b64u = core.b64u;
const H16 = new Uint8Array(16).fill(7);
const LEAVING = "Taking you back to Caphub";
const STAYED = "Accepted. You can go back to Caphub.";
const NOT_ASKED = "Accepted, but this isn't the change Caphub asked for. Go back to Caphub and check it now.";
const WAY_BACK_FAILED = "Accepted. The way back didn't work: open Caphub and check it there.";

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
const tick = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setTimeout(r, 5)); };
const link = (q) => "#link?" + new URLSearchParams({ state: S, return_to: CB, ...q });
const json = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
const CONFIG = () => json({ link_callbacks: [CB], door_ips: [] });

let n = 0;
/**
 * The page at `hash`. `routes.statements()` answers POST /v1/statements, `routes.rulebooks()` POST /v1/rulebooks,
 * `routes.keys(ref)` the box's record of a key. `replaceFails`: the browser refuses to leave (location.replace throws).
 */
async function open(hash, { device = null, routes = {}, replaceFails = false } = {}) {
  const els = new Map();
  const el = (id) => {
    if (!els.has(id)) {
      const on = {};
      const cls = new Set();
      els.set(id, {
        id, hidden: false, textContent: "", value: "", className: "", disabled: false, checked: false, dataset: {}, style: {}, options: [], on,
        classList: { add: (...c) => c.forEach((x) => cls.add(x)), remove: (...c) => c.forEach((x) => cls.delete(x)), toggle: (c, f) => ((f ?? !cls.has(c)) ? cls.add(c) : cls.delete(c)), contains: (c) => cls.has(c) },
        addEventListener: (t, f) => (on[t] = f), removeEventListener() {}, setSelectionRange() {}, focus() {}, blur() {}, remove() {},
        replaceChildren() {}, append() {}, prepend() {}, appendChild() {}, setAttribute() {}, removeAttribute() {},
        insertRow: () => ({ insertCell: () => ({ append() {} }), append() {} }),
        querySelectorAll: () => [], querySelector: () => null,
      });
    }
    return els.get(id);
  };
  const sections = ["choose", "register-step", "connect", "review", "rulebook", "link-refused", "done"].map(el);
  sections.forEach((s) => (s.hidden = true));
  for (const id of ["use-existing-bar", "start-again-bar"]) el(id).hidden = true;
  const store = (init) => {
    const m = new Map(Object.entries(init));
    return {
      getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k),
      get length() { return m.size; }, key: (i) => [...m.keys()][i] ?? null,
    };
  };
  const calls = { left: [], statements: 0, rulebooks: 0 };
  const fail = (name) => Object.assign(new Error(name), { name });
  const g = {
    document: {
      body: el("body"), documentElement: el("html"), getElementById: el, querySelector: (q) => el(q), querySelectorAll: (q) => (q.includes("section") ? sections : []),
      createElement: (tag) => Object.assign(el("new" + els.size), { tagName: String(tag).toUpperCase() }),
      createElementNS: () => el("new" + els.size), createTextNode: (t) => ({ textContent: t }), addEventListener() {},
    },
    location: {
      hash, pathname: "/", hostname: HOST, host: HOST, origin: "https://" + HOST, reload() {},
      replace: (u) => { if (replaceFails) throw new Error("navigation refused"); calls.left.push(u); },
    },
    history: { replaceState(_s, _t, url) { const i = String(url).indexOf("#"); g.location.hash = i < 0 ? "" : String(url).slice(i); } },
    localStorage: store({ "caphub-keys-known": "{}" }), sessionStorage: store({}),
    navigator: { credentials: {
      get: async ({ publicKey }) => { if (!device) throw fail("NotAllowedError"); return device(publicKey); },
      create: async () => { throw fail("NotAllowedError"); },
    }, clipboard: {} },
    CSS: { supports: () => true }, addEventListener() {},
    fetch: async (u) => {
      if (u === "/v1/visit/fragment") return json({ ok: true });
      if (u === "/v1/statements" && routes.statements) { calls.statements++; return routes.statements(); }
      if (u === "/v1/rulebooks" && routes.rulebooks) { calls.rulebooks++; return routes.rulebooks(); }
      if (String(u).startsWith("/v1/keys/") && routes.keys) {
        const rec = routes.keys(String(u).slice("/v1/keys/".length));
        if (rec) return json(rec);
      }
      return CONFIG();
    },
  };
  g.window = Object.assign({ PublicKeyCredential: function () {}, addEventListener() {} }, g);
  for (const [k, v] of Object.entries(g)) Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
  await import("../../assets/app.js?done-" + ++n);
  await tick();
  const press = async (id) => { el(id).on.click({}); await tick(); };
  const shown = () => sections.filter((s) => !s.hidden).map((s) => s.id);
  return { el, calls, press, shown };
}

const accepted = (extra = {}) => () => json({ outcome: "accepted", statement_hash: "ab".repeat(32), ...extra });

/** Done as the person sees it: the heading, the line, whether the moving indicator turns. */
function doneScreen(p) {
  assert.deepEqual(p.shown(), ["done"]);
  return { title: p.el("done-title").textContent, msg: p.el("done-msg").textContent, busy: p.el("done-msg").classList.contains("busy") };
}

/** A first-key link (a no-limits v1 this passkey approves), the connect form filled and reviewed, Sign pressed. */
async function connectNewTenant(answer) {
  const a = await passkey("mine", H16);
  const rb = core.canonical({ ...v1Vector.object, keys_host: HOST, approvers: { threshold: 1, identities: [a.identity] } });
  const tenant = core.hex(await core.sha256Text(rb));
  const p = await open(link({ tenant, rulebook: b64u(utf8.encode(rb)), exchange: "bybit", exchange_host: "api.bybit.com", passkeys: list(a.row) }), {
    device: (o) => assertion(a, o, true),
    routes: { statements: answer },
  });
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["connect"], p.el("connect-msg").textContent);
  assert.equal(p.el("connect-msg").textContent, "");
  for (const [id, v] of [["connect-exchange", "bybit"], ["connect-intake", "pasted"], ["connect-spec", "hmac_sha256"], ["connect-key-id", "KEY1"], ["connect-secret", "s3cret"]]) {
    p.el(id).value = v;
  }
  p.el("connect-form").on.submit({ preventDefault() {} });
  await tick();
  assert.deepEqual(p.shown(), ["review"], p.el("connect-msg").textContent);
  await p.press("sign");
  assert.equal(p.calls.statements, 1);
  return { ...p, tenant };
}

/** A link that names the key to attach: Review of the attach, Sign pressed. */
async function attach(opts = {}) {
  const a = await passkey("mine", H16);
  const p = await open(link({ tenant: T, key_ref: K, passkeys: list(a.row) }), { device: (o) => assertion(a, o, true), routes: { statements: accepted() }, ...opts });
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["review"], p.el("choose-msg").textContent);
  await p.press("sign");
  assert.equal(p.calls.statements, 1);
  return p;
}

/** New limits handed over from Caphub, shown and approved with the passkey. `before(p)` runs on the limits screen. */
async function approveLimits(before = () => {}) {
  const a = await passkey("mine", H16);
  const rb = {
    v: 1, tenant: T, version: 2, prev_hash: "bb".repeat(32), tenant_name: "Acme Capital", keys_host: HOST, rulebook_kms_key_arn: null,
    approvers: { threshold: 1, identities: [a.identity] }, accept_fast_lane: false, accounts: {}, issued_at: 1_796_600_000_000,
    defaults: { markets: ["BTC-USDT"], max_order_notional_usd: "50000", max_leverage: "3", daily_turnover_usd: "500000", price_band_bps: 200 },
  };
  const hash = "#rulebook=" + b64u(utf8.encode(core.canonical(rb))) + "&passkeys=" + list(a.row);
  const p = await open(hash, { device: (o) => assertion(a, o, true), routes: { rulebooks: accepted() } });
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["rulebook"], p.el("connect-msg").textContent);
  before(p);
  await p.press("rb-sign");
  assert.equal(p.calls.rulebooks, 1);
  return p;
}

test("index.html: Done's heading has an id and says Done; the leaving line has no ellipsis", () => {
  const html = read("index.html");
  assert.ok(html.includes('<section id="done" hidden>\n    <h2 id="done-title">Done</h2>\n    <p id="done-msg" class="msg" role="status" aria-live="polite"></p>'));
  assert.equal(core.LEAVING_TEXT, LEAVING);
  assert.ok(!read("core.js").includes("Taking you back to Caphub…"));
  assert.ok(!read("app.js").includes("Taking you back to Caphub…"));
});

// ---------------------------------------------------------------- the page leaves for Caphub

test("leave: connect_key_new_tenant shows \"Key connected\" and only \"Taking you back to Caphub\" with the indicator", async () => {
  const p = await connectNewTenant(accepted({ key_ref: K }));
  assert.deepEqual(doneScreen(p), { title: "Key connected", msg: LEAVING, busy: true });
  assert.deepEqual(p.calls.left, [CB + "?state=" + S + "&box_tenant=" + p.tenant + "&key_ref=" + K]);
  // Details stay as they are.
  assert.equal(p.el("done-details").hidden, false);
  assert.equal(p.el("done-statement").textContent, "ab".repeat(32));
  assert.equal(p.el("done-key").textContent, K);
});

test("leave: attach_to_tenant shows \"Key connected\" and \"Taking you back to Caphub\"", async () => {
  const p = await attach();
  assert.deepEqual(doneScreen(p), { title: "Key connected", msg: LEAVING, busy: true });
  assert.deepEqual(p.calls.left, [CB + "?state=" + S + "&box_tenant=" + T + "&key_ref=" + K]);
});

test("leave: detach_from_tenant shows \"Key unlinked\" and \"Taking you back to Caphub\"", async () => {
  const a = await passkey("mine", H16);
  const p = await open(link({ op: "unlink", tenant: T, key_ref: K, passkeys: list(a.row) }), {
    device: (o) => assertion(a, o, true),
    routes: {
      statements: accepted(),
      keys: (ref) => ({ key_ref: ref, owner: a.identity, tenant: T, exchange: "bybit", exchange_key_id: "AbC123", status: { state: "active" } }),
    },
  });
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["review"], p.el("choose-msg").textContent);
  await p.press("sign");
  assert.equal(p.calls.statements, 1);
  assert.deepEqual(doneScreen(p), { title: "Key unlinked", msg: LEAVING, busy: true });
  assert.deepEqual(p.calls.left, [CB + "?state=" + S + "&op=unlink&box_tenant=" + T + "&key_ref=" + K]);
});

// ---------------------------------------------------------------- the page stays: "Done" and today's line

test("stay: approved limits show \"Done\" and the version line", async () => {
  const p = await approveLimits();
  const d = doneScreen(p);
  assert.deepEqual([d.title, d.msg], ["Done", "Version 2 of your fund's limits is in force. You can go back to Caphub."]);
  assert.equal(p.el("done-msg").className, "msg");
  assert.deepEqual(p.calls.left, []);
});

test("stay: a change that isn't the one Caphub asked for shows \"Done\" and the warning", async () => {
  // The box's answer names no key: the first-key link's way back can't be built for this change.
  const p = await connectNewTenant(accepted());
  const d = doneScreen(p);
  assert.deepEqual([d.title, d.msg], ["Done", NOT_ASKED]);
  assert.equal(p.el("done-msg").className, "msg bad");
  assert.deepEqual(p.calls.left, []);
});

test("stay: the way back failed after a leave had started: the heading is \"Done\" again, with the failure line", async () => {
  // The leave case comes first (attach_to_tenant, way back built, heading set); the browser then refuses to go.
  const p = await attach({ replaceFails: true });
  const d = doneScreen(p);
  assert.deepEqual([d.title, d.msg], ["Done", WAY_BACK_FAILED]);
  assert.equal(p.el("done-msg").className, "msg bad toasted");
  assert.deepEqual(p.calls.left, []);
});

test("stay: no link from Caphub (a handed statement) shows \"Done\" and the accepted line", async () => {
  const a = await passkey("mine", H16);
  const st = core.statement(a.identity, HOST, { kind: "remove_key", key_ref: K }, Date.now(), H16);
  const p = await open("#sign=" + b64u(utf8.encode(core.canonical(st))) + "&passkeys=" + list(a.row), {
    device: (o) => assertion(a, o, true),
    routes: {
      statements: accepted(),
      keys: (ref) => ({ key_ref: ref, owner: a.identity, tenant: T, exchange: "bybit", exchange_key_id: "AbC123", status: { state: "active" } }),
    },
  });
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["review"], p.el("choose-msg").textContent);
  await p.press("sign");
  assert.equal(p.calls.statements, 1);
  const d = doneScreen(p);
  assert.deepEqual([d.title, d.msg], ["Done", STAYED]);
  assert.equal(p.el("done-msg").className, "msg");
  assert.deepEqual(p.calls.left, []);
});

test("stay after a leave heading: a heading left from an earlier pass is set back to \"Done\" when Done shows again", async () => {
  const p = await approveLimits((q) => {
    q.el("done-title").textContent = "Key connected";
  });
  const d = doneScreen(p);
  assert.deepEqual([d.title, d.msg], ["Done", "Version 2 of your fund's limits is in force. You can go back to Caphub."]);
});
