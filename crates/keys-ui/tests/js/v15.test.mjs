// The keys page's v15 changes, each as a test that fails on the v14 page and passes on v15: the grouped limits
// table with its two red cases, the fast lane's words, one "Back to Caphub" per screen (the header's, which after a refused
// link returns error=failed once), one text for a key that isn't yours or doesn't exist, and the hand-over check on the
// page's side (a hand-over fragment counts only on the box's exact {"ok": true}). app.js runs in a stand-in browser, as
// v14.test.mjs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { webcrypto as wc, createHash } from "node:crypto";
import * as core from "../../assets/core.js";

const A = new URL("../../assets/", import.meta.url);
const read = (f) => readFileSync(new URL(f, A), "utf8");
const T = "a".repeat(64), K = "b".repeat(64);
const K1 = "1".repeat(64), K2 = "2".repeat(64), K3 = "3".repeat(64);
const ME = "11".repeat(32), OTHER = "22".repeat(32);
const NOT_MINE = "This key isn't in your list. Nothing changed. Go back to Caphub.";
const FAST_ON = "On: accepts urgent updates without the 14-day wait";
// A changed value is { old, now, after }; written here as "old → new" (the page draws the arrow as an icon).
const shownAs = (v) => (v !== null && typeof v === "object" ? v.old + " → " + v.now + (v.after || "") : v);
const flat = (rows) => rows.map(([l, v, ...m]) => [l, shownAs(v), ...m]);

// ---------------------------------------------------------------- the limits summary: headings, short labels, two reds

const DEFS = { markets: ["BTC-USDT"], max_order_notional_usd: "50000", max_leverage: "3", daily_turnover_usd: "500000", price_band_bps: 200 };
const BASE = { markets: ["BTC-USDT"], max_order_notional_usd: "1000", max_leverage: "1", daily_turnover_usd: "50000", price_band_bps: 200 };
const rbook = (over = {}) => ({
  v: 1, tenant: T, version: 2, prev_hash: "bb".repeat(32), tenant_name: "Acme Capital", keys_host: "keys.example.com", rulebook_kms_key_arn: null,
  approvers: { threshold: 1, identities: [ME] }, accept_fast_lane: false, defaults: DEFS, accounts: {}, issued_at: 1_796_600_000_000, ...over,
});
const NAMES = { [K1]: { exchange: "bybit", exchange_key_id: "exAmPLEkey123" }, [K2]: { exchange: "okx", exchange_key_id: "OKXKEY99" } };
// In force: K1 capped at 50,000 a day, K2 with no daily cap. New: both with no daily cap, the defaults at 500,000.
const CUR = rbook({ accounts: { [K1]: BASE, [K2]: { ...BASE, daily_turnover_usd: null } } });
const NEW = rbook({ version: 3, accept_fast_lane: true, accounts: { [K1]: { ...BASE, daily_turnover_usd: null }, [K2]: { ...BASE, daily_turnover_usd: null } } });
const SAME_DEFAULTS = [
  ["Defaults", null, "heading"],
  ["Markets", "BTC-USDT", false],
  ["Largest order (USD)", "50,000", false],
  ["Highest leverage", "3x", false],
  ["Daily turnover (USD)", "500,000", false],
  ["Price band", "2% (200 basis points)", false],
];
const acctRows = (daily, mark) => [
  ["Markets", "BTC-USDT", false],
  ["Largest order (USD)", "1,000", false],
  ["Highest leverage", "1x", false],
  ["Daily turnover (USD)", daily, mark],
  ["Price band", "2% (200 basis points)", false],
];
const WANT = [
  ["Fund", "Acme Capital"],
  ["Version", "3"],
  ["Fast lane", "Off → " + FAST_ON, "looser"],
  ...SAME_DEFAULTS,
  ["Bybit exAm… · own limits", null, "heading"],
  // Looser than the version in force: old → new, "looser" (red and the word Looser).
  ...acctRows("50,000 → No limit", "looser"),
  ["OKX OKXK… · own limits", null, "heading"],
  // Not looser than the version in force (no cap then either), but looser than the new defaults: red, the default named.
  ...acctRows("No limit (default: 500,000)", "red"),
  ["Approvals needed", "1 of 1"],
];

test("the two red cases with real numbers: 50,000 → No limit is Looser; No limit against a 500,000 default is red only", () => {
  assert.deepEqual(flat(core.ruleBookSummary(NEW, CUR, NAMES)), WANT);
});

test("the other direction is never marked: a cap where there was none, a lower cap, a cap under the defaults", () => {
  // In force: K1 with no daily cap, K2 at 50,000 → new: K1 at 50,000, K2 at 10,000. Tighter both: no mark, no default named.
  const cur = rbook({ accounts: { [K1]: { ...BASE, daily_turnover_usd: null }, [K2]: BASE } });
  const next = rbook({ version: 3, accounts: { [K1]: BASE, [K2]: { ...BASE, daily_turnover_usd: "10000" } } });
  const rows = flat(core.ruleBookSummary(next, cur, NAMES));
  assert.deepEqual(rows, [
    ["Fund", "Acme Capital"], ["Version", "3"], ["Fast lane", "Off", false], ...SAME_DEFAULTS,
    ["Bybit exAm… · own limits", null, "heading"], ...acctRows("No limit → 50,000", false),
    ["OKX OKXK… · own limits", null, "heading"], ...acctRows("50,000 → 10,000", false),
    ["Approvals needed", "1 of 1"],
  ]);
  assert.ok(!rows.some((r) => r[2] === "looser" || r[2] === "red" || String(r[1]).includes("(default:")), JSON.stringify(rows));
});

test("changed, tighter than in force but still looser than the new defaults: red with the arrow and the default named", () => {
  const cur = rbook({ accounts: { [K1]: { ...BASE, max_leverage: "10" } } });
  const next = rbook({ version: 3, accounts: { [K1]: { ...BASE, max_leverage: "5" } } });
  const h = core.ruleBookSummary(next, cur, NAMES).findIndex((r) => r[0] === "Bybit exAm… · own limits");
  assert.deepEqual(flat(core.ruleBookSummary(next, cur, NAMES))[h + 3], ["Highest leverage", "10x → 5x (default: 3x)", "red"]);
  assert.deepEqual(core.ruleBookSummary(next, cur, NAMES)[h + 3][1], { old: "10x", now: "5x", after: " (default: 3x)" });
});

test("headings over short labels: no \"Default: \" prefix, no account name glued to a label, no old count row", () => {
  for (const rows of [core.ruleBookSummary(NEW, CUR, NAMES), core.ruleBookSummary(NEW, null, {}), core.ruleBookSummary(rbook(), null, {})]) {
    assert.equal(rows.filter((r) => r[0] === "Defaults" && r[1] === null && r[2] === "heading").length, 1, JSON.stringify(rows));
    for (const r of rows) {
      assert.ok(!String(r[0]).startsWith("Default: "), r[0]);
      assert.ok(!String(r[0]).includes(": "), r[0]);
      assert.notEqual(r[1], "Own limits, in place of the defaults");
      // Every heading has no value; every other row has one.
      assert.equal(r[2] === "heading", r[1] === null, JSON.stringify(r));
      assert.ok([undefined, false, "looser", "red", "heading"].includes(r[2]), JSON.stringify(r));
    }
  }
  // An account by exchange and the first 4 characters of its API key; no record (or an empty id): the short key ref.
  const one = (keys) => core.ruleBookSummary(rbook({ accounts: { [K1]: BASE } }), null, keys).filter((r) => r[2] === "heading").map((r) => r[0]);
  assert.deepEqual(one(NAMES), ["Defaults", "Bybit exAm… · own limits"]);
  assert.deepEqual(one({}), ["Defaults", "Key " + core.shortId(K1) + " · own limits"]);
  assert.deepEqual(one({ [K1]: { exchange: "bybit", exchange_key_id: "" } }), ["Defaults", "Bybit " + core.shortId(K1) + " · own limits"]);
  // Own limits removed: its own heading, then one row; marked only when the defaults let more through than its entry did.
  const loose = { markets: null, max_order_notional_usd: null, max_leverage: null, daily_turnover_usd: null, price_band_bps: null };
  const removed = core.ruleBookSummary(rbook({ version: 3 }), rbook({ accounts: { [K3]: loose } }), {});
  const r = removed.findIndex((x) => x[0] === "Key " + core.shortId(K3) + " · own limits removed");
  assert.deepEqual(removed.slice(r, r + 2), [["Key " + core.shortId(K3) + " · own limits removed", null, "heading"], ["Limits", "The defaults apply", false]]);
  const tight = core.ruleBookSummary(rbook({ version: 3 }), rbook({ accounts: { [K3]: { ...BASE, markets: [] } } }), {});
  assert.deepEqual(tight.find((x) => x[0] === "Limits"), ["Limits", "The defaults apply", "looser"]);
});

test("the fast lane's words; looser only when on now and off in the version in force", () => {
  const fast = (next, cur) => flat(core.ruleBookSummary(rbook({ version: 3, accept_fast_lane: next }), cur === null ? null : rbook({ accept_fast_lane: cur }), {}))
    .find((r) => r[0] === "Fast lane");
  assert.deepEqual(fast(true, false), ["Fast lane", "Off → " + FAST_ON, "looser"]);
  assert.deepEqual(fast(true, true), ["Fast lane", FAST_ON, false]);
  assert.deepEqual(fast(false, true), ["Fast lane", FAST_ON + " → Off", false]);
  assert.deepEqual(fast(false, false), ["Fast lane", "Off", false]);
  assert.deepEqual(fast(true, null), ["Fast lane", FAST_ON, false]);
  assert.deepEqual(fast(false, null), ["Fast lane", "Off", false]);
  assert.ok(!read("core.js").includes("also box versions released through the fast lane"));
});

// ---------------------------------------------------------------- one text for a key that isn't yours or isn't there

test("NOT_AMONG_YOURS: the same for 404 and another owner (owner checked first); \"already gone\" only for the own removed record", () => {
  assert.equal(core.NOT_AMONG_YOURS, NOT_MINE);
  const rec = { key_ref: K, owner: ME, tenant: T, exchange: "bybit", exchange_key_id: "OLD1", status: { state: "active" } };
  const remove = { kind: "remove_key", key_ref: K };
  const no = (note) => ({ rows: [], note, sign: false });
  const foreign = { record: { ...rec, owner: OTHER } };
  const foreignRemoved = { record: { ...rec, owner: OTHER, status: { state: "removed" } } };
  const ownRemoved = { record: { ...rec, status: { state: "removed" } } };
  // A handed statement's key.
  for (const r of [{ status: 404 }, foreign, foreignRemoved]) assert.deepEqual(core.handedKeyView(r, remove, ME), no(NOT_MINE), JSON.stringify(r));
  assert.deepEqual(core.handedKeyView(ownRemoved, remove, ME), no("This key is already removed. Nothing changed. Go back to Caphub."));
  // A link's unlink.
  for (const r of [{ status: 404 }, foreign, foreignRemoved]) assert.deepEqual(core.unlinkKeyView(r, K, ME, T), no(NOT_MINE), JSON.stringify(r));
  assert.deepEqual(core.unlinkKeyView(ownRemoved, K, ME, T), no("This key is already removed."));
  // Another fund's key of mine: still its own words.
  assert.deepEqual(core.unlinkKeyView({ record: { ...rec, tenant: "3".repeat(64) } }, K, ME, T), no("This key isn't linked to this fund."));
  assert.ok(!read("core.js").includes("isn't one of yours"));
});

// ---------------------------------------------------------------- one "Back to Caphub" per screen: the page's files

test("index.html: one \"Back to Caphub\" (the header's); no #review-back, no Done #again; Done's only buttons copy", () => {
  const html = read("index.html"), app = read("app.js");
  assert.equal(html.split("Back to Caphub").length - 1, 1);
  assert.ok(html.includes('<a id="pb-home" rel="noreferrer">'));
  assert.ok(!html.includes('id="review-back"'));
  assert.ok(!html.includes('id="again"'));
  const done = html.slice(html.indexOf('<section id="done"'), html.indexOf("</section>", html.indexOf('<section id="done"')));
  assert.deepEqual([...done.matchAll(/<button[^>]*id="([^"]+)"/g)].map((m) => m[1]), ["copy-done-statement", "copy-done-key"]);
  const review = html.slice(html.indexOf('<section id="review"'), html.indexOf("</section>", html.indexOf('<section id="review"')));
  assert.deepEqual([...review.matchAll(/<button[^>]*id="([^"]+)"/g)].map((m) => m[1]), ["sign", "review-again", "cancel"]);
  // app.js makes no way back of its own.
  assert.ok(!app.includes('$("review-back")') && !app.includes('$("again")'));
  for (const f of ["core.js", "sidebar.js", "toast.js"]) assert.ok(!read(f).includes("Back to Caphub"), f);
  for (const line of app.split("\n").filter((l) => l.includes("Back to Caphub"))) assert.match(line.trim(), /^(\/\/|\/\*\*|\*)|\/\/ /, line);
  // The limits' line under the table.
  assert.ok(app.includes('replaceChildren("Changes are shown as old ", ...changeArrow(), " new. Red lets more through.")'));
  assert.ok(!app.includes("Looser: lets more through"));
});

// ---------------------------------------------------------------- app.js in a stand-in browser (as v14.test.mjs)

const HOST = "keys.example.com";
const CB = "https://pb.example.com/box-link/callback";
const HOME = "https://pb.example.com/";
const S = "s".repeat(43);
const utf8 = new TextEncoder();
const b64u = core.b64u;
const H16 = new Uint8Array(16).fill(7);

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
const OK = async () => json({ ok: true });

let n = 0;
/**
 * The page at `hash`. `fragment(options)` answers POST /v1/visit/fragment; `routes.keys(ref)` the box's record of a key
 * (null: the config's answer, which is no record); `routes.statements()` POST /v1/statements. Rows a table gets are kept.
 */
async function open(hash, { device = null, fragment = OK, routes = {} } = {}) {
  const els = new Map();
  const tr = () => {
    const r = { className: "", cells: [], children: [] };
    r.insertCell = () => {
      const c = { textContent: "", children: [] };
      c.append = (...x) => c.children.push(...x);
      r.cells.push(c);
      return c;
    };
    r.append = (...x) => r.children.push(...x);
    return r;
  };
  const el = (id) => {
    if (!els.has(id)) {
      const on = {};
      const cls = new Set();
      const e = {
        id, hidden: false, textContent: "", value: "", disabled: false, checked: false, dataset: {}, style: {}, options: [], on, trs: [],
        classList: { add: (...c) => c.forEach((x) => cls.add(x)), remove: (...c) => c.forEach((x) => cls.delete(x)), toggle: (c, f) => ((f ?? !cls.has(c)) ? cls.add(c) : cls.delete(c)), contains: (c) => cls.has(c) },
        addEventListener: (t, f) => (on[t] = f), removeEventListener() {}, setSelectionRange() {}, focused: false, focus() { this.focused = true; }, blur() {}, remove() {},
        replaceChildren: (...k) => { e.trs = []; e.kids = k; }, append() {}, prepend() {}, appendChild() {}, removeAttribute() {},
        attrs: {}, setAttribute: (k, v) => { e.attrs[k] = String(v); },
        insertRow: (i) => { const r = tr(); if (i === 0) e.trs.unshift(r); else e.trs.push(r); return r; },
        querySelectorAll: () => [], querySelector: () => null,
      };
      els.set(id, e);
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
      // As the Storage API: the test can list everything kept (nothing of a dropped fragment may be there).
      get length() { return m.size; }, key: (i) => [...m.keys()][i] ?? null,
    };
  };
  const calls = { get: [], posts: [], left: [], fragment: [], replaced: [], statements: [] };
  const fail = (name) => Object.assign(new Error(name), { name });
  const g = {
    document: {
      body: el("body"), documentElement: el("html"), getElementById: el, querySelector: (q) => el(q), querySelectorAll: (q) => (q.includes("section") ? sections : []),
      createElement: (tag) => Object.assign(el("new" + els.size), { tagName: String(tag).toUpperCase() }),
      createElementNS: (_ns, tag) => Object.assign(el("new" + els.size), { tagName: String(tag) }), createTextNode: (t) => ({ textContent: t }), addEventListener() {},
    },
    location: { hash, pathname: "/", hostname: HOST, host: HOST, origin: "https://" + HOST, replace: (u) => calls.left.push(u), reload() {} },
    history: { replaceState(_s, _t, url) { calls.replaced.push(String(url)); const i = String(url).indexOf("#"); g.location.hash = i < 0 ? "" : String(url).slice(i); } },
    localStorage: store({ "caphub-keys-known": "{}" }), sessionStorage: store({}),
    navigator: { credentials: {
      get: async ({ publicKey }) => { calls.get.push(publicKey); if (!device) throw fail("NotAllowedError"); return device(publicKey); },
      create: async () => { throw fail("NotAllowedError"); },
    }, clipboard: {} },
    CSS: { supports: () => true }, addEventListener() {},
    fetch: async (u, o) => {
      if (u === "/v1/visit/fragment") { calls.fragment.push(o); return fragment(o); }
      if (o && o.method === "POST") calls.posts.push(u);
      if (u === "/v1/statements") { calls.statements.push(o); if (routes.statements) return routes.statements(); }
      if (String(u).startsWith("/v1/keys/") && routes.keys) {
        const rec = routes.keys(String(u).slice("/v1/keys/".length));
        if (rec) return json(rec);
      }
      return CONFIG();
    },
  };
  g.window = Object.assign({ PublicKeyCredential: function () {}, addEventListener() {} }, g);
  for (const [k, v] of Object.entries(g)) Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
  await import("../../assets/app.js?v15-" + ++n);
  await tick();
  const press = async (id) => { el(id).on.click({}); await tick(); };
  /** A click on a link: whether the page stopped the browser from following its href. */
  const follow = async (id) => {
    let prevented = false;
    el(id).on.click({ preventDefault: () => (prevented = true) });
    await tick();
    return prevented;
  };
  const shown = () => sections.filter((s) => !s.hidden).map((s) => s.id);
  // The static page (index.html) has neither any more; as stand-ins they start hidden, so only the page can show them.
  for (const id of ["review-back", "again"]) el(id).hidden = true;
  const backs = () => ["pb-home-bar", "review-back", "again"].filter((id) => !el(id).hidden);
  return { el, calls, press, follow, shown, backs, routes };
}

const accepted = () => json({ outcome: "accepted", statement_hash: "ab".repeat(32) });
const refused = () => json({ outcome: "refused", refusal: { reason: "not_allowed_for_identity" } });
const unlinkHash = (a) => link({ op: "unlink", tenant: T, key_ref: T, passkeys: list(a.row) });
const FAILED = CB + "?state=" + S + "&error=failed";

/** An unlink from Caphub, its passkey proved, Review shown. */
async function atUnlinkReview(routes = {}) {
  const a = await passkey("mine", H16);
  const p = await open(unlinkHash(a), { device: (o) => assertion(a, o, true), routes });
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["review"], p.el("choose-msg").textContent);
  return { ...p, a };
}

test("Done: the header's \"Back to Caphub\" is the one way back, on again once the answer is in", async () => {
  const p = await atUnlinkReview({ statements: accepted });
  await p.press("sign");
  assert.equal(p.calls.statements.length, 1);
  assert.deepEqual(p.shown(), ["done"]);
  assert.deepEqual(p.backs(), ["pb-home-bar"]);
  assert.equal(p.el("pb-home").classList.contains("off"), false, "the header's link is on again");
  assert.equal(p.el("pb-home").href, HOME);
});

test("a refused review of a link: one way back, the header's; it returns error=failed once, a second click goes home", async () => {
  const p = await atUnlinkReview({ statements: refused });
  await p.press("sign");
  assert.equal(p.el("review-msg").textContent, "Your trading key can't do this. Go back to Caphub.");
  assert.deepEqual([p.el("sign").hidden, p.el("cancel").hidden, p.el("review-again").hidden], [true, true, true]);
  assert.deepEqual(p.backs(), ["pb-home-bar"]);
  assert.equal(p.el("pb-home").classList.contains("off"), false);
  assert.deepEqual(p.calls.left, []);
  // First click: the link's own way back with only error=failed, instead of the header's href.
  assert.equal(await p.follow("pb-home"), true);
  assert.deepEqual(p.calls.left, [FAILED]);
  assert.equal(sessionStorage.getItem("caphub-keys-link"), null);
  // Second click: nothing of the link any more; the browser follows the header's href home.
  assert.equal(await p.follow("pb-home"), false);
  assert.deepEqual(p.calls.left, [FAILED]);
  assert.equal(p.el("pb-home").href, HOME);
});

test("an unlink of a key that isn't yours: no Sign, the unknown-key text, the header returns error=failed once", async () => {
  const a = await passkey("mine", H16);
  const p = await open(unlinkHash(a), {
    device: (o) => assertion(a, o, true),
    routes: { keys: (ref) => ({ key_ref: ref, owner: "9".repeat(64), tenant: T, exchange: "bybit", exchange_key_id: "AbC123", status: { state: "active" } }) },
  });
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["review"]);
  assert.equal(p.el("review-key-note").textContent, NOT_MINE);
  assert.deepEqual([p.el("sign").hidden, p.el("cancel").hidden], [true, true]);
  assert.deepEqual(p.backs(), ["pb-home-bar"]);
  assert.equal(await p.follow("pb-home"), true);
  assert.deepEqual(p.calls.left, [FAILED]);
  assert.equal(await p.follow("pb-home"), false);
  assert.deepEqual(p.calls.left, [FAILED]);
  assert.equal(p.calls.statements.length, 0);
});

test("a refused screen without a link (a handed statement for a key that isn't yours): the header goes home, never error=failed", async () => {
  const a = await passkey("mine", H16);
  const st = core.statement(a.identity, HOST, { kind: "remove_key", key_ref: K }, Date.now(), H16);
  const hash = "#sign=" + b64u(utf8.encode(core.canonical(st))) + "&passkeys=" + list(a.row);
  const p = await open(hash, {
    device: (o) => assertion(a, o, true),
    routes: { keys: (ref) => ({ key_ref: ref, owner: "9".repeat(64), tenant: T, exchange: "bybit", exchange_key_id: "AbC123", status: { state: "active" } }) },
  });
  assert.equal(p.calls.fragment.length, 1, "a #sign= hand-over is asked about");
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["review"], p.el("choose-msg").textContent);
  assert.equal(p.el("review-key-note").textContent, NOT_MINE);
  assert.deepEqual([p.el("sign").hidden, p.el("cancel").hidden], [true, true]);
  assert.deepEqual(p.backs(), ["pb-home-bar"]);
  assert.equal(await p.follow("pb-home"), false);
  assert.deepEqual(p.calls.left, []);
  assert.equal(p.el("pb-home").href, HOME);
});

test("the limits table: headings as <th colspan=2> in tr.group; looser and red rows red; only looser says \" Looser\"; the line under it", async () => {
  const a = await passkey("mine", H16);
  const me = { approvers: { threshold: 1, identities: [a.identity] } };
  const cur = { ...CUR, ...me };
  const next = { ...NEW, ...me, prev_hash: core.hex(await core.sha256(utf8.encode(core.canonical(cur)))) };
  const enc = (rb) => b64u(utf8.encode(core.canonical(rb)));
  const keys = (ref) => (Object.hasOwn(NAMES, ref) ? { key_ref: ref, owner: a.identity, tenant: T, ...NAMES[ref], status: { state: "active" } } : null);
  // What a cell or a line says (the arrow's svg says nothing; its screen-reader text says "to"), without the Looser word.
  const said = (start, kids) => start + kids.filter((c) => c.tagName !== "STRONG").map((c) => (typeof c === "string" ? c : c.textContent)).join("");
  // The arrow as drawn: an svg hidden from screen readers, then its words for them.
  const isArrow = (svg, sr) => svg.tagName === "svg" && svg.attrs["aria-hidden"] === "true" && svg.attrs.class === "inline-icon" &&
    svg.attrs.width === "1em" && svg.attrs.height === "1em" && sr.tagName === "SPAN" && sr.className === "sr-only" && sr.textContent === "to";
  for (const [withCurrent, line] of [[true, "Changes are shown as old to new. Red lets more through."], [false, "We can't show what changed. Check every value."]]) {
    const hash = "#rulebook=" + enc(next) + (withCurrent ? "&current=" + enc(cur) : "") + "&passkeys=" + list(a.row);
    const p = await open(hash, { device: (o) => assertion(a, o, true), routes: { keys } });
    await p.press("use-passkey");
    assert.deepEqual(p.shown(), ["rulebook"], p.el("choose-msg").textContent + " / " + p.el("connect-msg").textContent);
    const note = p.el("rulebook-current");
    assert.equal(said(note.textContent, note.kids || []), line);
    if (withCurrent) assert.ok(isArrow(note.kids[1], note.kids[2]), "the line's arrow is drawn");
    assert.equal(note.hidden, false);
    const want = core.ruleBookSummary(next, withCurrent ? cur : null, NAMES);
    if (withCurrent) assert.deepEqual(flat(want), WANT);
    const got = p.el("rulebook-summary").trs;
    assert.equal(got.length, want.length);
    want.forEach(([label, value, mark], i) => {
      const r = got[i];
      if (mark === "heading") {
        assert.equal(r.className, "group", label);
        assert.equal(r.cells.length, 0, label);
        assert.equal(r.children.length, 1, label);
        assert.deepEqual([r.children[0].tagName, r.children[0].colSpan, r.children[0].scope, r.children[0].textContent], ["TH", 2, "colgroup", label]);
        return;
      }
      const cell = r.cells[1];
      const changed = typeof value === "object";
      assert.equal(r.cells[0].textContent, label);
      assert.equal(said(cell.textContent, cell.children), changed ? value.old + " to " + value.now + (value.after || "") : value, label);
      assert.ok(!said(cell.textContent, cell.children).includes("→"), label);
      assert.equal(r.className, mark === "looser" || mark === "red" ? "looser" : "", label + " " + mark);
      if (changed) {
        assert.ok(isArrow(cell.children[0], cell.children[1]), label);
        assert.equal(cell.children[2], " " + value.now + (value.after || ""), label);
      }
      const words = cell.children.slice(changed ? 3 : 0).map((c) => [c.tagName, c.textContent]);
      assert.deepEqual(words, mark === "looser" ? [["STRONG", " Looser"]] : [], label + " " + mark);
    });
    // The two reds of this example, on the page: one Looser, one red only.
    const daily = got.filter((r) => r.cells[0] && r.cells[0].textContent === "Daily turnover (USD)")
      .map((r) => [said(r.cells[1].textContent, r.cells[1].children), r.className, r.cells[1].children.filter((c) => c.tagName === "STRONG").length]);
    assert.deepEqual(daily, withCurrent
      ? [["500,000", "", 0], ["50,000 to No limit", "looser", 1], ["No limit (default: 500,000)", "looser", 0]]
      : [["500,000", "", 0], ["No limit (default: 500,000)", "looser", 0], ["No limit (default: 500,000)", "looser", 0]]);
  }
});

// ---------------------------------------------------------------- a hand-over fragment counts only on {"ok": true}

const sha = (s) => createHash("sha256").update(s, "utf8").digest("hex");

test("hand-over check: a confirmed hand-over acts; the request is exactly {v:1, sha256:<hex of the exact fragment>} as JSON, asked once", async () => {
  const a = await passkey("mine", H16);
  const hash = unlinkHash(a);
  const F = hash.slice(1);
  assert.ok(F.includes("%"), "the exact fragment, percent-escapes and all");
  const p = await open(hash, { device: (o) => assertion(a, o, true) });
  assert.equal(p.calls.fragment.length, 1);
  const o = p.calls.fragment[0];
  assert.equal(o.method, "POST");
  assert.deepEqual(o.headers, { "content-type": "application/json" });
  assert.equal(o.body, '{"v":1,"sha256":"' + sha(F) + '"}');
  assert.match(JSON.parse(o.body).sha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(Object.keys(JSON.parse(o.body)), ["v", "sha256"]);
  // Out of the address bar before the box is asked, back for start() on its yes, then cleared by start() as before.
  assert.deepEqual(p.calls.replaced, ["/", "/#" + F, "/"]);
  assert.equal(location.hash, "");
  assert.ok(!p.shown().includes("link-refused"));
  assert.notEqual(sessionStorage.getItem("caphub-keys-link"), null);
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["review"]);
  assert.equal(p.calls.fragment.length, 1, "asked once");
});

const DROPS = [
  ["{ok:false}", async () => json({ ok: false })],
  ['{ok:"true"}', async () => json({ ok: "true" })],
  ["{ok:1}", async () => json({ ok: 1 })],
  ["{}", async () => json({})],
  ["null", async () => json(null)],
  ["[true]", async () => json([true])],
  ["non-JSON", async () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError("Unexpected token < in JSON"); } })],
  ["HTTP 500 with ok:true", async () => json({ ok: true }, 500)],
  ["HTTP 404", async () => json({ ok: true }, 404)],
  ["a thrown fetch", async () => { throw new TypeError("Failed to fetch"); }],
];

/**
 * The refused-link screen: only #link-refused shows (so no screen with a passkey button: choose, register, connect,
 * review, limits all hidden), no corner message, the title focused when the stand-in tracks it.
 */
function refusedScreen(p, what) {
  assert.deepEqual(p.shown(), ["link-refused"], what);
  assert.equal(p.el("connect-msg").textContent || "", "", what + ": no corner message");
  assert.equal(p.el("link-refused-title").focused, true, what + ": the title has the focus");
}

/** The page after a dropped hand-over: its own screen, nothing of the fragment kept, nothing signed even after a passkey. */
async function droppedAndNeverSigns(p, what) {
  refusedScreen(p, what);
  assert.equal(location.hash, "", what);
  assert.ok(!p.calls.replaced.some((u) => u.includes("#")), what + ": the fragment was put back");
  assert.equal(sessionStorage.getItem("caphub-keys-link"), null, what);
  assert.equal(JSON.stringify([...Array(sessionStorage.length)].map((_, i) => sessionStorage.getItem(sessionStorage.key(i)))).includes("rulebook="), false, what);
  assert.equal(p.calls.get.length, 0, what);
  await p.press("use-passkey");
  assert.ok(!p.shown().includes("review") && !p.shown().includes("rulebook"), what + ": " + p.shown().join(","));
  assert.equal(p.calls.statements.length, 0, what);
  assert.deepEqual(p.calls.left, [], what);
}

test("hand-over check: every answer but exactly {ok:true} drops the hand-over, says so, and never signs", async () => {
  for (const [what, answer] of DROPS) {
    const a = await passkey("mine", H16);
    const p = await open(unlinkHash(a), { device: (o) => assertion(a, o, true), fragment: answer, routes: { statements: accepted } });
    assert.equal(p.calls.fragment.length, 1, what);
    await droppedAndNeverSigns(p, what);
  }
});

test("hand-over check: the three hand-overs (#link?, #rulebook=, #sign=) are each asked and dropped on {ok:false}", async () => {
  const a = await passkey("mine", H16);
  const st = core.statement(a.identity, HOST, { kind: "remove_key", key_ref: K }, Date.now(), H16);
  for (const hash of [unlinkHash(a), "#rulebook=e30&passkeys=" + list(a.row), "#sign=" + b64u(utf8.encode(core.canonical(st))) + "&passkeys=" + list(a.row)]) {
    const p = await open(hash, { device: (o) => assertion(a, o, true), fragment: async () => json({ ok: false }), routes: { statements: accepted } });
    assert.equal(p.calls.fragment.length, 1, hash.slice(0, 10));
    assert.equal(JSON.parse(p.calls.fragment[0].body).sha256, sha(hash.slice(1)));
    await droppedAndNeverSigns(p, hash.slice(0, 10));
  }
});

test("hand-over check: no answer within the page's wait (a timeout) drops the hand-over too", async () => {
  const real = globalThis.setTimeout;
  let armed = 0;
  // The page's 5 s wait, shortened for the test; every other timer as it is.
  globalThis.setTimeout = (f, ms, ...rest) => {
    if (ms === 5000) armed++;
    return real(f, ms === 5000 ? 1 : ms, ...rest);
  };
  try {
    const a = await passkey("mine", H16);
    let signal = null;
    // As a real fetch: a signal aborted before the call rejects at once (the page's 1 ms test timer can fire while the
    // page still hashes the fragment), one aborted later rejects then. Without the first case the stand-in hung forever.
    const hang = (o) => new Promise((_, reject) => {
      signal = o.signal;
      const abort = () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
      if (o.signal && o.signal.aborted) return abort();
      if (o.signal) o.signal.addEventListener("abort", abort);
    });
    const p = await open(unlinkHash(a), { device: (o) => assertion(a, o, true), fragment: hang, routes: { statements: accepted } });
    assert.ok(armed >= 1, "the page's 5 s wait");
    assert.ok(signal && signal.aborted, "the request was aborted");
    // The abort comes from a timer, so the drop lands later: wait (up to 1 s) until a screen shows before looking.
    for (let i = 0; i < 50 && p.shown().length === 0; i++) await new Promise((r) => real(r, 20));
    await droppedAndNeverSigns(p, "timeout");
  } finally {
    globalThis.setTimeout = real;
  }
});

test("hand-over check: a fragment that isn't a hand-over is never asked about and never gets the sentence", async () => {
  for (const hash of ["", "#", "#x=1", "#rulebook", "#rulebookx=1", "#signs=1", "#link=abc", "#Link?state=x", "#my-events"]) {
    const p = await open(hash);
    assert.equal(p.calls.fragment.length, 0, JSON.stringify(hash));
    assert.ok(!p.shown().includes("link-refused"), JSON.stringify(hash));
  }
});

test("hand-over check: a hand-over with a character the app's links never use, or over 64 KiB, is refused without asking", async () => {
  const bad = ["#link?state=a b", '#sign=abc"def', "#rulebook=é", "#link?x=<script>", "#sign=a#b", "#link?x=1\n", "#rulebook=a/b", "#sign=a,b", "#rulebook=" + "A".repeat(65537 - 9)];
  for (const hash of bad) {
    const p = await open(hash);
    const what = JSON.stringify(hash.slice(0, 24));
    assert.equal(p.calls.fragment.length, 0, what);
    refusedScreen(p, what);
    assert.equal(location.hash, "", what);
    assert.deepEqual(p.calls.replaced, ["/"], what);
    assert.equal(sessionStorage.getItem("caphub-keys-link"), null, what);
  }
  // "*" and "+" (URLSearchParams writes both) are asked about, not refused before asking.
  for (const F of ["link?account=a*b%40c.d", "link?state=a+b"]) {
    const q = await open("#" + F, { fragment: async () => json({ ok: false }) });
    assert.equal(q.calls.fragment.length, 1, F);
    assert.equal(JSON.parse(q.calls.fragment[0].body).sha256, sha(F), F);
  }
  // Exactly 64 KiB of allowed characters is asked about (and here dropped on the box's no).
  const F = "rulebook=" + "A".repeat(65536 - 9);
  const p = await open("#" + F, { fragment: async () => json({ ok: false }) });
  assert.equal(p.calls.fragment.length, 1);
  assert.equal(JSON.parse(p.calls.fragment[0].body).sha256, sha(F));
  refusedScreen(p, "64 KiB, refused by the box");
});
