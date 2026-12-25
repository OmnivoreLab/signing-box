// The keys page's v14 changes, each as a test that fails on the 0.15.3 page and passes on v14: the page's
// own words for the exchanges' codes, ASCII-only account names, a handed statement's key named from the box's record,
// the rule book in force (&current=) and the limits summary against it, the popup's row age cap and kept red, one keys
// host table, and the page's Cancel / Back / toast behaviour (app.js in a stand-in browser, as one-step.test.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { webcrypto as wc } from "node:crypto";
import vm from "node:vm";
import * as core from "../../assets/core.js";
import * as sb from "../../assets/sidebar.js";

const A = new URL("../../assets/", import.meta.url);
const read = (f) => readFileSync(new URL(f, A), "utf8");
const T = "a".repeat(64), K = "b".repeat(64);

// ---------------------------------------------------------------- the exchanges' codes in the page's own words

test("exchange_rejected with a code the page knows: its own words, in the key's refusal and in the plain refusal", () => {
  const IP = ["203.0.113.7"];
  const rej = (code) => ({ reason: "exchange_rejected", code });
  const HOST_TEXT = "This exchange address isn't supported. Go back to Caphub and pick another.";
  // The box's own code (an existing key re-checked at an address its fund no longer has): the address words, any exchange.
  for (const ex of ["bybit", "okx", "binance"]) assert.equal(core.keyRefusalText(rej("exchange_host_not_approved"), ex, IP), HOST_TEXT, ex);
  assert.equal(core.plainRefusal(rej("exchange_host_not_approved")), HOST_TEXT);
  assert.equal(core.plainRefusal({ ...rej("exchange_host_not_approved"), exchange: "okx" }), HOST_TEXT);
  // OKX 50119: the key isn't known at this OKX site.
  const OKX_SITE = "OKX doesn't know this key here. Make sure it's from the OKX site your account is on (Europe, US or global).";
  assert.equal(core.keyRefusalText(rej("50119"), "okx", IP), OKX_SITE);
  assert.equal(core.plainRefusal({ ...rej("50119"), exchange: "okx" }), OKX_SITE);
  // Bybit 33004 and -2015: expired.
  const EXPIRED = "This Bybit key has expired. Make a new key and connect it.";
  for (const c of ["33004", "-2015"]) {
    assert.equal(core.keyRefusalText(rej(c), "bybit", IP), EXPIRED, c);
    assert.equal(core.plainRefusal({ ...rej(c), exchange: "bybit" }), EXPIRED, c);
  }
  // Bybit 10005 / OKX 50120: the permissions, in the form's own words for that exchange.
  assert.equal(core.keyRefusalText(rej("10005"), "bybit", IP), "This key has the wrong permissions. On Bybit set: Read-Write, Unified Trading only, everything else off.");
  assert.equal(core.keyRefusalText(rej("50120"), "okx", IP), "This key has the wrong permissions. On OKX set: Read and Trade only, everything else off.");
  assert.equal(core.plainRefusal({ ...rej("50120"), exchange: "okx" }), "This key has the wrong permissions. On OKX set: Read and Trade only, everything else off.");
});

test("an exchange's code only counts for that exchange; an unknown or odd code falls back to the general words", () => {
  const IP = ["203.0.113.7"];
  const rej = (code) => ({ reason: "exchange_rejected", code });
  const back = (name) => name + " didn't accept this key. Check the API key, the secret and the IP.";
  // Another exchange's code: the general sentence.
  for (const [code, ex, name] of [["50119", "bybit", "Bybit"], ["33004", "okx", "OKX"], ["-2015", "okx", "OKX"], ["10005", "okx", "OKX"], ["50120", "bybit", "Bybit"]]) {
    assert.equal(core.keyRefusalText(rej(code), ex, IP), back(name), code + "/" + ex);
  }
  // Unknown, non-string, prototype names, none: never the raw code.
  for (const code of ["10003", "", "toString", "__proto__", "EXCHANGE_HOST_NOT_APPROVED", undefined, null, 50119, 33004]) {
    const t = core.keyRefusalText(rej(code), typeof code === "number" && code === 50119 ? "okx" : "bybit", IP);
    assert.ok(t === back("Bybit") || t === back("OKX"), String(code) + " → " + t);
    assert.equal(core.plainRefusal({ ...rej(code), exchange: "bybit" }), "The exchange didn't accept this key. Check the key and enter it again.", String(code));
  }
  // The plain refusal without an exchange: only the box's own code is known.
  assert.equal(core.plainRefusal(rej("50119")), "The exchange didn't accept this key. Check the key and enter it again.");
  assert.equal(core.plainRefusal(rej("33004")), "The exchange didn't accept this key. Check the key and enter it again.");
});

// ---------------------------------------------------------------- the account name: printable ASCII only (the box's rule)

test("an account name with a look-alike letter is refused; plain ASCII is taken", () => {
  for (const bad of ["suppоrt@caphub.app", "support@caphуb.app", "ann@exämple.com", "é@x.y", "a@b c", "a@b ", "á@b.c"]) {
    assert.throws(() => core.parseAccount(bad), /bad account name/, JSON.stringify(bad));
    assert.equal(core.visitAccount({ account: bad }), null, JSON.stringify(bad));
  }
  for (const ok of ["support@caphub.app", "a+x@b.example", "first.last@sub.example.com", "o'neil@x.y", "~@!"]) {
    assert.equal(core.parseAccount(ok), ok);
  }
  // Still one @, no space, at most 254 characters.
  for (const bad of ["a b@c", "a@b@c", "a@", "@b", "a".repeat(250) + "@b.cd"]) assert.throws(() => core.parseAccount(bad), undefined, bad);
});

// ---------------------------------------------------------------- a handed statement's key, from the box's own record

test("a handed statement names its key from the box's record, and only a key of this identity gets Sign", () => {
  const ME = "1".repeat(64), OTHER = "2".repeat(64);
  const rec = { key_ref: K, owner: ME, tenant: T, exchange: "bybit", exchange_key_id: "OLD1", status: { state: "active" } };
  const remove = { kind: "remove_key", key_ref: K };
  const replace = { kind: "replace_key", key_ref: K, exchange_key_id: "NEW2" };
  assert.deepEqual(core.handedKeyView({ record: rec }, remove, ME), { rows: [["Exchange", "Bybit"], ["API key", "OLD1"]], note: "", sign: true });
  assert.deepEqual(core.handedKeyView({ record: rec }, replace, ME),
    { rows: [["Exchange", "Bybit"], ["API key", "OLD1"], ["New API key", "NEW2"]], note: "", sign: true });
  const no = (note) => ({ rows: [], note, sign: false });
  // Another owner, removed, or gone (404): no Sign. v15: another owner and 404 read alike (the box answers both alike);
  // "already gone" only for this identity's own removed record.
  assert.deepEqual(core.handedKeyView({ record: { ...rec, owner: OTHER } }, remove, ME), no("This key isn't in your list. Nothing changed. Go back to Caphub."));
  assert.deepEqual(core.handedKeyView({ record: { ...rec, status: { state: "removed" } } }, replace, ME), no("This key is already removed. Nothing changed. Go back to Caphub."));
  assert.deepEqual(core.handedKeyView({ status: 404 }, remove, ME), no("This key isn't in your list. Nothing changed. Go back to Caphub."));
  // No answer, an error, or another key's record: no Sign either (unlike a link's unlink, nothing here is a safety action).
  for (const r of [{ status: 0 }, { status: 503 }, null, undefined, { record: null }, { record: { ...rec, key_ref: "4".repeat(64) } }]) {
    assert.deepEqual(core.handedKeyView(r, remove, ME), no("This key can't be shown right now. Nothing changed. Try again from Caphub."), JSON.stringify(r));
  }
  // An unlink of another fund's key: no Sign; of this fund's: Sign.
  const detach = { kind: "detach_from_tenant", key_ref: K, tenant: "3".repeat(64) };
  assert.deepEqual(core.handedKeyView({ record: rec }, detach, ME), no("This key isn't linked to this fund. Nothing changed."));
  assert.equal(core.handedKeyView({ record: rec }, { ...detach, tenant: T }, ME).sign, true);
  // The New API key row only for a replace.
  assert.equal(core.handedKeyView({ record: rec }, { ...remove, exchange_key_id: "NEW2" }, ME).rows.some(([l]) => l === "New API key"), false);
});

test("Review says what a remove or a replace does, never 'Sign this statement'", () => {
  assert.equal(core.reviewSummary({ kind: "remove_key", key_ref: K }).what, "Remove this exchange key from the box.");
  assert.equal(core.reviewSummary({ kind: "replace_key", key_ref: K, exchange_key_id: "NEW2" }).what, "Replace this exchange key with a new one.");
  assert.equal(core.reviewSummary({ kind: "x" }).what, "Sign this statement.");
});

test("an accepted change that isn't the one the link asked for is marked notAsked (a warning that stays, app.js accepted)", () => {
  const CB = "https://pb.example.org/box-link/callback", STATE = "A".repeat(42) + "_", OTHER = "c".repeat(64);
  const link = { op: "link", state: STATE, returnTo: CB, tenant: T, keyRef: null };
  const notAsked = (re) => (e) => e.notAsked === true && re.test(e.message);
  assert.throws(() => core.linkReturn(link, { done: { kind: "attach_to_tenant", tenant: OTHER, key_ref: K } }), notAsked(/not this link's change/));
  assert.throws(() => core.linkReturn(link, { done: { kind: "detach_from_tenant", tenant: T, key_ref: K } }), notAsked(/not this link's change/));
  assert.throws(() => core.linkReturn({ ...link, keyRef: K }, { done: { kind: "attach_to_tenant", tenant: T, key_ref: OTHER } }), notAsked(/not this link's key/));
  const rec = { op: "recover", state: STATE, returnTo: CB, identity: T };
  assert.throws(() => core.linkReturn(rec, { done: { identity: OTHER, completion: "C".repeat(43) } }), notAsked(/not the identity Caphub asked to recover/));
  // A way back that can't be built is not "not asked" (a toast, not the warning).
  assert.throws(() => core.linkReturn(rec, { done: { identity: T } }), (e) => e.notAsked !== true);
  assert.throws(() => core.linkReturn(rec, { done: { identity: "nope", completion: "C".repeat(43) } }), (e) => e.notAsked !== true);
  // The asked change still goes back.
  assert.equal(core.linkReturn(link, { done: { kind: "attach_to_tenant", tenant: T, key_ref: K } }), `${CB}?state=${STATE}&box_tenant=${T}&key_ref=${K}`);
});

// ---------------------------------------------------------------- the rule book in force (&current=)

test("a rule book link may carry &current=, before the keys; a statement never; a malformed one is refused", () => {
  const P = Buffer.from(JSON.stringify([{ credential_id: "A".repeat(22), cose_public_key: "p".repeat(100) }])).toString("base64url");
  const keys = [{ credentialId: "A".repeat(22), cose: "p".repeat(100) }];
  assert.deepEqual(core.parseHandoff("#rulebook=abc&current=def", "rulebook"), { value: "abc", current: "def", passkeys: null });
  assert.deepEqual(core.parseHandoff(`#rulebook=abc&current=d-e_f&passkeys=${P}`, "rulebook"), { value: "abc", current: "d-e_f", passkeys: keys });
  assert.deepEqual(core.parseHandoff(`#rulebook=abc&passkeys=${P}`, "rulebook"), { value: "abc", current: null, passkeys: keys });
  // Only a rule book: a statement with current= is an unknown parameter.
  assert.throws(() => core.parseHandoff("#sign=abc&current=def", "sign"), /unknown link parameter/);
  // Malformed: empty, not base64url, twice, after the keys, or with anything else.
  for (const bad of ["abc&current=", "abc&current=a.b", "abc&current=a%20b", "abc&current=a&current=b", `abc&passkeys=${P}&current=def`, "abc&current=def&x=1", "abc&current"]) {
    assert.throws(() => core.parseHandoff("#rulebook=" + bad, "rulebook"), undefined, bad);
  }
});

const ME = "11".repeat(32), KH = "keys.example.org";
const DEF = { daily_turnover_usd: "500000", markets: null, max_leverage: "3", max_order_notional_usd: "50000", price_band_bps: 200 };
const ruleBook = (over = {}) => ({
  v: 1, tenant: T, version: 2, prev_hash: "bb".repeat(32), tenant_name: "Acme Capital", keys_host: KH, rulebook_kms_key_arn: null,
  approvers: { threshold: 1, identities: [ME] }, accept_fast_lane: false, defaults: DEF, accounts: {}, issued_at: 1_796_600_000_000, ...over,
});
const enc = (rb) => core.b64u(new TextEncoder().encode(core.canonical(rb)));
const hashOf = async (rb) => core.hex(await core.sha256(new TextEncoder().encode(core.canonical(rb))));

test("the rule book in force is shown only when it is exactly the one the new version names (hash = prev_hash, version − 1)", async () => {
  const cur = ruleBook();
  const next = ruleBook({ version: 3, prev_hash: await hashOf(cur), issued_at: 1_796_600_000_001 });
  assert.deepEqual(await core.parseCurrentRuleBook(enc(cur), next, KH, ME), cur);
  // A version 1 in force (no tenant yet) is taken for version 2 of that fund.
  const v1 = ruleBook({ version: 1, tenant: null, prev_hash: null });
  assert.deepEqual(await core.parseCurrentRuleBook(enc(v1), ruleBook({ version: 2, prev_hash: await hashOf(v1) }), KH, ME), v1);
  // Anything else: null (the page then says it can't show what changed).
  const nulls = [
    [enc(cur), { ...next, prev_hash: "cc".repeat(32) }, "another hash"],
    [enc(cur), { ...next, version: 4 }, "not the version before"],
    [enc(ruleBook({ version: 3 })), { ...next, prev_hash: await hashOf(ruleBook({ version: 3 })) }, "the same version"],
    [enc(cur), { ...next, tenant: "dd".repeat(32) }, "another fund"],
    [enc(cur), { ...next, prev_hash: null }, "the new one is a version 1"],
    [null, next, "none"], ["", next, "empty"], ["!!", next, "not base64url"], [enc(cur), null, "no new version"],
  ];
  const other = ruleBook({ keys_host: "keys.other.example" });
  nulls.push([enc(other), { ...next, prev_hash: await hashOf(other) }, "another keys host"]);
  const notMine = ruleBook({ approvers: { threshold: 1, identities: ["22".repeat(32)] } });
  nulls.push([enc(notMine), { ...next, prev_hash: await hashOf(notMine) }, "another approver"]);
  // Not canonical: its own bytes hash to prev_hash, but they aren't what would be shown.
  const loose = JSON.stringify(Object.fromEntries(Object.entries(cur).reverse()));
  const looseHash = core.hex(await core.sha256(new TextEncoder().encode(loose)));
  nulls.push([core.b64u(new TextEncoder().encode(loose)), { ...next, prev_hash: looseHash }, "not canonical"]);
  for (const [b, n, why] of nulls) assert.equal(await core.parseCurrentRuleBook(b, n, KH, ME), null, why);
});

// ---------------------------------------------------------------- the limits summary against the version in force

const K1 = "1".repeat(64), K2 = "2".repeat(64);
const D1 = { markets: ["BTC-USDT"], max_order_notional_usd: "50000", max_leverage: "3", daily_turnover_usd: "500000", price_band_bps: 200 };
const D2 = { markets: ["BTC-USDT", "ETH-USDT"], max_order_notional_usd: null, max_leverage: "5", daily_turnover_usd: "400000", price_band_bps: 200 };
const A1 = { markets: ["BTC-USDT"], max_order_notional_usd: "10000", max_leverage: "2", daily_turnover_usd: "100000", price_band_bps: 300 };
const A2 = { markets: ["BTC-USDT"], max_order_notional_usd: "1000", max_leverage: "1", daily_turnover_usd: "1000", price_band_bps: 50 };
const NEXT = { ...ruleBook({ version: 3, accept_fast_lane: true, defaults: D2, accounts: { [K1]: A1 } }), tenant_name: "Example Fund" };
const CURRENT = ruleBook({ version: 2, accept_fast_lane: false, defaults: D1, accounts: { [K2]: A2 } });
const KEYS = { [K1]: { exchange: "bybit", exchange_key_id: "ABCDEFGH" }, [K2]: { exchange: "okx", exchange_key_id: "0123456789abcdef" } };
// A changed value is { old, now, after }; written here as "old → new" (the page draws the arrow as an icon).
const shownAs = (v) => (v !== null && typeof v === "object" ? v.old + " → " + v.now + (v.after || "") : v);
const flat = (rows) => rows.map(([l, v, ...m]) => [l, shownAs(v), ...m]);

test("the limits summary: old → new, Looser on every row that lets more through, each account as its complete set", () => {
  // v15: grouped under headings with short labels; an account by exchange and the first 4 characters of its API key;
  // "looser" against the version in force, "red" (the default named) when only looser than the new defaults.
  assert.deepEqual(flat(core.ruleBookSummary(NEXT, CURRENT, KEYS)), [
    ["Fund", "Example Fund"],
    ["Version", "3"],
    ["Fast lane", "Off → On: accepts urgent updates without the 14-day wait", "looser"],
    ["Defaults", null, "heading"],
    ["Markets", "BTC-USDT → BTC-USDT, ETH-USDT", "looser"], // a market more
    ["Largest order (USD)", "50,000 → No limit", "looser"], // no limit where there was a cap
    ["Highest leverage", "3x → 5x", "looser"], // a higher cap
    ["Daily turnover (USD)", "500,000 → 400,000", false], // a lower cap
    ["Price band", "2% (200 basis points)", false], // unchanged: no arrow
    ["Bybit ABCD… · own limits", null, "heading"],
    ["Markets", "BTC-USDT", false],
    ["Largest order (USD)", "50,000 → 10,000", false],
    ["Highest leverage", "3x → 2x", false],
    ["Daily turnover (USD)", "500,000 → 100,000", false],
    ["Price band", "2% (200 basis points) → 3% (300 basis points)", "looser"], // looser than what applied to it in force
    ["OKX 0123… · own limits removed", null, "heading"],
    ["Limits", "The defaults apply", "looser"], // the defaults let a market more through
    ["Approvals needed", "1 of 1"],
  ]);
});

test("the limits summary without the version in force: no arrows, only an account looser than the defaults (red)", () => {
  const rows = core.ruleBookSummary(NEXT, null, {});
  const name = "Key " + core.shortId(K1);
  // v15: the fast lane is "looser" only against a version in force that had it off; none known here.
  assert.deepEqual(rows.find((r) => r[0] === "Fast lane"), ["Fast lane", "On: accepts urgent updates without the 14-day wait", false]);
  const d = rows.findIndex((r) => r[0] === "Defaults" && r[2] === "heading");
  assert.ok(d > 0, JSON.stringify(rows));
  for (const r of rows.slice(d + 1, d + 6)) assert.equal(r[2], false, r[0]);
  assert.ok(!rows.some((r) => String(r[1]).includes("→") || (r[1] !== null && typeof r[1] === "object")), JSON.stringify(rows));
  // The account's complete set under its heading, in the defaults' order, whatever the entry's own order.
  const h = rows.findIndex((r) => r[0] === name + " · own limits" && r[1] === null && r[2] === "heading");
  assert.ok(h > d, JSON.stringify(rows));
  const acct = (rs, at) => rs.slice(at + 1, at + 6);
  assert.deepEqual(acct(rows, h).map((r) => r[0]), ["Markets", "Largest order (USD)", "Highest leverage", "Daily turnover (USD)", "Price band"]);
  assert.deepEqual(acct(rows, h)[4], ["Price band", "3% (300 basis points) (default: 2% (200 basis points))", "red"]);
  assert.deepEqual(acct(rows, h)[2], ["Highest leverage", "2x", false]);
  // An account entry with every field at "no limit" against capped defaults: every row red, the default named.
  const open = { markets: null, max_order_notional_usd: null, max_leverage: null, daily_turnover_usd: null, price_band_bps: null };
  const o = core.ruleBookSummary({ ...NEXT, defaults: D1, accounts: { [K1]: open } }, null, {});
  const oh = o.findIndex((r) => r[0] === name + " · own limits");
  assert.deepEqual(acct(o, oh).map((r) => [r[1], r[2]]),
    [["All markets (default: BTC-USDT)", "red"], ["No limit (default: 50,000)", "red"], ["No limit (default: 3x)", "red"],
      ["No limit (default: 500,000)", "red"], ["No limit (default: 2% (200 basis points))", "red"]]);
  // The fast lane off and unchanged: never looser; on in both: "On", not looser.
  assert.deepEqual(core.ruleBookSummary({ ...NEXT, accept_fast_lane: false }, null, {}).find((r) => r[0] === "Fast lane"), ["Fast lane", "Off", false]);
  assert.deepEqual(flat(core.ruleBookSummary(NEXT, { ...CURRENT, accept_fast_lane: true }, KEYS)).find((r) => r[0] === "Fast lane"),
    ["Fast lane", "On: accepts urgent updates without the 14-day wait", false]);
  // The fund's own KMS key, when it names one.
  const arn = "arn:aws:kms:eu-central-1:123456789012:key/0123abcd-0123-4567-89ab-0123456789ab";
  assert.deepEqual(core.ruleBookSummary({ ...NEXT, rulebook_kms_key_arn: arn }, null, {})[3], ["Your own KMS key", arn, false]);
});

// ---------------------------------------------------------------- the popup: row age cap, a red kept, its words

const NOW = Date.parse("2026-12-24T06:31:00Z");
const ck = (id, result, at = "2026-12-24T06:30:00Z", interval_s = 60) => ({ id, result, checked_at: at, interval_s });
const file = (over = {}) => ({
  v: 1, environment: "dev", box_version: "0.15.3", written_at: "2026-12-24T06:30:30Z",
  checks: [ck("hardware", "test_box"), ck("version", "ok"), ck("keys_page", "ok"), ck("box", "ok"), ck("release_rule", "ok"), ck("log", "ok"), ck("release_log", "ok")],
  fact: {}, ...over,
});
const withVersion = (at, interval) => file({ checks: file().checks.map((c) => (c.id === "version" ? ck("version", "ok", at, interval) : c)) });
const kv = (st, o = {}) => sb.boxStatusView(st, { environment: "dev", ledger: "dev", version: "0.15.3", now: NOW, keysPage: true, ...o });
const view = (j, o) => kv(sb.parseBoxStatus(j), o);

test("a row is green only within 10 minutes, whatever interval the file names", () => {
  const GREY = ["The box runs the published version", "grey", "–", "not checked"];
  const GREEN = ["The box runs the published version", "green", "✓", "passed"];
  // 2.5 days old with a 1-day interval (3 intervals = 3 days): grey, and the dot never green.
  const old = view(withVersion("2026-12-21T18:31:00Z", 86400));
  assert.deepEqual(old.rows[1], GREY);
  assert.notEqual(sb.boxDot(old, "dev").state, "green");
  // 11 minutes old with that interval: grey; 9 minutes: green.
  assert.deepEqual(view(withVersion("2026-12-24T06:20:00Z", 86400)).rows[1], GREY);
  assert.deepEqual(view(withVersion("2026-12-24T06:22:00Z", 86400)).rows[1], GREEN);
  // A short interval still counts by its own 3 intervals.
  assert.deepEqual(view(withVersion("2026-12-24T06:29:00Z", 60)).rows[1], GREEN);
  assert.deepEqual(view(withVersion("2026-12-24T06:27:59Z", 60)).rows[1], GREY);
});

test("a red this tab saw stays red while nothing can be read: 'A check failed at', never grey", () => {
  const at = Date.parse("2026-12-24T06:25:00Z");
  const red = kv(null, { redSeenAt: at });
  assert.deepEqual(red.lines, [["red", "A check failed at 06:25 UTC and can't be repeated right now."], ["red", "Don't connect keys or approve limits here until it's green again."]]);
  assert.ok(red.rows.every((r) => r[1] === "grey"));
  assert.deepEqual(red.rows[0], ["Test box, not AWS hardware", "grey", "–", "not counted"]);
  assert.deepEqual(sb.boxDot(red, "dev"), { state: "red", label: "A check failed, 06:25 UTC" });
  // The other pages: their own words.
  const other = sb.boxStatusView(null, { environment: "dev", ledger: "dev", now: NOW, redSeenAt: at });
  assert.deepEqual(other.lines[1], ["red", "Don't connect keys or approve limits on the keys page until it's green again."]);
  // No red seen: grey; still loading: "Checking…"; a file that can be read: judged as itself.
  assert.deepEqual(kv(null).lines, [["grey", "Not checked right now. Wait for green before you connect a key."]]);
  assert.deepEqual(kv(undefined, { redSeenAt: at }).lines, [["grey", "Checking…"]]);
  assert.equal(sb.boxDot(view(file(), { redSeenAt: at }), "dev").state, "green");
});

test("the popup's v14 words: the keys page row, its failed guidance, the certificate's note", () => {
  assert.deepEqual(sb.STATUS_ROWS.find((r) => r[0] === "keys_page"), ["keys_page", "The box's keys page passed the check", "box"]);
  assert.equal(sb.FAILED_GUIDANCE.keys_page, "This page may not be genuine. Close it and don't enter anything.");
  const f = view(file({ checks: file().checks.map((c) => (c.id === "keys_page" ? { ...c, result: "failed" } : c)) }));
  assert.deepEqual(f.rows[4], ["The box's keys page passed the check", "red", "✗", "FAILED", "This page may not be genuine. Close it and don't enter anything."]);
  assert.deepEqual(f.lines.slice(0, 2), [["red", "A check failed."], ["red", "Don't connect keys or approve limits here until it's green again."]]);
  // Every failed guidance: no "Don't connect" of its own any more (the shared line says it once).
  for (const t of [...Object.values(sb.FAILED_GUIDANCE), ...Object.values(sb.FAILED_GUIDANCE_OTHER)]) assert.ok(!/^Don't connect/.test(t), t);
  const H = "a".repeat(64), P = "b".repeat(96);
  const f2 = { ...file(), v: 2, values: {
    release_seq: 88, release_pcr0: P, attested_pcr0: P, tls_spki_sha256: H, record_key_id: H, attestation_root_sha256: H, trust_root: H,
    log_head_seq: 106, log_head_hash: H, key_set_version: 1, box_seen_at: "2026-12-24T06:30:00Z", log_seen_at: "2026-12-24T06:30:00Z",
    cert_sha256: H, cert_not_after: "2027-03-01T00:00:00Z", cert_seen_at: "2026-12-24T06:30:00Z" } };
  const note = (o) => sb.boxValuesView(sb.parseBoxStatus(f2), { environment: "dev", ledger: "dev", now: NOW, ...o }).rows[0][3];
  assert.equal(note({ version: "0.15.3", keysPage: true }), "Must match the certificate your browser shows for this page.");
  assert.equal(note({}), "Must match the certificate your browser shows on the keys page.");
});

// ---------------------------------------------------------------- one table of keys hosts

test("the keys hosts: core.js's table equals theme.js's keys hosts, and every release config's keys host is in both", () => {
  const theme = read("theme.js");
  const block = /var HOSTS = \{([\s\S]*?)\};/.exec(theme);
  assert.ok(block, "theme.js HOSTS");
  const themeHosts = Object.fromEntries([...block[1].matchAll(/"([^"]+)":\s*"([a-z]+)"/g)].map((m) => [m[1], m[2]]));
  const themeKeys = Object.fromEntries(Object.entries(themeHosts).filter(([h]) => /^keys[.-]/.test(h)));
  assert.deepEqual(themeKeys, { ...core.KEYS_HOST_ENVIRONMENT });
  assert.equal(core.pageEnvironment("keys-staging1.caphub.app"), "staging");
  // Every keys host a release config names (keys_hosts, served_keys_host).
  const dir = new URL("../../../../release/", import.meta.url);
  const files = existsSync(dir) ? readdirSync(dir).filter((f) => /^box-config.*\.json$/.test(f)) : [];
  for (const f of files) {
    const j = JSON.parse(readFileSync(new URL(f, dir), "utf8"));
    const hosts = [...(Array.isArray(j.keys_hosts) ? j.keys_hosts : []), ...(typeof j.served_keys_host === "string" ? [j.served_keys_host] : [])];
    assert.ok(hosts.length > 0, f + " names no keys host");
    for (const h of hosts) {
      assert.ok(Object.hasOwn(core.KEYS_HOST_ENVIRONMENT, h), f + ": " + h + " not in core.js");
      assert.ok(Object.hasOwn(themeKeys, h), f + ": " + h + " not in theme.js");
    }
  }
});

test("theme.js on keys-staging1: staging's cookie, never production's", () => {
  const run = (host, cookie) => {
    const attrs = {};
    const doc = {
      cookie, visibilityState: "visible", currentScript: { dataset: {} }, addEventListener() {},
      documentElement: { getAttribute: (k) => (k in attrs ? attrs[k] : null), setAttribute: (k, v) => (attrs[k] = String(v)) },
    };
    vm.runInNewContext(read("theme.js"), { document: doc, location: { hostname: host } });
    return attrs["data-theme"];
  };
  assert.equal(run("keys-staging1.caphub.app", "caphub_theme_staging=light"), "light");
  assert.equal(run("keys-staging1.caphub.app", "caphub_theme=light"), "dark");
});

// ---------------------------------------------------------------- the v14 texts, exactly

test("the v14 texts, exactly", () => {
  assert.equal(core.KEY_DIDNT_ANSWER, "Your trading key didn't answer. Press Use trading key, then try again.");
  assert.equal(core.OTHER_ACCOUNT, "That isn't this account's trading key. Pick this account's key and try again.");
  assert.equal(core.ONCE_MORE, "Almost there: press Use trading key once more.");
  assert.equal(core.STILL_HERE, "This device still has your trading key, so there's nothing to recover. Press Use it to go back.");
  assert.equal(core.NO_ANSWER_TEXT, "We don't know yet if this went through. Check in Caphub before you try again.");
  // The box's "outcome unknown" and the page's own no-answer say the same.
  assert.equal(core.plainApiError({ v: 1, code: "outcome_unknown" }, 409), core.NO_ANSWER_TEXT);
  assert.equal(core.plainRefusal({ reason: "bad_recovery_code" }), "That recovery code is wrong. Start the recovery again from Caphub.");
  assert.equal(core.plainRefusal({ reason: "nonce_reused" }), "This was already sent. Check in Caphub before you try again.");
  assert.equal(core.plainRefusal({ reason: "zz_unknown" }), "This can't be done. Go back to Caphub.");
  assert.equal(core.plainDeviceError({ name: "ConstraintError" }), "Your device has no screen lock, PIN or biometrics. Set one up, then try again.");
  // "Use trading key" is the button's own name on the page.
  assert.ok(read("index.html").includes('<button type="button" id="use-passkey">Use trading key</button>'));
});

// ---------------------------------------------------------------- app.js in a stand-in browser (as one-step.test.mjs)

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

let n = 0;
/** The page at `hash`, as one-step.test.mjs's stand-in, with a working classList (the popup's red dot is read from it). */
async function open(hash, { device = null } = {}) {
  const els = new Map();
  const el = (id) => {
    if (!els.has(id)) {
      const on = {};
      const cls = new Set();
      els.set(id, {
        id, hidden: false, textContent: "", value: "", disabled: false, checked: false, dataset: {}, style: {}, options: [], on,
        classList: { add: (...c) => c.forEach((x) => cls.add(x)), remove: (...c) => c.forEach((x) => cls.delete(x)), toggle: (c, f) => ((f ?? !cls.has(c)) ? cls.add(c) : cls.delete(c)), contains: (c) => cls.has(c) },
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
  const calls = { get: [], posts: [], left: [], fragment: [] };
  const fail = (name) => Object.assign(new Error(name), { name });
  const g = {
    document: { body: el("body"), documentElement: el("html"), getElementById: el, querySelector: (q) => el(q), querySelectorAll: (q) => (q.includes("section") ? sections : []), createElement: () => el("new" + els.size), createElementNS: () => el("new" + els.size), createTextNode: (t) => ({ textContent: t }), addEventListener() {} },
    location: { hash, pathname: "/", hostname: HOST, host: HOST, origin: "https://" + HOST, replace: (u) => calls.left.push(u), reload() {} },
    // v15: the page puts an announced fragment back for start(); the stand-in keeps whatever the URL names after "#".
    history: { replaceState(_s, _t, url) { const i = String(url).indexOf("#"); g.location.hash = i < 0 ? "" : String(url).slice(i); } },
    localStorage: store({ "caphub-keys-known": "{}" }), sessionStorage: store({}),
    navigator: { credentials: {
      get: async ({ publicKey }) => { calls.get.push(publicKey); if (!device) throw fail("NotAllowedError"); return device(publicKey); },
      create: async () => { throw fail("NotAllowedError"); },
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
  await import("../../assets/app.js?v14-" + ++n);
  await tick();
  const press = async (id) => { el(id).on.click({}); await tick(); };
  const shown = () => sections.filter((s) => !s.hidden).map((s) => s.id);
  return { el, calls, press, shown };
}
/** An unlink from PB, its passkey proved, Review shown; then every box answer is `answer`. */
async function atUnlinkReview(answer, device = null) {
  const a = await passkey("mine", H16);
  const p = await open(link({ op: "unlink", tenant: T, key_ref: T, passkeys: list(a.row) }), { device: device ? device(a) : (o) => assertion(a, o, true) });
  await p.press("use-passkey");
  assert.deepEqual(p.shown(), ["review"], p.el("choose-msg").textContent);
  const statements = [];
  globalThis.fetch = async (u, o) => {
    if (o && o.method === "POST") p.calls.posts.push(u);
    if (u === "/v1/statements") statements.push(u);
    return answer(u);
  };
  return { ...p, statements };
}
const refused = async () => ({ ok: true, status: 200, json: async () => ({ outcome: "refused", refusal: { reason: "not_allowed_for_identity" } }) });

test("Cancel on a link's Review leaves for the header's address, the tab's link gone (goHome), nothing sent", async () => {
  const p = await atUnlinkReview(refused);
  assert.equal(sessionStorage.getItem("caphub-keys-link") === null, false, "the link is kept in the tab until then");
  await p.press("cancel");
  assert.deepEqual(p.calls.left, [HOME]);
  assert.equal(sessionStorage.getItem("caphub-keys-link"), null);
  assert.equal(p.statements.length, 0);
});

test("an answer from the device after Cancel is dropped: nothing is sent", async () => {
  let release;
  const gate = new Promise((r) => (release = r));
  let gets = 0;
  const p = await atUnlinkReview(refused, (a) => async (o) => { gets++; if (gets > 1) await gate; return assertion(a, o, true); });
  p.el("sign").on.click({});
  await tick();
  assert.equal(p.calls.get.length, 2, "the prompt is open");
  await p.press("cancel");
  release();
  await tick();
  assert.equal(p.statements.length, 0, "the signature that came after Cancel was never sent");
  assert.equal(p.el("sign").disabled, false);
  assert.deepEqual(p.calls.left, [HOME]);
});

test("an error toast closes the popup, except a popup that shows a failed check (it stays open)", async () => {
  for (const [red, open] of [[true, true], [false, false]]) {
    const p = await atUnlinkReview(refused);
    p.el("status-panel").hidden = false;
    if (red) p.el("status-dot").classList.add("red");
    p.el("sign").on.click({});
    await tick();
    assert.equal(p.el("review-msg").textContent, "Your trading key can't do this. Go back to Caphub.");
    assert.equal(p.el("status-panel").hidden, !open, red ? "red: stays open" : "not red: closed for the toast");
  }
});

// ---------------------------------------------------------------- the rest of app.js's v14 behaviour, as source pins
// (no stand-in reaches these paths without a full connect form or a live checks file; each pin is the exact line)

test("Cancel, the limits' Cancel and Done's Back go home; only a new key's Review goes back to its form", () => {
  const app = read("app.js");
  assert.ok(app.includes("function goHome() {\n  pending = null;\n  pendingRuleBook = null;\n  const home = $(\"pb-home\").href;\n  if (home) return leave(home);\n"));
  assert.ok(app.includes("  if (p && p.statement && String(p.statement.body.kind).startsWith(\"connect_key\")) return show(\"connect\");\n  goHome();\n});"));
  assert.ok(app.includes("$(\"rb-cancel\").addEventListener(\"click\", () => {\n  pendingRuleBook = null;\n  goHome();\n});"));
  // v15: Done's way back is the header's "Back to Caphub" (on again once the answer is in); no #again of its own.
  assert.ok(app.includes("  show(\"done\");\n  // The header's \"Back to Caphub\" is this screen's one way on: on again now the answer is in.\n  showPbHomeOnly();\n"));
  assert.ok(!app.includes("$(\"again\")"));
  assert.ok(!app.includes("$(\"again\").addEventListener(\"click\", () => show(\"connect\"));"));
  // A signature that arrives after Cancel is dropped, on both screens.
  assert.ok(app.includes("      if (pending !== p) return endSigning(); // cancelled meanwhile: nothing is sent\n"));
  assert.ok(app.includes("      if (pendingRuleBook !== parsed) return endSigning(); // cancelled meanwhile: nothing is sent\n"));
  assert.ok(!read("index.html").includes('id="again"'));
});

test("the popup: only the newest answer is applied, and the red it saw is passed on", () => {
  const s = read("sidebar.js");
  const step = "    const n = ++asked;\n    const st = await fetchBoxStatus(statusAt);\n    if (n < applied) return; // a newer answer is already shown\n    applied = n;\n    showDot(st);\n";
  assert.equal(s.split(step).length - 1, 2, "open() and refresh() both");
  assert.equal(s.split("await fetchBoxStatus(").length - 1, 2, "no other fetch of the file");
  assert.ok(s.includes("  const opts = () => ({ environment, ledger: ledger(), version, now: Date.now(), keysPage, redSeenAt });\n"));
  assert.ok(s.includes("    if (st && d.state === \"red\") redSeenAt = typeof view.at === \"number\" ? view.at : Date.now();\n    else if (st && d.state === \"green\") redSeenAt = null;\n"));
  // The toast's check reads the same dot.
  assert.ok(read("app.js").includes("if (sidebar && !$(\"status-panel\").hidden && !$(\"status-dot\").classList.contains(\"red\")) sidebar.close();"));
});

test("Done: ids under Details with copy buttons; a change not asked for stays as a warning; the unused key on its own line", () => {
  const app = read("app.js"), html = read("index.html");
  assert.ok(app.includes("  say(\"done-msg\", \"Accepted. You can go back to Caphub.\");\n  // The record's ids, to find it on My ledger: under Details, with copy buttons.\n  $(\"done-statement\").textContent = out.statement_hash;\n"));
  assert.ok(html.includes('<details id="done-details" class="more" hidden><summary>Details</summary>'));
  for (const id of ["copy-done-statement", "copy-done-key"]) assert.ok(app.includes(`$("${id}").addEventListener("click", () =>`), id);
  assert.ok(app.includes("    if (e && e.notAsked) {\n      $(\"done-msg\").textContent = \"Accepted, but this isn't the change Caphub asked for. Go back to Caphub and check it now.\";\n      $(\"done-msg\").className = \"msg bad\";\n"));
  // The unused key: its own line under the button, never glued to the error.
  assert.ok(html.includes('<p id="unused-key" class="note" hidden></p>\n    <p id="register-msg" class="msg" role="status"></p>'));
  assert.ok(app.includes("  $(\"unused-key\").textContent = core.UNUSED_PASSKEY;\n  $(\"unused-key\").hidden = false;\n"));
  assert.ok(!app.includes("+ (e.refused ? forgetUnused("));
  // Bybit's password rule, in the IP's (i), for Bybit only.
  assert.ok(html.includes('<span id="door-ip-bybit" hidden> Bybit stops this key 7 days after you change your Bybit password. Then connect a new key.</span>'));
  assert.ok(app.includes("  $(\"door-ip-bybit\").hidden = exchange !== \"bybit\";\n"));
  // The limits screen says when it can't show what changed.
  assert.ok(app.includes("\"We can't show what changed. Check every value.\""));
  assert.ok(app.includes("core.ruleBookSummary(parsed.rulebook, current, keys)"));
});
