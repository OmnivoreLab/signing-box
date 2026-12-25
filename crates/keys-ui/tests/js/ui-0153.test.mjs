// The keys page's words after the passkey answered, Review's plain summary, and the connect form's rules (0.15.3).
import { test } from "node:test";
import assert from "node:assert/strict";
import * as core from "../../assets/core.js";
import * as sb from "../../assets/sidebar.js";
// The keys page's view of the shared judging rules (sidebar.js): the same functions with the keys page's words.
const kp = {
  ...sb,
  boxStatusView: (st, o) => sb.boxStatusView(st, { ...o, keysPage: true }),
  boxValuesView: (st, o) => sb.boxValuesView(st, { ...o, keysPage: true }),
};

const T = "a".repeat(64), K = "b".repeat(64), RB = "c".repeat(64);
const CB = "https://pb.example.com/keys/back";

test("the signed line names the exchange for a connect, and says saving for everything else", () => {
  assert.equal(core.signedText({ kind: "connect_key", exchange: "bybit" }), "Signed. The box is checking your key with Bybit. This can take a minute or two.");
  assert.equal(core.signedText({ kind: "connect_key_new_tenant", exchange: "okx" }), "Signed. The box is checking your key with OKX. This can take a minute or two.");
  assert.equal(core.signedText({ kind: "connect_key", exchange: "toString" }), "Signed. The box is checking your key with the exchange. This can take a minute or two.");
  for (const body of [{ kind: "attach_to_tenant" }, { kind: "detach_from_tenant" }, { kind: "approve_rulebook" }, null, {}]) {
    assert.equal(core.signedText(body), "Signed. Saving…");
  }
});

test("leaving for PB: connected, unlinked, or nothing (the page stays)", () => {
  assert.deepEqual(core.leavingScreen("connect_key_new_tenant"), { title: "Key connected", text: "Taking you back to Caphub" });
  assert.deepEqual(core.leavingScreen("attach_to_tenant"), { title: "Key connected", text: "Taking you back to Caphub" });
  assert.deepEqual(core.leavingScreen("detach_from_tenant"), { title: "Key unlinked", text: "Taking you back to Caphub" });
  assert.equal(core.leavingScreen("connect_key"), null);
});

test("no answer: network errors and the page's own timeout, never a box answer", () => {
  assert.equal(core.isNoAnswer(new TypeError("Failed to fetch")), true);
  assert.equal(core.isNoAnswer(Object.assign(new Error("t"), { name: "TimeoutError" })), true);
  assert.equal(core.isNoAnswer({ noAnswer: true }), true);
  assert.equal(core.isNoAnswer(new Error("The box couldn't do this. Nothing was changed.")), false);
  assert.equal(core.isNoAnswer(null), false);
});

test("Review's summary: what is done in plain words, exchange, API key, limits, where the page returns; no id", () => {
  const first = core.reviewSummary({ kind: "connect_key_new_tenant", exchange: "bybit", exchange_key_id: "KEY1", rulebook_hash: RB }, CB);
  assert.equal(first.what, "Connect your fund's first key.");
  assert.deepEqual(first.rows, [["Exchange", "Bybit"], ["API key", "KEY1"], ["Limits", "None"], ["Afterwards you go back to", "https://pb.example.com"]]);
  const connect = core.reviewSummary({ kind: "connect_key", exchange: "okx", exchange_key_id: "K2", tenant: T }, CB);
  assert.deepEqual(connect.rows, [["Exchange", "OKX"], ["API key", "K2"], ["Afterwards you go back to", "https://pb.example.com"]]);
  const attach = core.reviewSummary({ kind: "attach_to_tenant", key_ref: K, tenant: T }, CB);
  assert.equal(attach.what, "Link this key to your fund.");
  assert.deepEqual(attach.rows, [["Afterwards you go back to", "https://pb.example.com"]]);
  const unlink = core.reviewSummary({ kind: "detach_from_tenant", key_ref: K, tenant: T }, CB);
  assert.equal(unlink.what, "Unlink this key from your fund.");
  for (const s of [first, connect, attach, unlink]) {
    assert.doesNotMatch(JSON.stringify(s), /[0-9a-f]{8}/, "no id or hash outside Details");
  }
});

test("Review's summary: no return line without a valid address, and nothing tells the user to add a rule book", () => {
  for (const back of [null, "", "not a url"]) {
    const s = core.reviewSummary({ kind: "attach_to_tenant", key_ref: K, tenant: T }, back);
    assert.equal(s.rows.some(([l]) => l === "Afterwards you go back to"), false, String(back));
  }
  for (const kind of ["connect_key_new_tenant", "connect_key", "attach_to_tenant", "detach_from_tenant", "x"]) {
    const s = core.reviewSummary({ kind, exchange: "bybit", exchange_key_id: "K", tenant: T, rulebook_hash: RB, key_ref: K }, CB);
    assert.doesNotMatch(JSON.stringify(s), /add (a |your )?rule book|set up|create (a |your )?rule book/i);
  }
});

test("an id in the summary: its first 8 and last 4 characters, never the whole hash; anything else as it is", () => {
  assert.equal(core.shortId("0123456789abcdef".repeat(4)), "01234567…cdef");
  assert.equal(core.shortId("XYZ"), "XYZ");
  assert.equal(core.shortId(undefined), "undefined");
});

test("the connect form's rules and the passphrase field, by exchange", () => {
  assert.deepEqual(core.keyRules("bybit"), ["Read-Write", "Unified Trading only", "Everything else off"]);
  // OKX's own names; "Everything else off" covers its Withdraw, Transfer, Loan and Earn (the box takes only read_only + trade).
  assert.deepEqual(core.keyRules("okx"), ["Read and Trade only", "Everything else off"]);
  assert.deepEqual(core.keyRules("binance"), ["Trading only", "Withdrawals off", "Everything else off"]);
  assert.deepEqual(core.keyRules("constructor"), ["Trading only", "Withdrawals off", "Everything else off"]);
  const r = core.keyRules("bybit");
  r.push("x");
  assert.equal(core.keyRules("bybit").length, 3, "a caller can't change the rules");
  assert.deepEqual(["okx", "bybit", "binance", "deribit", "coinbase"].map(core.usesPassphrase), [true, false, false, false, false]);
});

test("the rule-book approval's summary: fund name, version, limits by name, approvals needed; no id or hash", () => {
  const ME = "e".repeat(64), OTHER = "f".repeat(64);
  const rb = {
    v: 1, version: 2, tenant: T, prev_hash: T, tenant_name: "Example Fund", keys_host: "keys.example.com",
    rulebook_kms_key_arn: null, accept_fast_lane: false,
    approvers: { identities: [ME, OTHER], threshold: 1 },
    defaults: { daily_turnover_usd: null, markets: null, max_leverage: "3", max_order_notional_usd: null, price_band_bps: null },
    // An account's entry is always a complete set (core.parseRuleBook checkAccount).
    accounts: { [K]: { daily_turnover_usd: null, markets: null, max_leverage: "2", max_order_notional_usd: null, price_band_bps: null } },
  };
  const rows = core.ruleBookSummary(rb);
  assert.deepEqual(rows.slice(0, 2), [["Fund", "Example Fund"], ["Version", "2"]]);
  // As people read it, never with the JSON quotes; v15: the defaults under their own "Defaults" heading, with
  // short labels (no "Default: " prefix).
  const d = rows.findIndex((r) => r[0] === "Defaults" && r[2] === "heading");
  assert.ok(d > 0, JSON.stringify(rows));
  const defaults = rows.slice(d + 1, d + 6);
  assert.ok(defaults.some(([l, v]) => l === "Highest leverage" && v === "3x"), JSON.stringify(rows));
  assert.ok(defaults.some(([l, v]) => l === "Daily turnover (USD)" && v === "No limit"));
  assert.ok(defaults.some(([l, v]) => l === "Markets" && v === "All markets"));
  assert.ok(!rows.some(([l]) => String(l).startsWith("Default: ")), JSON.stringify(rows));
  // The account's own limits, under a heading naming its key (no record: "Key" and the short id), as its complete set.
  const acct = "Key " + core.shortId(K);
  const h = rows.findIndex((r) => r[0] === acct + " · own limits");
  assert.deepEqual(rows[h], [acct + " · own limits", null, "heading"]);
  assert.deepEqual(rows.slice(h + 1, h + 6).find(([l]) => l === "Highest leverage"), ["Highest leverage", "2x", false]);
  assert.equal(rows.some(([l]) => l === "Accounts with their own limits"), false);
  assert.deepEqual(rows.at(-1), ["Approvals needed", "1 of 2"]);
  assert.doesNotMatch(JSON.stringify(rows), /[0-9a-f]{16}/, "no id or hash outside Details");
  assert.deepEqual(core.ruleBookSummary({ ...rb, tenant_name: "  " })[0], ["Fund", "Your fund"]);
});

test("a first key's Review names the fund when its rule book has a name, never an id", () => {
  const body = { kind: "connect_key_new_tenant", exchange: "bybit", exchange_key_id: "K1", rulebook_hash: RB };
  assert.deepEqual(core.reviewSummary(body, CB, "Example Fund").rows.slice(0, 3), [["Exchange", "Bybit"], ["API key", "K1"], ["Fund", "Example Fund"]]);
  assert.equal(core.reviewSummary(body, CB, null).rows.some(([l]) => l === "Fund"), false);
  assert.equal(core.reviewSummary(body, CB, "   ").rows.some(([l]) => l === "Fund"), false);
});

test("after a refusal: the form again for the key's own problems, a new statement when used up, else final", () => {
  const c = "connect_key_new_tenant";
  assert.equal(core.refusalAction({ reason: "exchange_rejected", code: "10003" }, c), "again", "a typo in the secret");
  assert.equal(core.refusalAction({ reason: "key_check_failed", detail: "the key can do more than trade" }, c), "again");
  assert.equal(core.refusalAction({ reason: "key_check_failed", detail: "the key is not IP-restricted" }, "connect_key"), "again");
  assert.equal(core.refusalAction({ reason: "key_check_failed", detail: "no_rule_book" }, c), "final", "the wrong link or fund");
  assert.equal(core.refusalAction({ reason: "key_check_failed", detail: "too many failed key checks today" }, c), "final");
  assert.equal(core.refusalAction({ reason: "not_allowed_for_identity" }, c), "final");
  assert.equal(core.refusalAction({ reason: "statement_expired" }, c), "remake");
  assert.equal(core.refusalAction({ reason: "nonce_reused" }, "detach_from_tenant"), "remake");
  assert.equal(core.refusalAction({ reason: "exchange_rejected" }, "detach_from_tenant"), "final", "only a connect goes back to the form");
  assert.equal(core.refusalAction(null, c), "final");
});

test("an unlink names its key only from the box's own record, and only when the box would take the unlink", () => {
  const ME = "1".repeat(64), OTHER = "2".repeat(64);
  const rec = { key_ref: K, owner: ME, tenant: T, exchange: "bybit", exchange_key_id: "AbC123", status: { state: "active" } };
  assert.deepEqual(core.unlinkKeyView({ record: rec }, K, ME, T), { rows: [["Exchange", "Bybit"], ["API key", "AbC123"]], note: "", sign: true });
  // The box refuses these, so the page doesn't offer Sign. v15: another owner and 404 read alike; "already gone" only
  // for this identity's own removed record.
  const NOT_MINE = "This key isn't in your list. Nothing changed. Go back to Caphub.";
  assert.deepEqual(core.unlinkKeyView({ record: { ...rec, owner: OTHER } }, K, ME, T), { rows: [], note: NOT_MINE, sign: false });
  assert.deepEqual(core.unlinkKeyView({ record: { ...rec, status: { state: "removed" } } }, K, ME, T), { rows: [], note: "This key is already removed.", sign: false });
  assert.deepEqual(core.unlinkKeyView({ status: 404 }, K, ME, T), { rows: [], note: NOT_MINE, sign: false });
  assert.deepEqual(core.unlinkKeyView({ record: { ...rec, tenant: "3".repeat(64) } }, K, ME, T), { rows: [], note: "This key isn't linked to this fund.", sign: false });
  // Another key's record, or no answer: no names, but unlinking stays possible (a safety action).
  for (const read of [{ record: { ...rec, key_ref: "4".repeat(64) } }, { status: 503 }, { status: 0 }, null]) {
    const v = core.unlinkKeyView(read, K, ME, T);
    assert.deepEqual([v.rows, v.sign], [[], true], JSON.stringify(read));
    assert.match(v.note, /can't be shown right now/);
  }
});

test("why a key was refused: one row per fixed box detail, the exchange's name from the statement, the IPs from the config", () => {
  const IP = ["203.0.113.7"];
  const kc = (detail) => ({ reason: "key_check_failed", detail });
  // Also what the box says for a read-only key, so the text holds for both; the words are the form's own bullets.
  assert.equal(core.keyRefusalText(kc("the key can do more than trade"), "bybit", IP), "This key has the wrong permissions. On Bybit set: Read-Write, Unified Trading only, everything else off.");
  assert.equal(core.keyRefusalText(kc("the key can do more than trade"), "okx", IP), "This key has the wrong permissions. On OKX set: Read and Trade only, everything else off.");
  assert.equal(core.keyRefusalText(kc("the key can do more than trade"), "binance", IP), "This key has the wrong permissions. On Binance set: Trading only, withdrawals off, everything else off.");
  assert.equal(core.keyRefusalText(kc("the key is not locked to the box's IPs only"), "bybit", IP), "This key isn't IP locked. On Bybit, allow only 203.0.113.7, then enter the key again.");
  assert.equal(core.keyRefusalText(kc("the key is not IP-restricted"), "okx", IP), "This key isn't IP locked. On OKX, allow only 203.0.113.7, then enter the key again.");
  assert.equal(core.keyRefusalText(kc("the key is not IP-restricted"), "bybit", ["203.0.113.1", "203.0.113.2"]), "This key isn't IP locked. On Bybit, allow only 203.0.113.1, 203.0.113.2, then enter the key again.");
  // No IP in the config: no address is ever made up.
  assert.equal(core.keyRefusalText(kc("the key is not IP-restricted"), "bybit", []), "This key isn't IP locked. Lock it on Bybit, then enter the key again.");
  assert.equal(core.keyRefusalText(kc("withdrawals are enabled"), "okx", IP), "This key allows withdrawals. Turn them off on OKX, then enter the key again.");
  assert.equal(core.keyRefusalText({ reason: "exchange_rejected", code: "10003" }, "bybit", IP), "Bybit didn't accept this key. Check the API key, the secret and the IP.");
  // An unknown detail, or a detail that only looks like one, never comes through: the general sentence (v14: the box
  // refused it, not the exchange).
  for (const d of ["the box's door IP list is misconfigured", "THE KEY CAN DO MORE THAN TRADE", "<b>x</b>", "toString", ""]) {
    assert.equal(core.keyRefusalText(kc(d), "bybit", IP), "This key can't be used as it is. Check its settings on Bybit and enter it again.", d);
  }
  assert.equal(core.keyRefusalText(kc("withdrawals are enabled"), "constructor", IP), "This key allows withdrawals. Turn them off on the exchange, then enter the key again.");
});

test("the account menu: PB's pages in PB's order on PB's origin, My events on the ledger's; nothing without an https root", () => {
  const P = "https://pb.example.com", L = "https://ledger.capcore.dev/epoch/";
  assert.deepEqual(core.pbMenu(P + "/", L), [
    ["portfolio", "Portfolio management", P + "/", false], ["governance", "Governance", P + "/governance", false],
    ["security", "Security", P + "/security", true], ["my-events", "My ledger", "https://ledger.capcore.dev/my/", false],
    ["settings", "Settings", P + "/settings", false], ["help", "Help", P + "/help", false], ["logout", "Logout", P + "/logout", false],
  ]);
  // Without a (plain https) ledger: no My events; everything else unchanged.
  for (const l of [null, "http://ledger.capcore.dev/", "https://ledger.capcore.dev:444/", "https://u@ledger.capcore.dev/", "javascript:x"]) {
    assert.deepEqual(core.pbMenu(P + "/", l).map((e) => e[0]), ["portfolio", "governance", "security", "settings", "help", "logout"], String(l));
  }
  for (const bad of [null, "", "http://pb.example.com/", "https://pb.example.com/x", "https://pb.example.com/?q=1", "javascript:x", 7]) {
    assert.deepEqual(core.pbMenu(bad, L), [], String(bad));
  }
});

test("the visit's account name: only a well-formed one, else none ('Menu')", () => {
  assert.equal(core.visitAccount({ account: "ann@example.com" }), "ann@example.com");
  for (const bad of [null, {}, { account: null }, { account: 7 }, { account: "no-at" }, { account: "a b@c.d" }, { account: "a@b@c" }, { account: "x".repeat(300) + "@y.z" }, { account: "\u202e@x.y" }]) {
    assert.equal(core.visitAccount(bad), null, JSON.stringify(bad).slice(0, 40));
  }
});

test("the status file's URL: the ledger's origin + /box/status.json, only from a plain https base", () => {
  assert.equal(core.statusUrl("https://ledger.capcore.dev/epoch/"), "https://ledger.capcore.dev/box/status.json");
  assert.equal(core.statusUrl("https://ledger.capcore.dev"), "https://ledger.capcore.dev/box/status.json");
  for (const bad of [null, 7, "", "http://ledger.capcore.dev/", "https://ledger.capcore.dev:444/", "https://u:p@ledger.capcore.dev/",
    "https://LEDGER.capcore.dev/", "https://localhost/", "https://203.0.113.4/", "https://ledger.capcore.dev\\@evil.example/", "x".repeat(3000)]) {
    assert.equal(core.statusUrl(bad), null, String(bad).slice(0, 40));
  }
  assert.equal(sb.ledgerEnvironment("https://ledger.capcore.dev/epoch/"), "dev");
  assert.equal(sb.ledgerEnvironment("https://ledger.example.com/"), null);
  for (const bad of ["http://ledger.capcore.dev/epoch/", "https://ledger.capcore.dev.evil.example/", "https://evil.example/ledger.capcore.dev", "https://ledger.capcore.dev:444/"]) {
    assert.equal(sb.ledgerEnvironment(bad), null, bad);
  }
  assert.equal(core.pageEnvironment("keys.capcore.dev"), "dev");
  assert.equal(core.pageEnvironment("keys.example.com"), null);
  assert.equal(core.pageEnvironment("toString"), null);
});

const NOW = Date.parse("2026-12-24T06:31:00Z");
const ck = (id, result, at = "2026-12-24T06:30:00Z", interval_s = 60) => ({ id, result, checked_at: at, interval_s });
const file = (over = {}) => ({
  v: 1, environment: "dev", box_version: "0.15.3", written_at: "2026-12-24T06:30:30Z",
  checks: [ck("hardware", "test_box"), ck("version", "ok"), ck("keys_page", "ok"), ck("box", "ok"), ck("release_rule", "ok"), ck("log", "ok"), ck("release_log", "ok")],
  fact: {}, ...over,
});
const view = (j, o = {}) => kp.boxStatusView(kp.parseBoxStatus(j), { environment: "dev", ledger: "dev", version: "0.15.3", now: NOW, ...o });
const marks = (v) => v.rows.map((r) => r[1]).join(" ");

test("the popup: green only for a fresh file of this environment and version, each row by its own check", () => {
  const v = view(file());
  assert.equal(marks(v), "grey green green green green");
  assert.deepEqual(v.rows[0], ["Test box, not AWS hardware", "grey", "–", "not counted"]);
  assert.deepEqual(v.rows[1], ["The box runs the published version", "green", "✓", "passed"]);
  assert.deepEqual(v.lines, [["grey", "Checked from outside the box, 06:30 UTC."]]);
  // A failed row: red, and the line above.
  const f = view(file({ checks: [ck("version", "failed"), ck("log", "ok")] }));
  assert.equal(marks(f), "grey red grey green grey");
  assert.deepEqual(f.lines[0], ["red", "A check failed."]);
  // A row older than 3 of its intervals, neutral, or never checked: grey.
  assert.equal(marks(view(file({ checks: [ck("version", "ok", "2026-12-24T06:27:59Z"), ck("log", "neutral"), ck("keys_page", "ok", null)] }))), "grey grey grey grey grey");
  assert.deepEqual(view(file({ checks: [] })).lines, [["grey", "Not checked yet."]]);
});

test("the popup: a failed watcher is a red line and its rows are not counted", () => {
  const b = view(file({ checks: [ck("box", "failed"), ck("version", "ok"), ck("log", "ok")] }));
  assert.equal(marks(b), "grey grey grey green grey");
  // v14: the watcher's line, then the one shared what-to-do line.
  const DONT = ["red", "Don't connect keys or approve limits here until it's green again."];
  assert.deepEqual(b.lines.slice(0, 2), [["red", "The last check of the box failed."], DONT]);
  const r = view(file({ checks: [ck("release_log", "failed"), ck("version", "ok"), ck("log", "ok")] }));
  assert.equal(marks(r), "grey green grey grey grey");
  assert.deepEqual(r.lines.slice(0, 2), [["red", "The last check of the release log failed."], DONT]);
  // Both watchers failed: both lines, the what-to-do line once.
  const both = view(file({ checks: [ck("box", "failed"), ck("release_log", "failed"), ck("version", "ok")] }));
  assert.deepEqual(both.lines.slice(0, 3), [["red", "The last check of the box failed."], ["red", "The last check of the release log failed."], DONT]);
  assert.equal(both.lines.filter((l) => l[1] === DONT[1]).length, 1);
});

test("the popup: all grey for another environment or ledger, another or unknown version, an old, future or dev-hardware file", () => {
  const grey = "grey grey grey grey grey";
  for (const [j, o, line] of [
    [file({ environment: "staging" }), {}, "These checks are for another environment."],
    [file(), { environment: null }, "These checks are for another environment."],
    [file(), { ledger: null }, "These checks are for another environment."],
    [file({ box_version: "0.15.0" }), {}, "The checks are for a different version of the box."],
    [file({ box_version: null }), {}, "The checks don't name a box version."],
    [file({ written_at: "2026-12-24T06:27:59Z" }), {}, "Last checked 24 Dec, 06:27 UTC."],
    [file({ written_at: "2026-12-24T06:33:00Z" }), {}, "Not checked right now. Wait for green before you connect a key."],
    [file({ checks: [ck("hardware", "ok"), ck("version", "ok")] }), {}, "Not checked right now. Wait for green before you connect a key."],
  ]) {
    const v = view(j, o);
    assert.equal(marks(v), grey, line);
    // On a dev page the hardware row is the test box even then; elsewhere it is the plain "not checked".
    assert.deepEqual(v.rows[0], o.environment === null ? ["The box runs on AWS Nitro hardware", "grey", "–", "not checked"] : ["Test box, not AWS hardware", "grey", "–", "not counted"], line);
    // An old file: when it was checked, and that the page looks again by itself (never "reload").
    const nf = /^Last checked/.test(line) ? [["grey", "No new result since then. This page looks again every minute."]] : [];
    assert.deepEqual(v.lines, [["grey", line], ...nf]);
  }
});

test("the popup's parser takes only the exact format: anything else is null (all grey)", () => {
  assert.notEqual(kp.parseBoxStatus(file()), null);
  const bads = [
    null, [], "x", file({ v: 2 }), file({ extra: 1 }), file({ environment: "prod" }), file({ box_version: "<b>" }), file({ box_version: "x".repeat(33) }),
    file({ written_at: "2026-12-24T06:30:30.5Z" }), file({ written_at: "2026-02-30T06:30:30Z" }), file({ written_at: "2026-12-24 06:30:30Z" }),
    file({ checks: {} }), file({ fact: null }), file({ checks: [ck("anchors", "ok")] }), file({ checks: [ck("version", "passed")] }),
    file({ checks: [ck("version", "test_box")] }), file({ checks: [ck("version", "ok"), ck("version", "ok")] }),
    file({ checks: [{ ...ck("version", "ok"), note: "x" }] }), file({ checks: [ck("version", "ok", "yesterday")] }),
    file({ checks: [ck("version", "ok", undefined, 0)] }), file({ checks: [ck("version", "ok", undefined, 1.5)] }),
    file({ checks: [ck("toString", "ok")] }), file({ checks: Array(8).fill(ck("version", "ok")) }),
  ];
  for (const b of bads) assert.equal(kp.parseBoxStatus(b), null, JSON.stringify(b).slice(0, 80));
  const { lines, rows } = kp.boxStatusView(null, { environment: "dev", ledger: "dev", version: "0.15.3", now: NOW });
  assert.deepEqual(lines, [["grey", "Not checked right now. Wait for green before you connect a key."]]);
  assert.ok(rows.every((r) => r[1] === "grey"));
  assert.deepEqual(rows[0], ["Test box, not AWS hardware", "grey", "–", "not counted"]);
  // Staging: a missing hardware result is "not checked", never the test box.
  const st = kp.boxStatusView(null, { environment: "staging", ledger: "staging", version: "0.15.3", now: NOW });
  assert.deepEqual(st.rows[0], ["The box runs on AWS Nitro hardware", "grey", "–", "not checked"]);
});

// ---- the Values tab (the status file's format, version 2)
const H64 = (c) => c.repeat(64), H96 = (c) => c.repeat(96);
const values = (over = {}) => ({
  release_seq: 88, release_pcr0: H96("a"), attested_pcr0: H96("a"), tls_spki_sha256: H64("b"), record_key_id: H64("c"),
  attestation_root_sha256: H64("d"), trust_root: H64("e"), log_head_seq: 104, log_head_hash: H64("f"), key_set_version: 1,
  box_seen_at: "2026-12-24T06:30:00Z", log_seen_at: "2026-12-24T06:30:10Z", cert_sha256: null, cert_not_after: null, cert_seen_at: null, ...over,
});
const file2 = (vo = {}, over = {}) => ({ ...file(over), v: 2, values: values(vo) });
const vview = (j, o = {}) => kp.boxValuesView(kp.parseBoxStatus(j), { environment: "dev", ledger: "dev", version: "0.15.3", now: NOW, ...o });
const row = (v, label) => v.rows.find((r) => r[0] === label);

test("with today's v1 file: the Checks work, the Values say in one sentence that there are none yet", () => {
  assert.equal(marks(view(file())), "grey green green green green");
  const v = vview(file());
  assert.deepEqual(v.notes, [["grey", "No values yet: the checks give none so far."]]);
  assert.deepEqual(v.rows, []);
});

test("v2 is read as v1 plus its values; v1 still reads, with no values", () => {
  assert.notEqual(kp.parseBoxStatus(file2()), null);
  assert.equal(kp.parseBoxStatus(file()).values, null);
  assert.equal(marks(view(file2())), "grey green green green green");
  for (const bad of [
    { ...file(), v: 2 }, { ...file(), values: values() }, file2({ extra: 1 }), file2({ release_pcr0: H96("A") }), file2({ tls_spki_sha256: H64("b") + "0" }),
    file2({ release_seq: -1 }), file2({ release_seq: 1.5 }), file2({ log_head_seq: "104" }), file2({ box_seen_at: "06:30" }),
    file2({ cert_sha256: "<b>x</b>" }), (() => { const j = file2(); delete j.values.trust_root; return j; })(),
  ]) assert.equal(kp.parseBoxStatus(bad), null, JSON.stringify(bad.values || bad).slice(0, 60));
});

test("the values: the certificate first, the version last; one 'measured' line on top; null is 'not known'", () => {
  const v = vview(file2());
  assert.deepEqual(v.rows.map((r) => r[0]), [
    "Certificate of this page (SHA-256)", "Certificate valid until", "Public key of this page (SHA-256)", "Code fingerprint (PCR0), published",
    "Code fingerprint (PCR0), running", "Release", "Release log, newest entry", "Release log, signing key set", "Release log, pinned root (SHA-256)",
    "Record key", "Attestation root (SHA-256)", "Version",
  ]);
  // The oldest of the times on top; no per-value line when they're within 10 minutes of each other.
  assert.deepEqual(v.notes, [["grey", "Measured from outside the box, 06:30 UTC."]]);
  assert.deepEqual(row(v, "Version"), ["Version", "0.15.3", null, null]);
  assert.deepEqual(row(v, "Release"), ["Release", "Entry 88 of the public release log", null, null]);
  assert.deepEqual(row(v, "Public key of this page (SHA-256)"), ["Public key of this page (SHA-256)", H64("b"), null, "Must match the one your browser shows."]);
  assert.deepEqual(row(v, "Release log, newest entry"), ["Release log, newest entry", "Entry 104, hash " + H64("f"), null, null]);
  assert.deepEqual(row(v, "Certificate of this page (SHA-256)"), ["Certificate of this page (SHA-256)", null, null, null]);
  // Published and running both stay, also when equal.
  assert.equal(row(v, "Code fingerprint (PCR0), published")[1], row(v, "Code fingerprint (PCR0), running")[1]);
  assert.equal(v.foot, "A page can't prove itself. Check these values with your own tool too.");
  // A value more than 10 minutes older than the newest gets its own line.
  const o = vview(file2({ box_seen_at: "2026-12-24T06:15:00Z" }));
  assert.deepEqual(o.notes[0], ["grey", "Measured from outside the box, 06:15 UTC."]);
  assert.equal(row(o, "Record key")[2], "Seen 24 Dec, 06:15 UTC");
  assert.equal(row(o, "Code fingerprint (PCR0), published")[2], null);
  // With the certificate measured: its value and how long it is valid.
  const c = vview(file2({ cert_sha256: H64("9"), cert_not_after: "2027-03-22T09:50:54Z", cert_seen_at: "2026-12-24T06:30:20Z" }));
  assert.deepEqual(row(c, "Certificate of this page (SHA-256)"), ["Certificate of this page (SHA-256)", H64("9"), null,
    "Must match the certificate your browser shows for this page."]);
  // Every other value stands alone: the certificate's and the public key's lines are the only ones (v14: the certificate's).
  assert.deepEqual(c.rows.filter((r) => r[3] !== null).map((r) => r[0]), ["Certificate of this page (SHA-256)", "Public key of this page (SHA-256)"]);
  assert.deepEqual(row(c, "Certificate valid until").slice(0, 2), ["Certificate valid until", "22 Mar 2027, 09:50 UTC"]);
  // A value whose watcher time is missing is never shown; a failed watcher's null is "not known".
  assert.equal(row(vview(file2({ box_seen_at: null })), "Record key")[1], null);
  assert.equal(row(vview(file2({ attested_pcr0: null })), "Code fingerprint (PCR0), running")[1], null);
});

test("the values: notes for an old file or another version; nothing for another environment, an error or v1", () => {
  assert.deepEqual(vview(file2({}, { box_version: "0.15.0" })).notes[0], ["grey", "The values are for a different version of the box."]);
  assert.deepEqual(vview(file2({}, { written_at: "2026-12-24T06:20:00Z" })).notes[0], ["grey", "Last checked 24 Dec, 06:20 UTC."]);
  assert.equal(row(vview(file2({}, { written_at: "2026-12-24T06:20:00Z" })), "Record key")[1], H64("c"));
  for (const [j, o, note] of [
    [file2({}, { environment: "staging" }), {}, "These values are for another environment."],
    [file2(), { ledger: null }, "These values are for another environment."],
    [null, {}, "The values can't be read right now. This page looks again every minute."],
    [file(), {}, "No values yet: the checks give none so far."],
  ]) {
    const v = j === null ? kp.boxValuesView(null, { environment: "dev", ledger: "dev", version: "0.15.3", now: NOW }) : vview(j, o);
    assert.deepEqual(v.notes, [["grey", note]]);
    assert.deepEqual(v.rows, [], note);
  }
});

test("an exchange address the box refuses before any call: its own words, and no 'again' with the same address", () => {
  const no = { reason: "key_check_failed", detail: "exchange_host_not_approved" };
  const wait = { reason: "key_check_failed", detail: "waiting_period" };
  assert.equal(core.plainRefusal(no), "This exchange address isn't supported. Go back to Caphub and pick another.");
  assert.equal(core.plainRefusal(wait), "This exchange address isn't open yet. Go back to Caphub and pick another.");
  for (const kind of ["connect_key", "connect_key_new_tenant"]) {
    assert.equal(core.refusalAction(no, kind), "final");
    assert.equal(core.refusalAction(wait, kind), "final");
    // A key the exchange checked and refused may still be entered again.
    assert.equal(core.refusalAction({ reason: "key_check_failed", detail: "the key can withdraw" }, kind), "again");
  }
  // The raw detail never shows.
  assert.ok(!core.plainRefusal(no).includes("exchange_host_not_approved"));
});

// A sample v2 status file for dev (made-up values, in the format the box's watchers write), byte for byte.
test("a v2 status file: read exactly; Checks and Values as the page shows them", async () => {
  const { readFileSync } = await import("node:fs");
  const { createHash } = await import("node:crypto");
  const raw = readFileSync(new URL("./box-status-sample.json", import.meta.url));
  assert.equal(createHash("sha256").update(raw).digest("hex"), "149a8a7a846eb2511ea045f65c633f4482f93cc89c6857b4f49060dc38a7f193");
  const s = kp.parseBoxStatus(JSON.parse(raw.toString("utf8")));
  assert.notEqual(s, null);
  const now = s.written + 20 * 1000;
  // As the box that file is about (0.15.0): the test box grey, four green; every value with a time.
  const o = { environment: "dev", ledger: "dev", version: "0.15.0", now };
  assert.equal(kp.boxStatusView(s, o).rows.map((r) => r[1]).join(" "), "grey green green green green");
  const v = kp.boxValuesView(s, o);
  assert.equal(v.notes.length, 1);
  assert.match(v.notes[0][1], /^Measured from outside the box, \d\d:\d\d UTC\.$/);
  assert.equal(v.rows.filter((r) => r[1] === null).length, 0);
  assert.equal(v.rows[0][1], "c0ffee00c0ffee01c0ffee02c0ffee03c0ffee04c0ffee05c0ffee06c0ffee07");
  assert.equal(v.rows[2][1], "5b1c0de05b1c0de15b1c0de25b1c0de35b1c0de45b1c0de55b1c0de65b1c0de7");
  // As the 0.15.3 page reading it: all grey, "a different version"; the values stay, with that note on top.
  const p = { ...o, version: "0.15.3" };
  assert.deepEqual(kp.boxStatusView(s, p).lines, [["grey", "The checks are for a different version of the box."]]);
  assert.deepEqual(kp.boxValuesView(s, p).notes[0], ["grey", "The values are for a different version of the box."]);
});

test("the limits screen: the price band with its percentage; a removed limit still shows (No limit / All markets)", () => {
  const rb = { tenant_name: "Example Fund", version: 2, approvers: { identities: ["a"], threshold: 1 }, accounts: {},
    rulebook_kms_key_arn: null, accept_fast_lane: false,
    defaults: { daily_turnover_usd: "500000", markets: null, max_leverage: "5", max_order_notional_usd: "50000", price_band_bps: 200 } };
  // v15: the defaults under the "Defaults" heading, short labels (no accounts here, so each label is the default's).
  const all = core.ruleBookSummary(rb);
  assert.ok(all.some((r) => r[0] === "Defaults" && r[1] === null && r[2] === "heading"), JSON.stringify(all));
  assert.ok(!all.some((r) => String(r[0]).startsWith("Default: ")), JSON.stringify(all));
  const rows = Object.fromEntries(all);
  assert.equal(rows["Price band"], "2% (200 basis points)");
  assert.equal(rows["Markets"], "All markets");
  assert.equal(rows["Highest leverage"], "5x");
  assert.equal(rows["Daily turnover (USD)"], "500,000");
  assert.equal(rows["Largest order (USD)"], "50,000");
  assert.equal(core.ruleBookSummary({ ...rb, defaults: { ...rb.defaults, daily_turnover_usd: "1234567.5" } }).find((r) => r[0] === "Daily turnover (USD)")[1], "1,234,567.5");
  assert.equal(core.ruleBookSummary({ ...rb, defaults: { ...rb.defaults, daily_turnover_usd: null } }).find((r) => r[0] === "Daily turnover (USD)")[1], "No limit");
  assert.equal(core.ruleBookSummary({ ...rb, defaults: { ...rb.defaults, price_band_bps: 5 } }).find((r) => r[0] === "Price band")[1], "0.05% (5 basis points)");
  assert.equal(core.ruleBookSummary({ ...rb, defaults: { ...rb.defaults, price_band_bps: null } }).find((r) => r[0] === "Price band")[1], "No limit");
  assert.equal(core.ruleBookSummary({ ...rb, defaults: { ...rb.defaults, markets: [] } }).find((r) => r[0] === "Markets")[1], "No market");
});

test("the dot: green only when every counted check passed and is fresh; red on any failure; else grey", () => {
  const dot = (j, o = {}) => kp.boxDot(view(j, o), o.environment === undefined ? "dev" : o.environment);
  // Dev: the test box row isn't counted, by its own words; the title says so.
  assert.deepEqual(dot(file()), { state: "green", label: "Checked from outside the box, 06:30 UTC. Test box, not AWS hardware." });
  // A failed check or watcher: red, with what to do under the row and the shared line.
  const f = view(file({ checks: [ck("version", "failed"), ck("log", "ok")] }));
  assert.deepEqual(kp.boxDot(f, "dev"), { state: "red", label: "A check failed, 06:30 UTC" });
  // v14: the row says what may be wrong; what not to do is the shared red line.
  assert.equal(f.rows[1][4], kp.FAILED_GUIDANCE.version);
  assert.match(f.rows[1][4], /^The box may be updating/);
  assert.deepEqual(f.lines[1], ["red", "Don't connect keys or approve limits here until it's green again."]);
  assert.equal(dot(file({ checks: [ck("box", "failed"), ck("version", "ok")] })).state, "red");
  // Never green: old, unreachable, a broken answer, another version, a row not checked.
  for (const v of [
    view(file({ written_at: "2026-12-24T06:20:00Z" })), kp.boxStatusView(null, { environment: "dev", ledger: "dev", version: "0.15.3", now: NOW }),
    kp.boxStatusView(kp.parseBoxStatus({ ...file(), v: 9 }), { environment: "dev", ledger: "dev", version: "0.15.3", now: NOW }),
    view(file({ box_version: "0.15.0" })), view(file({ checks: [ck("version", "ok"), ck("log", "neutral")] })),
    kp.boxStatusView(undefined, { environment: "dev", ledger: "dev", version: "0.15.3", now: NOW }),
  ]) {
    assert.deepEqual(kp.boxDot(v, "dev"), { state: "grey", label: "Not checked" }, JSON.stringify(v.lines));
  }
  // A staging (or production) page whose file says test_box is never green; there the row counts.
  const st = kp.boxStatusView(kp.parseBoxStatus(file({ environment: "staging" })), { environment: "staging", ledger: "staging", version: "0.15.3", now: NOW });
  assert.equal(st.rows[0][0], "Test box, not AWS hardware");
  assert.notEqual(kp.boxDot(st, "staging").state, "green");
  // The name never claims more than what it is.
  for (const d of [dot(file()), kp.boxDot(f, "dev")]) assert.ok(!/secure|verified|safe|all passed/i.test(d.label), d.label);
});

test("every time the page shows is UTC with a 24-hour clock and milliseconds, never the browser's zone", () => {
  assert.equal(core.utcTime(Date.parse("2026-12-24T14:10:40.049Z")), "2026-12-24 14:10:40.049 UTC");
  assert.equal(core.utcTime(Date.parse("2026-12-24T00:00:00Z")), "2026-12-24 00:00:00.000 UTC");
  for (const bad of [NaN, Infinity, undefined, null, "x"]) assert.equal(core.utcTime(bad), "", String(bad));
  assert.ok(!/GMT|\(|[+-]\d\d:?\d\d/.test(core.utcTime(Date.now())));
});
