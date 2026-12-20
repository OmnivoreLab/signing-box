// keys-ui core.js against pb-formats' vectors (FORMATS 1, 5, 13.3, 20.1, 52.7, 65.1).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as core from "../../assets/core.js";

const json = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url), "utf8"));
const statementVector = json("../../../pb-formats/vectors/statement.connect_key.json");
const recoveryVector = json("../../../../tests/spec/vectors/recovery_code.json");

test("formats_1_canonical_json_matches_the_statement_vector_byte_for_byte", async () => {
  assert.equal(core.canonical(statementVector.object), statementVector.canonical);
  // Member order in the input never matters.
  const shuffled = Object.fromEntries(Object.entries(statementVector.object).reverse());
  assert.equal(core.canonical(shuffled), statementVector.canonical);
  assert.equal(core.hex(await core.statementChallenge(statementVector.object)), statementVector.sha256);
});

test("formats_1_canonical_json_refuses_floats_unsafe_integers_and_undefined", () => {
  for (const bad of [1.5, 2 ** 53, -(2 ** 53), NaN, Infinity, { a: undefined }, [() => 1]]) {
    assert.throws(() => core.canonical(bad), String(bad));
  }
  assert.equal(core.canonical({ b: [1, "é\n\"", null, true], a: {} }), '{"a":{},"b":[1,"é\\n\\"",null,true]}');
  // UTF-16 code unit order, as serde_json / JCS sort keys.
  assert.equal(core.canonical({ "\u{1F600}": 1, "￿": 2 }), '{"\u{1F600}":1,"￿":2}');
});

test("formats_1_base64url_has_no_padding_and_refuses_other_alphabets", () => {
  const bytes = Uint8Array.from([0xfb, 0xff, 0xbf, 0x00]);
  assert.equal(core.b64u(bytes), "-_-_AA");
  assert.deepEqual(core.fromB64u("-_-_AA"), bytes);
  assert.throws(() => core.fromB64u("+/+/AA"));
  assert.throws(() => core.fromB64u("AA=="));
});

test("formats_13_3_recovery_code_normalises_and_hashes_like_the_vector", async () => {
  assert.equal(core.normalizeRecoveryCode(recoveryVector.equivalent_inputs[0]), recoveryVector.normalised);
  for (const s of recoveryVector.equivalent_inputs) {
    assert.equal(await core.recoveryCodeHash(s), recoveryVector.normalised_sha256, JSON.stringify(s));
  }
  for (const s of recoveryVector.different_inputs) {
    assert.notEqual(await core.recoveryCodeHash(s), recoveryVector.normalised_sha256, JSON.stringify(s));
  }
});

test("formats_13_3_a_new_recovery_code_is_26_crockford_symbols_from_128_bits", () => {
  const zero = core.recoveryCode(new Uint8Array(16));
  assert.equal(zero, "00000-00000-00000-00000-00000-0");
  const ones = core.recoveryCode(new Uint8Array(16).fill(0xff));
  assert.equal(core.normalizeRecoveryCode(ones), "7" + "z".repeat(25)); // 128 bits: top symbol < 8
  const r = core.recoveryCode(crypto.getRandomValues(new Uint8Array(16)));
  assert.match(core.normalizeRecoveryCode(r), /^[0-7][0-9abcdefghjkmnpqrstvwxyz]{25}$/);
  assert.throws(() => core.recoveryCode(new Uint8Array(15)));
});

test("formats_20_1_possession_challenge_is_over_the_registration_with_possession_null", async () => {
  const reg = { v: 1, keys_host: "keys.caphub.app", challenge: "AA", possession: { x: 1 }, recovers: null };
  const expect = await core.sha256Text(core.canonical({ ...reg, possession: null }));
  assert.deepEqual(await core.possessionChallenge(reg), expect);
  assert.deepEqual(reg.possession, { x: 1 }, "the input is not changed");
});

test("formats_65_1_connect_key_body_has_no_label_and_checks_its_fields", () => {
  const body = core.connectKeyBody({
    exchange: "bybit", intake: "pasted", keySpec: "hmac_sha256", exchangeKeyId: "XKEY-1", tenant: "aa".repeat(32), exchangeHost: "api.bybit.com",
  });
  assert.deepEqual(body, {
    kind: "connect_key", exchange: "bybit", intake: "pasted", key_spec: "hmac_sha256",
    exchange_key_id: "XKEY-1", label: null, tenant: "aa".repeat(32), exchange_host: "api.bybit.com",
  });
  // The same shape as the vector's body (field set), minus the label's value, plus the fund and the host.
  assert.deepEqual(Object.keys(body).sort(), [...Object.keys(statementVector.object.body), "exchange_host", "tenant"].sort());
  for (const bad of [
    { exchange: "kraken" }, { intake: "byo" }, { keySpec: "rsa1024" },
    { exchangeKeyId: "" }, { exchangeKeyId: "has space" }, { exchangeKeyId: "x".repeat(129) },
  ]) {
    const args = { exchange: "okx", intake: "pasted", keySpec: "hmac_sha256", exchangeKeyId: "K", tenant: "aa".repeat(32), exchangeHost: "www.okx.com", ...bad };
    assert.throws(() => core.connectKeyBody(args), JSON.stringify(bad));
  }
});

test("formats_5_a_statement_carries_a_16_byte_nonce_and_this_keys_host", () => {
  const st = core.statement("ab".repeat(32), "keys.caphub.app", { kind: "remove_key", key_ref: "cd".repeat(32) },
    1796600000000, new Uint8Array(16).fill(7));
  assert.equal(st.nonce, statementVector.object.nonce);
  assert.equal(core.fromB64u(st.nonce).length, 16);
  assert.deepEqual(Object.keys(st).sort(), Object.keys(statementVector.object).sort());
});

test("formats_5_a_handed_statement_is_signed_only_for_this_host_and_identity", () => {
  const st = structuredClone(statementVector.object);
  st.body = { kind: "remove_key", key_ref: "cd".repeat(32) };
  const id = st.identity;
  assert.equal(core.checkHandedStatement(st, st.keys_host, id), st);
  const variants = [
    [st, "keys.other.app", id],
    [st, st.keys_host, "00".repeat(32)],
    [{ ...st, extra: 1 }, st.keys_host, id],
    [{ ...st, v: 2 }, st.keys_host, id],
    [{ ...st, issued_at: 1.5 }, st.keys_host, id],
    [{ ...st, body: { ...st.body, label: "Main" } }, st.keys_host, id],
    [{ ...st, body: { kind: "add_passkey" } }, st.keys_host, id],
    [{ ...st, body: { kind: "rule_book_version" } }, st.keys_host, id],
  ];
  for (const [s, host, who] of variants) assert.throws(() => core.checkHandedStatement(s, host, who));
});

test("formats_5_the_review_shows_every_field_exactly_as_signed", () => {
  const lines = core.reviewLines(statementVector.object);
  assert.deepEqual(lines.map(([k]) => k), [
    "body.exchange", "body.exchange_key_id", "body.intake", "body.key_spec", "body.kind", "body.label",
    "identity", "issued_at", "keys_host", "nonce", "v",
  ]);
  assert.deepEqual(lines[1], ["body.exchange_key_id", '"XBAPIKEY-EXAMPLE"']);
  assert.deepEqual(lines[7], ["issued_at", "1796600000000"]);
});

test("formats_52_7_ip_lock_texts", () => {
  assert.equal(core.ipLockText({ ip_restricted: null, ip_locked_to: [] }), "not verifiable on this exchange");
  assert.equal(core.ipLockText({ ip_restricted: true, ip_locked_to: [] }), "IP-restricted (list not reported)");
  assert.equal(core.ipLockText({ ip_restricted: true, ip_locked_to: ["203.0.113.7"] }), "locked to 203.0.113.7");
  assert.match(core.ipLockText({ ip_restricted: false, ip_locked_to: ["203.0.113.7"] }), /refused/);
});

test("formats_4_3_only_the_allowed_cose_algorithms_are_offered", () => {
  assert.deepEqual(core.PUB_KEY_CRED_PARAMS.map((p) => p.alg), [-7, -8, -257]);
});

test("formats_5_a_link_may_hand_only_key_statements_in_printable_ascii", () => {
  const st = structuredClone(statementVector.object);
  st.body.label = null;
  const id = st.identity;
  const ok = (s) => core.checkHandedStatement(s, st.keys_host, id);
  for (const kind of ["remove_key", "attach_to_tenant", "replace_key"]) ok({ ...st, body: { kind } });
  for (const kind of ["add_passkey", "remove_passkey", "rule_book_version", "anything_new"]) {
    assert.throws(() => ok({ ...st, body: { kind } }), kind);
  }
  // Invisible, bidi or look-alike characters anywhere, values or keys: refused.
  for (const s of ["XKEY‮1", "XKEY​1", "XKЕY", "tab\there", "nbsp "]) {
    assert.throws(() => ok({ ...st, body: { ...st.body, exchange_key_id: s } }), JSON.stringify(s));
  }
  assert.throws(() => ok({ ...st, body: { ...st.body, ["éxtra"]: 1 } }));
  assert.equal(core.printableOnly({ a: ["x y", 1, null] }), true);
});

// ---------------------------------------------------------------- PB account link handoff (FORMATS 71.40, 71.41)

const CB = "https://pb.example.org/box-link/callback";
const STATE = "A".repeat(42) + "_";
const T = "ab".repeat(32);
const K = "cd".repeat(32);
// The box config's list (FORMATS 71.41: the only source).
const DEV = core.configCallbacks(["https://pb-temp.example.org/box-link/callback", CB]);
const hashOf = (o) => "#link?" + new URLSearchParams(o).toString();

// FORMATS 71.41 negatives (permanent): exact string equality against the box's list; lookalikes and an empty list
// are refused before anything happens (no navigation, nothing stored).
test("formats_71_41_return_to_only_exactly_on_the_box_list", () => {
  assert.deepEqual(DEV, ["https://pb-temp.example.org/box-link/callback", CB]);
  const link = (r) => hashOf({ op: "identity", state: STATE, return_to: r });
  assert.equal(core.parseLink(link(CB), DEV).returnTo, CB);
  for (const r of [
    "https://pb.example.org.evil.tld/box-link/callback", // suffix
    "https://user@pb.example.org/box-link/callback", // userinfo
    "https://pb.example.org@evil.tld/box-link/callback",
    "https://pb.example.org:8443/box-link/callback", // another port
    "https://pb.example.org./box-link/callback", // trailing dot
    "https://PB.example.org/box-link/callback", // mixed case
    "https://pb.example.org/box-link/callback/x", // an added path
    "https://pb.example.org/box-link/callback?x=1",
    "http://pb.example.org/box-link/callback", // http
    "https://evil.example/box-link/callback", // foreign
  ]) {
    assert.throws(() => core.parseLink(link(r), DEV), /doesn't return to that address|bad|link/, r);
  }
  // An empty list (no config, or one the page refuses) refuses every link.
  assert.throws(() => core.parseLink(link(CB), []), /doesn't return to that address/);
});

test("formats_71_41_a_config_list_is_taken_whole_or_not_at_all", () => {
  const good = ["https://pb.example/box-link/callback"];
  assert.deepEqual(core.configCallbacks(good), good);
  for (const bad of [
    undefined,
    null,
    "https://pb.example/box-link/callback",
    [...good, "http://localhost:5173/box-link/callback"],
    [...good, "https://x/cb?q=1"],
    [...good, "https://pb.example./box-link/callback"],
    [...good, "https://PB.example/box-link/callback"],
    [...good, 7],
    Array(17).fill(good[0]),
  ]) {
    assert.deepEqual(core.configCallbacks(bad), [], JSON.stringify(bad));
  }
  assert.equal(core.LINK_CALLBACKS, undefined);
  assert.equal(core.linkCallbacks, undefined);
});

test("formats_71_40_link_parses_exactly", () => {
  assert.equal(core.parseLink("#sign=abc", DEV), null);
  assert.equal(core.parseLink("", DEV), null);
  assert.deepEqual(core.parseLink(hashOf({ state: STATE, return_to: CB, tenant: T }), DEV), {
    op: "link", state: STATE, returnTo: CB, tenant: T, keyRef: null,
  });
  assert.deepEqual(core.parseLink(hashOf({ op: "unlink", state: STATE, return_to: CB, tenant: T, key_ref: K }), DEV), {
    op: "unlink", state: STATE, returnTo: CB, tenant: T, keyRef: K,
  });
  const CH = "Q".repeat(42) + "w";
  assert.deepEqual(core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB, challenge: CH }), DEV), {
    op: "identity", state: STATE, returnTo: CB, tenant: null, keyRef: null, challenge: CH, linkChallenge: null, newUser: true,
  });
});

test("formats_71_40_link_refuses_anything_else", () => {
  const ok = { state: STATE, return_to: CB, tenant: T };
  const bad = [
    { ...ok, state: STATE.slice(1) },
    { ...ok, state: STATE.slice(1) + "=" },
    { ...ok, state: STATE.slice(1) + "+" },
    { ...ok, return_to: CB + "?x=1" },
    { ...ok, return_to: CB + "#x" },
    { ...ok, return_to: CB + "/" },
    { ...ok, return_to: "https://user:@pb.example.org/box-link/callback" },
    { ...ok, return_to: "https://evil.example/box-link/callback" },
    { ...ok, return_to: "http://pb.example.org/box-link/callback" },
    { ...ok, return_to: "HTTPS://PB.example.org/box-link/callback" },
    { ...ok, tenant: T.toUpperCase() },
    { ...ok, tenant: T.slice(2) },
    { ...ok, key_ref: "xyz" },
    { ...ok, op: "remove" },
    { ...ok, op: "unlink" }, // unlink names its key
    { ...ok, extra: "1" },
    { op: "identity", state: STATE, return_to: CB, tenant: T },
    { state: STATE, return_to: CB },
  ];
  for (const b of bad) assert.throws(() => core.parseLink(hashOf(b), DEV), JSON.stringify(b));
  // Repeated parameters (the second could win elsewhere).
  assert.throws(() => core.parseLink(hashOf(ok) + "&return_to=" + encodeURIComponent(CB), DEV));
  // No list from the box: no link at all.
  assert.throws(() => core.parseLink(hashOf(ok), []));
});

test("formats_71_40_link_return_urls", () => {
  const link = core.parseLink(hashOf({ state: STATE, return_to: CB, tenant: T }), DEV);
  const attach = core.linkBody(link, K);
  assert.deepEqual(attach, { kind: "attach_to_tenant", key_ref: K, tenant: T });
  assert.equal(core.linkReturn(link, { done: attach }), `${CB}?state=${STATE}&box_tenant=${T}&key_ref=${K}`);
  assert.equal(core.linkReturn(link, { error: "cancelled" }), `${CB}?state=${STATE}&error=cancelled`);
  assert.equal(core.linkReturn(link, { error: "failed" }), `${CB}?state=${STATE}&error=failed`);
  assert.throws(() => core.linkReturn(link, { error: "other" }));
  // Only this link's change goes back: its tenant and operation.
  assert.throws(() => core.linkReturn(link, { done: { ...attach, tenant: "ef".repeat(32) } }));
  assert.throws(() => core.linkReturn(link, { done: { ...attach, kind: "detach_from_tenant" } }));

  const unlink = core.parseLink(hashOf({ op: "unlink", state: STATE, return_to: CB, tenant: T, key_ref: K }), DEV);
  const detach = core.linkBody(unlink, K);
  assert.equal(detach.kind, "detach_from_tenant");
  assert.equal(core.linkReturn(unlink, { done: detach }), `${CB}?state=${STATE}&op=unlink&box_tenant=${T}&key_ref=${K}`);
  assert.throws(() => core.linkReturn(unlink, { done: { ...detach, key_ref: "ef".repeat(32) } }));

  const ident = core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB, challenge: "Q".repeat(42) + "w" }), DEV);
  const CODE = "C".repeat(42) + "A";
  assert.equal(core.linkReturn(ident, { done: { identity: T, completion: CODE } }), `${CB}?state=${STATE}&op=identity&identity=${T}&completion=${CODE}`);
  // FORMATS 71.48: never without the box's completion code.
  assert.throws(() => core.linkReturn(ident, { done: { identity: T } }));
  assert.throws(() => core.linkReturn(ident, { done: { identity: T, completion: CODE + "A" } }));
  assert.throws(() => core.linkReturn(ident, { done: { identity: "nope", completion: CODE } }));
});

test("formats_71_40_a_link_naming_a_key_returns_only_that_key", () => {
  const named = core.parseLink(hashOf({ state: STATE, return_to: CB, tenant: T, key_ref: K }), DEV);
  assert.equal(core.linkReturn(named, { done: core.linkBody(named, K) }), `${CB}?state=${STATE}&box_tenant=${T}&key_ref=${K}`);
  // An attach of any other key (e.g. one connected after Cancel) never goes back as this link's result.
  assert.throws(() => core.linkReturn(named, { done: core.linkBody(named, "ef".repeat(32)) }), /not this link's key/);
});

test("formats_71_44_identity_link_carries_the_pb_registration_challenge", () => {
  const CH = "Q".repeat(42) + "w";
  assert.equal(core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB, challenge: CH }), DEV).challenge, CH);
  for (const bad of [CH.slice(1), CH + "A", CH.slice(1) + "=", CH.slice(1) + "/"]) {
    assert.throws(() => core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB, challenge: bad }), DEV), bad);
  }
  // Only identity links carry one.
  assert.throws(() => core.parseLink(hashOf({ state: STATE, return_to: CB, tenant: T, challenge: CH }), DEV));
});

test("formats_71_45_identity_link_carries_a_link_challenge_too", () => {
  const CH = "Q".repeat(42) + "w";
  const LC = "R".repeat(42) + "g";
  // An account PB knows (PB's list of its passkeys) is only asked for its key: never a registration challenge.
  const PK = Buffer.from(JSON.stringify([{ credential_id: "Y3JlZGVudGlhbC1pZC1vbmU", cose_public_key: "p".repeat(100) }])).toString("base64url");
  const l = core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB, link_challenge: LC, passkeys: PK }), DEV);
  assert.deepEqual([l.challenge, l.linkChallenge, l.newUser], [null, LC, false]);
  for (const bad of [{ challenge: CH, link_challenge: LC }, { challenge: CH }, {}]) {
    assert.throws(() => core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB, passkeys: PK, ...bad }), DEV), /only asks for its key/);
  }
  assert.throws(() => core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB, link_challenge: LC + "A", passkeys: PK }), DEV));
  assert.throws(() => core.parseLink(hashOf({ op: "unlink", state: STATE, return_to: CB, tenant: T, key_ref: K, link_challenge: LC }), DEV));
});

// FORMATS 71.44: "A new person gets no link challenge." A new person is an identity link without PB's passkey list: it
// only creates, so it must carry the registration challenge and is refused with a link challenge.
test("formats_71_44_a_new_person_gets_no_link_challenge_and_only_creates", () => {
  const CH = "Q".repeat(42) + "w";
  const LC = "R".repeat(42) + "g";
  const l = core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB, challenge: CH }), DEV);
  assert.deepEqual([l.newUser, l.challenge, l.linkChallenge], [true, CH, null]);
  assert.throws(
    () => core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB, challenge: CH, link_challenge: LC }), DEV),
    /a link for a new person never carries a link challenge/,
  );
  assert.throws(
    () => core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB, link_challenge: LC }), DEV),
    /never carries a link challenge/,
  );
  // PB's first hop (FORMATS 71.43): no challenge yet; still a new person.
  const first = core.parseLink(hashOf({ op: "identity", state: STATE, return_to: CB }), DEV);
  assert.deepEqual([first.newUser, first.challenge, first.linkChallenge], [true, null, null]);
});

test("app.js: a new person goes straight to creating; the passkey picker is only behind \"Use your trading key\"", () => {
  const app = readFileSync(new URL("../../assets/app.js", import.meta.url), "utf8");
  assert.ok(app.includes('  if (link && link.op === "identity" && link.newUser) {\n    if (!link.challenge) {'));
  assert.ok(app.includes('      newCode();\n      show("register-step");\n      return;\n    }'));
  // The new-person branch returns before the choose screen; the only discoverable get is in usePasskey (its click).
  assert.ok(app.indexOf("link.newUser") < app.indexOf('show("choose");'));
  assert.equal(app.match(/core\.discoverableGet\(/g).length, 1);
  assert.ok(/function usePasskey\(\) \{[\s\S]*?core\.discoverableGet\(/.test(app));
  // A new person's only get() is the registration's possession proof of the passkey just created (FORMATS 20.1).
  // get() itself: the possession proof, the key in use, and promptGet (statements and rule books, prepared before the click).
  assert.equal(app.match(/navigator\.credentials\.get\(/g).length, 3);
  assert.equal(app.match(/promptGet\(/g).length, 3); // its definition and the two signing clicks
});

test("formats_71_52_recovery_link_names_the_identity_and_its_challenge", () => {
  const CH = "Q".repeat(42) + "w";
  const CODE = "C".repeat(42) + "A";
  const r = core.parseLink(hashOf({ op: "recover", state: STATE, return_to: CB, identity: T, challenge: CH }), DEV);
  assert.deepEqual([r.op, r.identity, r.challenge], ["recover", T, CH]);
  // OUT: only for that identity, always with the completion code.
  assert.equal(
    core.linkReturn(r, { done: { identity: T, completion: CODE } }),
    `${CB}?state=${STATE}&op=recover&identity=${T}&completion=${CODE}`,
  );
  assert.throws(() => core.linkReturn(r, { done: { identity: K, completion: CODE } }), /not the identity PB asked/);
  assert.throws(() => core.linkReturn(r, { done: { identity: T } }));
  for (const bad of [
    { op: "recover", state: STATE, return_to: CB, challenge: CH },
    { op: "recover", state: STATE, return_to: CB, identity: T },
    { op: "recover", state: STATE, return_to: CB, identity: T, challenge: CH, tenant: T },
    { op: "recover", state: STATE, return_to: CB, identity: T, challenge: CH, link_challenge: CH },
    { op: "recover", state: STATE, return_to: CB, identity: T.toUpperCase(), challenge: CH },
    { op: "identity", state: STATE, return_to: CB, identity: T },
  ]) {
    assert.throws(() => core.parseLink(hashOf(bad), DEV), JSON.stringify(bad));
  }
});

// ---------------------------------------------------------------- rule-book approval (FORMATS 6, 35.4)

const ME = "11".repeat(32);
const KH = "keys.example.org";
function ruleBook(over = {}) {
  const account = {
    markets: null,
    max_order_notional_usd: "1000",
    max_leverage: "3",
    daily_turnover_usd: "50000.5",
    price_band_bps: 150,
  };
  return {
    v: 1,
    tenant: null,
    version: 1,
    prev_hash: null,
    tenant_name: "Acme Capital",
    keys_host: KH,
    rulebook_kms_key_arn: null,
    approvers: { threshold: 1, identities: [ME] },
    accept_fast_lane: false,
    defaults: account,
    accounts: { ["cd".repeat(32)]: { ...account, markets: ["BTC-USDT"] } },
    issued_at: 1_796_600_000_000,
    ...over,
  };
}
const enc = (rb) => core.b64u(new TextEncoder().encode(core.canonical(rb)));

test("formats_6_a_handed_rule_book_is_shown_and_approved_exactly", async () => {
  const p = core.parseRuleBook(enc(ruleBook()), KH, ME);
  const body = await core.ruleBookBody(p);
  assert.deepEqual(Object.keys(body).sort(), ["kind", "rulebook_hash", "tenant", "version"]);
  assert.equal(body.kind, "rule_book_version");
  assert.equal(body.tenant, null);
  assert.equal(body.version, 1);
  // The hash is over the exact bytes PB sent (its canonical JSON).
  assert.equal(body.rulebook_hash, core.hex(await core.sha256(new TextEncoder().encode(core.canonical(ruleBook())))));
  const lines = new Map(core.ruleBookLines(p.rulebook));
  assert.equal(lines.get("defaults.markets"), "every market");
  const none = core.parseRuleBook(enc(ruleBook({ defaults: { ...ruleBook().defaults, markets: [] } })), KH, ME);
  assert.equal(new Map(core.ruleBookLines(none.rulebook)).get("defaults.markets"), "no market");
  assert.equal(lines.get(`accounts.${"cd".repeat(32)}.markets`), '["BTC-USDT"]');
  assert.equal(lines.get("tenant_name"), '"Acme Capital"');
  // A later version names its tenant and predecessor.
  const v2 = ruleBook({ version: 2, tenant: "aa".repeat(32), prev_hash: "bb".repeat(32) });
  assert.equal((await core.ruleBookBody(core.parseRuleBook(enc(v2), KH, ME))).tenant, "aa".repeat(32));
});

test("formats_6_a_rule_book_the_page_cant_show_faithfully_is_refused", () => {
  const ok = ruleBook();
  // Not canonical (member order), so the signed hash would not be over what is shown.
  const shuffled = core.b64u(new TextEncoder().encode(JSON.stringify(Object.fromEntries(Object.entries(ok).reverse()))));
  assert.throws(() => core.parseRuleBook(shuffled, KH, ME), /canonical/);
  const bad = [
    [ruleBook({ keys_host: "evil.example" }), /another keys host/],
    [ruleBook({ approvers: { threshold: 1, identities: ["22".repeat(32)] } }), /only approver/],
    // Another approver beside this passkey could approve later versions alone.
    [ruleBook({ approvers: { threshold: 1, identities: [ME, "22".repeat(32)] } }), /only approver/],
    [ruleBook({ approvers: { threshold: 1, identities: [ME, ME] } }), /only approver/],
    [ruleBook({ rulebook_kms_key_arn: { x: 1 } }), /KMS key ARN/],
    [ruleBook({ rulebook_kms_key_arn: "alias/x" }), /KMS key ARN/],
    [ruleBook({ accounts: [] }), /bad accounts/],
    [ruleBook({ issued_at: -1 }), /issued_at/],
    [ruleBook({ defaults: { ...ruleBook().defaults, max_leverage: "1".repeat(31) } }), /decimal/],
    [ruleBook({ tenant_name: "Acme  Capital" }), /tenant name/],
    [ruleBook({ tenant_name: " Acme" }), /tenant name/],
    [ruleBook({ defaults: { ...ruleBook().defaults, markets: ["BTC", "BTC"] } }), /markets/],
    [ruleBook({ approvers: { threshold: 2, identities: [ME] } }), /exactly one approval/],
    [ruleBook({ version: 2 }), /null exactly for version 1/],
    [ruleBook({ tenant: "aa".repeat(32) }), /null exactly for version 1/],
    [ruleBook({ extra: 1 }), /not a rule book/],
    [ruleBook({ defaults: { ...ruleBook().defaults, max_leverage: "3x" } }), /decimal/],
    [ruleBook({ accounts: { NOTHEX: ruleBook().defaults } }), /key ref/],
    [ruleBook({ tenant_name: "Acme‮" }), /faithfully/],
  ];
  for (const [rb, why] of bad) assert.throws(() => core.parseRuleBook(enc(rb), KH, ME), why, JSON.stringify(rb).slice(0, 80));
});

test("formats_6_the_signed_hash_is_over_the_checked_text_even_with_a_bom", async () => {
  const text = core.canonical(ruleBook());
  const withBom = core.b64u(new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(text)]));
  const p = core.parseRuleBook(withBom, KH, ME);
  assert.equal((await core.ruleBookBody(p)).rulebook_hash, core.hex(await core.sha256(new TextEncoder().encode(text))));
  // A mode C rule-book key ARN is accepted.
  const arn = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
  assert.equal(core.parseRuleBook(enc(ruleBook({ rulebook_kms_key_arn: arn })), KH, ME).rulebook.rulebook_kms_key_arn, arn);
});

test("formats_52_key_type_choices_follow_the_exchange_with_the_right_default", () => {
  // Pasted is offered first everywhere, and its default is the exchange's own secret type.
  const want = { bybit: "hmac_sha256", okx: "hmac_sha256", binance: "hmac_sha256", deribit: "hmac_sha256", coinbase: "ecdsa_p256" };
  for (const ex of core.EXCHANGES) {
    assert.equal(core.intakeOptions(ex)[0], "pasted", ex);
    assert.equal(core.keySpecOptions(ex, "pasted")[0], want[ex], ex);
  }
  // Bring-your-own only where the exchange registers a public key, with its types.
  assert.deepEqual(core.intakeOptions("okx"), ["pasted"]);
  assert.deepEqual(core.keySpecOptions("binance", "bring_your_own"), ["ed25519", "rsa2048"]);
  assert.deepEqual(core.keySpecOptions("bybit", "bring_your_own"), ["rsa2048"]);
  assert.deepEqual(core.keySpecOptions("nope", "pasted"), []);
  // Every offered type is one the statement format knows.
  for (const ex of core.EXCHANGES) for (const i of core.INTAKES) for (const s of core.keySpecOptions(ex, i)) assert.ok(core.KEY_SPECS.includes(s));
});

// ---------------------------------------------------------------- the tenant's first key (FORMATS 71.121)

const v1Vector = json("../../../pb-formats/vectors/rulebook.v1_no_limits.json");
const newTenantVector = json("../../../pb-formats/vectors/statement.connect_key_new_tenant_exchange_host.json");
const VKH = v1Vector.object.keys_host;
const VME = v1Vector.object.approvers.identities[0];
const genesisLink = (rb, tenant) =>
  core.parseLink(hashOf({ state: STATE, return_to: CB, tenant, rulebook: core.b64u(new TextEncoder().encode(rb)) }), DEV);

test("formats_71_121_v1_no_limits_and_connect_key_new_tenant_match_the_vectors_byte_for_byte", async () => {
  assert.equal(core.canonical(v1Vector.object), v1Vector.canonical);
  assert.equal(core.hex(await core.sha256Text(v1Vector.canonical)), v1Vector.sha256);
  // The page's own path: the handed v1 is parsed, checked and hashed to the vector's hash.
  const g = await core.parseGenesis(genesisLink(v1Vector.canonical, v1Vector.sha256), VKH, VME);
  assert.equal(g.hash, v1Vector.sha256);
  assert.ok(core.isNoLimits(g.rulebook));
  // The statement the page builds for it, with the vector's fixed time and nonce.
  const o = newTenantVector.object;
  const body = core.connectKeyNewTenantBody({
    exchange: o.body.exchange, intake: o.body.intake, keySpec: o.body.key_spec,
    exchangeKeyId: o.body.exchange_key_id, exchangeHost: o.body.exchange_host, rulebookHash: o.body.rulebook_hash, label: o.body.label,
  });
  const nonce = core.fromB64u(o.nonce);
  const st = core.statement(VME, VKH, body, o.issued_at, nonce);
  assert.equal(core.canonical(st), newTenantVector.canonical);
  assert.equal(core.hex(await core.statementChallenge(st)), newTenantVector.sha256);
  // The page itself sends no label (keys carry none, 65.1).
  assert.equal(core.connectKeyNewTenantBody({ ...{ exchange: "bybit", intake: "pasted", keySpec: "hmac_sha256", exchangeKeyId: "K", exchangeHost: "api.bybit.com" }, rulebookHash: g.hash }).label, null);
});

test("formats_71_121_the_review_says_no_limit_for_every_null_cap", async () => {
  const g = await core.parseGenesis(genesisLink(v1Vector.canonical, v1Vector.sha256), VKH, VME);
  const lines = new Map(core.ruleBookLines(g.rulebook));
  for (const f of ["daily_turnover_usd", "max_leverage", "max_order_notional_usd", "price_band_bps"]) {
    assert.equal(lines.get("defaults." + f), "No limit", f);
  }
  assert.equal(lines.get("defaults.markets"), "every market");
  assert.equal(lines.get("tenant"), "null"); // only caps read "No limit"
  // A later rule book may mix caps and none.
  const mixed = ruleBook({ defaults: { ...ruleBook().defaults, max_leverage: null, price_band_bps: null } });
  const ml = new Map(core.ruleBookLines(core.parseRuleBook(enc(mixed), KH, ME).rulebook));
  assert.equal(ml.get("defaults.max_leverage"), "No limit");
  assert.equal(ml.get("defaults.price_band_bps"), "No limit");
  assert.equal(ml.get("defaults.max_order_notional_usd"), '"1000"');
});

test("formats_71_121_a_tampered_or_limiting_v1_is_refused_before_signing", async () => {
  const v = v1Vector.object;
  const refuse = async (rbText, tenant, why) =>
    assert.rejects(core.parseGenesis(genesisLink(rbText, tenant), VKH, VME), why, rbText.slice(0, 80));
  // Hash mismatch: the v1 was changed after PB named its tenant.
  await refuse(core.canonical({ ...v, tenant_name: "Evil Fund" }), v1Vector.sha256, /doesn't match the tenant/);
  await refuse(core.canonical({ ...v, issued_at: v.issued_at + 1 }), v1Vector.sha256, /doesn't match the tenant/);
  await refuse(v1Vector.canonical, "ab".repeat(32), /doesn't match the tenant/);
  // Not "no limits", so the page couldn't say so.
  await refuse(core.canonical({ ...v, defaults: { ...v.defaults, max_leverage: "3" } }), v1Vector.sha256, /no limits/);
  await refuse(core.canonical({ ...v, accept_fast_lane: false }), v1Vector.sha256, /no limits/);
  await refuse(core.canonical({ ...v, defaults: { ...v.defaults, markets: ["BTC-USDT"] } }), v1Vector.sha256, /no limits/);
  await refuse(core.canonical({ ...v, accounts: { ["cd".repeat(32)]: v.defaults } }), v1Vector.sha256, /no limits/);
  // Approvers other than this identity, another keys host, not version 1, not canonical.
  await refuse(core.canonical({ ...v, approvers: { threshold: 1, identities: ["22".repeat(32)] } }), v1Vector.sha256, /only approver/);
  await refuse(core.canonical({ ...v, keys_host: "evil.example" }), v1Vector.sha256, /another keys host/);
  // A KMS key PB names in v1 (permanent, never shown as a choice) is refused, even with a matching tenant.
  const withKms = core.canonical({ ...v, rulebook_kms_key_arn: "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab" });
  await refuse(withKms, core.hex(await core.sha256Text(withKms)), /names no KMS key/);
  await refuse(core.canonical({ ...v, version: 2, tenant: "aa".repeat(32), prev_hash: "bb".repeat(32) }), v1Vector.sha256, /version 1/);
  await refuse(JSON.stringify(Object.fromEntries(Object.entries(v).reverse())), v1Vector.sha256, /canonical/);
  // Never from a link that isn't a first-key link.
  await assert.rejects(core.parseGenesis(core.parseLink(hashOf({ state: STATE, return_to: CB, tenant: T }), DEV), VKH, VME), /first-key link/);
  assert.throws(() => core.connectKeyNewTenantBody({ exchange: "bybit", intake: "pasted", keySpec: "hmac_sha256", exchangeKeyId: "K", rulebookHash: "nope" }));
});

test("formats_71_121_first_key_link_parses_and_returns_the_new_tenant", () => {
  const RB = core.b64u(new TextEncoder().encode(v1Vector.canonical));
  const l = core.parseLink(hashOf({ state: STATE, return_to: CB, tenant: v1Vector.sha256, rulebook: RB }), DEV);
  assert.deepEqual(l, { op: "link", state: STATE, returnTo: CB, tenant: v1Vector.sha256, keyRef: null, rulebook: RB });
  for (const bad of [
    { state: STATE, return_to: CB, rulebook: RB }, // names no tenant
    { state: STATE, return_to: CB, tenant: T, key_ref: K, rulebook: RB },
    { op: "unlink", state: STATE, return_to: CB, tenant: T, key_ref: K, rulebook: RB },
    { op: "identity", state: STATE, return_to: CB, rulebook: RB },
    { state: STATE, return_to: CB, tenant: T, rulebook: RB + "=" },
    { state: STATE, return_to: CB, tenant: T, rulebook: "" },
  ]) {
    assert.throws(() => core.parseLink(hashOf(bad), DEV), JSON.stringify(bad).slice(0, 80));
  }
  const done = { kind: "connect_key_new_tenant", tenant: v1Vector.sha256, key_ref: K };
  assert.equal(core.linkReturn(l, { done }), `${CB}?state=${STATE}&box_tenant=${v1Vector.sha256}&key_ref=${K}`);
  // Only the first-key connect for this tenant goes back; an attach never does from this link.
  assert.throws(() => core.linkReturn(l, { done: { ...done, kind: "attach_to_tenant" } }), /not this link's change/);
  assert.throws(() => core.linkReturn(l, { done: { ...done, tenant: T } }), /not this link's change/);
  // And a plain link never accepts a first-key connect.
  const plain = core.parseLink(hashOf({ state: STATE, return_to: CB, tenant: T }), DEV);
  assert.throws(() => core.linkReturn(plain, { done: { ...done, tenant: T } }), /not this link's change/);
});

test("bring_your_own_is_not_offered_for_any_exchange", () => {
  for (const ex of core.EXCHANGES) assert.deepEqual(core.intakeOptions(ex), ["pasted"], ex);
});

// A link page never shows another account's identity: only hints, never "the current one".
const A = "a".repeat(64);
const B = "b".repeat(64);
const C1 = "Y3JlZC1vbmUtLS0tLS0tLQ";
const C2 = "Y3JlZC10d28tLS0tLS0tLQ";

test("known_passkeys_are_hints_keyed_by_credential_never_a_current_identity", () => {
  let m = core.parseKnown(null);
  assert.deepEqual(Object.keys(m), []);
  m = core.addKnown(m, C1, A);
  m = core.addKnown(m, C2, B);
  // Two accounts' passkeys on one browser: each resolves only to its own identity.
  assert.equal(core.knownIdentity(m, C1), A);
  assert.equal(core.knownIdentity(m, C2), B);
  assert.equal(core.knownIdentity(m, "Y3JlZC10aHJlZS0tLS0tLS0"), null);
  assert.equal(core.knownIdentity(m, undefined), null);
  assert.deepEqual(core.parseKnown(JSON.stringify(m)), m);
  // Prototype keys are plain keys, never inherited answers.
  assert.equal(core.knownIdentity(core.parseKnown("{}"), "constructor"), null);
  assert.equal(core.knownIdentity(core.parseKnown("{}"), "__proto__"), null);
  const evil = core.parseKnown('{"__proto__":"' + A + '","Y3JlZC1vbmUtLS0tLS0tLQ":"' + B + '"}');
  assert.equal(core.knownIdentity(evil, C1), B);
  assert.equal(Object.getPrototypeOf(evil), null);
});

test("known_passkeys_drop_malformed_entries_and_refuse_bad_additions", () => {
  for (const bad of ["not json", "[]", "null", '"x"', '{"short":"' + A + '"}', '{"' + C1 + '":"ABC"}', '{"' + C1 + '":1}']) {
    assert.equal(core.knownIdentity(core.parseKnown(bad), C1), null, bad);
  }
  assert.throws(() => core.addKnown(core.parseKnown(""), "bad id!", A));
  assert.throws(() => core.addKnown(core.parseKnown(""), C1, "nothex"));
});

test("the_old_single_identity_store_becomes_hints_only", () => {
  const m = core.migrateKnown(core.parseKnown(""), JSON.stringify({ identity: A, credentials: [C1, "bad id!"] }));
  assert.equal(core.knownIdentity(m, C1), A);
  assert.equal(Object.keys(m).length, 1);
  for (const bad of ["garbage", "null", JSON.stringify({ identity: A }), JSON.stringify({ identity: "x", credentials: [C1] })]) {
    assert.deepEqual(Object.keys(core.migrateKnown(core.parseKnown(""), bad)), []);
  }
});

test("discoverable_prompt_names_no_credential_and_proven_prompt_names_exactly_one", () => {
  const ch = new Uint8Array(32);
  const d = core.discoverableGet(ch, "keys.example");
  assert.equal("allowCredentials" in d.publicKey, false);
  assert.equal(d.publicKey.rpId, "keys.example");
  assert.equal(d.publicKey.userVerification, "required");
  const p = core.provenGet(ch, "keys.example", { identity: A, credential: C1 });
  assert.equal(p.publicKey.allowCredentials.length, 1);
  assert.equal(core.b64u(p.publicKey.allowCredentials[0].id), C1);
});

// Synced passkeys: userHandle resolves a passkey this browser didn't create; never a silent identity.
const bytesOf = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));

test("user_id_is_the_identity_only_when_it_is_known_at_creation", () => {
  const r = new Uint8Array(16).fill(7);
  assert.equal(core.newUserId(null, r), r);
  assert.equal(core.hex(core.newUserId(A, r)), A);
  assert.equal(core.newUserId(A, r).length, 32);
  assert.throws(() => core.newUserId(null, new Uint8Array(32)));
  assert.throws(() => core.newUserId("ABC", r));
});

test("picked_identity_from_hint_or_user_handle_and_refused_when_missing_or_mismatching", () => {
  const m = core.addKnown(core.parseKnown(""), C1, A);
  // Hint only (a first-registration passkey: a 16-byte random userHandle is never read as an identity).
  assert.equal(core.pickedIdentity(m, C1, new Uint8Array(16).buffer), A);
  assert.equal(core.pickedIdentity(m, C1, null), A);
  // userHandle only (a synced passkey this browser didn't create).
  assert.equal(core.pickedIdentity(core.parseKnown(""), C2, bytesOf(B).buffer), B);
  // Both, agreeing.
  assert.equal(core.pickedIdentity(m, C1, bytesOf(A).buffer), A);
  // Both, disagreeing: refused.
  assert.throws(() => core.pickedIdentity(m, C1, bytesOf(B).buffer), /two different identities/);
  // Neither: refused, never a guess (no hint, userHandle missing, empty, or not 32 bytes).
  for (const uh of [null, undefined, new ArrayBuffer(0), new Uint8Array(16).buffer, new Uint8Array(31).buffer, new Uint8Array(33).buffer]) {
    assert.throws(() => core.pickedIdentity(core.parseKnown(""), C2, uh), { message: core.NOT_MADE_HERE });
  }
  // Another credential's hint never answers for this one.
  assert.throws(() => core.pickedIdentity(m, C2, null), { message: core.NOT_MADE_HERE });
});

test("passkey_names_tell_passkeys_apart_in_the_device_picker", () => {
  const now = new Date("2026-12-10T15:28:12Z");
  assert.deepEqual(core.passkeyNames(false, now), { name: "Trading key, created 2026-12-10 15:28 UTC", displayName: "Caphub trading key, created 2026-12-10 15:28 UTC" });
  assert.deepEqual(core.passkeyNames(true, now), { name: "Trading key, recovered 2026-12-10 15:28 UTC", displayName: "Caphub trading key, recovered 2026-12-10 15:28 UTC" });
  // The account's email, when PB names it.
  assert.deepEqual(core.passkeyNames(false, now, "a@b.example"), { name: "a@b.example", displayName: "a@b.example – Caphub trading key" });
  assert.equal(core.passkeyNames(true, now, "a@b.example").name, "a@b.example (recovered 2026-12-10)");
  for (const bad of ["", "a", "a@", "@b", "a@b@c", "a b@c", "a@b\n", "a\u202e@b", "a\u200b@b", "a".repeat(250) + "@b.cd", null]) assert.throws(() => core.parseAccount(bad), undefined, String(bad));
  const who = (p) => core.parseLink(hashOf({ state: STATE, return_to: CB, account: "a+x@b.example", ...p }), DEV).account;
  assert.equal(who({ op: "identity" }), "a+x@b.example");
  assert.equal(who({ op: "recover", identity: T, challenge: "Q".repeat(42) + "w" }), "a+x@b.example");
  assert.throws(() => who({ tenant: T }), /names the account/);
  // Nothing of an identity is ever in the names (they sync and show in the OS picker).
  for (const r of [false, true]) assert.equal(/[0-9a-f]{8}/.test(core.passkeyNames(r, now).name), false);
  const m = core.addKnown(core.addKnown(core.parseKnown(""), C1, A), C2, B);
  assert.deepEqual(core.knownCredentialsOf(m, A).map((c) => core.b64u(c.id)), [C1]);
  assert.deepEqual(core.knownCredentialsOf(m, "c".repeat(64)), []);
});

test("the_not_made_here_words_are_exact", () => {
  assert.equal(core.NOT_MADE_HERE, 'This page can\'t tell whose trading key this is. Nothing was changed. Not on this device? Go back to PB and choose "Recover it" in Settings. You need your recovery code.');
});

// The user's order: "← Back to PB", the root of the configured PB origin, nothing identity-bound in it.
test("back_to_pb_is_the_root_of_the_configured_pb_origin_and_carries_nothing", () => {
  const S = "https://pb.example/box-link/callback";
  assert.equal(core.pbHome([S], null), "https://pb.example/");
  // Two PB origins on the list: only an active link decides.
  assert.equal(core.pbHome(DEV, null), null);
  assert.equal(core.pbHome(DEV, { returnTo: DEV[1] }), "https://pb.example.org/");
  assert.equal(core.pbHome(["http://localhost:5173/box-link/callback"], null), null);
  // A return address not on the list is never used.
  assert.equal(core.pbHome([S], { returnTo: "https://evil.example/box-link/callback" }), "https://pb.example/");
  // Nothing configured: hidden.
  assert.equal(core.pbHome([], null), null);
  // Exactly the origin root: no path, query, fragment, state or identity, whatever the link held.
  const link = { returnTo: S, state: "s".repeat(43), identity: "a".repeat(64), tenant: "b".repeat(64) };
  const home = core.pbHome([S], link);
  const u = new URL(home);
  assert.equal(home, u.origin + "/");
  assert.equal(u.pathname + u.search + u.hash, "/");
  for (const v of Object.values(link).slice(1)) assert.ok(!home.includes(v));
  // Hostile or odd entries never become the target; same-origin entries count once.
  for (const bad of ["javascript:alert(1)", "data:text/html,x", "https://u:p@pb.example/box-link/callback", "https://pb.example:443/box-link/callback"]) {
    assert.equal(core.pbHome([bad], null), null, bad);
    assert.equal(core.pbHome([S, bad], { returnTo: bad }), "https://pb.example/", bad);
  }
  assert.equal(core.pbHome([S], { returnTo: 42 }), "https://pb.example/");
  assert.equal(core.pbHome([S, "https://pb.example/other/callback"], null), "https://pb.example/");
  // https only (FORMATS 71.41): a local http callback is never a way back, even on the list.
  assert.equal(core.pbHome(["http://localhost:5173/box-link/callback"], { returnTo: "http://localhost:5173/box-link/callback" }), null);
});

// The connect form shows the door's egress IP(s) from the box's measured config, never from PB.
test("door_ips_come_only_from_a_strict_config_list", () => {
  assert.deepEqual(core.configDoorIps(["203.0.113.84"]), ["203.0.113.84"]);
  assert.equal(core.doorIpLine(["203.0.113.84"]), "Lock this key to exactly this IP: 203.0.113.84");
  assert.deepEqual(core.configDoorIps(["203.0.113.10", "2001:db8::1"]), ["203.0.113.10", "2001:db8::1"]);
  assert.equal(core.doorIpLine(["203.0.113.10", "2001:db8::1"]), "Lock this key to exactly these IPs: 203.0.113.10, 2001:db8::1");
  // Absent, empty or anything odd: no line at all (never a partial list).
  for (const bad of [
    undefined,
    null,
    "203.0.113.84",
    [],
    ["203.0.113.84", "203.0.113.84"],
    ["203.0.113.084"],
    ["203.0.113.256"],
    ["203.0.113"],
    [" 203.0.113.84"],
    ["203.0.113.84/32"],
    ["2001:DB8::1"],
    ["2001:db8::1::2"],
    ["1:2:3:4:5:6:7"],
    ["<b>192.0.2.4</b>"],
    [1234],
    ["192.0.2.1", "evil"],
    Array.from({ length: 9 }, (_, i) => "10.0.0." + i),
  ]) {
    assert.deepEqual(core.configDoorIps(bad), [], JSON.stringify(bad));
  }
  assert.equal(core.doorIpLine([]), "");
});

// FORMATS 71.146: my events, the page side.
test("my_events_reader_key_is_x25519_non_extractable_and_its_public_half_goes_in_the_body", async () => {
  const { privateKey, readerPub } = await core.newReaderKey();
  assert.equal(privateKey.extractable, false);
  assert.equal(privateKey.algorithm.name, "X25519");
  assert.match(readerPub, /^[A-Za-z0-9_-]{43}$/);
  await assert.rejects(() => crypto.subtle.exportKey("pkcs8", privateKey));
  // Two reads, two keys.
  assert.notEqual((await core.newReaderKey()).readerPub, readerPub);
});

test("my_events_browser_without_x25519_gets_too_old_never_a_fallback", async () => {
  const noX25519 = { generateKey: async () => { throw new DOMException("Unrecognized name", "NotSupportedError"); } };
  await assert.rejects(() => core.newReaderKey(noX25519), { message: core.BROWSER_TOO_OLD });
  const extractable = { generateKey: async () => ({ privateKey: { extractable: true }, publicKey: {} }), exportKey: async () => new Uint8Array(32) };
  await assert.rejects(() => core.newReaderKey(extractable), { message: core.BROWSER_TOO_OLD });
  await assert.rejects(() => core.newReaderKey(null), { message: core.BROWSER_TOO_OLD });
});

test("my_events_body_is_its_own_kind_and_checks_its_fields", () => {
  const ch = "A".repeat(43);
  const pub = "B".repeat(43);
  assert.deepEqual(core.readMyEventsBody(ch, pub), { kind: "read_my_events", challenge: ch, reader_pub: pub });
  for (const [c, p] of [["", pub], [ch, ""], ["A".repeat(42), pub], [ch, "B".repeat(44)], [ch + "=", pub], [1, pub]]) {
    assert.throws(() => core.readMyEventsBody(c, p));
  }
});

test("my_events_lines_are_strings_and_a_failed_check_says_FAILED", () => {
  const ok = core.eventLines({ stream: "identity:" + A, ok: true, record: { seq: 3, epoch: 1, event: { b: 1, a: "<img src=x>" } } });
  assert.deepEqual(ok, [["Stream", "identity:" + A], ["Seq", "3"], ["Epoch", "1"], ["Check", "verified"], ["Event", '{"a":"<img src=x>","b":1}']]);
  for (const [, v] of ok) assert.equal(typeof v, "string");
  const bad = core.eventLines({ stream: "tenant:x", ok: false, reason: "merkle path", record: { seq: 4, epoch: 1, event: { x: 1.5 } } });
  assert.deepEqual(bad.find(([f]) => f === "Check"), ["Check", "FAILED: merkle path"]);
  assert.deepEqual(bad.find(([f]) => f.startsWith("Event")), ["Event (not verified)", "(not canonical JSON)"]);
  assert.equal(core.eventLines({ stream: "s", record: null }).find(([f]) => f === "Check")[1], "FAILED");
});

const T1 = "tenant:" + "d".repeat(64);
test("my_events_answer_is_checked_before_opening", () => {
  const good = () => ({
    v: 1,
    nonce: "Tm9uY2U",
    streams: ["identity:" + A, T1],
    sealed: { v: 1, enc: "E".repeat(43), ct: "Q2lwaGVy" },
  });
  assert.deepEqual(core.myEventsResponse(good(), A), { nonce: "Tm9uY2U", streams: ["identity:" + A, T1], sealed: { v: 1, enc: "E".repeat(43), ct: "Q2lwaGVy" } });
  const bad = [
    null, [], "x",
    (g) => { g.v = 2; },
    (g) => { delete g.nonce; },
    (g) => { g.nonce = "a=b"; },
    (g) => { g.streams = []; },
    (g) => { g.streams = Array(17).fill("tenant:t"); },
    (g) => { g.streams = ["identity:" + A.toUpperCase()]; },
    (g) => { g.streams = ["other:x"]; },
    (g) => { g.streams = [1]; },
    (g) => { g.streams = [T1]; }, // not the reader's own identity stream
    (g) => { g.streams = ["identity:" + "b".repeat(64)]; }, // another identity
    (g) => { g.streams = ["identity:" + A, "identity:" + A]; }, // twice
    (g) => { g.sealed = null; },
    (g) => { g.sealed.v = 2; },
    (g) => { g.sealed.enc = "E".repeat(42); },
    (g) => { g.sealed.ct = ""; },
    (g) => { g.sealed.ct = "a b"; },
  ];
  for (const b of bad) {
    const r = typeof b === "function" ? (() => { const g = good(); b(g); return g; })() : b;
    assert.throws(() => core.myEventsResponse(r, A), undefined, JSON.stringify(r));
  }
});

test("my_events_summary_is_FAILED_unless_every_record_is_ok_true", () => {
  const rec = (ok) => ({ stream: "identity:" + A, ok, record: { seq: 1, epoch: 1 } });
  assert.deepEqual(core.eventsSummary({ items: [rec(true), rec(true)] }), { failed: false, text: "2 records, all checked." });
  for (const odd of [false, "true", 1, undefined, null]) {
    const s = core.eventsSummary({ items: [rec(true), rec(odd)] });
    assert.equal(s.failed, true, String(odd));
    assert.equal(s.text, "FAILED: 1 of 2 records did not check out.");
  }
  assert.equal(core.eventsSummary({ items: [rec(true), null] }).failed, true);
  for (const r of [null, undefined, {}, { items: "x" }]) assert.equal(core.eventsSummary(r).text, "FAILED: the records could not be checked.");
  // 71.149: a read cut at the cap says how many are shown (the page offers "Show older"); the interim 2,000 text
  // is gone. A truncated read of fewer than the cap is FAILED. Across pages the line counts every page.
  const full = Array.from({ length: 2000 }, () => rec(true));
  assert.deepEqual(core.eventsSummary({ items: full, truncated: true }), {
    failed: false,
    text: "2000 records, all checked. Showing your newest 2000 records.",
  });
  const oneBad = [...full.slice(1), rec(false)];
  assert.match(core.eventsSummary({ items: oneBad, truncated: true }).text, /^FAILED: 1 of 2000 .* Showing your newest 2000 records\.$/);
  for (const n of [0, 1, 1999]) {
    const s = core.eventsSummary({ items: full.slice(0, n), truncated: true });
    assert.equal(s.failed, true, String(n));
    assert.match(s.text, /^FAILED: a read says it was cut at 2000 records but holds fewer/);
  }
  const p = (n, truncated, ok = true) => ({ items: Array.from({ length: n }, () => rec(ok)), truncated });
  assert.deepEqual(core.eventsSummary([p(3, true), p(3, true), p(2, false)], 3), { failed: false, text: "8 records, all checked." });
  assert.equal(core.eventsSummary([p(3, true), p(3, true)], 3).text, "6 records, all checked. Showing your newest 6 records.");
  assert.equal(core.eventsSummary([p(3, true), p(2, true)], 3).failed, true);
  assert.equal(core.eventsSummary([p(3, true), p(2, false, false)], 3).text, "FAILED: 2 of 5 records did not check out.");
  assert.doesNotMatch(readFileSync(new URL("../../assets/core.js", import.meta.url), "utf8"), /can't be checked on this page yet/);
});

test("my_events_a_pending_record_is_PENDING_never_checked_and_said", () => {
  const rec = (ok, pending) => ({ stream: "identity:" + A, ok, ...(pending ? { pending: true } : {}), record: { seq: 1 } });
  assert.deepEqual(core.eventsSummary({ items: [rec(true), rec(false, true)] }), {
    failed: false,
    text: "1 records checked. 1 not anchored yet (PENDING, not checked).",
  });
  assert.equal(core.eventsSummary({ items: [rec(false), rec(false, true)] }).text, "FAILED: 1 of 2 records did not check out. 1 not anchored yet (PENDING, not checked).");
  // pending never upgrades: ok must be false, and a "pending" ok:true is still just ok.
  assert.equal(core.eventsSummary({ items: [{ ok: "false", pending: true }] }).failed, true);
  assert.match(core.eventLines(rec(false, true)).find(([f]) => f === "Check")[1], /^PENDING/);
  assert.match(core.eventLines({ ok: false, pending: "yes", record: null }).find(([f]) => f === "Check")[1], /^FAILED/);
});

test("connecting through a link that names no key is two statements, labelled as such; every other path is one", () => {
  const L = { op: "link", keyRef: null, rulebook: undefined };
  assert.equal(core.twoStepConnect(L, "connect_key"), true);
  assert.equal(core.twoStepConnect({ ...L, keyRef: "a".repeat(64) }, "connect_key"), false);
  assert.equal(core.twoStepConnect({ ...L, rulebook: "x" }, "connect_key"), false);
  assert.equal(core.twoStepConnect(L, "connect_key_new_tenant"), false);
  assert.equal(core.twoStepConnect({ ...L, op: "unlink" }, "connect_key"), false);
  assert.equal(core.twoStepConnect(null, "connect_key"), false);
  assert.equal(core.ATTACH_NEXT, "Key connected. Now attach it to your fund: approve once more.");
  const app = readFileSync(new URL("../../assets/app.js", import.meta.url), "utf8");
  assert.ok(app.includes("core.twoStepConnect(link, body.kind) ? 1 : null"));
  assert.ok(app.includes("return linkStep(out.key_ref, true);"));
  assert.ok(app.includes("$(\"review-next\").hidden = step !== 2;"));
  const html = readFileSync(new URL("../../assets/index.html", import.meta.url), "utf8");
  // Above the statement, right under its step label: the second statement says why it is there.
  assert.ok(html.includes("<p id=\"review-step\" class=\"substep\" hidden></p>\n    <p id=\"review-next\" class=\"kept\" hidden>" + core.ATTACH_NEXT + "</p>"));
});

test("a statement this page made can be made again when stale; one PB handed over never is", () => {
  const app = readFileSync(new URL("../../assets/app.js", import.meta.url), "utf8");
  assert.ok(app.includes("review(make(), pasted, Boolean(genesis), core.twoStepConnect(link, body.kind) ? 1 : null, make);"));
  assert.ok(app.includes("review(make(), null, true, afterConnect ? 2 : null, make);"));
  // PB's handed statement keeps its own issued_at: no remake, so a stale one is refused by the box, never re-signed here.
  assert.ok(app.includes("return review(core.checkHandedStatement(handedSt, KEYS_HOST, me.identity), null, true);"));
  assert.ok(/if \(p\.remake && Date\.now\(\) - p\.statement\.issued_at > FRESH_MS\) \{/.test(app));
});
