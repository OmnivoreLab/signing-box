// The exchange host a key is connected to: what the page accepts, what it shows, and what it refuses to sign.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as core from "../../assets/core.js";

const KH = "keys.example.com";
const ME = "11".repeat(32);
const T = "aa".repeat(32);
const K = "cd".repeat(32);
const STATE = "S".repeat(43);
const CB = "https://pb.example.com/box-link";
const link = (params) => core.parseLink("#link?" + new URLSearchParams({ state: STATE, return_to: CB, tenant: T, ...params }), [CB]);
const LONG = "api.bybit.com." + ("a".repeat(60) + ".").repeat(3) + "evil.example"; // the real domain is at the far end

test("a_host_is_a_plain_lower_case_name_and_nothing_else", () => {
  for (const ok of ["api.bybit.com", "api.bytick.com", "a.b", "xn--bybt-1pa.com", "0xyz.com", "1.2.3.com", LONG]) {
    assert.ok(core.isExchangeHost(ok), ok);
  }
  for (const bad of [
    "https://api.bybit.com", "api.bybit.com:443", "api.bybit.com/", "api.bybit.com.", "API.bybit.com", "127.0.0.1", "0x7f.0x1",
    "0x.com", "localhost", "", ".bybit.com", "api..com", "-a.com", "a-.com", "api.bybit.com ", " api.bybit.com", "api_x.com",
    "user@api.bybit.example", "api.bybіt.com", "api.bybit。com", "a".repeat(64) + ".com", ("a".repeat(62) + ".").repeat(4) + "com",
    null, undefined, 7, ["api.bybit.com"],
  ]) assert.ok(!core.isExchangeHost(bad), String(bad));
});

test("a_host_is_never_cut_and_its_real_end_is_the_part_that_stands_out", () => {
  for (const [host, end] of [
    ["api.bybit.com", "bybit.com"], [LONG, "evil.example"], ["api.bybit.com.evil.io", "com.evil.io"], ["x.evil.co.uk", "evil.co.uk"],
    ["a.b", "a.b"], ["api.bybit.eu", "api.bybit.eu"],
  ]) {
    const parts = core.hostParts(host);
    assert.equal(parts.join(""), host);
    assert.equal(parts[1], end);
  }
  assert.ok(core.isEncodedHost("api.xn--bybt-1pa.com"));
  assert.ok(!core.isEncodedHost("api.bybit.com"));
});

test("a_link_names_the_exchange_and_its_host_together_and_only_to_connect", () => {
  const named = { exchange: "bybit", exchange_host: "api.bybit.eu" };
  for (const extra of [{}, { rulebook: "AA" }]) {
    const l = link({ ...named, ...extra });
    assert.equal(l.exchange, "bybit");
    assert.equal(l.exchangeHost, "api.bybit.eu");
  }
  assert.ok(!("exchangeHost" in link({})));
  for (const bad of [
    { exchange: "bybit" }, { exchange_host: "api.bybit.eu" }, { ...named, exchange: "kraken" }, { ...named, exchange_host: "https://api.bybit.eu" },
    { ...named, key_ref: K }, { ...named, op: "unlink", key_ref: K }, { ...named, op: "identity" }, { ...named, op: "recover", identity: ME, challenge: STATE },
    { current_rulebook: "AA" }, // the page takes no rule book but a first key's
  ]) assert.throws(() => link(bad), JSON.stringify(bad));
  const identity = "#link?" + new URLSearchParams({ op: "identity", state: STATE, return_to: CB, ...named });
  assert.throws(() => core.parseLink(identity, [CB]), /only a link that connects/);
});

test("the_host_and_the_fund_are_inside_what_the_passkey_signs", () => {
  const f = { exchange: "bybit", intake: "pasted", keySpec: "hmac_sha256", exchangeKeyId: "K" };
  const later = core.connectKeyBody({ ...f, tenant: T, exchangeHost: LONG });
  assert.deepEqual(later, {
    kind: "connect_key", exchange: "bybit", exchange_host: LONG, intake: "pasted", key_spec: "hmac_sha256", exchange_key_id: "K", label: null, tenant: T,
  });
  const st = core.statement(ME, KH, later, 1_796_600_000_000, new Uint8Array(16));
  assert.ok(core.reviewLines(st).some(([k, v]) => k === "body.exchange_host" && v === JSON.stringify(LONG)));
  const first = core.connectKeyNewTenantBody({ ...f, exchangeHost: "api.bybit.eu", rulebookHash: T });
  assert.equal(first.exchange_host, "api.bybit.eu");
  assert.ok(!("tenant" in first));
  assert.throws(() => core.connectKeyBody({ ...f, exchangeHost: "api.bybit.eu" }), /tenant/);
  for (const exchangeHost of [undefined, "", "API.bybit.com", "127.0.0.1"]) {
    assert.throws(() => core.connectKeyBody({ ...f, tenant: T, exchangeHost }), /no valid address/);
    assert.throws(() => core.connectKeyNewTenantBody({ ...f, rulebookHash: T, exchangeHost }), /no valid address/);
  }
  // A connect handed over ready-made was not built by the form that shows the link's host, so it is never signed.
  assert.throws(() => core.checkHandedStatement(st, KH, ME), /doesn't sign connect_key/);
});

test("rule_books_carry_no_exchange_host_and_need_no_previous_version", () => {
  const rules = { markets: null, max_order_notional_usd: null, max_leverage: null, daily_turnover_usd: null, price_band_bps: null };
  const rb = (defaults) => core.b64u(new TextEncoder().encode(core.canonical({
    v: 1, tenant: T, version: 2, prev_hash: "bb".repeat(32), tenant_name: "Example Fund", keys_host: KH, rulebook_kms_key_arn: null,
    approvers: { threshold: 1, identities: [ME] }, accept_fast_lane: true, defaults, accounts: {}, issued_at: 1_796_600_000_000,
  })));
  assert.equal(core.parseRuleBook(rb(rules), KH, ME).rulebook.version, 2);
  assert.throws(() => core.parseRuleBook(rb({ ...rules, exchange_hosts: { bybit: ["api.bybit.com"] } }), KH, ME), /not an account rule set/);
});
