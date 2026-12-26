// sidebar.js on pages other than the keys page (the ledger, My ledger, the docs): every text names the box or the keys
// page, never the page being read.
// The version comes from the file (only in the format), the environment only from the page; the rules are the keys page's.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as sb from "../../assets/sidebar.js";

const NOW = Date.parse("2026-12-24T06:31:00Z");
const ck = (id, result, at = "2026-12-24T06:30:00Z", interval_s = 60) => ({ id, result, checked_at: at, interval_s });
const file = (over = {}) => ({
  v: 1, environment: "dev", box_version: "0.15.3", written_at: "2026-12-24T06:30:30Z",
  checks: [ck("hardware", "test_box"), ck("version", "ok"), ck("keys_page", "ok"), ck("box", "ok"), ck("release_rule", "ok"), ck("log", "ok"), ck("release_log", "ok")],
  fact: {}, ...over,
});
const H = "a".repeat(64), P = "b".repeat(96);
const file2 = (over = {}) => ({ ...file(), v: 2, values: {
  release_seq: 88, release_pcr0: P, attested_pcr0: P, tls_spki_sha256: H, record_key_id: H, attestation_root_sha256: H, trust_root: H,
  log_head_seq: 106, log_head_hash: H, key_set_version: 1, box_seen_at: "2026-12-24T06:30:00Z", log_seen_at: "2026-12-24T06:30:00Z",
  cert_sha256: H, cert_not_after: "2027-03-01T00:00:00Z", cert_seen_at: "2026-12-24T06:30:00Z" }, ...over });
// Other pages pass no version and no keysPage.
const other = (j, o = {}) => sb.boxStatusView(sb.parseBoxStatus(j), { environment: "dev", ledger: "dev", now: NOW, ...o });
const otherValues = (j, o = {}) => sb.boxValuesView(sb.parseBoxStatus(j), { environment: "dev", ledger: "dev", now: NOW, ...o });
const BANNED = [/this page/i, /\bhere\b/i, /\bsafe\b/i, /verified/i, /trusted/i];

/** Every string an other page can show, over the cases that reach each text. */
function allOtherTexts() {
  const out = new Set();
  const add = (v) => {
    for (const [, t] of v.lines || []) out.add(t);
    for (const r of v.rows || []) for (const t of [r[0], r[3], r[4]]) if (typeof t === "string") out.add(t);
    for (const [, t] of v.notes || []) out.add(t);
    if (v.foot) out.add(v.foot);
  };
  const cases = [undefined, null, file(), file({ environment: "staging" }), file({ box_version: null }), file({ written_at: "2026-12-24T06:00:00Z" })];
  for (const id of ["hardware", "version", "keys_page", "release_rule", "log", "box", "release_log"]) {
    cases.push(file({ checks: file().checks.map((c) => (c.id === id ? { ...c, result: "failed" } : c)) }));
  }
  for (const env of ["dev", "staging"]) {
    // A red seen earlier while nothing can be read now (v14): its lines too.
    add(sb.boxStatusView(null, { environment: env, ledger: env, now: NOW, redSeenAt: NOW - 60000 }));
    for (const j of cases) {
      const st = j === undefined ? undefined : j === null ? null : sb.parseBoxStatus(j);
      add(sb.boxStatusView(st, { environment: env, ledger: env, now: NOW }));
      add(sb.boxValuesView(st, { environment: env, ledger: env, now: NOW }));
      add(sb.boxDot(sb.boxStatusView(st, { environment: env, ledger: env, now: NOW }), env).label ? { lines: [["", sb.boxDot(sb.boxStatusView(st, { environment: env, ledger: env, now: NOW }), env).label]] } : {});
    }
    for (const j of [file2(), file2({ environment: "staging" })]) {
      add(sb.boxValuesView(sb.parseBoxStatus(j), { environment: env, ledger: env, now: NOW }));
    }
  }
  for (const t of Object.values(sb.FAILED_GUIDANCE_OTHER)) out.add(t);
  return [...out];
}

test("other pages: no banned word in any text they can show", () => {
  const texts = allOtherTexts();
  assert.ok(texts.length > 30, String(texts.length));
  for (const t of texts) for (const re of BANNED) assert.ok(!re.test(t), `${re} in: ${t}`);
});

test("other pages: each failed guidance names the box or the keys page; the keys page keeps its own words", () => {
  assert.deepEqual(Object.keys(sb.FAILED_GUIDANCE_OTHER), Object.keys(sb.FAILED_GUIDANCE));
  // v14: the guidance says what may be wrong (the box, its version, or the keys page); "don't connect" is the shared line.
  for (const [id, t] of Object.entries(sb.FAILED_GUIDANCE_OTHER)) {
    assert.ok(/\b(the keys page|The box|This box version)\b/.test(t), id + ": " + t);
    assert.ok(t.includes("the Caphub app's Help"), id);
  }
  assert.ok(sb.FAILED_GUIDANCE_OTHER.keys_page.includes("the keys page"));
  for (const t of Object.values(sb.FAILED_GUIDANCE_OTHER)) assert.notEqual(t, sb.FAILED_GUIDANCE.keys_page);
  // A failed row on another page carries the other pages' guidance, on the keys page its own.
  const failed = file({ checks: file().checks.map((c) => (c.id === "log" ? { ...c, result: "failed" } : c)) });
  const row = (o) => sb.boxStatusView(sb.parseBoxStatus(failed), { environment: "dev", ledger: "dev", now: NOW, ...o }).rows[3];
  assert.equal(row({}).at(-1), sb.FAILED_GUIDANCE_OTHER.log);
  assert.equal(row({ version: "0.15.3", keysPage: true }).at(-1), sb.FAILED_GUIDANCE.log);
  assert.deepEqual(other(failed).lines.slice(0, 2), [["red", "A check failed."], ["red", "Don't connect keys or approve limits on the keys page until it's green again."]]);
});

test("other pages: the version is the file's own; the rules and the dot are the same as the keys page's", () => {
  // Green from a fresh file of this environment, whatever version it names (there is no page version to compare).
  assert.equal(other(file()).rows.map((r) => r[1]).join(" "), "grey green green green green");
  assert.equal(other(file({ box_version: "0.15.10" })).rows.map((r) => r[1]).join(" "), "grey green green green green");
  assert.equal(sb.boxDot(other(file()), "dev").state, "green");
  // Same results as the keys page with the same version.
  const kp = sb.boxStatusView(sb.parseBoxStatus(file()), { environment: "dev", ledger: "dev", now: NOW, version: "0.15.3", keysPage: true });
  assert.deepEqual(other(file()).rows.map((r) => r.slice(0, 4)), kp.rows.map((r) => r.slice(0, 4)));
  // No version in the file, or not in the format: not green.
  assert.deepEqual(other(file({ box_version: null })).lines, [["grey", "The checks don't name a box version."]]);
  assert.equal(sb.parseBoxStatus(file({ box_version: "0.15.3 <b>" })), null);
  assert.notEqual(sb.boxDot(other(file({ box_version: null })), "dev").state, "green");
  // The environment is the page's, never the file's: another environment's file stays grey.
  assert.deepEqual(other(file({ environment: "staging" })).lines, [["grey", "These checks are for another environment."]]);
  assert.deepEqual(other(file(), { environment: null }).lines, [["grey", "These checks are for another environment."]]);
  assert.deepEqual(other(file(), { ledger: "staging" }).lines, [["grey", "These checks are for another environment."]]);
});

test("other pages: the Values tab names the keys page's certificate and key; the version row is the file's", () => {
  const v = otherValues(file2());
  const labels = v.rows.map((r) => r[0]);
  assert.ok(labels.includes("Certificate of the keys page (SHA-256)"));
  assert.ok(labels.includes("Public key of the keys page (SHA-256)"));
  assert.equal(v.rows.find((r) => r[0] === "Public key of the keys page (SHA-256)")[3], "Must match the one your browser shows on the keys page.");
  assert.deepEqual(v.rows.at(-1), ["Version", "0.15.3", null, null]);
  const k = sb.boxValuesView(sb.parseBoxStatus(file2()), { environment: "dev", ledger: "dev", now: NOW, version: "0.15.3", keysPage: true });
  assert.ok(k.rows.map((r) => r[0]).includes("Public key of this page (SHA-256)"));
});

test("the ledger's environment: plain https, the host compared whole against the table", () => {
  assert.equal(sb.ledgerEnvironment("https://ledger.capcore.dev/box/status.json"), "dev");
  for (const bad of [null, 7, "", "/box/status.json", "http://ledger.capcore.dev/box/status.json", "https://ledger.capcore.dev:444/",
    "https://u:p@ledger.capcore.dev/", "https://ledger.capcore.dev.evil.example/", "https://evil.example/ledger.capcore.dev", "x".repeat(3000)]) {
    assert.equal(sb.ledgerEnvironment(bad), null, String(bad).slice(0, 40));
  }
});

test("the environments: Development, Staging, production silent, anything else unknown", async () => {
  const core = await import("../../assets/core.js");
  assert.equal(core.pageEnvironment("keys.capcore.dev"), "dev");
  assert.equal(core.pageEnvironment("keys-staging.caphub.app"), "staging");
  assert.equal(core.pageEnvironment("keys.caphub.app"), "production");
  for (const h of ["keys.example.com", "caphub.app", "KEYS.caphub.app", "toString"]) assert.equal(core.pageEnvironment(h), null, h);
  assert.deepEqual(sb.ENVIRONMENTS, ["dev", "staging", "production"]);
  assert.deepEqual(sb.ENVIRONMENT_NAMES, { dev: "Development", staging: "Staging", production: null });
  assert.equal(sb.ledgerEnvironment("https://ledger-staging.caphub.app/box/status.json"), "staging");
  // Production's ledger host isn't written down yet: none, so a production page stays grey until it is.
  assert.equal(Object.values(sb.LEDGER_HOST_ENVIRONMENT).includes("production"), false);
  // A file of each environment is read; one whose environment differs from the page's stays grey.
  for (const env of ["dev", "staging", "production"]) assert.notEqual(sb.parseBoxStatus(file({ environment: env })), null, env);
  for (const [page, f] of [["staging", "dev"], ["production", "staging"], ["dev", "production"]]) {
    const v = sb.boxStatusView(sb.parseBoxStatus(file({ environment: f })), { environment: page, ledger: page, now: NOW, version: "0.15.3", keysPage: true });
    assert.deepEqual(v.lines, [["grey", "These checks are for another environment."]], page + "/" + f);
    assert.equal(sb.boxDot(v, page).state, "grey");
  }
  // A staging file on a staging page: green when all passed (the hardware row counts there, as everywhere but dev).
  const hw = file({ environment: "staging", checks: file().checks.map((c) => (c.id === "hardware" ? { ...c, result: "ok" } : c)) });
  const st = sb.boxStatusView(sb.parseBoxStatus(hw), { environment: "staging", ledger: "staging", now: NOW, version: "0.15.3", keysPage: true });
  assert.equal(sb.boxDot(st, "staging").state, "green");
});

test("grey never sounds like passed: an old file, an unreadable one", () => {
  const old = sb.boxStatusView(sb.parseBoxStatus(file({ written_at: "2026-12-24T06:20:00Z" })), { environment: "dev", ledger: "dev", now: NOW, version: "0.15.3", keysPage: true });
  assert.deepEqual(old.lines, [["grey", "Last checked 24 Dec, 06:20 UTC."], ["grey", "No new result since then. This page looks again every minute."]]);
  assert.deepEqual(sb.boxStatusView(null, { environment: "dev", ledger: "dev", now: NOW, version: "0.15.3", keysPage: true }).lines,
    [["grey", "Not checked right now. Wait for green before you connect a key."]]);
  // Other pages: the same, without "this page".
  assert.deepEqual(other(null).lines, [["grey", "Not checked right now. Wait for green before you connect a key on the keys page."]]);
  // v14: the unreadable line names green only as what to wait for ("Wait for green"), never as a state reached.
  for (const v of [old, other(null)]) {
    for (const [, t] of v.lines) {
      assert.ok(!/pass|ok\b|fine/i.test(t), t);
      assert.ok(!/green/i.test(t.replace(/\bWait for green\b/, "")), t);
    }
  }
});
