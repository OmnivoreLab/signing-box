// The public status file (/box/status.json) the sidebar reads: its EXACT fields, at every level, so a new field gets in
// only on purpose. Every field the file may carry is shown by the popup, except fact, which must be exactly {}.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as sb from "../../assets/sidebar.js";

const TOP_V1 = ["v", "environment", "box_version", "written_at", "checks", "fact"];
const TOP_V2 = [...TOP_V1, "values"];
const CHECK_KEYS = ["id", "result", "checked_at", "interval_s"];
const CHECK_IDS = ["hardware", "version", "keys_page", "box", "release_rule", "log", "release_log"];
const VALUE_KEYS = [
  "release_seq", "release_pcr0", "attested_pcr0", "tls_spki_sha256", "record_key_id", "attestation_root_sha256", "trust_root",
  "log_head_seq", "log_head_hash", "key_set_version", "box_seen_at", "log_seen_at", "cert_sha256", "cert_not_after", "cert_seen_at",
];

const H = "a".repeat(64), P = "b".repeat(96);
const ck = (id, result = "ok") => ({ id, result, checked_at: "2026-12-24T06:30:00Z", interval_s: 60 });
const v1 = () => ({
  v: 1, environment: "dev", box_version: "0.15.3", written_at: "2026-12-24T06:30:30Z",
  checks: CHECK_IDS.map((id) => ck(id, id === "hardware" ? "test_box" : "ok")), fact: {},
});
const v2 = () => ({ ...v1(), v: 2, values: {
  release_seq: 88, release_pcr0: P, attested_pcr0: P, tls_spki_sha256: H, record_key_id: H, attestation_root_sha256: H, trust_root: H,
  log_head_seq: 106, log_head_hash: H, key_set_version: 1, box_seen_at: "2026-12-24T06:30:00Z", log_seen_at: "2026-12-24T06:30:00Z",
  cert_sha256: H, cert_not_after: "2027-03-01T00:00:00Z", cert_seen_at: "2026-12-24T06:30:00Z" } });

test("the exact lists: the good v1 and v2 files have exactly these fields and parse", () => {
  assert.deepEqual(Object.keys(v1()).sort(), [...TOP_V1].sort());
  assert.deepEqual(Object.keys(v2()).sort(), [...TOP_V2].sort());
  assert.deepEqual(Object.keys(v2().values).sort(), [...VALUE_KEYS].sort());
  for (const c of v1().checks) assert.deepEqual(Object.keys(c).sort(), [...CHECK_KEYS].sort());
  assert.notEqual(sb.parseBoxStatus(v1()), null);
  assert.notEqual(sb.parseBoxStatus(v2()), null);
});

test("one extra field at any level refuses the whole file", () => {
  assert.equal(sb.parseBoxStatus({ ...v1(), extra: 1 }), null, "top level v1");
  assert.equal(sb.parseBoxStatus({ ...v2(), extra: 1 }), null, "top level v2");
  assert.equal(sb.parseBoxStatus({ ...v1(), values: v2().values }), null, "values in a v1 file");
  const c = v1(); c.checks[0] = { ...c.checks[0], extra: 1 };
  assert.equal(sb.parseBoxStatus(c), null, "a check");
  const w = v2(); w.values = { ...w.values, extra: 1 };
  assert.equal(sb.parseBoxStatus(w), null, "values");
});

test("a missing field at any level refuses the whole file", () => {
  for (const k of TOP_V2) {
    const j = v2(); delete j[k];
    assert.equal(sb.parseBoxStatus(j), null, `top level without ${k}`);
  }
  for (const k of VALUE_KEYS) {
    const j = v2(); delete j.values[k];
    assert.equal(sb.parseBoxStatus(j), null, `values without ${k}`);
  }
  for (const k of CHECK_KEYS) {
    const j = v1(); delete j.checks[1][k];
    assert.equal(sb.parseBoxStatus(j), null, `a check without ${k}`);
  }
});

test("only the known check ids, each at most once", () => {
  assert.equal(sb.parseBoxStatus({ ...v1(), checks: [ck("anchors")] }), null, "an unknown id");
  assert.equal(sb.parseBoxStatus({ ...v1(), checks: [ck("version"), ck("version")] }), null, "an id twice");
});

test("fact is shown nowhere, so it must be exactly {}", () => {
  assert.notEqual(sb.parseBoxStatus({ ...v1(), fact: {} }), null);
  for (const fact of [{ release_seq: 12 }, { pcr0: P }, { version: "0.15.3" }, { x: 1 }, null, [], "x"]) {
    assert.equal(sb.parseBoxStatus({ ...v1(), fact }), null, JSON.stringify(fact));
  }
});
