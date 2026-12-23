// Every refusal and box error the page can show is in plain words, never a raw reason or code (keys-page rule:
// "every error in plain words, never a raw code"). The lists come from pb-formats' schemas, so a new reason or
// code without a sentence fails here.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as core from "../../assets/core.js";

const schema = (n) => JSON.parse(readFileSync(new URL("../../../pb-formats/schemas/" + n, import.meta.url), "utf8"));
const collect = (s, key) => {
  const out = new Set();
  JSON.stringify(s, (k, v) => {
    if (k === key && v && typeof v === "object") {
      for (const x of v.enum || []) out.add(x);
      if (typeof v.const === "string") out.add(v.const);
    }
    if (k === "enum" && Array.isArray(v) && v.every((x) => /^[a-z0-9_]+$/.test(x))) for (const x of v) out.add(x);
    return v;
  });
  return out;
};
const reasons = new Set(
  ["api.RegistrationOutcome.schema.json", "api.StatementOutcome.schema.json", "api.RuleBookOutcome.schema.json"]
    .flatMap((n) => [...collect(schema(n), "reason")])
    .filter((r) => r !== "accepted" && r !== "refused"),
);
const codes = collect(schema("api.ApiError.schema.json"), "code");

const isSentence = (t) => /^[A-Z].*[.]$/.test(t) && !/\b[a-z]+_[a-z_]+\b/.test(t);

test("every refusal reason in the schemas has its own plain sentence", () => {
  assert.ok(reasons.size >= 29, "reasons read from the schemas: " + reasons.size);
  const fallback = core.plainRefusal({ reason: "zz_not_a_reason" });
  for (const r of reasons) {
    const t = core.plainRefusal({ reason: r, detail: "x_y", code: "x_y" });
    assert.ok(isSentence(t), r + " → " + t);
    assert.notEqual(t, fallback, r + " has no sentence of its own");
    assert.ok(!r.includes("_") || !t.includes(r), r + " shown raw");
  }
});

test("every box error code in the schema has its own plain sentence", () => {
  assert.ok(codes.size >= 13, "codes read from the schema: " + codes.size);
  for (const c of codes) {
    const t = core.plainApiError({ v: 1, code: c, detail: "raw_detail" }, 409);
    assert.ok(isSentence(t), c + " → " + t);
    assert.ok((!c.includes("_") || !t.includes(c)) && !t.includes("raw_detail"), c + " shown raw");
  }
});

test("unknown reasons, codes and bodies fall back to a plain sentence, never the raw value", () => {
  for (const r of [{ reason: "brand_new_reason" }, {}, null, { reason: 7 }]) {
    const t = core.plainRefusal(r);
    assert.ok(isSentence(t) && !t.includes("brand_new_reason"), JSON.stringify(r) + " → " + t);
  }
  for (const [b, s] of [[{ code: "brand_new_code" }, 400], [null, 502], ["<html>", 500], [{}, 404]]) {
    const t = core.plainApiError(b, s);
    assert.ok(isSentence(t) && !t.includes("brand_new_code"), JSON.stringify(b) + " → " + t);
  }
});

test("an expired registration challenge reads with exactly the agreed wording", () => {
  assert.equal(core.plainRefusal({ reason: "challenge_expired" }), "This took too long. Start again: nothing was registered.");
  assert.equal(core.TOOK_TOO_LONG, "This took too long. Start again: nothing was registered.");
  assert.equal(core.UNUSED_PASSKEY, "Your device may list an unused Caphub trading key; you can delete it.");
});

test("a key-check detail is shown only as a whole sentence, never as a code", () => {
  assert.equal(
    core.plainRefusal({ reason: "key_check_failed", detail: "withdrawals are enabled" }),
    "The exchange key didn't pass the box's checks. Withdrawals are enabled.",
  );
  assert.equal(core.plainRefusal({ reason: "key_check_failed", detail: "ip_not_restricted" }), "The exchange key didn't pass the box's checks.");
  assert.equal(core.plainRefusal({ reason: "exchange_rejected", code: "10003" }), "The exchange refused this key.");
});

test("passkey and network errors by name, and only those", () => {
  for (const n of ["NotAllowedError", "AbortError", "SecurityError", "NotSupportedError", "ConstraintError"]) {
    assert.ok(isSentence(core.plainDeviceError({ name: n, message: "raw" })), n);
  }
  assert.ok(isSentence(core.plainDeviceError(new TypeError("Failed to fetch"))));
  assert.equal(core.plainDeviceError(new Error("this page's own reason")), null);
  assert.equal(core.plainDeviceError({ name: "InvalidStateError" }), null); // the page words this one itself
});

test("a restart always makes a fresh recovery code (never an earlier one)", () => {
  const seen = new Set();
  for (let i = 0; i < 200; i++) {
    const c = core.recoveryCode(crypto.getRandomValues(new Uint8Array(16)));
    assert.ok(!seen.has(c), "a code came back");
    seen.add(c);
  }
});

test("app.js: the recovery code is only ever freshly generated or cleared, and never stored", () => {
  const app = readFileSync(new URL("../../assets/app.js", import.meta.url), "utf8");
  const sets = [...app.matchAll(/\bpendingCode\s*=(?!=)\s*([^;]+);/g)].map((m) => m[1].trim());
  assert.ok(sets.length >= 2, "assignments found: " + sets.length);
  for (const v of sets) assert.ok(v === "core.recoveryCode(random(16))" || v === "null", "pendingCode = " + v);
  for (const line of app.split("\n").filter((l) => /Storage\.|indexedDB|document\.cookie/.test(l))) {
    assert.ok(!/pendingCode|oldCode|recovery|old-code/i.test(line), "a storage line touches the code: " + line.trim());
  }
  // A restart re-enters through newCode() (a fresh code) or leaves the page (memory gone).
  assert.match(app, /function startAgain\(\) \{\n  if \(link\) return leave\(/);
  assert.match(app, /function offerStartAgain\(\) \{\n  clearHop\(\);\n  pendingReg = null;\n  pendingCode = null;/);
});

test("an_ended_visit_says_what_to_do_and_never_looks_like_a_refusal_of_the_key", () => {
  assert.equal(core.plainApiError(null, 403), core.VISIT_ENDED);
  assert.match(core.VISIT_ENDED, /Nothing was changed\. Go back to PB/);
});

test("the box's busy answer says what happened and that nothing changed", () => {
  assert.equal(
    core.plainApiError({ code: "busy" }, 503),
    "The box couldn't finish a check just now (for example it couldn't reach the ledger). Nothing was changed by this attempt. Try again in a minute.",
  );
});
