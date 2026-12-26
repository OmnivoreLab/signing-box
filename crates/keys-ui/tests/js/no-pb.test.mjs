// No one knows what "PB" is, so no text the page can show says it: every string in
// index.html (text and attributes) and every string literal of app.js, core.js, sidebar.js and toast.js. Names in code
// and addresses stay (they aren't shown). And the errors, which go as a 4 s toast, are short: at most about 110 characters.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import * as core from "../../assets/core.js";

const A = new URL("../../assets/", import.meta.url);
const read = (f) => fs.readFileSync(new URL(f, A), "utf8");
// Comments out; then the strings (double-quoted, single-quoted, template) and, in the HTML, text and attribute values.
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/<!--[\s\S]*?-->/g, "").replace(/(^|[^:"'`\\])\/\/[^\n]*/g, "$1");
const literals = (s) => [...strip(s).matchAll(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`/g)].map((m) => m[0]);
const htmlTexts = (s) => [...strip(s).matchAll(/>([^<]+)</g)].map((m) => m[1]).concat(literals(s));

test("no text the page can show says PB", () => {
  const found = [];
  for (const t of htmlTexts(read("index.html"))) if (/\bPB\b/.test(t)) found.push("index.html: " + t.trim().slice(0, 80));
  for (const f of ["app.js", "core.js", "sidebar.js", "toast.js"]) {
    for (const t of literals(read(f))) if (/\bPB\b/.test(t)) found.push(f + ": " + t.slice(0, 80));
  }
  assert.deepEqual(found, []);
});

test("the way back says Caphub", () => {
  assert.match(read("index.html"), /<\/svg> Back to Caphub<\/a>/);
  // v15: the header's link is the one way back on every screen (no #review-back, no Done #again).
  assert.equal(read("index.html").split("Back to Caphub").length - 1, 1);
  assert.doesNotMatch(read("index.html"), /id="review-back"|id="again"/);
  assert.equal(core.leavingScreen("attach_to_tenant").text, "Taking you back to Caphub");
});

test("the errors are readable in a toast's 4 s: at most 110 characters, no jargon", () => {
  const texts = [core.NOT_MADE_HERE, core.OTHER_ACCOUNT, core.VISIT_ENDED, core.NO_ANSWER_TEXT, core.LINK_EXPIRED, core.TOOK_TOO_LONG,
    core.withLostKey(core.plainDeviceError({ name: "NotAllowedError" }))];
  for (const n of ["NotAllowedError", "AbortError", "SecurityError", "NotSupportedError", "ConstraintError", "NetworkError"]) texts.push(core.plainDeviceError({ name: n }));
  for (const r of ["unknown_identity", "challenge_mismatch", "rule_book_version_mismatch", "registration_exists", "bad_recovery_code", "internal", "nothing_known"]) {
    texts.push(core.plainRefusal({ reason: r }));
  }
  for (const d of ["no_rule_book", "exchange_host_not_approved", "waiting_period"]) texts.push(core.plainRefusal({ reason: "key_check_failed", detail: d }));
  for (const c of ["malformed", "not_found", "registration_in_flight", "busy", "outcome_unknown"]) texts.push(core.plainApiError({ code: c }, 400));
  texts.push(core.plainApiError(null, 403), core.plainApiError(null, 500));
  for (const t of texts) {
    assert.ok(t.length <= 110, `${t.length}: ${t}`);
    for (const w of [/\btenant\b/i, /challenge/i, /one-time link/i, /\bPB\b/, /rule book/i, /statement/i, /\bid\b/i, /\bchain\b/i, /request/i]) assert.ok(!w.test(t), `${w} in: ${t}`);
  }
  // The one shown at sign-in (the one place where the recovery hint is the only way on).
  // v14: its own two sentences, the way on to recovery included.
  assert.equal(core.withLostKey(core.plainDeviceError({ name: "NotAllowedError" })),
    "Not confirmed on your device. Try again, or recover a lost trading key in Caphub's Settings.");
  // Every other device text keeps the general rule: "Try again." gives way to the recovery hint.
  assert.equal(core.withLostKey(core.plainDeviceError({ name: "AbortError" })),
    "The prompt closed. " + core.LOST_KEY);
});
