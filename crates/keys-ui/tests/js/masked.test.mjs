// Secret fields never show a secret in clear (keys-page ruling: no type=password, and no clear text on any browser).
// These force the fallback path (a browser without -webkit-text-security) and drive a field the way browsers do:
// the browser edits the shown text and moves the caret, then fires input; the field must hold only dots afterwards.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as core from "../../assets/core.js";

const M = core.MASK;
const onlyDots = (v) => [...v].every((ch) => ch === M);

/** A minimal text input: value, selection, listeners; `type`, `paste`, `del` act as the browser does before input. */
function fakeInput() {
  const on = {};
  const el = {
    value: "",
    selectionStart: 0,
    selectionEnd: 0,
    painted: [], // every value the field held when an event handler returned (what could be painted)
    addEventListener: (k, f) => (on[k] = on[k] || []).push(f),
    setSelectionRange(a, b) { this.selectionStart = a; this.selectionEnd = b; },
    fire(k, e = {}) { for (const f of on[k] || []) f(e); this.painted.push(this.value); },
    edit(text, from = this.selectionStart, to = this.selectionEnd, e = {}) {
      this.value = this.value.slice(0, from) + text + this.value.slice(to);
      this.setSelectionRange(from + text.length, from + text.length);
      this.fire("input", e);
    },
    select(a, b) { this.setSelectionRange(a, b); },
  };
  return el;
}

test("fallback: typing, paste, backspace, delete, replace and cut keep only dots and the right secret", () => {
  const el = fakeInput();
  const f = core.maskedField(el, false);
  assert.equal(f.native, false);
  for (const ch of "s3cr") el.edit(ch);
  assert.equal(f.value, "s3cr");
  el.edit("ET-PASTED"); // a paste at the end
  assert.equal(f.value, "s3crET-PASTED");
  el.select(2, 2); el.edit("", 1, 2); // backspace over "3"
  assert.equal(f.value, "scrET-PASTED");
  el.select(0, 0); el.edit("", 0, 1); // delete forward over "s"
  assert.equal(f.value, "crET-PASTED");
  el.select(2, 5); el.edit("xy"); // replace "ET-" with "xy"
  assert.equal(f.value, "crxyPASTED");
  el.select(0, 4); el.edit(""); // cut
  assert.equal(f.value, "PASTED");
  el.select(0, 6); el.edit("Z"); // select all, type
  assert.equal(f.value, "Z");
  assert.ok(el.painted.every(onlyDots), "a clear character stayed in the field: " + el.painted.find((v) => !onlyDots(v)));
  assert.equal(el.value, M);
  f.clear();
  assert.equal(f.value, "");
  assert.equal(el.value, "");
});

for (const native of [false, true]) {
  test(`input-method composition is refused (${native ? "native" : "fallback"}): the field is unchanged and the line is shown`, () => {
    const el = fakeInput();
    let blurred = 0;
    el.blur = () => blurred++;
    const said = [];
    const f = core.maskedField(el, native, (t) => said.push(t));
    if (native) { el.value = "ab"; el.setSelectionRange(2, 2); } else { el.edit("a"); el.edit("b"); }
    const shownBefore = el.value;
    el.fire("compositionstart");
    assert.deepEqual(said, ["Type this with a standard keyboard layout."]);
    assert.equal(core.NO_COMPOSING, "Type this with a standard keyboard layout.");
    assert.equal(blurred, 1, "the field is left so the composition ends");
    el.edit("k", 2, 2, { isComposing: true }); // a candidate the browser put in anyway
    assert.equal(el.value, shownBefore, "a candidate stayed in the field");
    el.edit("か", 2, 2, { isComposing: true });
    assert.equal(el.value, shownBefore);
    el.edit("か", 2, 2); // the commit (input before compositionend)
    el.fire("compositionend");
    assert.equal(el.value, shownBefore, "the committed text stayed");
    assert.equal(f.value, "ab");
    assert.ok(el.painted.every((v) => !/[kか]/.test(v)), "a composed character was left in the field");
    // After the refusal, ordinary typing works again.
    el.edit("c");
    assert.equal(f.value, "abc");
  });
}

test("fallback: characters outside the BMP (two code units) stay whole", () => {
  const el = fakeInput();
  const f = core.maskedField(el, false);
  el.edit("x😀y");
  assert.equal(f.value, "x😀y");
  el.select(3, 3); el.edit("", 1, 3); // the browser deletes the whole pair
  assert.equal(f.value, "xy");
  assert.ok(onlyDots(el.value));
});

test("native masking: the field holds its value as any field does (the browser draws dots)", () => {
  const el = fakeInput();
  const f = core.maskedField(el, true);
  el.value = "pasted";
  assert.equal(f.value, "pasted");
  f.clear();
  assert.equal(el.value, "");
});

test("app.js: secrets are read only through maskedField, and never reach an attribute, URL, log or storage", () => {
  const app = readFileSync(new URL("../../assets/app.js", import.meta.url), "utf8");
  const html = readFileSync(new URL("../../assets/index.html", import.meta.url), "utf8");
  assert.match(app, /const NATIVE_MASK = Boolean\(window\.CSS && CSS\.supports && CSS\.supports\("-webkit-text-security", "disc"\)\);/);
  for (const id of ["old-code", "connect-secret", "connect-passphrase"]) {
    assert.ok(app.includes(`core.maskedField($("${id}"), NATIVE_MASK, (t) => say(`), id);
    assert.ok(!new RegExp(`\\$\\("${id}"\\)\\.value`).test(app), id + " read directly");
    // No name: a native form submission can never carry it into a URL.
    assert.match(html, new RegExp(`<input id="${id}" type="text" class="masked" autocomplete="off" spellcheck="false" autocapitalize="off">`));
  }
  const secretish = /secrets\.|oldCode|passphrase|\bsecret\b/;
  for (const line of app.split("\n")) {
    if (/setAttribute|dataset|Storage\.|localStorage|sessionStorage|indexedDB|document\.cookie|console\.|location\.|history\./.test(line)) {
      assert.ok(!secretish.test(line), "a secret next to an attribute/URL/log/storage sink: " + line.trim());
    }
  }
  assert.ok(!/console\./.test(app), "app.js logs");
  assert.match(html, /<form id="connect-form"[^>]*>/);
  assert.ok(!/<form id="connect-form"[^>]*\baction=/.test(html), "the connect form has an action");
});
