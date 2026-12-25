// theme.js: the app's choice from its cookie, the same file on every Caphub page. Run in a stand-in document, as the
// browser runs it: a classic script, before the first paint.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const SRC = fs.readFileSync(new URL("../../assets/theme.js", import.meta.url), "utf8");

/** Runs theme.js on `host` with `cookie`; returns the page's data-theme, and a way to change the cookie and come back. */
function run(host, cookie, { environment } = {}) {
  const attrs = {};
  const on = {};
  const doc = {
    cookie,
    visibilityState: "visible",
    documentElement: { getAttribute: (k) => (k in attrs ? attrs[k] : null), setAttribute: (k, v) => (attrs[k] = String(v)) },
    currentScript: { dataset: environment === undefined ? {} : { environment } },
    addEventListener: (t, f) => (on[t] = f),
  };
  vm.runInNewContext(SRC, { document: doc, location: { hostname: host } });
  return {
    get theme() { return attrs["data-theme"]; },
    back(c) { doc.cookie = c; on.visibilitychange(); },
  };
}

test("light, dark, missing: the app's choice, dark by default", () => {
  assert.equal(run("keys.capcore.dev", "caphub_theme=light").theme, "light");
  assert.equal(run("keys.capcore.dev", "a=1; caphub_theme=dark; b=2").theme, "dark");
  assert.equal(run("keys.capcore.dev", "").theme, "dark");
  assert.equal(run("keys.capcore.dev", "other=light").theme, "dark");
});

test("two cookies of the same name, or anything else: dark", () => {
  assert.equal(run("keys.capcore.dev", "caphub_theme=light; caphub_theme=light").theme, "dark");
  assert.equal(run("keys.capcore.dev", "caphub_theme=light; caphub_theme=dark").theme, "dark");
  for (const v of ["LIGHT", "light ", "lightx", "", "<script>alert(1)</script>", "\"light\"", "%6Cight", "dark\u0000"]) {
    assert.equal(run("keys.capcore.dev", "caphub_theme=" + v).theme, "dark", JSON.stringify(v));
  }
  // A cookie ends at ";" (as the browser keeps them, and as the box reads its own): "light;x" is the cookie light, then
  // another one without a name.
  assert.equal(run("keys.capcore.dev", "caphub_theme=light;x").theme, "light");
  // The value is only compared: nothing of it ever reaches the page.
  const r = run("keys.capcore.dev", "caphub_theme=<b>x</b>");
  assert.equal(r.theme, "dark");
});

test("each environment reads its own cookie; staging never production's; an unknown host reads none", () => {
  assert.equal(run("keys-staging.caphub.app", "caphub_theme_staging=light").theme, "light");
  assert.equal(run("keys-staging.caphub.app", "caphub_theme=light").theme, "dark");
  assert.equal(run("keys.caphub.app", "caphub_theme=light").theme, "light");
  assert.equal(run("keys.caphub.app", "caphub_theme_staging=light").theme, "dark");
  assert.equal(run("ledger.capcore.dev", "caphub_theme=light").theme, "light");
  for (const h of ["keys.example.com", "caphub.app", "KEYS.caphub.app", "toString", "__proto__"]) {
    assert.equal(run(h, "caphub_theme=light; caphub_theme_staging=light").theme, "dark", h);
  }
  // A page on another host names its environment on the script tag; anything but the three names counts as none.
  assert.equal(run("docs.example.org", "caphub_theme_staging=light", { environment: "staging" }).theme, "light");
  assert.equal(run("docs.example.org", "caphub_theme=light", { environment: "prod" }).theme, "dark");
  assert.equal(run("docs.example.org", "caphub_theme=light", { environment: "constructor" }).theme, "dark");
});

test("an open page follows when the tab comes back", () => {
  const r = run("keys.capcore.dev", "caphub_theme=dark");
  assert.equal(r.theme, "dark");
  r.back("caphub_theme=light");
  assert.equal(r.theme, "light");
  r.back("caphub_theme=nonsense");
  assert.equal(r.theme, "dark");
});

test("the file writes nothing and reads nothing else", () => {
  assert.ok(!/document\.cookie\s*=(?!=)/.test(SRC), "never sets a cookie");
  for (const w of ["localStorage", "sessionStorage", "innerHTML", "fetch(", "XMLHttpRequest", "eval(", "matchMedia", "prefers-color-scheme"]) {
    assert.ok(!SRC.includes(w), w);
  }
});
