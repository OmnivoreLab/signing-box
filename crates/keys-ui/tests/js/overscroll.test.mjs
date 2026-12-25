// The page doesn't bounce at its edges (the Mac's overscroll pulled the page and the sticky top bar down), as the app:
// html and body both say overscroll-behavior: none, once, and no later rule sets it back for them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const css = (name) => readFileSync(new URL(`../../assets/${name}`, import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");

test("style.css: html and body have overscroll-behavior none, exactly once", () => {
  const s = css("style.css");
  assert.equal(s.split("html,body{overscroll-behavior:none}").length, 2);
});

test("no stylesheet of the page sets overscroll-behavior on html or body to anything else", () => {
  for (const f of ["style.css", "light.css", "brand.css", "sidebar.css", "toast.css"]) {
    const s = css(f);
    for (const m of s.matchAll(/([^{}]+)\{([^}]*overscroll-behavior[^}]*)\}/g)) {
      const sel = m[1].trim();
      const sels = sel.split(",").map((x) => x.trim());
      if (!sels.some((x) => x === "html" || x === "body" || x === ":root")) continue;
      assert.match(m[2], /overscroll-behavior\s*:\s*none/, `${f}: ${sel} sets overscroll-behavior to something other than none`);
    }
  }
});
