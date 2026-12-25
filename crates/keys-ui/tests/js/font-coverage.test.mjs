// Every character the keys page can show is one its font file draws (the Latin subset's unicode-range). Comments are
// left out; everything else in the page's files counts: string literals, the HTML's text and attributes, CSS content.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const A = new URL("../../assets/", import.meta.url);
const read = (f) => readFileSync(new URL(f, A), "utf8");

/** The font file's coverage: U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, U+2212, U+2215, U+FEFF, U+FFFD. */
const RANGES = [[0x0000, 0x00ff], [0x0131, 0x0131], [0x0152, 0x0153], [0x02bb, 0x02bc], [0x02c6, 0x02c6], [0x02da, 0x02da], [0x02dc, 0x02dc],
  [0x0304, 0x0304], [0x0308, 0x0308], [0x0329, 0x0329], [0x2000, 0x206f], [0x20ac, 0x20ac], [0x2122, 0x2122], [0x2191, 0x2191], [0x2193, 0x2193],
  [0x2212, 0x2212], [0x2215, 0x2215], [0xfeff, 0xfeff], [0xfffd, 0xfffd]];
const covered = (cp) => RANGES.some(([a, b]) => cp >= a && cp <= b);
/** Each character outside the coverage, with its line. */
function outside(text) {
  const out = [];
  text.split("\n").forEach((line, i) => {
    for (const ch of line) if (!covered(ch.codePointAt(0))) out.push(`line ${i + 1}: U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")} in ${line.trim().slice(0, 80)}`);
  });
  return out;
}

/**
 * A script without its comments; strings, template literals and regular expressions are kept whole (a "//" inside them is
 * no comment). Line breaks are kept, so line numbers stay right. A "/" is a regular expression after an operator, an
 * opening bracket, a comma or semicolon, or return/typeof/case; else a division.
 */
function withoutComments(src) {
  let out = "";
  let prev = "";
  let i = 0;
  while (i < src.length) {
    const c = src[i], d = src[i + 1];
    if (c === "/" && d === "/") {
      while (i < src.length && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && d === "*") {
      const end = src.indexOf("*/", i + 2);
      const stop = end < 0 ? src.length : end + 2;
      out += src.slice(i, stop).replace(/[^\n]/g, " ");
      i = stop;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") {
      let j = i + 1;
      while (j < src.length && src[j] !== c && (c === "`" || src[j] !== "\n")) j += src[j] === "\\" ? 2 : 1;
      out += src.slice(i, j + 1);
      i = j + 1;
      prev = c;
      continue;
    }
    if (c === "/" && (prev === "" || "(,=:[!&|?{};+-*%<>~^".includes(prev) || /\b(return|typeof|case|in|of)$/.test(out.trimEnd()))) {
      let j = i + 1;
      let cls = false;
      while (j < src.length && src[j] !== "\n" && (cls || src[j] !== "/")) {
        if (src[j] === "\\") j++;
        else if (src[j] === "[") cls = true;
        else if (src[j] === "]") cls = false;
        j++;
      }
      if (src[j] === "/") {
        out += src.slice(i, j + 1);
        i = j + 1;
        prev = "/";
        continue;
      }
    }
    out += c;
    if (!/\s/.test(c)) prev = c;
    i++;
  }
  return out;
}
const withoutCssComments = (css) => css.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
/** HTML without comments, its numeric character references written out (as the browser shows them). */
const htmlShown = (html) => html.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\n]/g, " "))
  .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#([0-9]+);/g, (_, n) => String.fromCodePoint(Number(n)));

/**
 * The popup rows' marks ("✗" for a failed row, "✓" for a passed one) are only a data attribute of the svg that
 * draws the mark (sidebar-dom.test.mjs): never shown as text. Each is left out once, exactly where it stands.
 */
const NOT_SHOWN = { "sidebar.js": ['[text, "red", "✗", "FAILED", W.failed[id]]', '[text, "green", "✓", "passed"]'] };

const files = readdirSync(A).filter((f) => /\.(js|html|css)$/.test(f)).sort();

test("the comment stripper keeps strings and regular expressions, drops both kinds of comment", () => {
  assert.equal(withoutComments('a = "x // y"; // gone\nb = /\\/\\/[/]/.test(s); /* gone */ c = `t // u`;'),
    'a = "x // y"; \nb = /\\/\\/[/]/.test(s);            c = `t // u`;');
  assert.equal(withoutComments("x = a / b; // →\ny = (c) / 2 / d;"), "x = a / b; \ny = (c) / 2 / d;");
});

test("every character the keys page can show is in its font file's coverage (comments aside)", () => {
  assert.ok(files.includes("app.js") && files.includes("index.html") && files.includes("style.css"), files.join(" "));
  const found = [];
  for (const f of files) {
    let text = read(f);
    text = f.endsWith(".js") ? withoutComments(text) : f.endsWith(".css") ? withoutCssComments(text) : htmlShown(text);
    for (const s of NOT_SHOWN[f] || []) {
      assert.equal(text.split(s).length - 1, 1, f + ": " + s);
      text = text.replace(s, "");
    }
    for (const o of outside(text)) found.push(f + " " + o);
  }
  assert.deepEqual(found, []);
});

test("the characters that were outside the coverage are gone from what the page shows", () => {
  // The limits summary's arrow, the two CSS check marks, the popup's marks as text.
  const shown = files.map((f) => [f, f.endsWith(".js") ? withoutComments(read(f)) : f.endsWith(".css") ? withoutCssComments(read(f)) : htmlShown(read(f))]);
  for (const [f, t] of shown) {
    assert.ok(!t.includes("→"), f + ": an arrow");
    assert.ok(!t.includes("←"), f + ": a back arrow");
    assert.ok(!t.includes("≥"), f + ": a greater-or-equal sign");
    if (f.endsWith(".css")) assert.ok(!t.includes("✓"), f + ": a check mark");
  }
});
