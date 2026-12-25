// sidebar.js in a stand-in document: the popup's rows draw their marks as svg icons (never a character), and the popup is
// modal (the rest of the page inert and hidden from screen readers while it is open, the focus kept inside, put back on
// close).
import { test } from "node:test";
import assert from "node:assert/strict";
import * as sb from "../../assets/sidebar.js";

const SVG_NS = "http://www.w3.org/2000/svg";

// ---------------------------------------------------------------- a small stand-in document

class Text {
  constructor(t) { this.data = String(t); this.parentNode = null; }
  get textContent() { return this.data; }
}
/** Selector lists of tag names and [attribute] only, as sidebar.js uses them. */
const matches = (e, sel) => sel.split(",").map((s) => s.trim()).some((s) =>
  s.startsWith("[") ? e.hasAttribute(s.slice(1, -1)) : e.localName === s);
class El {
  constructor(tag, ns = null) {
    this.localName = ns === SVG_NS ? tag : tag.toLowerCase();
    this.tagName = ns === SVG_NS ? tag : tag.toUpperCase();
    this.namespaceURI = ns;
    this.attrs = new Map();
    this.childNodes = [];
    this.parentNode = null;
    this.on = {};
    this.disabled = false;
  }
  setAttribute(k, v) { this.attrs.set(k, String(v)); }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
  hasAttribute(k) { return this.attrs.has(k); }
  removeAttribute(k) { this.attrs.delete(k); }
  get id() { return this.getAttribute("id") || ""; }
  get hidden() { return this.hasAttribute("hidden"); }
  set hidden(v) { if (v) this.setAttribute("hidden", ""); else this.removeAttribute("hidden"); }
  get className() { return this.getAttribute("class") || ""; }
  set className(v) { this.setAttribute("class", v); }
  get href() { return this.getAttribute("href") || ""; }
  set href(v) { this.setAttribute("href", v); }
  get classList() {
    const list = () => this.className.split(/\s+/).filter(Boolean);
    const set = (l) => (this.className = l.join(" "));
    return {
      add: (...c) => set([...new Set([...list(), ...c])]),
      remove: (...c) => set(list().filter((x) => !c.includes(x))),
      toggle: (c, f) => ((f ?? !list().includes(c)) ? set([...new Set([...list(), c])]) : set(list().filter((x) => x !== c))),
      contains: (c) => list().includes(c),
    };
  }
  get children() { return this.childNodes.filter((n) => n instanceof El); }
  get textContent() { return this.childNodes.map((n) => n.textContent).join(""); }
  set textContent(v) { this.replaceChildren(...(String(v) === "" ? [] : [String(v)])); }
  insert(at, kids) {
    const nodes = kids.map((x) => (typeof x === "string" ? new Text(x) : x));
    for (const n of nodes) {
      if (n.parentNode) n.parentNode.childNodes.splice(n.parentNode.childNodes.indexOf(n), 1);
      n.parentNode = this;
    }
    this.childNodes.splice(at, 0, ...nodes);
  }
  append(...k) { this.insert(this.childNodes.length, k); }
  prepend(...k) { this.insert(0, k); }
  replaceChildren(...k) {
    for (const n of this.childNodes) n.parentNode = null;
    this.childNodes = [];
    this.append(...k);
  }
  contains(n) {
    for (let x = n; x; x = x.parentNode) if (x === this) return true;
    return false;
  }
  closest(sel) {
    for (let x = this; x instanceof El; x = x.parentNode) if (matches(x, sel)) return x;
    return null;
  }
  all() { return this.children.flatMap((c) => [c, ...c.all()]); }
  querySelectorAll(sel) { return this.all().filter((e) => matches(e, sel)); }
  addEventListener(t, f) { (this.on[t] ||= []).push(f); }
  /** As a browser: an element inside an inert or hidden subtree takes no focus. */
  focus() {
    if (this.closest("[inert]") || this.closest("[hidden]")) return;
    doc.activeElement = this;
  }
}

let doc;
const win = {};
function fire(listeners, ev) {
  for (const f of listeners || []) f(ev);
  return ev;
}
const event = (o = {}) => ({ defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, stopPropagation() {}, ...o });

const NOW = Date.now();
const iso = (t) => new Date(t).toISOString().replace(/\.\d{3}Z$/, "Z");
const ck = (id, result) => ({ id, result, checked_at: iso(NOW - 30000), interval_s: 60 });
/** A fresh staging file: every check passed but the keys page's. */
const FILE = {
  v: 1, environment: "staging", box_version: "0.15.3", written_at: iso(NOW - 20000),
  checks: [ck("hardware", "ok"), ck("version", "ok"), ck("keys_page", "failed"), ck("box", "ok"), ck("release_rule", "ok"), ck("log", "ok"), ck("release_log", "ok")],
  fact: {},
};
const STATUS = "https://ledger-staging.caphub.app/box/status.json";

/** The page before the sidebar: a header with a button, main with a link, one element already inert, one aria-hidden="false". */
function page() {
  const body = new El("body");
  doc = {
    body, activeElement: body, visibilityState: "hidden",
    createElement: (t) => new El(t),
    createElementNS: (ns, t) => new El(t, ns),
    getElementById: (id) => [body, ...body.all()].find((e) => e.id === id) || null,
    addEventListener() {},
  };
  for (const k of Object.keys(win)) delete win[k];
  const bytes = new TextEncoder().encode(JSON.stringify(FILE));
  const globals = {
    document: doc,
    location: { href: "https://keys-staging.caphub.app/" },
    addEventListener: (t, f) => (win[t] ||= []).push(f),
    fetch: async () => ({
      ok: true, redirected: false, headers: { get: () => "application/json" },
      body: { getReader: () => { let done = false; return { read: async () => (done ? { done: true } : ((done = true), { done: false, value: bytes })), cancel: async () => {} }; } },
    }),
  };
  for (const [k, v] of Object.entries(globals)) Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
  const header = new El("header");
  const menu = new El("button");
  header.append(menu);
  const main = new El("main");
  const link = new El("a");
  link.href = "/x";
  main.append(link);
  const already = new El("div");
  already.setAttribute("inert", "");
  const shown = new El("p");
  shown.setAttribute("aria-hidden", "false");
  body.append(header, main, already, shown);
  // The live dot's timer is not needed here: no interval is left running.
  const realInterval = globalThis.setInterval;
  globalThis.setInterval = () => 0;
  try {
    sb.mountSidebar({ status: STATUS, environment: "staging", version: "0.15.3", keysPage: true });
  } finally {
    globalThis.setInterval = realInterval;
  }
  const $ = (id) => doc.getElementById(id);
  const settle = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
  const openIt = async () => {
    $("box-version-button").focus();
    fire($("box-version-button").on.click, event());
    await settle();
  };
  const key = (k, shiftKey = false) => {
    const ev = fire(win.keydown, event({ key: k, shiftKey }));
    // A Tab nobody stopped moves on to the next control the browser can focus, in document order.
    if (k === "Tab" && !ev.defaultPrevented) {
      const can = body.all().filter((e) => (e.localName === "button" || e.hasAttribute("href") || e.hasAttribute("tabindex")) &&
        e.getAttribute("tabindex") !== "-1" && !e.closest("[inert]") && !e.closest("[hidden]"));
      const i = can.indexOf(doc.activeElement);
      const next = shiftKey ? can[i - 1] : can[i + 1];
      doc.activeElement = next || body;
    }
    return ev;
  };
  return { $, body, header, main, already, shown, openIt, key, settle };
}

const outside = (p) => [p.$("box-version-button").closest("aside"), p.header, p.main, p.shown];
const marks = (e) => [e.getAttribute("inert"), e.getAttribute("aria-hidden")];

// ---------------------------------------------------------------- the rows' marks

test("the status rows: each mark is an svg in the text colour, hidden from screen readers; the row's word says passed or FAILED", async () => {
  const p = page();
  await p.openIt();
  const rows = p.$("status-rows").children;
  assert.equal(rows.length, sb.STATUS_ROWS.length);
  const seen = new Set();
  for (const li of rows) {
    const [mark, what, word] = li.children;
    assert.equal(mark.tagName, "svg");
    assert.equal(mark.namespaceURI, SVG_NS);
    assert.equal(mark.getAttribute("aria-hidden"), "true");
    assert.equal(mark.getAttribute("stroke"), "currentColor");
    assert.equal(mark.textContent, "", "the svg holds no text");
    assert.equal(what.className, "what");
    assert.ok(["passed", "FAILED"].includes(word.textContent), word.textContent);
    assert.equal(mark.getAttribute("class"), "mark " + (word.textContent === "passed" ? "green" : "red"));
    seen.add(word.textContent);
    // No check character in anything the row shows.
    assert.ok(!/[✓✗]/.test(li.textContent), li.textContent);
  }
  assert.deepEqual([...seen].sort(), ["FAILED", "passed"]);
  // The failed row carries its guidance as text after the word.
  const failed = rows.find((li) => li.children[2].textContent === "FAILED");
  assert.equal(failed.children[1].textContent, "The box's keys page passed the check");
  assert.equal(failed.children[3].textContent, sb.FAILED_GUIDANCE.keys_page);
});

// ---------------------------------------------------------------- the popup is modal

test("the popup: on open the rest of the page is inert and aria-hidden, the focus on the close button", async () => {
  const p = page();
  await p.openIt();
  assert.equal(p.$("status-panel").hidden, false);
  for (const e of outside(p)) assert.deepEqual(marks(e), ["", "true"], e.localName);
  // The popup and its dim layer stay as they are; an element that was inert already is left alone.
  for (const id of ["status-panel", "status-dim"]) assert.deepEqual(marks(p.$(id)), [null, null], id);
  assert.deepEqual(marks(p.already), ["", null]);
  assert.equal(document.activeElement, p.$("status-close"));
  assert.equal(p.$("box-version-button").getAttribute("aria-expanded"), "true");
});

test("the popup: Tab and Shift+Tab stay inside it", async () => {
  const p = page();
  await p.openIt();
  const panel = p.$("status-panel");
  const visited = [];
  for (let i = 0; i < 6; i++) {
    p.key("Tab");
    assert.ok(panel.contains(document.activeElement), "Tab " + i + ": " + document.activeElement.localName);
    visited.push(document.activeElement.id);
  }
  // Its controls in turn: the close button, then the selected tab (the other tab has tabindex -1), and round again.
  assert.deepEqual(visited, ["status-tab-checks", "status-close", "status-tab-checks", "status-close", "status-tab-checks", "status-close"]);
  for (let i = 0; i < 4; i++) {
    p.key("Tab", true);
    assert.ok(panel.contains(document.activeElement), "Shift+Tab " + i);
  }
  // Focus somewhere outside (the stand-in lets a test put it there): the next Tab brings it back in.
  document.activeElement = p.body;
  const ev = p.key("Tab");
  assert.equal(ev.defaultPrevented, true);
  assert.equal(document.activeElement, p.$("status-close"));
});

test("the popup: Escape closes it, takes back exactly what it set, and puts the focus back on the version", async () => {
  const p = page();
  await p.openIt();
  p.key("Escape");
  assert.equal(p.$("status-panel").hidden, true);
  assert.equal(p.$("status-dim").hidden, true);
  for (const e of [p.$("box-version-button").closest("aside"), p.header, p.main]) assert.deepEqual(marks(e), [null, null], e.localName);
  assert.deepEqual(marks(p.shown), [null, "false"], "its own aria-hidden is back");
  assert.deepEqual(marks(p.already), ["", null], "inert from before stays");
  assert.equal(document.activeElement, p.$("box-version-button"));
  assert.equal(p.$("box-version-button").getAttribute("aria-expanded"), "false");
});

test("the popup: the close button and a click on the dim layer close it the same way", async () => {
  for (const how of ["status-close", "status-dim"]) {
    const p = page();
    await p.openIt();
    fire(p.$(how).on.click, event());
    assert.equal(p.$("status-panel").hidden, true, how);
    for (const e of outside(p)) assert.equal(e.hasAttribute("inert"), false, how + " " + e.localName);
    assert.deepEqual(marks(p.shown), [null, "false"], how);
    assert.equal(document.activeElement, p.$("box-version-button"), how);
  }
});

test("the popup: opened again and again, one popup, nothing stacked, nothing left behind", async () => {
  const p = page();
  for (let i = 0; i < 3; i++) {
    await p.openIt();
    assert.equal(p.body.children.filter((e) => e.id === "status-panel").length, 1);
    for (const e of outside(p)) assert.deepEqual(marks(e), ["", "true"], i + " " + e.localName);
    // A second click on the version while it is open closes it (the button toggles); it never opens a second time.
    fire(p.$("box-version-button").on.click, event());
    await p.settle();
    assert.equal(p.$("status-panel").hidden, true, String(i));
    for (const e of outside(p)) assert.equal(e.hasAttribute("inert"), false, i + " " + e.localName);
    assert.deepEqual(marks(p.shown), [null, "false"], String(i));
    assert.deepEqual(marks(p.already), ["", null], String(i));
  }
  // Closing what is closed changes nothing and moves no focus.
  document.activeElement = p.body;
  fire(win.keydown, event({ key: "Escape" }));
  assert.equal(document.activeElement, p.body);
});
