// PB's toasts without the library (assets/toast.js): react-hot-toast 2.6.0's timing as PB uses it.
import { test, mock } from "node:test";
import assert from "node:assert/strict";

// A small page: elements with class lists, children, listeners; enough for the toaster.
function page() {
  const make = (tag) => {
    const e = {
      tag, className: "", textContent: "", attrs: {}, style: {}, children: [], on: {}, parent: null, offsetHeight: 40, isConnected: true,
      classList: { add: (c) => { e.className = (e.className + " " + c).trim(); }, contains: (c) => e.className.split(" ").includes(c) },
      setAttribute: (k, v) => { e.attrs[k] = String(v); },
      append: (...k) => { for (const c of k) { c.parent = e; e.children.push(c); } },
      remove: () => { if (e.parent) e.parent.children.splice(e.parent.children.indexOf(e), 1); e.isConnected = false; },
      addEventListener: (t, f) => { e.on[t] = f; },
      closest: (sel) => { for (let x = e; x; x = x.parent) if (sel === ".toast" && x.className.split(" ").includes("toast")) return x; return null; },
    };
    return e;
  };
  const body = make("body");
  globalThis.document = { body, createElement: make };
  return body;
}
const rows = (body) => body.children[0] ? body.children[0].children : [];
const toastOf = (row) => row.children[0];
const live = (body) => rows(body).filter((r) => !toastOf(r).classList.contains("leaving"));

test("an error stays 4 s, a success 2 s, a toast may name its own (PB: 10 s for a failed order)", async () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  const body = page();
  const { toast } = await import(`../../assets/toast.js?${Math.random()}`);
  toast.error("Bybit didn't accept this key.");
  toast.success("Copied.");
  toast.error("We don't know yet if it was saved.", { duration: 10000 });
  assert.equal(live(body).length, 3);
  mock.timers.tick(1999);
  assert.equal(live(body).length, 3);
  mock.timers.tick(1);
  assert.equal(live(body).length, 2, "the success went after 2 s");
  mock.timers.tick(2000);
  assert.equal(live(body).length, 1, "the plain error after 4 s");
  mock.timers.tick(5999);
  assert.equal(live(body).length, 1);
  mock.timers.tick(1);
  assert.equal(live(body).length, 0, "the key's answer after 10 s");
  mock.timers.tick(1000);
  assert.equal(rows(body).length, 0, "removed after they slid out");
  mock.timers.reset();
});

test("while the pointer is on a toast, all of them wait; then the rest of their time runs", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const body = page();
  const { toast } = await import(`../../assets/toast.js?${Math.random()}`);
  const a = toast.error("one");
  toast.error("two");
  mock.timers.tick(3000);
  const box = body.children[0];
  box.on.mouseover({ target: a });
  mock.timers.tick(60000);
  assert.equal(live(body).length, 2, "paused under the pointer");
  box.on.mouseout({ target: a, relatedTarget: null });
  mock.timers.tick(999);
  assert.equal(live(body).length, 2);
  mock.timers.tick(1);
  assert.equal(live(body).length, 0, "the remaining 1 s ran after the pointer left");
  mock.timers.reset();
});

test("texts only as text, PB's role and live region, no close button; the newest sits at the bottom", async () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  const body = page();
  const { toast } = await import(`../../assets/toast.js?${Math.random()}`);
  const t1 = toast.error("<b>first</b>");
  const t2 = toast.success("second");
  const [icon, msg] = t1.children;
  assert.equal(msg.textContent, "<b>first</b>");
  assert.deepEqual(msg.attrs, { role: "status", "aria-live": "polite" });
  assert.equal(icon.attrs["aria-hidden"], "true");
  assert.equal(t1.className, "toast toast-error");
  assert.equal(t2.className, "toast toast-success");
  assert.equal(t1.children.length, 2, "an icon and the message, nothing to click");
  const r = rows(body);
  assert.equal(r[1].style.transform, "translateY(0px)", "the newest at the bottom");
  assert.equal(r[0].style.transform, "translateY(-48px)", "the older one above it: its height + the 8 px gutter");
  toast.clear();
  assert.equal(live(body).length, 0);
  mock.timers.reset();
});
