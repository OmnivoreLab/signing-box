// The app's toasts (react-hot-toast 2.6.0's behaviour as the app uses it), without the library. Self-contained: its own
// container at the end of <body>; texts only as text (textContent). Durations as the library's: error 4 s, success 2 s;
// a toast may name its own (the app: 10 s for a failed order). While the pointer is on a toast, ALL toasts pause. No close
// button. role="status" aria-live="polite" on the message, as the library sets it.
//   toast.error(text, { duration })  toast.success(text, { duration })  toast.dismiss(element)  toast.clear()
const DEFAULT = { error: 4000, success: 2000 };
const GUTTER = 8;
const REMOVE_AFTER = 1000; // the library keeps a leaving toast this long before removing it
let box = null;
const live = []; // newest first: { row, el, left, started, timer, leaving }
let paused = false;

function toaster() {
  if (box && box.isConnected) return box;
  box = document.createElement("div");
  box.className = "toaster";
  box.addEventListener("mouseover", (ev) => { if (ev.target.closest(".toast")) pause(); });
  box.addEventListener("mouseout", (ev) => { if (!ev.relatedTarget || !ev.relatedTarget.closest || !ev.relatedTarget.closest(".toast")) resume(); });
  document.body.append(box);
  return box;
}
function layout() {
  // The newest sits at the bottom; each older one above it, by the heights below it plus the gutter.
  let offset = 0;
  for (const t of live) {
    if (t.leaving) continue;
    t.row.style.transform = `translateY(${-offset}px)`;
    offset += t.el.offsetHeight + GUTTER;
  }
}
function arm(t) {
  t.started = Date.now();
  t.timer = setTimeout(() => dismiss(t.el), t.left);
}
function pause() {
  if (paused) return;
  paused = true;
  for (const t of live) {
    if (t.leaving) continue;
    clearTimeout(t.timer);
    t.left -= Date.now() - t.started;
  }
}
function resume() {
  if (!paused) return;
  paused = false;
  for (const t of live) if (!t.leaving) arm(t);
}
function show(kind, text, opts = {}) {
  const row = document.createElement("div");
  row.className = "toast-row";
  const el = document.createElement("div");
  el.className = "toast toast-" + kind;
  const icon = document.createElement("div");
  icon.className = "toast-icon";
  icon.setAttribute("aria-hidden", "true");
  icon.append(document.createElement("i"));
  const msg = document.createElement("div");
  msg.className = "toast-message";
  msg.setAttribute("role", "status");
  msg.setAttribute("aria-live", "polite");
  msg.textContent = String(text);
  el.append(icon, msg);
  row.append(el);
  toaster().append(row);
  const t = { row, el, left: Number.isFinite(opts.duration) ? opts.duration : DEFAULT[kind], started: 0, timer: 0, leaving: false };
  live.unshift(t);
  if (!paused) arm(t);
  layout();
  return el;
}
export function dismiss(el) {
  const t = live.find((x) => x.el === el);
  if (!t || t.leaving) return;
  clearTimeout(t.timer);
  t.leaving = true;
  t.el.classList.add("leaving");
  layout();
  setTimeout(() => {
    t.row.remove();
    live.splice(live.indexOf(t), 1);
  }, REMOVE_AFTER);
}
export const toast = {
  error: (text, opts) => show("error", text, opts),
  success: (text, opts) => show("success", text, opts),
  dismiss,
  clear: () => { for (const t of [...live]) dismiss(t.el); },
};
