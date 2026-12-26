// sidebar.js: Caphub's sidebar for every Caphub page that shows the box (the keys page, the ledger, My ledger, the docs):
// the logo, an empty menu, the box's version with the live dot, and the popup with the ledger's checks of the box (Checks
// and Values). Self-contained: an ES module with no import, no inline script, no eval; sidebar.css styles it with its own
// --sb-* values. The judging rules (what is green, red or grey) live here and only here, with one test set.
// A page: `import { mountSidebar } from "/sidebar.js"; mountSidebar({ pb, status, environment, version, keysPage });`

/** The environments, by name; production shows no line at all (silence only ever means production, never "I don't know"). */
export const ENVIRONMENTS = ["dev", "staging", "production"];
export const ENVIRONMENT_NAMES = { dev: "Development", staging: "Staging", production: null };
/** Each environment's ledger host: a page colours only from its own environment's ledger (else all grey). */
// Production's ledger host isn't decided yet: left out, so a production page stays grey until it is.
export const LEDGER_HOST_ENVIRONMENT = { "ledger.capcore.dev": "dev", "ledger-staging.caphub.app": "staging" };
export function ledgerEnvironment(url) {
  if (typeof url !== "string" || url.length > 2048) return null;
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  // Plain https, no user, no port; the host compared whole against the table.
  if (u.protocol !== "https:" || u.username || u.password || u.port) return null;
  return Object.hasOwn(LEDGER_HOST_ENVIRONMENT, u.hostname) ? LEDGER_HOST_ENVIRONMENT[u.hostname] : null;
}

/** The rows, in order, with the page's own words (the file's texts are never shown); "box" and "release_log" are not rows. */
export const STATUS_ROWS = [
  ["hardware", "The box runs on AWS Nitro hardware", "box"],
  ["version", "The box runs the published version", "box"],
  ["release_rule", "It was released with all required signatures", "release_log"],
  ["log", "It is listed in the public release log", "release_log"],
  ["keys_page", "The box's keys page passed the check", "box"],
];
const STATUS_IDS = ["hardware", "version", "keys_page", "box", "release_rule", "log", "release_log"];
const STATUS_RESULTS = ["ok", "failed", "neutral", "test_box"];
export const STATUS_MAX_BYTES = 64 * 1024;
const STATUS_MAX_AGE_MS = 3 * 60 * 1000;
const STATUS_MAX_AHEAD_MS = 60 * 1000;
/** A row is green only if its check is at most this old, whatever interval the file names (3 of its intervals, capped). */
const ROW_MAX_AGE_MS = 10 * 60 * 1000;
const TIME_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** An RFC 3339 UTC time with whole seconds ("YYYY-MM-DDThh:mm:ssZ"), as ms; anything else NaN. */
export function statusTime(s) {
  const m = typeof s === "string" ? TIME_RE.exec(s) : null;
  if (!m) return NaN;
  const [y, mo, d, h, mi, se] = m.slice(1).map(Number);
  const t = Date.UTC(y, mo - 1, d, h, mi, se);
  const back = new Date(t);
  return back.getUTCFullYear() === y && back.getUTCMonth() === mo - 1 && back.getUTCDate() === d && h < 24 && mi < 60 && se < 60
    ? t
    : NaN;
}
const two = (n) => String(n).padStart(2, "0");
const hhmm = (t) => two(new Date(t).getUTCHours()) + ":" + two(new Date(t).getUTCMinutes());
const dayYearTime = (t) => new Date(t).getUTCDate() + " " + MONTHS[new Date(t).getUTCMonth()] + " " + new Date(t).getUTCFullYear() + ", " + hhmm(t) + " UTC";
const dayTime = (t) => new Date(t).getUTCDate() + " " + MONTHS[new Date(t).getUTCMonth()] + ", " + hhmm(t) + " UTC";
const exactKeys = (o, keys) =>
  o !== null && typeof o === "object" && !Array.isArray(o) && Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));

/** The measured values of the status file's format, version 2: each null or exactly its pattern; all hex lower case. */
const STATUS_HEX64 = /^[0-9a-f]{64}$/, STATUS_HEX96 = /^[0-9a-f]{96}$/;
const VALUE_FIELDS = {
  release_seq: "int", release_pcr0: STATUS_HEX96, attested_pcr0: STATUS_HEX96, tls_spki_sha256: STATUS_HEX64, record_key_id: STATUS_HEX64,
  attestation_root_sha256: STATUS_HEX64, trust_root: STATUS_HEX64, log_head_seq: "int", log_head_hash: STATUS_HEX64, key_set_version: "int",
  box_seen_at: "time", log_seen_at: "time", cert_sha256: STATUS_HEX64, cert_not_after: "time", cert_seen_at: "time",
};
function parseValues(o) {
  if (!exactKeys(o, Object.keys(VALUE_FIELDS))) return null;
  const out = {};
  for (const [k, kind] of Object.entries(VALUE_FIELDS)) {
    const x = o[k];
    if (x === null) out[k] = null;
    else if (kind === "int") {
      if (!Number.isSafeInteger(x) || x < 0) return null;
      out[k] = x;
    } else if (kind === "time") {
      const t = statusTime(x);
      if (Number.isNaN(t)) return null;
      out[k] = t;
    } else {
      if (typeof x !== "string" || !kind.test(x)) return null;
      out[k] = x;
    }
  }
  return out;
}

/** The file (v1, or v2 with its measured values), checked strictly; null for anything not exactly the format. */
export function parseBoxStatus(j) {
  const v2 = j !== null && typeof j === "object" && j.v === 2;
  const keys = ["v", "environment", "box_version", "written_at", "checks", "fact", ...(v2 ? ["values"] : [])];
  if (!exactKeys(j, keys) || (j.v !== 1 && j.v !== 2)) return null;
  const values = v2 ? parseValues(j.values) : null;
  if (v2 && values === null) return null;
  if (!ENVIRONMENTS.includes(j.environment)) return null;
  if (j.box_version !== null && !(typeof j.box_version === "string" && /^[0-9A-Za-z.+-]{1,32}$/.test(j.box_version))) return null;
  const written = statusTime(j.written_at);
  if (Number.isNaN(written) || !Array.isArray(j.checks) || j.checks.length > STATUS_IDS.length) return null;
  // fact is shown nowhere, so it must be exactly {}: nothing rides in unseen.
  if (j.fact === null || typeof j.fact !== "object" || Array.isArray(j.fact) || !exactKeys(j.fact, [])) return null;
  const checks = {};
  for (const c of j.checks) {
    if (!exactKeys(c, ["id", "result", "checked_at", "interval_s"])) return null;
    if (!STATUS_IDS.includes(c.id) || Object.hasOwn(checks, c.id) || !STATUS_RESULTS.includes(c.result)) return null;
    if (c.result === "test_box" && c.id !== "hardware") return null;
    if (!Number.isInteger(c.interval_s) || c.interval_s < 1 || c.interval_s > 86400) return null;
    const at = c.checked_at === null ? null : statusTime(c.checked_at);
    if (Number.isNaN(at)) return null;
    checks[c.id] = { result: c.result, at, interval: c.interval_s * 1000 };
  }
  return { environment: j.environment, version: j.box_version, written, checks, values };
}

/**
 * The Values tab: what the watchers outside the box measured, as [label, value or null ("not known"), seen-at line or null, note].
 * Values only from a file of this page's environment (else all "not known"); never a value without the time it was seen;
 * an old file or another version gets a grey note above. Every word is the page's own; values are only the parsed ones.
 */
export function boxValuesView(status, { environment, ledger, version, now, keysPage = false }) {
  if (version === undefined) version = status ? status.version : null;
  const W = keysPage ? KEYS_PAGE_WORDS : OTHER_PAGE_WORDS;
  const notes = [];
  let v = status && status.values;
  if (status === undefined) notes.push(["grey", "Checking…"]);
  else if (!status) notes.push(["grey", "The values can't be read right now. " + W.again]);
  else if (!status.values) notes.push(["grey", "No values yet: the checks give none so far."]);
  else if (!environment || ledger !== environment || status.environment !== environment) {
    notes.push(["grey", "These values are for another environment."]);
    v = null;
  } else {
    if (status.version !== version) notes.push(["grey", "The values are for a different version of the box."]);
    if (now - status.written > STATUS_MAX_AGE_MS) notes.push(["grey", "Last checked " + dayTime(status.written) + "."]);
  }
  // No values (a v1 file, an error, another environment): the sentence alone, no rows of "not known".
  if (!v) return { notes, rows: [], foot: "A page can't prove itself. Check these values with your own tool too." };
  const x = (k) => (v[k] !== undefined ? v[k] : null);
  const boxAt = x("box_seen_at"), logAt = x("log_seen_at"), certAt = x("cert_seen_at");
  // One line on top with the oldest of the times; a value gets its own line only when it is more than 10 minutes older than
  // the newest. A value is never shown without a time.
  const times = [boxAt, logAt, certAt].filter((t) => typeof t === "number");
  const newest = times.length ? Math.max(...times) : null;
  if (times.length) notes.push(["grey", "Measured from outside the box, " + hhmm(Math.min(...times)) + " UTC."]);
  const seen = (t) => (typeof t === "number" && newest - t > 10 * 60 * 1000 ? "Seen " + dayTime(t) : null);
  const at = (val, t) => (t === null ? null : val);
  const n = (i) => (i === null ? null : String(i));
  const rows = [
    [W.cert, at(x("cert_sha256"), certAt), seen(certAt),
      W.certHint],
    ["Certificate valid until", at(x("cert_not_after") === null ? null : dayYearTime(x("cert_not_after")), certAt), seen(certAt), null],
    [W.spki, at(x("tls_spki_sha256"), boxAt), seen(boxAt),
      W.spkiHint],
    ["Code fingerprint (PCR0), published", at(x("release_pcr0"), logAt), seen(logAt), null],
    ["Code fingerprint (PCR0), running", at(x("attested_pcr0"), boxAt), seen(boxAt), null],
    ["Release", at(n(x("release_seq")) && "Entry " + x("release_seq") + " of the public release log", boxAt), seen(boxAt), null],
    ["Release log, newest entry", at(n(x("log_head_seq")) && "Entry " + x("log_head_seq") + ", hash " + x("log_head_hash"), x("log_head_hash") === null ? null : logAt), seen(logAt), null],
    ["Release log, signing key set", at(n(x("key_set_version")) && "Version " + x("key_set_version"), logAt), seen(logAt), null],
    ["Release log, pinned root (SHA-256)", at(x("trust_root"), logAt), seen(logAt), null],
    ["Record key", at(x("record_key_id"), boxAt), seen(boxAt), null],
    ["Attestation root (SHA-256)", at(x("attestation_root_sha256"), boxAt), seen(boxAt), null],
    ["Version", version, null, null],
  ].map(([label, value, seenLine, note]) => [label, value, value === null ? null : seenLine, value === null ? null : note]);
  return { notes, rows, foot: "A page can't prove itself. Check these values with your own tool too." };
}

const GREY = ["grey", "–", "not checked"];
/**
 * What the popup shows, all in the page's own words: { lines: [[class, text]], rows: [[text, class, mark, word]] }.
 * Never green unless the file is exactly the format, for this environment and this box version, fresh, and that row passed
 * within 3 of its intervals; an error, an old file or another version is grey.
 */
export function boxStatusView(status, { environment, ledger, version, now, keysPage = false, redSeenAt = null }) {
  if (version === undefined) version = status ? status.version : null;
  const W = keysPage ? KEYS_PAGE_WORDS : OTHER_PAGE_WORDS;
  const rows = (fn) => STATUS_ROWS.map(([id, text, watcher]) => fn(id, text, watcher));
  // On dev the hardware row is always the test box (the page refuses "ok" there anyway), also when nothing could be read.
  const TEST_BOX = ["Test box, not AWS hardware", "grey", "–", "not counted"];
  const onDev = environment === "dev";
  const allGrey = (lines) => ({ lines, rows: rows((id, text) => (onDev && id === "hardware" ? TEST_BOX : [text, ...GREY])) });
  if (status === undefined) return allGrey([["grey", "Checking…"]]);
  // No fresh result: what to do, in one line.
  // Grey never sounds like passed: what is known, and that the dot looks again by itself (every 60 s).
  const UNREADABLE = ["grey", W.notNow];
  // A red this tab saw stays red while nothing newer can be read: an outage or a blocked file never turns it grey.
  if (status === null && typeof redSeenAt === "number") {
    return { lines: [["red", "A check failed at " + hhmm(redSeenAt) + " UTC and can't be repeated right now."], ["red", W.dontAdd]],
      rows: rows((id, text) => (onDev && id === "hardware" ? TEST_BOX : [text, ...GREY])), at: redSeenAt };
  }
  if (status === null) return allGrey([UNREADABLE]);
  if (!environment || ledger !== environment || status.environment !== environment) return allGrey([["grey", "These checks are for another environment."]]);
  if (status.version === null) return allGrey([["grey", "The checks don't name a box version."]]);
  if (status.version !== version) return allGrey([["grey", "The checks are for a different version of the box."]]);
  if (environment === "dev" && status.checks.hardware && status.checks.hardware.result === "ok") {
    return allGrey([UNREADABLE]);
  }
  if (status.written > now + STATUS_MAX_AHEAD_MS) return allGrey([UNREADABLE]);
  if (now - status.written > STATUS_MAX_AGE_MS) {
    return allGrey([["grey", "Last checked " + dayTime(status.written) + "."], ["grey", "No new result since then. " + W.again]]);
  }
  const c = status.checks;
  const watcherFailed = { box: c.box && c.box.result === "failed", release_log: c.release_log && c.release_log.result === "failed" };
  const lines = [];
  const view = rows((id, text, watcher) => {
    const r = c[id];
    if ((r && r.result === "test_box") || (onDev && id === "hardware")) return TEST_BOX;
    if (watcherFailed[watcher]) return [text, "grey", "–", "not counted"];
    if (!r || r.at === null || r.result === "neutral") return [text, ...GREY];
    if (r.result === "failed") return [text, "red", "✗", "FAILED", W.failed[id]];
    const fresh = now - r.at <= Math.min(3 * r.interval, ROW_MAX_AGE_MS) && r.at <= now + STATUS_MAX_AHEAD_MS;
    return fresh ? [text, "green", "✓", "passed"] : [text, ...GREY];
  });
  if (watcherFailed.box) lines.push(["red", "The last check of the box failed."]);
  if (watcherFailed.release_log) lines.push(["red", "The last check of the release log failed."]);
  if (!lines.length && view.some((r) => r[1] === "red")) lines.push(["red", "A check failed."]);
  if (lines.length) lines.push(["red", W.dontAdd]);
  const times = STATUS_ROWS.map(([id]) => c[id] && c[id].at).filter((t) => typeof t === "number");
  if (!times.length) return { lines: [...lines, ["grey", "Not checked yet."]], rows: view };
  lines.push(["grey", "Checked from outside the box, " + hhmm(Math.max(...times)) + " UTC."]);
  return { lines, rows: view, at: Math.max(...times) };
}

/**
 * What to do when a check failed, per check, in the page's own words (never the file's), true to what each check tests.
 * None says the page is safe.
 */
export const FAILED_GUIDANCE = {
  hardware: "The box may be on the wrong hardware. Contact support in Caphub's Help.",
  version: "The box may be updating. If it stays red for a few minutes, contact support in Caphub's Help.",
  release_rule: "This version is missing a required signature. Contact support in Caphub's Help.",
  log: "This version isn't in the public release log. If it stays red for a few minutes, contact support in Caphub's Help.",
  keys_page: "This page may not be genuine. Close it and don't enter anything.",
};
/**
 * The same on every page that is not the keys page (the ledger, My ledger, the docs): each names the keys page; none says
 * anything about the page being read.
 */
export const FAILED_GUIDANCE_OTHER = {
  hardware: "The box may be on the wrong hardware. Contact support in the Caphub app's Help.",
  version: "The box may be updating. If it stays red for a few minutes, contact support in the Caphub app's Help.",
  release_rule: "This box version is missing a required signature. Contact support in the Caphub app's Help.",
  log: "This box version isn't in the public release log. If it stays red for a few minutes, contact support in the Caphub app's Help.",
  keys_page: "Don't enter anything on the keys page now. It may not come from the box. Contact support in the Caphub app's Help.",
};
/** The few words that differ between the keys page and the other pages; everything else is the same on both. */
const KEYS_PAGE_WORDS = {
  failed: FAILED_GUIDANCE,
  dontAdd: "Don't connect keys or approve limits here until it's green again.",
  notNow: "Not checked right now. Wait for green before you connect a key.",
  cert: "Certificate of this page (SHA-256)",
  certHint: "Must match the certificate your browser shows for this page.",
  spki: "Public key of this page (SHA-256)",
  spkiHint: "Must match the one your browser shows.",
  again: "This page looks again every minute.",
};
const OTHER_PAGE_WORDS = {
  failed: FAILED_GUIDANCE_OTHER,
  dontAdd: "Don't connect keys or approve limits on the keys page until it's green again.",
  notNow: "Not checked right now. Wait for green before you connect a key on the keys page.",
  cert: "Certificate of the keys page (SHA-256)",
  certHint: "Must match the certificate your browser shows on the keys page.",
  spki: "Public key of the keys page (SHA-256)",
  spkiHint: "Must match the one your browser shows on the keys page.",
  again: "They are read again every minute.",
};

/**
 * The dot before the version: boxStatusView's own rows, no logic of its own. Red as soon as a row or a watcher failed;
 * green only when every counted row passed (fresh, this environment and version, by the view); everything else grey.
 * On dev the hardware row ("Test box, not AWS hardware", not counted) doesn't count, by its own words; elsewhere it counts
 * like every other row (a test box there is never green). Its name says only what it is.
 */
export function boxDot(view, environment) {
  const onDev = environment === "dev";
  const counted = view.rows.filter((_, i) => !(onDev && STATUS_ROWS[i][0] === "hardware"));
  const failed = view.rows.some((r) => r[1] === "red") || view.lines.some((l) => l[0] === "red");
  const at = typeof view.at === "number" ? ", " + hhmm(view.at) + " UTC" : "";
  if (failed) return { state: "red", label: "A check failed" + at };
  if (counted.length && counted.every((r) => r[1] === "green") && at) {
    return { state: "green", label: "Checked from outside the box" + at + (onDev ? ". Test box, not AWS hardware." : "") };
  }
  return { state: "grey", label: "Not checked" };
}


// ---------------------------------------------------------------- the sidebar, its dot and its popup (the DOM)

/** Caphub's 24px outline icons the popup draws (Heroicons 2, as Caphub): the rows' marks and the Values tab's copy button. */
const ICONS = {
  "mark-green": ["M9 12.75 11.25 15 15 9.75M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z"],
  "mark-red": ["m9.75 9.75 4.5 4.5m0-4.5-4.5 4.5M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z"],
  "mark-grey": ["M15 12H9m12 0a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z"],
  copy: ["M15.75 17.25v3.375c0 .621-.504 1.125-1.125 1.125h-9.75a1.125 1.125 0 0 1-1.125-1.125V7.875c0-.621.504-1.125 1.125-1.125H6.75a9.06 9.06 0 0 1 1.5.124m7.5 10.376h3.375c.621 0 1.125-.504 1.125-1.125V11.25c0-4.46-3.243-8.161-7.5-8.876a9.06 9.06 0 0 0-1.5-.124H9.375c-.621 0-1.125.504-1.125 1.125v3.5m7.5 10.375H9.375a1.125 1.125 0 0 1-1.125-1.125v-9.25m12 6.625v-1.875a3.375 3.375 0 0 0-3.375-3.375h-1.5a1.125 1.125 0 0 1-1.125-1.125v-1.5a3.375 3.375 0 0 0-3.375-3.375H9.75"],
};
function icon(id, stroke = "1.5") {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  for (const [k, v] of [["viewBox", "0 0 24 24"], ["fill", "none"], ["stroke", "currentColor"], ["stroke-width", stroke], ["aria-hidden", "true"], ["focusable", "false"]]) svg.setAttribute(k, v);
  for (const d of ICONS[id] || []) {
    const p = document.createElementNS(NS, "path");
    p.setAttribute("stroke-linecap", "round");
    p.setAttribute("stroke-linejoin", "round");
    p.setAttribute("d", d);
    svg.append(p);
  }
  return svg;
}

/** One element: its attributes (fixed words only; true = present without a value) and its children (elements or text). */
function h(tag, attrs = {}, kids = []) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v === true ? "" : v);
  for (const k of kids) e.append(k);
  return e;
}
const dot = (id) => h("span", { id, class: "box-dot grey", role: "img", "aria-label": "Not checked", title: "Not checked" });
/** The sidebar: the logo in its 56px field (a link to Caphub), the empty menu, the version with its dot. */
function asideOf(logo) {
  return h("aside", { class: "sidebar" }, [
    h("a", { id: "pb-logo", class: "logo-field", rel: "noreferrer", "aria-label": "Caphub" }, [h("img", { src: logo, alt: "", width: "24", height: "24", class: "logo" })]),
    h("div", { class: "side-fill" }),
    h("div", { class: "side-version" }, [
      dot("box-dot"),
      h("button", { type: "button", id: "box-version-button", class: "version-button", "aria-haspopup": "dialog", "aria-expanded": "false", "aria-controls": "status-panel", hidden: true }),
      h("span", { id: "box-version" }),
    ]),
  ]);
}
/** The popup: its head (logo, dot, title, environment, ×), the two tabs, and their two panels. */
function panelOf(logo) {
  return h("div", { id: "status-panel", class: "status-panel", role: "dialog", "aria-labelledby": "status-title", hidden: true }, [
    h("div", { class: "status-head" }, [
      h("img", { src: logo, alt: "", width: "24", height: "24", class: "logo" }),
      h("div", { class: "status-name" }, [
        h("p", { class: "status-title" }, [dot("status-dot"), h("span", { id: "status-title" })]),
        h("p", { id: "status-env", class: "status-env" }),
      ]),
      h("button", { type: "button", id: "status-close", class: "status-close", "aria-label": "Close" }, ["×"]),
    ]),
    h("div", { class: "status-tabs", role: "tablist", "aria-label": "The box, checked from outside" }, [
      h("button", { type: "button", role: "tab", id: "status-tab-checks", class: "status-tab on", "aria-selected": "true", "aria-controls": "status-checks", tabindex: "0" }, ["Checks"]),
      h("button", { type: "button", role: "tab", id: "status-tab-values", class: "status-tab", "aria-selected": "false", "aria-controls": "status-values", tabindex: "-1" }, ["Values"]),
    ]),
    h("div", { class: "status-body" }, [
      h("div", { id: "status-checks", role: "tabpanel", "aria-labelledby": "status-tab-checks" }, [
        h("div", { id: "status-lines", class: "status-lines" }),
        h("ul", { id: "status-rows", class: "status-rows" }),
      ]),
      h("div", { id: "status-values", role: "tabpanel", "aria-labelledby": "status-tab-values", hidden: true }, [
        h("div", { id: "values-notes", class: "status-lines" }),
        h("dl", { id: "values-list", class: "values-list" }),
        h("p", { id: "values-foot", class: "values-foot" }),
      ]),
    ]),
  ]);
}

/** The status file: no cookie, no referrer, no redirect, 5 s, JSON only, at most 64 KiB; else null. */
async function fetchBoxStatus(url) {
  const ctl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctl && setTimeout(() => ctl.abort(), 5000);
  try {
    const r = await fetch(url, {
      method: "GET", mode: "cors", credentials: "omit", referrerPolicy: "no-referrer", redirect: "error", cache: "no-store",
      signal: ctl ? ctl.signal : undefined,
    });
    if (!r.ok || r.redirected) return null;
    const type = (r.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
    if (type !== "application/json" || !r.body || !r.body.getReader) return null;
    const reader = r.body.getReader();
    const parts = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > STATUS_MAX_BYTES) {
        reader.cancel().catch(() => {});
        return null;
      }
      parts.push(value);
    }
    const bytes = new Uint8Array(size);
    let at = 0;
    for (const p of parts) {
      bytes.set(p, at);
      at += p.byteLength;
    }
    return parseBoxStatus(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Caphub's sidebar on any page: the logo (a link to Caphub), an empty menu, and at the bottom the box's version with the live dot,
 * which opens the popup with the ledger's checks of the box (Checks and Values). It builds everything itself: the <aside>
 * as body's first child, the popup and its dim layer at body's end, and gives body the class "has-sidebar" (80px room).
 *   pb:          Caphub's address for the logo (https only; anything else: a plain logo without a link)
 *   status:      the checks file's address (absolute, or relative to this page); null: no popup, no dot
 *   environment: this page's environment from its OWN host table ("dev" / "staging"), never from the file
 *   version:     only the keys page passes its own version; other pages pass none and show the file's box_version
 *   keysPage:    true only on the keys page (its words); every other page gets the other pages' words
 *   logo:        the logo's address (default "/logo.png")
 * Returns { setPb(href), setStatus(url), close() } for a page that learns them later (close: the popup, e.g. for a toast).
 */
export function mountSidebar({ pb = null, status = null, environment = null, version, keysPage = false, logo = "/logo.png" } = {}) {
  // Exactly one of the three names; anything else is unknown (all grey, "Unknown environment").
  if (!ENVIRONMENTS.includes(environment)) environment = null;
  const $ = (id) => document.getElementById(id);
  document.body.prepend(asideOf(logo));
  document.body.append(panelOf(logo), h("div", { id: "status-dim", class: "status-dim", hidden: true }));
  document.body.classList.add("has-sidebar");

  let statusAt = null;
  let shown = version === undefined ? null : version; // the version the button names
  const ledger = () => ledgerEnvironment(statusAt && new URL(statusAt, location.href).href);
  // Item 7: the newest red this tab saw; item 6: only the newest answer counts (each fetch gets a number).
  let redSeenAt = null;
  let asked = 0;
  let applied = 0;
  const opts = () => ({ environment, ledger: ledger(), version, now: Date.now(), keysPage, redSeenAt });

  function setPb(href) {
    let ok = null;
    try {
      ok = typeof href === "string" && new URL(href).protocol === "https:" ? href : null;
    } catch {
      ok = null;
    }
    if (ok) $("pb-logo").href = ok;
    else $("pb-logo").removeAttribute("href");
  }

  // "v<version>" at the bottom: with a checks file a button that opens the popup, else plain text (or nothing).
  function showVersion() {
    const v = shown === null ? "unknown" : shown;
    const short = shown === null ? "unknown" : "v" + v;
    $("box-version-button").hidden = !statusAt;
    $("box-dot").hidden = !statusAt;
    $("box-version").hidden = Boolean(statusAt) || shown === null;
    $("box-version-button").textContent = short;
    $("box-version-button").setAttribute("aria-label", (keysPage ? "Version " : "Box version ") + v + ", show the checks");
    $("box-version").textContent = shown === null ? "" : short;
    // Without a version: "Box, version unknown" (never "Box unknown").
    $("status-title").textContent = shown === null ? "Box, version unknown" : "Box " + v;
  }

  // The dot: the view's own rows (boxDot), on the sidebar and in the popup's title.
  function showDot(st) {
    if (version === undefined) {
      shown = st ? st.version : null;
      showVersion();
    }
    const view = boxStatusView(st, opts());
    const d = boxDot(view, environment);
    if (st && d.state === "red") redSeenAt = typeof view.at === "number" ? view.at : Date.now();
    else if (st && d.state === "green") redSeenAt = null;
    for (const id of ["box-dot", "status-dot"]) {
      $(id).className = "box-dot " + d.state;
      $(id).setAttribute("aria-label", d.label);
      $(id).title = d.label;
    }
  }

  /** The popup's content, every word the page's own (boxStatusView), built as text nodes. */
  function showBoxStatus(st) {
    const v = boxStatusView(st, opts());
    // Development / Staging; production: no line at all (no empty gap); unknown: said so.
    const env = environment === null ? "Unknown environment" : ENVIRONMENT_NAMES[environment];
    $("status-env").textContent = env || "";
    $("status-env").hidden = !env;
    $("status-lines").replaceChildren(...v.lines.map(([cls, text]) => {
      const p = document.createElement("p");
      p.className = cls;
      p.textContent = text;
      return p;
    }));
    $("status-rows").replaceChildren(...v.rows.map(([text, cls, mark, word, guide]) => {
      const li = document.createElement("li");
      // The mark as Caphub's icon; its meaning is also in the word beside the row (passed / FAILED / not checked).
      const m = icon("mark-" + cls, "2");
      m.setAttribute("class", "mark " + cls);
      m.setAttribute("data-mark", mark);
      const w = document.createElement("span");
      w.className = "what";
      w.textContent = text;
      const r = document.createElement("span");
      r.className = "word " + cls;
      r.textContent = word;
      li.append(m, w, r);
      // A failed check: what to do, under its line.
      if (guide) {
        const g = document.createElement("span");
        g.className = "guide";
        g.textContent = guide;
        li.append(g);
      }
      return li;
    }));
  }

  /** The Values tab: label, the value in code type with its Copy button (or "not known"), when it was seen, a hint. */
  function showBoxValues(st) {
    const v = boxValuesView(st, opts());
    $("values-notes").replaceChildren(...v.notes.map(([cls, text]) => {
      const p = document.createElement("p");
      p.className = cls;
      p.textContent = text;
      return p;
    }));
    const items = [];
    for (const [label, value, seen, hint] of v.rows) {
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      const c = document.createElement(value === null ? "span" : "code");
      c.className = value === null ? "unknown" : "";
      c.textContent = value === null ? "not known" : value;
      dd.append(c);
      if (value !== null) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "values-copy";
        b.setAttribute("aria-label", "Copy " + label);
        b.title = "Copy";
        b.append(icon("copy"));
        b.addEventListener("click", () => {
          navigator.clipboard.writeText(value).then(
            () => { b.title = "Copied"; setTimeout(() => (b.title = "Copy"), 2000); },
            () => { b.title = "Couldn't copy: select it and copy it by hand"; },
          );
        });
        dd.append(b);
      }
      for (const [cls, text] of [["seen", seen], ["hint", hint]]) {
        if (!text) continue;
        const s = document.createElement("span");
        s.className = cls;
        s.textContent = text;
        dd.append(s);
      }
      items.push(dt, dd);
    }
    $("values-list").replaceChildren(...items);
    $("values-foot").textContent = v.foot;
  }

  /** The two tabs (role=tablist): a click or the arrow keys, Home and End; "Checks" opens first. */
  const TABS = [["status-tab-checks", "status-checks"], ["status-tab-values", "status-values"]];
  function selectTab(i, focus = false) {
    TABS.forEach(([tab, panel], j) => {
      $(tab).setAttribute("aria-selected", String(i === j));
      $(tab).setAttribute("tabindex", i === j ? "0" : "-1");
      $(tab).classList.toggle("on", i === j);
      $(panel).hidden = i !== j;
    });
    $("status-panel").classList.toggle("values", i === 1);
    if (focus) $(TABS[i][0]).focus();
  }
  TABS.forEach(([tab], i) => {
    $(tab).addEventListener("click", () => selectTab(i));
    $(tab).addEventListener("keydown", (ev) => {
      const n = TABS.length;
      const to = { ArrowRight: (i + 1) % n, ArrowLeft: (i + n - 1) % n, Home: 0, End: n - 1 }[ev.key];
      if (to === undefined) return;
      ev.preventDefault();
      selectTab(to, true);
    });
  });

  // Open and close: the version, ×, Escape, a click on the dimmed page or anywhere outside the popup.
  let round = 0;
  // Modal while open: every other child of body (the dim layer aside) is inert and hidden from screen readers. Only what
  // this popup set is put back on close: [element, its aria-hidden before] for each element it made inert.
  let marked = null;
  function markOutside() {
    if (marked) return;
    marked = [];
    for (const e of [...document.body.children]) {
      if (e === $("status-panel") || e === $("status-dim") || e.hasAttribute("inert")) continue;
      marked.push([e, e.getAttribute("aria-hidden")]);
      e.setAttribute("inert", "");
      e.setAttribute("aria-hidden", "true");
    }
  }
  function unmarkOutside() {
    for (const [e, before] of marked || []) {
      e.removeAttribute("inert");
      if (before === null) e.removeAttribute("aria-hidden");
      else e.setAttribute("aria-hidden", before);
    }
    marked = null;
  }
  // Tab and Shift+Tab go round the popup's own controls (hidden ones and tabindex -1 left out).
  function keepTab(ev) {
    const panel = $("status-panel");
    const all = [...panel.querySelectorAll("button, [href], input, select, textarea, [tabindex]")]
      .filter((e) => !e.disabled && e.getAttribute("tabindex") !== "-1" && !e.closest("[hidden]"));
    if (!all.length) return;
    const at = document.activeElement;
    const inside = panel.contains(at);
    if (ev.shiftKey && (!inside || at === all[0])) {
      ev.preventDefault();
      all[all.length - 1].focus();
    } else if (!ev.shiftKey && (!inside || at === all[all.length - 1])) {
      ev.preventDefault();
      all[0].focus();
    }
  }
  function close() {
    round++;
    const wasOpen = !$("status-panel").hidden;
    $("status-panel").hidden = true;
    $("status-dim").hidden = true;
    $("box-version-button").setAttribute("aria-expanded", "false");
    unmarkOutside();
    if (wasOpen) $("box-version-button").focus();
  }
  async function open() {
    if (!statusAt || !$("status-panel").hidden) return;
    const r = ++round;
    selectTab(0);
    showBoxStatus(undefined);
    showBoxValues(undefined);
    $("status-panel").hidden = false;
    $("status-dim").hidden = false;
    $("box-version-button").setAttribute("aria-expanded", "true");
    markOutside();
    $("status-close").focus();
    const n = ++asked;
    const st = await fetchBoxStatus(statusAt);
    if (n < applied) return; // a newer answer is already shown
    applied = n;
    showDot(st);
    if (r === round) {
      showBoxStatus(st);
      showBoxValues(st);
    }
  }
  $("box-version-button").addEventListener("click", (ev) => {
    ev.stopPropagation();
    if ($("status-panel").hidden) open();
    else close();
  });
  // Each close puts the focus back on the version (close() does it).
  $("status-close").addEventListener("click", () => close());
  $("status-dim").addEventListener("click", (ev) => {
    // The layer covers the whole window, the sidebar too: a click anywhere on it closes, focus back on the version.
    ev.stopPropagation();
    close();
  });
  addEventListener("keydown", (ev) => {
    if ($("status-panel").hidden) return;
    if (ev.key === "Escape") close();
    else if (ev.key === "Tab") keepTab(ev);
  });
  addEventListener("click", (ev) => {
    const panel = $("status-panel");
    if (!panel.hidden && panel.contains && !panel.contains(ev.target)) close();
  });

  // The live dot: while the page is visible the same file every 60 s and at once when the tab comes back.
  let live = null;
  async function refresh() {
    const n = ++asked;
    const st = await fetchBoxStatus(statusAt);
    if (n < applied) return; // a newer answer is already shown
    applied = n;
    showDot(st);
    if (!$("status-panel").hidden) {
      showBoxStatus(st);
      showBoxValues(st);
    }
  }
  function setStatus(url) {
    statusAt = typeof url === "string" && url ? url : null;
    showVersion();
    if (!statusAt || live) return;
    const visible = () => document.visibilityState === "visible";
    live = setInterval(() => { if (visible()) refresh(); }, 60000);
    document.addEventListener("visibilitychange", () => { if (visible()) refresh(); });
    if (visible()) refresh();
  }

  setPb(pb);
  setStatus(status);
  return { setPb, setStatus, close };
}
