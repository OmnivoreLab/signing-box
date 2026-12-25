// keys-ui core: the protocol, with no DOM.
// Everything the passkey signs is built and hashed here, so it is tested against the vectors.

export const FORMAT_VERSION = 1;
const utf8 = new TextEncoder();

/** Canonical JSON. Keys sorted by UTF-16 code units (JS's default sort), no
 * whitespace, JSON string escaping (as serde_json), integers within ±(2^53 − 1) only. */
export function canonical(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new Error("canonical JSON takes safe integers only");
    return String(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (typeof value === "object") {
    return "{" + Object.keys(value).sort()
      .map((k) => {
        if (value[k] === undefined) throw new Error("undefined member " + k);
        return JSON.stringify(k) + ":" + canonical(value[k]);
      }).join(",") + "}";
  }
  throw new Error("not JSON");
}

/** base64url without padding, as the box encodes bytes. */
export function b64u(bytes) {
  let s = "";
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function fromB64u(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error("not base64url");
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
export const hex = (bytes) => Array.from(new Uint8Array(bytes), (b) => b.toString(16).padStart(2, "0")).join("");
export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
export const sha256Text = (text) => sha256(utf8.encode(text));

/** The WebAuthn challenge = SHA-256 of the statement's canonical bytes. */
export const statementChallenge = (statement) => sha256Text(canonical(statement));

/** The new credential's possession challenge = SHA-256(canonical registration with
 * `possession` = null). */
export const possessionChallenge = (registration) =>
  sha256Text(canonical({ ...registration, possession: null }));

// ---------------------------------------------------------------- recovery code

const CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz";

/** 128 random bits as 26 Crockford base32 symbols, shown in groups of 5. */
export function recoveryCode(random16) {
  if (random16.length !== 16) throw new Error("128 bits");
  let n = 0n;
  for (const b of random16) n = (n << 8n) | BigInt(b);
  let s = "";
  for (let i = 0; i < 26; i++) {
    s = CROCKFORD[Number(n & 31n)] + s;
    n >>= 5n;
  }
  return s.match(/.{1,5}/g).join("-");
}
/** Remove ASCII spaces and '-', then ASCII-lowercase. Nothing else (no symbol substitution). */
export const normalizeRecoveryCode = (code) =>
  code.replace(/[ -]/g, "").replace(/[A-Z]/g, (c) => c.toLowerCase());
export const recoveryCodeHash = async (code) => hex(await sha256Text(normalizeRecoveryCode(code)));

// ---------------------------------------------------------------- statements

export const EXCHANGES = ["bybit", "okx", "binance", "deribit", "coinbase"];
export const KEY_SPECS = ["ed25519", "ecdsa_p256", "rsa2048", "rsa4096", "hmac_sha256", "hmac_sha512"];
export const INTAKES = ["bring_your_own", "pasted"];

/** The key types each exchange takes, per intake: box-main's `exchange_profile` (a box-main test checks this table
 * against it, so keep it valid JSON). The first of each list is the default; an empty list means that intake isn't
 * offered for the exchange. */
export const EXCHANGE_KEY_SPECS = {
  "bybit": { "bring_your_own": ["rsa2048"], "pasted": ["hmac_sha256"] },
  "okx": { "bring_your_own": [], "pasted": ["hmac_sha256"] },
  "binance": { "bring_your_own": ["ed25519", "rsa2048"], "pasted": ["hmac_sha256"] },
  "deribit": { "bring_your_own": [], "pasted": ["hmac_sha256"] },
  "coinbase": { "bring_your_own": [], "pasted": ["ecdsa_p256", "ed25519"] }
};

/** The key types `exchange` takes for `intake`, default first (empty: not offered). */
export const keySpecOptions = (exchange, intake) => [...(EXCHANGE_KEY_SPECS[exchange]?.[intake] ?? [])];

/** The intakes `exchange` offers: pasted only. Bring-your-own is hidden (a dead end today, and a placeholder exchange
 * key id can leave a stuck KMS key); EXCHANGE_KEY_SPECS still mirrors the box's profile in full. */
export const intakeOptions = (exchange) =>
  ["pasted"].filter((i) => keySpecOptions(exchange, i).length > 0);

/** A statement for `identity` on this keys host, with a fresh 16-byte nonce. */
export function statement(identity, keysHost, body, now, random16) {
  return {
    v: FORMAT_VERSION,
    identity,
    keys_host: keysHost,
    issued_at: now,
    nonce: b64u(random16),
    body,
  };
}

/** An exchange's server name in the one form the box accepts: lower-case ASCII labels, two or more, nothing around it
 * (no scheme, port, path or trailing dot) and nothing that can be read as an IP address. */
export function isExchangeHost(s) {
  if (typeof s !== "string" || s.length > 253) return false;
  const labels = s.split(".");
  return (
    labels.length >= 2 &&
    labels.every((l) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l) && !/^0x[0-9a-f]*$/.test(l)) &&
    !/^[0-9]+$/.test(labels[labels.length - 1])
  );
}

/** A host split so that its end, the part that says whose it is, can be emphasised. Both parts are always shown.
 * Three labels under a two-letter ending (example.co.uk), two otherwise. */
export function hostParts(host) {
  const labels = host.split(".");
  const n = Math.min(labels.length, labels[labels.length - 1].length === 2 ? 3 : 2);
  const end = labels.slice(-n).join(".");
  return [host.slice(0, host.length - end.length), end];
}

/** True when a label is an encoded international name, which a browser may draw like another name. */
export const isEncodedHost = (host) => host.split(".").some((l) => l.startsWith("xn--"));

/** Keys carry no label. `tenant` and `exchangeHost`: the fund, and the only host this key is used at. */
export function connectKeyBody({ exchange, intake, keySpec, exchangeKeyId, tenant, exchangeHost }) {
  if (typeof tenant !== "string" || !HEX64.test(tenant)) throw new Error("bad tenant");
  return { ...keyFields({ exchange, intake, keySpec, exchangeKeyId, exchangeHost }), kind: "connect_key", tenant };
}

function keyFields({ exchange, intake, keySpec, exchangeKeyId, exchangeHost }) {
  if (!EXCHANGES.includes(exchange)) throw new Error("unknown exchange");
  if (!INTAKES.includes(intake)) throw new Error("unknown intake");
  if (!KEY_SPECS.includes(keySpec)) throw new Error("unknown key type");
  if (!/^[\x21-\x7e]{1,128}$/.test(exchangeKeyId)) {
    throw new Error("the exchange key id is 1-128 printable characters without spaces");
  }
  if (!isExchangeHost(exchangeHost)) throw new Error("no valid address for this exchange");
  return {
    exchange,
    exchange_host: exchangeHost,
    intake,
    key_spec: keySpec,
    exchange_key_id: exchangeKeyId,
    label: null,
  };
}

/** The kinds a link may hand the page: key statements only. Passkey changes and rule books never; nor connect_key,
 * which only the connect form builds, for the fund and the exchange address PB's link names. */
export const HANDED_KINDS = ["replace_key", "remove_key", "attach_to_tenant", "detach_from_tenant"];

/** Every string (keys too) is printable ASCII, so what the review shows is what is signed: no
 * invisible, bidi or look-alike characters. */
export function printableOnly(value) {
  if (typeof value === "string") return /^[\x20-\x7e]*$/.test(value);
  if (Array.isArray(value)) return value.every(printableOnly);
  if (value !== null && typeof value === "object") {
    return Object.entries(value).every(([k, v]) => printableOnly(k) && printableOnly(v));
  }
  return true;
}

/** A statement PB handed the page (generic review screen): accepted only for this keys host and
 * this browser's identity, with safe integers and nothing but JSON values. */
export function checkHandedStatement(st, keysHost, identity) {
  canonical(st); // throws on anything non-canonical
  const keys = Object.keys(st).sort().join(",");
  if (keys !== "body,identity,issued_at,keys_host,nonce,v") throw new Error("not a statement");
  if (st.v !== FORMAT_VERSION) throw new Error("unknown version");
  if (st.keys_host !== keysHost) throw new Error("this statement is for another keys host");
  if (st.identity !== identity) throw new Error("this statement is for another identity");
  if (typeof st.body !== "object" || st.body === null || typeof st.body.kind !== "string") {
    throw new Error("no body");
  }
  if (!HANDED_KINDS.includes(st.body.kind)) {
    throw new Error("this page doesn't sign " + st.body.kind + " statements from a link");
  }
  if (!printableOnly(st)) throw new Error("the statement holds characters this page can't show faithfully");
  if (st.body.label != null) throw new Error("keys carry no label");
  return st;
}

/** The review screen: every field exactly as it will be signed, in canonical order. */
export function reviewLines(value, prefix = "") {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return Object.keys(value).sort().flatMap((k) => reviewLines(value[k], prefix ? prefix + "." + k : k));
  }
  return [[prefix, canonical(value)]];
}

// ---------------------------------------------------------------- WebAuthn

/** An assertion in the form a signed statement carries it. */
export function assertionOf(cred) {
  const r = cred.response;
  return {
    credential_id: b64u(cred.rawId),
    authenticator_data: b64u(r.authenticatorData),
    client_data_json: b64u(r.clientDataJSON),
    signature: b64u(r.signature),
    user_handle: r.userHandle && r.userHandle.byteLength ? b64u(r.userHandle) : null,
  };
}

/** COSE algorithms the box allows: ES256, EdDSA (Ed25519), RS256. */
export const PUB_KEY_CRED_PARAMS = [-7, -8, -257].map((alg) => ({ type: "public-key", alg }));

/** What the key check's IP lock report means, in plain words. */
export function ipLockText(v) {
  if (v.ip_restricted === false) return "not IP-restricted: refused; allow only the door IP";
  if (v.ip_locked_to && v.ip_locked_to.length) return "locked to " + v.ip_locked_to.join(", ");
  if (v.ip_restricted === true) return "IP-restricted (list not reported)";
  return "not verifiable on this exchange";
}

// ---------------------------------------------------------------- PB account link handoff (agreed with identity-link)

/**
 * PB's callback URLs come only from the box's measured, founder-signed config
 * (BoxConfig.link_callbacks, served at /.well-known/keys-page); the page has no list of its own. A config list this
 * page wouldn't return to in full (not an array, more than 16, or any entry not an exact https callback URL) counts
 * as empty, and an empty list refuses every link (fail closed).
 */
export function configCallbacks(list) {
  if (!Array.isArray(list) || list.length > 16 || !list.every(isCallbackUrl)) return [];
  return [...list];
}

/**
 * "← Back to PB": the root of the PB origin this page is configured for, nothing
 * carried (no path, query, fragment, identity or state). During a link, the origin it returns to (already on the
 * list); otherwise the one origin of the configured callbacks. None, or several: null (the link is
 * hidden).
 */
export function pbHome(callbacks, link) {
  if (link && isCallbackUrl(link.returnTo) && callbacks.includes(link.returnTo)) return new URL(link.returnTo).origin + "/";
  const origins = new Set(
    callbacks.filter(isCallbackUrl).map((u) => new URL(u).origin),
  );
  return origins.size === 1 ? [...origins][0] + "/" : null;
}

const LINK_PARAMS = new Set(["op", "state", "return_to", "tenant", "key_ref", "challenge", "link_challenge", "identity", "rulebook", "exchange", "exchange_host", "passkeys", "account"]);
const HEX64 = /^[0-9a-f]{64}$/;

/**
 * A callback URL in the only form the page returns to: https, no userinfo, query or fragment, a host
 * without a trailing dot, and already in normal form (lower-case host, no default port), so exact string equality
 * is the only comparison ever needed.
 */
export function isCallbackUrl(s) {
  if (typeof s !== "string" || s.length > 256) return false;
  let u;
  try {
    u = new URL(s);
  } catch {
    return false;
  }
  return (
    u.protocol === "https:" && !u.username && !u.password && !u.search && !u.hash && !u.hostname.endsWith(".") && u.href === s
  );
}

/**
 * `#link?state=…&return_to=…&tenant=…[&key_ref=…]` (link), `#link?state=…&return_to=…&tenant=<hash of v1>&rulebook=…`
 * (the tenant's first key: base64url of v1's canonical JSON),`#link?op=unlink&state=…&return_to=…&tenant=…&key_ref=…`, or
 * `#link?op=identity&state=…&return_to=…` (the passkey owner's identity, at registration).
 * `state`: 43 base64url characters (32 random bytes; PB binds it, the page only echoes it). `return_to`: exactly one of
 * `callbacks`. `tenant`, `key_ref`: 64 lowercase hex. Each parameter at most once, nothing else. `null` when the
 * fragment isn't a link; throws when it is one but malformed.
 */
export function parseLink(hash, callbacks) {
  if (!hash.startsWith("#link?")) return null;
  const params = new URLSearchParams(hash.slice("#link?".length));
  const seen = new Map();
  for (const [k, v] of params) {
    if (!LINK_PARAMS.has(k)) throw new Error("unknown link parameter");
    if (seen.has(k)) throw new Error("repeated link parameter");
    seen.set(k, v);
  }
  const op = seen.has("op") ? seen.get("op") : "link";
  if (!["link", "unlink", "identity", "recover"].includes(op)) throw new Error("unknown link operation");
  if (seen.has("identity") && op !== "recover") throw new Error("only a recovery link names an identity");
  if (seen.has("rulebook") && op !== "link") throw new Error("only a first-key link carries a rule book");
  if (op !== "link" && (seen.has("exchange") || seen.has("exchange_host"))) throw new Error("only a link that connects a key names an exchange address");
  // The signed-in person's own passkeys, from PB (untrusted: what to ask the device for, and in a
  // recovery what it must not duplicate). PB says which accounts are new; an empty list says nothing and is refused.
  const list = seen.has("passkeys") ? parsePasskeyCandidates(seen.get("passkeys")) : null;
  const pk = list ? { passkeys: list } : {};
  // The account's email, shown only as the name of the passkey made here.
  if (seen.has("account") && op !== "identity" && op !== "recover") throw new Error("only a link that creates a key names the account");
  const who = seen.has("account") ? { account: parseAccount(seen.get("account")) } : {};
  const state = seen.get("state") || "";
  if (!/^[A-Za-z0-9_-]{43}$/.test(state)) throw new Error("bad link state");
  const returnTo = seen.get("return_to") || "";
  if (!isCallbackUrl(returnTo) || !callbacks.includes(returnTo)) throw new Error("this page doesn't return to that address");
  if (op === "recover") {
    // PB's recovery challenge for the user's linked identity (PB login + recovery code).
    if (seen.has("tenant") || seen.has("key_ref") || seen.has("link_challenge")) {
      throw new Error("a recovery link names only the identity and its challenge");
    }
    const identity = seen.get("identity") || "";
    if (!HEX64.test(identity)) throw new Error("bad identity");
    const challenge = seen.get("challenge") || "";
    if (!/^[A-Za-z0-9_-]{43}$/.test(challenge)) throw new Error("bad challenge");
    return { op, state, returnTo, tenant: null, keyRef: null, challenge, linkChallenge: null, identity, ...who, ...pk };
  }
  if (op === "identity") {
    if (seen.has("tenant") || seen.has("key_ref")) throw new Error("an identity link names no tenant or key");
    // The PB-issued registration challenge (32 bytes), for a browser with no passkey yet.
    // Or a PB-issued link challenge, for an account that already has one. Never both.
    const challenge = seen.has("challenge") ? seen.get("challenge") : null;
    const linkChallenge = seen.has("link_challenge") ? seen.get("link_challenge") : null;
    for (const c of [challenge, linkChallenge]) {
      if (c !== null && !/^[A-Za-z0-9_-]{43}$/.test(c)) throw new Error("bad challenge");
    }
    // A new person: an identity link without PB's passkey list. A new person gets no link challenge;
    // the page only creates (never the device's picker) and refuses a link challenge. PB's first link
    // carries no registration challenge (PB asks the box nothing at start); the challenge comes on PB's second link,
    // after the recovery-code step.
    const newUser = !list;
    if (newUser && linkChallenge !== null) throw new Error("a link for a new person never carries a link challenge");
    if (!newUser && (challenge !== null || linkChallenge === null)) throw new Error("a link for a known account only asks for its key");
    return { op, state, returnTo, tenant: null, keyRef: null, challenge, linkChallenge, newUser, ...who, ...pk };
  }
  if (seen.has("challenge") || seen.has("link_challenge")) throw new Error("only an identity link carries a challenge");
  // The account PB is connecting: its exchange and its host, both or neither. The page shows them and allows no other.
  const named = {};
  if (seen.has("exchange") || seen.has("exchange_host")) {
    if (seen.has("key_ref")) throw new Error("only a link that connects a key names an exchange address");
    if (!EXCHANGES.includes(seen.get("exchange")) || !isExchangeHost(seen.get("exchange_host"))) throw new Error("bad exchange address");
    Object.assign(named, { exchange: seen.get("exchange"), exchangeHost: seen.get("exchange_host") });
  }
  const tenant = seen.get("tenant") || "";
  if (!HEX64.test(tenant)) throw new Error("bad tenant");
  const keyRef = seen.has("key_ref") ? seen.get("key_ref") : null;
  if (keyRef !== null && !HEX64.test(keyRef)) throw new Error("bad key ref");
  if (op === "unlink" && keyRef === null) throw new Error("unlink names a key");
  if (seen.has("rulebook")) {
    // The tenant's first key; `tenant` is the hash of this v1 (checked by parseGenesis).
    if (op !== "link" || keyRef !== null) throw new Error("only a first-key link carries a rule book");
    const rulebook = seen.get("rulebook");
    if (!/^[A-Za-z0-9_-]{1,8192}$/.test(rulebook)) throw new Error("bad rule book");
    return { op, state, returnTo, tenant, keyRef, rulebook, ...named, ...pk };
  }
  return { op, state, returnTo, tenant, keyRef, ...named, ...pk };
}

/**
 * Connecting a key through a link that names none takes two statements: connect_key, then attach_to_tenant for the key the
 * box just made. The page labels them "Step 1 of 2" and "Step 2 of 2" (and nothing on every one-statement path).
 */
export function twoStepConnect(link, kind) {
  return kind === "connect_key" && Boolean(link) && link.op === "link" && link.keyRef === null && link.rulebook == null;
}
/** Shown above the second statement of a two-step connect. */
/** An accepted change that isn't the one the link asked for: the page warns and the warning stays (app.js accepted). */
function notAsked(message) {
  return Object.assign(new Error(message), { notAsked: true });
}
export const ATTACH_NEXT = "Key connected. Now link it to your fund: sign once more.";

/** The statement body a link asks for once its key is known: attach (link) or detach (unlink). */
export function linkBody(link, keyRef) {
  if (!HEX64.test(keyRef)) throw new Error("bad key ref");
  return { kind: link.op === "unlink" ? "detach_from_tenant" : "attach_to_tenant", key_ref: keyRef, tenant: link.tenant };
}

/** Where the page sends the user back (`box_tenant`, never `tenant`: PB's SPA owns that name). `done`: the accepted
 * attach/detach body, or `{ identity }` for op=identity;
 * otherwise `error` is "cancelled",
 * "failed" or "unsupported". */
export function linkReturn(link, { done = null, error = null } = {}) {
  const q = new URLSearchParams({ state: link.state });
  if (done && (link.op === "identity" || link.op === "recover")) {
    if (!HEX64.test(done.identity)) throw new Error("bad identity");
    // The box's completion code goes to PB only through this redirect, from the completing browser.
    if (typeof done.completion !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(done.completion)) {
      throw new Error("the box gave no completion code");
    }
    // A recovery goes back only for the identity PB asked to recover.
    if (link.op === "recover" && done.identity !== link.identity) throw notAsked("not the identity Caphub asked to recover");
    q.set("op", link.op);
    q.set("identity", done.identity);
    q.set("completion", done.completion);
  } else if (done) {
    // Only the body this link asked for: its tenant, its operation, and for unlink its key.
    // A first-key link's change is the connect that created tenant = hash(v1), already attached.
    const kind = link.op === "unlink" ? "detach_from_tenant" : link.rulebook != null ? "connect_key_new_tenant" : "attach_to_tenant";
    if (done.kind !== kind || done.tenant !== link.tenant || !HEX64.test(done.key_ref)) throw notAsked("not this link's change");
    if (link.keyRef !== null && done.key_ref !== link.keyRef) throw notAsked("not this link's key");
    if (link.op === "unlink") q.set("op", "unlink");
    q.set("box_tenant", done.tenant);
    q.set("key_ref", done.key_ref);
  } else {
    if (!["cancelled", "failed", "unsupported"].includes(error)) throw new Error("unknown link error");
    q.set("error", error);
  }
  return link.returnTo + "?" + q.toString();
}

// ---------------------------------------------------------------- rule-book signing (PB handoff)

const RULEBOOK_FIELDS =
  "accept_fast_lane,accounts,approvers,defaults,issued_at,keys_host,prev_hash,rulebook_kms_key_arn,tenant,tenant_name,v,version";
const ACCOUNT_FIELDS = "daily_turnover_usd,markets,max_leverage,max_order_notional_usd,price_band_bps";
const DECIMAL = /^(0|[1-9][0-9]*)(\.[0-9]+)?$/;
const MAX_DECIMAL_LEN = 30;
const KMS_KEY_ARN = /^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key\/[0-9a-f-]{36}$/;
/** Non-empty text with no leading, trailing or repeated spaces (what is shown is what is there). */
const plainText = (s) => typeof s === "string" && s.length > 0 && s.trim() === s && !s.includes("  ");

function checkAccount(a, where) {
  if (a === null || typeof a !== "object" || Array.isArray(a) || Object.keys(a).sort().join(",") !== ACCOUNT_FIELDS) {
    throw new Error(where + " is not an account rule set");
  }
  if (a.markets !== null && !(Array.isArray(a.markets) && a.markets.every(plainText) && new Set(a.markets).size === a.markets.length)) {
    throw new Error(where + ".markets must be null (every market) or a list of market names");
  }
  // Every cap is optional; null = no box cap.
  for (const f of ["daily_turnover_usd", "max_leverage", "max_order_notional_usd"]) {
    if (a[f] !== null && (typeof a[f] !== "string" || a[f].length > MAX_DECIMAL_LEN || !DECIMAL.test(a[f]))) {
      throw new Error(where + "." + f + " is null (no limit) or a decimal of at most " + MAX_DECIMAL_LEN + " characters");
    }
  }
  if (a.price_band_bps !== null && (!Number.isSafeInteger(a.price_band_bps) || a.price_band_bps < 0)) {
    throw new Error(where + ".price_band_bps");
  }
}

const CAP_FIELDS = ["daily_turnover_usd", "max_leverage", "max_order_notional_usd", "price_band_bps"];
const noCaps = (a) => a.markets === null && CAP_FIELDS.every((f) => a[f] === null);

/** A rule book that limits nothing: every market, no caps, no per-account rules, fast lane on. */
export const isNoLimits = (rb) => noCaps(rb.defaults) && Object.keys(rb.accounts).length === 0 && rb.accept_fast_lane === true;

/**
 * The rule book PB handed the page, from `#rulebook=<base64url of its canonical JSON>`. What the user sees is exactly
 * what is signed: the bytes must be canonical JSON (they are what `rulebook_hash` hashes), with exactly a RuleBook's
 * fields, for this keys host, with `identity` among the approvers, threshold 1.
 */
export function parseRuleBook(b64u, keysHost, identity) {
  const bytes = fromB64u(b64u);
  const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  const rb = JSON.parse(text);
  if (canonical(rb) !== text) throw new Error("the rule book is not in canonical form");
  if (!printableOnly(rb)) throw new Error("the rule book holds characters this page can't show faithfully");
  if (rb === null || typeof rb !== "object" || Object.keys(rb).sort().join(",") !== RULEBOOK_FIELDS) {
    throw new Error("not a rule book");
  }
  if (rb.v !== FORMAT_VERSION) throw new Error("unknown rule-book format version");
  if (!Number.isSafeInteger(rb.version) || rb.version < 1) throw new Error("bad version");
  const first = rb.version === 1;
  if (first !== (rb.tenant === null) || first !== (rb.prev_hash === null)) {
    throw new Error("tenant and prev_hash are null exactly for version 1");
  }
  for (const h of [rb.tenant, rb.prev_hash]) if (h !== null && !HEX64.test(h)) throw new Error("bad hash");
  if (rb.keys_host !== keysHost) throw new Error("this rule book is for another keys host");
  if (!plainText(rb.tenant_name)) throw new Error("bad tenant name");
  if (rb.rulebook_kms_key_arn !== null && !(typeof rb.rulebook_kms_key_arn === "string" && KMS_KEY_ARN.test(rb.rulebook_kms_key_arn))) {
    throw new Error("rulebook_kms_key_arn must be null or a KMS key ARN");
  }
  if (rb.accounts === null || typeof rb.accounts !== "object" || Array.isArray(rb.accounts)) throw new Error("bad accounts");
  const ap = rb.approvers;
  if (ap === null || typeof ap !== "object" || Object.keys(ap).sort().join(",") !== "identities,threshold") {
    throw new Error("bad approvers");
  }
  if (ap.threshold !== 1) throw new Error("rule books need exactly one approval");
  // This passkey is the ONLY approver. Another listed identity could approve later versions alone.
  if (!Array.isArray(ap.identities) || ap.identities.length !== 1 || ap.identities[0] !== identity) {
    throw new Error("the only approver must be your trading key's identity");
  }
  checkAccount(rb.defaults, "defaults");
  for (const [k, a] of Object.entries(rb.accounts)) {
    if (!HEX64.test(k)) throw new Error("accounts are named by key ref");
    checkAccount(a, "accounts." + k);
  }
  if (typeof rb.accept_fast_lane !== "boolean") throw new Error("bad accept_fast_lane");
  if (!Number.isSafeInteger(rb.issued_at) || rb.issued_at < 0) throw new Error("bad issued_at");
  // The hash is over the exact text that was checked and shown (a leading BOM, dropped by the decoder, is not part of it).
  return { rulebook: rb, bytes: utf8.encode(text) };
}

/** The `rule_book_version` statement body approving exactly these bytes (tenant null only for version 1). */
export async function ruleBookBody(parsed) {
  return {
    kind: "rule_book_version",
    tenant: parsed.rulebook.tenant,
    version: parsed.rulebook.version,
    rulebook_hash: hex(await sha256(parsed.bytes)),
  };
}

/** Every field of the rule book as shown before signing; `markets: null` reads "every market", `[]` "no market", a
 * null cap "No limit". */
export function ruleBookLines(rb) {
  return reviewLines(rb).map(([field, value]) => {
    if (field.endsWith(".markets")) {
      return [field, value === "null" ? "All markets" : value === "[]" ? "No market" : value];
    }
    const accountCap = /^(defaults|accounts\.[0-9a-f]{64})\./.test(field) && CAP_FIELDS.includes(field.split(".").pop());
    return [field, accountCap && value === "null" ? "No limit" : value];
  });
}

// ---------------------------------------------------------------- the tenant's first key

/** The genesis rule book a first-key link hands over (`rulebook=` with `tenant=` its hash): version 1, this identity
 * the only approver (parseRuleBook), no limits at all (the page says "No limits", so that must be literally true), and
 * its canonical hash equal to the tenant PB named. Throws, before anything is signed, on any mismatch. */
export async function parseGenesis(link, keysHost, identity) {
  if (!link || link.op !== "link" || link.rulebook == null) throw new Error("not a first-key link");
  const parsed = parseRuleBook(link.rulebook, keysHost, identity);
  if (parsed.rulebook.version !== 1) throw new Error("the first key's rule book is version 1");
  if (!isNoLimits(parsed.rulebook)) throw new Error("the first key's rule book must set no limits");
  // The silent v1 names no KMS key (a permanent choice the user never sees).
  if (parsed.rulebook.rulebook_kms_key_arn !== null) throw new Error("the first key's rule book names no KMS key");
  const hash = hex(await sha256(parsed.bytes));
  if (hash !== link.tenant) throw new Error("the rule book doesn't match the fund Caphub named");
  return { ...parsed, hash };
}

/** Connect the tenant's first key and create its v1 (canonical hash `rulebookHash`) in one approval. */
export function connectKeyNewTenantBody({ exchange, intake, keySpec, exchangeKeyId, exchangeHost, rulebookHash, label = null }) {
  if (!HEX64.test(rulebookHash)) throw new Error("bad rule-book hash");
  if (label !== null && !plainText(label)) throw new Error("bad label");
  return { ...keyFields({ exchange, intake, keySpec, exchangeKeyId, exchangeHost }), kind: "connect_key_new_tenant", label, rulebook_hash: rulebookHash };
}

// ---------------------------------------------------------------- passkeys this browser registered

/**
 * Passkeys registered on this browser: credential id (base64url) → identity (64 hex). Only a hint, to resolve the
 * passkey the user PICKED in this visit's discoverable prompt (an assertion); never "the current identity", never
 * shown or sent before such an assertion. A null-prototype map: a credential id like `__proto__` is just a key.
 */
export function parseKnown(text) {
  const out = Object.create(null);
  let m;
  try {
    m = JSON.parse(text || "{}");
  } catch {
    return out;
  }
  if (!m || typeof m !== "object" || Array.isArray(m)) return out;
  for (const [credential, identity] of Object.entries(m)) {
    if (/^[A-Za-z0-9_-]{16,1366}$/.test(credential) && typeof identity === "string" && HEX64.test(identity)) {
      out[credential] = identity;
    }
  }
  return out;
}

/** The map with `credential` → `identity` added (both checked). */
export function addKnown(map, credential, identity) {
  const out = parseKnown(JSON.stringify({ ...Object.fromEntries(Object.entries(map)), [credential]: identity }));
  if (!Object.hasOwn(out, credential)) throw new Error("bad credential or identity");
  return out;
}

/** The old single-identity store ({ identity, credentials }) folded into the map, as hints only. */
export function migrateKnown(map, oldText) {
  let out = parseKnown(JSON.stringify(Object.fromEntries(Object.entries(map))));
  let o;
  try {
    o = JSON.parse(oldText);
  } catch {
    return out;
  }
  if (!o || typeof o.identity !== "string" || !Array.isArray(o.credentials)) return out;
  for (const c of o.credentials) {
    try {
      out = addKnown(out, c, o.identity);
    } catch {
      // A malformed entry is dropped.
    }
  }
  return out;
}

/** The identity this browser registered `credential` for, else null. */
export function knownIdentity(map, credential) {
  return typeof credential === "string" && Object.hasOwn(map, credential) ? map[credential] : null;
}

/**
 * One passkey prompt instead of two: the key to sign with, when PB named the account's keys (untrusted: it only says what
 * to ask for) AND exactly one of them is in this browser's own records. The identity is the browser's record, never PB's.
 * None, several, or a malformed record: null (the page asks the device first, as before).
 */
export function onlyKnownKey(map, keys) {
  if (!Array.isArray(keys) || !map || typeof map !== "object") return null;
  const ours = new Map();
  for (const k of keys) {
    const credential = k && typeof k.credentialId === "string" ? k.credentialId : null;
    const identity = credential && knownIdentity(map, credential);
    if (identity) ours.set(credential, identity);
  }
  if (ours.size !== 1) return null;
  const [[credential, identity]] = ours;
  return /^[0-9a-f]{64}$/.test(identity) ? { credential, identity } : null;
}
/** The key that answered the one prompt is exactly the one asked for, and names no other identity. */
export function sameKeyAnswered(me, map, cred) {
  if (b64u(cred.rawId) !== me.credential) return false;
  try {
    return pickedIdentity(map, me.credential, cred.response && cred.response.userHandle) === me.identity;
  } catch {
    return false;
  }
}
export const KEY_DIDNT_ANSWER = "Your trading key didn't answer. Press Use trading key, then try again.";

/** A discoverable passkey prompt: no allowCredentials, so the device's own picker chooses; never a pre-selected one. */
export function discoverableGet(challenge, rpId) {
  return { publicKey: { challenge, rpId, userVerification: "required", timeout: 120000 } };
}

/** A prompt for exactly the account's keys PB named: the device offers no other, so none is mixed up. */
export function accountGet(challenge, rpId, keys) {
  return {
    publicKey: {
      challenge,
      rpId,
      allowCredentials: keys.map((k) => ({ type: "public-key", id: fromB64u(k.credentialId) })),
      userVerification: "required",
      timeout: 120000,
    },
  };
}

/** A prompt for exactly the passkey proved in this visit (statements, rule books: never a discoverable pick). */
export function provenGet(challenge, rpId, proven) {
  return {
    publicKey: {
      challenge,
      rpId,
      allowCredentials: [{ type: "public-key", id: fromB64u(proven.credential) }],
      userVerification: "required",
      timeout: 120000,
    },
  };
}

/**
 * WebAuthn user.id for a new passkey. When the identity is already known at creation (a recovery) it
 * is the identity's 32 bytes, so a synced copy of that passkey resolves to it from userHandle. A first registration's
 * identity (SHA-256 of the new COSE key) can't exist before the key does: 16 random bytes, never 32, so
 * it is never read as an identity.
 */
export function newUserId(identity, randomBytes) {
  if (identity == null) {
    if (randomBytes.length !== 16) throw new Error("a first registration's user id is 16 random bytes");
    return randomBytes;
  }
  if (typeof identity !== "string" || !HEX64.test(identity)) throw new Error("bad identity");
  return Uint8Array.from(identity.match(/../g), (h) => parseInt(h, 16));
}
/** The page's exact words when a picked passkey's identity can't be told (no guessing). */
export const LOST_KEY =
  "Lost your trading key? Recover it in Caphub's Settings.";
/** A device refusal at sign-in, where the recovery hint is the only way on: the hint takes the place of "Try again." */
export function withLostKey(text) {
  const t = String(text);
  if (t === DEVICE_ERROR_TEXT.NotAllowedError) return "Not confirmed on your device. Try again, or recover a lost trading key in Caphub's Settings.";
  return t.replace(/ Try again\.$/, "") + " " + LOST_KEY;
}
/** A time for people, always UTC with a 24-hour clock and milliseconds: "2026-12-24 14:10:40.049 UTC" (as My ledger). */
export function utcTime(ms) {
  const d = new Date(ms);
  if (!Number.isFinite(ms) || Number.isNaN(d.getTime())) return "";
  return d.toISOString().replace("T", " ").replace("Z", " UTC");
}
export const NOT_MADE_HERE = "This trading key can't be matched to your account. Try another, or recover it in Caphub's Settings.";
/** The device brought a key that isn't one PB named for this account. */
export const OTHER_ACCOUNT = "That isn't this account's trading key. Pick this account's key and try again.";
/** The device left out the key's user handle: asked once more, without naming keys. */
export const ONCE_MORE = "Almost there: press Use trading key once more.";
/** A recovery on a device that still holds the account's key. */
export const STILL_HERE = "This device still has your trading key, so there's nothing to recover. Press Use it to go back.";


/**
 * The identity of the passkey picked in a discoverable prompt, from two claims the box then verifies (/v1/link, every
 * signature): this browser's hint for the credential id, and the passkey's userHandle when it is 32 bytes. Two
 * different answers, or none, are refused: never a guessed identity.
 */
export function pickedIdentity(map, credential, userHandle) {
  const fromHint = knownIdentity(map, credential);
  const uh = userHandle ? new Uint8Array(userHandle) : null;
  const fromHandle = uh && uh.length === 32 ? hex(uh) : null;
  if (fromHint && fromHandle && fromHint !== fromHandle) {
    throw new Error("this passkey names two different identities, so it can't be used here");
  }
  const identity = fromHint || fromHandle;
  if (!identity) {
    throw new Error(NOT_MADE_HERE);
  }
  return identity;
}

/**
 * What a picked key means for the page: `{ identity }` when this browser's hint or the key's user handle names it
 * (both are claims the box checks), `{ verify: true }` when only PB's list can (identityFromCandidate), or
 * `{ again: true }` when the device left the user handle out, as it may when it was asked for named keys: without it a
 * recovered key (user handle = identity) looks like a first one, so nothing is concluded. `keys`: PB's list or null.
 */
export function pickStep(map, credential, userHandle, keys, named) {
  if (keys && !keys.some((k) => k.credentialId === credential)) throw new Error(OTHER_ACCOUNT);
  try {
    return { identity: pickedIdentity(map, credential, userHandle) };
  } catch (e) {
    if (e.message !== NOT_MADE_HERE || !keys) throw e;
  }
  return named && !(userHandle && userHandle.byteLength) ? { again: true } : { verify: true };
}

/** The account's email from PB, as a passkey's name only: one @, at most 254 characters, no space, control or
 * direction character. */
export function parseAccount(s) {
  // The box's own rule (box-main entry.rs valid_account): printable ASCII only, so no look-alike letters in a passkey name.
  if (typeof s !== "string" || s.length > 254 || !/^[\x21-\x3f\x41-\x7e]+@[\x21-\x3f\x41-\x7e]+$/.test(s)) throw new Error("bad account name");
  return s;
}

/**
 * user.name / displayName for a new passkey: the account's email when PB named it, so the device's picker says whose
 * key it is; a recovered one also says so, with its day. Never the identity: providers sync these names.
 */
export function passkeyNames(recovered, now, account = null) {
  const at = now.toISOString();
  if (account) {
    const name = account + (recovered ? " (recovered " + at.slice(0, 10) + ")" : "");
    return { name, displayName: name + " – Caphub trading key" };
  }
  const tag = (recovered ? "recovered " : "created ") + at.slice(0, 16).replace("T", " ") + " UTC";
  return { name: "Trading key, " + tag, displayName: "Caphub trading key, " + tag };
}

/** The keys a recovery must not duplicate on this device: the account's live ones PB named, else this browser's hints. */
export function excludedInRecovery(map, identity, keys) {
  return keys ? keys.map((k) => ({ type: "public-key", id: fromB64u(k.credentialId) })) : knownCredentialsOf(map, identity);
}

/**
 * The credential ids an accepted recovery of `identity` replaced, as far as this page can tell by itself: this
 * browser's hints for it, and keys in PB's list whose hash IS the identity (its first key). Any other id
 * PB names is left alone. Never `current`, the key just made.
 */
export async function replacedKeys(map, identity, keys, current) {
  const ids = new Set(Object.keys(map).filter((c) => map[c] === identity));
  for (const k of keys || []) if (hex(await sha256(fromB64u(k.cose))) === identity) ids.add(k.credentialId);
  ids.delete(current);
  return [...ids];
}

/** The hints without `ids`. */
export function dropKnown(map, ids) {
  return parseKnown(JSON.stringify(Object.fromEntries(Object.entries(map).filter(([c]) => !ids.includes(c)))));
}

/** The credentials this browser knows for `identity` (hints), as WebAuthn excludeCredentials. */
export function knownCredentialsOf(map, identity) {
  return Object.keys(map)
    .filter((c) => map[c] === identity)
    .map((c) => ({ type: "public-key", id: fromB64u(c) }));
}

// ---------------------------------------------------------------- PB as an untrusted key directory

/**
 * PB's `passkeys` link parameter: base64url of the UTF-8 JSON array [{credential_id, cose_public_key}] (1–4, distinct
 * ids), the signed-in person's own rows. Nothing in it is trusted: a candidate counts only after the page verifies
 * the assertion against it (identityFromCandidate).
 */
export function parsePasskeyCandidates(param) {
  if (typeof param !== "string" || param.length === 0 || param.length > 6000 || !/^[A-Za-z0-9_-]+$/.test(param)) {
    throw new Error("bad passkey list");
  }
  let list;
  try {
    list = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(fromB64u(param)));
  } catch {
    throw new Error("bad passkey list");
  }
  if (!Array.isArray(list) || list.length === 0 || list.length > 4) throw new Error("bad passkey list");
  const ids = new Set();
  return list.map((c) => {
    const ok =
      c !== null &&
      typeof c === "object" &&
      !Array.isArray(c) &&
      Object.keys(c).length === 2 &&
      typeof c.credential_id === "string" &&
      /^[A-Za-z0-9_-]{16,1366}$/.test(c.credential_id) &&
      typeof c.cose_public_key === "string" &&
      /^[A-Za-z0-9_-]{40,1400}$/.test(c.cose_public_key);
    if (!ok || ids.has(c.credential_id)) throw new Error("bad passkey list");
    ids.add(c.credential_id);
    return { credentialId: c.credential_id, cose: c.cose_public_key };
  });
}

/** `#rulebook=<base64url>` or `#sign=<base64url>`, optionally followed by `&passkeys=<PB's list>`; nothing else. */
export function parseHandoff(hash, kind) {
  const [value, ...rest] = hash.slice(("#" + kind + "=").length).split("&");
  if (!hash.startsWith("#" + kind + "=") || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("it is malformed");
  // A rule book may come with the version in force now (&current=, checked against its prev_hash), then the keys.
  let current = null;
  if (kind === "rulebook" && rest.length && rest[0].startsWith("current=")) {
    current = rest.shift().slice("current=".length);
    if (!/^[A-Za-z0-9_-]+$/.test(current)) throw new Error("it is malformed");
  }
  if (rest.length > 1 || (rest.length === 1 && !rest[0].startsWith("passkeys="))) throw new Error("unknown link parameter");
  return { value, current, passkeys: rest.length ? parsePasskeyCandidates(rest[0].slice("passkeys=".length)) : null };
}

/** One CBOR head, shortest form only, definite lengths only (as the box). */
function cborHead(b, i) {
  if (i >= b.length) throw new Error("short");
  const major = b[i] >> 5;
  const info = b[i] & 31;
  if (info < 24) return { major, val: info, next: i + 1 };
  const n = { 24: 1, 25: 2, 26: 4 }[info];
  if (!n || i + 1 + n > b.length) throw new Error("bad head");
  let val = 0;
  for (let k = 1; k <= n; k++) val = val * 256 + b[i + k];
  if (val < { 1: 24, 2: 256, 4: 65536 }[n]) throw new Error("not shortest");
  return { major, val, next: i + 1 + n };
}

/**
 * A COSE public key exactly as the box accepts it (keys-passkeys cose.rs): ES256 {1:2,3:-7,-1:1,-2:x,-3:y},
 * EdDSA {1:1,3:-8,-1:6,-2:x}, RS256 {1:3,3:-257,-1:n,-2:e}, those labels only, in CTAP2 canonical order, canonical
 * CBOR, the whole input consumed. Point and modulus checks as the box's. Anything else throws.
 */
export function parseCoseKey(bytes) {
  const b = new Uint8Array(bytes);
  const m = cborHead(b, 0);
  if (m.major !== 5) throw new Error("not a map");
  let i = m.next;
  const labels = [];
  const vals = new Map();
  for (let k = 0; k < m.val; k++) {
    const kh = cborHead(b, i);
    if (kh.major !== 0 && kh.major !== 1) throw new Error("bad label");
    const label = kh.major === 0 ? kh.val : -1 - kh.val;
    const vh = cborHead(b, kh.next);
    let v;
    if (vh.major === 0) v = vh.val;
    else if (vh.major === 1) v = -1 - vh.val;
    else if (vh.major === 2) {
      if (vh.next + vh.val > b.length) throw new Error("short");
      v = b.slice(vh.next, vh.next + vh.val);
      vh.next += vh.val;
    } else throw new Error("bad value");
    labels.push(label);
    vals.set(label, v);
    i = vh.next;
  }
  if (i !== b.length) throw new Error("trailing bytes");
  const is = (want) => labels.length === want.length && want.every((l, k) => labels[k] === l);
  const bstr = (l, len) => vals.get(l) instanceof Uint8Array && (len === undefined || vals.get(l).length === len);
  const kty = vals.get(1);
  const alg = vals.get(3);
  if (kty === 2 && alg === -7 && is([1, 3, -1, -2, -3]) && vals.get(-1) === 1 && bstr(-2, 32) && bstr(-3, 32)) {
    return { alg: -7, x: vals.get(-2), y: vals.get(-3) };
  }
  if (kty === 1 && alg === -8 && is([1, 3, -1, -2]) && vals.get(-1) === 6 && bstr(-2, 32) && ed25519Acceptable(vals.get(-2))) {
    return { alg: -8, x: vals.get(-2) };
  }
  if (kty === 3 && alg === -257 && is([1, 3, -1, -2]) && bstr(-1) && bstr(-2)) {
    const n = vals.get(-1);
    const e = vals.get(-2);
    const bits = n.length && n[0] ? (n.length - 1) * 8 + (32 - Math.clz32(n[0])) : 0;
    if (bits >= 2048 && bits <= 4096 && e.length === 3 && e[0] === 1 && e[1] === 0 && e[2] === 1) return { alg: -257, n, e };
  }
  throw new Error("unsupported key");
}

// Ed25519 y coordinates (little-endian, sign bit cleared) of the small-order points, as the box refuses them.
const ED_SMALL_ORDER_Y = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
];
function ed25519Acceptable(x) {
  const y = Uint8Array.from(x);
  y[31] &= 0x7f;
  if (y[31] === 0x7f && y.slice(1, 31).every((v) => v === 0xff) && y[0] >= 0xed) return false;
  return !ED_SMALL_ORDER_Y.includes(hex(y));
}

/** ECDSA DER (SEQUENCE {r, s}) → raw r||s of 64 bytes, for WebCrypto. Strict DER; anything else throws. */
export function ecdsaDerToRaw(der) {
  const d = new Uint8Array(der);
  if (d.length < 8 || d[0] !== 0x30 || d[1] !== d.length - 2) throw new Error("bad signature");
  let i = 2;
  const part = () => {
    if (d[i] !== 0x02) throw new Error("bad signature");
    const len = d[i + 1];
    let v = d.slice(i + 2, i + 2 + len);
    if (len < 1 || len > 33 || v.length !== len || (len === 33 && v[0] !== 0)) throw new Error("bad signature");
    if (v[0] & 0x80 || (len > 1 && v[0] === 0 && !(v[1] & 0x80))) throw new Error("bad signature");
    i += 2 + len;
    if (v.length === 33) v = v.slice(1);
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    return out;
  };
  const r = part();
  const s = part();
  if (i !== d.length) throw new Error("bad signature");
  const raw = new Uint8Array(64);
  raw.set(r, 0);
  raw.set(s, 32);
  return raw;
}

/**
 * The identity of a first-registration passkey on a device without hints, from PB's candidates. Only the
 * candidate whose credential id equals the assertion's rawId; the page checks the whole assertion itself (clientData
 * type, its own challenge, the exact origin; rpIdHash, UP and UV; the signature against the candidate key) and then
 * identity = SHA-256 of PB's exact COSE bytes. Any failure, or a browser without the key's algorithm, is
 * NOT_MADE_HERE: PB can withhold, never name, an identity.
 * `a` = { rawId (b64u), authenticatorData, clientDataJSON, signature (bytes) }.
 */
export async function identityFromCandidate(candidates, a, challenge, keysHost, subtle) {
  try {
    const c = (candidates || []).find((k) => k.credentialId === a.rawId);
    if (!c) throw new Error("no candidate");
    const coseBytes = fromB64u(c.cose);
    const key = parseCoseKey(coseBytes);
    const cd = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(a.clientDataJSON));
    // The exact origin (scheme https, then the keys host), built without a URL literal (the page loads nothing from elsewhere).
    if (cd.type !== "webauthn.get" || cd.challenge !== b64u(challenge) || cd.origin !== ["https:", "", keysHost].join("/") || ("crossOrigin" in cd && cd.crossOrigin !== false) || "topOrigin" in cd) {
      throw new Error("client data");
    }
    const ad = new Uint8Array(a.authenticatorData);
    if (ad.length < 37 || hex(ad.slice(0, 32)) !== hex(await sha256(utf8.encode(keysHost)))) throw new Error("rp id");
    if ((ad[32] & 0x05) !== 0x05) throw new Error("UP/UV");
    const signed = new Uint8Array(ad.length + 32);
    signed.set(ad, 0);
    signed.set(await sha256(new Uint8Array(a.clientDataJSON)), ad.length);
    let ok;
    if (key.alg === -7) {
      const pub = new Uint8Array(65);
      pub[0] = 4;
      pub.set(key.x, 1);
      pub.set(key.y, 33);
      const k = await subtle.importKey("raw", pub, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      ok = await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, k, ecdsaDerToRaw(a.signature), signed);
    } else if (key.alg === -8) {
      const k = await subtle.importKey("raw", key.x, { name: "Ed25519" }, false, ["verify"]);
      ok = await subtle.verify({ name: "Ed25519" }, k, new Uint8Array(a.signature), signed);
    } else {
      const jwk = { kty: "RSA", n: b64u(key.n), e: "AQAB", alg: "RS256", ext: true };
      const k = await subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
      ok = await subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, k, new Uint8Array(a.signature), signed);
    }
    if (!ok) throw new Error("signature");
    return hex(await sha256(coseBytes));
  } catch {
    throw new Error(NOT_MADE_HERE);
  }
}

/**
 * The door's egress addresses from the box's measured config (/.well-known/keys-page `door_ips`; never
 * from PB): the connect form asks the user to lock the exchange key to exactly these. Canonical IPv4 (no leading
 * zeros) or lowercase IPv6 text, 1–8, distinct; anything else and the line is hidden (an empty list).
 */
export function configDoorIps(list) {
  if (!Array.isArray(list) || list.length < 1 || list.length > 8) return [];
  const v4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  const v6 = (s) =>
    /^[0-9a-f:]{2,39}$/.test(s) &&
    s.split("::").length <= 2 &&
    s.split(":").every((g) => g.length <= 4 && (g === "" || !/^0./.test(g))) &&
    (s.includes("::") ? s.split(":").filter((g) => g !== "").length < 8 : s.split(":").length === 8);
  const ok = list.every((s) => typeof s === "string" && (v4.test(s) || v6(s)));
  return ok && new Set(list).size === list.length ? list.slice() : [];
}

/** The connect form's line for the door addresses ("" when none: the line is hidden). */
export function doorIpLine(ips) {
  if (!ips.length) return "";
  return (ips.length === 1 ? "Lock this key to exactly this IP: " : "Lock this key to exactly these IPs: ") + ips.join(", ");
}

// ---------------------------------------------------------------- my events

/** The page's words for a browser without WebCrypto X25519 (the page never falls back to crypto written in JS). */
export const BROWSER_TOO_OLD =
  "This browser is too old to read your events safely. Use Chrome 133, Safari 17, Firefox 130 or newer.";

/**
 * A fresh reader key for one read: X25519 from WebCrypto, the private half non-extractable and kept in
 * memory only; the public half (32 raw bytes, base64url) goes into the statement. Throws BROWSER_TOO_OLD where the
 * browser has no WebCrypto X25519.
 */
export async function newReaderKey(subtle = globalThis.crypto && globalThis.crypto.subtle) {
  let pair;
  try {
    pair = await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
  } catch {
    throw new Error(BROWSER_TOO_OLD);
  }
  if (!pair || !pair.privateKey || pair.privateKey.extractable !== false) throw new Error(BROWSER_TOO_OLD);
  const raw = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
  if (raw.length !== 32) throw new Error(BROWSER_TOO_OLD);
  return { privateKey: pair.privateKey, readerPub: b64u(raw) };
}

/**
 * The ReadMyEvents body: its own statement kind, never accepted by /v1/statements. The identity and
 * issued_at are the statement's own; the body carries the box's one-time challenge and the reader key.
 * (Body field names are frozen by the box side.)
 */
export function readMyEventsBody(challenge, readerPub, before) {
  if (typeof challenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) throw new Error("bad read challenge");
  if (typeof readerPub !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(readerPub)) throw new Error("bad reader key");
  if (before === undefined) return { kind: "read_my_events", challenge, reader_pub: readerPub };
  // A page of older records. Signed, so the passkey approves exactly this page: ≥ 1 stream (bounded by the grant), each seq ≥ 1.
  const keys = before !== null && typeof before === "object" && !Array.isArray(before) ? Object.keys(before) : [];
  const stream = (s) => /^identity:[0-9a-f]{64}$/.test(s) || /^tenant:[0-9a-f]{64}$/.test(s);
  if (keys.length < 1 || !keys.every((k) => stream(k) && Number.isSafeInteger(before[k]) && before[k] >= 1)) {
    throw new Error("bad page cursor");
  }
  return { kind: "read_my_events", challenge, reader_pub: readerPub, before: Object.fromEntries(keys.map((k) => [k, before[k]])) };
}

/**
 * The lines shown for one record: plain strings only, for textContent. A record whose check failed is shown
 * as FAILED with the reason, never hidden.
 */
export function eventLines(item) {
  const r = item && item.record;
  const lines = [
    ["Stream", String(item && item.stream)],
    ["Seq", r && Number.isSafeInteger(r.seq) ? String(r.seq) : "?"],
    ["Epoch", r && Number.isSafeInteger(r.epoch) ? String(r.epoch) : "?"],
    [
      "Check",
      item && item.ok === true
        ? "verified"
        : item && item.pending === true && item.ok === false
          ? "PENDING: not in an anchored epoch yet, so not checked"
          : "FAILED" + (item && item.reason ? ": " + String(item.reason) : ""),
    ],
  ];
  if (r && r.event !== undefined) {
    let text;
    try {
      text = canonical(r.event);
    } catch {
      text = "(not canonical JSON)";
    }
    lines.push([item && item.ok === true ? "Event" : "Event (not verified)", text]);
  }
  return lines;
}

/**
 * The my-events answer: {v, nonce, streams, sealed: {v: 1, enc, ct}}. Anything else is refused before
 * opening. streams: 1–16 names, "identity:<64 hex>" or "tenant:<id>"; enc: the 32-byte X25519 HPKE encapsulation.
 */
export function myEventsResponse(r, identity) {
  const b64u = /^[A-Za-z0-9_-]+$/;
  const plain = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
  if (!plain(r) || r.v !== FORMAT_VERSION) throw new Error("unexpected answer from the box");
  if (typeof r.nonce !== "string" || !b64u.test(r.nonce)) throw new Error("bad read nonce");
  const ok = (s) => typeof s === "string" && (/^identity:[0-9a-f]{64}$/.test(s) || /^tenant:[0-9a-f]{64}$/.test(s));
  if (!Array.isArray(r.streams) || r.streams.length < 1 || r.streams.length > 16 || !r.streams.every(ok)) {
    throw new Error("bad stream list");
  }
  // The reader's own identity stream, exactly once: never another identity's records under "My events".
  if (r.streams.filter((x) => x === "identity:" + identity).length !== 1 || new Set(r.streams).size !== r.streams.length) {
    throw new Error("bad stream list");
  }
  const s = r.sealed;
  if (!plain(s) || s.v !== 1) throw new Error("bad sealed bundle");
  if (typeof s.enc !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(s.enc)) throw new Error("bad sealed bundle");
  if (typeof s.ct !== "string" || !b64u.test(s.ct)) throw new Error("bad sealed bundle");
  return { nonce: r.nonce, streams: [...r.streams], sealed: { v: 1, enc: s.enc, ct: s.ct } };
}

/** PB's "My events" menu item (SPEC:195): exactly `#my-events`; it carries nothing (no identity). */
export const MY_EVENTS_ROUTE = "#my-events";
export function isMyEventsRoute(hash) {
  return hash === MY_EVENTS_ROUTE;
}

/** The HPKE info string of the sealed My events bundle (fixed: the ledger seals with exactly this string). */
export const MY_EVENTS_HPKE_INFO = "caphub-ledger-my-events-v1";

/**
 * The page-level line for a read: FAILED whenever any record's checks did not all pass (only ok === true
 * counts as checked), or the result isn't a list of records; truncation is always said. Records keep their order.
 */
/** The most records one read returns, across all streams. */
export const MY_EVENTS_CAP = 2000;

/**
 * The pages read so far (newest page first, each verify.js's result) as one list, newest records first.
 * A truncated page must hold exactly the cap (fewer: older records were dropped silently → FAILED).
 */
export function mergePages(pages, cap = MY_EVENTS_CAP) {
  if (!Array.isArray(pages) || pages.length < 1 || !pages.every((p) => p && Array.isArray(p.items))) return null;
  const real = (p) => p.items.filter((i) => i && i.record !== null).length;
  return {
    items: pages.flatMap((p) => [...p.items].reverse()),
    truncated: pages[pages.length - 1].truncated === true,
    short: pages.find((p) => p.truncated === true && real(p) !== cap) || null,
    shown: pages.reduce((n, p) => n + real(p), 0),
  };
}

export function eventsSummary(result, cap = MY_EVENTS_CAP) {
  if (Array.isArray(result)) result = mergePages(result, cap);
  const items = result && Array.isArray(result.items) ? result.items : null;
  if (!items) return { failed: true, text: "FAILED: the records could not be checked." };
  const short = result.short !== undefined ? result.short : result.truncated === true && items.length !== cap ? result : null;
  if (short) {
    return { failed: true, text: "FAILED: a read says it was cut at " + cap + " records but holds fewer." };
  }
  // A pending record (not anchored yet) is never counted as checked; it is said, not hidden.
  const pending = items.filter((i) => i && i.ok === false && i.pending === true).length;
  const failed = items.filter((i) => !i || (i.ok !== true && !(i.ok === false && i.pending === true))).length;
  const pendingText = pending ? " " + pending + " not anchored yet (PENDING, not checked)." : "";
  const text =
    (failed
      ? "FAILED: " + failed + " of " + items.length + " records did not check out." + pendingText
      : pending
        ? items.length - pending + " records checked." + pendingText
        : items.length + " records, all checked.") +
    // A cut read offers "Show older" (a new signed read); the line says how many are shown.
    (result.truncated === true ? " Showing your newest " + (result.shown ?? items.length) + " records." : "");
  return { failed: failed > 0, text };
}

// ---------------------------------------------------------------- HPKE open (RFC 9180)

/**
 * RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM, single shot (seq 0), built only on
 * WebCrypto's own X25519, HMAC-SHA256 and AES-GCM (not a JS implementation of any primitive).
 * `privateKey`: the non-extractable reader key; `readerPub`: its raw public half (32 bytes); `enc`: the sender's
 * 32-byte ephemeral key. Throws on any failure (a wrong key, a tampered ciphertext or aad).
 */
export async function hpkeOpen({ privateKey, readerPub, enc, ct, info, aad }, subtle = globalThis.crypto.subtle) {
  const be2 = (n) => Uint8Array.of(n >> 8, n & 255);
  const cat = (...p) => {
    const out = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
    let i = 0;
    for (const x of p) (out.set(x, i), (i += x.length));
    return out;
  };
  const hmac = async (key, data) => {
    const k = await subtle.importKey("raw", key.length ? key : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await subtle.sign("HMAC", k, data));
  };
  const expand = async (prk, infoBytes, len) => {
    let t = new Uint8Array(0);
    let out = new Uint8Array(0);
    for (let i = 1; out.length < len; i++) {
      t = await hmac(prk, cat(t, infoBytes, Uint8Array.of(i)));
      out = cat(out, t);
    }
    return out.slice(0, len);
  };
  const V1 = utf8.encode("HPKE-v1");
  const kemSuite = cat(utf8.encode("KEM"), be2(0x0020));
  const hpkeSuite = cat(utf8.encode("HPKE"), be2(0x0020), be2(0x0001), be2(0x0002));
  const lExtract = (suite, salt, label, ikm) => hmac(salt, cat(V1, suite, utf8.encode(label), ikm));
  const lExpand = (suite, prk, label, inf, len) => expand(prk, cat(be2(len), V1, suite, utf8.encode(label), inf), len);
  enc = new Uint8Array(enc);
  readerPub = new Uint8Array(readerPub);
  if (enc.length !== 32 || readerPub.length !== 32) throw new Error("bad HPKE key");
  // Decap: the sender's public key, our private key (WebCrypto refuses an all-zero shared secret).
  const pkE = await subtle.importKey("raw", enc, { name: "X25519" }, false, []);
  const dh = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pkE }, privateKey, 256));
  if (dh.every((b) => b === 0)) throw new Error("bad HPKE key");
  const eaePrk = await lExtract(kemSuite, new Uint8Array(0), "eae_prk", dh);
  const shared = await lExpand(kemSuite, eaePrk, "shared_secret", cat(enc, readerPub), 32);
  // Key schedule, base mode (no PSK).
  const pskIdHash = await lExtract(hpkeSuite, new Uint8Array(0), "psk_id_hash", new Uint8Array(0));
  const infoHash = await lExtract(hpkeSuite, new Uint8Array(0), "info_hash", new Uint8Array(info));
  const ctx = cat(Uint8Array.of(0), pskIdHash, infoHash);
  const secret = await lExtract(hpkeSuite, shared, "secret", new Uint8Array(0));
  const key = await lExpand(hpkeSuite, secret, "key", ctx, 32);
  const nonce = await lExpand(hpkeSuite, secret, "base_nonce", ctx, 12);
  const k = await subtle.importKey("raw", key, { name: "AES-GCM" }, false, ["decrypt"]);
  return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: new Uint8Array(aad), tagLength: 128 }, k, new Uint8Array(ct)));
}

/**
 * A link prefix from the box config (f8a7362: ledger.explorer_base / ledger.anchor_tx_base): exactly
 * an https URL of a lowercase host and a path ending in "/", no userinfo, port, query or fragment, at most 200 characters, already
 * normalized. Anything else: null (the page shows text only).
 */
export function linkBase(s) {
  if (typeof s !== "string" || s.length > 200 || !/^https:\/\/[a-z0-9.-]+\/[A-Za-z0-9._~\/-]*$/.test(s) || !s.endsWith("/")) return null;
  let u;
  try {
    u = new URL(s);
  } catch {
    return null;
  }
  return u.protocol === "https:" && !u.username && !u.password && !u.port && !u.search && !u.hash && u.href === s ? s : null;
}

/**
 * The links of one CHECKED record: its epoch on the explorer (`<base><n>.html`) and its anchor tx
 * (`<base><0x…64 hex>`). Only for ok records, only with a valid base; [] otherwise (text only).
 */
export function eventLinks(item, bases) {
  if (!item || item.ok !== true) return [];
  const out = [];
  if (bases.explorer && Number.isSafeInteger(item.epoch) && item.epoch > 0) {
    out.push(["Epoch on the explorer", bases.explorer + item.epoch + ".html", "epoch " + item.epoch]);
  }
  if (bases.tx && item.tx && typeof item.tx.tx === "string" && /^0x[0-9a-f]{64}$/.test(item.tx.tx)) {
    // The tx hash isn't in the signed root: a lookup, not part of "verified".
    out.push(["Anchor transaction (look up; not checked here)", bases.tx + item.tx.tx, item.tx.tx]);
  }
  return out;
}

// ---------------------------------------------------------------- plain words for every refusal and box error

/** The box's registration challenge ran out (single use, 5 minutes): start again from PB. */
export const TOOK_TOO_LONG = "That took too long. Start again from Caphub.";

/** Never says whether it worked: for an answer that may come after something was saved (a 5xx, the box's internal). */
export const MAY_HAVE_WORKED = "We don't know yet if this went through. Check in Caphub before you try again.";

const WRONG_SITE = "Wrong site for this key. Open this page from Caphub.";
const NO_GOOD = "That didn't work. Try again.";
const LIMITS_CHANGED = "Your fund's limits changed in the meantime. Start again from Caphub.";

// Every "Try again" here is for an answer given before anything was saved (a refusal is recorded as refused and
// changes nothing); an answer that may come later says MAY_HAVE_WORKED instead.
const REFUSAL_TEXT = {
  unknown_identity: "We don't know this trading key. Use your account's key, or recover it in Caphub's Settings.",
  unknown_credential: "We don't know this trading key. Use your account's key, or recover it in Caphub's Settings.",
  keys_host_mismatch: WRONG_SITE,
  bad_client_data: NO_GOOD,
  challenge_mismatch: "This link no longer works. Go back to Caphub and start again.",
  challenge_expired: TOOK_TOO_LONG,
  origin_mismatch: WRONG_SITE,
  rp_id_mismatch: WRONG_SITE,
  user_not_present_or_verified: "Your device didn't confirm it was you. Try again and approve on your device.",
  unsupported_algorithm: "This kind of trading key isn't supported. Try another device or browser.",
  bad_signature: NO_GOOD,
  statement_expired: TOOK_TOO_LONG,
  nonce_reused: "This was already sent. Check in Caphub before you try again.",
  not_allowed_for_identity: "Your trading key can't do this. Go back to Caphub.",
  registration_exists: "This trading key is already set up. Go back to Caphub.",
  // The registration's challenge is spent with this answer: a corrected code needs a new start from the app.
  bad_recovery_code: "That recovery code is wrong. Start the recovery again from Caphub.",
  rule_book_version_mismatch: LIMITS_CHANGED,
  rule_book_prev_hash_mismatch: LIMITS_CHANGED,
  rule_book_tenant_mismatch: "These limits are for another fund. Go back to Caphub.",
  approval_threshold_not_met: "These limits need more approvals. Go back to Caphub.",
  approver_not_authorized: "You can't approve these limits. Go back to Caphub.",
  // Without the box's detail sentence the key check reads as the exchange's answer (plainRefusal adds the prefix).
  key_check_failed: "The exchange didn't accept this key. Check the key and enter it again.",
  exchange_rejected: "The exchange didn't accept this key. Check the key and enter it again.",
  tenant_stopped: "This fund is stopped. Contact support in Caphub's Help.",
  chain_stopped: "This trading key is stopped. Contact support in Caphub's Help.",
  key_pending: "Another exchange key is still being set up. Try again in a minute.",
  key_not_awaiting_id: "This step isn't possible for this key right now. Go back to Caphub.",
  malformed: NO_GOOD,
  internal: MAY_HAVE_WORKED,
};

/** The first sentence of a key-check refusal; the box's own detail sentence follows it. */
const KEY_CHECK_PREFIX = "This exchange key can't be used.";

const API_ERROR_TEXT = {
  malformed: NO_GOOD,
  unsupported_version: "This page is out of date. Reload it and try again.",
  starting: "We're starting up. Try again in a minute.",
  s3_unavailable: MAY_HAVE_WORKED,
  ledger_unavailable: MAY_HAVE_WORKED,
  kms_unavailable: MAY_HAVE_WORKED,
  not_found: "This link no longer works. Go back to Caphub and start again.",
  // Never says whether it worked: the box doesn't know either.
  outcome_unknown: MAY_HAVE_WORKED,
  request_id_conflict: "This link no longer works. Go back to Caphub and start again.",
  exchange_unavailable: "The exchange can't be reached right now. Try again later.",
  recovery_in_flight: "A recovery of this trading key is already open. Finish it, or start again from Caphub.",
  registration_in_flight: "Another setup is already open. Finish it, or start again from Caphub.",
  busy: MAY_HAVE_WORKED,
};

const KEY_CHECK_DETAIL_TEXT = {
  no_rule_book: "This link doesn't match your fund. Connect the key again from Caphub.",
  // Both are refused before anything is sent to the exchange (the key never left the box).
  exchange_host_not_approved: "This exchange address isn't supported. Go back to Caphub and pick another.",
  waiting_period: "This exchange address isn't open yet. Go back to Caphub and pick another.",
};

/** A refusal ({ reason, detail?, code? }) in plain words; never the raw reason or code. */
export function plainRefusal(refusal) {
  const r = refusal && typeof refusal.reason === "string" ? refusal.reason : null;
  // A key-check detail the box sends as a code with its own page text (the box's check is unchanged).
  if (r === "key_check_failed" && typeof refusal.detail === "string" && Object.hasOwn(KEY_CHECK_DETAIL_TEXT, refusal.detail)) {
    return KEY_CHECK_DETAIL_TEXT[refusal.detail];
  }
  if (r === "exchange_rejected") {
    const t = exchangeCodeText(refusal.code, refusal.exchange);
    if (t) return t;
  }
  const d = r === "key_check_failed" && refusal.detail ? sentence(refusal.detail) : "";
  if (d) return KEY_CHECK_PREFIX + " " + d;
  return (r && Object.hasOwn(REFUSAL_TEXT, r) && REFUSAL_TEXT[r]) || "This can't be done. Go back to Caphub.";
}

/** A non-200 box answer ({ code, detail }) in plain words; never the raw code. */
export function plainApiError(body, status) {
  const c = body && typeof body.code === "string" ? body.code : null;
  if (c && Object.hasOwn(API_ERROR_TEXT, c)) return API_ERROR_TEXT[c];
  if (status === 403) return VISIT_ENDED;
  return status >= 500 ? MAY_HAVE_WORKED : NO_GOOD;
}

// The box's key-check detail is written for people ("withdrawals are enabled"); shown only as a whole sentence.
const sentence = (s) => {
  const t = String(s).trim().slice(0, 200);
  return /^[\x20-\x7e]+$/.test(t) && !/^[a-z0-9_]+$/.test(t) ? t.charAt(0).toUpperCase() + t.slice(1).replace(/[.]?$/, ".") : "";
};

const DEVICE_ERROR_TEXT = {
  NotAllowedError: "Not confirmed on your device. Try again.",
  AbortError: "The prompt closed. Try again.",
  SecurityError: WRONG_SITE,
  NotSupportedError: "Your device can't make this trading key. Try another device or browser.",
  ConstraintError: "Your device has no screen lock, PIN or biometrics. Set one up, then try again.",
  // Only where nothing was sent yet: a signed request that got no answer says NO_ANSWER_TEXT (app.js noAnswer).
  NetworkError: "No connection. Check your internet and try again.",
};

// ---------------------------------------------------------------- the box's version

/** The released box version this page belongs to: the ONE source (the pipeline refuses a manifest with another one). */
export const BOX_VERSION = "0.15.3";

/**
 * The ledger's origin, from the signed config's ledger.explorer_base (as the box hands it over in /.well-known/keys-page):
 * https, a plain lower-case host written exactly so, no user, no port. Anything else gives null. The box builds its CSP's one
 * outside URL by the same rule (keys-ui status_url).
 */
export function ledgerOrigin(explorerBase) {
  if (typeof explorerBase !== "string" || explorerBase.length > 2048) return null;
  let u;
  try {
    u = new URL(explorerBase);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username || u.password || u.port || !isExchangeHost(u.hostname)) return null;
  if (!explorerBase.startsWith(u.origin + "/") && explorerBase !== u.origin) return null;
  return u.origin;
}
/** The one file the page may fetch from elsewhere: the ledger's status of this box (null: the version stays plain text). */
export function statusUrl(explorerBase) {
  const o = ledgerOrigin(explorerBase);
  return o && o + "/box/status.json";
}

/**
 * PB's user menu, in PB's order, as [id, label, path, newTab], on PB's own origin (core.pbHome's root), never from a link or
 * anything carried. "my-events" is the ledger's page instead. Logout is PB's /logout page, which asks first: this page never
 * logs anyone out itself.
 */
export const PB_MENU = [
  ["portfolio", "Portfolio management", "/", false],
  ["governance", "Governance", "/governance", false],
  ["security", "Security", "/security", true],
  // "My ledger" (it opens the ledger's own page for this account, in the same tab, as PB's).
  ["my-events", "My ledger", null, false],
  ["settings", "Settings", "/settings", false],
  ["help", "Help", "/help", false],
  ["logout", "Logout", "/logout", false],
];
/** The menu's entries as [id, label, url, newTab]; "My events" (<ledger origin>/my/) only when the config names a ledger. */
export function pbMenu(home, explorerBase = null) {
  if (typeof home !== "string") return [];
  let u;
  try {
    u = new URL(home);
  } catch {
    return [];
  }
  if (u.protocol !== "https:" || u.pathname !== "/" || u.search || u.hash) return [];
  const ledger = ledgerOrigin(explorerBase);
  return PB_MENU.filter(([id]) => id !== "my-events" || ledger).map(([id, label, path, tab]) => [
    id,
    label,
    path === null ? ledger + "/my/" : u.origin + path,
    tab,
  ]);
}

// ---------------------------------------------------------------- the keys page's environment (the sidebar and its popup: sidebar.js)
/** The page's own environment, from a fixed table of keys hosts (the config names none); another host: unknown (all grey). */
// The same keys hosts as theme.js's HOSTS and every release config's keys host (tests/js pins all three together).
export const KEYS_HOST_ENVIRONMENT = {
  "keys.capcore.dev": "dev",
  "keys-staging.caphub.app": "staging",
  "keys-staging1.caphub.app": "staging",
  "keys.caphub.app": "production",
};
export function pageEnvironment(hostname) {
  return Object.hasOwn(KEYS_HOST_ENVIRONMENT, hostname) ? KEYS_HOST_ENVIRONMENT[hostname] : null;
}

/** The account name the box hands this visit (from PB's ticket call), checked as parseAccount does; else null ("Menu"). */
export function visitAccount(answer) {
  const a = answer && typeof answer.account === "string" ? answer.account : null;
  if (a === null) return null;
  try {
    return parseAccount(a);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- after the passkey answered

/** Exchange names as the page shows them; the statement carries the lowercase id. */
export const EXCHANGE_NAMES = { bybit: "Bybit", okx: "OKX", binance: "Binance", deribit: "Deribit", coinbase: "Coinbase" };

/**
 * What the page says once the passkey has signed, while the box works: a connect names the exchange the box checks the
 * key with (it can take a while); everything else is saving.
 */
export function signedText(body) {
  const kind = body && typeof body.kind === "string" ? body.kind : "";
  if (kind.startsWith("connect_key")) {
    const name = Object.hasOwn(EXCHANGE_NAMES, body.exchange) ? EXCHANGE_NAMES[body.exchange] : "the exchange";
    return "Signed. The box is checking your key with " + name + ". This can take a minute or two.";
  }
  return "Signed. Saving…";
}

/**
 * The rules a key must meet on its exchange, as the connect form lists them (the box checks every one; the IP line comes
 * from the box's door IPs, see doorIpLine). The same words as PB's own window for that exchange; an exchange without its
 * own words gets the general rules.
 */
const KEY_RULES = {
  bybit: ["Read-Write", "Unified Trading only", "Everything else off"],
  // OKX's own names (Read / Trade / Withdraw); the box takes exactly read_only + trade (box-ex-okx TRADE_PERMS).
  // "Everything else off" covers OKX's Withdraw, Transfer, Loan and Earn (the box takes only read_only + trade).
  okx: ["Read and Trade only", "Everything else off"],
};
const GENERAL_KEY_RULES = ["Trading only", "Withdrawals off", "Everything else off"];
export function keyRules(exchange) {
  return Object.hasOwn(KEY_RULES, exchange) ? [...KEY_RULES[exchange]] : [...GENERAL_KEY_RULES];
}

/** Exchanges whose keys come with a passphrase (the box requires it there, and sends it nowhere else). */
export function usesPassphrase(exchange) {
  return exchange === "okx";
}

/**
 * Review's first lines, in plain words, from the statement itself (what is signed) and the address the page returns
 * to (from PB's link; null when there is none). `what` says what is being done; `rows` are [label, value]. The exchange
 * address is not a row: the page shows it whole, by showHost, right under these. No id or hash is a row (the signed
 * data names no fund by name, so the sentence says "your fund"); every id, the exact bytes and every field stay under
 * Details.
 */
/** A 64-hex id in the summary: its first 8 and last 4 characters (the full value is in Details). */
export function shortId(h) {
  return typeof h === "string" && /^[0-9a-f]{64}$/.test(h) ? h.slice(0, 8) + "…" + h.slice(-4) : String(h);
}

export function reviewSummary(body, returnTo = null, fundName = null) {
  const kind = body && typeof body.kind === "string" ? body.kind : "";
  const rows = [];
  const exchange = () => {
    if (typeof body.exchange === "string") {
      rows.push(["Exchange", Object.hasOwn(EXCHANGE_NAMES, body.exchange) ? EXCHANGE_NAMES[body.exchange] : body.exchange]);
    }
    if (typeof body.exchange_key_id === "string") rows.push(["API key", body.exchange_key_id]);
  };
  let what;
  if (kind === "connect_key_new_tenant") {
    what = "Connect your fund's first key.";
    exchange();
    if (typeof fundName === "string" && fundName.trim()) rows.push(["Fund", fundName]);
    rows.push(["Limits", "None"]);
  } else if (kind === "connect_key") {
    what = "Connect an exchange key to your fund.";
    exchange();
  } else if (kind === "attach_to_tenant") {
    what = "Link this key to your fund.";
  } else if (kind === "detach_from_tenant") {
    what = "Unlink this key from your fund.";
  } else if (kind === "remove_key") {
    what = "Remove this exchange key from the box.";
  } else if (kind === "replace_key") {
    what = "Replace this exchange key with a new one.";
  } else {
    what = "Sign this statement.";
  }
  let back = null;
  try {
    back = returnTo ? new URL(returnTo).origin : null;
  } catch {
    back = null;
  }
  if (back) rows.push(["Afterwards you go back to", back]);
  return { what, rows };
}

/** Plain names for a rule book's limits, as the approval screen lists them (an unknown one keeps its field name). */
const LIMIT_LABELS = {
  daily_turnover_usd: "Daily turnover (USD)",
  max_leverage: "Highest leverage",
  max_order_notional_usd: "Largest order (USD)",
  price_band_bps: "Price band",
  markets: "Markets",
};

/**
 * The rule-book approval's first lines, in plain words: the fund (its name in the rule book, else "your fund"), the version,
 * every default limit by name, how many accounts have their own limits, and how many approvals it needs. No id or hash:
 * those, and every field exactly, are under Details.
 */
/** A limit as people read it: amounts in USD with thousands separators ("500,000"), leverage as "5x", the price band
 * with its percentage ("2% (200 basis points)"); no limit as the rule book's own words. Never the JSON quotes. */
function limitShown(k, value) {
  const dec = /^"(0|[1-9][0-9]*)(\.[0-9]+)?"$/.exec(value);
  if (dec && (k === "daily_turnover_usd" || k === "max_order_notional_usd")) return dec[1].replace(/\B(?=(\d{3})+(?!\d))/g, ",") + (dec[2] || "");
  if (dec && k === "max_leverage") return dec[1] + (dec[2] || "") + "x";
  if (k === "price_band_bps" && /^\d+$/.test(value)) return Number(value) / 100 + "% (" + value + " basis points)";
  return value;
}
/**
 * The version in force now, as PB handed it (&current=): shown only if it is exactly the version the new one names as its
 * previous (canonical hash = prev_hash). null: none, or not that one.
 */
export async function parseCurrentRuleBook(b64u, next, keysHost, identity) {
  if (!b64u || !next || next.prev_hash === null) return null;
  try {
    const p = parseRuleBook(b64u, keysHost, identity);
    if (hex(await sha256(p.bytes)) !== next.prev_hash || p.rulebook.version + 1 !== next.version) return null;
    if (p.rulebook.tenant !== null && p.rulebook.tenant !== next.tenant) return null;
    return p.rulebook;
  } catch {
    return null;
  }
}

const RULE_FIELDS = ["markets", "max_order_notional_usd", "max_leverage", "daily_turnover_usd", "price_band_bps"];
/** One limit for people: "All markets" / "No market" / a list; "No limit"; else limitShown. */
function ruleShown(k, v) {
  if (k === "markets") return v === null ? "All markets" : v.length === 0 ? "No market" : v.join(", ");
  if (v === null) return "No limit";
  return limitShown(k, canonical(v));
}
/** Whether limit `a` lets more through than `b` (no limit, a higher cap, a market more). */
function looserOne(k, a, b) {
  if (k === "markets") {
    if (a === null) return b !== null;
    return b !== null && a.some((m) => !b.includes(m));
  }
  if (a === null) return b !== null;
  if (b === null) return false;
  return Number(a) > Number(b);
}
/**
 * The limits screen's summary: everything that can loosen what the box allows. Rows are [label, value, looser]; looser:
 * the row lets more through than the version in force now, or (an account's own limits) than this version's defaults.
 * An account's own entry REPLACES the defaults entirely for that key (box-limits check.rs rules_for), so it is shown as
 * its complete set. `current`: the version in force (parseCurrentRuleBook), or null. `keys`: key_ref → the box's record
 * ({exchange, exchange_key_id}) to name each account.
 */
export function ruleBookSummary(rb, current = null, keys = {}) {
  const rows = [["Fund", typeof rb.tenant_name === "string" && rb.tenant_name.trim() ? rb.tenant_name : "Your fund"], ["Version", String(rb.version)]];
  // Rows: [label, value, mark]. mark: false; "looser" (lets more through than the version in force: red + "Looser");
  // "red" (only looser than this version's defaults: red, the default named in the value); "heading" (a group's title).
  // A changed value is { old, now } (plus `after` for the default named): the page draws the arrow between the two.
  const change = (old, now) => (current && old !== now ? { old, now } : now);
  const withAfter = (v, after) => (typeof v === "string" ? v + after : { ...v, after });
  const fast = (on) => (on ? "On: accepts urgent updates without the 14-day wait" : "Off");
  rows.push(["Fast lane", change(current ? fast(current.accept_fast_lane) : "", fast(rb.accept_fast_lane)),
    rb.accept_fast_lane && current !== null && !current.accept_fast_lane ? "looser" : false]);
  if (rb.rulebook_kms_key_arn !== null) rows.push(["Your own KMS key", rb.rulebook_kms_key_arn, false]);
  const label = (k) => (Object.hasOwn(LIMIT_LABELS, k) ? LIMIT_LABELS[k] : k);
  rows.push(["Defaults", null, "heading"]);
  for (const k of RULE_FIELDS) {
    const old = current ? current.defaults[k] : undefined;
    const shown = current ? change(ruleShown(k, old), ruleShown(k, rb.defaults[k])) : ruleShown(k, rb.defaults[k]);
    rows.push([label(k), shown, current && looserOne(k, rb.defaults[k], old) ? "looser" : false]);
  }
  // Each account by exchange and the first 4 characters of its API key (the box's record), e.g. "Bybit exAm…".
  const keyName = (ref) => {
    const r = keys[ref];
    const ex = r && typeof r.exchange === "string" ? (Object.hasOwn(EXCHANGE_NAMES, r.exchange) ? EXCHANGE_NAMES[r.exchange] : r.exchange) : "Key";
    // The own record has the whole API key; the approver view only its first 4 characters (exchange_key_id_start).
    const whole = r && typeof r.exchange_key_id === "string" && r.exchange_key_id ? r.exchange_key_id : null;
    const start = r && typeof r.exchange_key_id_start === "string" && r.exchange_key_id_start ? r.exchange_key_id_start : null;
    const id = whole || start;
    return ex + " " + (id ? id.slice(0, 4) + "…" : shortId(ref));
  };
  const refs = [...new Set([...Object.keys(rb.accounts), ...(current ? Object.keys(current.accounts) : [])])].sort();
  for (const ref of refs) {
    const now = Object.hasOwn(rb.accounts, ref) ? rb.accounts[ref] : null;
    // What applies to this key now: its own entry in force, else the defaults in force.
    const before = current ? (Object.hasOwn(current.accounts, ref) ? current.accounts[ref] : current.defaults) : null;
    const name = keyName(ref);
    if (!now) {
      // Its own entry is gone: the defaults apply to this key from now on.
      const looser = RULE_FIELDS.some((k) => looserOne(k, rb.defaults[k], before[k]));
      rows.push([name + " · own limits removed", null, "heading"]);
      rows.push(["Limits", "The defaults apply", looser ? "looser" : false]);
      continue;
    }
    rows.push([name + " · own limits", null, "heading"]);
    for (const k of RULE_FIELDS) {
      const changed = before !== null && ruleShown(k, before[k]) !== ruleShown(k, now[k]);
      if (changed && looserOne(k, now[k], before[k])) {
        rows.push([label(k), change(ruleShown(k, before[k]), ruleShown(k, now[k])), "looser"]);
      } else if (looserOne(k, now[k], rb.defaults[k])) {
        // Not looser than now, but looser than this version's defaults: red, with the default named.
        const shown = changed ? change(ruleShown(k, before[k]), ruleShown(k, now[k])) : ruleShown(k, now[k]);
        rows.push([label(k), withAfter(shown, " (default: " + ruleShown(k, rb.defaults[k]) + ")"), "red"]);
      } else {
        rows.push([label(k), changed ? change(ruleShown(k, before[k]), ruleShown(k, now[k])) : ruleShown(k, now[k]), false]);
      }
    }
  }
  const a = rb.approvers || {};
  const n = Array.isArray(a.identities) ? a.identities.length : 0;
  rows.push(["Approvals needed", String(a.threshold) + " of " + n]);
  return rows;
}

/** The connect form's key rules for `exchange` as one inline list ("Read-Write, Unified Trading only, everything else off"). */
function rulesInline(exchange) {
  return keyRules(exchange).map((t, i) => (i > 0 && /^(Everything|Withdrawals|Trading) /.test(t) ? t[0].toLowerCase() + t.slice(1) : t)).join(", ");
}

/**
 * Why the box refused a key at its check, for a connect to `exchange` (its id in the signed statement), in the page's own
 * words. A fixed table keyed on the box's fixed detail strings (keys-intake records.rs verification_status); never the
 * exchange's text or an unknown string. `doorIps`: the box's door IPs from its measured config (the form's IP line).
 */
export function keyRefusalText(refusal, exchange, doorIps) {
  const name = Object.hasOwn(EXCHANGE_NAMES, exchange) ? EXCHANGE_NAMES[exchange] : "the exchange";
  const r = refusal && typeof refusal.reason === "string" ? refusal.reason : "";
  const d = refusal && typeof refusal.detail === "string" ? refusal.detail : "";
  if (r === "exchange_rejected") {
    // A code the page knows (the box's own, or the exchange's): its own words; else the exchange refused the call: a
    // wrong key or secret, the wrong IP, an expired or deleted key.
    const t = exchangeCodeText(refusal.code, exchange);
    if (t) return t;
    return name + " didn't accept this key. Check the API key, the secret and the IP.";
  }
  if (r === "key_check_failed") {
    // The box says this for a key with any other right AND for a read-only one: one text true for both, in the form's
    // own words for this exchange (keyRules), so the two never drift apart.
    if (d === "the key can do more than trade") {
      return "This key has the wrong permissions. On " + name + " set: " + rulesInline(exchange) + ".";
    }
    if (d === "withdrawals are enabled") return "This key allows withdrawals. Turn them off on " + name + ", then enter the key again.";
    if (d === "the key is not locked to the box's IPs only" || d === "the key is not IP-restricted") {
      const ips = Array.isArray(doorIps) ? doorIps.filter((x) => typeof x === "string" && x) : [];
      if (ips.length === 1) return "This key isn't IP locked. On " + name + ", allow only " + ips[0] + ", then enter the key again.";
      if (ips.length > 1) return "This key isn't IP locked. On " + name + ", allow only " + ips.join(", ") + ", then enter the key again.";
      return "This key isn't IP locked. Lock it on " + name + ", then enter the key again.";
    }
  }
  // Any other detail: the box refused it, not the exchange.
  return "This key can't be used as it is. Check its settings on " + name + " and enter it again.";
}

/**
 * The page's own words for a code inside exchange_rejected: the box's own (an existing key re-checked at an address its
 * fund no longer has: box-main intake.rs recheck_server) and the exchanges' codes that their docs explain. null: none.
 */
function exchangeCodeText(code, exchange) {
  const c = typeof code === "string" ? code : "";
  const name = Object.hasOwn(EXCHANGE_NAMES, exchange) ? EXCHANGE_NAMES[exchange] : "the exchange";
  if (c === "exchange_host_not_approved") return KEY_CHECK_DETAIL_TEXT.exchange_host_not_approved;
  if (exchange === "okx" && c === "50119") return "OKX doesn't know this key here. Make sure it's from the OKX site your account is on (Europe, US or global).";
  if (exchange === "bybit" && (c === "33004" || c === "-2015")) return "This Bybit key has expired. Make a new key and connect it.";
  if ((exchange === "bybit" && c === "10005") || (exchange === "okx" && c === "50120")) {
    return "This key has the wrong permissions. On " + name + " set: " + rulesInline(exchange) + ".";
  }
  return null;
}

/**
 * What the page offers after a refusal of a statement of kind `kind`:
 * - "again": the key itself was the problem (the exchange refused it, or its rights or IP lock): back to the form, the
 *   exchange and API key kept, the secret empty;
 * - "remake": this statement is used up (expired, or its nonce already used): the page makes a new one to sign;
 * - "final": signing again can't change it (the wrong link or fund, not allowed, a day's limit of failed checks).
 */
export function refusalAction(refusal, kind) {
  const r = refusal && typeof refusal.reason === "string" ? refusal.reason : "";
  const detail = refusal && typeof refusal.detail === "string" ? refusal.detail : "";
  if (r === "statement_expired" || r === "nonce_reused") return "remake";
  const connect = typeof kind === "string" && kind.startsWith("connect_key");
  if (connect && r === "exchange_rejected") return "again";
  // Another try with the same address can't pass: no rule book, the daily cap, an address the box doesn't connect to, or
  // one it doesn't use yet.
  const finalDetail = ["no_rule_book", "exchange_host_not_approved", "waiting_period"].includes(detail) || /^too many failed key checks/.test(detail);
  if (connect && r === "key_check_failed" && !finalDetail) return "again";
  return "final";
}

/**
 * What an unlink's Review may say about its key, from the box's own verified record (GET /v1/keys/<key_ref>), never the
 * link. `read` is { record } or { status } (an HTTP status, 0 for no answer). The box lets only the key's OWNER unlink it,
 * and only from the fund it is in, and never a removed key (keys-intake records.rs next_record): the page names the key and
 * offers Sign exactly then, and takes Sign away only on a definite answer that the box would refuse. When the record can't
 * be read, unlinking stays possible (it is a safety action) without names.
 * Returns { rows, note, sign }.
 */
/**
 * A statement handed over by a link names a key only by reference: the page names it from the box's own record and
 * signs only a key of this identity (and, for link/unlink, of that fund's state). No record that says so: no Sign.
 */
export function handedKeyView(read, body, identity) {
  const keyRef = body && body.key_ref;
  const r = read && read.record;
  const no = (note) => ({ rows: [], note, sign: false });
  if (!(r && typeof r === "object" && r.key_ref === keyRef)) {
    // The box answers another user's key exactly like an unknown one: one text for both.
    if (read && read.status === 404) return no(NOT_AMONG_YOURS);
    return no("This key can't be shown right now. Nothing changed. Try again from Caphub.");
  }
  if (r.owner !== identity) return no(NOT_AMONG_YOURS);
  // "Already gone" only when the record is this identity's own and says removed.
  const state = r.status && typeof r.status.state === "string" ? r.status.state : "";
  if (state === "removed") return no("This key is already removed. Nothing changed. Go back to Caphub.");
  if (body.kind === "detach_from_tenant" && r.tenant !== body.tenant) return no("This key isn't linked to this fund. Nothing changed.");
  const rows = [];
  if (typeof r.exchange === "string") rows.push(["Exchange", Object.hasOwn(EXCHANGE_NAMES, r.exchange) ? EXCHANGE_NAMES[r.exchange] : r.exchange]);
  if (typeof r.exchange_key_id === "string") rows.push(["API key", r.exchange_key_id]);
  if (body.kind === "replace_key" && typeof body.exchange_key_id === "string") rows.push(["New API key", body.exchange_key_id]);
  return { rows, note: "", sign: true };
}

/** Another user's key and an unknown one read the same (the box answers both alike). */
export const NOT_AMONG_YOURS = "This key isn't in your list. Nothing changed. Go back to Caphub.";

export function unlinkKeyView(read, keyRef, identity, tenant) {
  const r = read && read.record;
  if (r && typeof r === "object" && r.key_ref === keyRef) {
    if (r.owner !== identity) return { rows: [], note: NOT_AMONG_YOURS, sign: false };
    const state = r.status && typeof r.status.state === "string" ? r.status.state : "";
    if (state === "removed") return { rows: [], note: "This key is already removed.", sign: false };
    if (r.tenant !== tenant) return { rows: [], note: "This key isn't linked to this fund.", sign: false };
    const rows = [];
    if (typeof r.exchange === "string") rows.push(["Exchange", Object.hasOwn(EXCHANGE_NAMES, r.exchange) ? EXCHANGE_NAMES[r.exchange] : r.exchange]);
    if (typeof r.exchange_key_id === "string") rows.push(["API key", r.exchange_key_id]);
    return { rows, note: "", sign: true };
  }
  if (read && read.status === 404) return { rows: [], note: NOT_AMONG_YOURS, sign: false };
  return { rows: [], note: "The key's name can't be shown right now. Its reference is under Details.", sign: true };
}

/** Done's heading and its one line for an accepted statement the page then leaves for Caphub with; null where it stays. */
export const LEAVING_TEXT = "Taking you back to Caphub";
export function leavingScreen(kind) {
  if (kind === "connect_key_new_tenant" || kind === "attach_to_tenant") return { title: "Key connected", text: LEAVING_TEXT };
  if (kind === "detach_from_tenant") return { title: "Key unlinked", text: LEAVING_TEXT };
  return null;
}

/** Signed, sent, and no answer came: it may or may not be saved, so the page never says it failed. */
export const NO_ANSWER_TEXT =
  "We don't know yet if this went through. Check in Caphub before you try again.";

/** True for an error that means the box's answer never arrived (the network, or the page's own wait ran out). */
export function isNoAnswer(e) {
  if (!e) return false;
  if (e.name === "TimeoutError" || e.noAnswer === true) return true;
  return e.name === "TypeError" && /fetch|network/i.test(String(e.message));
}

/** A passkey (WebAuthn) or network error in plain words, by its name; null for this page's own errors. */
export function plainDeviceError(e) {
  if (e && e.name === "TypeError" && /fetch/i.test(String(e.message))) return DEVICE_ERROR_TEXT.NetworkError;
  return e && Object.hasOwn(DEVICE_ERROR_TEXT, e.name) ? DEVICE_ERROR_TEXT[e.name] : null;
}

/** Where an unused passkey is left when the browser can't be told (no Signal API). */
export const UNUSED_PASSKEY = "Your device may keep an unused trading key. You can delete it.";

// ---------------------------------------------------------------- masked secret fields (no type=password)

/** What a masked field shows in place of each character (one per UTF-16 code unit, so positions map 1:1). */
export const MASK = "•";

/**
 * One edit of a masked field, from what the browser left in it: `shown` is the field's text after the edit (the old
 * dots plus whatever was typed, pasted or committed), `caret` the caret after it. The text after the caret is the
 * unchanged tail; the dots before the first new character are the unchanged head. Returns the new secret and the
 * dots to show; the secret itself is never shown.
 */
export function maskEdit(secret, shown, caret) {
  const oldLen = secret.length;
  const end = Math.max(0, Math.min(caret, shown.length));
  const tail = Math.min(shown.length - end, oldLen);
  let head = 0;
  while (head < end && head < oldLen - tail && shown[head] === MASK) head++;
  const next = secret.slice(0, head) + shown.slice(head, end) + secret.slice(oldLen - tail);
  return { secret: next, shown: MASK.repeat(next.length), caret: head + (end - head) };
}

/** Shown when someone starts an input-method composition in a secret field: composing is refused there. */
export const NO_COMPOSING = "Type this with a standard keyboard layout.";

/**
 * A secret field. Where the browser masks text fields natively (CSS -webkit-text-security), the field holds the
 * secret as any field does. Elsewhere the secret lives only in this closure: the field's value is dots, rewritten in
 * the same input event, so the clear text is never painted. Input-method composition is refused on both paths (its
 * candidate window would show the text in clear): the field is put back as it was, left so the composition ends, and
 * `onRefuse` is told. `el` needs value, selectionStart/End, setSelectionRange, addEventListener, blur.
 */
export function maskedField(el, native, onRefuse = () => {}) {
  let secret = "";
  let composing = false;
  let before = null; // the field as it was when a composition started: { value, start, end }
  const restore = () => {
    if (!before) return;
    el.value = before.value;
    el.setSelectionRange(before.start, before.end);
  };
  el.addEventListener("compositionstart", () => {
    composing = true;
    before = { value: String(el.value), start: el.selectionStart, end: el.selectionEnd };
    onRefuse(NO_COMPOSING);
    if (typeof el.blur === "function") el.blur(); // ends the composition: no candidate window over a secret
  });
  el.addEventListener("compositionend", () => {
    composing = false;
    restore(); // whatever the composition committed is dropped
    before = null;
  });
  el.addEventListener("input", (e) => {
    if (composing || (e && e.isComposing)) return restore();
    if (!native) {
      const out = maskEdit(secret, String(el.value), el.selectionEnd == null ? String(el.value).length : el.selectionEnd);
      secret = out.secret;
      el.value = out.shown;
      el.setSelectionRange(out.caret, out.caret);
    }
  });
  return native
    ? { get value() { return el.value; }, clear() { el.value = ""; }, native: true }
    : { get value() { return secret; }, clear() { secret = ""; el.value = ""; }, native: false };
}

// ---------------------------------------------------------------- the registration-challenge hop

/**
 * PB's challenge page for a new person's link (PB's first link carries no challenge): `<origin of return_to>/
 * box-link/challenge#state=<state>`, nothing else. The origin is that of a return_to already on this page's pinned
 * callback list (parseLink refused any other), so the page never navigates to an origin the link alone names.
 */
export function challengeUrl(link, callbacks) {
  if (!link || link.op !== "identity" || !link.newUser || link.challenge) throw new Error("no challenge hop for this link");
  if (!isCallbackUrl(link.returnTo) || !callbacks.includes(link.returnTo)) throw new Error("this page doesn't return to that address");
  if (!/^[A-Za-z0-9_-]{43}$/.test(link.state)) throw new Error("bad link state");
  return new URL(link.returnTo).origin + "/box-link/challenge#state=" + link.state;
}

/**
 * What the tab keeps across the hop: the link's state and the SHA-256 of the recovery code (never the code; neither
 * goes to PB). Parsed strictly: anything else is as if nothing was kept.
 */
export function parseHop(json) {
  let v;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!v || typeof v !== "object" || Object.keys(v).sort().join() !== "code_hash,state") return null;
  if (!/^[A-Za-z0-9_-]{43}$/.test(v.state) || typeof v.code_hash !== "string" || !/^[0-9a-f]{64}$/.test(v.code_hash)) return null;
  return v;
}

/** A second link the page didn't start (another tab, another person's, or a spent one): one plain refusal. */
export const LINK_EXPIRED = "This link has expired. Start again.";

/** The box no longer answers this browser: PB starts a new visit. */
export const VISIT_ENDED = "Your visit has ended. Start again from Caphub.";
