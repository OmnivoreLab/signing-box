// keys-ui page: the DOM around core.js. Talks only to the box that served it (same origin).
import * as core from "./core.js";
import * as verify from "./verify.js";

const $ = (id) => document.getElementById(id);
const KEYS_HOST = location.hostname;
const OLD_STORE = "caphub-keys-identity"; // the old single "current identity": folded into KNOWN, then removed
const KNOWN = "caphub-keys-known";
const LINK_STORE = "caphub-keys-link";

const show = (id) => {
  for (const s of document.querySelectorAll("main > section")) s.hidden = s.id !== id;
};
const say = (id, text, bad = false) => {
  const el = $(id);
  el.textContent = text;
  el.className = bad ? "msg bad" : "msg";
};
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

/** Passkeys registered on this browser (credential id → identity): only to resolve the passkey the user picks. */
function known() {
  let m = core.parseKnown(localStorage.getItem(KNOWN));
  const old = localStorage.getItem(OLD_STORE);
  if (old !== null) {
    m = core.migrateKnown(m, old);
    localStorage.removeItem(OLD_STORE);
    saveKnown(m);
  }
  return m;
}
const saveKnown = (m) => localStorage.setItem(KNOWN, JSON.stringify(m));

/**
 * The identity proved by a passkey assertion IN THIS VISIT ({ identity, credential }), in memory only. Nothing is
 * shown, filled or signed for an identity before this is set: whichever PB account sent the user, a passkey left on
 * this browser by another account is never offered as "yours".
 */
let proven = null;

async function post(path, body) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: core.canonical(body),
    credentials: "omit",
    cache: "no-store",
  });
  const json = await r.json().catch(() => null);
  if (!r.ok) throw plain(core.plainApiError(json, r.status));
  return json;
}

// Every message the user sees is in plain words: refusals and box errors through core's tables, never a raw code.
// Errors already written as a whole sentence for the user are marked plain and shown as they are.
function plain(text) {
  const e = new Error(text);
  e.plain = true;
  return e;
}
const refusalText = (refusal) => core.plainRefusal(refusal);
/** What to show for an error: a plain sentence as it is, else this page's own short reason after `prefix`. */
const why = (prefix, e) => core.plainDeviceError(e) || (e.plain ? e.message : prefix + e.message);

// ---------------------------------------------------------------- registration (4, 13.3, 20.1)

let pendingCode = null;

function newCode() {
  pendingCode = core.recoveryCode(random(16));
  $("recovery-code").textContent = pendingCode;
  $("code-saved").checked = false;
  $("register").disabled = true;
  pendingReg = null;
  $("register").hidden = false;
  $("register-confirm").hidden = true;
  $("start-again-bar").hidden = true;
}

// Firefox (and others) only open a passkey prompt from a user gesture: each ceremony is started synchronously in its
// own click handler, with every option prepared beforehand. So registration is two clicks: "Create passkey" (create),
// then "Confirm with the same passkey" (the possession proof, FORMATS 20.1).
let pendingReg = null;

function register() {
  say("register-msg", "Waiting for your passkey…");
  let options;
  let recovering;
  let oldCode;
  let ch;
  try {
    // FORMATS 71.43, 71.44: only PB issues a first-registration challenge, handed over in the link's fragment.
    // 71.52: or PB's recovery challenge, for the identity PB asked to recover.
    recovering = Boolean(link && link.op === "recover");
    ch = link && (link.op === "identity" || recovering) && link.challenge ? { challenge: link.challenge } : null;
    oldCode = $("old-code").value;
    if (recovering && !oldCode) throw new Error("enter your current recovery code");
    if (!ch) throw new Error("start from PB: it gives this page the one-time registration challenge");
    options = {
      publicKey: {
        challenge: core.fromB64u(ch.challenge),
        rp: { id: KEYS_HOST, name: "CapHub keys" },
        // A recovery's identity is known: it becomes user.id, so a synced copy of this passkey resolves to it.
        // Named so the device's picker tells passkeys apart (two accounts on one device).
        user: {
          id: core.newUserId(recovering ? link.identity : null, random(16)),
          ...core.passkeyNames(recovering, new Date()),
        },
        // A recovery's user.id is the identity: a passkey this device already holds for it would be REPLACED at
        // create(), before the box accepts. Excluded, so the device refuses instead of overwriting a working passkey.
        excludeCredentials: recovering ? core.knownCredentialsOf(known(), link.identity) : [],
        pubKeyCredParams: core.PUB_KEY_CRED_PARAMS,
        attestation: "none",
        // Discoverable: "Use a passkey I already have" finds it through the device's picker.
        authenticatorSelection: { userVerification: "required", residentKey: "required", requireResidentKey: true },
        timeout: 120000,
      },
    };
  } catch (e) {
    return say("register-msg", "Not registered: " + e.message, true);
  }
  // Called synchronously in the click: nothing is waited on before it.
  const creating = navigator.credentials.create(options);
  $("old-code").value = "";
  // Single use: kept in this function only, never again in the tab's storage (a retry starts from PB).
  link.challenge = null;
  sessionStorage.setItem(LINK_STORE, JSON.stringify(link));
  (async () => {
    const cred = await creating;
    const reg = {
      v: core.FORMAT_VERSION,
      keys_host: KEYS_HOST,
      challenge: ch.challenge,
      credential_id: core.b64u(cred.rawId),
      attestation_object: core.b64u(cred.response.attestationObject),
      client_data_json: core.b64u(cred.response.clientDataJSON),
      recovery_code_hash: await core.recoveryCodeHash(pendingCode),
      recovers: recovering ? link.identity : null,
      possession: null,
    };
    // 20.1: the new credential proves possession over the registration itself; its options are ready before the
    // next click.
    pendingReg = {
      reg,
      recovering,
      oldCode,
      get: {
        publicKey: {
          challenge: await core.possessionChallenge(reg),
          rpId: KEYS_HOST,
          allowCredentials: [{ type: "public-key", id: cred.rawId }],
          userVerification: "required",
          timeout: 120000,
        },
      },
    };
    $("register").hidden = true;
    // The registration carries this code's hash: no other code from here on.
    $("new-code").disabled = true;
    $("register-confirm").hidden = false;
    say("register-msg", "Passkey created. Confirm once more to finish setting up your passkey.");
  })().catch((e) =>
    say(
      "register-msg",
      e.name === "InvalidStateError"
        ? "Not registered: this device already has a passkey for this identity. Use it instead (Back to PB, then \"Use a passkey I already have\")."
        : why("Not registered: ", e),
      true,
    ));
}

function confirmRegistration() {
  const p = pendingReg;
  if (!p) return say("register-msg", "Not registered: create the passkey first", true);
  say("register-msg", "Confirm once more to finish setting up your passkey…");
  // Called synchronously in the click: nothing is waited on before it.
  const getting = navigator.credentials.get(p.get);
  (async () => {
    const proof = await getting;
    const { reg, recovering, oldCode } = p;
    reg.possession = core.assertionOf(proof);
    const out = recovering
      ? await post("/v1/recovery", {
          v: core.FORMAT_VERSION,
          identity: link.identity,
          recovery_code: core.normalizeRecoveryCode(oldCode),
          new_registration: reg,
        })
      : await post("/v1/registration", reg);
    if (out.outcome !== "accepted") {
      // Refused: the box registered nothing, so the passkey the device just made is unused.
      const e = plain(refusalText(out.refusal));
      e.refused = { reason: out.refusal.reason, credential: reg.credential_id };
      throw e;
    }
    // 71.52: a recovery stores only the identity PB named.
    if (recovering && out.identity !== link.identity) throw new Error("the box recovered another identity");
    // The box accepted: from here on never "Not registered". A hint this browser can't keep (storage blocked or
    // full) only means the passkey isn't remembered here.
    if (!/^[0-9a-f]{64}$/.test(out.identity)) throw new Error("the box answered a malformed identity");
    try {
      saveKnown(core.addKnown(known(), reg.credential_id, out.identity));
    } catch {
      say("register-msg", "Registered. This browser couldn't remember the passkey; your device still has it.");
    }
    // Created and confirmed in this visit: proved.
    proven = { identity: out.identity, credential: reg.credential_id };
    pendingCode = null;
    pendingReg = null;
    // 71.44: back to PB with the registered identity.
    if (link && (link.op === "identity" || recovering)) {
      try {
        return leave(core.linkReturn(link, { done: { identity: out.identity, completion: out.completion } }));
      } catch (e) {
        // Registered all the same: drop the link (so no form re-renders with an unregistered code) and say so,
        // visibly, never "Not registered".
        sessionStorage.removeItem(LINK_STORE);
        link = null;
        start();
        return say("connect-msg", "Registered, but PB can't be told: " + e.message, true);
      }
    }
    start();
  })().catch((e) => {
    say("register-msg", why("Not registered: ", e) + (e.refused ? forgetUnused(e.refused.credential) : ""), true);
    // FORMATS 71.43: the challenge is single use and expires after 5 minutes; only PB issues a new one.
    if (e.refused && e.refused.reason === "challenge_expired") offerStartAgain();
  });
}

/**
 * A passkey the device made but the box refused: tell the device it is unknown (Signal API, where the browser has
 * it), else say where it is left. Only after a definite refusal, never when the box's answer is unknown.
 */
function forgetUnused(credentialId) {
  const PKC = window.PublicKeyCredential;
  if (PKC && typeof PKC.signalUnknownCredential === "function") {
    PKC.signalUnknownCredential({ rpId: KEYS_HOST, credentialId }).catch(() => {});
    return "";
  }
  return " " + core.UNUSED_PASSKEY;
}

/** "Start again": back to PB, which starts a fresh link (a new challenge, and here a new recovery code). */
function offerStartAgain() {
  pendingReg = null;
  pendingCode = null;
  $("register").hidden = true;
  $("register-confirm").hidden = true;
  $("start-again-bar").hidden = false;
  $("start-again").focus();
}

function startAgain() {
  if (link) return leave(core.linkReturn(link, { error: "failed" }));
  location.reload();
}

// The recovery code, copied or saved as a file (it is shown once).
function copyCode() {
  if (!pendingCode) return;
  navigator.clipboard.writeText(pendingCode).then(
    () => say("register-msg", "Recovery code copied. Keep it somewhere safe, offline."),
    () => say("register-msg", "Couldn't copy: select the code and copy it by hand.", true),
  );
}

function downloadCode() {
  if (!pendingCode) return;
  const blob = new Blob(["CapHub keys recovery code\n\n" + pendingCode + "\n"], { type: "text/plain" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "caphub-recovery-code.txt";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// ---------------------------------------------------------------- review, then sign (5, 28.2)

let pending = null; // { statement, pasted }

function review(statement, pasted, fromLink = false) {
  pending = { statement, pasted };
  $("review-link").hidden = !fromLink;
  $("review-time").textContent = "Issued " + new Date(statement.issued_at).toString();
  const table = $("review-fields");
  table.replaceChildren();
  for (const [field, value] of core.reviewLines(statement)) {
    const row = table.insertRow();
    row.insertCell().textContent = field;
    row.insertCell().textContent = value;
  }
  $("review-canonical").textContent = core.canonical(statement);
  // 71.121: the first key also creates rule-book v1: "No limits" plus every v1 field, exactly as it is sent.
  const first = statement.body.kind === "connect_key_new_tenant";
  $("review-genesis").hidden = !first;
  if (first) {
    const rbTable = $("review-rb-fields");
    rbTable.replaceChildren();
    for (const [field, value] of core.ruleBookLines(genesis.rulebook)) {
      const row = rbTable.insertRow();
      row.insertCell().textContent = field;
      row.insertCell().textContent = value;
    }
    $("review-rb-hash").textContent = "Rule-book hash " + genesis.hash + " (your fund's tenant id)";
    $("review-rb-canonical").textContent = core.canonical(genesis.rulebook);
  }
  say("review-msg", pasted ? "Your pasted secret goes only to the box, never into the statement." : "");
  show("review");
}

async function sign() {
  const me = proven;
  if (!me || !pending) return;
  say("review-msg", "Waiting for your passkey…");
  try {
    const { statement, pasted } = pending;
    // 71.121: the v1 goes with the statement that approves it, and only that v1.
    const first = statement.body.kind === "connect_key_new_tenant";
    if (first && (!genesis || statement.body.rulebook_hash !== genesis.hash)) throw new Error("the rule book changed; start again from PB");
    // 28.2: only the passkey proved in this visit, never a discoverable pick.
    const cred = await navigator.credentials.get(core.provenGet(await core.statementChallenge(statement), KEYS_HOST, me));
    const submit = {
      v: core.FORMAT_VERSION,
      signed: { statement, assertion: core.assertionOf(cred) },
      pasted,
      co_signature: null,
    };
    if (first) submit.rulebook = genesis.rulebook;
    const out = await post("/v1/statements", submit);
    pending = null;
    $("connect-secret").value = "";
    $("connect-passphrase").value = "";
    if (out.outcome !== "accepted") throw plain(refusalText(out.refusal));
    accepted(statement, out);
  } catch (e) {
    // Dismissing the passkey prompt is a cancel, not a failure.
    if (e.name !== "NotAllowedError") linkFailed = linkFailed || Boolean(link);
    say("review-msg", why("Not accepted: ", e), true);
  }
}

/** An accepted statement is always reported as accepted, even when the way back to PB can't be built. */
function accepted(statement, out) {
  say("done-msg", "Accepted. Statement " + out.statement_hash + (out.key_ref ? ", key " + out.key_ref : "") + ".");
  show("done");
  if (!link) return;
  try {
    const kind = statement.body.kind;
    if (kind === "attach_to_tenant" || kind === "detach_from_tenant") return leave(core.linkReturn(link, { done: statement.body }));
    // 71.121: the key is already attached to tenant = hash(v1); nothing more to sign.
    if (kind === "connect_key_new_tenant") {
      // Used up even if the way back can't be built: a reload never offers the first-key form again.
      genesis = null;
      sessionStorage.removeItem(LINK_STORE);
      return leave(core.linkReturn(link, { done: { kind, tenant: statement.body.rulebook_hash, key_ref: out.key_ref } }));
    }
    // A link that names no key: attach the one just connected.
    if (kind === "connect_key" && out.key_ref && link.op === "link" && link.keyRef === null && link.rulebook == null) {
      return linkStep(out.key_ref);
    }
  } catch (e) {
    say("done-msg", $("done-msg").textContent + " It is not the change PB asked for: " + e.message, true);
  }
}

// ---------------------------------------------------------------- connect a key (52, 65.1)

function connect(ev) {
  ev.preventDefault();
  const me = proven;
  try {
    if (!me) throw new Error("use your passkey first");
    const intake = $("connect-intake").value;
    const fields = {
      exchange: $("connect-exchange").value,
      intake,
      keySpec: $("connect-spec").value,
      exchangeKeyId: $("connect-key-id").value.trim(),
    };
    // 71.121: from a first-key link, this connect also creates the tenant's no-limits v1 (never without a checked one).
    if (link && link.rulebook != null && !genesis) throw new Error("this first-key link was refused; start again from PB");
    const body = genesis
      ? core.connectKeyNewTenantBody({ ...fields, rulebookHash: genesis.hash })
      : core.connectKeyBody(fields);
    const secret = $("connect-secret").value;
    const passphrase = $("connect-passphrase").value;
    if (intake === "pasted" && !secret) throw new Error("paste the secret the exchange gave you");
    const pasted = intake === "pasted" || passphrase
      ? { secret: intake === "pasted" ? secret : "", passphrase: passphrase || null }
      : null;
    review(core.statement(me.identity, KEYS_HOST, body, Date.now(), random(16)), pasted, Boolean(genesis));
  } catch (e) {
    say("connect-msg", e.message, true);
  }
}

// ---------------------------------------------------------------- PB account link (core.parseLink)

let link = null; // { op, state, returnTo, tenant, keyRef[, rulebook] }, kept for this tab until the user goes back to PB
let linkFailed = false;
let genesis = null; // 71.121: core.parseGenesis of a first-key link, checked before the connect form is offered

function leave(url) {
  sessionStorage.removeItem(LINK_STORE);
  link = null;
  location.replace(url);
}

/** Back to PB without a change: cancelled, or failed once a statement was refused. */
function linkBack() {
  if (link) leave(core.linkReturn(link, { error: linkFailed ? "failed" : "cancelled" }));
}

/** The attach/detach statement this link asks for, once its key is known. */
function linkStep(keyRef) {
  if (link.keyRef !== null && keyRef !== link.keyRef) throw new Error("not the key PB named");
  const me = proven;
  review(core.statement(me.identity, KEYS_HOST, core.linkBody(link, keyRef), Date.now(), random(16)), null, true);
}

/** "← Back to PB": a plain link to PB's root, on every screen (it sits in the header); hidden when none is configured. */
function showPbHome() {
  const home = core.pbHome(linkCallbacks, link);
  $("pb-home-bar").hidden = !home;
  if (home) $("pb-home").href = home;
  else $("pb-home").removeAttribute("href");
}

function showLink() {
  $("link-bar").hidden = !link;
  if (!link) return;
  const asks = {
    identity: "PB asks for this passkey's identity",
    recover: "PB asks to recover your identity with a new passkey and your recovery code",
    link: link.rulebook != null
      ? "PB asks to connect your fund's first key, with no limits (tenant " + link.tenant + ")"
      : "PB asks to link a key to tenant " + link.tenant,
    unlink: "PB asks to unlink key " + link.keyRef + " from tenant " + link.tenant,
  }[link.op];
  $("link-what").textContent = asks + ". You go back to " + new URL(link.returnTo).origin + " afterwards.";
}

// ---------------------------------------------------------------- rule-book approval (FORMATS 6, 35.4)

let pendingRuleBook = null; // core.parseRuleBook result

/** A rule book PB handed over (#rulebook=<base64url of its canonical JSON>): taken and cleared before anything else, so
 * it never stays in the URL or history, whatever the page does next. */
/**
 * PB's "My events" item opens #my-events. It names nothing: the person still
 * proves a passkey here first (the device's picker or a new one, same rule as a handed rule book), and only then is
 * a read prepared; records come only from the read the passkey signs. Taken off the URL now.
 */
// Kept for this visit until used, so creating a passkey first still lands on My events (memory only).
let eventsRoute = false;
function takeMyEventsRoute() {
  if (!core.isMyEventsRoute(location.hash)) return false;
  history.replaceState(null, "", location.pathname);
  return true;
}

function takeHandedRuleBook() {
  if (!location.hash.startsWith("#rulebook=")) return null;
  const value = location.hash.slice("#rulebook=".length);
  history.replaceState(null, "", location.pathname);
  return value;
}

/** Renders the rule book from the exact bytes PB sent (never PB's own rendering). */
async function showRuleBook(b64) {
  const me = proven;
  const parsed = core.parseRuleBook(b64, KEYS_HOST, me.identity);
  const body = await core.ruleBookBody(parsed);
  pendingRuleBook = parsed;
  const table = $("rulebook-fields");
  table.replaceChildren();
  for (const [field, value] of core.ruleBookLines(parsed.rulebook)) {
    const row = table.insertRow();
    row.insertCell().textContent = field;
    row.insertCell().textContent = value;
  }
  $("rulebook-hash").textContent = "Rule-book hash " + body.rulebook_hash;
  $("rulebook-canonical").textContent = core.canonical(parsed.rulebook);
  say("rulebook-msg", "");
  show("rulebook");
}

async function approveRuleBook() {
  const me = proven;
  if (!me || !pendingRuleBook) return;
  say("rulebook-msg", "Waiting for your passkey…");
  try {
    const parsed = pendingRuleBook;
    // Minted at signing, so issued_at is fresh (FORMATS 5.6), with a page-minted nonce.
    const statement = core.statement(me.identity, KEYS_HOST, await core.ruleBookBody(parsed), Date.now(), random(16));
    const cred = await navigator.credentials.get(core.provenGet(await core.statementChallenge(statement), KEYS_HOST, me));
    // §35.4: rule books go to /v1/rulebooks as a RuleBookFile, never /v1/statements.
    const out = await post("/v1/rulebooks", {
      rulebook: parsed.rulebook,
      approvals: [{ statement, assertion: core.assertionOf(cred) }],
      box_signature: null,
    });
    if (out.outcome !== "accepted") throw plain(refusalText(out.refusal));
    pendingRuleBook = null;
    say("done-msg", "Rule book version " + parsed.rulebook.version + " is in force. You can go back to PB.");
    show("done");
  } catch (e) {
    say("rulebook-msg", why("Not approved: ", e), true);
  }
}

// ---------------------------------------------------------------- my events (FORMATS 71.146)

// One read: the box's one-time challenge, a fresh non-extractable reader key, and the statement whose hash the passkey
// signs. Prepared on "My events", signed on "Read with passkey" (a passkey prompt starts synchronously in its click).
let eventsRead = null; // { statement, identity, privateKey, readerPub, get, newer }
// 71.149: the pages checked so far in this view (newest first) and the cursor for the next older read.
let eventsPages = [];
let eventsNext = null;
// Bumped on every new view or Close: a read still in flight from an older view is dropped when it lands.
let eventsGen = 0;
// Bumped on every preparation: only the latest one may become the read the passkey signs.
let eventsPrep = 0;

/**
 * Opens and checks the sealed bundle (71.146): HPKE to this read's reader key (aad = the grant nonce), then
 * verify.js (pb-ledger's own checks, vendored): leaf, chain, Merkle path, the ML-DSA-65 root signature under the pin
 * from the measured config, the anchor. Without a pin nothing is opened.
 */
async function openAndVerify(answer, r) {
  if (!ledgerPin) throw new Error("this box has no pinned ledger key");
  const plaintext = await core.hpkeOpen({
    privateKey: r.privateKey,
    readerPub: core.fromB64u(r.readerPub),
    enc: core.fromB64u(answer.sealed.enc),
    ct: core.fromB64u(answer.sealed.ct),
    info: new TextEncoder().encode(core.MY_EVENTS_HPKE_INFO),
    aad: core.fromB64u(answer.nonce),
  });
  return verify.verifyMyEvents(plaintext, answer, ledgerPin, r.newer ? { newer: r.newer } : {});
}

/** "My events": the newest page. "Show older" (71.149): a NEW signed read (new challenge, key, passkey touch). */
function eventsOpen(older) {
  const me = proven;
  if (!me) return;
  const cursor = older === true ? eventsNext : null;
  if (older === true && !cursor) return;
  if (!cursor) {
    eventsGen++;
    eventsPages = [];
    $("events-list").replaceChildren();
  }
  eventsNext = null;
  eventsRead = null;
  $("events-read").hidden = true;
  $("events-older").hidden = true;
  say("events-msg", "Preparing…");
  show("events");
  // Captured now, before any await: a preparation overtaken by Close, a new view or another preparation is dropped.
  const gen = eventsGen;
  const prep = ++eventsPrep;
  const current = () => gen === eventsGen && prep === eventsPrep;
  (async () => {
    const { privateKey, readerPub } = await core.newReaderKey();
    const { challenge } = await post("/v1/my-events/challenge", {});
    if (!current()) return;
    const body = core.readMyEventsBody(challenge, readerPub, cursor ? cursor.before : undefined);
    const statement = core.statement(me.identity, KEYS_HOST, body, Date.now(), random(16));
    const read = {
      statement,
      identity: me.identity,
      newer: cursor ? cursor.newer : null,
      gen,
      privateKey,
      readerPub,
      // Only the passkey proved in this visit (71.146), never a discoverable pick.
      get: core.provenGet(await core.statementChallenge(statement), KEYS_HOST, me),
    };
    if (!current()) return;
    eventsRead = read;
    $("events-read").hidden = false;
    say("events-msg", "Sign this read with your passkey. It changes nothing and leaves no record.");
  })().catch((e) => {
    if (current()) say("events-msg", e.message === core.BROWSER_TOO_OLD ? e.message : "Can't read: " + e.message, true);
  });
}

function eventsSign() {
  const r = eventsRead;
  if (!r) return;
  // Single use: the box burns the challenge on the first attempt; a new read starts from "My events".
  eventsRead = null;
  $("events-read").hidden = true;
  say("events-msg", "Waiting for your passkey…");
  // Called synchronously in the click: nothing is waited on before it.
  const getting = navigator.credentials.get(r.get);
  (async () => {
    const cred = await getting;
    // {v, nonce, streams, sealed}: refused here unless exactly that shape, before anything is opened.
    const answer = core.myEventsResponse(
      await post("/v1/my-events", {
        v: core.FORMAT_VERSION,
        signed: { statement: r.statement, assertion: core.assertionOf(cred) },
      }),
      r.identity,
    );
    say("events-msg", "Checking…");
    const page = await openAndVerify(answer, r);
    if (r.gen !== eventsGen) return; // closed or restarted meanwhile: nothing of it is kept
    // An older page only ever follows the page it links to.
    if (r.newer && eventsPages.length === 0) throw new Error("an older page without the newer one");
    eventsPages.push(page);
    eventsNext = page.next;
    showEvents(eventsPages);
    $("events-older").hidden = !eventsNext;
  })().catch((e) => {
    if (r.gen === eventsGen) say("events-msg", "FAILED: " + e.message, true);
  });
}

/** The checked records; every value through textContent. A failed check is shown as FAILED, never hidden. */
function showEvents(pages) {
  const list = $("events-list");
  list.replaceChildren();
  const result = core.mergePages(pages);
  const items = result ? result.items : [];
  for (const item of items) {
    const table = document.createElement("table");
    table.className = "fields";
    for (const [field, value] of core.eventLines(item)) {
      const row = table.insertRow();
      row.insertCell().textContent = field;
      row.insertCell().textContent = value;
    }
    // A checked record links its epoch and anchor tx (prefixes from the box config; textContent only).
    for (const [field, href, text] of core.eventLinks(item, ledgerLinks)) {
      const row = table.insertRow();
      row.insertCell().textContent = field;
      const a = document.createElement("a");
      a.href = href;
      a.rel = "noopener noreferrer";
      a.target = "_blank";
      a.textContent = text;
      row.insertCell().append(a);
    }
    list.append(table);
  }
  const { failed, text } = core.eventsSummary(pages);
  say("events-msg", text, failed);
}

// ---------------------------------------------------------------- start

function handed() {
  // A statement PB prepared: #sign=<base64url of its canonical JSON>. Reviewed like any other.
  const m = /^#sign=([A-Za-z0-9_-]+)$/.exec(location.hash);
  if (!m) return null;
  history.replaceState(null, "", location.pathname);
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(core.fromB64u(m[1])));
}

// PB's callback URLs for the link handoff: from the box's measured config (/.well-known/keys-page), else the page's
// built-in list for this keys host. Entries the page wouldn't return to (core.isCallbackUrl) are dropped.
let linkCallbacks = core.linkCallbacks(KEYS_HOST);
async function loadLinkCallbacks() {
  try {
    const r = await fetch("/.well-known/keys-page", { credentials: "omit", cache: "no-store" });
    const j = r.ok ? await r.json() : null;
    const list = j && Array.isArray(j.link_callbacks) ? core.configCallbacks(j.link_callbacks, KEYS_HOST) : [];
    if (list.length) linkCallbacks = list;
    // The door's egress addresses (52.7), from the same measured config, never from PB; no built-in fallback.
    doorIps = core.configDoorIps(j && j.door_ips);
    // 71.146: the ledger's root-key pin from the same measured config (strict; never the ledger's or PB's copy).
    try {
      ledgerPin = j && j.ledger_root_key_pin ? verify.parsePin(core.canonical(j.ledger_root_key_pin)) : null;
    } catch {
      ledgerPin = null;
    }
    ledgerLinks = { explorer: core.linkBase(j && j.ledger_explorer_base), tx: core.linkBase(j && j.ledger_anchor_tx_base) };
  } catch {
    // Keep the built-in list; no door line.
  }
  showDoorIps();
  // My events only with a pin: never a page of records that can't be checked.
  $("events-open-bar").hidden = !ledgerPin;
}

let ledgerPin = null;
let ledgerLinks = { explorer: null, tx: null }; // 71.146 link prefixes from the measured config, else text only

let doorIps = [];
/** "Lock this key to exactly this IP: …" on the connect form, with a copy button; hidden when none is configured. */
function showDoorIps() {
  const line = core.doorIpLine(doorIps);
  $("door-ip").textContent = line;
  $("door-ip-bar").hidden = !line;
}
function copyDoorIps() {
  if (!doorIps.length) return;
  navigator.clipboard.writeText(doorIps.join(",")).then(
    () => say("connect-msg", "Copied. Paste it into the exchange's IP restriction."),
    () => say("connect-msg", "Couldn't copy: select the address and copy it by hand.", true),
  );
}
function start() {
  if (takeMyEventsRoute()) eventsRoute = true;
  const wantEvents = eventsRoute;
  const handedRb = takeHandedRuleBook();
  let refused = "";
  try {
    const fresh = core.parseLink(location.hash, linkCallbacks);
    if (fresh) {
      history.replaceState(null, "", location.pathname);
      sessionStorage.setItem(LINK_STORE, JSON.stringify(fresh));
    }
  } catch (e) {
    // A malformed link or an address not on the list: no redirect anywhere.
    history.replaceState(null, "", location.pathname);
    sessionStorage.removeItem(LINK_STORE);
    refused = "This link can't be used: " + e.message;
    say("connect-msg", "This link can't be used: " + e.message, true);
  }
  link = JSON.parse(sessionStorage.getItem(LINK_STORE) || "null");
  showLink();
  showPbHome();
  // 71.52: a recovery from PB: a new passkey for the identity PB names, whatever this browser holds.
  $("recover-fields").hidden = !(link && link.op === "recover");
  if (link && link.op === "recover") {
    $("recover-identity").textContent = link.identity;
    newCode();
    show("register-step");
    return;
  }
  // A statement PB handed over (#sign=), taken from the URL now and kept for after the passkey choice.
  let handedSt = null;
  let handedErr = null;
  if (!link) {
    try {
      handedSt = handed();
    } catch (e) {
      handedErr = e;
    }
  }
  // A PB link or a handed statement/rule book wins over the My events route.
  const toEvents = wantEvents && !link && handedRb === null && handedSt === null && handedErr === null;
  resume = () => continueAs(handedRb, handedSt, handedErr, toEvents);
  if (proven) return resume();
  // Never a stored identity: the user picks a passkey (the device's picker) or creates one, in this visit.
  const identityLink = Boolean(link && link.op === "identity");
  $("use-passkey").disabled = identityLink && !link.linkChallenge;
  if (refused) say("choose-msg", refused, true);
  else {
    say(
      "choose-msg",
      handedRb !== null ? "Use your passkey to open the rule book PB sent." : toEvents ? "Use your passkey to open My events." : "",
    );
  }
  show("choose");
}

let resume = null; // what start() was about to do, run once a passkey is proved in this visit

/** start(), continued for the identity proved in this visit. */
function continueAs(handedRb, handedSt, handedErr, toEvents) {
  const me = proven;
  $("identity").textContent = me.identity;
  if (toEvents) {
    eventsRoute = false; // used once
    // Only after a passkey proof in this visit; then the read's own passkey signature (71.146) brings the records.
    if (!ledgerPin) {
      say("connect-msg", "My events can't be checked on this box: it has no pinned ledger key.", true);
      show("connect");
      return;
    }
    eventsOpen(false);
    return;
  }
  if (handedRb !== null) {
    showRuleBook(handedRb).catch((e) => {
      say("connect-msg", "This rule book can't be signed here: " + e.message, true);
      show("connect");
    });
    return;
  }
  if (link && link.rulebook != null) {
    // 71.121: the v1 is checked (canonical, no limits, this identity the only approver, hash = the named tenant)
    // before the connect form is offered; a tampered one is refused and nothing is signed.
    core.parseGenesis(link, KEYS_HOST, me.identity).then(
      (g) => {
        genesis = g;
        say("connect-msg", "Your fund's first key: connecting it also creates its rule book, with no limits.");
        show("connect");
      },
      (e) => {
        genesis = null;
        linkFailed = true;
        say("connect-msg", "This link can't be used: " + e.message, true);
        show("connect");
      },
    );
    return;
  }
  if (link) {
    try {
      if (link.op !== "identity" && link.keyRef) return linkStep(link.keyRef);
    } catch (e) {
      say("connect-msg", e.message, true);
    }
    show("connect");
    return;
  }
  try {
    if (handedErr) throw handedErr;
    if (handedSt) return review(core.checkHandedStatement(handedSt, KEYS_HOST, me.identity), null, true);
  } catch (e) {
    say("connect-msg", why("Not signed: ", e), true);
  }
  show("connect");
}

// "Use a passkey I already have": a discoverable prompt (the device's picker chooses, nothing pre-selected). The
// picked passkey's identity comes from this browser's registrations; it counts only once asserted here, and for a PB
// identity link the box itself checks the assertion against that identity (FORMATS 71.45).
function usePasskey() {
  const identityLink = Boolean(link && link.op === "identity");
  let challenge = null;
  if (identityLink) {
    challenge = link.linkChallenge;
    // Single use: out of the tab's storage before it is used.
    link.linkChallenge = null;
    sessionStorage.setItem(LINK_STORE, JSON.stringify(link));
    if (!challenge) return say("choose-msg", "Start from PB: it gives this page the one-time link challenge.", true);
  }
  say("choose-msg", "Waiting for your passkey…");
  // Called synchronously in the click: nothing is waited on before it.
  const getChallenge = identityLink ? core.fromB64u(challenge) : random(32);
  const getting = navigator.credentials.get(core.discoverableGet(getChallenge, KEYS_HOST));
  $("use-passkey").disabled = identityLink;
  (async () => {
    const cred = await getting;
    const credential = core.b64u(cred.rawId);
    // This browser's hint, or the passkey's own userHandle (a synced passkey); both are checked by the box.
    let identity;
    try {
      identity = core.pickedIdentity(known(), credential, cred.response.userHandle);
    } catch (e) {
      // FORMATS 71.148(a): no hint and no 32-byte userHandle (a first-registration passkey on another browser). PB's
      // candidates for the signed-in person, checked here against this assertion; PB never names the identity.
      if (e.message !== core.NOT_MADE_HERE || !(link && link.passkeys)) throw e;
      identity = await core.identityFromCandidate(
        link.passkeys,
        {
          rawId: credential,
          authenticatorData: cred.response.authenticatorData,
          clientDataJSON: cred.response.clientDataJSON,
          signature: cred.response.signature,
        },
        getChallenge,
        KEYS_HOST,
        crypto.subtle,
      );
    }
    if (identityLink) {
      const ok = await post("/v1/link", { v: core.FORMAT_VERSION, identity, challenge, assertion: core.assertionOf(cred) });
      if (ok.identity !== identity) throw new Error("the box linked another identity");
      return leave(core.linkReturn(link, { done: { identity: ok.identity, completion: ok.completion } }));
    }
    proven = { identity, credential };
    resume();
  })().catch((e) => {
    // Not a failure: the user can still create a passkey here (exactly these words).
    if (e.message === core.NOT_MADE_HERE) return say("choose-msg", core.NOT_MADE_HERE, true);
    if (identityLink && e.name !== "NotAllowedError") linkFailed = true;
    say("choose-msg", why(identityLink ? "Not linked: " : "Not signed in: ", e), true);
  });
}

// "Create a new passkey": only with PB's one-time registration challenge (FORMATS 71.43).
function newPasskey() {
  if (!(link && link.op === "identity" && link.challenge)) {
    return say("choose-msg", "To create a passkey, start from PB (\"Link your passkey\"): it gives this page the one-time challenge.", true);
  }
  newCode();
  show("register-step");
}

$("code-saved").addEventListener("change", (e) => ($("register").disabled = !e.target.checked));
$("new-code").addEventListener("click", newCode);
$("register").addEventListener("click", register);
$("register-confirm").addEventListener("click", confirmRegistration);
$("start-again").addEventListener("click", startAgain);
$("copy-code").addEventListener("click", copyCode);
$("download-code").addEventListener("click", downloadCode);
$("connect-form").addEventListener("submit", connect);
$("sign").addEventListener("click", sign);
$("cancel").addEventListener("click", () => {
  pending = null;
  show("connect");
});
$("link-back").addEventListener("click", linkBack);
// FORMATS 71.45: an existing passkey (picked by the device) signs PB's link challenge; the box checks it, then PB
// confirms via its status route. Never an identity without a challenge, never a pre-selected one.
$("copy-door-ip").addEventListener("click", copyDoorIps);
$("pb-home").addEventListener("click", () => {
  // Going back to PB ends any link in this tab: a later visit never resumes its state or challenge.
  sessionStorage.removeItem(LINK_STORE);
});
$("use-passkey").addEventListener("click", usePasskey);
$("new-passkey").addEventListener("click", newPasskey);
$("again").addEventListener("click", () => show("connect"));
$("events-open").addEventListener("click", () => eventsOpen(false));
$("events-older").addEventListener("click", () => eventsOpen(true));
$("events-read").addEventListener("click", eventsSign);
$("events-close").addEventListener("click", () => {
  // Nothing of the read is kept: the reader key and the shown records go with the view.
  eventsRead = null;
  eventsGen++;
  eventsPages = [];
  eventsNext = null;
  $("events-older").hidden = true;
  $("events-list").replaceChildren();
  show("connect");
});
$("rb-sign").addEventListener("click", approveRuleBook);
$("rb-cancel").addEventListener("click", () => {
  pendingRuleBook = null;
  show("connect");
});
// The intake and key-type choices follow the exchange (core.EXCHANGE_KEY_SPECS): only what the box accepts is
// offered, and the default is the exchange's usual one (a pasted HMAC secret for most).
const SPEC_LABELS = {
  ed25519: "Ed25519", ecdsa_p256: "ECDSA P-256", rsa2048: "RSA 2048", rsa4096: "RSA 4096",
  hmac_sha256: "HMAC-SHA256", hmac_sha512: "HMAC-SHA512",
};
const INTAKE_LABELS = {
  pasted: "Paste the secret the exchange made",
  bring_your_own: "Bring your own key pair (the box makes it; you register its public half)",
};
function fillSelect(sel, values, labels) {
  const keep = values.includes(sel.value) ? sel.value : values[0];
  sel.replaceChildren(...values.map((v) => {
    const o = document.createElement("option");
    o.value = v;
    o.textContent = labels[v] ?? v;
    return o;
  }));
  if (keep !== undefined) sel.value = keep;
}
function refreshKeyChoices(resetSpec) {
  const exchange = $("connect-exchange").value;
  fillSelect($("connect-intake"), core.intakeOptions(exchange), INTAKE_LABELS);
  const specs = core.keySpecOptions(exchange, $("connect-intake").value);
  if (resetSpec) $("connect-spec").value = "";
  fillSelect($("connect-spec"), specs, SPEC_LABELS);
  $("pasted-fields").hidden = $("connect-intake").value !== "pasted";
}
$("connect-exchange").addEventListener("change", () => refreshKeyChoices(true));
$("connect-intake").addEventListener("change", () => refreshKeyChoices(true));
refreshKeyChoices(true);
if (!window.PublicKeyCredential) say("register-msg", "This browser has no passkey support.", true);
// A page restored from the back/forward cache is not a fresh visit: reload, so no identity proved earlier survives.
addEventListener("pageshow", (e) => {
  if (e.persisted) location.reload();
});
loadLinkCallbacks().finally(start);
