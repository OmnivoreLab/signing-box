// keys-ui page: the DOM around core.js. Talks only to the box that served it (same origin).
import * as core from "./core.js";
import { toast } from "./toast.js";
import { mountSidebar } from "./sidebar.js";

const $ = (id) => document.getElementById(id);
const KEYS_HOST = location.hostname;
const OLD_STORE = "caphub-keys-identity"; // the old single "current identity": folded into KNOWN, then removed
const KNOWN = "caphub-keys-known";
const LINK_STORE = "caphub-keys-link";
// Across a new person's challenge hop to PB, only the link's state and the SHA-256 of the recovery code
// (never the code; neither goes to PB). Cleared on success, failure and restart.
const HOP_STORE = "caphub-keys-hop";

const show = (id) => {
  for (const s of document.querySelectorAll("main > section")) s.hidden = s.id !== id;
  // Done's heading is "Done" each time it is shown; only the page leaving for Caphub changes it (accepted).
  if (id === "done") $("done-title").textContent = DONE_TITLE;
};
const DONE_TITLE = "Done";
// An error shows as PB's toast (bottom right, 4 s; 10 s for the box's answer about a key, as PB shows a failed order),
// no longer as red text in the page: the screen's line keeps the text (what was said), hidden. Other lines stay in the page.
const say = (id, text, bad = false) => {
  const el = $(id);
  el.textContent = text;
  el.className = bad ? "msg bad toasted" : "msg";
  if (bad && text) {
    // The same corner; a popup that shows a failed check stays open (the toast waits beside it, never hides it).
    if (sidebar && !$("status-panel").hidden && !$("status-dot").classList.contains("red")) sidebar.close();
    toast.error(text, bad === "key" ? { duration: 10000 } : undefined);
  }
};
// PB's sidebar, its dot and the popup (sidebar.js, the same files as the ledger's pages): this page's environment from its
// own host table, its own version, the keys page's words; the checks file once the config names the ledger.
const sidebar = mountSidebar({ environment: core.pageEnvironment(location.hostname), version: core.BOX_VERSION, keysPage: true });
/** A status line while the box works: the same line with a moving indicator (the line is a live region already). */
const sayBusy = (id, text) => {
  say(id, text);
  $(id).classList.add("busy");
};

// One signature per press. From the click until the box answers, the screen's sign button is off (a second press does
// nothing); once the passkey has signed and the statement is on its way, Cancel and "Back to PB" are off too. If the
// passkey prompt is cancelled or refused, everything is on again: nothing was sent.
let signing = null; // { buttons, sent } while a press is in progress
let pbHomeOff = false; // "Back to PB" is off while a signed statement is on its way
function startSigning(buttons) {
  if (signing) return false;
  signing = { buttons, sent: false };
  $(buttons[0]).disabled = true;
  return true;
}
function signingSent() {
  if (!signing) return;
  signing.sent = true;
  // The buttons give way to the status line in their place; their own hidden state is kept to put back.
  signing.wasHidden = signing.buttons.map((id) => $(id).hidden);
  for (const id of signing.buttons) {
    $(id).disabled = true;
    $(id).hidden = true;
  }
  pbHomeOff = true;
  for (const id of PB_LINKS) {
    $(id).setAttribute("aria-disabled", "true");
    $(id).classList.add("off");
  }
  closeMenu();
}
/** After no answer: sign and Cancel stay off (a second signature could do it twice), "Back to PB" is on again. */
function showPbHomeOnly() {
  pbHomeOff = false;
  for (const id of PB_LINKS) {
    $(id).removeAttribute("aria-disabled");
    $(id).classList.remove("off");
  }
}
function endSigning() {
  if (!signing) return;
  signing.buttons.forEach((id, i) => {
    $(id).disabled = false;
    if (signing.wasHidden) $(id).hidden = signing.wasHidden[i];
  });
  pbHomeOff = false;
  for (const id of PB_LINKS) {
    $(id).removeAttribute("aria-disabled");
    $(id).classList.remove("off");
  }
  signing = null;
}
const NO_ANSWER_MS = 120000; // the box answers a connect within a minute or so; this page waits two before saying so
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
    credentials: "same-origin", // the box answers only a browser on a visit PB started; that cookie approves nothing
    cache: "no-store",
  });
  const json = await r.json().catch(() => null);
  if (!r.ok) throw plain(core.plainApiError(json, r.status));
  return json;
}

/**
 * A signed statement or rule book to the box. When no readable answer arrives (the network, or no answer within
 * NO_ANSWER_MS), the error is marked noAnswer: it may have been saved, so the page never says it failed.
 */
async function postSigned(path, body) {
  let r;
  try {
    r = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: core.canonical(body),
      credentials: "same-origin",
      cache: "no-store",
      signal: AbortSignal.timeout(NO_ANSWER_MS),
    });
  } catch (e) {
    throw noAnswer(e);
  }
  const json = await r.json().catch(() => null);
  if (!r.ok) throw plain(core.plainApiError(json, r.status));
  if (json === null) throw noAnswer(new Error("unreadable answer"));
  return json;
}
function noAnswer(cause) {
  const e = plain(core.NO_ANSWER_TEXT);
  e.noAnswer = true;
  e.cause = cause;
  return e;
}

// Every message the user sees is in plain words: refusals and box errors through core's tables, never a raw code.
// Errors already written as a whole sentence for the user are marked plain and shown as they are.
function plain(text) {
  const e = new Error(text);
  e.plain = true;
  return e;
}
const refusalText = (refusal) => core.plainRefusal(refusal);
/** A link that can't be used, in plain words (the reason it failed stays this page's own). */
const LINK_REFUSED = "This link can't be used. Go back to Caphub and start again.";
/** What to show for an error: a plain sentence as it is, else this page's own short reason after `prefix`. */
// A plain sentence as it is; anything else (this page's own checks, in technical words) shows only `fallback`: what
// happened and what to do, readable in a toast's 4 s. Which error is raised is unchanged.
const why = (fallback, e) => core.plainDeviceError(e) || (e && e.plain ? e.message : fallback);

// ---------------------------------------------------------------- registration

let pendingCode = null;
let hopHash = null; // the saved code's SHA-256, back from the hop (the code itself was shown before it)

function clearHop() {
  sessionStorage.removeItem(HOP_STORE);
  hopHash = null;
}

/** A new person's first link has no challenge yet: the code is saved, so fetch it from PB (same tab, top level). */
function toChallenge() {
  say("register-msg", "Going to Caphub for a moment…");
  (async () => {
    const url = core.challengeUrl(link, linkCallbacks);
    const codeHash = await core.recoveryCodeHash(pendingCode);
    sessionStorage.setItem(HOP_STORE, JSON.stringify({ state: link.state, code_hash: codeHash }));
    pendingCode = null;
    leave(url);
  })().catch((e) => {
    clearHop();
    say("register-msg", why("Your trading key wasn't set up. Try again.", e), true);
  });
}

/** Back from the hop: the code was saved before it, so step 2 at once; its hash is what the registration carries. */
function codeKept(codeHash) {
  hopHash = codeHash;
  pendingCode = null;
  $("code-block").hidden = true;
  $("register").disabled = false;
  $("register").hidden = false;
  $("register-confirm").hidden = true;
  $("start-again-bar").hidden = true;
  setStep(2);
  // 3b: the confirmation stands above the button (setStep shows it only at 3b).
  $("code-kept").hidden = false;
  say("register-msg", "");
}

function newCode() {
  clearHop();
  $("code-block").hidden = false;
  pendingCode = core.recoveryCode(random(16));
  $("recovery-code").textContent = pendingCode;
  setStep(1);
  $("register").disabled = false;
  if (!$("code-confirm").hidden) showConfirmCode();
  pendingReg = null;
  $("register").hidden = false;
  $("register-confirm").hidden = true;
  $("start-again-bar").hidden = true;
}

// Secret fields are text fields shown as dots, never type=password (no browser offers to save them). Where the browser
// can't dot a text field (no -webkit-text-security), core.maskedField keeps the secret in memory only.
const NATIVE_MASK = Boolean(window.CSS && CSS.supports && CSS.supports("-webkit-text-security", "disc"));
// Composing (an input method) is refused in them, with this plain line where the field is.
const secrets = {
  oldCode: core.maskedField($("old-code"), NATIVE_MASK, (t) => say("register-msg", t, true)),
  secret: core.maskedField($("connect-secret"), NATIVE_MASK, (t) => say("connect-msg", t, true)),
  passphrase: core.maskedField($("connect-passphrase"), NATIVE_MASK, (t) => say("connect-msg", t, true)),
};

const STEPS = ["Save your recovery code", "Issue the trading key", "Confirm it once more"];
/** A new person's first link carries no challenge yet: the press only fetches it from PB (and comes back), so it says so. */
const hopsFirst = () => Boolean(link && link.op === "identity" && link.newUser && !link.challenge);
/** Where in step 3 the person is: 3a, 3b or 3c under the one three-step bar and its step line. */
function setStep(n) {
  // The button names what the press does: "Continue" when it only goes to PB for the one-time code first.
  $("register").textContent = hopsFirst() ? "Continue" : "Issue the trading key";
  // 3b and 3c state themselves above the button; the never-stored sentence stands only beside a shown recovery code (3a).
  if (n !== 2) $("code-kept").hidden = true;
  $("confirm-hint").hidden = n !== 3;
  $("never-stored").hidden = n === 3 || $("code-block").hidden;
  $("register-title").textContent = "3" + "abc"[n - 1] + " · " + STEPS[n - 1];
}

// Firefox (and others) only open a passkey prompt from a user gesture: each ceremony is started synchronously in its
// own click handler, with every option prepared beforehand. So registration is two clicks: "Create passkey" (create),
// then "Confirm with the same passkey" (the possession proof).
let pendingReg = null;

function register() {
  if (hopsFirst()) return toChallenge();
  say("register-msg", "Waiting for your trading key…");
  let options;
  let recovering;
  let oldCode;
  let ch;
  try {
    // Only PB issues a first-registration challenge, handed over in the link's fragment.
    // Or PB's recovery challenge, for the identity PB asked to recover.
    recovering = Boolean(link && link.op === "recover");
    ch = link && (link.op === "identity" || recovering) && link.challenge ? { challenge: link.challenge } : null;
    oldCode = secrets.oldCode.value;
    if (recovering && !oldCode) throw plain("Enter your current recovery code.");
    if (!ch) throw plain("Start from Caphub to make your trading key.");
    options = {
      publicKey: {
        challenge: core.fromB64u(ch.challenge),
        rp: { id: KEYS_HOST, name: "Caphub keys" },
        // A recovery's identity is known: it becomes user.id, so a synced copy of this passkey resolves to it.
        // Named so the device's picker tells passkeys apart (two accounts on one device).
        user: {
          id: core.newUserId(recovering ? link.identity : null, random(16)),
          ...core.passkeyNames(recovering, new Date(), link.account),
        },
        // One account, one trading key: a device that still holds the account's key refuses to make a second one (and
        // never overwrites it before the box accepts). A new account has none yet.
        excludeCredentials: recovering ? core.excludedInRecovery(known(), link.identity, link.passkeys) : [],
        pubKeyCredParams: core.PUB_KEY_CRED_PARAMS,
        attestation: "none",
        // Discoverable: the device's picker finds it without a list.
        authenticatorSelection: { userVerification: "required", residentKey: "required", requireResidentKey: true },
        timeout: 120000,
      },
    };
  } catch (e) {
    return say("register-msg", why("Your trading key wasn't set up. Start again from Caphub.", e), true);
  }
  // Called synchronously in the click: nothing is waited on before it.
  const creating = navigator.credentials.create(options);
  secrets.oldCode.clear();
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
      recovery_code_hash: hopHash || (await core.recoveryCodeHash(pendingCode)),
      recovers: recovering ? link.identity : null,
      possession: null,
    };
    // The new credential proves possession over the registration itself; its options are ready before the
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
    setStep(3);
    // The only primary action now: the second passkey touch.
    $("register-confirm").focus();
    say("register-msg", "");
  })().catch((e) => {
    clearHop();
    if (e.name === "InvalidStateError") {
      // Only a recovery excludes keys: this device still holds the account's own. Back to PB, which asks for it.
      $("register").hidden = true;
      $("use-existing-bar").hidden = false;
      $("use-existing").focus();
      return say("register-msg", core.STILL_HERE);
    }
    say("register-msg", why("Your trading key wasn't set up. Try again.", e), true);
  });
}

function confirmRegistration() {
  const p = pendingReg;
  if (!p) return say("register-msg", "Issue the trading key first.", true);
  if (!startSigning(["register-confirm", "start-again"])) return; // one confirmation per press
  say("register-msg", "Waiting for your trading key…");
  // Called synchronously in the click: nothing is waited on before it.
  let getting;
  try {
    getting = navigator.credentials.get(p.get);
  } catch (e) {
    endSigning();
    return say("register-msg", why("Your trading key wasn't set up. Try again.", e), true);
  }
  (async () => {
    let proof;
    try {
      proof = await getting;
    } catch (e) {
      endSigning();
      throw e;
    }
    const { reg, recovering, oldCode } = p;
    reg.possession = core.assertionOf(proof);
    signingSent();
    sayBusy("register-msg", core.signedText(null));
    const out = recovering
      ? await postSigned("/v1/recovery", {
          v: core.FORMAT_VERSION,
          identity: link.identity,
          recovery_code: core.normalizeRecoveryCode(oldCode),
          new_registration: reg,
        })
      : await postSigned("/v1/registration", reg);
    endSigning();
    if (out.outcome !== "accepted") {
      // Refused: the box registered nothing, so the passkey the device just made is unused.
      const e = plain(refusalText(out.refusal));
      e.refused = { reason: out.refusal.reason, credential: reg.credential_id };
      throw e;
    }
    // A recovery stores only the identity PB named.
    if (recovering && out.identity !== link.identity) throw new Error("the box recovered another identity");
    // The box accepted: from here on never "Not registered". A hint this browser can't keep (storage blocked or
    // full) only means the passkey isn't remembered here.
    if (!/^[0-9a-f]{64}$/.test(out.identity)) throw new Error("the box answered a malformed identity");
    try {
      saveKnown(core.addKnown(known(), reg.credential_id, out.identity));
    } catch {
      say("register-msg", "Done. Your device has the trading key; this browser just can't remember it.");
    }
    // The box replaced every earlier key of a recovered identity. Best effort: the recovery itself is done.
    if (recovering) await forgetReplaced(out.identity, reg.credential_id).catch(() => {});
    // Created and confirmed in this visit: proved.
    proven = { identity: out.identity, credential: reg.credential_id };
    pendingCode = null;
    clearHop();
    pendingReg = null;
    // Back to PB with the registered identity.
    if (link && (link.op === "identity" || recovering)) {
      try {
        return leave(core.linkReturn(link, { done: { identity: out.identity, completion: out.completion } }));
      } catch (e) {
        // Registered all the same: drop the link (so no form re-renders with an unregistered code) and say so,
        // visibly, never "Not registered".
        sessionStorage.removeItem(LINK_STORE);
        link = null;
        start();
        return say("connect-msg", "Your trading key is made, but Caphub doesn't know yet. Go back to Caphub and check.", true);
      }
    }
    start();
  })().catch((e) => {
    clearHop();
    if (e.noAnswer) {
      showPbHomeOnly();
      return say("register-msg", e.message);
    }
    endSigning();
    say("register-msg", why("Your trading key wasn't set up. Try again.", e), true);
    if (e.refused) forgetUnused(e.refused.credential);
    // The challenge is single use and expires after 5 minutes; only PB issues a new one.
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
    return;
  }
  // Its own line under the button, not part of the error (which stays two short sentences).
  $("unused-key").textContent = core.UNUSED_PASSKEY;
  $("unused-key").hidden = false;
}

/**
 * After an accepted recovery: the identity's earlier keys are dead. Only keys this page itself can tie to the identity
 * (core.replacedKeys), never PB's word: a wrong id here would make the device drop a working key.
 */
async function forgetReplaced(identity, current) {
  const ids = await core.replacedKeys(known(), identity, link.passkeys, current);
  saveKnown(core.dropKnown(known(), ids));
  const PKC = window.PublicKeyCredential;
  if (!PKC || typeof PKC.signalUnknownCredential !== "function") return;
  const told = ids.map(async (credentialId) => PKC.signalUnknownCredential({ rpId: KEYS_HOST, credentialId }));
  // The way back to PB never waits on the device for long.
  await Promise.race([Promise.allSettled(told), new Promise((done) => setTimeout(done, 1000))]);
}

/** "Start again": back to PB, which starts a fresh link (a new challenge, and here a new recovery code). */
function offerStartAgain() {
  clearHop();
  pendingReg = null;
  pendingCode = null;
  // Nothing is saved or issued from here: no sentence about a code that isn't shown.
  $("never-stored").hidden = true;
  $("register").hidden = true;
  $("register-confirm").hidden = true;
  $("start-again-bar").hidden = false;
  $("start-again").focus();
}

function startAgain() {
  if (link) return leave(core.linkReturn(link, { error: "failed" }));
  location.reload();
}

// The recovery code, copied (it is shown once).
/** "Copied" on the icon button itself for two seconds (its name and tooltip), then "Copy" again. */
function copiedFeedback() {
  const b = $("copy-code");
  b.setAttribute("aria-label", "Copied");
  b.title = "Copied";
  b.classList.add("done");
  setTimeout(() => {
    b.setAttribute("aria-label", "Copy");
    b.title = "Copy";
    b.classList.remove("done");
  }, 2000);
}

function copyCode() {
  if (!pendingCode) return;
  navigator.clipboard.writeText(pendingCode).then(
    () => {
      say("register-msg", "Recovery code copied. Keep it somewhere safe, offline.");
      copiedFeedback();
    },
    () => say("register-msg", "Couldn't copy: select the code and copy it by hand.", true),
  );
}

// ---------------------------------------------------------------- review, then sign

let pending = null; // { statement, pasted }

/** An exchange host, whole, with its end emphasised; a warning when it is an encoded international name. */
function showHost(el, host) {
  const [rest, end] = core.hostParts(host);
  const b = document.createElement("b");
  b.textContent = end;
  el.replaceChildren(document.createTextNode(rest), b);
  if (core.isEncodedHost(host)) {
    const note = document.createElement("span");
    note.className = "warn";
    note.textContent = " (an encoded international name: it can look like another address)";
    el.append(note);
  }
}

/**
 * A passkey prompt opens only from a click (Firefox: nothing awaited before `get`), so a statement's challenge is computed
 * when it is SHOWN, and the click calls `get` at once. Each new prompt cancels one still open; one that gets no answer in
 * two minutes is cancelled with a plain sentence, never left waiting.
 */
// The box takes a statement up to 5 minutes old; one this page made and left open longer than 4 is made again.
const FRESH_MS = 4 * 60 * 1000;
let prompt = null; // the AbortController of the open passkey prompt
function promptGet(options) {
  if (prompt) prompt.abort();
  const c = new AbortController();
  prompt = c;
  const t = setTimeout(() => c.abort(), 120000);
  return navigator.credentials.get({ ...options, signal: c.signal }).finally(() => {
    clearTimeout(t);
    if (prompt === c) prompt = null;
  });
}
/** The prompt for `statement` with the passkey proved in this visit, ready before the click; `button` waits for it. */
function prepareSign(statement, holder, button) {
  holder.get = null;
  $(button).disabled = true;
  const me = proven;
  core.statementChallenge(statement).then(
    (ch) => {
      if (proven !== me) return;
      holder.get = core.provenGet(ch, KEYS_HOST, me);
      $(button).disabled = false;
    },
    () => {},
  );
}

/** `remake`: for a statement this page made, a fresh one with the same body (a later press re-makes a stale one). */
function review(statement, pasted, fromLink = false, step = null, remake = null) {
  endSigning(); // a new statement to review starts with its buttons on (step 2 of a connect, or one made again)
  $("sign").hidden = false;
  $("cancel").hidden = false;
  $("review-again").hidden = true;
  $("review-key-note").hidden = true;
  $("review-step").hidden = step === null;
  $("review-step").textContent = step === null ? "" : "Step " + step + " of 2";
  $("review-next").hidden = step !== 2;
  pending = { statement, pasted, get: null, fromLink, step, remake };
  prepareSign(statement, pending, "sign");
  const summary = core.reviewSummary(statement.body, link ? link.returnTo : null, genesis ? genesis.rulebook.tenant_name : null);
  $("review-what").textContent = summary.what;
  const sum = $("review-summary");
  sum.replaceChildren();
  for (const [label, value] of summary.rows) {
    const row = sum.insertRow();
    row.insertCell().textContent = label;
    row.insertCell().textContent = value;
  }
  $("review-time").textContent = "Issued " + core.utcTime(statement.issued_at);
  const table = $("review-fields");
  table.replaceChildren();
  for (const [field, value] of core.reviewLines(statement)) {
    const row = table.insertRow();
    row.insertCell().textContent = field;
    row.insertCell().textContent = value;
  }
  $("review-canonical").textContent = core.canonical(statement);
  const host = statement.body.exchange_host;
  $("review-host-block").hidden = host === undefined;
  if (host !== undefined) showHost($("review-host"), host);
  // The first key also creates rule-book v1: "No limits" plus every v1 field, exactly as it is sent.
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
    $("review-rb-hash").textContent = "Limits hash " + genesis.hash + " (your fund's id)";
    $("review-rb-canonical").textContent = core.canonical(genesis.rulebook);
  }
  say("review-msg", "");
  show("review");
}

function sign() {
  const me = proven;
  const p = pending;
  if (!me || !p || !p.get) return;
  // A statement this page made and left open too long is made again (one more press), never sent stale.
  if (p.remake && Date.now() - p.statement.issued_at > FRESH_MS) {
    review(p.remake(), p.pasted, p.fromLink, p.step, p.remake);
    return say("review-msg", "This page was open too long. Press Sign with trading key again.");
  }
  const { statement, pasted } = p;
  let getting;
  let first;
  try {
    // A key is only ever connected to the exchange and host PB's link named, the ones that were shown.
    if (statement.body.kind.startsWith("connect_key")) checkNamed(statement.body.exchange, statement.body.exchange_host);
    // The v1 goes with the statement that approves it, and only that v1.
    first = statement.body.kind === "connect_key_new_tenant";
    if (first && (!genesis || statement.body.rulebook_hash !== genesis.hash)) throw plain("Your fund's limits changed in the meantime. Start again from Caphub.");
    // Only the passkey proved in this visit, never a discoverable pick. Called in the click: nothing is waited on before it.
    if (!startSigning(["sign", "cancel"])) return; // a second press while one is in progress does nothing
    getting = promptGet(p.get);
  } catch (e) {
    endSigning();
    return say("review-msg", why("Not accepted. Try again.", e), true);
  }
  say("review-msg", "Waiting for your trading key…");
  (async () => {
    let cred;
    try {
      cred = await getting;
      if (pending !== p) return endSigning(); // cancelled meanwhile: nothing is sent
      if (me.assumed && !core.sameKeyAnswered(me, known(), cred)) throw plain(core.KEY_DIDNT_ANSWER);
    } catch (e) {
      // Dismissing the passkey prompt is a cancel, not a failure: nothing was sent, the button is on again.
      endSigning();
      if (me.assumed) return backToChoose();
      throw e;
    }
    const submit = {
      v: core.FORMAT_VERSION,
      signed: { statement, assertion: core.assertionOf(cred) },
      pasted,
      co_signature: null,
    };
    if (first) submit.rulebook = genesis.rulebook;
    signingSent();
    sayBusy("review-msg", core.signedText(statement.body));
    let out;
    try {
      out = await postSigned("/v1/statements", submit);
    } finally {
      pending = null;
      secrets.secret.clear();
      secrets.passphrase.clear();
    }
    if (out.outcome !== "accepted") {
      endSigning();
      const act = core.refusalAction(out.refusal, statement.body.kind);
      if (act === "remake" && p.remake) {
        // This statement is used up: a new one to sign, the same change.
        review(p.remake(), p.pasted, p.fromLink, p.step, p.remake);
        return say("review-msg", "That signature was already used. Review and sign again.");
      }
      if (act === "again") {
        // The key was the problem: back to the form with one click (exchange and API key kept, the secret empty).
        $("sign").hidden = true;
        $("cancel").hidden = true;
        $("review-again").hidden = false;
      } else if (link) {
        // Signing again can't change it: the only action is the way back, the header's "Back to Caphub", which now
        // tells the app this link was refused (error=failed, nothing else).
        $("sign").hidden = true;
        $("cancel").hidden = true;
        armRefusedReturn();
        showPbHomeOnly();
      }
      // A key the box refused at its check: why, from the page's own table (never the exchange's own text).
      // The box's answer about the key: shown as long as PB shows a failed order.
      const e = plain(act === "again" ? core.keyRefusalText(out.refusal, statement.body.exchange, doorIps) : refusalText(out.refusal));
      e.aboutKey = true;
      throw e;
    }
    accepted(statement, out);
  })().catch((e) => {
    // No answer: it may be saved. The buttons stay off (another signature could do it twice); PB shows what happened.
    if (e.noAnswer) {
      showPbHomeOnly();
      return say("review-msg", e.message, "key"); // it may well be saved: the error toast for as long as a failed order
    }
    endSigning();
    say("review-msg", why("Not accepted. Try again.", e), e.aboutKey ? "key" : true);
  });
}

/**
 * The one prompt didn't give the key this browser knows (cancelled, not on this device, or another key): back to the page
 * as before the shortcut, which asks the device first. Nothing was sent.
 */
function backToChoose() {
  proven = null;
  pending = null;
  say("choose-msg", core.KEY_DIDNT_ANSWER, true);
  show("choose");
}

/** An accepted statement is always reported as accepted, even when the way back to PB can't be built. */
function accepted(statement, out) {
  say("done-msg", "Accepted. You can go back to Caphub.");
  // The record's ids, to find it on My ledger: under Details, with copy buttons.
  $("done-statement").textContent = out.statement_hash;
  $("done-key").textContent = out.key_ref || "";
  $("done-key-line").hidden = !out.key_ref;
  $("done-details").hidden = false;
  show("done");
  // The header's "Back to Caphub" is this screen's one way on: on again now the answer is in.
  showPbHomeOnly();
  if (!link) return;
  try {
    const kind = statement.body.kind;
    if (kind === "attach_to_tenant" || kind === "detach_from_tenant") return leaveDone(kind, core.linkReturn(link, { done: statement.body }));
    // The key is already attached to tenant = hash(v1); nothing more to sign.
    if (kind === "connect_key_new_tenant") {
      // Used up even if the way back can't be built: a reload never offers the first-key form again.
      genesis = null;
      sessionStorage.removeItem(LINK_STORE);
      return leaveDone(kind, core.linkReturn(link, { done: { kind, tenant: statement.body.rulebook_hash, key_ref: out.key_ref } }));
    }
    // A link that names no key: attach the one just connected.
    if (core.twoStepConnect(link, kind) && out.key_ref) {
      return linkStep(out.key_ref, true);
    }
  } catch (e) {
    // Two cases: the change accepted is NOT the one Caphub's link asked for (a warning that stays, never a toast), or the
    // way back couldn't be built (a toast). The page stays: the heading is "Done" again.
    $("done-title").textContent = DONE_TITLE;
    if (e && e.notAsked) {
      $("done-msg").textContent = "Accepted, but this isn't the change Caphub asked for. Go back to Caphub and check it now.";
      $("done-msg").className = "msg bad";
    } else {
      say("done-msg", "Accepted. The way back didn't work: open Caphub and check it there.", true);
    }
  }
}

/** The way back is built: Done names what was done, one line with the moving indicator under it, and the page goes. */
function leaveDone(kind, url) {
  const screen = core.leavingScreen(kind);
  $("done-title").textContent = screen.title;
  sayBusy("done-msg", screen.text);
  leave(url);
}

// ---------------------------------------------------------------- connect a key

/** Throws unless PB's link names exactly this exchange and host for the key being connected. */
function checkNamed(exchange, host) {
  if (!link || link.op !== "link") throw plain("Start from Caphub to connect a key.");
  if (!link.exchangeHost) throw plain("The exchange address is missing. Start again from Caphub.");
  if (exchange !== link.exchange || host !== link.exchangeHost) throw plain("This isn't the exchange address from Caphub. Don't connect it; start again from Caphub.");
}

/** The exchange and host of PB's link: shown whole, and not a choice on this page. */
function showNamed() {
  const named = Boolean(link && link.exchangeHost);
  if (named) {
    $("connect-exchange").value = link.exchange;
    showHost($("connect-host"), link.exchangeHost);
  }
  $("connect-exchange").disabled = named;
  $("connect-host-block").hidden = !named;
  $("exchange-row").hidden = named;
  $("connect-exchange-name").textContent = named
    ? (Object.hasOwn(core.EXCHANGE_NAMES, link.exchange) ? core.EXCHANGE_NAMES[link.exchange] : link.exchange)
    : "";
}

function connect(ev) {
  ev.preventDefault();
  const me = proven;
  try {
    if (!me) throw new Error("use your trading key first");
    const intake = $("connect-intake").value;
    const fields = {
      exchange: $("connect-exchange").value,
      intake,
      keySpec: $("connect-spec").value,
      exchangeKeyId: $("connect-key-id").value.trim(),
      exchangeHost: link ? link.exchangeHost : undefined,
    };
    // From a first-key link, this connect also creates the tenant's no-limits v1 (never without a checked one).
    if (link && link.rulebook != null && !genesis) throw plain("This link can't be used. Start again from Caphub.");
    checkNamed(fields.exchange, fields.exchangeHost);
    const body = genesis
      ? core.connectKeyNewTenantBody({ ...fields, rulebookHash: genesis.hash })
      : core.connectKeyBody({ ...fields, tenant: link.tenant });
    const secret = secrets.secret.value;
    const passphrase = secrets.passphrase.value;
    if (intake === "pasted" && !secret) throw plain("Paste the secret the exchange gave you.");
    const pasted = intake === "pasted" || passphrase
      ? { secret: intake === "pasted" ? secret : "", passphrase: passphrase || null }
      : null;
    const make = () => core.statement(me.identity, KEYS_HOST, body, Date.now(), random(16));
    review(make(), pasted, Boolean(genesis), core.twoStepConnect(link, body.kind) ? 1 : null, make);
  } catch (e) {
    say("connect-msg", why("Some fields aren't right. Check them and try again.", e), true);
  }
}

// ---------------------------------------------------------------- PB account link (core.parseLink)

let link = null; // { op, state, returnTo, tenant, keyRef[, rulebook] }, kept for this tab until the user goes back to PB
let genesis = null; // core.parseGenesis of a first-key link, checked before the connect form is offered

/**
 * The header's way back after a refused link: the link's return address (checked when the link was taken, from the
 * box's measured callbacks) with only error=failed. null: none (no link, or already used); then the header goes home.
 */
let refusedReturn = null;
function armRefusedReturn() {
  refusedReturn = null;
  if (!link) return;
  try {
    refusedReturn = core.linkReturn(link, { error: "failed" });
  } catch {
    refusedReturn = null;
  }
}

/** Cancel / "Back to Caphub": the header's address, with nothing of this tab's link, statement or limits left behind. */
function goHome() {
  pending = null;
  pendingRuleBook = null;
  const home = $("pb-home").href;
  if (home) return leave(home);
  sessionStorage.removeItem(LINK_STORE);
  link = null;
  show("connect");
}

function leave(url) {
  sessionStorage.removeItem(LINK_STORE);
  link = null;
  location.replace(url);
}

/** The attach/detach statement this link asks for, once its key is known. */
function linkStep(keyRef, afterConnect = false) {
  if (link.keyRef !== null && keyRef !== link.keyRef) throw plain("This isn't the key from Caphub. Start again from Caphub.");
  const me = proven;
  const forLink = link;
  const make = () => core.statement(me.identity, KEYS_HOST, core.linkBody(forLink, keyRef), Date.now(), random(16));
  if (forLink.op !== "unlink") return review(make(), null, true, afterConnect ? 2 : null, make);
  // Which key: only from the box's own verified record for this key_ref, never from the link.
  readKey(keyRef).then((read) => {
    if (proven !== me || link !== forLink) return;
    const view = core.unlinkKeyView(read, keyRef, me.identity, forLink.tenant);
    review(make(), null, true, null, make);
    const sum = $("review-summary");
    for (const [label, value] of [...view.rows].reverse()) {
      const row = sum.insertRow(0); // each at the top: in reverse, so they read in order
      row.insertCell().textContent = label;
      row.insertCell().textContent = value;
    }
    $("review-key-note").textContent = view.note;
    $("review-key-note").hidden = !view.note;
    if (!view.sign) {
      $("sign").hidden = true;
      $("cancel").hidden = true; // the way on: the header's "Back to Caphub"
      armRefusedReturn(); // this link can't go on: the app hears error=failed
    }
  });
}

/** A handed statement: its key named from the box's own record before any Sign (core.handedKeyView). */
function reviewHanded(st, me) {
  readKey(st.body.key_ref).then((read) => {
    if (proven !== me) return;
    const view = core.handedKeyView(read, st.body, me.identity);
    review(st, null, true);
    const sum = $("review-summary");
    for (const [label, value] of [...view.rows].reverse()) {
      const row = sum.insertRow(0);
      row.insertCell().textContent = label;
      row.insertCell().textContent = value;
    }
    $("review-key-note").textContent = view.note;
    $("review-key-note").hidden = !view.note;
    if (!view.sign) {
      $("sign").hidden = true;
      $("cancel").hidden = true; // the way on: the header's "Back to Caphub"
    }
  });
}

/** The box's verified record of a key: { record } on 200, { status } otherwise (0: no answer). Never throws. */
async function readKey(keyRef) {
  try {
    const r = await fetch("/v1/keys/" + keyRef, { credentials: "same-origin", cache: "no-store" });
    if (!r.ok) return { status: r.status };
    const record = await r.json().catch(() => null);
    return record && typeof record === "object" ? { record } : { status: 0 };
  } catch {
    return { status: 0 };
  }
}

/** "← Back to PB": a plain link to PB's root, on every screen (it sits in the header); hidden when none is configured. */
function showPbHome() {
  const home = core.pbHome(linkCallbacks, link);
  $("pb-home-bar").hidden = !home;
  // The logo is the same way back: a link to PB's root, or a plain image when there is none.
  for (const id of ["pb-home", "pb-logo"]) {
    if (home) $(id).href = home;
    else $(id).removeAttribute("href");
  }
  showMenu(home);
}

/** Where a recovery returns to, on the recover screen (connect, link and unlink name it on Review, before the passkey). */
/** The sentence above "Use your trading key": what signing in leads to (the exchange PB's link names, else "continue"). */
function showRecoverReturn() {
  let back = null;
  try {
    back = link && link.op === "recover" ? new URL(link.returnTo).origin : null;
  } catch {
    back = null;
  }
  $("recover-return-row").hidden = !back;
  $("recover-return").textContent = back || "";
}

// ---------------------------------------------------------------- rule-book approval

let pendingRuleBook = null; // core.parseRuleBook result
let handedCurrent = null; // the version in force now, as PB handed it (&current=); shown only if its hash is prev_hash

/** A rule book or statement PB handed over (#rulebook=… or #sign=…, with the account's keys: core.parseHandoff): taken
 * and cleared before anything else, so it never stays in the URL or history, whatever the page does next. */
function takeHanded(kind) {
  const hash = location.hash;
  if (!hash.startsWith("#" + kind + "=")) return null;
  history.replaceState(null, "", location.pathname);
  return core.parseHandoff(hash, kind);
}

/** Renders the rule book from the exact bytes PB sent (never PB's own rendering). */
async function showRuleBook(b64) {
  const me = proven;
  const parsed = core.parseRuleBook(b64, KEYS_HOST, me.identity);
  const body = await core.ruleBookBody(parsed);
  const current = await core.parseCurrentRuleBook(handedCurrent, parsed.rulebook, KEYS_HOST, me.identity);
  // Each account named by the box's own record of its key (exchange and API key), never by PB.
  const keys = {};
  await Promise.all(Object.keys(parsed.rulebook.accounts).concat(current ? Object.keys(current.accounts) : []).map(async (ref) => {
    const read = await readKey(ref);
    if (read.record && read.record.key_ref === ref) keys[ref] = read.record;
  }));
  if (proven !== me) return;
  pendingRuleBook = parsed;
  ruleBookStatement(parsed, body);
  const sum = $("rulebook-summary");
  sum.replaceChildren();
  for (const [label, value, mark] of core.ruleBookSummary(parsed.rulebook, current, keys)) {
    const row = sum.insertRow();
    if (mark === "heading") {
      // A group's title (Defaults, one account's own limits) over its short labels.
      row.className = "group";
      const th = document.createElement("th");
      th.colSpan = 2;
      th.scope = "colgroup";
      th.textContent = label;
      row.append(th);
      continue;
    }
    row.insertCell().textContent = label;
    const cell = row.insertCell();
    // A change: old, the arrow, new (and the default named, if any).
    if (typeof value === "string") cell.textContent = value;
    else {
      cell.textContent = value.old + " ";
      cell.append(...changeArrow(), " " + value.now + (value.after || ""));
    }
    // Red: lets more through. "Looser" only against the version in force; against the defaults the value names them.
    if (mark === "looser" || mark === "red") row.className = "looser";
    if (mark === "looser") {
      const word = document.createElement("strong");
      word.textContent = " Looser";
      cell.append(word);
    }
  }
  const later = parsed.rulebook.version > 1;
  if (later && current) $("rulebook-current").replaceChildren("Changes are shown as old ", ...changeArrow(), " new. Red lets more through.");
  else $("rulebook-current").textContent = later ? "We can't show what changed. Check every value." : "";
  $("rulebook-current").hidden = !later;
  const table = $("rulebook-fields");
  table.replaceChildren();
  for (const [field, value] of core.ruleBookLines(parsed.rulebook)) {
    const row = table.insertRow();
    row.insertCell().textContent = field;
    row.insertCell().textContent = value;
  }
  $("rulebook-hash").textContent = "Limits hash " + body.rulebook_hash;
  $("rulebook-canonical").textContent = core.canonical(parsed.rulebook);
  say("rulebook-msg", "");
  show("rulebook");
}

/** The approval statement, minted when the rule book is shown (a page-minted nonce), and its prompt prepared. */
let ruleBookApproval = null; // { parsed, body, statement, get }
function ruleBookStatement(parsed, body) {
  ruleBookApproval = { parsed, body, statement: core.statement(proven.identity, KEYS_HOST, body, Date.now(), random(16)), get: null };
  prepareSign(ruleBookApproval.statement, ruleBookApproval, "rb-sign");
}

function approveRuleBook() {
  const me = proven;
  const a = ruleBookApproval;
  if (!me || !pendingRuleBook || !a || a.parsed !== pendingRuleBook || !a.get) return;
  if (Date.now() - a.statement.issued_at > FRESH_MS) {
    ruleBookStatement(a.parsed, a.body);
    return say("rulebook-msg", "This page was open too long. Press Approve with trading key again.");
  }
  if (!startSigning(["rb-sign", "rb-cancel"])) return; // one approval per press
  // Called in the click: nothing is waited on before it.
  let getting;
  try {
    getting = promptGet(a.get);
  } catch (e) {
    endSigning();
    return say("rulebook-msg", why("Not approved. Nothing changed. Try again.", e), true);
  }
  say("rulebook-msg", "Waiting for your trading key…");
  (async () => {
    const parsed = a.parsed;
    const statement = a.statement;
    let cred;
    try {
      cred = await getting;
      if (pendingRuleBook !== parsed) return endSigning(); // cancelled meanwhile: nothing is sent
      if (me.assumed && !core.sameKeyAnswered(me, known(), cred)) throw plain(core.KEY_DIDNT_ANSWER);
    } catch (e) {
      endSigning();
      if (me.assumed) return backToChoose();
      throw e;
    }
    signingSent();
    sayBusy("rulebook-msg", core.signedText(statement.body));
    // Rule books go to /v1/rulebooks as a RuleBookFile, never /v1/statements.
    const out = await postSigned("/v1/rulebooks", {
      rulebook: parsed.rulebook,
      approvals: [{ statement, assertion: core.assertionOf(cred) }],
      box_signature: null,
    });
    if (out.outcome !== "accepted") {
      endSigning();
      throw plain(refusalText(out.refusal));
    }
    pendingRuleBook = null;
    ruleBookApproval = null;
    endSigning();
    say("done-msg", "Version " + parsed.rulebook.version + " of your fund's limits is in force. You can go back to Caphub.");
    show("done");
  })().catch((e) => {
    if (e.noAnswer) {
      showPbHomeOnly();
      return say("rulebook-msg", e.message);
    }
    endSigning();
    say("rulebook-msg", why("Not approved. Nothing changed. Try again.", e), true);
  });
}

// ---------------------------------------------------------------- start

function handed() {
  // A statement PB prepared: #sign=<base64url of its canonical JSON>. Reviewed like any other.
  const h = takeHanded("sign");
  if (!h) return null;
  accountKeys = h.passkeys;
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(core.fromB64u(h.value)));
}

// PB's callback URLs only from the box's measured config (/.well-known/keys-page). None (or a list the
// page wouldn't return to in full): every link is refused. start() runs only after this is loaded.
let linkCallbacks = [];
async function loadLinkCallbacks() {
  try {
    const r = await fetch("/.well-known/keys-page", { credentials: "same-origin", cache: "no-store" });
    if (r.status === 403) return location.reload(); // the visit just ended: the box sends this browser to PB
    const j = r.ok ? await r.json() : null;
    linkCallbacks = core.configCallbacks(j && j.link_callbacks);
    // The door's egress addresses (the only IPs an exchange key may be locked to), from the same measured config, never from PB; no built-in fallback.
    doorIps = core.configDoorIps(j && j.door_ips);
    explorerBase = j && typeof j.ledger_explorer_base === "string" ? j.ledger_explorer_base : null;
  } catch {
    // No config: no callbacks (every link refused) and no door line.
  }
  showDoorIps();
  sidebar.setStatus(core.statusUrl(explorerBase));
}

/** The signed config's ledger.explorer_base: the ledger's origin for the events page and for the checks file (core.statusUrl). */
let explorerBase = null;


let doorIps = [];
/**
 * "Lock this key to exactly this IP: …" on the connect form, with a copy button and the (i) "A key with other permissions
 * or another IP is refused."; hidden when none is configured. The last IP, the copy icon and the (i) never wrap apart.
 */
function showDoorIps() {
  const line = core.doorIpLine(doorIps);
  const at = line ? line.lastIndexOf(doorIps[doorIps.length - 1]) : 0;
  $("door-ip").textContent = line.slice(0, at);
  $("door-ip-last").textContent = line.slice(at);
  $("door-ip-bar").hidden = !line;
}
/** Copies `text` with the button's own tick (as the IP's copy button); on failure `fail` in the screen's line. */
function copyWithTick(b, text, label, line, fail) {
  navigator.clipboard.writeText(text).then(
    () => {
      b.classList.add("copied");
      b.setAttribute("aria-label", "Copied");
      b.title = "Copied";
      setTimeout(() => {
        b.classList.remove("copied");
        b.setAttribute("aria-label", label);
        b.title = "Copy";
      }, 1500);
    },
    () => say(line, fail, true),
  );
}
$("copy-done-statement").addEventListener("click", () =>
  copyWithTick($("copy-done-statement"), $("done-statement").textContent, "Copy the statement id", "done-msg", "Couldn't copy: select the id and copy it by hand."));
$("copy-done-key").addEventListener("click", () =>
  copyWithTick($("copy-done-key"), $("done-key").textContent, "Copy the key id", "done-msg", "Couldn't copy: select the id and copy it by hand."));
function copyDoorIps() {
  if (!doorIps.length) return;
  const b = $("copy-door-ip");
  navigator.clipboard.writeText(doorIps.join(",")).then(
    () => {
      // A short tick on the icon itself, then the copy icon again.
      b.classList.add("copied");
      b.setAttribute("aria-label", "Copied");
      b.title = "Copied";
      setTimeout(() => {
        b.classList.remove("copied");
        b.setAttribute("aria-label", "Copy");
        b.title = "Copy";
      }, 1500);
    },
    () => say("connect-msg", "Couldn't copy: select the IP and copy it by hand.", true),
  );
}
function start() {
  let refused = "";
  let handedRb = null;
  try {
    const h = takeHanded("rulebook");
    if (h) {
      handedRb = h.value;
      handedCurrent = h.current;
      accountKeys = h.passkeys;
      // What PB just sent counts, never a link left in this tab.
      sessionStorage.removeItem(LINK_STORE);
    }
  } catch (e) {
    sessionStorage.removeItem(LINK_STORE);
    refused = why(LINK_REFUSED, e);
  }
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
    refused = why(LINK_REFUSED, e);
    say("connect-msg", refused, true);
  }
  link = JSON.parse(sessionStorage.getItem(LINK_STORE) || "null");
  if (link) accountKeys = link.passkeys || null;
  showRecoverReturn();
  showPbHome();
  showNamed();
  refreshKeyChoices(true);
  // A recovery from PB: a new passkey for the identity PB names, whatever this browser holds.
  $("recover-fields").hidden = !(link && link.op === "recover");
  $("recover-details").hidden = !(link && link.op === "recover");
  $("new-code-label").hidden = !(link && link.op === "recover");
  if (link && link.op === "recover") {
    $("register-title").hidden = true; // no steps on the recovery screen
    $("recover-identity").textContent = link.identity; // under Details: the full id, never in the plain lines
    newCode();
    show("register-step");
    return;
  }
  // A new account: only "create"; the device's picker is never opened for it. It is step 3 of the
  // account's setup, so the three-step bar is shown (static: nothing in it links or skips a step).
  $("progress").hidden = !(link && link.op === "identity" && link.newUser);
  if (link && link.op === "identity" && link.newUser) {
    if (!link.challenge) {
      // PB's first link: save the code, then the hop to PB for the challenge.
      newCode();
      show("register-step");
      return;
    }
    // PB's second link: only in the tab that made the hop, for the same state (never another person's link).
    const hop = core.parseHop(sessionStorage.getItem(HOP_STORE) || "null");
    show("register-step");
    if (!hop || hop.state !== link.state) {
      offerStartAgain();
      $("code-block").hidden = true;
      say("register-msg", core.LINK_EXPIRED, true);
      return;
    }
    codeKept(hop.code_hash);
    return;
  }
  // A statement PB handed over (#sign=), taken from the URL now and kept for after the key is proved.
  let handedSt = null;
  let handedErr = null;
  if (!link) {
    try {
      handedSt = handed();
    } catch (e) {
      handedErr = e;
    }
  }
  resume = () => continueAs(handedRb, handedSt, handedErr);
  if (proven) return resume();
  // One prompt instead of two: when PB named the account's keys and exactly one of them is this browser's own, the page
  // goes straight on and the passkey is asked for once, at signing. Not for linking, registration, recovery, or a link
  // that names a key (the page reads that key's record from the box before any signature).
  const one = link && !["identity", "recover", "unlink"].includes(link.op) && !link.keyRef ? core.onlyKnownKey(known(), accountKeys) : null;
  if (one && !refused) {
    proven = { ...one, assumed: true };
    return resume();
  }
  // Every other visit: only "use". This page never offers to create here: a known account whose key isn't on this
  // device recovers it from PB.
  if (refused) say("choose-msg", refused, true);
  else {
    say(
      "choose-msg",
      handedRb !== null ? "Use your trading key to open these limits." : "",
    );
  }
  show("choose");
}

// The account's own keys, as PB named them (untrusted: they only say what to ASK the device for). null: PB named none.
let accountKeys = null;
// The device answered without the key's user handle (allowed when it was asked for named keys): the next press asks
// without names, which always brings it.
let askUnnamed = false;

let resume = null; // what start() was about to do, run once a passkey is proved in this visit

/** start(), continued for the identity proved in this visit. */
function continueAs(handedRb, handedSt, handedErr) {
  const me = proven;
  // Shown only once a passkey has answered for it (an assumed key shows it after signing).
  $("identity").textContent = me.assumed ? "" : me.identity;
  if (handedRb !== null) {
    showRuleBook(handedRb).catch((e) => {
      say("connect-msg", why("These limits can't be approved here. Start again from Caphub.", e), true);
      show("connect");
    });
    return;
  }
  if (link && link.rulebook != null) {
    // The v1 is checked (canonical, no limits, this identity the only approver, hash = the named tenant)
    // before the connect form is offered; a tampered one is refused and nothing is signed.
    core.parseGenesis(link, KEYS_HOST, me.identity).then(
      (g) => {
        genesis = g;
        $("connect-first").hidden = false;
        show("connect");
      },
      (e) => {
        genesis = null;
        say("connect-msg", why(LINK_REFUSED, e), true);
        show("connect");
      },
    );
    return;
  }
  if (link) {
    try {
      if (link.op !== "identity" && link.keyRef) return linkStep(link.keyRef);
    } catch (e) {
      say("connect-msg", why(LINK_REFUSED, e), true);
    }
    show("connect");
    return;
  }
  try {
    if (handedErr) throw handedErr;
    if (handedSt) return reviewHanded(core.checkHandedStatement(handedSt, KEYS_HOST, me.identity), me);
  } catch (e) {
    say("connect-msg", why("Not signed. Nothing changed. Start again from Caphub.", e), true);
  }
  show("connect");
}

// "Use your trading key": the device is asked for exactly the account's keys when PB named them, else it shows its own
// picker. The identity comes from this browser's registrations, the key's user handle, or PB's list once the page has
// verified the assertion; the box checks every signature against that identity itself.
function usePasskey() {
  const identityLink = Boolean(link && link.op === "identity");
  let challenge = null;
  if (identityLink) {
    challenge = link.linkChallenge;
    // Single use: out of the tab's storage before it is used.
    link.linkChallenge = null;
    sessionStorage.setItem(LINK_STORE, JSON.stringify(link));
    if (!challenge) return say("choose-msg", "Start again from Caphub to link this key.", true);
  }
  say("choose-msg", "Waiting for your trading key…");
  // Called synchronously in the click: nothing is waited on before it.
  const getChallenge = identityLink ? core.fromB64u(challenge) : random(32);
  const asked = accountKeys;
  const named = asked !== null && !askUnnamed;
  const getting = navigator.credentials.get(named ? core.accountGet(getChallenge, KEYS_HOST, asked) : core.discoverableGet(getChallenge, KEYS_HOST));
  $("use-passkey").disabled = identityLink;
  (async () => {
    const cred = await getting;
    const credential = core.b64u(cred.rawId);
    const pick = core.pickStep(known(), credential, cred.response.userHandle, asked, named);
    if (pick.again) {
      askUnnamed = true;
      if (identityLink) link.linkChallenge = challenge; // not sent to the box yet
      $("use-passkey").disabled = false;
      return say("choose-msg", core.ONCE_MORE);
    }
    let identity = pick.identity;
    if (!identity) {
      // No hint and no 32-byte userHandle (a first registration's key on another browser). PB's
      // list for the signed-in person, checked here against this assertion; PB never names the identity.
      identity = await core.identityFromCandidate(
        asked,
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
    // The browser can't tell "cancelled" from "not on this device": both get the way on, and never "create".
    if ([core.NOT_MADE_HERE, core.OTHER_ACCOUNT].includes(e.message)) return say("choose-msg", e.message, true);
    const text = why(identityLink ? "Not linked. Try again." : "Not signed in. Try again.", e);
    say("choose-msg", e.name === "NotAllowedError" ? core.withLostKey(text) : text, true);
  });
}

$("new-code").addEventListener("click", newCode);
// No checkbox: the button asks "Did you save your recovery code?" in PB's dialog while a code is shown; the code there is the
// one on the page (a new one replaces both). "Yes, continue" goes on with exactly the code shown at that moment, in the
// same click (the passkey prompt needs it); "Back", Esc or a click beside it close it, and nothing happens.
function showConfirmCode() {
  $("code-confirm-code").textContent = pendingCode;
  const c = $("code-confirm-copy");
  c.classList.remove("done");
  c.setAttribute("aria-label", "Copy");
  c.title = "Copy";
}
function closeConfirmCode() {
  $("code-confirm").hidden = true;
  $("register").focus();
}
$("register").addEventListener("click", () => {
  if (pendingCode && !$("code-block").hidden) {
    showConfirmCode();
    $("code-confirm").hidden = false;
    $("code-confirm-yes").focus();
    return;
  }
  register();
});
$("code-confirm-yes").addEventListener("click", () => {
  $("code-confirm").hidden = true;
  setStep(2);
  register();
});
$("code-confirm-back").addEventListener("click", closeConfirmCode);
$("code-confirm").addEventListener("click", (ev) => {
  if (ev.target === $("code-confirm")) closeConfirmCode();
});
addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && !$("code-confirm").hidden) closeConfirmCode();
});
$("code-confirm-new").addEventListener("click", newCode);
$("code-confirm-copy").addEventListener("click", () => {
  if (!pendingCode) return;
  const c = $("code-confirm-copy");
  navigator.clipboard.writeText(pendingCode).then(
    () => {
      c.classList.add("done");
      c.setAttribute("aria-label", "Copied");
      c.title = "Copied";
    },
    () => say("register-msg", "Couldn't copy: select the code and copy it by hand.", true),
  );
});
$("register-confirm").addEventListener("click", confirmRegistration);
$("start-again").addEventListener("click", startAgain);
$("copy-code").addEventListener("click", copyCode);
$("connect-form").addEventListener("submit", connect);
$("sign").addEventListener("click", sign);
$("cancel").addEventListener("click", () => {
  const p = pending;
  pending = null;
  // Review of a new key (made by the connect form): back to the form, as before. Every other review (link, unlink, a
  // handed statement): away to the header's address, the tab's link state gone.
  if (p && p.statement && String(p.statement.body.kind).startsWith("connect_key")) return show("connect");
  goHome();
});
// An existing passkey (picked by the device) signs PB's link challenge; the box checks it, then PB
// confirms via its status route. Never an identity without a challenge, never a pre-selected one.
$("copy-door-ip").addEventListener("click", copyDoorIps);
$("pb-logo").addEventListener("click", (ev) => {
  if (pbHomeOff) return ev && ev.preventDefault && ev.preventDefault();
  sessionStorage.removeItem(LINK_STORE);
});
$("pb-home").addEventListener("click", (ev) => {
  // Off while a signed statement is on its way to the box: leaving then would lose its answer.
  if (pbHomeOff) return ev && ev.preventDefault && ev.preventDefault();
  // A refused link open: the link's own way back with error=failed, once; a second click goes home.
  if (refusedReturn) {
    const to = refusedReturn;
    refusedReturn = null;
    if (ev && ev.preventDefault) ev.preventDefault();
    return leave(to);
  }
  // Going back to PB ends any link in this tab: a later visit never resumes its state or challenge.
  sessionStorage.removeItem(LINK_STORE);
});
$("use-passkey").addEventListener("click", usePasskey);
// A recovery on a device that still holds the account's key: back to PB with nothing changed.
$("use-existing").addEventListener("click", () => leave(core.linkReturn(link, { error: "cancelled" })));
$("rb-sign").addEventListener("click", approveRuleBook);
$("review-again").addEventListener("click", () => {
  // The secret was cleared when it was sent; the exchange and the API key are still in the form.
  say("connect-msg", "");
  show("connect");
});
$("rb-cancel").addEventListener("click", () => {
  pendingRuleBook = null;
  goHome();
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
  // A choice with only one option isn't shown; its value stays in the statement, and Review's details show it.
  $("intake-row").hidden = core.intakeOptions(exchange).length < 2;
  $("spec-row").hidden = specs.length < 2;
  const phrase = core.usesPassphrase(exchange);
  $("passphrase-row").hidden = !phrase;
  if (!phrase) secrets.passphrase.clear();
  // Bybit only: its password rule, in the IP line's (i) (no line of its own on the form).
  $("door-ip-bybit").hidden = exchange !== "bybit";
  $("key-rules").replaceChildren(...core.keyRules(exchange).map((t) => {
    const li = document.createElement("li");
    li.textContent = t;
    return li;
  }));
}
$("connect-exchange").addEventListener("change", () => refreshKeyChoices(true));
$("connect-intake").addEventListener("change", () => refreshKeyChoices(true));
refreshKeyChoices(true);
if (!window.PublicKeyCredential) say("register-msg", "This browser can't use passkeys. Open this page in a current Chrome, Safari or Firefox.", true);
// A page restored from the back/forward cache is not a fresh visit: reload, so no identity proved earlier survives.
addEventListener("pageshow", (e) => {
  if (e.persisted) location.reload();
});

// ---------------------------------------------------------------- account menu (PB's pages) and the version window

// Every way to PB: off together while a signed statement is on its way.
const PB_LINKS = ["pb-home", "pb-logo"];

// The (i) behind an exchange address: its note opens on hover and keyboard focus (CSS) and by a tap; Esc or a tap
// beside it closes it.
function closeInfo(except) {
  for (const x of document.querySelectorAll(".info.open")) {
    if (x === except) continue;
    x.classList.remove("open");
    x.querySelector(".info-icon").setAttribute("aria-expanded", "false");
  }
}
/**
 * Where an (i)'s text opens, measured on its own line: beside the (i) when the content column has at least 320px to its
 * right (class "side", placed and centred on the line), else in the page's flow under the line (class "flow").
 */
const TIP_ROOM = 320;
function placeInfo(box) {
  const icon = box.querySelector(".info-icon");
  const tip = box.querySelector(".tip");
  const line = box.closest("p.named, li") || box.parentElement;
  const column = box.closest("main > section") || document.body;
  if (!icon || !tip || !line || !icon.getBoundingClientRect) return;
  const i = icon.getBoundingClientRect(), l = line.getBoundingClientRect(), c = column.getBoundingClientRect();
  const room = c.right - i.right - 8;
  let side = room >= TIP_ROOM;
  if (side) {
    // Beside the line only if the card, where it would open, touches no button, field or link (e.g. Review's Cancel
    // right under the address): measured hidden, then given up for the flow under the line.
    box.classList.add("side");
    box.classList.remove("flow");
    tip.style.left = i.right - l.left + 8 + "px";
    tip.style.top = i.top + i.height / 2 - l.top + "px";
    tip.style.maxWidth = Math.min(room, 448) + "px";
    const shown = tip.style.display, seen = tip.style.visibility;
    tip.style.visibility = "hidden";
    tip.style.display = "block";
    const t = tip.getBoundingClientRect();
    tip.style.display = shown;
    tip.style.visibility = seen;
    const hits = (r) => r.width && r.height && r.left < t.right && r.right > t.left && r.top < t.bottom && r.bottom > t.top;
    for (const e of document.querySelectorAll("main button, main input, main select, main textarea, main a")) {
      if (e !== icon && !tip.contains(e) && e.getClientRects().length && hits(e.getBoundingClientRect())) side = false;
    }
  }
  box.classList.toggle("side", side);
  box.classList.toggle("flow", !side);
  if (!side) {
    tip.style.left = "";
    tip.style.top = "";
    tip.style.maxWidth = "";
  }
}
const placeAllInfo = () => document.querySelectorAll(".info").forEach(placeInfo);
addEventListener("resize", placeAllInfo);
for (const b of document.querySelectorAll(".info-icon")) {
  const box = b.parentElement;
  // Measured before it opens: by the pointer coming near, by focus, by a click.
  box.addEventListener("pointerenter", () => { closeInfo(box); placeInfo(box); });
  b.addEventListener("focus", () => { closeInfo(box); placeInfo(box); });
  b.addEventListener("click", (ev) => {
    placeInfo(box);
    ev.stopPropagation();
    const open = !box.classList.contains("open");
    closeInfo(box);
    box.classList.toggle("open", open);
    b.setAttribute("aria-expanded", String(open));
  });
}
addEventListener("click", () => closeInfo(null));
addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") closeInfo(null);
});

/** PB's 24px outline icons (Heroicons 2, the paths PB's menu draws), built as nodes. */
const MENU_ICONS = {
  portfolio: ["M20.25 14.15v4.25c0 1.094-.787 2.036-1.872 2.18-2.087.277-4.216.42-6.378.42s-4.291-.143-6.378-.42c-1.085-.144-1.872-1.086-1.872-2.18v-4.25m16.5 0a2.18 2.18 0 0 0 .75-1.661V8.706c0-1.081-.768-2.015-1.837-2.175a48.114 48.114 0 0 0-3.413-.387m4.5 8.006c-.194.165-.42.295-.673.38A23.978 23.978 0 0 1 12 15.75c-2.648 0-5.195-.429-7.577-1.22a2.016 2.016 0 0 1-.673-.38m0 0A2.18 2.18 0 0 1 3 12.489V8.706c0-1.081.768-2.015 1.837-2.175a48.111 48.111 0 0 1 3.413-.387m7.5 0V5.25A2.25 2.25 0 0 0 13.5 3h-3a2.25 2.25 0 0 0-2.25 2.25v.894m7.5 0a48.667 48.667 0 0 0-7.5 0M12 12.75h.008v.008H12v-.008Z"],
  governance: ["M9 12.75 11.25 15 15 9.75m-3-7.036A11.959 11.959 0 0 1 3.598 6 11.99 11.99 0 0 0 3 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285Z"],
  "my-events": ["M11.35 3.836c-.065.21-.1.433-.1.664 0 .414.336.75.75.75h4.5a.75.75 0 0 0 .75-.75 2.25 2.25 0 0 0-.1-.664m-5.8 0A2.251 2.251 0 0 1 13.5 2.25H15c1.012 0 1.867.668 2.15 1.586m-5.8 0c-.376.023-.75.05-1.124.08C9.095 4.01 8.25 4.973 8.25 6.108V8.25m8.9-4.414c.376.023.75.05 1.124.08 1.131.094 1.976 1.057 1.976 2.192V16.5A2.25 2.25 0 0 1 18 18.75h-2.25m-7.5-10.5H4.875c-.621 0-1.125.504-1.125 1.125v11.25c0 .621.504 1.125 1.125 1.125h9.75c.621 0 1.125-.504 1.125-1.125V18.75m-7.5-10.5h6.375c.621 0 1.125.504 1.125 1.125v9.375m-8.25-3 1.5 1.5 3-3.75"],
  settings: ["M9.594 3.94c.09-.542.56-.94 1.11-.94h2.593c.55 0 1.02.398 1.11.94l.213 1.281c.063.374.313.686.645.87.074.04.147.083.22.127.325.196.72.257 1.075.124l1.217-.456a1.125 1.125 0 0 1 1.37.49l1.296 2.247a1.125 1.125 0 0 1-.26 1.431l-1.003.827c-.293.241-.438.613-.43.992a7.723 7.723 0 0 1 0 .255c-.008.378.137.75.43.991l1.004.827c.424.35.534.955.26 1.43l-1.298 2.247a1.125 1.125 0 0 1-1.369.491l-1.217-.456c-.355-.133-.75-.072-1.076.124a6.47 6.47 0 0 1-.22.128c-.331.183-.581.495-.644.869l-.213 1.281c-.09.543-.56.94-1.11.94h-2.594c-.55 0-1.019-.398-1.11-.94l-.213-1.281c-.062-.374-.312-.686-.644-.87a6.52 6.52 0 0 1-.22-.127c-.325-.196-.72-.257-1.076-.124l-1.217.456a1.125 1.125 0 0 1-1.369-.49l-1.297-2.247a1.125 1.125 0 0 1 .26-1.431l1.004-.827c.292-.24.437-.613.43-.991a6.932 6.932 0 0 1 0-.255c.007-.38-.138-.751-.43-.992l-1.004-.827a1.125 1.125 0 0 1-.26-1.43l1.297-2.247a1.125 1.125 0 0 1 1.37-.491l1.216.456c.356.133.751.072 1.076-.124.072-.044.146-.086.22-.128.332-.183.582-.495.644-.869l.214-1.28Z", "M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z"],
  help: ["M9.879 7.519c1.171-1.025 3.071-1.025 4.242 0 1.172 1.025 1.172 2.687 0 3.712-.203.179-.43.326-.67.442-.745.361-1.45.999-1.45 1.827v.75M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Zm-9 5.25h.008v.008H12v-.008Z"],
  logout: ["M15.75 9V5.25A2.25 2.25 0 0 0 13.5 3h-6a2.25 2.25 0 0 0-2.25 2.25v13.5A2.25 2.25 0 0 0 7.5 21h6a2.25 2.25 0 0 0 2.25-2.25V15m3 0 3-3m0 0-3-3m3 3H9"],
};
MENU_ICONS.security = MENU_ICONS.governance;
// Heroicons 2 arrow-right: the limits summary's arrow from an old to a new value.
MENU_ICONS.change = ["M13.5 4.5 21 12m0 0-7.5 7.5M21 12H3"];
function menuIcon(id, stroke = "1.5") {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  for (const [k, v] of [["viewBox", "0 0 24 24"], ["fill", "none"], ["stroke", "currentColor"], ["stroke-width", stroke], ["aria-hidden", "true"], ["focusable", "false"]]) svg.setAttribute(k, v);
  for (const d of MENU_ICONS[id] || []) {
    const p = document.createElementNS(NS, "path");
    p.setAttribute("stroke-linecap", "round");
    p.setAttribute("stroke-linejoin", "round");
    p.setAttribute("d", d);
    svg.append(p);
  }
  return svg;
}
/** The arrow between an old and a new value, at the text's size in its colour; screen readers read "to" in its place. */
function changeArrow() {
  const svg = menuIcon("change", "2");
  for (const [k, v] of [["class", "inline-icon"], ["width", "1em"], ["height", "1em"]]) svg.setAttribute(k, v);
  const said = document.createElement("span");
  said.className = "sr-only";
  said.textContent = "to";
  return [svg, said];
}

/** The menu's entries: PB's pages on PB's own origin (and the ledger's events page); none when there is no PB to go to. */
function showMenu(home) {
  const items = core.pbMenu(home, explorerBase);
  $("account").hidden = items.length === 0;
  $("account-list").replaceChildren(...items.map(([id, label, href, newTab]) => {
    const li = document.createElement("li");
    li.setAttribute("role", "none");
    if (id === "logout") li.className = "logout";
    const a = document.createElement("a");
    a.setAttribute("role", "menuitem");
    a.href = href;
    a.rel = newTab ? "noopener noreferrer" : "noreferrer";
    if (newTab) a.target = "_blank";
    a.append(menuIcon(id), document.createTextNode(label));
    a.addEventListener("click", (ev) => {
      if (pbHomeOff) return ev && ev.preventDefault && ev.preventDefault();
      sessionStorage.removeItem(LINK_STORE);
    });
    li.append(a);
    return li;
  }));
}
// The menu fades in and out (style.css .account-items.open); it is hidden once the closing fade has run, at once
// when the browser asks for reduced motion. A new open cancels a pending hide.
const MENU_LEAVE_MS = 75;
let menuOpen = false;
let menuHide = null;
function closeMenu() {
  const box = $("account-items");
  menuOpen = false;
  $("account-button").setAttribute("aria-expanded", "false");
  if (box.classList) box.classList.remove("open");
  if (menuHide !== null) return;
  if (typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches) {
    box.hidden = true;
    return;
  }
  menuHide = setTimeout(() => {
    menuHide = null;
    if (!menuOpen) box.hidden = true;
  }, MENU_LEAVE_MS);
}
function openMenu() {
  if (pbHomeOff) return;
  const box = $("account-items");
  if (menuHide !== null) clearTimeout(menuHide);
  menuHide = null;
  menuOpen = true;
  box.hidden = false;
  // Start from the closed look, so the opening fade runs.
  void box.offsetWidth;
  if (box.classList) box.classList.add("open");
  $("account-button").setAttribute("aria-expanded", "true");
  const first = $("account-list").querySelector && $("account-list").querySelector("a");
  if (first && first.focus) first.focus();
}
$("account-button").addEventListener("click", () => (menuOpen ? closeMenu() : openMenu()));
$("account-items").addEventListener("keydown", (ev) => {
  const items = [...$("account-list").querySelectorAll("a")];
  const at = items.indexOf(document.activeElement);
  if (ev.key === "Escape") {
    closeMenu();
    $("account-button").focus();
  } else if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
    ev.preventDefault();
    const next = items[(at + (ev.key === "ArrowDown" ? 1 : items.length - 1)) % items.length];
    if (next) next.focus();
  }
});
addEventListener("click", (ev) => {
  const box = $("account");
  if (menuOpen && box.contains && !box.contains(ev.target)) closeMenu();
});

/** The account name for this visit, from the box (same origin, in the visit); "Menu" without one. */
async function loadAccount() {
  try {
    const r = await fetch("/v1/visit/account", { credentials: "same-origin", cache: "no-store" });
    const name = r.ok ? core.visitAccount(await r.json().catch(() => null)) : null;
    if (name) {
      $("account-name").textContent = name;
      $("account-name").hidden = false;
      // The menu head: the account's name (its email) on the first line, the email on the second.
      $("account-head-name").textContent = name;
      $("account-email").textContent = name;
      $("account-head").hidden = false;
      $("account-button").title = name;
      $("account-button").setAttribute("aria-label", name);
    }
  } catch {
    // No answer: the icon alone (its label says "Menu").
  }
}
loadAccount();


// S1: a hand-over fragment (#rulebook=…, #sign=…, #link?…) counts only if the app announced its exact bytes for this
// entry. The page takes it out of the address bar, asks the box once, and acts on it only on exactly {"ok": true}.
// Anything else (no announcement, another fragment, a second ask, an error, a timeout, a non-JSON answer): the
// fragment is dropped, nothing of it is shown or kept, and the page says so. Other fragments are not hand-overs.
// The page can't tell a made-up link from an expired one or one opened a second time, so its screen claims none of them
// (index.html #link-refused: "This link can't be used" / "Start again in Caphub.").
const HANDOVER = /^(rulebook=|sign=|link\?)/;
async function checkFragment() {
  const f = location.hash.slice(1);
  if (!HANDOVER.test(f)) return true;
  history.replaceState(null, "", location.pathname);
  // The characters and the size the app's links use; anything else was never announced.
  // URLSearchParams also writes "*" (kept) and "+" (a space); the hash decides anyway.
  if (f.length > 65536 || !/^[A-Za-z0-9\-_.~?=&%*+]+$/.test(f)) return false;
  let ok = false;
  const ctl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctl && setTimeout(() => ctl.abort(), 5000);
  try {
    const sha256 = core.hex(await core.sha256Text(f));
    const r = await fetch("/v1/visit/fragment", {
      method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ v: 1, sha256 }),
      signal: ctl ? ctl.signal : undefined,
    });
    const j = r.ok ? await r.json() : null;
    ok = Boolean(j && typeof j === "object" && j.ok === true);
  } catch {
    ok = false;
  } finally {
    if (timer) clearTimeout(timer);
  }
  // Announced: the exact fragment back for start() to take (and clear) as before.
  if (ok) history.replaceState(null, "", location.pathname + "#" + f);
  return ok;
}
/**
 * A refused hand-over: a screen of its own ("This link can't be used" / "Start again in Caphub."), the header's "Back to
 * Caphub" as the only way on, no button that starts a passkey prompt, no corner message. Nothing of the dropped fragment
 * is kept: not in the page, the address or the storage. The title takes the focus so a screen reader reads it out.
 */
function showRefusedLink() {
  sessionStorage.removeItem(LINK_STORE);
  link = null;
  showPbHome();
  show("link-refused");
  $("link-refused-title").focus();
}
loadLinkCallbacks()
  .then(checkFragment, checkFragment)
  .then((counts) => (counts ? start() : showRefusedLink()), showRefusedLink);
