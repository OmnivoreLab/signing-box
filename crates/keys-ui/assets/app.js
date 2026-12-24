// keys-ui page: the DOM around core.js. Talks only to the box that served it (same origin).
import * as core from "./core.js";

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
    credentials: "same-origin", // the box answers only a browser on a visit PB started; that cookie approves nothing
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

// ---------------------------------------------------------------- registration

let pendingCode = null;
let hopHash = null; // the saved code's SHA-256, back from the hop (the code itself was shown before it)

function clearHop() {
  sessionStorage.removeItem(HOP_STORE);
  hopHash = null;
}

/** A new person's first link has no challenge yet: the code is saved, so fetch it from PB (same tab, top level). */
function toChallenge() {
  say("register-msg", "Getting a one-time code from PB…");
  (async () => {
    const url = core.challengeUrl(link, linkCallbacks);
    const codeHash = await core.recoveryCodeHash(pendingCode);
    sessionStorage.setItem(HOP_STORE, JSON.stringify({ state: link.state, code_hash: codeHash }));
    pendingCode = null;
    leave(url);
  })().catch((e) => {
    clearHop();
    say("register-msg", why("Not registered: ", e), true);
  });
}

/** Back from the hop: the code was saved before it, so step 2 at once; its hash is what the registration carries. */
function codeKept(codeHash) {
  hopHash = codeHash;
  pendingCode = null;
  $("code-block").hidden = true;
  $("code-saved").checked = true;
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
  $("code-saved").checked = false;
  setStep(1);
  $("register").disabled = true;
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
/** Where in step 3 the person is: 3a, 3b or 3c under the one three-step bar (no second numbering). */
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
    if (recovering && !oldCode) throw new Error("enter your current recovery code");
    if (!ch) throw new Error("start from PB: it gives this page the one-time registration challenge");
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
    return say("register-msg", "Not registered: " + e.message, true);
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
    say("register-msg", why("Not registered: ", e), true);
  });
}

function confirmRegistration() {
  const p = pendingReg;
  if (!p) return say("register-msg", "Not registered: create the trading key first", true);
  say("register-msg", "Confirm once more to finish setting up your trading key…");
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
    // A recovery stores only the identity PB named.
    if (recovering && out.identity !== link.identity) throw new Error("the box recovered another identity");
    // The box accepted: from here on never "Not registered". A hint this browser can't keep (storage blocked or
    // full) only means the passkey isn't remembered here.
    if (!/^[0-9a-f]{64}$/.test(out.identity)) throw new Error("the box answered a malformed identity");
    try {
      saveKnown(core.addKnown(known(), reg.credential_id, out.identity));
    } catch {
      say("register-msg", "Registered. This browser couldn't remember the trading key; your device still has it.");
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
        return say("connect-msg", "Registered, but PB can't be told: " + e.message, true);
      }
    }
    start();
  })().catch((e) => {
    clearHop();
    say("register-msg", why("Not registered: ", e) + (e.refused ? forgetUnused(e.refused.credential) : ""), true);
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
    return "";
  }
  return " " + core.UNUSED_PASSKEY;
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
  $("review-step").hidden = step === null;
  $("review-step").textContent = step === null ? "" : "Step " + step + " of 2";
  $("review-next").hidden = step !== 2;
  pending = { statement, pasted, get: null, fromLink, step, remake };
  prepareSign(statement, pending, "sign");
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
    $("review-rb-hash").textContent = "Rule-book hash " + genesis.hash + " (your fund's tenant id)";
    $("review-rb-canonical").textContent = core.canonical(genesis.rulebook);
  }
  say("review-msg", pasted ? "Your pasted secret goes only to the box, never into the statement." : "");
  show("review");
}

function sign() {
  const me = proven;
  const p = pending;
  if (!me || !p || !p.get) return;
  // A statement this page made and left open too long is made again (one more press), never sent stale.
  if (p.remake && Date.now() - p.statement.issued_at > FRESH_MS) {
    review(p.remake(), p.pasted, p.fromLink, p.step, p.remake);
    return say("review-msg", "This page was open a while: press the button once more.");
  }
  const { statement, pasted } = p;
  let getting;
  let first;
  try {
    // A key is only ever connected to the exchange and host PB's link named, the ones that were shown.
    if (statement.body.kind.startsWith("connect_key")) checkNamed(statement.body.exchange, statement.body.exchange_host);
    // The v1 goes with the statement that approves it, and only that v1.
    first = statement.body.kind === "connect_key_new_tenant";
    if (first && (!genesis || statement.body.rulebook_hash !== genesis.hash)) throw new Error("the rule book changed; start again from PB");
    // Only the passkey proved in this visit, never a discoverable pick. Called in the click: nothing is waited on before it.
    getting = promptGet(p.get);
  } catch (e) {
    return say("review-msg", why("Not accepted: ", e), true);
  }
  say("review-msg", "Waiting for your trading key…");
  (async () => {
    const cred = await getting;
    const submit = {
      v: core.FORMAT_VERSION,
      signed: { statement, assertion: core.assertionOf(cred) },
      pasted,
      co_signature: null,
    };
    if (first) submit.rulebook = genesis.rulebook;
    const out = await post("/v1/statements", submit);
    pending = null;
    secrets.secret.clear();
    secrets.passphrase.clear();
    if (out.outcome !== "accepted") throw plain(refusalText(out.refusal));
    accepted(statement, out);
  })().catch((e) => {
    // Dismissing the passkey prompt is a cancel, not a failure.
    say("review-msg", why("Not accepted: ", e), true);
  });
}

/** An accepted statement is always reported as accepted, even when the way back to PB can't be built. */
function accepted(statement, out) {
  say("done-msg", "Accepted. Statement " + out.statement_hash + (out.key_ref ? ", key " + out.key_ref : "") + ".");
  show("done");
  if (!link) return;
  try {
    const kind = statement.body.kind;
    if (kind === "attach_to_tenant" || kind === "detach_from_tenant") return leave(core.linkReturn(link, { done: statement.body }));
    // The key is already attached to tenant = hash(v1); nothing more to sign.
    if (kind === "connect_key_new_tenant") {
      // Used up even if the way back can't be built: a reload never offers the first-key form again.
      genesis = null;
      sessionStorage.removeItem(LINK_STORE);
      return leave(core.linkReturn(link, { done: { kind, tenant: statement.body.rulebook_hash, key_ref: out.key_ref } }));
    }
    // A link that names no key: attach the one just connected.
    if (core.twoStepConnect(link, kind) && out.key_ref) {
      return linkStep(out.key_ref, true);
    }
  } catch (e) {
    say("done-msg", $("done-msg").textContent + " It is not the change PB asked for: " + e.message, true);
  }
}

// ---------------------------------------------------------------- connect a key

/** Throws unless PB's link names exactly this exchange and host for the key being connected. */
function checkNamed(exchange, host) {
  if (!link || link.op !== "link") throw new Error("start from PB: it names your fund and the exchange address for this key");
  if (!link.exchangeHost) throw new Error("PB didn't name the exchange address for this key; start again from PB");
  if (exchange !== link.exchange || host !== link.exchangeHost) throw new Error("not the exchange address PB named");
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
    if (link && link.rulebook != null && !genesis) throw new Error("this first-key link was refused; start again from PB");
    checkNamed(fields.exchange, fields.exchangeHost);
    const body = genesis
      ? core.connectKeyNewTenantBody({ ...fields, rulebookHash: genesis.hash })
      : core.connectKeyBody({ ...fields, tenant: link.tenant });
    const secret = secrets.secret.value;
    const passphrase = secrets.passphrase.value;
    if (intake === "pasted" && !secret) throw new Error("paste the secret the exchange gave you");
    const pasted = intake === "pasted" || passphrase
      ? { secret: intake === "pasted" ? secret : "", passphrase: passphrase || null }
      : null;
    const make = () => core.statement(me.identity, KEYS_HOST, body, Date.now(), random(16));
    review(make(), pasted, Boolean(genesis), core.twoStepConnect(link, body.kind) ? 1 : null, make);
  } catch (e) {
    say("connect-msg", e.message, true);
  }
}

// ---------------------------------------------------------------- PB account link (core.parseLink)

let link = null; // { op, state, returnTo, tenant, keyRef[, rulebook] }, kept for this tab until the user goes back to PB
let genesis = null; // core.parseGenesis of a first-key link, checked before the connect form is offered

function leave(url) {
  sessionStorage.removeItem(LINK_STORE);
  link = null;
  location.replace(url);
}

/** The attach/detach statement this link asks for, once its key is known. */
function linkStep(keyRef, afterConnect = false) {
  if (link.keyRef !== null && keyRef !== link.keyRef) throw new Error("not the key PB named");
  const me = proven;
  const make = () => core.statement(me.identity, KEYS_HOST, core.linkBody(link, keyRef), Date.now(), random(16));
  review(make(), null, true, afterConnect ? 2 : null, make);
}

/** "← Back to PB": a plain link to PB's root, on every screen (it sits in the header); hidden when none is configured. */
function showPbHome() {
  const home = core.pbHome(linkCallbacks, link);
  $("pb-home-bar").hidden = !home;
  if (home) $("pb-home").href = home;
  else $("pb-home").removeAttribute("href");
}

function showLink() {
  // Creating or using the trading key from PB needs no banner: the page only ever returns to an address of the box's
  // measured config. Connecting, removing and recovering keep it: it names the tenant, key or identity.
  $("link-bar").hidden = !link || link.op === "identity";
  if (!link || link.op === "identity") return;
  const asks = {
    recover: "PB asks to replace your trading key with a new one, using your recovery code",
    link: link.rulebook != null
      ? "PB asks to connect your fund's first key, with no limits (tenant " + link.tenant + ")"
      : "PB asks to link a key to tenant " + link.tenant,
    unlink: "PB asks to unlink key " + link.keyRef + " from tenant " + link.tenant,
  }[link.op];
  $("link-what").textContent = asks + ". You go back to " + new URL(link.returnTo).origin + " afterwards.";
}

// ---------------------------------------------------------------- rule-book approval

let pendingRuleBook = null; // core.parseRuleBook result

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
  pendingRuleBook = parsed;
  ruleBookStatement(parsed, body);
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
    return say("rulebook-msg", "This page was open a while: press the button once more.");
  }
  // Called in the click: nothing is waited on before it.
  const getting = promptGet(a.get);
  say("rulebook-msg", "Waiting for your trading key…");
  (async () => {
    const parsed = a.parsed;
    const statement = a.statement;
    const cred = await getting;
    // Rule books go to /v1/rulebooks as a RuleBookFile, never /v1/statements.
    const out = await post("/v1/rulebooks", {
      rulebook: parsed.rulebook,
      approvals: [{ statement, assertion: core.assertionOf(cred) }],
      box_signature: null,
    });
    if (out.outcome !== "accepted") throw plain(refusalText(out.refusal));
    pendingRuleBook = null;
    ruleBookApproval = null;
    say("done-msg", "Rule book version " + parsed.rulebook.version + " is in force. You can go back to PB.");
    show("done");
  })().catch((e) => {
    say("rulebook-msg", why("Not approved: ", e), true);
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
  } catch {
    // No config: no callbacks (every link refused) and no door line.
  }
  showDoorIps();
}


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
  let refused = "";
  let handedRb = null;
  try {
    const h = takeHanded("rulebook");
    if (h) {
      handedRb = h.value;
      accountKeys = h.passkeys;
      // What PB just sent counts, never a link left in this tab.
      sessionStorage.removeItem(LINK_STORE);
    }
  } catch (e) {
    sessionStorage.removeItem(LINK_STORE);
    refused = "This link can't be used: " + e.message;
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
    refused = "This link can't be used: " + e.message;
    say("connect-msg", "This link can't be used: " + e.message, true);
  }
  link = JSON.parse(sessionStorage.getItem(LINK_STORE) || "null");
  if (link) accountKeys = link.passkeys || null;
  showLink();
  showPbHome();
  showNamed();
  refreshKeyChoices(true);
  // A recovery from PB: a new passkey for the identity PB names, whatever this browser holds.
  $("recover-fields").hidden = !(link && link.op === "recover");
  if (link && link.op === "recover") {
    $("recover-identity").textContent = link.identity;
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
  // Every other visit: only "use". This page never offers to create here: a known account whose key isn't on this
  // device recovers it from PB.
  if (refused) say("choose-msg", refused, true);
  else {
    say(
      "choose-msg",
      handedRb !== null ? "Use your trading key to open the rule book PB sent." : "",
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
  $("identity").textContent = me.identity;
  if (handedRb !== null) {
    showRuleBook(handedRb).catch((e) => {
      say("connect-msg", "This rule book can't be signed here: " + e.message, true);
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
        say("connect-msg", "Your fund's first key: connecting it also creates its rule book, with no limits.");
        show("connect");
      },
      (e) => {
        genesis = null;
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
    if (!challenge) return say("choose-msg", "Start from PB: it gives this page the one-time link challenge.", true);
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
    const lost = e.name === "NotAllowedError" ? " " + core.LOST_KEY : "";
    say("choose-msg", why(identityLink ? "Not linked: " : "Not signed in: ", e) + lost, true);
  });
}

$("code-saved").addEventListener("change", (e) => {
  $("register").disabled = !e.target.checked;
  setStep(e.target.checked ? 2 : 1);
});
$("new-code").addEventListener("click", newCode);
$("register").addEventListener("click", register);
$("register-confirm").addEventListener("click", confirmRegistration);
$("start-again").addEventListener("click", startAgain);
$("copy-code").addEventListener("click", copyCode);
$("connect-form").addEventListener("submit", connect);
$("sign").addEventListener("click", sign);
$("cancel").addEventListener("click", () => {
  pending = null;
  show("connect");
});
// An existing passkey (picked by the device) signs PB's link challenge; the box checks it, then PB
// confirms via its status route. Never an identity without a challenge, never a pre-selected one.
$("copy-door-ip").addEventListener("click", copyDoorIps);
$("pb-home").addEventListener("click", () => {
  // Going back to PB ends any link in this tab: a later visit never resumes its state or challenge.
  sessionStorage.removeItem(LINK_STORE);
});
$("use-passkey").addEventListener("click", usePasskey);
// A recovery on a device that still holds the account's key: back to PB with nothing changed.
$("use-existing").addEventListener("click", () => leave(core.linkReturn(link, { error: "cancelled" })));
$("again").addEventListener("click", () => show("connect"));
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
