// Hardware security keys must work (SPEC: no platform-only passkeys): the page never sets authenticatorAttachment, and
// every ceremony requires user verification (the box refuses a response without the UV flag: keys-passkeys
// authdata.rs check_rp_and_flags, Refusal::UserNotVerified).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as core from "../../assets/core.js";

const src = (f) => readFileSync(new URL("../../assets/" + f, import.meta.url), "utf8");

test("no authenticatorAttachment anywhere in the page", () => {
  for (const f of ["app.js", "core.js", "index.html"]) {
    assert.ok(!/authenticatorAttachment|cross-platform|"platform"/.test(src(f)), f);
  }
});

test("every passkey ceremony requires user verification", () => {
  const app = src("app.js");
  assert.ok(app.includes(`authenticatorSelection: { userVerification: "required", residentKey: "required", requireResidentKey: true },`));
  // create() + the possession get() in app.js; discoverable and proven gets in core.js.
  assert.equal(app.match(/userVerification: "required"/g).length, 2);
  assert.ok(!/userVerification: "(preferred|discouraged)"/.test(app + src("core.js")));
  const ch = new Uint8Array(32);
  assert.equal(core.discoverableGet(ch, "keys.example").publicKey.userVerification, "required");
  assert.equal(core.discoverableGet(ch, "keys.example").publicKey.allowCredentials, undefined);
});
