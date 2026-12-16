#!/usr/bin/env bash
# Negative tests for scripts/check-binary-no-standin.sh (FORMATS §71.192). Each case writes a
# small binary-shaped file (NUL bytes around the payload, as in an ELF's rodata), runs the check, and compares the
# exit status. Plain bash + coreutils; no cargo, no network.  Usage: scripts/test-check-binary-no-standin.sh
set -euo pipefail
CHECK="$(cd "$(dirname "$0")" && pwd)/check-binary-no-standin.sh"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
pass=0; failed=0

# case_ <name> <expect: pass|fail> <payload> : the file is \x7fELF, NULs, payload, NULs.
case_() {
  local name="$1" expect="$2" payload="$3" f="$WORK/$1.bin" rc=0 got=pass
  { printf '\177ELF\0\0\0\0'; printf '%b' "$payload"; printf '\0\0\0\0'; } > "$f"
  "$CHECK" "$f" >"$f.log" 2>&1 || rc=$?
  if [ "$rc" != 0 ]; then
    if [ "$rc" = 1 ] && grep -q '^FAIL: ' "$f.log"; then got=fail; else got="error(rc=$rc)"; fi
  fi
  if [ "$got" = "$expect" ]; then pass=$((pass+1)); echo "ok   $name ($expect)"
  else failed=$((failed+1)); echo "FAIL $name: expected $expect, got $got"; sed 's/^/     | /' "$f.log"; fi
}

# The PEM private-key header is assembled at run time, so no committed file holds it (tests/spec ci.rs
# no_private_key_is_ever_committed scans every file for one).
PK_BEGIN="-----""BEGIN"
case_ clean-binary                 pass "caphub-box nitro attester /dev/nsm attestation.root_pem"
case_ derived-pcr-label            fail "xx pb-standin-pcr0 xx"
case_ standin-env-prefix           fail "PB_STANDIN_ROOT"
case_ standin-attester-type        fail "box_attest_seal::standin::StandinAttester"
case_ local-standin-feature        fail "feature local-standin"
case_ standin-module-id            fail "pb-local-standin"
case_ retired-aws-tls-ca-env       fail "PB_AWS_TLS_CA"
case_ capdev-trust-root            fail "37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4"
case_ capdev-root-prefix           fail "root 7606e409abcdef"
case_ private-key-pem              fail "$PK_BEGIN PRIVATE KEY-----"$'\nMIG2AgEAMBAG\n'
case_ marker-after-nul-bytes       fail $'a\001\002StandinAttester'
case_ near-miss-is-ok              pass "pb-standin pcr standin_attester PB_STANDIN local_standin 7606e40 BEGIN PUBLIC KEY"
case_ nsm-standin-service-name     fail "/usr/local/bin/nsm-standin"
case_ standin-root-mount           fail "/run/standin-root/root.key"
case_ dev-shim-name                fail "libdev_shim.so"
case_ dev-shim-crate               fail "local/dev-shim/src/lib.rs"
case_ dev-shim-env               fail "DEV_SHIM_VSOCK_DIR"
case_ ld-preload                   fail "LD_PRELOAD=/opt/libdev_shim.so"
case_ aws-gate-binary-name         fail "/usr/local/bin/aws-gate --listen"
case_ aws-gate-crate-symbol        fail "_ZN8aws_gate4main17h0123456789abcdefE"
case_ aws-near-miss-is-ok          pass "aws-sdk aws_lc_rs awsgateway aws gate"
case_ ec-private-key-pem           fail "$PK_BEGIN EC PRIVATE KEY-----"$'\nMHcCAQ\n'
case_ capdev-root-pem-line         fail "VDOtpKYaAr+26inaf63IA3ogyqN9U1JHK/h0vgIwbdfGwLkSiFUhJtQF2DtIW7NT"
case_ dev-gate-ca-pem-line         fail "SzxMZqVJWYwBKDDB1N5irVNcbJ1Lna34K7L8CtYmxXoCMQCFVHc/Nr0JzYYXnFzs"
case_ capdev-root-der              fail '\x30\x82\x0d\x07\xf8\x1e\xb9\x27\x9b\x41\x51\xd1\xec\x8e\x26\xf1\xcc\x1b\xea\x7b\x72\xf7\x00'
case_ dev-gate-ca-der              fail '\x00\x45\x4c\x40\xdd\x8a\xaf\x5c\x21\x68\xd3\x59\xf4\x0f\x75\x59\xa4\x74\xd8\xa7\x5f\xff'
case_ der-window-near-miss-is-ok   pass '\x0d\x07\xf8\x1e\xb9\x27\x9b\x41\x51\xd1\xec\x8e\x26\xf1\xcc\x1b\xea\x7b\x72\x00'
case_ aws-nitro-root-is-ok         pass "-----BEGIN CERTIFICATE-----\nMIICETCCAZagAwIBAgIRAPkxdWgbkK/hHUbMtOTn+FYwCgYIKoZIzj0EAwMwSTEL\n"

# Usage and fail-closed cases.
rc=0; "$CHECK" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then pass=$((pass+1)); echo "ok   no-argument (usage)"; else failed=$((failed+1)); echo "FAIL no-argument: rc=$rc"; fi
rc=0; "$CHECK" "$WORK/missing" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then pass=$((pass+1)); echo "ok   missing-binary (fail)"; else failed=$((failed+1)); echo "FAIL missing-binary: rc=$rc"; fi
: > "$WORK/empty"; rc=0; "$CHECK" "$WORK/empty" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then pass=$((pass+1)); echo "ok   empty-binary (fail)"; else failed=$((failed+1)); echo "FAIL empty-binary: rc=$rc"; fi
# One bad binary among good ones fails the whole run.
rc=0; "$CHECK" "$WORK/clean-binary.bin" "$WORK/capdev-trust-root.bin" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then pass=$((pass+1)); echo "ok   one-bad-of-two (fail)"; else failed=$((failed+1)); echo "FAIL one-bad-of-two: rc=$rc"; fi

# ALLOW_CAPDEV_TRUST_ROOT=1 (capdev builds only): the capdev trust-root hash passes, nothing else does.
acase() { local n="$1" want="$2" rc=0; ALLOW_CAPDEV_TRUST_ROOT=1 "$CHECK" "$WORK/$3.bin" >/dev/null 2>&1 || rc=$?
  if { [ "$want" = pass ] && [ "$rc" = 0 ]; } || { [ "$want" = fail ] && [ "$rc" = 1 ]; }; then pass=$((pass+1)); echo "ok   $n ($want)"
  else failed=$((failed+1)); echo "FAIL $n: rc=$rc"; fi; }
acase capdev-door-trust-root-allowed pass capdev-trust-root
acase capdev-door-root-prefix-still  fail capdev-root-prefix
acase capdev-door-standin-still      fail standin-env-prefix
acase capdev-door-shim-still         fail ld-preload
# FORMATS §71.197: the `dev-log` build marker (box-main / pb-box-client DEV_LOG_BUILD_MARKER) fails unless
# ALLOW_DEV_LOG=1, which lifts only that marker: the capdev root still needs its own waiver.
case_ dev-log-box-main-marker        fail "caphub-box: dev-log build (FORMATS 71.197): a config on the dev log supplies"
case_ dev-log-sidecar-marker         fail "pb-box-client: dev-log build (FORMATS 71.197): PBBC_ATTESTATION_ROOT_PEM"
{ printf '\177ELF\0\0'; printf 'pb-box-client: dev-log build (FORMATS 71.197)\0%s\0' \
    37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4; } > "$WORK/dev-log-capdev.bin"
{ printf '\177ELF\0\0'; printf 'pb-box-client: dev-log build (FORMATS 71.197)\0PB_STANDIN_ROOT\0'; } \
  > "$WORK/dev-log-standin.bin"
# envcase <name> <want: pass|fail> <binary> <env assignment...>
envcase() { local n="$1" want="$2" bin="$3" rc=0; shift 3; env "$@" "$CHECK" "$bin" >/dev/null 2>&1 || rc=$?
  if { [ "$want" = pass ] && [ "$rc" = 0 ]; } || { [ "$want" = fail ] && [ "$rc" = 1 ]; }; then pass=$((pass+1)); echo "ok   $n ($want)"
  else failed=$((failed+1)); echo "FAIL $n: rc=$rc"; fi; }
envcase allow-dev-log-lifts-box-main-marker pass "$WORK/dev-log-box-main-marker.bin" ALLOW_DEV_LOG=1
envcase allow-dev-log-lifts-sidecar-marker  pass "$WORK/dev-log-sidecar-marker.bin" ALLOW_DEV_LOG=1
envcase allow-dev-log-other-value-no-lift   fail "$WORK/dev-log-sidecar-marker.bin" ALLOW_DEV_LOG=yes
envcase allow-dev-log-capdev-root-still     fail "$WORK/dev-log-capdev.bin" ALLOW_DEV_LOG=1
envcase allow-capdev-root-dev-log-still     fail "$WORK/dev-log-capdev.bin" ALLOW_CAPDEV_TRUST_ROOT=1
envcase both-waivers-capdev-build           pass "$WORK/dev-log-capdev.bin" ALLOW_DEV_LOG=1 ALLOW_CAPDEV_TRUST_ROOT=1
envcase allow-dev-log-standin-still         fail "$WORK/dev-log-standin.bin" ALLOW_DEV_LOG=1 ALLOW_CAPDEV_TRUST_ROOT=1
envcase allow-dev-log-shim-still            fail "$WORK/ld-preload.bin" ALLOW_DEV_LOG=1 ALLOW_CAPDEV_TRUST_ROOT=1
# FORMATS §71.197: the capdev sidecar bakes the capdev attestation root's DER SHA-256 in. Its binary, as
# built: dev-log marker + capdev trust root + that hash. ALLOW_CAPDEV_ATTESTATION_ROOT=1 lifts the hash and nothing
# else: the root's PEM text and DER stay refused, and the other two waivers do not lift it.
{ printf '\177ELF\0\0'; printf 'pb-box-client: dev-log build (FORMATS 71.197)\0%s\0%s\0' \
    37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4 \
    7606e40948475b72b289c17532d0037f180be95b6f3691e492354ec771edbd48; } > "$WORK/capdev-sidecar.bin"
SIDECAR_WAIVERS="ALLOW_DEV_LOG=1 ALLOW_CAPDEV_TRUST_ROOT=1"
# shellcheck disable=SC2086
{
envcase capdev-sidecar-all-three-waivers     pass "$WORK/capdev-sidecar.bin" $SIDECAR_WAIVERS ALLOW_CAPDEV_ATTESTATION_ROOT=1
envcase capdev-sidecar-without-att-waiver    fail "$WORK/capdev-sidecar.bin" $SIDECAR_WAIVERS
envcase capdev-sidecar-att-waiver-other-val  fail "$WORK/capdev-sidecar.bin" $SIDECAR_WAIVERS ALLOW_CAPDEV_ATTESTATION_ROOT=yes
# The waiver is honoured only for a binary that is itself a capdev sidecar build (its own compiled marker):
# sb <name> <payload>: a capdev-sidecar-shaped binary (sidecar dev-log marker + the attestation-root hash) plus <payload>.
sb() { { printf '\177ELF\0\0pb-box-client: dev-log build (FORMATS 71.197)\0%s\0' \
    7606e40948475b72b289c17532d0037f180be95b6f3691e492354ec771edbd48; printf '%b' "$2"; printf '\0'; } > "$WORK/$1.bin"; }
sb sc-plain ""
sb sc-pem-line "VDOtpKYaAr+26inaf63IA3ogyqN9U1JHK/h0vgIwbdfGwLkSiFUhJtQF2DtIW7NT"
sb sc-der '\x30\x82\x0d\x07\xf8\x1e\xb9\x27\x9b\x41\x51\xd1\xec\x8e\x26\xf1\xcc\x1b\xea\x7b\x72\xf7'
sb sc-standin "PB_STANDIN_ROOT"
{ printf '\177ELF\0\0pb-box-client release build\0%s\0' \
    7606e40948475b72b289c17532d0037f180be95b6f3691e492354ec771edbd48; } > "$WORK/staging-sidecar-hash.bin"
{ printf '\177ELF\0\0caphub-box: dev-log build (FORMATS 71.197): a config\0%s\0%s\0' \
    37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4 \
    7606e40948475b72b289c17532d0037f180be95b6f3691e492354ec771edbd48; } > "$WORK/box-main-capdev-hash.bin"
{ printf '\177ELF\0\0caphub-door capdev\0%s\0%s\0' \
    37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4 \
    7606e40948475b72b289c17532d0037f180be95b6f3691e492354ec771edbd48; } > "$WORK/door-capdev-hash.bin"
envcase sidecar-att-and-dev-log-waivers      pass "$WORK/sc-plain.bin" ALLOW_DEV_LOG=1 ALLOW_CAPDEV_ATTESTATION_ROOT=1
envcase att-waiver-no-trust-waiver           fail "$WORK/capdev-sidecar.bin" ALLOW_DEV_LOG=1 ALLOW_CAPDEV_ATTESTATION_ROOT=1
envcase att-waiver-staging-sidecar           fail "$WORK/staging-sidecar-hash.bin" ALLOW_CAPDEV_ATTESTATION_ROOT=1
envcase att-waiver-clean-staging-sidecar     fail "$WORK/clean-binary.bin" ALLOW_CAPDEV_ATTESTATION_ROOT=1
envcase att-waiver-box-main                  fail "$WORK/box-main-capdev-hash.bin" $SIDECAR_WAIVERS ALLOW_CAPDEV_ATTESTATION_ROOT=1
envcase att-waiver-door                      fail "$WORK/door-capdev-hash.bin" $SIDECAR_WAIVERS ALLOW_CAPDEV_ATTESTATION_ROOT=1
envcase att-waiver-root-pem-line-still       fail "$WORK/sc-pem-line.bin" $SIDECAR_WAIVERS ALLOW_CAPDEV_ATTESTATION_ROOT=1
envcase att-waiver-root-der-still            fail "$WORK/sc-der.bin" $SIDECAR_WAIVERS ALLOW_CAPDEV_ATTESTATION_ROOT=1
envcase att-waiver-standin-still             fail "$WORK/sc-standin.bin" $SIDECAR_WAIVERS ALLOW_CAPDEV_ATTESTATION_ROOT=1
envcase att-waiver-dev-log-still             fail "$WORK/sc-plain.bin" ALLOW_CAPDEV_ATTESTATION_ROOT=1
}

echo "binary stand-in check tests: $pass passed, $failed failed"
[ "$failed" = 0 ]
