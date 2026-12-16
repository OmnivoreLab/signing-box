#!/usr/bin/env bash
# pb-enroll against the shared local stack's OpenBao (FORMATS §71.26). Uses the stack session `caphub-enroll`
# with the enrolment opt-in (`stack.sh session-init caphub-enroll --enroll`: its own PKI root and AppRole mount,
# never pki_int). Logs are signed with the spec suite's TEST keys; no real log, key or OpenBao is touched.
#
#   tests/enroll/run.sh      exit 1 on any FAIL; results in tests/enroll/out/results.txt
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
SESSION=caphub-enroll
STACK="${PB_LOCAL_STACK:-$REPO/local/stack.sh}"
# Same pinned tools image family as the repo's CI (curl, openssl). Runs the built binaries; never builds.
TOOLS_IMAGE="${PB_ENROLL_TEST_IMAGE:-pb-rust-tools:1.94.1}"
HOST_ROOT="${PB_HOST_ROOT:-}"
NET="${PB_TEST_NETWORK:-pb-testnet}"   # the local stack's Docker network, also its DNS suffix
WORK_ROOT="${PB_WORK_ROOT:-/work}" # the workspace folder in here; PB_HOST_ROOT is the same folder on the host
# The OpenBao listener's CA (TLS only; the CA the local stack publishes). Required: nothing here talks plain http.
BAO_CA="${PB_LOCAL_BAO_CA:-}"
[ -s "$BAO_CA" ] || { echo "set PB_LOCAL_BAO_CA to the OpenBao listener CA file the local stack publishes" >&2; exit 2; }
[ -n "$HOST_ROOT" ] || { echo "set PB_HOST_ROOT to the host path of PB_WORK_ROOT" >&2; exit 2; }
to_host() { case "$1" in "$WORK_ROOT"/*) echo "$HOST_ROOT${1#"$WORK_ROOT"}" ;; *) echo "$1" ;; esac; }
KEY="$(echo "${REPO#"$WORK_ROOT"/}" | tr '/' '_')"
export PB_TARGET_DIR="${PB_TARGET_DIR:-$WORK_ROOT/pb-target/signing-box/$KEY}"
OUT="$HERE/out"; mkdir -p "$OUT"; rm -f "$OUT"/*.txt
RUN="$WORK_ROOT/pb-target/enroll/$KEY"; mkdir -p "$RUN"; chmod 700 "$RUN"

"$STACK" status >/dev/null 2>&1 || { echo "FAIL: the local stack is not up; sessions never run up" >&2; exit 1; }
"$STACK" session-init "$SESSION" --enroll >"$OUT/session-init.txt" 2>&1 || { tail -5 "$OUT/session-init.txt" >&2; exit 1; }

# The enrol mount's CA, read without a token: sha256 fingerprint of issuer/<ref>/pem, or ca/pem (= the default issuer).
fp() {
  docker run --rm --label pb.session="$SESSION" --network "$NET" -v "$(to_host "$BAO_CA"):/bao-ca.pem:ro" \
    --entrypoint sh "$TOOLS_IMAGE" -c \
    'curl -fsS --proto =https --cacert /bao-ca.pem "https://openbao.$2:8200/v1/$1" | openssl x509 -noout -fingerprint -sha256' _ "pki-enroll-$SESSION/$1" "$NET" || true
}
root1="$(fp issuer/root/pem)"; int1="$(fp issuer/int/pem)"
"$STACK" session-init "$SESSION" --enroll >"$OUT/session-init2.txt" 2>&1 \
  || { tail -5 "$OUT/session-init2.txt" >&2; echo "FAIL: second session-init" >&2; exit 1; }
root2="$(fp issuer/root/pem)"; int2="$(fp issuer/int/pem)"; def2="$(fp ca/pem)"
[ -n "$root1" ] && [ -n "$int1" ] && [ "$root1" = "$root2" ] && [ "$int1" = "$int2" ] && [ "$def2" = "$int2" ] \
  || { echo "FAIL: session-init not idempotent: root '$root1' -> '$root2', int '$int1' -> '$int2', default '$def2'" >&2; exit 1; }
echo "ok   a second session-init keeps root and int; int stays the default issuer"

# Opt-in (uses the stack's root token, so off by default; only ever on caphub-enroll): recovery from a half-finished
# run and migration of a root-only session, the two shapes stack.sh must repair. It replaces caphub-enroll's `int`
# on every run, so nothing may pin that session's intermediate.
if [ "${PB_ENROLL_TEST_MIGRATION:-0}" = 1 ]; then
  [ "$SESSION" = caphub-enroll ] || { echo "FAIL: migration test only on caphub-enroll" >&2; exit 1; }
  ROOT_ENV="${PB_LOCAL_STATE:-$WORK_ROOT/pb-target/local-stack}/.bao-root.env"
  bao() { docker exec -i --env-file "$ROOT_ENV" caphub-local-stack-openbao-1 bao "$@"; }
  M="pki-enroll-$SESSION"
  bao write "$M/config/issuers" default=root >/dev/null; bao delete "$M/issuer/int" >/dev/null
  "$STACK" session-init "$SESSION" --enroll >"$OUT/session-init-half.txt" 2>&1 \
    || { tail -5 "$OUT/session-init-half.txt" >&2; echo "FAIL: session-init does not recover from a leftover key int" >&2; exit 1; }
  int3="$(fp issuer/int/pem)"
  [ -n "$int3" ] && [ "$(fp ca/pem)" = "$int3" ] && [ "$(fp issuer/root/pem)" = "$root2" ] \
    || { echo "FAIL: half-finished recovery: int '$int3' default '$(fp ca/pem)'" >&2; exit 1; }
  echo "ok   recovers from a half-finished run (key int left behind): root kept, int is the default"
  bao write "$M/config/issuers" default=root >/dev/null; bao delete "$M/issuer/int" >/dev/null; bao delete "$M/key/int" >/dev/null
  [ "$(fp ca/pem)" = "$root2" ] || { echo "FAIL: migration setup: the default is not the root" >&2; exit 1; }
  "$STACK" session-init "$SESSION" --enroll >"$OUT/session-init-mig.txt" 2>&1 \
    || { tail -5 "$OUT/session-init-mig.txt" >&2; echo "FAIL: session-init on a root-only mount" >&2; exit 1; }
  int4="$(fp issuer/int/pem)"
  [ -n "$int4" ] && [ "$int4" != "$int3" ] && [ "$(fp ca/pem)" = "$int4" ] && [ "$(fp issuer/root/pem)" = "$root2" ] \
    || { echo "FAIL: root-only migration: root '$(fp issuer/root/pem)' (was '$root2'), int '$int4', default '$(fp ca/pem)'" >&2; exit 1; }
  echo "ok   root-only session migrated: root fingerprint kept, new int is the default"
fi

echo "== build pb-enroll and the test-log example"
PB_SESSION="$SESSION" "$REPO/scripts/cargo.sh" build --locked -p pb-enroll --bin pb-enroll --example testlog >"$OUT/build.txt" 2>&1 \
  || { grep -E '^error' -A5 "$OUT/build.txt" | head -40; exit 1; }

# The session's values, unquoted, for --env-file (secrets stay in this 0600 file, never on a command line).
( umask 077; "$STACK" env "$SESSION" | sed -n "s/^export //p" | sed "s/='\(.*\)'\$/=\1/" \
    | grep -E '^(BAO_ENROLL_TOKEN|BAO_TOKEN|PB_SESSION|PB_ENROLL_[A-Z_]+)=' > "$RUN/env" )
grep -q '^BAO_ENROLL_TOKEN=pbe-' "$RUN/env" || { echo "FAIL: no enrol token for $SESSION" >&2; exit 1; }

echo "== applier and renewer, hermetic (stub curl)"
docker run --rm --label pb.session="$SESSION" --network none \
  -v "$(to_host "$REPO/tests/enroll"):/src/tests/enroll:ro" -v "$(to_host "$REPO/crates/pb-enroll/pb-enroll.sh"):/src/crates/pb-enroll/pb-enroll.sh:ro" \
  --entrypoint sh "$TOOLS_IMAGE" /src/tests/enroll/applier.sh > "$OUT/applier.txt" 2>&1 \
  || { cat "$OUT/applier.txt"; echo "FAIL: tests/enroll/applier.sh" >&2; exit 1; }
tail -1 "$OUT/applier.txt"
docker run --rm --label pb.session="$SESSION" --network none \
  -v "$(to_host "$REPO/tests/enroll"):/src/tests/enroll:ro" -v "$(to_host "$REPO/crates/pb-enroll/pb-enroll-renew.sh"):/src/crates/pb-enroll/pb-enroll-renew.sh:ro" \
  --entrypoint sh "$TOOLS_IMAGE" /src/tests/enroll/renew-chain.sh > "$OUT/renew-chain.txt" 2>&1 \
  || { cat "$OUT/renew-chain.txt"; echo "FAIL: tests/enroll/renew-chain.sh" >&2; exit 1; }
tail -1 "$OUT/renew-chain.txt"
docker run --rm --label pb.session="$SESSION" --network none \
  -v "$(to_host "$REPO/tests/enroll"):/src/tests/enroll:ro" -v "$(to_host "$REPO/crates/pb-enroll"):/src/crates/pb-enroll:ro" \
  --entrypoint sh "$TOOLS_IMAGE" /src/tests/enroll/tls.sh > "$OUT/tls.txt" 2>&1 \
  || { cat "$OUT/tls.txt"; echo "FAIL: tests/enroll/tls.sh" >&2; exit 1; }
tail -1 "$OUT/tls.txt"

echo "== run on $NET"
set +e
docker run --rm --label pb.session="$SESSION" --network "$NET" -e PB_TEST_NETWORK="$NET" --env-file "$RUN/env" \
  -e PB_OTHER_SESSION=caphub-e2e \
  -v "$(to_host "$PB_TARGET_DIR/debug"):/bin-pb:ro" -v "$(to_host "$HERE"):/t:ro" \
  -v "$(to_host "$BAO_CA"):/bao-ca.pem:ro" \
  -v "$(to_host "$REPO/crates/pb-enroll/pb-enroll.sh"):/pb-enroll.sh:ro" \
  -v "$(to_host "$REPO/crates/pb-enroll/pb-enroll-renew.sh"):/pb-enroll-renew.sh:ro" \
  --entrypoint sh "$TOOLS_IMAGE" /t/inner.sh > "$OUT/results.txt" 2>&1
rc=$?
set -e
cat "$OUT/results.txt"
grep -q '^FAIL' "$OUT/results.txt" && rc=1
[ "$rc" = 0 ] && echo "== all ok" || echo "== FAILED (rc $rc)"
exit "$rc"
