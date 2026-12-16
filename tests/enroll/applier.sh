#!/bin/sh
# Hermetic: pb-enroll.sh against a stub curl and a stub pb-enroll (no OpenBao, no network, no stack session).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; SUT="$HERE/../../crates/pb-enroll/pb-enroll.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT; mkdir "$T/bin"
cat > "$T/bin/curl" <<'EOF'
#!/bin/sh
echo "$*" >> "$STUB/argv"
m=GET out=/dev/null url=""
while [ $# -gt 0 ]; do case "$1" in
  -X) m="$2"; shift 2 ;; -o) out="$2"; shift 2 ;;
  -w|-H|--proto|--cacert|--cert|--key|--data-binary) shift 2 ;;
  http://*|https://*) url="$1"; shift ;; *) shift ;; esac; done
[ "$m" = POST ] && { cat >> "$STUB/bodies"; echo >> "$STUB/bodies"; }
echo "$m ${url#*/v1/}" >> "$STUB/calls"
n=$(wc -l < "$STUB/calls"); code=200
[ "$m" = LIST ] && [ -f "$STUB/list_code" ] && code="$(cat "$STUB/list_code")"
[ "$(cat "$STUB/fail_at" 2>/dev/null)" = "$n" ] && code=400
echo '{"errors":[]}' > "$out"; printf '%s' "$code"
EOF
cat > "$T/bin/pb-enroll" <<'EOF'
#!/bin/sh
echo "plan" >> "$STUB/calls"; [ -f "$STUB/plan_fail" ] && exit 1; cat "$STUB/plan"
EOF
chmod +x "$T/bin/curl" "$T/bin/pb-enroll"
FAILS=0; ok() { echo "ok   $1"; }; fail() { echo "FAIL $1: $2"; FAILS=$((FAILS + 1)); }
reset() {
  rm -f "$T/calls" "$T/argv" "$T/bodies" "$T/list_code" "$T/fail_at" "$T/plan_fail"; : > "$T/calls"
  printf 'delete pki/cel/roles/a.sign\nput pki/cel/roles/b.sign {"e":"x ? y : z"}\nput auth/ar/role/b {"role_id":"b"}\n' > "$T/plan"
  printf 'tok-SECRET' > "$T/tok"
}
run() {
  STUB="$T" PATH="$T/bin:$PATH" PB_ENROLL_BIN="$T/bin/pb-enroll" PB_BAO_ADDR="${ADDR:-https://bao.test:8200}" \
  PB_BAO_TOKEN_FILE="$T/tok" PB_ENROLL_PKI_MOUNT=pki PB_ENROLL_APPROLE_MOUNT=ar PB_ENROLL_SIGN_POLICY=sp \
  sh "$SUT" --listing /dev/null --trust-root x "$@" > "$T/out" 2>&1
}
writes() { grep -cE '^(DELETE|POST) ' "$T/calls"; }

reset; if run; then
  [ "$(cat "$T/calls" | tr '\n' '|')" = "LIST pki/cel/roles|LIST auth/ar/role|plan|DELETE pki/cel/roles/a.sign|POST pki/cel/roles/b.sign|POST auth/ar/role/b|" ] \
    && grep -q 'applied 3 writes' "$T/out" && ok "happy path: lists, plans, deletes before puts" || fail "happy path" "$(cat "$T/calls")"
else fail "happy path" "$(cat "$T/out")"; fi
grep -qxF '{"e":"x ? y : z"}' "$T/bodies" && ok "a body with spaces reaches curl intact" || fail "body" "$(cat "$T/bodies")"
grep -q 'tok-SECRET' "$T/argv" && fail "token" "token on curl's argv" || ok "token never on a command line"

reset; echo 403 > "$T/list_code"; run && fail "LIST 403" "exit 0" || { grep -q plan "$T/calls" && fail "LIST 403" "planned anyway" || ok "LIST 403: stops before planning"; }
reset; echo 500 > "$T/list_code"; run && fail "LIST 500" "exit 0" || { [ "$(writes)" = 0 ] && ok "LIST 500: no writes" || fail "LIST 500" "$(cat "$T/calls")"; }
reset; : > "$T/plan_fail"; run && fail "plan fails" "exit 0" || { [ "$(writes)" = 0 ] && ok "planner failure: no writes" || fail "plan fails" "$(cat "$T/calls")"; }
reset; echo 5 > "$T/fail_at"; run && fail "mid-run 400" "exit 0" || { [ "$(writes)" = 2 ] && ok "first failed write stops the run" || fail "mid-run 400" "$(cat "$T/calls")"; }
reset; run --dry-run && [ "$(writes)" = 0 ] && grep -q '^put pki/cel/roles/b.sign' "$T/out" && ok "dry run writes nothing" || fail "dry run" "$(cat "$T/calls")"
reset; : > "$T/tok"; run && fail "empty token" "exit 0" || { [ ! -s "$T/calls" ] && ok "empty token file: no request" || fail "empty token" "$(cat "$T/calls")"; }
reset; printf 'frobnicate pki/x\n' > "$T/plan"; run && fail "bad op" "exit 0" || ok "unknown plan op stops the run"
# https only: the old local-stack switch (PB_ENROLL_LOCAL=1) no longer opens plain http.
reset; if (export PB_ENROLL_LOCAL=1; ADDR=http://bao.test:8200 run); then fail "http" "exit 0"
elif [ ! -s "$T/calls" ] && grep -q "plain http:// is refused" "$T/out"; then ok "plain http refused, even with PB_ENROLL_LOCAL=1"
else fail "http" "$(cat "$T/calls" "$T/out")"; fi
reset; run >/dev/null; grep -q -- "--proto =https -" "$T/argv" && ! grep -q -- "https,http" "$T/argv" \
  && ok "curl may only speak https (--proto =https)" || fail "proto" "$(head -1 "$T/argv")"
reset; ADDR=bao.test:8200 run && fail "no scheme" "exit 0" || ok "address without a scheme refused"
echo "failures: $FAILS"; [ "$FAILS" = 0 ]
