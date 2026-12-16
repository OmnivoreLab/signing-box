#!/bin/sh
# Hermetic: pb-enroll-renew.sh against a stub curl serving the production shape (root -> pki_int -> leaf): the
# ca_chain parsing, the installed file layout, the refusals, failures and the loop. No network: the stub stands in
# for OpenBao. Run by tests/enroll/run.sh in the tools image; the live suite (inner.sh) covers the real issuer.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; SUT="$HERE/../../crates/pb-enroll/pb-enroll-renew.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT; mkdir -p "$T/bin" "$T/srv" "$T/tmp"; chmod 700 "$T/srv"
FAILS=0
ok() { echo "ok   $1"; }
fail() { echo "FAIL $1: $2"; FAILS=$((FAILS + 1)); }
q() { openssl "$@" >/dev/null 2>&1; }

# CA: root -> pki_int (both P-256).
q req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/root.key" -out "$T/root.pem" -days 30 \
  -subj /CN=pb-root -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
q req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/int.key" -out "$T/int.csr" -subj /CN=pki_int
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$T/int.ext"
q x509 -req -in "$T/int.csr" -CA "$T/root.pem" -CAkey "$T/root.key" -CAcreateserial -days 30 -extfile "$T/int.ext" -out "$T/int.pem"

sh "$SUT" keygen "$T/srv" > "$T/spki" 2>/dev/null || fail keygen "failed"
# leaf <name> <san> <end, minutes from now> [key]: a certificate for tls.key (or another key) issued by pki_int,
# with an exact lifetime (openssl ca: OpenSSL 3.0's x509 -req has no minute-level dates). START (a date -d
# string, default "-30 sec") moves notBefore; a negative end makes an expired certificate.
leaf() {
  k="${4:-$T/srv/tls.key}"
  q req -new -key "$k" -subj "/CN=$1" -out "$T/l.csr"
  rm -rf "$T/ca"; mkdir -p "$T/ca"; : > "$T/ca/index.txt"; echo 1000 > "$T/ca/serial"
  cat > "$T/ca/cnf" <<CNF
[ca]
default_ca = c
[c]
database = $T/ca/index.txt
serial = $T/ca/serial
new_certs_dir = $T/ca
default_md = sha256
policy = p
unique_subject = no
copy_extensions = none
x509_extensions = e
[p]
commonName = supplied
[e]
subjectAltName = $2
extendedKeyUsage = serverAuth,clientAuth
CNF
  # One clock read: the span is exact (two date calls can straddle a second and add 1 s). The default start is
  # 30 s back, as the issuer backdates, so the span is exactly <minutes>; an explicit START keeps end = now + min.
  now="$(date -u +%s)"; s=$((now + $(date -u -d "1970-01-01 00:00:00 UTC ${START:--30 sec}" +%s)))
  case "${START:--30 sec}" in "-30 sec") e=$((now - 30 + $3 * 60)) ;; *) e=$((now + $3 * 60)) ;; esac
  q ca -batch -config "$T/ca/cnf" -cert "$T/int.pem" -keyfile "$T/int.key" -in "$T/l.csr" -out "$T/leaf.pem" \
    -startdate "$(date -u -d "@$s" +%Y%m%d%H%M%SZ)" -enddate "$(date -u -d "@$e" +%Y%m%d%H%M%SZ)" -notext
}
js() { awk '{printf "%s\\n", $0}' "$1"; }
# reply: what the stub's sign call returns (OpenBao's shape: ca_chain = issuing CA, then root).
reply() { printf '{"data":{"certificate":"%s","issuing_ca":"%s","ca_chain":["%s","%s"]}}' \
  "$(js "$T/leaf.pem")" "$(js "$T/int.pem")" "$(js "$T/int.pem")" "$(js "$T/root.pem")" > "$T/sign.json"; }

# Stub curl: records argv and calls (login, sign, revoke, other); per-call codes from $STUB/login_codes and
# sign_codes (line n = the nth call; default 200; 000 = transport failure, exit 7). sign and revoke-self need
# the login's token and only get it from a -H @file header, as OpenBao would; revoke-self logs what it got.
cat > "$T/bin/curl" <<'EOF'
#!/bin/sh
echo "$*" >> "$STUB/argv"
out=/dev/null url="" wf="" hdr=""
while [ $# -gt 0 ]; do case "$1" in
  -o) out="$2"; shift 2 ;; -w) wf=1; shift 2 ;; -H) case "$2" in @*) hdr="$(cat "${2#@}")" ;; esac; shift 2 ;;
  -X|--proto|--cacert|--cert|--key|--data-binary|--connect-timeout|--max-time) shift 2 ;;
  http*) url="$1"; shift ;; *) shift ;; esac; done
case "$url" in */login) k=login ;; */cel/sign/*) k=sign ;; */auth/token/revoke-self) k=revoke ;; *) k=other ;; esac
echo "$k" >> "$STUB/calls"; n="$(grep -c "^$k\$" "$STUB/calls")"
code="$(sed -n "${n}p" "$STUB/${k}_codes" 2>/dev/null)"; code="${code:-200}"
[ "$code" = 000 ] && { [ -z "$wf" ] || printf 000; exit 7; }
case "$k" in sign|revoke) [ "$hdr" = "X-Vault-Token: s.stub-SECRET" ] || code=403 ;; esac
[ "$k" = revoke ] && echo "$code" >> "$STUB/revoked"
if [ "$code" != 200 ]; then printf '{"errors":["stub %s"]}' "$code" > "$out"
elif [ "$k" = login ]; then
  if [ -f "$STUB/login.json" ]; then cp "$STUB/login.json" "$out"; else printf '{"auth":{"client_token":"s.stub-SECRET"}}' > "$out"; fi
elif [ "$k" = sign ]; then cp "$STUB/sign.json" "$out"; fi
[ -z "$wf" ] || printf %s "$code"
EOF
chmod +x "$T/bin/curl"
# runx <SUT args...> [-- env assignments...]: fresh call log; TMPDIR = $T/tmp, so leftovers can be checked.
runx() {
  a=""; while [ $# -gt 0 ] && [ "$1" != -- ]; do a="$a $1"; shift; done; [ $# -gt 0 ] && shift
  rm -f "$T/calls" "$T/argv" "$T/revoked"; : > "$T/calls"
  # shellcheck disable=SC2086
  env PATH="$T/bin:$PATH" STUB="$T" TMPDIR="$T/tmp" PB_SERVER_ID=ledger PB_BAO_ADDR=https://bao.test:8200 PB_ENROLL_DNS_SUFFIX=pb.example \
    PB_BAO_CACERT="$T/root.pem" PB_SERVER_CA="$T/root.pem" "$@" sh "$SUT" $a > "$T/out" 2>&1
}
run() { runx once "$T/srv" --force -- "$@"; }

leaf ledger DNS:ledger.pb.example 60; reply
run && grep -q '^renewed' "$T/out" && ok "root -> pki_int -> leaf: installed" || fail "install" "$(cat "$T/out")"
n="$(grep -c 'BEGIN CERTIFICATE' "$T/srv/tls.crt")"
s2="$(awk '/BEGIN/{n++} n==2' "$T/srv/tls.crt" | openssl x509 -noout -subject -nameopt RFC2253 2>/dev/null)"
[ "$n" = 2 ] && [ "$s2" = "subject=CN=pki_int" ] && ok "tls.crt = leaf, then pki_int; root left out" || fail "layout" "$n certs, second: $s2"
openssl verify -CAfile "$T/root.pem" -untrusted "$T/srv/tls.crt" "$T/srv/tls.crt" >/dev/null 2>&1 && ok "installed file verifies to the root" || fail "verify" "no"
grep -q 'SECRET' "$T/argv" && fail "token" "token on curl's argv" || ok "token never on a command line"
grep -q -- "--proto =https -" "$T/argv" && ! grep -q -- "https,http" "$T/argv" && ok "curl may only speak https (--proto =https)" \
  || fail "proto" "$(grep -m1 -- --proto "$T/argv")"
[ "$(cat "$T/revoked" 2>/dev/null)" = 200 ] && ok "token revoked (with the token) after the sign call" || fail "revoke" "$(cat "$T/calls" | tr '\n' ' ')"
[ ! -e "$T/srv/tls.crt.tmp" ] && [ -z "$(ls -A "$T/tmp")" ] && ok "first install (no tls.crt yet): no temp dirs left" || fail "leftovers" "$(ls -A "$T/tmp")"; rm -rf "$T/tmp/"*
cp "$T/srv/tls.crt" "$T/good.crt"
run PB_SERVER_CA="$T/int.pem" && ok "pinning pki_int itself also verifies" || fail "pin int" "$(cat "$T/out")"

refused() {  # <name> <why text>
  if ! run "$@" 2>/dev/null && grep -q "not installed: $why" "$T/out" && cmp -s "$T/srv/tls.crt" "$T/good.crt"; then ok "$name"
  else fail "$name" "$(cat "$T/out")"; fi
}
cp "$T/good.crt" "$T/srv/tls.crt"
leaf ledger "DNS:ledger.pb.example,DNS:evil.pb.example" 60; reply; name="extra SAN refused, old kept"; why="SAN is not exactly"; refused
leaf ledger DNS:ledger.pb.example 120; reply; name="2 h certificate refused"; why="lifetime"; refused
leaf ledger DNS:ledger.pb.example 60; reply
sp=$(( $(date -d "$(openssl x509 -in "$T/leaf.pem" -noout -enddate | cut -d= -f2)" +%s) - $(date -d "$(openssl x509 -in "$T/leaf.pem" -noout -startdate | cut -d= -f2)" +%s) ))
[ "$sp" = 3600 ] && ok "(control: fixture span is exactly 3600 s)" || fail "fixture span" "$sp s"
name="span 1 s over PB_MAX_TTL_SECS refused (no slack)"; why="lifetime 3600 s over 3599 s"; refused PB_MAX_TTL_SECS=3599
run PB_MAX_TTL_SECS=3600 && grep -q '^renewed' "$T/out" && ok "span exactly PB_MAX_TTL_SECS accepted" || fail "span == max" "$(cat "$T/out")"
cp "$T/good.crt" "$T/srv/tls.crt"
leaf watcher DNS:watcher.pb.example 60; reply; name="another CN refused"; why="CN is not ledger"; refused
q genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/other.key"
leaf ledger DNS:ledger.pb.example 60 "$T/other.key"; reply; name="certificate for another key refused"; why="key is not tls.key"; refused
q req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/r2.key" -out "$T/r2.pem" -days 1 -subj /CN=other-root
leaf ledger DNS:ledger.pb.example 60; reply; name="chain to an unpinned root refused"; why="does not chain"
if ! run PB_SERVER_CA="$T/r2.pem" && grep -q "not installed: $why" "$T/out" && cmp -s "$T/srv/tls.crt" "$T/good.crt"; then ok "$name"; else fail "$name" "$(cat "$T/out")"; fi
# The pin is the only trust: a root in the system store (SSL_CERT_DIR) must not count.
mkdir -p "$T/sys"; cp "$T/r2.pem" "$T/sys/"; openssl rehash "$T/sys" >/dev/null 2>&1
q req -new -key "$T/srv/tls.key" -subj /CN=ledger -out "$T/o.csr"
printf 'subjectAltName=DNS:ledger.pb.example\n' > "$T/o.ext"
q x509 -req -in "$T/o.csr" -CA "$T/r2.pem" -CAkey "$T/r2.key" -CAcreateserial -days 1 -extfile "$T/o.ext" -out "$T/leaf.pem"
printf '{"data":{"certificate":"%s","ca_chain":[]}}' "$(js "$T/leaf.pem")" > "$T/sign.json"
SSL_CERT_DIR="$T/sys" openssl verify "$T/leaf.pem" >/dev/null 2>&1 && ok "(control: the system store would trust it)" || fail "control" "system store setup did not work"
if ! run SSL_CERT_DIR="$T/sys" PB_MAX_TTL_SECS=90000 && grep -q "not installed: does not chain" "$T/out" && cmp -s "$T/srv/tls.crt" "$T/good.crt"; then
  ok "a root in the system store is not trusted"; else fail "system store" "$(cat "$T/out")"; fi
if ! run PB_BAO_CACERT= && grep -q "PB_BAO_CACERT is required" "$T/out"; then ok "https without PB_BAO_CACERT refused"; else fail "cacert" "$(cat "$T/out")"; fi
: > "$T/calls"
if ! run PB_BAO_ADDR=http://bao.test:8200 PB_ENROLL_LOCAL=1 && grep -q "plain http:// is refused" "$T/out" && [ ! -s "$T/calls" ]; then
  ok "plain http refused, even with PB_ENROLL_LOCAL=1"; else fail "http" "$(cat "$T/calls" "$T/out")"; fi
START="-90 min" leaf ledger DNS:ledger.pb.example -30; reply; name="expired certificate from OpenBao refused"; why="expired"; refused

# --- threshold: only renew when needed (no --force) ---
# installed <end minutes> [start]: put a leaf + pki_int as tls.crt; the stub then serves a fresh 60 min one.
installed() { START="${2:--30 sec}" leaf ledger DNS:ledger.pb.example "$1"; cat "$T/leaf.pem" "$T/int.pem" > "$T/srv/tls.crt"
  cp "$T/srv/tls.crt" "$T/old.crt"; leaf ledger DNS:ledger.pb.example 60; reply; }
renewed_new() { grep -q '^renewed' "$T/out" && ! cmp -s "$T/srv/tls.crt" "$T/old.crt" && [ "$(grep -c '^sign$' "$T/calls")" = 1 ]; }
installed 60; runx once "$T/srv" && grep -q '^fresh: ' "$T/out" && [ ! -s "$T/calls" ] && cmp -s "$T/srv/tls.crt" "$T/old.crt" \
  && ok "60 min left: fresh, no request" || fail "fresh" "$(cat "$T/out") calls: $(cat "$T/calls")"
installed 60; runx once "$T/srv" -- PB_RENEW_BEFORE_SECS=3700 && renewed_new && ok "PB_RENEW_BEFORE_SECS above what is left: renews" || fail "threshold env" "$(cat "$T/out")"
installed 30; runx once "$T/srv" && renewed_new && ok "30 min left (< 40): renews without --force" || fail "near expiry" "$(cat "$T/out")"
installed -30 "-90 min"; runx once "$T/srv" && renewed_new && ok "expired tls.crt: renewed" || fail "expired installed" "$(cat "$T/out")"
installed 60; rm -f "$T/srv/tls.crt"; rm -rf "$T/tmp/"*; runx once "$T/srv" && grep -q '^renewed' "$T/out" && [ -z "$(ls -A "$T/tmp")" ] \
  && ok "missing tls.crt: issued, no temp dirs left" || fail "missing crt" "$(cat "$T/out"); tmp: $(ls -A "$T/tmp")"
installed 60; printf 'garbage\n' > "$T/srv/tls.crt"; cp "$T/srv/tls.crt" "$T/old.crt"
runx once "$T/srv" && renewed_new && ok "unparseable tls.crt: replaced" || fail "garbage crt" "$(cat "$T/out")"

# --- failures before install: exit 1, ALARM, old file kept, nothing left behind ---
kept() {  # <name> <stderr pattern>: last run failed with the pattern; tls.crt unchanged; no temp files
  if [ "$rc" != 0 ] && grep -q "^pb-enroll-renew: ALARM: $2" "$T/out" && cmp -s "$T/srv/tls.crt" "$T/good.crt" \
    && [ -z "$(ls -A "$T/tmp")" ] && [ ! -e "$T/srv/tls.crt.tmp" ]; then ok "$1"; else fail "$1" "rc=$rc $(cat "$T/out"); tmp: $(ls -A "$T/tmp")"; rm -rf "$T/tmp/"*; fi
}
cp "$T/good.crt" "$T/srv/tls.crt"; leaf ledger DNS:ledger.pb.example 60; reply; rm -rf "$T/tmp/"*
echo 403 > "$T/login_codes"; run; rc=$?; kept "login 403: old kept" "login HTTP 403"
[ "$(cat "$T/calls")" = login ] && ok "login 403: no further request" || fail "login 403 calls" "$(cat "$T/calls" | tr '\n' ' ')"
echo 000 > "$T/login_codes"; run; rc=$?; kept "OpenBao unreachable: old kept" "login HTTP 000"
rm -f "$T/login_codes"; printf '{"auth":null}' > "$T/login.json"; run; rc=$?; kept "login without a token: old kept" "login gave no token"
rm -f "$T/login.json"; echo 500 > "$T/sign_codes"; run; rc=$?; kept "sign 500: old kept" "sign HTTP 500"
[ "$(cat "$T/revoked" 2>/dev/null)" = 200 ] && ok "sign 500: token still revoked" || fail "revoke on fail" "$(cat "$T/calls" | tr '\n' ' ')"
rm -f "$T/sign_codes"; printf '{"errors":["unexpected"]' > "$T/sign.json"; run; rc=$?; kept "malformed sign JSON: old kept" "OpenBao returned no parsable certificate"
printf '{"data":{"certificate":"%s","ca_chain":[]}}' "$(js "$T/leaf.pem")" > "$T/sign.json"
run; rc=$?; kept "empty ca_chain, root pinned: refused, old kept" "OpenBao's certificate refused.*does not chain"
run PB_SERVER_CA="$T/int.pem" && [ "$(grep -c 'BEGIN CERTIFICATE' "$T/srv/tls.crt")" = 1 ] && ok "empty ca_chain, pki_int pinned: leaf alone installed" || fail "empty chain int" "$(cat "$T/out")"
cp "$T/good.crt" "$T/srv/tls.crt"; reply

# --- a failed write is an ALARM, not "renewed", and leaves no token behind ---
cat > "$T/bin/mv" <<'EOF'
#!/bin/sh
for a; do :; done; case "$a" in */tls.crt) echo "mv: stub: No space left on device" >&2; exit 1 ;; esac; exec /bin/mv "$@"
EOF
chmod +x "$T/bin/mv"
run; rc=$?; kept "install fails (once): ALARM, old kept, nothing left" "writing .* failed; old file kept"
rm -f "$T/bin/mv"

# --- loop: backoff, reset, ALARM while the installed certificate is short ---
# Stub sleep records its argument and ends the loop (SIGTERM to its parent) after $STOP rounds.
cat > "$T/bin/sleep" <<'EOF'
#!/bin/sh
echo "$1" >> "$STUB/sleeps"; [ "$(wc -l < "$STUB/sleeps")" -ge "$STOP" ] && kill -TERM "$PPID"; exit 0
EOF
chmod +x "$T/bin/sleep"
loop() {  # <rounds> [env...]: prints the sleeps; a 30 s guard kills a loop that does not stop
  s="$1"; shift; rm -f "$T/sleeps"; runx loop "$T/srv" -- STOP="$s" "$@" & p=$!
  ( /bin/sleep 30; kill -9 "$p" ) >/dev/null 2>&1 & g=$!; wait "$p"; kill "$g" 2>/dev/null; tr '\n' ' ' < "$T/sleeps" 2>/dev/null
}
rm -f "$T/srv/tls.crt"; printf '500\n500\n500\n500\n500\n500\n' > "$T/sign_codes"
[ "$(loop 6)" = "30 60 120 240 300 300 " ] && ok "loop: failures back off 30, 60, 120, 240, 300, 300" || fail "backoff" "$(tr '\n' ' ' < "$T/sleeps")"
[ "$(grep -c 'ALARM: installed certificate has -1s left' "$T/out")" = 6 ] && ok "loop: ALARM every round while no valid certificate" || fail "loop alarm" "$(cat "$T/out")"
printf '500\n500\n200\n' > "$T/sign_codes"; rm -f "$T/srv/tls.crt"
[ "$(loop 5)" = "30 60 60 60 60 " ] && [ "$(grep -c '^sign$' "$T/calls")" = 3 ] && [ "$(grep -c '^fresh:' "$T/out")" = 2 ] \
  && ok "loop: success resets the backoff; fresh rounds make no request" || fail "reset" "$(tr '\n' ' ' < "$T/sleeps") $(cat "$T/out")"
sed -n '/^renewed/,$p' "$T/out" | grep -q 'ALARM' && fail "quiet" "ALARM while fresh: $(cat "$T/out")" || ok "loop: no ALARM once fresh"
rm -f "$T/sign_codes"; installed 5 "-55 min"; echo 500 > "$T/sign_codes"
[ "$(loop 1)" = "30 " ] && grep -Eq 'ALARM: installed certificate has [0-9]+s left' "$T/out" && cmp -s "$T/srv/tls.crt" "$T/old.crt" \
  && ok "loop: valid but < 10 min left and renewal failing: ALARM, old kept" || fail "short alarm" "$(cat "$T/out")"
rm -f "$T/sign_codes"
cat > "$T/bin/mv" <<'EOF'
#!/bin/sh
for a; do :; done; case "$a" in */tls.crt) exit 1 ;; esac; exec /bin/mv "$@"
EOF
chmod +x "$T/bin/mv"; rm -f "$T/srv/tls.crt"
[ "$(loop 2)" = "30 60 " ] && ! grep -q '^renewed' "$T/out" && ok "loop: failed install is a failure (backs off, no 'renewed')" || fail "loop install fail" "$(tr '\n' ' ' < "$T/sleeps"): $(cat "$T/out")"
rm -f "$T/bin/mv" "$T/srv/tls.crt.tmp"; rm -rf "$T/tmp/"*

# --- keygen edge cases ---
runx keygen "$T/nope"; rc=$?; [ "$rc" = 1 ] && grep -q 'ALARM: .*is not a directory' "$T/out" && [ ! -e "$T/nope" ] && ok "keygen into a missing dir: refused" || fail "keygen nodir" "rc=$rc $(cat "$T/out")"
mkdir "$T/k2"; runx keygen "$T/k2"; [ "$(stat -c %a "$T/k2/tls.key")" = 600 ] && head -1 "$T/k2/tls.key" | grep -qx -- '-----BEGIN PRIVATE KEY-----' \
  && [ "$(ls -A "$T/k2")" = tls.key ] && [ "$(cat "$T/out")" = "$(openssl pkey -in "$T/k2/tls.key" -pubout -outform DER | base64 -w0 | tr '+/' '-_' | tr -d '=')" ] \
  && ok "keygen: only a 0600 PKCS#8 tls.key, prints its SPKI" || fail "keygen" "$(ls -A "$T/k2") $(cat "$T/out")"
runx once "$T/srv" --frce; rc=$?; [ "$rc" = 2 ] && ok "misspelled --force: usage, nothing done" || fail "bad flag" "rc=$rc $(cat "$T/out")"
mkdir "$T/k3"; runx keygen "$T/k3"; [ "$(tail -c1 "$T/out" | od -An -c | tr -d ' ')" = '\n' ] && [ "$(wc -l < "$T/out")" = 1 ] \
  && ok "keygen ends the SPKI with a newline (one line)" || fail "keygen newline" "$(od -c "$T/out" | tail -2)"
echo "failures: $FAILS"
[ "$FAILS" = 0 ]
