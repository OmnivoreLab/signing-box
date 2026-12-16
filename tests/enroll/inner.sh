#!/bin/sh
# Runs inside a container on the test network (tests/enroll/run.sh). Prints "ok <name>" or "FAIL <name>: why".
set -u
# OpenBao over TLS only (no plain http anywhere): the listener ops publishes there, verified with the CA ops
# publishes (mounted by run.sh at /bao-ca.pem).
NET="${PB_TEST_NETWORK:-pb-testnet}"; B="https://openbao.$NET:8200"; A="$B/v1"; CA=/bao-ca.pem
[ -s "$CA" ] || { echo "FAIL setup: $CA (the OpenBao listener CA) is missing"; exit 1; }
P="$PB_ENROLL_PKI_MOUNT"; R="$PB_ENROLL_APPROLE_MOUNT"; S="$PB_ENROLL_SIGN_POLICY"; O="$PB_OTHER_SESSION"
W=/tmp/w; mkdir -p "$W"; umask 077
printf '%s' "$BAO_ENROLL_TOKEN" > "$W/etok"
printf 'X-Vault-Token: %s\n' "$BAO_ENROLL_TOKEN" > "$W/ehdr"
MYIP="$(hostname -i | awk '{print $1}')"
FAILS=0
ok() { echo "ok   $1"; }
fail() { echo "FAIL $1: $2"; FAILS=$((FAILS + 1)); }
# req <method> <path> [token-header-file] [json] -> sets CODE, body in $W/out
req() {
  m="$1" p="$2" h="${3:-}" d="${4:-}"
  set -- -s --proto =https --cacert "$CA" -o "$W/out" -w '%{http_code}' -X "$m"
  [ -n "$h" ] && set -- "$@" -H "@$h"
  [ -n "$d" ] && set -- "$@" -H 'Content-Type: application/json' --data-binary "$d"
  CODE="$(curl "$@" "$A/$p")"
}
refused() {  # <name> <reason text> ; a CEL refusal with this reason (not a runtime error)
  if echo "$CODE" | grep -Eq '^(400|500)$' && grep -qF "pb-enroll watcher: $2" "$W/out"; then ok "$1"; else fail "$1" "HTTP $CODE $(head -c 160 "$W/out")"; fi
}
expect() {  # <name> <want codes regex> ; uses CODE
  if echo "$CODE" | grep -Eq "^($2)\$"; then ok "$1"; else fail "$1" "HTTP $CODE $(head -c 160 "$W/out")"; fi
}
csr() {  # <name> -> $W/<name>.key, .csr, .spki (base64url DER SPKI)
  openssl ecparam -name prime256v1 -genkey -noout -out "$W/$1.key" 2>/dev/null
  openssl req -new -key "$W/$1.key" -subj "/CN=ignored-$1" -out "$W/$1.csr" 2>/dev/null
  openssl pkey -in "$W/$1.key" -pubout -outform DER 2>/dev/null | base64 -w0 | tr '+/' '-_' | tr -d '=' > "$W/$1.spki"
}
csr_json() { awk '{printf "%s\\n", $0}' "$W/$1.csr"; }
apply() {  # <listing file> [--dry-run]
  root="$(sed -n 's/.*"trust_root":"\([0-9a-f]*\)".*/\1/p' "$1")"
  PB_ENROLL_BIN=/bin-pb/pb-enroll PB_BAO_ADDR="$B" PB_BAO_CACERT="$CA" PB_ENROLL_DNS_SUFFIX=pb.example PB_BAO_TOKEN_FILE="$W/etok" \
    sh /pb-enroll.sh --listing "$1" --trust-root "$root" ${2:-} > "$W/apply.txt" 2>&1
}
login() {  # <role_id> -> token header file $W/<role_id>.hdr; sets CODE
  req POST "auth/$R/login" "" "{\"role_id\":\"$1\"}"
  t="$(sed -n 's/.*"client_token":"\([^"]*\)".*/\1/p' "$W/out")"
  printf 'X-Vault-Token: %s\n' "$t" > "$W/$1.hdr"
}
sign() {  # <role> <csr name> <header file> [extra json fields]
  req POST "$P/cel/sign/$1" "$3" "{\"csr\":\"$(csr_json "$2")\"${4:-}}"
}

# --- 1. what the enrol token can NOT do (condition 3) ---
req PUT sys/policies/acl/pb-enroll-probe "$W/ehdr" '{"policy":"path \"*\" {capabilities=[\"sudo\"]}"}'; expect "enrol token refused on sys/policy" 403
req POST sys/mounts/pb-enroll-probe "$W/ehdr" '{"type":"kv"}'; expect "enrol token refused on sys/mounts" 403
req POST "pki_int/roles/$O-server" "$W/ehdr" '{"allowed_domains":"evil"}'; expect "enrol token refused on another session's pki_int role" 403
req GET "pki_int/roles/$O-server" "$W/ehdr"; expect "enrol token cannot read another session's role" 403
req POST "pki_int/cel/roles/x.sign" "$W/ehdr" '{"cel_program":{"variables":[],"expression":"false"}}'; expect "enrol token refused on pki_int CEL roles" 403
req POST "pki-enroll-$O/cel/roles/x.sign" "$W/ehdr" '{"cel_program":{"variables":[],"expression":"false"}}'; expect "enrol token refused on another session's enrol mount" 403
req POST "auth/approle-$O/role/x" "$W/ehdr" "{\"token_policies\":\"$S\",\"bind_secret_id\":\"false\",\"token_no_default_policy\":\"true\",\"token_bound_cidrs\":[\"$MYIP/32\"]}"; expect "enrol token refused on another session's AppRole mount" 403
base='"bind_secret_id":"false","token_no_default_policy":"true","token_bound_cidrs":["10.0.0.1/32"],"secret_id_bound_cidrs":["10.0.0.1/32"]'
req POST "auth/$R/role/x" "$W/ehdr" "{\"token_policies\":\"default\",$base}"; expect "AppRole role cannot carry another policy" 403
req POST "auth/$R/role/x" "$W/ehdr" "{\"token_policies\":\"$S,default\",$base}"; expect "AppRole role cannot add a second policy" 403
req POST "auth/$R/role/x" "$W/ehdr" "{\"policies\":\"$S\",$base}"; expect "AppRole role cannot use the policies alias" 403
req POST "auth/$R/role/x" "$W/ehdr" "{$base}"; expect "AppRole role must name its policy" 403
req POST "auth/$R/role/x" "$W/ehdr" "{\"token_policies\":\"$S\",\"bind_secret_id\":\"false\",\"token_no_default_policy\":\"false\",\"token_bound_cidrs\":[\"10.0.0.1/32\"],\"secret_id_bound_cidrs\":[\"10.0.0.1/32\"]}"; expect "AppRole role cannot keep the default policy" 403
req POST "auth/$R/role/x/secret-id" "$W/ehdr" '{}'; expect "enrol token cannot mint secret ids" 403
req PUT "auth/$R/role/x/role-id" "$W/ehdr" '{"role_id":"y"}'; expect "enrol token cannot change a role id afterwards" 403

req POST "auth/$R/role/x" "$W/ehdr" "{\"token_policies\":\"$S\",\"bind_secret_id\":\"false\",\"token_no_default_policy\":\"true\",\"token_bound_cidrs\":[\"10.0.0.1/32\"]}"; expect "AppRole role must bind the login IP (secret_id_bound_cidrs)" 403

# Start from an empty enrolled set (a previous run may have stopped half way).
/bin-pb/examples/testlog enroll-test > "$W/log0.json"
apply "$W/log0.json" && req LIST "$P/cel/roles" "$W/ehdr" && [ "$CODE" = 404 ] && ok "reset: empty log, no roles" || fail "reset" "$CODE $(head -c 200 "$W/apply.txt")"
# --- 2. enrol three servers and apply ---
csr watcher; csr sender; csr ledger; csr intruder
/bin-pb/examples/testlog enroll-test \
  "enroll:watcher:$MYIP:$(cat "$W/watcher.spki")" \
  "enroll:sender:192.0.2.77:$(cat "$W/sender.spki")" \
  "enroll:ledger:$MYIP:$(cat "$W/ledger.spki")" > "$W/log1.json"
if apply "$W/log1.json" --dry-run && ! grep -q '^delete' "$W/apply.txt" && [ "$(grep -c '^put' "$W/apply.txt")" = 6 ]; then
  ok "dry run plans 6 puts"; else fail "dry run" "$(head -c 300 "$W/apply.txt")"; fi
req GET "$P/cel/roles/watcher.sign" "$W/ehdr"; expect "dry run wrote nothing" 404
# A stray role in the mount, made by hand: the next apply removes it.
req POST "$P/cel/roles/stray.sign" "$W/ehdr" '{"cel_program":{"variables":[],"expression":"false"}}'; expect "stray role written" "200|204"
if apply "$W/log1.json" && grep -q "^delete $P/cel/roles/stray.sign" "$W/apply.txt" && grep -q 'applied 7 writes' "$W/apply.txt"; then
  ok "apply: stray deleted, 6 roles written"; else fail "apply" "$(head -c 400 "$W/apply.txt")"; fi
if apply "$W/log1.json" && ! grep -q '^delete' "$W/apply.txt" && grep -q 'applied 6 writes' "$W/apply.txt"; then
  ok "apply again: idempotent"; else fail "apply again" "$(head -c 300 "$W/apply.txt")"; fi

# --- 3. the watcher gets a certificate for its enrolled key only ---
login watcher; expect "watcher logs in from its enrolled IP" 200
sign watcher.sign watcher "$W/watcher.hdr"; expect "watcher's enrolled key is signed" 200
cp "$W/out" "$W/watcher.sign.json"
sed -n 's/.*"certificate":"\([^"]*\)".*/\1/p' "$W/out" | sed 's/\\n/\n/g' > "$W/watcher.crt"
subj="$(openssl x509 -in "$W/watcher.crt" -noout -subject -nameopt RFC2253 2>/dev/null)"
[ "$subj" = "subject=CN=watcher" ] && ok "CN = server_id" || fail "CN" "$subj"
txt="$(openssl x509 -in "$W/watcher.crt" -noout -text 2>/dev/null)"
san="$(echo "$txt" | grep -A1 'Subject Alternative Name' | tail -1 | tr -d ' ')"
[ "$san" = "DNS:watcher.pb.example" ] && ok "SAN = <server_id>.pb.example only" || fail "SAN" "$san"
echo "$txt" | grep -q 'TLS Web Client Authentication' && ok "clientAuth EKU" || fail "EKU" "no clientAuth"
echo "$txt" | grep -q 'TLS Web Server Authentication' && ok "serverAuth EKU" || fail "EKU" "no serverAuth"
c_spki="$(openssl x509 -in "$W/watcher.crt" -noout -pubkey | openssl pkey -pubin -outform DER | base64 -w0 | tr '+/' '-_' | tr -d '=')"
[ "$c_spki" = "$(cat "$W/watcher.spki")" ] && ok "certificate carries the enrolled key" || fail "key" "SPKI differs"
nb="$(date -d "$(openssl x509 -in "$W/watcher.crt" -noout -startdate 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0)"
na="$(date -d "$(openssl x509 -in "$W/watcher.crt" -noout -enddate 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0)"
[ "$nb" -gt 0 ] && [ $((na - nb)) -eq 3600 ] && ok "span notAfter - notBefore is exactly 1 h by default" || fail "lifetime" "$((na - nb)) s"
# The session's CA, production-shaped: the roles issue from intermediate `int` under the session root, never from
# the root (box-main refuses a root as ledger.ca_pem).
req GET "$P/issuer/root/pem" ""; cp "$W/out" "$W/root.pem"
req GET "$P/issuer/int/pem" ""; cp "$W/out" "$W/ca.pem"
sed -n 's/.*"issuing_ca":"\([^"]*\)".*/\1/p' "$W/watcher.sign.json" | sed 's/\\n/\n/g' > "$W/issuing.pem"
[ "$(openssl x509 -in "$W/watcher.crt" -noout -issuer -nameopt RFC2253 2>/dev/null)" = "issuer=CN=$NET enrol intermediate $PB_SESSION" ] \
  && openssl x509 -in "$W/issuing.pem" -outform DER -out "$W/i1.der" 2>/dev/null && openssl x509 -in "$W/ca.pem" -outform DER -out "$W/i2.der" 2>/dev/null && cmp -s "$W/i1.der" "$W/i2.der" \
  && ok "issued by the session intermediate, not the root" || fail "issuer" "$(openssl x509 -in "$W/watcher.crt" -noout -issuer)"
openssl x509 -in "$W/ca.pem" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE, pathlen:0' \
  && [ "$(openssl x509 -in "$W/ca.pem" -noout -subject -nameopt RFC2253)" != "$(openssl x509 -in "$W/ca.pem" -noout -issuer -nameopt RFC2253 | sed 's/^issuer/subject/')" ] \
  && ok "intermediate: CA, pathlen 0, not self-signed" || fail "intermediate" "$(openssl x509 -in "$W/ca.pem" -noout -subject -issuer -ext basicConstraints)"
openssl verify -CAfile "$W/root.pem" -untrusted "$W/ca.pem" "$W/watcher.crt" >/dev/null 2>&1 && ok "chains via the intermediate to the session's own enrol root" || fail "chain" "not via int to the enrol root"
openssl verify -CAfile "$W/root.pem" "$W/watcher.crt" >/dev/null 2>&1 && fail "chain" "verifies against the root alone (issued by the root?)" || ok "the root alone does not verify it (needs the intermediate)"
req GET pki_int/ca/pem ""; cp "$W/out" "$W/int.pem"
[ -s "$W/watcher.crt" ] && ! openssl verify -CAfile "$W/int.pem" -partial_chain "$W/watcher.crt" >/dev/null 2>&1 && ok "pki_int does not verify it" || fail "isolation" "no certificate, or pki_int verifies it"

sign watcher.sign intruder "$W/watcher.hdr"; refused "another key on the watcher's role is refused" "key not enrolled"
sign watcher.sign sender "$W/watcher.hdr"; refused "the sender's key on the watcher's role is refused" "key not enrolled"
sign ledger.sign watcher "$W/watcher.hdr"; expect "watcher token refused on the ledger's role" 403
sign ledger.sign ledger "$W/watcher.hdr"; expect "watcher token cannot get the ledger's name" 403
sign watcher.sign watcher "$W/watcher.hdr" ',"ttl":"2h"'; refused "ttl over 1h refused" "ttl not allowed"
for t in 3601 0 60 1d; do sign watcher.sign watcher "$W/watcher.hdr" ",\"ttl\":\"$t\""; refused "ttl $t refused" "ttl not allowed"; done
sign watcher.sign watcher "$W/watcher.hdr" ',"ttl":"-1h"'; expect "negative ttl refused (by OpenBao's field parser, before CEL)" 400
sign watcher.sign watcher "$W/watcher.hdr" ',"ip_sans":"10.0.0.1"'; refused "extra request fields refused" "request field ip_sans not allowed"
sign watcher.sign watcher "$W/watcher.hdr" ',"not_after":"2099-01-01T00:00:00Z"'; refused "not_after refused" "request field not_after not allowed"
sign watcher.sign watcher "$W/watcher.hdr" ',"alt_names":"ledger.pb.example"'; refused "foreign alt_names refused" "alt_names not allowed"
sign watcher.sign watcher "$W/watcher.hdr" ',"alt_names":["ledger.pb.example"]'; refused "alt_names as a list refused" "alt_names not allowed"
sign watcher.sign watcher "$W/watcher.hdr" ',"common_name":"ledger"'; refused "foreign common_name refused" "common name not allowed"
sign watcher.sign watcher "$W/watcher.hdr" ',"ttl":"1h"'; expect "ttl exactly 1h allowed" 200
sign watcher.sign watcher "$W/watcher.hdr" ',"ttl":"600"'; expect "shorter ttl allowed" 200
sed -n 's/.*"certificate":"\([^"]*\)".*/\1/p' "$W/out" | sed 's/\\n/\n/g' > "$W/short.crt"
s_nb="$(date -d "$(openssl x509 -in "$W/short.crt" -noout -startdate 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0)"
s_na="$(date -d "$(openssl x509 -in "$W/short.crt" -noout -enddate 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0)"
[ "$s_nb" -gt 0 ] && [ $((s_na - s_nb)) -eq 600 ] && ok "ttl 600 gives a span of exactly 10 minutes" || fail "short ttl" "$((s_na - s_nb)) s"
# A CSR on the enrolled key asking for other names and CA powers: signed, but none of it is used.
openssl req -new -key "$W/watcher.key" -subj "/CN=ledger" -addext "subjectAltName=DNS:ledger.pb.example,IP:10.0.0.1" -addext "basicConstraints=critical,CA:TRUE" -out "$W/evil.csr" 2>/dev/null
sign watcher.sign evil "$W/watcher.hdr"; expect "CSR asking for extra names/CA on the enrolled key still signs" 200
sed -n 's/.*"certificate":"\([^"]*\)".*/\1/p' "$W/out" | sed 's/\\n/\n/g' > "$W/evil.crt"; et="$(openssl x509 -in "$W/evil.crt" -noout -text -subject -nameopt RFC2253 2>/dev/null)"
[ -n "$et" ] && echo "$et" | grep -q 'subject=CN=watcher' && ! echo "$et" | grep -qE 'ledger|IP Address|CA:TRUE' && ok "CSR names and CA flag ignored" || fail "csr extensions" "$(echo "$et" | grep -E 'subject=|DNS:|CA:')"
# Endpoints that would bypass the CEL role or the pin.
req POST "$P/cel/roles/watcher.sign" "$W/watcher.hdr" '{"cel_program":{"variables":[],"expression":"true"}}'; expect "server token cannot rewrite its CEL role" 403
req POST "$P/sign-verbatim" "$W/watcher.hdr" "{\"csr\":\"$(csr_json intruder)\"}"; expect "server token cannot sign-verbatim" 403
req POST "$P/sign-verbatim" "$W/ehdr" "{\"csr\":\"$(csr_json intruder)\"}"; expect "enrol token cannot sign-verbatim" 403
req POST "$P/roles/x" "$W/ehdr" '{"allow_any_name":true}'; expect "enrol token cannot write classic PKI roles" 403
req POST "$P/root/generate/internal" "$W/ehdr" '{"common_name":"x"}'; expect "enrol token cannot replace the enrol root" 403
req POST "auth/$R/role/x" "$W/ehdr" "{\"token_policies\":\"$S\",$base,\"token_period\":\"768h\"}"; expect "AppRole role cannot be periodic" 403
req POST "auth/$R/role/x" "$W/ehdr" "{\"token_policies\":\"$S\",$base,\"token_type\":\"batch\"}"; expect "AppRole role cannot issue batch tokens" 403
req POST "auth/$R/role/x" "$W/ehdr" "{\"token_policies\":\"$S\",\"bind_secret_id\":\"false\",\"token_no_default_policy\":\"true\",\"secret_id_bound_cidrs\":[\"10.0.0.1/32\"]}"; expect "AppRole role must bind token use (token_bound_cidrs)" 403
req POST "pki_int/issue/$PB_SESSION-client" "$W/watcher.hdr" "{\"common_name\":\"a.$PB_SESSION.$NET\"}"; expect "server token has nothing on pki_int" 403
login ledger; expect "ledger logs in" 200
sign ledger.sign ledger "$W/ledger.hdr"; expect "only the ledger's role issues the ledger's name" 200

# --- 4. the sender is enrolled for another IP: no login from here ---
login sender; expect "login from a non-enrolled IP is refused" "400|403"

# --- 4b. the renew client (pb-enroll-renew.sh) ---
D="$W/srv"; mkdir -p "$D"; chmod 700 "$D"
rspki="$(sh /pb-enroll-renew.sh keygen "$D" 2>"$W/kg.err")"
[ -n "$rspki" ] && [ "$(stat -c %a "$D/tls.key")" = 600 ] && [ "$rspki" = "$(openssl pkey -in "$D/tls.key" -pubout -outform DER | base64 -w0 | tr '+/' '-_' | tr -d '=')" ] \
  && ok "keygen: 0600 key, prints its SPKI" || fail "keygen" "$(cat "$W/kg.err")"
sh /pb-enroll-renew.sh keygen "$D" >/dev/null 2>&1 && fail "keygen overwrite" "allowed" || ok "keygen refuses to overwrite a key"
/bin-pb/examples/testlog enroll-test \
  "enroll:watcher:$MYIP:$(cat "$W/watcher.spki")" \
  "enroll:sender:192.0.2.77:$(cat "$W/sender.spki")" \
  "enroll:ledger:$MYIP:$(cat "$W/ledger.spki")" "enroll:renewer:$MYIP:$rspki" > "$W/log1b.json"
apply "$W/log1b.json" && grep -q "^put $P/cel/roles/renewer.sign" "$W/apply.txt" && ok "renewer enrolled" || fail "enrol renewer" "$(head -c 200 "$W/apply.txt")"
renew() {  # [env assignments...] -- <args>
  env PB_SERVER_ID=renewer PB_BAO_ADDR="$B" PB_BAO_CACERT="$CA" PB_SERVER_CA="$W/ca.pem" \
    PB_ENROLL_PKI_MOUNT="$P" PB_ENROLL_APPROLE_MOUNT="$R" "$@" > "$W/renew.txt" 2>&1
}
renew sh /pb-enroll-renew.sh once "$D" && grep -q '^renewed: valid until' "$W/renew.txt" && ok "once: certificate installed" || fail "renew once" "$(cat "$W/renew.txt")"
[ "$(openssl x509 -in "$D/tls.crt" -noout -subject -nameopt RFC2253 2>/dev/null)" = "subject=CN=renewer" ] && [ "$(stat -c %a "$D/tls.crt")" = 644 ] \
  && [ "$(grep -c 'BEGIN CERTIFICATE' "$D/tls.crt")" = 2 ] && [ "$(awk '/BEGIN/{n++} n==2' "$D/tls.crt" | openssl x509 -noout -fingerprint -sha256)" = "$(openssl x509 -in "$W/ca.pem" -noout -fingerprint -sha256)" ] && [ ! -e "$D/tls.crt.tmp" ] \
  && ok "tls.crt: leaf for renewer + the intermediate, root left out, 0644, no temp file" || fail "tls.crt" "$(grep -c 'BEGIN' "$D/tls.crt") certs"
renew sh /pb-enroll-renew.sh once "$D" && grep -q '^fresh:' "$W/renew.txt" && ok "once again: still fresh, nothing fetched" || fail "fresh" "$(cat "$W/renew.txt")"
s1="$(openssl x509 -in "$D/tls.crt" -noout -serial)"; cp "$D/tls.crt" "$W/good.crt"
renew sh /pb-enroll-renew.sh once "$D" --force && [ "$(openssl x509 -in "$D/tls.crt" -noout -serial)" != "$s1" ] && ok "--force renews" || fail "force" "$(cat "$W/renew.txt")"
cp "$D/tls.crt" "$W/good.crt"
renew PB_SERVER_CA="$W/int.pem" sh /pb-enroll-renew.sh once "$D" --force
[ $? -ne 0 ] && grep -q 'not installed: does not chain' "$W/renew.txt" && cmp -s "$D/tls.crt" "$W/good.crt" && ok "wrong CA pin: refused, old certificate kept" || fail "wrong CA" "$(cat "$W/renew.txt")"
renew PB_SERVER_ID=watcher sh /pb-enroll-renew.sh once "$D" --force
[ $? -ne 0 ] && grep -q 'key not enrolled' "$W/renew.txt" && cmp -s "$D/tls.crt" "$W/good.crt" && ok "another server's id with this key: refused, old kept" || fail "wrong id" "$(cat "$W/renew.txt")"
renew PB_BAO_ADDR="http://openbao.$NET:8200" PB_ENROLL_LOCAL=1 sh /pb-enroll-renew.sh once "$D" --force
[ $? -ne 0 ] && grep -q 'plain http:// is refused' "$W/renew.txt" && cmp -s "$D/tls.crt" "$W/good.crt" \
  && ok "renewer refuses plain http, even with PB_ENROLL_LOCAL=1" || fail "renew http" "$(cat "$W/renew.txt")"
renew PB_BAO_CACERT="$W/ca.pem" sh /pb-enroll-renew.sh once "$D" --force
[ $? -ne 0 ] && grep -qiE 'SSL certificate problem|certificate verify failed|\(60\)' "$W/renew.txt" && cmp -s "$D/tls.crt" "$W/good.crt" \
  && ok "renewer refuses an OpenBao listener that does not chain to PB_BAO_CACERT" || fail "renew wrong CA" "$(cat "$W/renew.txt")"
renew PB_SERVER_ID=Bad sh /pb-enroll-renew.sh once "$D"
[ $? -ne 0 ] && grep -q 'not a DNS label' "$W/renew.txt" && ok "renewer refuses a bad server id" || fail "renew id" "$(cat "$W/renew.txt")"

# --- 5. revoke the watcher ---
/bin-pb/examples/testlog enroll-test \
  "enroll:watcher:$MYIP:$(cat "$W/watcher.spki")" \
  "enroll:sender:192.0.2.77:$(cat "$W/sender.spki")" \
  "enroll:ledger:$MYIP:$(cat "$W/ledger.spki")" "revoke:watcher" > "$W/log2.json"
if apply "$W/log2.json" && grep -q "^delete $P/cel/roles/watcher.sign" "$W/apply.txt" && grep -q "^delete auth/$R/role/watcher" "$W/apply.txt"; then
  ok "revoke removes the watcher's role and login"; else fail "revoke" "$(head -c 300 "$W/apply.txt")"; fi
login watcher; expect "revoked watcher cannot log in" "400|403"
sign watcher.sign watcher "$W/watcher.hdr"; expect "revoked watcher's old token can't sign" "400|403|404|500"

# --- 6. a log that can't be trusted plans nothing ---
root2="$(printf '0%.0s' $(seq 64))"
if PB_ENROLL_BIN=/bin-pb/pb-enroll PB_BAO_ADDR="$B" PB_BAO_CACERT="$CA" PB_BAO_TOKEN_FILE="$W/etok" \
   sh /pb-enroll.sh --listing "$W/log2.json" --trust-root "$root2" > "$W/apply.txt" 2>&1; then
  fail "wrong trust root" "applied"; else ok "wrong trust root: nothing applied"; fi
sed 's/"fetched_at":[0-9]*/"fetched_at":1000/' "$W/log2.json" > "$W/stale.json"
if apply "$W/stale.json"; then fail "stale listing" "applied"; else grep -q 'old (at most' "$W/apply.txt" && ok "stale listing refused" || fail "stale listing" "$(head -c 200 "$W/apply.txt")"; fi
req GET "$P/cel/roles/ledger.sign" "$W/ehdr"; expect "roles untouched after the refused run" 200
# https only: plain http is refused even with the old local-stack switch, and a listener that does not chain to
# PB_BAO_CACERT (here the enrol mount's CA, not the listener's) fails the handshake. Both use the right trust root.
root1="$(sed -n 's/.*"trust_root":"\([0-9a-f]*\)".*/\1/p' "$W/log2.json")"
if PB_ENROLL_BIN=/bin-pb/pb-enroll PB_BAO_ADDR="http://openbao.$NET:8200" PB_ENROLL_LOCAL=1 PB_BAO_TOKEN_FILE="$W/etok" \
   sh /pb-enroll.sh --listing "$W/log2.json" --trust-root "$root1" > "$W/apply.txt" 2>&1; then
  fail "plain http with PB_ENROLL_LOCAL=1" "accepted"; else grep -q 'plain http:// is refused' "$W/apply.txt" && ok "plain http refused, even with PB_ENROLL_LOCAL=1" || fail "http" "$(cat "$W/apply.txt")"; fi
if PB_ENROLL_BIN=/bin-pb/pb-enroll PB_BAO_ADDR="$B" PB_BAO_CACERT="$W/ca.pem" PB_BAO_TOKEN_FILE="$W/etok" \
   sh /pb-enroll.sh --listing "$W/log2.json" --trust-root "$root1" > "$W/apply.txt" 2>&1; then
  fail "applier, wrong listener CA" "accepted"; else grep -qiE 'SSL certificate problem|certificate verify failed|\(60\)' "$W/apply.txt" \
  && ok "applier refuses an OpenBao listener that does not chain to PB_BAO_CACERT" || fail "applier wrong CA" "$(cat "$W/apply.txt")"; fi
req GET "$P/cel/roles/ledger.sign" "$W/ehdr"; expect "roles untouched after the refused runs" 200

# --- 7. clean up: revoke everything, the mounts end empty ---
/bin-pb/examples/testlog enroll-test \
  "enroll:watcher:$MYIP:$(cat "$W/watcher.spki")" \
  "enroll:sender:192.0.2.77:$(cat "$W/sender.spki")" \
  "enroll:ledger:$MYIP:$(cat "$W/ledger.spki")" "revoke:watcher" "revoke:sender" "revoke:ledger" > "$W/log3.json"
apply "$W/log3.json" && req LIST "$P/cel/roles" "$W/ehdr" && [ "$CODE" = 404 ] && ok "all revoked: no roles left" || fail "cleanup" "$CODE $(head -c 200 "$W/apply.txt")"

echo "failures: $FAILS"
[ "$FAILS" = 0 ]
