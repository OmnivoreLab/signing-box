#!/bin/sh
# Hermetic, real TLS: pb-enroll.sh and pb-enroll-renew.sh against a local `openssl s_server` whose certificate comes
# from test CA "bao". PB_BAO_CACERT = another CA must fail the handshake and send nothing; PB_BAO_CACERT = the bao CA
# must pass it (the control: s_server logs the request line; s_server never answers, so each call is cut off by
# `timeout`). Loopback only; no OpenBao, no stack session.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; ENROLL="$HERE/../../crates/pb-enroll/pb-enroll.sh"
RENEW="$HERE/../../crates/pb-enroll/pb-enroll-renew.sh"
T="$(mktemp -d)"; srv=""; trap '[ -n "$srv" ] && kill "$srv" 2>/dev/null; rm -rf "$T"' EXIT
FAILS=0; ok() { echo "ok   $1"; }; fail() { echo "FAIL $1: $2"; FAILS=$((FAILS + 1)); }
q() { openssl "$@" >/dev/null 2>&1; }
ca() {  # <name>: a self-signed P-256 CA
  q req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/$1.key" -out "$T/$1.pem" -days 1 \
    -subj "/CN=$1" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
}
ca bao; ca other
q req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/srv.key" -out "$T/srv.csr" -subj /CN=localhost
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$T/srv.ext"
q x509 -req -in "$T/srv.csr" -CA "$T/bao.pem" -CAkey "$T/bao.key" -CAcreateserial -days 1 -extfile "$T/srv.ext" -out "$T/srv.pem"
# srv_up: a fresh s_server on the next port for every case (s_server serves one connection at a time, and a call cut
# off by `timeout` may leave its curl connected). The old one is stopped first.
port=18200; : > "$T/srv.log"
# s_server reads stdin and stops at EOF: give it a FIFO this script holds open (read-write on fd 3), so it never ends.
mkfifo "$T/srv.in"; exec 3<>"$T/srv.in"
srv_up() {
  [ -n "$srv" ] && { kill "$srv" 2>/dev/null; wait "$srv" 2>/dev/null; }
  port=$((port + 1)); A="https://localhost:$port"
  openssl s_server -accept "127.0.0.1:$port" -cert "$T/srv.pem" -key "$T/srv.key" >> "$T/srv.log" 2>&1 < "$T/srv.in" &
  srv=$!
  i=0; until openssl s_client -connect "127.0.0.1:$port" -servername localhost -CAfile "$T/bao.pem" -verify_return_error \
    < /dev/null > /dev/null 2>&1; do
    i=$((i + 1)); [ $i -gt 50 ] && { echo "FAIL setup: s_server did not come up"; exit 1; }; sleep 0.1; done
}
printf 'tok-SECRET' > "$T/tok"
enroll() {  # <cacert>
  timeout 15 env PB_ENROLL_BIN=/bin/false PB_BAO_ADDR="$A" PB_BAO_TOKEN_FILE="$T/tok" PB_BAO_CACERT="$1" PB_ENROLL_PKI_MOUNT=pki \
    PB_ENROLL_APPROLE_MOUNT=ar PB_ENROLL_SIGN_POLICY=sp sh "$ENROLL" --listing /dev/null --trust-root x > "$T/out" 2>&1
}
mkdir -p "$T/srv-dir"; sh "$RENEW" keygen "$T/srv-dir" >/dev/null 2>&1 || fail "renew keygen" "failed"
renew() {  # <cacert>
  timeout 15 env PB_SERVER_ID=ledger PB_BAO_ADDR="$A" PB_BAO_CACERT="$1" PB_SERVER_CA="$T/bao.pem" \
    sh "$RENEW" once "$T/srv-dir" --force > "$T/out" 2>&1
}
tls_refused() { grep -qiE 'SSL certificate problem|certificate verify failed|\(60\)' "$T/out"; }
sent() { grep -c "^[A-Z]* /v1/" "$T/srv.log" 2>/dev/null || true; }
for s in enroll renew; do
  srv_up; n0="$(sent)"
  if $s "$T/other.pem"; then fail "$s: wrong CA" "exit 0"
  elif tls_refused && [ "$(sent)" = "$n0" ]; then ok "$s: PB_BAO_CACERT of another CA fails the TLS handshake, nothing sent"
  else fail "$s: wrong CA" "$(head -c 300 "$T/out")"; fi
  srv_up; n0="$(sent)"; $s "$T/bao.pem"
  if ! tls_refused && [ "$(sent)" -gt "$n0" ]; then ok "$s: (control) PB_BAO_CACERT of the listener's CA passes the handshake"
  else fail "$s: right CA (control)" "$(head -c 300 "$T/out") / sent $(sent)"; fi
done
echo "failures: $FAILS"; [ "$FAILS" = 0 ]
