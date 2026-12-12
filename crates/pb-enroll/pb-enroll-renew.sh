#!/bin/sh
# pb-enroll-renew.sh: an enrolled server's certificate client (FORMATS §71.26, §71.33). Runs ON the server, from
# its enrolled IP, as its own user. Keeps OpenBao logins out of the service process: the service only reads files.
#
#   pb-enroll-renew.sh keygen <dir>          make <dir>/tls.key (P-256, PKCS#8, 0600) once; print the SPKI
#                                            (base64url DER) for the `server_enroll` entry. Refuses to overwrite.
#   pb-enroll-renew.sh once <dir> [--force]  renew <dir>/tls.crt if it is missing, invalid or has less than
#                                            PB_RENEW_BEFORE_SECS left (or always with --force). Exit 0 = valid
#                                            certificate in place; exit 1 = ALARM (stderr), old file untouched.
#   pb-enroll-renew.sh loop <dir>            `once` every 60 s, backing off on failure (30 s doubling, max
#                                            300 s); ALARM on stderr while the installed certificate has
#                                            < 10 min left.
#
# Files (the service's contract): <dir> holds only tls.key and tls.crt. tls.key is never rewritten. tls.crt =
# PEM, the leaf first, then the issuing chain as OpenBao returns it, without self-signed roots, each certificate
# re-encoded by openssl. It is written to tls.crt.tmp in the same dir, synced, then renamed, so a reader only ever
# sees a whole file. Nothing is installed unless all of these hold:
#   CN = server_id; exactly one SAN, DNS:<server_id>.<suffix>; not a CA; SPKI = tls.key's; lifetime <=
#   PB_MAX_TTL_SECS (notAfter - notBefore, as peers check it) and not expired; chain verifies to PB_SERVER_CA ONLY (no system store).
#
# Needs OpenSSL >= 3.0 and GNU coreutils/sed (date -d on openssl dates, base64 -w0, sync FILE): Debian/Ubuntu,
# not busybox. On busybox, date parsing fails and every certificate is refused (fail-closed, never renews).
#
# Environment:
#   PB_SERVER_ID               the enrolled server_id (one DNS label)
#   PB_BAO_ADDR                https://<openbao>:8200 (http:// only with PB_ENROLL_LOCAL=1, the local stack)
#   PB_SERVER_CA               PEM of the CA the certificate must chain to. Pin pki_int itself: pinning the root
#                              would also accept a sibling intermediate's certificate for this key.
#   PB_BAO_CACERT              CA bundle for the OpenBao listener (required for https)
#   PB_BAO_CLIENT_CERT/_KEY    client certificate and key when the listener requires mTLS
#   PB_ENROLL_PKI_MOUNT        default pki_int        PB_ENROLL_APPROLE_MOUNT   default approle-pb
#   PB_ENROLL_DNS_SUFFIX       default pb.internal    PB_RENEW_BEFORE_SECS      default 2400 (40 min)
#   PB_MAX_TTL_SECS            default 3600
set -eu
umask 077

die() { echo "pb-enroll-renew: ALARM: $*" >&2; exit 1; }
usage() { sed -n '4,13p' "$0" >&2; exit 2; }
num() { case "$2" in ''|*[!0-9]*) die "$1 must be a whole number of seconds" ;; esac; }
spki_b64u() { openssl pkey -in "$1" -pubout -outform DER 2>/dev/null | base64 -w0 | tr '+/' '-_' | tr -d '='; }

cmd="${1:-}"; dir="${2:-}"
[ -n "$cmd" ] && [ -n "$dir" ] || usage
[ -d "$dir" ] || die "$dir is not a directory"
key="$dir/tls.key"; crt="$dir/tls.crt"

case "$cmd" in
  keygen)
    [ ! -e "$key" ] && [ ! -L "$key" ] || die "$key exists; re-keying is server_revoke, then a new server_enroll (FORMATS §71.26)"
    t="$(mktemp "$dir/.tls.key.XXXXXX")" || die "cannot create a temp file in $dir"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$t" 2>/dev/null || { rm -f "$t"; die "key generation failed"; }
    chmod 600 "$t"
    # ln is atomic and fails if tls.key appeared meanwhile: never overwrites.
    ln "$t" "$key" 2>/dev/null || { rm -f "$t"; die "$key appeared while generating; not overwritten"; }
    rm -f "$t"
    s="$(spki_b64u "$key")"; [ -n "$s" ] || die "could not read the new key's public half"
    printf '%s\n' "$s"  # with a newline, so the next output never runs onto the SPKI
    exit 0 ;;
  once|loop) ;;
  *) usage ;;
esac

id="${PB_SERVER_ID:-}"; : "${PB_BAO_ADDR:?}" "${PB_SERVER_CA:?}"
case "$id" in ''|*[!a-z0-9-]*|-*|*-|[0-9]*) die "PB_SERVER_ID is not a DNS label" ;; esac
[ "${#id}" -le 63 ] || die "PB_SERVER_ID is longer than 63"
pki="${PB_ENROLL_PKI_MOUNT:-pki_int}"; ar="${PB_ENROLL_APPROLE_MOUNT:-approle-pb}"
suffix="${PB_ENROLL_DNS_SUFFIX:-pb.internal}"
for v in "$pki" "$ar"; do case "$v" in ''|*[!A-Za-z0-9_-]*) die "mount names must be [A-Za-z0-9_-]+" ;; esac; done
case "$suffix" in ''|*[!a-z0-9.-]*|.*|*.|*..*) die "PB_ENROLL_DNS_SUFFIX is not a DNS name" ;; esac
before="${PB_RENEW_BEFORE_SECS:-2400}"; maxttl="${PB_MAX_TTL_SECS:-3600}"
num PB_RENEW_BEFORE_SECS "$before"; num PB_MAX_TTL_SECS "$maxttl"
case "$PB_BAO_ADDR" in
  https://*) [ -s "${PB_BAO_CACERT:-}" ] || die "PB_BAO_CACERT is required for https (no system trust store)" ;;
  http://*) [ "${PB_ENROLL_LOCAL:-}" = 1 ] || die "plain http:// only for the local stack (PB_ENROLL_LOCAL=1)" ;;
  *) die "PB_BAO_ADDR must be https://..." ;;
esac
[ -s "$key" ] || die "$key missing (run keygen, then get it enrolled)"
[ -s "$PB_SERVER_CA" ] || die "PB_SERVER_CA $PB_SERVER_CA missing"

# check <pem file>: 0 if it is a certificate this server may serve; prints its notAfter (epoch), or why not on stderr.
check() {
  f="$1"; [ -s "$f" ] || { echo "no certificate" >&2; return 1; }; cw="$(mktemp -d)"
  awk -v d="$cw" '/-----BEGIN CERTIFICATE-----/{n++} n{print > (d "/c" n ".pem")} /-----END CERTIFICATE-----/{if(n) close(d "/c" n ".pem")}' "$f"
  [ -s "$cw/c1.pem" ] || { echo "no certificate" >&2; rm -rf "$cw"; return 1; }
  : > "$cw/chain.pem"; for c in "$cw"/c[2-9].pem; do [ -e "$c" ] && cat "$c" >> "$cw/chain.pem"; done
  why=""
  [ "$(openssl x509 -in "$cw/c1.pem" -noout -subject -nameopt RFC2253 2>/dev/null)" = "subject=CN=$id" ] || why="CN is not $id"
  san="$(openssl x509 -in "$cw/c1.pem" -noout -ext subjectAltName 2>/dev/null | sed -n '2,$p' | sed 's/^ *//')"
  [ -n "$why" ] || [ "$san" = "DNS:$id.$suffix" ] || why="SAN is not exactly DNS:$id.$suffix"
  ! openssl x509 -in "$cw/c1.pem" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE' || why="${why:-leaf is a CA}"
  a="$(openssl x509 -in "$cw/c1.pem" -noout -pubkey 2>/dev/null | openssl pkey -pubin -outform DER 2>/dev/null | od -An -tx1 | tr -d ' \n')"
  b="$(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null | od -An -tx1 | tr -d ' \n')"
  [ -n "$why" ] || { [ -n "$a" ] && [ "$a" = "$b" ]; } || why="key is not tls.key"
  nb="$(date -d "$(openssl x509 -in "$cw/c1.pem" -noout -startdate 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0)"
  na="$(date -d "$(openssl x509 -in "$cw/c1.pem" -noout -enddate 2>/dev/null | cut -d= -f2)" +%s 2>/dev/null || echo 0)"
  [ -n "$why" ] || { [ "$nb" -gt 0 ] && [ $((na - nb)) -le "$maxttl" ]; } || why="lifetime $((na - nb)) s over $maxttl s"
  [ -n "$why" ] || [ "$na" -gt "$(date +%s)" ] || why="expired"
  if [ -z "$why" ]; then
    if [ -s "$cw/chain.pem" ]; then set -- -untrusted "$cw/chain.pem"; else set --; fi
    # Only the pin: no default CA dir or store (SSL_CERT_DIR / /etc/ssl/certs would otherwise also be trusted).
    openssl verify -no-CApath -no-CAstore -partial_chain -CAfile "$PB_SERVER_CA" "$@" "$cw/c1.pem" >/dev/null 2>&1 \
      || why="does not chain to PB_SERVER_CA"
  fi
  rm -rf "$cw"
  [ -z "$why" ] || { echo "$why" >&2; return 1; }
  echo "$na"
}

left() {  # seconds the installed certificate has left, or -1 if none or invalid
  if na="$(check "$crt" 2>/dev/null)"; then echo $((na - $(date +%s))); else echo -1; fi
}

w=""
cleanup() { [ -z "$w" ] || rm -rf "$w"; w=""; }
trap 'cleanup' EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
fail_once() { echo "pb-enroll-renew: ALARM: $*" >&2; cleanup; return 1; }

once() {
  force="${1:-}"
  l="$(left)"
  if [ "$force" != --force ] && [ "$l" -gt "$before" ]; then echo "fresh: ${l}s left"; return 0; fi
  w="$(mktemp -d)" || { echo "pb-enroll-renew: ALARM: cannot create a temp dir" >&2; return 1; }
  set -- -sS --path-as-is --proto '=https,http' --connect-timeout 10 --max-time 60
  [ -n "${PB_BAO_CACERT:-}" ] && set -- "$@" --cacert "$PB_BAO_CACERT"
  [ -n "${PB_BAO_CLIENT_CERT:-}" ] && set -- "$@" --cert "$PB_BAO_CLIENT_CERT" --key "${PB_BAO_CLIENT_KEY:?}"
  code="$(curl "$@" -X POST -H 'Content-Type: application/json' --data-binary "{\"role_id\":\"$id\"}" \
    -o "$w/login" -w '%{http_code}' "$PB_BAO_ADDR/v1/auth/$ar/login")" || code=000
  [ "$code" = 200 ] || { fail_once "login HTTP $code $(head -c 200 "$w/login" 2>/dev/null)"; return 1; }
  t="$(sed -n 's/.*"client_token":"\([^"]*\)".*/\1/p' "$w/login")"; rm -f "$w/login"
  [ -n "$t" ] || { fail_once "login gave no token"; return 1; }
  printf 'X-Vault-Token: %s\n' "$t" > "$w/hdr"; unset t
  if ! openssl req -new -key "$key" -subj "/CN=$id" -out "$w/csr" 2>/dev/null; then
    curl "$@" -H "@$w/hdr" -X POST -o /dev/null "$PB_BAO_ADDR/v1/auth/token/revoke-self" 2>/dev/null || true
    fail_once "CSR failed"; return 1
  fi
  csr="$(awk '{printf "%s\\n", $0}' "$w/csr")"
  code="$(curl "$@" -H "@$w/hdr" -X POST -H 'Content-Type: application/json' --data-binary "{\"csr\":\"$csr\"}" \
    -o "$w/sign" -w '%{http_code}' "$PB_BAO_ADDR/v1/$pki/cel/sign/$id.sign")" || code=000
  # The token is no longer needed: revoke it (best effort; it is IP-bound and expires in 5 minutes anyway).
  curl "$@" -H "@$w/hdr" -X POST -o /dev/null "$PB_BAO_ADDR/v1/auth/token/revoke-self" 2>/dev/null || true
  rm -f "$w/hdr"
  [ "$code" = 200 ] || { fail_once "sign HTTP $code $(head -c 200 "$w/sign" 2>/dev/null)"; return 1; }
  # Leaf, then each ca_chain entry that is not self-signed (PEM holds no quotes; \n escapes become newlines).
  sed -n 's/.*"certificate":"\([^"]*\)".*/\1/p' "$w/sign" | sed 's/\\n/\n/g' > "$w/leaf.raw"
  sed -n 's/.*"ca_chain":\[\([^]]*\)\].*/\1/p' "$w/sign" | sed 's/","/\n@@\n/g; s/^"//; s/"$//' | sed 's/\\n/\n/g' \
    | awk -v d="$w" 'BEGIN{n=1} /^@@$/{n++; next} {print > (d "/ca" n ".pem")}'
  # Re-encode: what is installed is exactly the certificates openssl parsed, nothing else from the response.
  openssl x509 -in "$w/leaf.raw" -outform PEM > "$w/new.pem" 2>/dev/null || { fail_once "OpenBao returned no parsable certificate"; return 1; }
  for c in "$w"/ca*.pem; do
    [ -s "$c" ] || continue
    s="$(openssl x509 -in "$c" -noout -subject -nameopt RFC2253 2>/dev/null | cut -d= -f2-)"
    i="$(openssl x509 -in "$c" -noout -issuer -nameopt RFC2253 2>/dev/null | cut -d= -f2-)"
    [ -n "$s" ] && [ "$s" != "$i" ] || continue
    openssl x509 -in "$c" -outform PEM >> "$w/new.pem" 2>/dev/null || { fail_once "unparsable ca_chain entry"; return 1; }
  done
  if ! na="$(check "$w/new.pem" 2>"$w/why")"; then
    fail_once "OpenBao's certificate refused, not installed: $(cat "$w/why")"; return 1
  fi
  rm -f "$crt.tmp"
  { cp "$w/new.pem" "$crt.tmp" && chmod 644 "$crt.tmp" && sync "$crt.tmp" && mv -f "$crt.tmp" "$crt" && sync "$dir"; } 2>/dev/null \
    || { rm -f "$crt.tmp"; fail_once "writing $crt failed; old file kept"; return 1; }
  cleanup
  echo "renewed: valid until $(date -u -d "@$na" +%Y-%m-%dT%H:%M:%SZ)"
}

case "$cmd" in
  once) case "${3:-}" in ""|--force) ;; *) usage ;; esac; [ $# -le 3 ] || usage; once "${3:-}" ;;
  loop)
    fails=0
    while :; do
      if once; then fails=0; pause=60; else fails=$((fails + 1)); pause=$((30 << (fails > 4 ? 4 : fails - 1))); [ "$pause" -gt 300 ] && pause=300; fi
      l="$(left)"; [ "$l" -ge 600 ] || echo "pb-enroll-renew: ALARM: installed certificate has ${l}s left" >&2
      sleep "$pause"
    done ;;
esac
