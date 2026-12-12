#!/bin/sh
# pb-enroll.sh: make OpenBao's server roles match the release log's enrolled set (FORMATS §71.26).
#
#   pb-enroll.sh --listing FILE --trust-root HEX [--dry-run]
#
# Reads the two LISTs, runs `pb-enroll plan`, then applies each line (deletes first). Stops at the first
# failed write (exit 1): running it again is safe, every write is idempotent. --dry-run prints the plan only.
#
# Environment (no secret ever goes on a command line):
#   PB_ENROLL_BIN            path to the pb-enroll binary
#   PB_BAO_ADDR              https://<openbao>:8200 (http:// only with PB_ENROLL_LOCAL=1, the local stack)
#   PB_BAO_TOKEN_FILE        file holding the reconciler's token (prod: pb-enroll policy; local: BAO_ENROLL_TOKEN)
#   PB_BAO_CACERT            CA bundle for the listener (https)
#   PB_BAO_CLIENT_CERT/_KEY  client certificate and key when the listener requires mTLS
#   PB_ENROLL_PKI_MOUNT, PB_ENROLL_APPROLE_MOUNT, PB_ENROLL_SIGN_POLICY   (local: from `stack.sh env <s>`)
#   PB_ENROLL_DNS_SUFFIX     default pb.internal
set -eu

die() { echo "pb-enroll.sh: $*" >&2; exit 1; }
listing="" root="" dry=0
while [ $# -gt 0 ]; do
  case "$1" in
    --listing) listing="${2:?}"; shift 2 ;;
    --trust-root) root="${2:?}"; shift 2 ;;
    --dry-run) dry=1; shift ;;
    *) sed -n '3,18p' "$0" >&2; exit 2 ;;
  esac
done
[ -n "$listing" ] && [ -n "$root" ] || die "--listing and --trust-root are required"
: "${PB_ENROLL_BIN:?}" "${PB_BAO_ADDR:?}" "${PB_BAO_TOKEN_FILE:?}"
: "${PB_ENROLL_PKI_MOUNT:?}" "${PB_ENROLL_APPROLE_MOUNT:?}" "${PB_ENROLL_SIGN_POLICY:?}"
case "$PB_BAO_ADDR" in
  https://*) ;;
  http://*) [ "${PB_ENROLL_LOCAL:-}" = 1 ] || die "plain http:// only for the local stack (PB_ENROLL_LOCAL=1)" ;;
  *) die "PB_BAO_ADDR must be https://..." ;;
esac

work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
umask 077
tok="$(cat "$PB_BAO_TOKEN_FILE")"; [ -n "$tok" ] || die "empty token file"
printf 'X-Vault-Token: %s\n' "$tok" > "$work/hdr"; unset tok

set -- -sS --path-as-is --proto '=https,http' -H "@$work/hdr"
[ -n "${PB_BAO_CACERT:-}" ] && set -- "$@" --cacert "$PB_BAO_CACERT"
[ -n "${PB_BAO_CLIENT_CERT:-}" ] && set -- "$@" --cert "$PB_BAO_CLIENT_CERT" --key "${PB_BAO_CLIENT_KEY:?}"

# LIST: 200 (keys) or 404 (none); anything else stops before planning.
list_to() {  # $1 = API path, $2 = out file, then the curl options
  _p="$1"; _o="$2"; shift 2
  code="$(curl "$@" -X LIST -o "$_o" -w '%{http_code}' "$PB_BAO_ADDR/v1/$_p")" || die "LIST $_p failed"
  case "$code" in 200|404) ;; *) die "LIST $_p: HTTP $code" ;; esac
}
list_to "$PB_ENROLL_PKI_MOUNT/cel/roles" "$work/cel.json" "$@"
list_to "auth/$PB_ENROLL_APPROLE_MOUNT/role" "$work/approle.json" "$@"

"$PB_ENROLL_BIN" plan --listing "$listing" --trust-root "$root" \
  --cel-list "$work/cel.json" --approle-list "$work/approle.json" \
  --pki-mount "$PB_ENROLL_PKI_MOUNT" --approle-mount "$PB_ENROLL_APPROLE_MOUNT" \
  --sign-policy "$PB_ENROLL_SIGN_POLICY" --dns-suffix "${PB_ENROLL_DNS_SUFFIX:-pb.internal}" > "$work/plan"

if [ "$dry" = 1 ]; then cut -c1-200 "$work/plan"; exit 0; fi
n=0
while IFS=' ' read -r op path body; do
  case "$op" in
    delete) code="$(curl "$@" -X DELETE -o "$work/out" -w '%{http_code}' "$PB_BAO_ADDR/v1/$path")" || die "DELETE $path failed" ;;
    put) code="$(printf '%s' "$body" | curl "$@" -X POST -H 'Content-Type: application/json' --data-binary @- \
                -o "$work/out" -w '%{http_code}' "$PB_BAO_ADDR/v1/$path")" || die "PUT $path failed" ;;
    *) die "bad plan line: $op" ;;
  esac
  case "$code" in 200|204) n=$((n + 1)); echo "$op $path" ;; *) die "$op $path: HTTP $code $(head -c 300 "$work/out")" ;; esac
done < "$work/plan"
echo "applied $n writes"
