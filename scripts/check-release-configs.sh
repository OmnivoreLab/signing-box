#!/usr/bin/env bash
# FORMATS §71.192: every environment runs identical box code; safety lives in config, PCR0 and key
# policies. Every box config under release/ (every release/box-config.*.json: prod,
# `dev` = the `dev` log that staging continues, and any later one) must be an AWS-only config:
#   1. attestation is exactly {"root_pem": ...}, and root_pem is ONE certificate, the AWS Nitro Enclaves root (byte
#      for byte the DER box-attest-seal pins, crates/box-attest-seal/roots/aws-nitro-enclaves-root-g1.der);
#   2. aws.roots_pem (the TLS roots box-main trusts for AWS endpoints) is exactly Amazon Root CA 1-4, the committed
#      fixture tests/fixtures/amazon-root-ca-1-4.pem: the same four certificates, nothing more, nothing less;
#   3. every AWS host the config names (any `*_host` / `*_endpoint` string or `*_hosts` list under `aws`) is a
#      plain *.amazonaws.com name;
#   4. vsock only: every listener is {"kind": "vsock"}, and nothing anywhere has "kind": "tcp";
#   5. no `standin` key at any depth.
# jq is required (fail-closed): JSON is checked by a JSON parser, so escapes or odd spacing cannot hide a key.
# Usage: scripts/check-release-configs.sh [release dir]   (default: release; run from the repository root)
#   AWS_NITRO_ROOT_DER / AMAZON_ROOTS_PEM override the two reference files (negative tests only).
# Negative tests: scripts/test-release-configs.sh.
set -euo pipefail
dir="${1:-release}"
nitro_der="${AWS_NITRO_ROOT_DER:-crates/box-attest-seal/roots/aws-nitro-enclaves-root-g1.der}"
amazon_pem="${AMAZON_ROOTS_PEM:-tests/fixtures/amazon-root-ca-1-4.pem}"

fail() { echo "FAIL: $1 (FORMATS §71.192: staging/prod configs are AWS-only)" >&2; exit 1; }

configs=()
for f in "$dir"/box-config.*.json; do
  [ -e "$f" ] || continue
  configs+=("$f")
done
if [ "${#configs[@]}" = 0 ]; then echo "OK: no staging/prod box config under $dir/"; exit 0; fi

command -v jq >/dev/null || fail "jq is required to check the release configs (fail-closed)"
[ -s "$nitro_der" ] || fail "the AWS Nitro root $nitro_der is missing"
[ -s "$amazon_pem" ] || fail "the Amazon roots fixture $amazon_pem is missing"

# The certificates in a PEM bundle on stdin, one base64 body per line (whitespace removed), in order. Exit 1 if the
# bundle holds anything but certificates (text outside BEGIN/END, an unterminated block, another PEM type).
pem_bodies() {
  awk '
    /^[[:space:]]*$/ && !inblk { next }
    /^-----BEGIN CERTIFICATE-----[[:space:]]*$/ { if (inblk) exit 1; inblk = 1; body = ""; next }
    /^-----END CERTIFICATE-----[[:space:]]*$/ { if (!inblk || body == "") exit 1; print body; inblk = 0; n++; next }
    { if (!inblk) exit 1; gsub(/[[:space:]]/, ""); body = body $0 }
    END { if (inblk || n == 0) exit 1 }'
}

nitro_b64="$(base64 -w0 < "$nitro_der")"
amazon_set="$(pem_bodies < "$amazon_pem" | sort)" || fail "$amazon_pem is not a PEM certificate bundle"
[ "$(wc -l <<<"$amazon_set")" = 4 ] || fail "$amazon_pem must hold exactly Amazon Root CA 1-4"

n=0
for f in "${configs[@]}"; do
  [ -e "$f" ] || continue
  n=$((n + 1))
  [ -f "$f" ] && [ -r "$f" ] || fail "cannot read $f"
  jq -e 'type == "object"' "$f" >/dev/null 2>&1 || fail "$f is not a JSON object"

  # 1. attestation = {root_pem}, the AWS Nitro root.
  jq -e '(.attestation | type == "object") and ((.attestation | keys) == ["root_pem"])
         and (.attestation.root_pem | type == "string")' "$f" >/dev/null \
    || fail "$f: attestation must be exactly {\"root_pem\": <PEM>}"
  got="$(jq -r '.attestation.root_pem' "$f" | pem_bodies)" || fail "$f: attestation.root_pem is not a PEM certificate"
  [ "$got" = "$nitro_b64" ] || fail "$f: attestation.root_pem is not exactly the AWS Nitro Enclaves root"

  # 2. aws.roots_pem = exactly Amazon Root CA 1-4.
  jq -e '.aws.roots_pem | type == "string"' "$f" >/dev/null 2>&1 || fail "$f: aws.roots_pem is missing"
  got="$(jq -r '.aws.roots_pem' "$f" | pem_bodies)" || fail "$f: aws.roots_pem is not a PEM certificate bundle"
  [ "$(sort <<<"$got")" = "$amazon_set" ] && [ "$(wc -l <<<"$got")" = 4 ] \
    || fail "$f: aws.roots_pem is not exactly Amazon Root CA 1-4"

  # 3. AWS hosts on *.amazonaws.com only.
  bad="$(jq -r '
    (.aws // {}) as $aws
    | [ $aws | paths as $p
        | select($p[-1] | type == "string" and test("(_host|_endpoint|_hosts)$"))
        | $aws | getpath($p) | if type == "array" then .[] else . end ]
    | .[]
    | select(if type == "string"
             then (test("^([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+amazonaws\\.com$") | not)
             else true end)
    | tostring' "$f")" || fail "$f: cannot read the aws hosts"
  [ -z "$bad" ] || fail "$f: AWS host(s) not on *.amazonaws.com: $(tr '\n' ' ' <<<"$bad")"

  # 4. vsock only.
  jq -e '(.listeners | type == "object") and ([.listeners[] | .kind == "vsock"] | all)' "$f" >/dev/null 2>&1 \
    || fail "$f: a listener that is not vsock"
  jq -e '[.. | objects | select(.kind? == "tcp")] | length == 0' "$f" >/dev/null \
    || fail "$f: a TCP listener or route (\"kind\": \"tcp\")"

  # 5. no standin key.
  jq -e '[paths | .[]? | select(. == "standin")] | length == 0' "$f" >/dev/null || fail "$f carries a standin key"
done
echo "OK: $n staging/prod box config(s) are AWS-only (AWS Nitro root, Amazon Root CA 1-4, amazonaws.com, vsock)"
