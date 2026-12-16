#!/usr/bin/env bash
# PERMANENT negative tests for scripts/check-release-configs.sh (FORMATS §71.192): one case per
# rule a staging/prod box config must meet (attestation = {root_pem} with the AWS Nitro root, aws.roots_pem = exactly
# Amazon Root CA 1-4, *.amazonaws.com hosts, vsock only, no standin key), with no exempt file name. Each case writes a
# tiny release/ directory and runs the check on it. Needs bash, jq (1.6+) and coreutils; no cargo, no network. Run from
# the repository root:
#   scripts/test-release-configs.sh
set -euo pipefail
CHECK="$(cd "$(dirname "$0")" && pwd)/check-release-configs.sh"
ROOT_DER="$(pwd)/crates/box-attest-seal/roots/aws-nitro-enclaves-root-g1.der"
AMAZON="$(pwd)/tests/fixtures/amazon-root-ca-1-4.pem"
[ -s "$ROOT_DER" ] && [ -s "$AMAZON" ] || { echo "run from the repository root ($ROOT_DER or $AMAZON missing)" >&2; exit 2; }
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
pass=0; failed=0

pem_of() { printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' "$(base64 -w64 < "$1")"; }
AWS_PEM="$(pem_of "$ROOT_DER")"
# Another certificate-shaped root (a public test cert would do; any other DER is "not the AWS root").
printf 'not the aws root' > "$WORK/other.der"
OTHER_PEM="$(pem_of "$WORK/other.der")"

# A valid AWS-only config, then variants. jq builds every case so the JSON is always well-formed.
good() {
  jq -n --arg root "$AWS_PEM" --rawfile amazon "$AMAZON" '{
    log: "prod",
    attestation: {root_pem: $root},
    aws: {region: "eu-central-1", roots_pem: $amazon, kms_host: "kms.eu-central-1.amazonaws.com",
          sealed_bucket_host: "b.s3.eu-central-1.amazonaws.com", iam_host: "iam.amazonaws.com",
          door_vpce_ids: ["vpce-1"]},
    listeners: {keys_page: {kind: "vsock", port: 5000}, orders: {kind: "vsock", port: 5001}},
    outbound: [{host: "api.bybit.com", port: 443, via: {kind: "vsock", port: 8000}}]
  }'
}

# case_ <name> <expect: pass|fail> <file name under release/> <jq filter applied to the good config>
#       [<extra file name> <extra filter>]
case_() {
  local name="$1" expect="$2" file="$3" filter="$4" d="$WORK/$1" rc=0 got=pass
  mkdir -p "$d/release"
  good | jq --arg root "$AWS_PEM" --arg other "$OTHER_PEM" --rawfile amazon "$AMAZON" "$filter" > "$d/release/$file"
  if [ "$#" -ge 6 ]; then good | jq --arg root "$AWS_PEM" --arg other "$OTHER_PEM" --rawfile amazon "$AMAZON" "$6" > "$d/release/$5"; fi
  (cd "$d" && AWS_NITRO_ROOT_DER="$ROOT_DER" AMAZON_ROOTS_PEM="$AMAZON" "$CHECK") >"$d.log" 2>&1 || rc=$?
  if [ "$rc" != 0 ]; then
    if [ "$rc" = 1 ] && grep -q '^FAIL: ' "$d.log"; then got=fail; else got="error(rc=$rc)"; fi
  fi
  if [ "$got" = "$expect" ]; then pass=$((pass+1)); echo "ok   $name ($expect)"
  else failed=$((failed+1)); echo "FAIL $name: expected $expect, got $got"; sed 's/^/     | /' "$d.log"; fi
}

case_ prod-aws-only-is-ok            pass box-config.prod.json '.'
case_ staging-aws-only-is-ok         pass box-config.dev.json  '.log = "dev"'
# 1. attestation = {root_pem}, exactly the AWS Nitro root.
case_ prod-attestation-missing       fail box-config.prod.json 'del(.attestation)'
case_ prod-root-missing              fail box-config.prod.json 'del(.attestation.root_pem)'
case_ prod-other-root                fail box-config.prod.json '.attestation.root_pem = $other'
case_ staging-other-root             fail box-config.dev.json  '.attestation.root_pem = $other'
case_ prod-two-roots                 fail box-config.prod.json '.attestation.root_pem = ($root + $other)'
case_ prod-aws-root-twice            fail box-config.prod.json '.attestation.root_pem = ($root + $root)'
case_ prod-root-with-trailing-text   fail box-config.prod.json '.attestation.root_pem = ($root + "junk\n")'
case_ prod-root-other-pem-type       fail box-config.prod.json '.attestation.root_pem = ($root | gsub("CERTIFICATE"; "PRIVATE KEY"))'
case_ prod-root-rewrapped-is-ok      pass box-config.prod.json '.attestation.root_pem = ($root | gsub("(?<a>[A-Za-z0-9+/=]{32})(?<b>[A-Za-z0-9+/=]{32})\n"; "\(.a)\n\(.b)\n"))'
case_ prod-attestation-endpoint      fail box-config.prod.json '.attestation.endpoint = "unix:/run/nsm.sock"'
case_ staging-attestation-source     fail box-config.dev.json  '.attestation.source = "device"'
# 2. aws.roots_pem = exactly Amazon Root CA 1-4.
case_ prod-aws-roots-missing         fail box-config.prod.json 'del(.aws.roots_pem)'
case_ prod-aws-roots-extra-ca        fail box-config.prod.json '.aws.roots_pem = ($amazon + $other)'
case_ staging-aws-roots-gate-ca      fail box-config.dev.json  '.aws.roots_pem = $other'
case_ prod-aws-roots-three-of-four   fail box-config.prod.json '.aws.roots_pem = ($amazon | split("-----END CERTIFICATE-----\n") | .[0:3] | map(. + "-----END CERTIFICATE-----\n") | add)'
case_ prod-aws-roots-duplicate       fail box-config.prod.json '.aws.roots_pem = ($amazon + ($amazon | split("-----END CERTIFICATE-----\n") | .[0] + "-----END CERTIFICATE-----\n"))'
case_ prod-aws-roots-reordered-is-ok pass box-config.prod.json '.aws.roots_pem = ($amazon | split("-----END CERTIFICATE-----\n") | .[0:4] | reverse | map(. + "-----END CERTIFICATE-----\n") | add)'
# 3. AWS hosts on *.amazonaws.com only.
case_ prod-kms-host-elsewhere        fail box-config.prod.json '.aws.kms_host = "aws-gate"'
case_ staging-bucket-host-elsewhere  fail box-config.dev.json  '.aws.sealed_bucket_host = "b.s3.localhost.localstack.cloud"'
case_ prod-host-suffix-trick         fail box-config.prod.json '.aws.iam_host = "iam.amazonaws.com.evil.test"'
case_ prod-host-with-port            fail box-config.prod.json '.aws.kms_host = "kms.eu-central-1.amazonaws.com:4566"'
case_ prod-endpoint-key-elsewhere    fail box-config.prod.json '.aws.s3_endpoint = "http://aws:4566"'
case_ prod-hosts-list-elsewhere      fail box-config.prod.json '.aws.extra_hosts = ["sts.amazonaws.com", "aws-gate"]'
case_ prod-nested-host-elsewhere     fail box-config.prod.json '.aws.ledger = {bucket_host: "gate.internal"}'
case_ prod-host-not-a-string         fail box-config.prod.json '.aws.kms_host = 5'
case_ prod-host-an-object            fail box-config.prod.json '.aws.kms_host = {name: "kms.eu-central-1.amazonaws.com"}'
# 4. vsock only.
case_ prod-tcp-listener              fail box-config.prod.json '.listeners.orders = {kind: "tcp", addr: "0.0.0.0:5001"}'
case_ staging-tcp-listener           fail box-config.dev.json  '.listeners.keys_page = {kind: "tcp", addr: "0.0.0.0:5000"}'
case_ prod-unknown-listener-kind     fail box-config.prod.json '.listeners.orders = {kind: "unix", path: "/run/x"}'
case_ prod-listeners-missing         fail box-config.prod.json 'del(.listeners)'
case_ prod-tcp-route                 fail box-config.prod.json '.outbound[0].via = {kind: "tcp", addr: "mock:443"}'
# 5. no standin key at any depth.
case_ prod-standin-block             fail box-config.prod.json '.standin = {}'
case_ staging-nested-standin         fail box-config.dev.json  '.aws.x = [{standin: 1}]'
case_ standin-as-value-is-ok         pass box-config.dev.json  '.note = "standin"'
# Every config under release/ is checked, whatever its name: no file name is exempt.
case_ any-other-config-checked       fail box-config.staging.json '.aws.roots_pem = $other'
case_ no-file-name-is-exempt        fail box-config.prod.json '.' box-config.capdev.json \
  '.attestation.root_pem = $other | .aws.roots_pem = $other | .aws.kms_host = "aws" | .listeners.orders = {kind: "tcp", addr: "0.0.0.0:5001"}'
case_ not-json                       fail box-config.prod.json '"not an object"'

echo "release config check tests: $pass passed, $failed failed"
[ "$failed" = 0 ]
