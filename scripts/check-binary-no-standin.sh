#!/usr/bin/env bash
# FORMATS §71.192: no stand-in code in ANY shipped component binary (box-main / caphub-box, caphub-door,
# pb-box-client). Stand-ins are separate services outside the component crates; a component reaches one only through generic
# config. This is the last line of defence on the built artefact: FAIL if the binary holds any stand-in material.
# Usage: [ALLOW_CAPDEV_TRUST_ROOT=1] [ALLOW_DEV_LOG=1] [ALLOW_CAPDEV_ATTESTATION_ROOT=1] scripts/check-binary-no-standin.sh <binary>...
#   ALLOW_CAPDEV_ATTESTATION_ROOT=1: the capdev sidecar only (see below); drops exactly the capdev attestation-root hash.
#   ALLOW_CAPDEV_TRUST_ROOT=1 drops exactly the capdev release-log trust-root hash from the markers; every other marker
#   stays. CAPDEV BUILDS ONLY (FORMATS §71.197: a staging/prod build holds no capdev constant): the capdev door
#   (ci/door/build.sh LOG=capdev), the capdev sidecar (LOG=capdev), the capdev box image and a LOG=capdev EIF.
#   Staging/prod binaries are always scanned with the marker.
# ALLOW_DEV_LOG=1 lifts exactly the `dev-log` build marker (`dev-log build (FORMATS 71.197)`, printed at startup by
#   box-main's and pb-box-client's DEV_LOG_BUILD_MARKER, compiled only with their `dev-log` feature) and nothing
#   else, the capdev root included (that needs its own ALLOW_CAPDEV_TRUST_ROOT=1). Capdev builds only.
# Needs only grep (binary-safe with -a) and coreutils; runs in the build images. Negative tests:
# scripts/test-check-binary-no-standin.sh.
set -euo pipefail
[ "$#" -ge 1 ] || { echo "usage: scripts/check-binary-no-standin.sh <binary>..." >&2; exit 2; }

# Fixed strings (grep -F): stand-in markers, retired stand-in settings, the LD_PRELOAD test shim, ops' local AWS
# stand-in aws-gate (crate and binary name; dev only, never in a shipped image), the capdev roots (hash and the
# stand-in root / gate CA certificates as PEM text), private keys.
MARKERS=(
  "pb-standin-pcr"
  "PB_STANDIN_"
  "StandinAttester"
  "local-standin"
  "pb-local-standin"
  "PB_AWS_TLS_CA"
  "nsm-standin"
  "nsm_standin"
  "/run/standin-root"
  "dev-shim"
  "dev_shim"
  "DEV_SHIM_"
  "libdev_shim"
  "LD_PRELOAD"
  "aws-gate"
  "aws_gate"
  "37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4"
  "7606e409"
  "VDOtpKYaAr+26inaf63IA3ogyqN9U1JHK/h0vgIwbdfGwLkSiFUhJtQF2DtIW7NT"
  "SzxMZqVJWYwBKDDB1N5irVNcbJ1Lna34K7L8CtYmxXoCMQCFVHc/Nr0JzYYXnFzs"
  "BEGIN PRIVATE KEY"
  "BEGIN EC PRIVATE KEY"
)
# The same two certificates as DER (20 signature bytes each, hex; no NUL or newline byte): a binary that embeds the
# capdev stand-in root or the capdev gate CA in binary form.
DER_HEX=(
  "0d07f81eb9279b4151d1ec8e26f1cc1bea7b72f7"
  "454c40dd8aaf5c2168d359f40f7559a474d8a75f"
)

CAPDEV_TRUST_ROOT=37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4
if [ "${ALLOW_CAPDEV_TRUST_ROOT:-0}" = 1 ]; then
  kept=(); for m in "${MARKERS[@]}"; do [ "$m" = "$CAPDEV_TRUST_ROOT" ] || kept+=("$m"); done; MARKERS=("${kept[@]}")
  echo "NOTE: ALLOW_CAPDEV_TRUST_ROOT=1: the capdev release-log trust-root hash is allowed (capdev builds only)"
fi
# FORMATS §71.197: the capdev sidecar (pb-box-client LOG=capdev, `dev-log`) bakes in the capdev attestation
# root's DER SHA-256 (release/standin-attestation-root.capdev.sha256) and refuses any other root at boot. Only that
# build passes ALLOW_CAPDEV_ATTESTATION_ROOT=1, which drops exactly the hash marker; the root's PEM text and DER stay refused.
# The waiver is honoured only for a binary that is itself a capdev sidecar build, decided from the binary's own compiled
# startup marker (pb-box-client's DEV_LOG_BUILD_MARKER), never from the environment or arguments: with the waiver, a
# binary without that marker (a staging/prod sidecar, box-main, the door) fails the scan.
CAPDEV_ATTESTATION_ROOT_MARKER=7606e409
CAPDEV_SIDECAR_MARKER="pb-box-client: dev-log build (FORMATS 71.197)"
att_waiver=0
if [ "${ALLOW_CAPDEV_ATTESTATION_ROOT:-0}" = 1 ]; then
  att_waiver=1
  kept=(); for m in "${MARKERS[@]}"; do [ "$m" = "$CAPDEV_ATTESTATION_ROOT_MARKER" ] || kept+=("$m"); done; MARKERS=("${kept[@]}")
  echo "NOTE: ALLOW_CAPDEV_ATTESTATION_ROOT=1: the capdev attestation-root hash is allowed (capdev sidecar only)"
fi
# FORMATS §71.197: a `dev-log` build (box-main / pb-box-client `dev-log` feature) carries this text; a staging/prod
# binary never does.
DEV_LOG_MARKER="dev-log build (FORMATS 71.197)"
if [ "${ALLOW_DEV_LOG:-0}" = 1 ]; then
  echo "NOTE: ALLOW_DEV_LOG=1: the dev-log build marker is allowed (capdev builds only)"
else
  MARKERS+=("$DEV_LOG_MARKER")
fi
bad=0
for bin in "$@"; do
  [ -f "$bin" ] && [ -r "$bin" ] && [ -s "$bin" ] \
    || { echo "FAIL: $bin is missing, unreadable or empty; refusing (fail-closed)" >&2; exit 1; }
  if [ "$att_waiver" = 1 ]; then
    rc=0; LC_ALL=C grep -a -q -F -e "$CAPDEV_SIDECAR_MARKER" -- "$bin" || rc=$?
    if [ "$rc" = 1 ]; then
      echo "FAIL: ALLOW_CAPDEV_ATTESTATION_ROOT=1, but $bin is not a capdev sidecar build (no \"$CAPDEV_SIDECAR_MARKER\"); refusing (FORMATS §71.197)" >&2
      bad=1
    elif [ "$rc" != 0 ]; then
      echo "FAIL: grep error $rc on $bin; refusing (fail-closed)" >&2; exit 1
    fi
  fi
  for m in "${MARKERS[@]}"; do
    rc=0; LC_ALL=C grep -a -q -F -e "$m" -- "$bin" || rc=$?
    if [ "$rc" = 0 ]; then
      echo "FAIL: $bin contains stand-in material: \"$m\" (FORMATS §71.192: no stand-in code in a component)" >&2
      bad=1
    elif [ "$rc" != 1 ]; then
      echo "FAIL: grep error $rc on $bin; refusing (fail-closed)" >&2; exit 1
    fi
  done
  for h in "${DER_HEX[@]}"; do
    pat="$(printf '%b' "$(sed 's/../\\x&/g' <<<"$h")")"
    rc=0; LC_ALL=C grep -a -q -F -e "$pat" -- "$bin" || rc=$?
    if [ "$rc" = 0 ]; then
      echo "FAIL: $bin contains a capdev root certificate in DER form ($h) (FORMATS §71.192)" >&2
      bad=1
    elif [ "$rc" != 1 ]; then
      echo "FAIL: grep error $rc on $bin; refusing (fail-closed)" >&2; exit 1
    fi
  done
  [ "$bad" = 1 ] || echo "OK: $bin holds no stand-in material (${#MARKERS[@]} strings, ${#DER_HEX[@]} DER windows)"
done
[ "$bad" = 0 ] || exit 1
