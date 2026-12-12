#!/usr/bin/env bash
# SPEC "Release flow": the `local-standin` feature must never be enabled in a release build.
# Resolves the feature graph as the release/EIF build does (no dev-deps; every target platform) and fails
# if any package turns `local-standin` on. Layers:
#   1. this check (cargo tree -e features --target all) on the workspace default set and on the EIF set;
#   2. no `.cargo/config*` may set rustflags / --cfg (a stand-in switched on outside cargo features);
#   3. box-attest-seal refuses to compile with `nitro` + `local-standin` (its compile_error!), exercised by
#      the EIF build, which always enables `box-attest-seal/nitro`;
#   4. the verifier refuses attestations with local_standin == true (FORMATS §10) — the main control.
# EIF set: `-p $EIF_PACKAGE --features $EIF_FEATURES`, i.e. exactly what the EIF build resolves. Without
# EIF_PACKAGE it falls back to `-p box-attest-seal --features nitro` (that crate's own subtree only).
# (Not `--workspace --features pkg/feat`: cargo 1.94 panics when a member has pkg only as a dev-dependency.)
# Fail-closed: with REQUIRE_EIF=1 (set in CI once the box binary has landed) a missing box-attest-seal or
# unset EIF_PACKAGE is an error.
# Test-only features: the EIF set must also carry none of the features that exist only
# for tests: box-limits harness, box-rulebook testing, box-records test-util, pb-formats vectors, box-aws live,
# nor any workspace crate's feature named harness / testing / test-util / test-* / vectors. Resolver 2 unifies
# features per selected package set, so a test crate enabling one cannot leak into `-p box-main`; this proves it.
# (The --workspace set is not checked for these: the spec crates enable them there on purpose.)
# Usage: scripts/check-no-standin.sh                    (all checks)
#        scripts/check-no-standin.sh <cargo tree args...> (one explicit feature set)
# Runs inside the pinned Rust image (CI container, or the image scripts/cargo.sh uses).
set -euo pipefail
EIF_FEATURES="${EIF_FEATURES:-box-attest-seal/nitro}"
PATTERN='(^|[ ,])local-standin([ ,]|$)|"local-standin"'
TEST_ONLY="${TEST_ONLY_FEATURES:-box-limits:harness box-rulebook:testing box-records:test-util pb-formats:vectors box-aws:live}"

check() {
  local out
  out="$(cargo tree --locked --target all -e normal,build,features --prefix none --format '{p} {f}' "$@")" || {
    echo "FAIL: cargo tree could not resolve release feature set [$*]; refusing (fail-closed)" >&2
    exit 1
  }
  local rc=0
  grep -E "$PATTERN" <<<"$out" || rc=$?
  if [ "$rc" = 0 ]; then
    echo "FAIL: local-standin is enabled in release feature set [$*] (SPEC Release flow)" >&2
    exit 1
  elif [ "$rc" != 1 ]; then
    echo "FAIL: grep error $rc while checking [$*]; refusing (fail-closed)" >&2
    exit 1
  fi
  echo "OK: local-standin not enabled in [$*]"
  [ "${RELEASE_SET:-0}" = 1 ] || return 0
  # "<pkg> v<ver> (<path>) <f1,f2>" for workspace (path) crates (a repeated one ends in " (*)"); registry crates
  # have no "(path)". Refused: test-only features, and any crate whose manifest is under the workspace's tests/
  # (a test crate itself, whatever its features are called).
  local bad
  bad="$(awk -v listed=" $TEST_ONLY " -v tests="$(pwd -P)/tests/" '
    { sub(/ \(\*\)$/, "") }
    {
      # The path is the "(/...)" field (a proc-macro line adds "(proc-macro)" after it); features, if any, last.
      pi = 0; for (i = 3; i <= NF; i++) if ($i ~ /^\(\//) { pi = i; break }
      if (pi == 0) next
      p = $pi; gsub(/[()]/, "", p)
      if (index(p "/", tests) == 1) print $1 ": test crate (" p ")"
      if (NF <= pi || $NF ~ /^\(/) next
      n = split($NF, f, ",")
      for (i = 1; i <= n; i++)
        if (index(listed, " " $1 ":" f[i] " ") || f[i] ~ /^(harness|testing|test-util|vectors|test-.*)$/) print $1 ": " f[i]
    }' <<<"$out" | sort -u)"
  if [ -n "$bad" ]; then
    echo "$bad"
    echo "FAIL: test-only crate(s) or feature(s) in release feature set [$*] (never in the box image)" >&2
    exit 1
  fi
  echo "OK: no test-only crate or feature in [$*]"
}

if [ "$#" -gt 0 ]; then RELEASE_SET=1 check "$@"; exit 0; fi

while IFS= read -r -d "" cfg; do
  rc=0; grep -nE "rustflags|--cfg" "$cfg" || rc=$?
  if [ "$rc" = 0 ]; then
    echo "FAIL: $cfg sets rustflags/--cfg; release builds take flags only from the build definition" >&2
    exit 1
  elif [ "$rc" != 1 ]; then
    echo "FAIL: cannot read $cfg" >&2
    exit 1
  fi
done < <(find . -path ./target -prune -o \( -path "*/.cargo/config" -o -path "*/.cargo/config.toml" \) -print0)

# Release builds keep debug_assertions OFF (box-records' TrustedNow review): box-records' test-util
# refuses to compile only when they are off, so a release with them on could carry test helpers. This script runs
# inside the EIF Dockerfile's build step, so the environment checked here is the real build environment.
case "${CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS:-}" in
  ""|false) ;;
  *) echo "FAIL: CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=$CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS turns debug assertions on in release" >&2; exit 1 ;;
esac
for v in RUSTFLAGS CARGO_BUILD_RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS; do
  case "${!v:-}" in *debug-assertions*|*debug_assertions*) echo "FAIL: $v sets debug-assertions (release builds keep them off)" >&2; exit 1 ;; esac
done
# Cargo.toml (profiles count only at the workspace root): debug-assertions may be on only in the `dev`/`test` profiles.
if [ -f Cargo.toml ]; then
  bad="$(awk '
    /^[[:space:]]*\[/ { sec = $0; gsub(/[[:space:]]/, "", sec); next }
    /^[[:space:]]*debug-assertions[[:space:]]*=/ {
      v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*(#.*)?$/, "", v)
      if (v != "false" && sec !~ /^\[profile\.(dev|test)(\.|\])/) print sec " " $0
    }
    /debug-assertions[[:space:]]*=[[:space:]]*true/ && /\{/ { print "inline table: " $0 }' Cargo.toml)"
  [ -z "$bad" ] || { echo "$bad"; echo "FAIL: Cargo.toml turns debug-assertions on outside the dev/test profiles" >&2; exit 1; }
fi
# Profiles come from Cargo.toml only: a .cargo/config profile section could change the release profile unseen.
while IFS= read -r -d "" cfg; do
  rc=0; grep -nE '^[[:space:]]*\[profile|debug-assertions' "$cfg" || rc=$?
  if [ "$rc" = 0 ]; then echo "FAIL: $cfg sets a profile; release profiles come from Cargo.toml only" >&2; exit 1
  elif [ "$rc" != 1 ]; then echo "FAIL: cannot read $cfg" >&2; exit 1; fi
done < <(find . -path ./target -prune -o \( -path "*/.cargo/config" -o -path "*/.cargo/config.toml" \) -print0)
echo "OK: release profile keeps debug-assertions off"

check --workspace
meta="$(cargo metadata --locked --format-version 1)"
if grep -q '"name":"box-attest-seal"' <<<"$meta"; then
  if [ -n "${EIF_PACKAGE:-}" ]; then
    RELEASE_SET=1 check -p "$EIF_PACKAGE" --features "$EIF_FEATURES"
  elif [ "${REQUIRE_EIF:-0}" = 1 ]; then
    echo "FAIL: REQUIRE_EIF=1 but EIF_PACKAGE (the box binary crate) is not set" >&2
    exit 1
  else
    RELEASE_SET=1 check -p box-attest-seal --features nitro
    echo "NOTE: EIF_PACKAGE unset; checked box-attest-seal's own subtree only"
  fi
elif [ "${REQUIRE_EIF:-0}" = 1 ]; then
  echo "FAIL: box-attest-seal not found but REQUIRE_EIF=1; the EIF feature set cannot be checked" >&2
  exit 1
else
  echo "FAIL: box-attest-seal not in the dependency graph; the EIF feature set cannot be checked" >&2; exit 1
fi
