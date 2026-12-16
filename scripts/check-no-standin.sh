#!/usr/bin/env bash
# SPEC "Release flow", FORMATS §71.192: no stand-in code in ANY component. Every environment runs the
# same component binaries (box-main with `nitro` everywhere, caphub-door, pb-box-client); stand-ins are separate
# services and tools outside the component crates that a component reaches only through generic config. Layers:
#   1. (static) no Cargo.toml anywhere declares or enables a feature whose name contains `standin` (any case): a
#      compile-time stand-in switch must never come back;
#   2. (static) no component crate (every crate outside the skipped stand-in directory) holds stand-in code:
#      no *standin* .rs file or directory, no `mod *standin*`, no `#[path = "...standin..."]`;
#   3. (static) every staging/prod box config is AWS-only: scripts/check-release-configs.sh (needs jq; where jq is
#      missing, as in the Rust build image, this layer is skipped with a NOTE unless REQUIRE_CONFIG_CHECK=1: CI's
#      release-scripts job and ci/images/box-eif/build.sh run it with jq);
#   4. cargo tree -e features --target all on the workspace default set and on the EIF set: defence in depth (a
#      resurrected stand-in feature enabled in a release graph) and the test-only features below;
#   5. no `.cargo/config*` may set rustflags / --cfg / profiles, and release builds keep debug-assertions off.
# The built binaries are checked too: scripts/check-binary-no-standin.sh (EIF, capdev box image, door, sidecar builds).
# EIF set: `-p $EIF_PACKAGE --features $EIF_FEATURES`, i.e. exactly what the EIF build (and the capdev box image,
# `ci/images/box-dev`) resolves. Without EIF_PACKAGE it falls back to `-p box-attest-seal --features nitro` (that
# crate's own subtree only).
# (Not `--workspace --features pkg/feat`: cargo 1.94 panics when a member has pkg only as a dev-dependency.)
# Fail-closed: with REQUIRE_EIF=1 (set in CI once the box binary has landed) a missing box-attest-seal or
# unset EIF_PACKAGE is an error.
# Test-only features: the EIF set must also carry none of the features that exist only
# for tests: box-limits harness, box-rulebook testing, box-records test-util, pb-formats vectors, box-aws live,
# box-transport loopback-tests (TCP on loopback: a shipped box-main is vsock only, FORMATS §71.192),
# pb-box-client `dev-log` (the capdev sidecar only, FORMATS §71.197),
# nor any workspace crate's feature named harness / testing / test-util / test-* / vectors. Resolver 2 unifies
# features per selected package set, so a test crate enabling one cannot leak into `-p box-main`; this proves it.
# (The --workspace set is not checked for these: the spec crates enable them there on purpose.)
# Features for capdev builds only (FORMATS §71.197): `dev-log` (box-main's, pb-box-client's, any crate's feature of that name,
# whether or not it is also on the test-only list) is a `dev-log` build's config-supplied-roots path and must never be in a
# staging/prod release set (e.g. `-p box-main --features nitro`), refused exactly like the test-only features. Only
# capdev builds (ci/images/box-eif/Dockerfile with LOG=capdev, `ci/images/box-dev/Dockerfile`, the capdev pb-box-client
# build) pass ALLOW_DEV_LOG=1, which lifts this one rule and nothing else.
# Usage: scripts/check-no-standin.sh                    (all checks)
#        scripts/check-no-standin.sh <cargo tree args...> (layers 1-3, then one explicit feature set)
# Runs from the repository root inside the pinned Rust image (CI container, or the image scripts/cargo.sh uses).
set -euo pipefail
EIF_FEATURES="${EIF_FEATURES:-box-attest-seal/nitro}"
PATTERN='standin|dev[-_]shim'
TEST_ONLY="${TEST_ONLY_FEATURES:-box-limits:harness box-rulebook:testing box-records:test-util pb-formats:vectors box-aws:live box-transport:loopback-tests pb-box-client:dev-log}"

check() {
  local out
  out="$(cargo tree --locked --target all -e normal,build,features --prefix none --format '{p} {f}' "$@")" || {
    echo "FAIL: cargo tree could not resolve release feature set [$*]; refusing (fail-closed)" >&2
    exit 1
  }
  local rc=0
  grep -iE "$PATTERN" <<<"$out" || rc=$?
  if [ "$rc" = 0 ]; then
    echo "FAIL: a stand-in crate or feature is in release feature set [$*] (FORMATS §71.192)" >&2
    exit 1
  elif [ "$rc" != 1 ]; then
    echo "FAIL: grep error $rc while checking [$*]; refusing (fail-closed)" >&2
    exit 1
  fi
  echo "OK: no stand-in crate or feature in [$*]"
  [ "${RELEASE_SET:-0}" = 1 ] || return 0
  # "<pkg> v<ver> (<path>) <f1,f2>" for workspace (path) crates (a repeated one ends in " (*)"); registry crates
  # have no "(path)". Refused: test-only features, and any crate whose manifest is under the workspace's tests/
  # (a test crate itself, whatever its features are called).
  local bad
  bad="$(awk -v listed=" $TEST_ONLY " -v tests="$(pwd -P)/tests/" -v devok="${ALLOW_DEV_LOG:-0}" '
    { sub(/ \(\*\)$/, "") }
    {
      # The path is the "(/...)" field (a proc-macro line adds "(proc-macro)" after it); features, if any, last.
      pi = 0; for (i = 3; i <= NF; i++) if ($i ~ /^\(\//) { pi = i; break }
      if (pi == 0) next
      p = $pi; gsub(/[()]/, "", p)
      if (index(p "/", tests) == 1) print $1 ": test crate (" p ")"
      if (NF <= pi || $NF ~ /^\(/) next
      n = split($NF, f, ",")
      for (i = 1; i <= n; i++) {
        seen++
        # `dev-log` (box-main, pb-box-client, any crate): refused unless ALLOW_DEV_LOG=1, listed or not (FORMATS 71.197).
        if (f[i] == "dev-log") { if (devok != "1") print $1 ": " f[i] " (dev builds only, FORMATS 71.197)"; continue }
        if (index(listed, " " $1 ":" f[i] " ") || f[i] ~ /^(harness|testing|test-util|vectors|test-.*)$/) print $1 ": " f[i]
      }
    }
    # Fail closed: a set in which no feature field was visited proves nothing (a parse or loop-scope regression).
    END { if (seen == 0) print "NOTHING-CHECKED" }' <<<"$out" | sort -u)"
  if [ "$bad" = NOTHING-CHECKED ]; then
    echo "FAIL: no feature field of a workspace crate was checked in release feature set [$*]; nothing checked, refusing (fail-closed)" >&2
    exit 1
  fi
  if [ -n "$bad" ]; then
    echo "$bad"
    echo "FAIL: test-only or capdev-build-only crate(s) or feature(s) in release feature set [$*] (never in a staging/prod box image)" >&2
    exit 1
  fi
  if [ "${ALLOW_DEV_LOG:-0}" = 1 ]; then echo "NOTE: ALLOW_DEV_LOG=1: dev-log allowed in [$*] (capdev dev build only)"; fi
  echo "OK: no test-only crate or feature in [$*]"
}

# Layer 1: no Cargo.toml declares or enables a feature whose name contains `standin` (any case). Comments are ignored.
# Inside a [features] table every line counts (a key or an enabled "dep/feat"); elsewhere a `features = [...]` list
# (inline table or a multi-line array) counts. A dependency merely NAMED like a stand-in is layer 2's / cargo tree's.
no_standin_feature() {
  local bad="" m hits rc
  while IFS= read -r -d "" m; do
    rc=0; hits="$(sed 's/#.*$//' "$m" | awk '
      /^[[:space:]]*\[/ { sec = $0; gsub(/[[:space:]]/, "", sec); infeat = (sec == "[features]"); inarr = 0 }
      { line = tolower($0) }
      infeat && line ~ /standin/ { print FNR ": " $0; next }
      inarr { if (line ~ /standin/) print FNR ": " $0; if (line ~ /\]/) inarr = 0; next }
      line ~ /(^|[^a-z0-9_-])features[[:space:]]*=[[:space:]]*\[/ {
        rest = line; sub(/.*features[[:space:]]*=[[:space:]]*\[/, "", rest)
        if (rest ~ /standin/ && (rest !~ /\]/ || substr(rest, 1, index(rest, "]")) ~ /standin/)) print FNR ": " $0
        if (rest !~ /\]/) inarr = 1
      }')" || rc=$?
    if [ "$rc" != 0 ]; then echo "FAIL: cannot read $m" >&2; exit 1; fi
    [ -z "$hits" ] || bad="$bad$m: $hits"$'\n'
  done < <(find . \( -path ./target -o -path ./.git -o -name node_modules -o -name target \) -prune -o -name Cargo.toml -print0)
  if [ -n "$bad" ]; then
    printf '%s' "$bad"
    echo "FAIL: a Cargo.toml declares or enables a stand-in feature; stand-ins are separate services outside the component crates, never a build switch (FORMATS §71.192)" >&2
    exit 1
  fi
  echo "OK: no Cargo.toml declares or enables a stand-in feature"
}

# Layer 2: no component crate (anything outside the skipped stand-in directory) holds stand-in code: no file or
# directory named *standin* among its sources, no `mod *standin*` and no `#[path = "...standin..."]` in its Rust code.
no_standin_module() {
  local bad="" f rc hits
  while IFS= read -r -d "" f; do bad="$bad$f: stand-in source path"$'\n'; done < <(
    find . \( -path ./target -o -path ./.git -o -path ./local -o -name node_modules -o -name target \) -prune -o \
      -iname '*standin*' \( -name '*.rs' -o -type d \( -path '*/src/*' -o -path '*/tests/*' -o -path '*/examples/*' -o -path '*/benches/*' \) \) -print0)
  while IFS= read -r -d "" f; do
    rc=0; hits="$(grep -niE '^[[:space:]]*(pub(\([a-z:]+\))?[[:space:]]+)?mod[[:space:]]+[a-z0-9_]*standin|#\[path[[:space:]]*=[^]]*standin' "$f")" || rc=$?
    if [ "$rc" = 0 ]; then bad="$bad$f: $hits"$'\n'
    elif [ "$rc" != 1 ]; then echo "FAIL: cannot read $f" >&2; exit 1; fi
  done < <(find . \( -path ./target -o -path ./.git -o -path ./local -o -name node_modules -o -name target \) -prune -o \
      -name '*.rs' -type f -print0)
  if [ -n "$bad" ]; then
    printf '%s' "$bad"
    echo "FAIL: stand-in code in a component crate; it belongs in a separate stand-in service outside the component crates (FORMATS §71.192)" >&2
    exit 1
  fi
  echo "OK: no stand-in module in any component crate"
}

# Layer 3: every staging/prod box config is AWS-only (scripts/check-release-configs.sh; jq).
release_configs() {
  local here; here="$(cd "$(dirname "$0")" && pwd)"
  if command -v jq >/dev/null; then
    "$here/check-release-configs.sh"
  elif [ "${REQUIRE_CONFIG_CHECK:-0}" = 1 ]; then
    echo "FAIL: REQUIRE_CONFIG_CHECK=1 but jq is missing; the release configs cannot be checked" >&2
    exit 1
  else
    echo "NOTE: jq missing here; release configs not checked in this run (CI release-scripts job and box-eif/build.sh do)"
  fi
}

no_standin_feature
no_standin_module
release_configs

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
