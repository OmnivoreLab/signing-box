#!/usr/bin/env bash
# Regression tests for scripts/check-no-standin.sh.
# Rule covered: SPEC "Release flow" / SESSIONS caphub-box-attestation-seal: `local-standin` is never in a
# release build. Each case builds a tiny offline workspace (path dependencies only) with a `box-attest-seal`
# stand-in crate and a `boxbin` crate, runs the guard on it, and checks the exit status.
# Runs inside the pinned Rust image, no network needed:  scripts/test-standin-guard.sh
set -euo pipefail
GUARD="$(cd "$(dirname "$0")" && pwd)/check-no-standin.sh"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
export CARGO_TARGET_DIR="$WORK/target"
pass=0; failed=0

# case <name> <expect: pass|fail> <env assignments or -> <seal [features] body> <boxbin manifest tail> [extra]
case_() {
  local name="$1" expect="$2" envs="$3" seal_features="$4" boxbin_tail="$5" extra="${6:-}"
  local d="$WORK/$name"
  mkdir -p "$d/crates/box-attest-seal/src" "$d/crates/boxbin/src"
  printf '[workspace]\nresolver = "2"\nmembers = ["crates/box-attest-seal", "crates/boxbin"]\n' > "$d/Cargo.toml"
  printf '[package]\nname = "box-attest-seal"\nversion = "0.1.0"\nedition = "2021"\n[features]\n%s\n' "$seal_features" \
    > "$d/crates/box-attest-seal/Cargo.toml"
  : > "$d/crates/box-attest-seal/src/lib.rs"
  printf '[package]\nname = "boxbin"\nversion = "0.1.0"\nedition = "2021"\n%s\n' "$boxbin_tail" > "$d/crates/boxbin/Cargo.toml"
  echo 'fn main() {}' > "$d/crates/boxbin/src/main.rs"
  if [ "$extra" = rustflags ]; then mkdir -p "$d/.cargo"; printf '[build]\nrustflags = ["--cfg", "local_standin"]\n' > "$d/.cargo/config.toml"; fi
  if [ "$extra" = testcrate ]; then
    printf '[workspace]\nresolver = "2"\nmembers = ["crates/box-attest-seal", "crates/boxbin", "crates/spec"]\n' > "$d/Cargo.toml"
    mkdir -p "$d/crates/spec/src"; : > "$d/crates/spec/src/lib.rs"
    printf '[package]\nname = "spec"\nversion = "0.1.0"\nedition = "2021"\n[dev-dependencies]\nbox-attest-seal = { path = "../box-attest-seal", features = ["local-standin"] }\n' > "$d/crates/spec/Cargo.toml"
  fi
  if [ "$extra" = limits ] || [ "$extra" = limits-spec ]; then
    # A box-limits stand-in with its test-only `harness` feature (never in the box image).
    mkdir -p "$d/crates/box-limits/src"; : > "$d/crates/box-limits/src/lib.rs"
    printf '[package]\nname = "box-limits"\nversion = "0.1.0"\nedition = "2021"\n[features]\nharness = []\nfast = []\n' > "$d/crates/box-limits/Cargo.toml"
    local members='"crates/box-attest-seal", "crates/boxbin", "crates/box-limits"'
    if [ "$extra" = limits-spec ]; then
      # The spec crate turns harness on through a NORMAL dependency: resolver 2 must keep it out of -p boxbin.
      mkdir -p "$d/crates/spec/src"; : > "$d/crates/spec/src/lib.rs"
      printf '[package]\nname = "spec"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nbox-limits = { path = "../box-limits", features = ["harness"] }\n' > "$d/crates/spec/Cargo.toml"
      members="$members, \"crates/spec\""
    fi
    printf '[workspace]\nresolver = "2"\nmembers = [%s]\n' "$members" > "$d/Cargo.toml"
  fi
  if [ "$extra" = testsupport ]; then
    # A test-support crate under tests/ (no test-ish feature name at all): it must not be in the release graph.
    mkdir -p "$d/tests/support/src"; : > "$d/tests/support/src/lib.rs"
    printf '[package]\nname = "support"\nversion = "0.1.0"\nedition = "2021"\n' > "$d/tests/support/Cargo.toml"
    printf '[workspace]\nresolver = "2"\nmembers = ["crates/box-attest-seal", "crates/boxbin", "tests/support"]\n' > "$d/Cargo.toml"
  fi
  if [ "$extra" = testmacro ]; then
    # A proc-macro test crate under tests/ ("(proc-macro)" follows the path in cargo tree's output).
    mkdir -p "$d/tests/mac/src"; printf 'use proc_macro::TokenStream;\n#[proc_macro]\npub fn m(t: TokenStream) -> TokenStream { t }\n' > "$d/tests/mac/src/lib.rs"
    printf '[package]\nname = "mac"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n[features]\nextra = []\n' > "$d/tests/mac/Cargo.toml"
    printf '[workspace]\nresolver = "2"\nmembers = ["crates/box-attest-seal", "crates/boxbin", "tests/mac"]\n' > "$d/Cargo.toml"
  fi
  if [ "$extra" = no-seal ]; then
    printf '[workspace]\nresolver = "2"\nmembers = ["crates/boxbin"]\n' > "$d/Cargo.toml"; rm -rf "$d/crates/box-attest-seal"
  fi
  case "$extra" in
    prof-on) printf '[profile.release]\ndebug-assertions = true\n' >> "$d/Cargo.toml" ;;
    prof-pkg) printf '[profile.release.package.boxbin]\ndebug-assertions = true\n' >> "$d/Cargo.toml" ;;
    prof-inline) printf '[profile]\nrelease = { debug-assertions = true }\n' >> "$d/Cargo.toml" ;;
    prof-off-ok) printf '[profile.release]\nopt-level = 3\ndebug-assertions = false\n[profile.dev]\ndebug-assertions = true\n' >> "$d/Cargo.toml" ;;
    cfg-profile) mkdir -p "$d/.cargo"; printf '[profile.release]\nopt-level = 3\n' > "$d/.cargo/config.toml" ;;
  esac
  (cd "$d" && cargo generate-lockfile --offline -q)
  local rc=0
  (cd "$d" && if [ "$envs" = - ]; then "$GUARD"; else env $envs "$GUARD"; fi) >"$d.log" 2>&1 || rc=$?
  # A refusal must be the guard's own: exit 1 with a "FAIL:" line (the guard wraps cargo errors/panics).
  local got=pass
  if [ "$rc" != 0 ]; then
    if [ "$rc" = 1 ] && grep -q '^FAIL: ' "$d.log"; then got=fail; else got="error(rc=$rc)"; fi
  fi
  if [ "$got" = "$expect" ]; then pass=$((pass+1)); echo "ok   $name ($expect)"
  else failed=$((failed+1)); echo "FAIL $name: expected $expect, got $got"; sed 's/^/     | /' "$d.log"; fi
}

SEAL='nitro = []
local-standin = []'
DEP='box-attest-seal = { path = "../box-attest-seal"'

case_ normal-dep-enables-standin   fail - "$SEAL" "[dependencies]
$DEP, features = [\"local-standin\"] }"
case_ build-dep-enables-standin    fail - "$SEAL" "[build-dependencies]
$DEP, features = [\"local-standin\"] }"
case_ dev-dep-only-is-allowed      pass - "$SEAL" "[dev-dependencies]
$DEP, features = [\"local-standin\"] }"
case_ other-target-dep-enables     fail - "$SEAL" "[target.'cfg(target_env = \"musl\")'.dependencies]
$DEP, features = [\"local-standin\"] }"
case_ alias-default-feature        fail - "$SEAL" "[features]
default = [\"fake\"]
fake = [\"box-attest-seal/local-standin\"]
[dependencies]
$DEP }"
case_ decoy-feature-name-is-ok     pass - "nitro = []
local-standin = []
local-standin-docs = []" "[dependencies]
$DEP, features = [\"local-standin-docs\"] }"
case_ nitro-implies-standin-eif    fail "EIF_PACKAGE=boxbin" "nitro = [\"local-standin\"]
local-standin = []" "[dependencies]
$DEP }"
case_ clean-eif-required           pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }"
case_ spec-crate-dev-dep-eif-set  pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }" testcrate
case_ eif-package-lacks-seal-dep  fail "EIF_PACKAGE=boxbin" "$SEAL" "[dev-dependencies]
$DEP }"
case_ require-eif-needs-package    fail "REQUIRE_EIF=1" "$SEAL" "[dependencies]
$DEP }"
case_ require-eif-seal-missing     fail "REQUIRE_EIF=1" "$SEAL" "" no-seal
case_ rustflags-config-refused     fail - "$SEAL" "[dependencies]
$DEP }" rustflags
# Test-only features in the release (EIF) set.
LIM='box-limits = { path = "../box-limits"'
case_ harness-in-eif-set           fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
$LIM, features = [\"harness\"] }" limits
case_ harness-via-default-alias    fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[features]
default = [\"x\"]
x = [\"box-limits/harness\"]
[dependencies]
$DEP }
$LIM }" limits
case_ other-limits-feature-is-ok   pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
$LIM, features = [\"fast\"] }" limits
case_ spec-crate-harness-no-leak   pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
$LIM }" limits-spec
case_ generic-testing-feature      fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "nitro = []
local-standin = []
testing = []" "[dependencies]
$DEP, features = [\"testing\"] }"
case_ generic-test-star-feature    fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "nitro = []
local-standin = []
test-fixtures = []" "[dependencies]
$DEP, features = [\"test-fixtures\"] }"
case_ test-crate-in-eif-set        fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
support = { path = \"../../tests/support\" }" testsupport
case_ test-crate-dev-dep-is-ok     pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
[dev-dependencies]
support = { path = \"../../tests/support\" }" testsupport
case_ proc-macro-test-crate        fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
mac = { path = \"../../tests/mac\", features = [\"extra\"] }" testmacro
# Release builds keep debug_assertions off (box-records' test-util compile_error! depends on it).
CLEAN="[dependencies]
$DEP }"
case_ release-debug-assertions-on  fail - "$SEAL" "$CLEAN" prof-on
case_ release-pkg-debug-assertions fail - "$SEAL" "$CLEAN" prof-pkg
case_ release-inline-table         fail - "$SEAL" "$CLEAN" prof-inline
case_ release-off-dev-on-is-ok     pass - "$SEAL" "$CLEAN" prof-off-ok
case_ cargo-config-profile         fail - "$SEAL" "$CLEAN" cfg-profile
case_ env-profile-debug-assertions fail "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true" "$SEAL" "$CLEAN"
case_ env-profile-false-is-ok      pass "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=false" "$SEAL" "$CLEAN"
case_ rustflags-debug-assertions   fail "RUSTFLAGS=-Cdebug-assertions=on" "$SEAL" "$CLEAN"

echo "standin guard tests: $pass passed, $failed failed"
[ "$failed" = 0 ]
