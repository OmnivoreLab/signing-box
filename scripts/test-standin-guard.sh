#!/usr/bin/env bash
# Regression tests for scripts/check-no-standin.sh (permanent negative tests; FORMATS §71.192).
# Rules covered: no Cargo.toml declares or enables a feature whose name contains `standin` (a stand-in is never a
# build switch), no stand-in module in a component crate (anything outside the skipped stand-in directory), plus the
# release-set rules (test-only features, rustflags, debug-assertions). Each case builds a tiny offline workspace (path
# dependencies only) with a `box-attest-seal` crate and a `boxbin` crate, runs the guard on it, and checks the exit
# status. The staging/prod config rules have their own tests (scripts/test-release-configs.sh).
# Runs inside the pinned Rust image, no network needed:  scripts/test-standin-guard.sh
set -euo pipefail
GUARD="$(cd "$(dirname "$0")" && pwd)/check-no-standin.sh"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
export CARGO_TARGET_DIR="$WORK/target"
pass=0; failed=0

# case <name> <expect: pass|fail> <env assignments or -> <seal [features] body> <boxbin manifest tail> [extra]
case_() {
  local name="$1" expect="$2" envs="$3" seal_features="$4" boxbin_tail="$5" extra="${6:-}"
  # extra "args:<words>" runs the guard with those arguments (one explicit release set) instead of none.
  local gargs=""; case "$extra" in args:*) gargs="${extra#args:}"; extra="" ;; esac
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
    printf '[package]\nname = "spec"\nversion = "0.1.0"\nedition = "2021"\n[dev-dependencies]\nbox-attest-seal = { path = "../box-attest-seal", features = ["nitro"] }\n' > "$d/crates/spec/Cargo.toml"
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
  if [ "$extra" = transport ]; then
    # A box-transport crate with its test-only `loopback-tests` feature (TCP on loopback; never in a shipped box-main).
    mkdir -p "$d/crates/box-transport/src"; : > "$d/crates/box-transport/src/lib.rs"
    printf '[package]\nname = "box-transport"\nversion = "0.1.0"\nedition = "2021"\n[features]\nloopback-tests = []\n' > "$d/crates/box-transport/Cargo.toml"
    printf '[workspace]\nresolver = "2"\nmembers = ["crates/box-attest-seal", "crates/boxbin", "crates/box-transport"]\n' > "$d/Cargo.toml"
  fi
  if [ "$extra" = devlog ]; then
    # A box-main crate with its `dev-log` feature (FORMATS §71.197: capdev builds only).
    mkdir -p "$d/crates/box-main/src"; : > "$d/crates/box-main/src/lib.rs"
    printf '[package]\nname = "box-main"\nversion = "0.1.0"\nedition = "2021"\n[features]\nnitro = []\ndev-log = []\n' > "$d/crates/box-main/Cargo.toml"
    printf '[workspace]\nresolver = "2"\nmembers = ["crates/box-attest-seal", "crates/boxbin", "crates/box-main"]\n' > "$d/Cargo.toml"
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
    modfile) : > "$d/crates/box-attest-seal/src/standin.rs" ;;
    moddecl) echo "pub mod nsm_standin {}" > "$d/crates/box-attest-seal/src/lib.rs" ;;
    localmod) mkdir -p "$d/local/nsm-standin/src"; : > "$d/local/nsm-standin/src/standin.rs" ;;
  esac
  case "$extra" in
    prof-on) printf '[profile.release]\ndebug-assertions = true\n' >> "$d/Cargo.toml" ;;
    prof-pkg) printf '[profile.release.package.boxbin]\ndebug-assertions = true\n' >> "$d/Cargo.toml" ;;
    prof-inline) printf '[profile]\nrelease = { debug-assertions = true }\n' >> "$d/Cargo.toml" ;;
    prof-off-ok) printf '[profile.release]\nopt-level = 3\ndebug-assertions = false\n[profile.dev]\ndebug-assertions = true\n' >> "$d/Cargo.toml" ;;
    cfg-profile) mkdir -p "$d/.cargo"; printf '[profile.release]\nopt-level = 3\n' > "$d/.cargo/config.toml" ;;
  esac
  (cd "$d" && cargo generate-lockfile --offline -q)
  local rc=0
  (cd "$d" && if [ "$envs" = - ]; then "$GUARD" $gargs; else env $envs "$GUARD" $gargs; fi) >"$d.log" 2>&1 || rc=$?
  # A refusal must be the guard's own: exit 1 with a "FAIL:" line (the guard wraps cargo errors/panics).
  local got=pass
  if [ "$rc" != 0 ]; then
    if [ "$rc" = 1 ] && grep -q '^FAIL: ' "$d.log"; then got=fail; else got="error(rc=$rc)"; fi
  fi
  if [ "$got" = "$expect" ]; then pass=$((pass+1)); echo "ok   $name ($expect)"
  else failed=$((failed+1)); echo "FAIL $name: expected $expect, got $got"; sed 's/^/     | /' "$d.log"; fi
}

SEAL='nitro = []'
DEP='box-attest-seal = { path = "../box-attest-seal"'
CLEAN="[dependencies]
$DEP }"

# Layer 1: no Cargo.toml declares or enables a feature whose name contains `standin` (FORMATS §71.192), wherever and
# however spelled.
case_ seal-declares-standin        fail - "nitro = []
local-standin = []" "$CLEAN"
case_ quoted-declaration           fail - "nitro = []
\"local-standin\" = []" "$CLEAN"
case_ underscore-declaration       fail - "nitro = []
local_standin = []" "$CLEAN"
case_ any-standin-name             fail - "nitro = []
nsm-standin-socket = []" "$CLEAN"
case_ mixed-case-name              fail - "nitro = []
StandIn = []" "$CLEAN"
case_ boxbin-declares-standin      fail - "$SEAL" "[features]
local-standin = []
$CLEAN"
case_ feature-alias-references     fail - "nitro = []
local-standin = []" "[features]
default = [\"fake\"]
fake = [\"box-attest-seal/local-standin\"]
$CLEAN"
case_ dev-dep-enabling-is-refused  fail - "nitro = []
local-standin = []" "[dev-dependencies]
$DEP, features = [\"local-standin\"] }"
case_ comment-mention-is-ok        pass - "$SEAL
# local-standin was removed (FORMATS 71.192)" "$CLEAN"
# Layer 2: no stand-in module in a component crate (anything outside the skipped stand-in directory).
case_ standin-module-file          fail - "$SEAL" "$CLEAN" modfile
case_ standin-mod-declaration      fail - "$SEAL" "$CLEAN" moddecl
case_ local-service-module-is-ok   pass - "$SEAL" "$CLEAN" localmod
# Staging/prod config rules: scripts/check-release-configs.sh and its own negative tests (scripts/test-release-configs.sh).

# Release (EIF) feature set.
case_ clean-eif-required           pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "$CLEAN"
case_ spec-crate-dev-dep-eif-set   pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "$CLEAN" testcrate
case_ eif-package-lacks-seal-dep   fail "EIF_PACKAGE=boxbin" "$SEAL" "[dev-dependencies]
$DEP }"
case_ require-eif-needs-package    fail "REQUIRE_EIF=1" "$SEAL" "$CLEAN"
case_ require-eif-seal-missing     fail "REQUIRE_EIF=1" "$SEAL" "" no-seal
case_ rustflags-config-refused     fail - "$SEAL" "$CLEAN" rustflags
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
testing = []" "[dependencies]
$DEP, features = [\"testing\"] }"
case_ generic-test-star-feature    fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "nitro = []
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
# box-transport loopback-tests (TCP) never reaches the EIF set; enabling it from dev-dependencies only is fine.
TR='box-transport = { path = "../box-transport"'
case_ loopback-tests-in-eif-set    fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
$TR, features = [\"loopback-tests\"] }" transport
case_ loopback-tests-dev-dep-is-ok pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
$TR }
[dev-dependencies]
$TR, features = [\"loopback-tests\"] }" transport
# box-main `dev-log` (FORMATS §71.197) never reaches a staging/prod release set; only ALLOW_DEV_LOG=1 (capdev builds) lifts
# that one rule; a dev-dependency enabling it is fine.
BM='box-main = { path = "../box-main"'
case_ dev-log-in-eif-set           fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
$BM, features = [\"dev-log\"] }" devlog
case_ dev-log-via-default-alias    fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[features]
default = [\"x\"]
x = [\"box-main/dev-log\"]
[dependencies]
$DEP }
$BM }" devlog
case_ dev-log-allowed-for-capdev   pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin ALLOW_DEV_LOG=1" "$SEAL" "[dependencies]
$DEP }
$BM, features = [\"dev-log\"] }" devlog
case_ dev-log-dev-dep-is-ok        pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
$BM }
[dev-dependencies]
$BM, features = [\"dev-log\"] }" devlog
# Loop scope (a regression once accepted every test-only feature): the guard visits EVERY feature field. cargo tree
# lists a crate's features sorted (here with `nitro` from EIF_FEATURES), so a test-only feature is refused FIRST
# (harness < nitro), in the MIDDLE and LAST of the list, and next to an allowed `dev-log` (ALLOW_DEV_LOG=1 lifts the
# `dev-log` rule only, never the test-only one). A release set with no feature field at all is refused: nothing checked.
case_ test-only-first              fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "harness = []
nitro = []
zzz-a = []" "[dependencies]
$DEP, features = [\"harness\", \"zzz-a\"] }"
case_ test-only-middle             fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "aaa-a = []
nitro = []
testing = []
zzz-a = []" "[dependencies]
$DEP, features = [\"aaa-a\", \"testing\", \"zzz-a\"] }"
case_ test-only-last               fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "aaa-a = []
aaa-b = []
nitro = []
test-util = []" "[dependencies]
$DEP, features = [\"aaa-a\", \"aaa-b\", \"test-util\"] }"
case_ no-feature-field-at-all      fail - "" "[dependencies]
$DEP }" "args:-p boxbin"
# ...and refused for that reason (a refusal for anything else would hide a guard that checks nothing).
if grep -q "nothing checked" "$WORK/no-feature-field-at-all.log"; then echo "ok   no-feature-field-at-all says: nothing checked"; pass=$((pass + 1))
else echo "FAIL no-feature-field-at-all: refused, but not as 'nothing checked'"; failed=$((failed + 1)); fi
case_ one-plain-feature-field-ok   pass - "plain = []" "[dependencies]
$DEP, features = [\"plain\"] }" "args:-p boxbin"
case_ test-only-next-to-dev-log    fail "REQUIRE_EIF=1 EIF_PACKAGE=boxbin ALLOW_DEV_LOG=1" "dev-log = []
nitro = []
testing = []" "[dependencies]
$DEP, features = [\"dev-log\", \"testing\"] }"
case_ dev-log-alone-allowed-ok     pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin ALLOW_DEV_LOG=1" "dev-log = []
nitro = []
zzz-a = []" "[dependencies]
$DEP, features = [\"dev-log\", \"zzz-a\"] }"
case_ other-box-main-feature-ok    pass "REQUIRE_EIF=1 EIF_PACKAGE=boxbin" "$SEAL" "[dependencies]
$DEP }
$BM, features = [\"nitro\"] }" devlog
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
