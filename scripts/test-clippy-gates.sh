#!/usr/bin/env bash
# Self-test of the PRIMARY gate for the gated constructors (FORMATS §67.15, §71.13): the repository's clippy.toml
# `disallowed-methods`, run by clippy on a throwaway workspace with stand-in `box-records` and `pb-formats` crates
# (same module paths as the real ones). Each case is a user crate; it must fail `cargo clippy -D warnings` with
# clippy::disallowed_methods, or pass where an item-level allow (or no call) makes it legal.
# Clippy only WARNS (exit 0, even under -D warnings) when a clippy.toml path does not resolve, so every run here must
# be free of that warning, and a last case lints a call against the REAL box-records / pb-formats crates: if either
# path drifts (module renamed, type moved) the gate would go silently dead, and this test fails instead.
# Needs clippy (CI lint job, after the workspace clippy step has fetched the dependencies; the pb-rust-tools image
# locally); no network.
# Usage: scripts/test-clippy-gates.sh
set -euo pipefail
# A CLIPPY_CONF_DIR would make clippy read another config than the root clippy.toml: refused here,
# in the lint job that runs the workspace clippy.
[ -z "${CLIPPY_CONF_DIR:-}" ] || { echo "FAIL: CLIPPY_CONF_DIR is set ($CLIPPY_CONF_DIR); clippy must read the root clippy.toml" >&2; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
export CARGO_TARGET_DIR="$W/target"
export CARGO_TERM_COLOR=never # CI sets `always`; the greps below read plain text
pass=0; failed=0
ok()  { pass=$((pass+1)); echo "ok   $1"; }
bad() { failed=$((failed+1)); echo "FAIL $1"; }

mkdir -p "$W/ws/box-records/src" "$W/ws/pb-formats/src" "$W/ws/user/src" "$W/ws/mac/src" "$W/ws/pm/src"
cp "$SRC/clippy.toml" "$W/ws/clippy.toml"
printf '[workspace]\nresolver = "2"\nmembers = ["box-records", "pb-formats", "user", "mac", "pm"]\n' > "$W/ws/Cargo.toml"
# mac: a macro_rules crate, pm: a proc-macro crate; both expand to the gated call in the user crate.
printf '[package]\nname = "mac"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nbox-records = { path = "../box-records" }\n' \
  > "$W/ws/mac/Cargo.toml"
printf '#[doc(hidden)]\npub use box_records as __br;\n#[macro_export]\nmacro_rules! mk { () => { $crate::__br::VersionSnapshot::new(7) } }\n' \
  > "$W/ws/mac/src/lib.rs"
printf '[package]\nname = "pm"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n' > "$W/ws/pm/Cargo.toml"
printf 'extern crate proc_macro;\n#[proc_macro]\npub fn mk(_: proc_macro::TokenStream) -> proc_macro::TokenStream {\n    "box_records::VersionSnapshot::new(9)".parse().unwrap()\n}\n' \
  > "$W/ws/pm/src/lib.rs"
printf '[package]\nname = "pb-formats"\nversion = "0.1.0"\nedition = "2021"\n' > "$W/ws/pb-formats/Cargo.toml"
cat > "$W/ws/pb-formats/src/lib.rs" <<'EOS'
pub mod time {
    #[derive(Clone, Copy, Debug)]
    pub struct TrustedNow(u64);
    impl TrustedNow {
        pub const fn from_trusted_clock(ms: u64) -> Self { Self(ms) }
        pub const fn ms(self) -> u64 { self.0 }
    }
}
pub use time::TrustedNow;
EOS
printf '[package]\nname = "box-records"\nversion = "0.1.0"\nedition = "2021"\n' > "$W/ws/box-records/Cargo.toml"
cat > "$W/ws/box-records/src/lib.rs" <<'EOS'
pub mod signers {
    #[derive(Debug)]
    pub struct VersionSnapshot(u64);
    impl VersionSnapshot {
        pub fn new(log_seq: u64) -> Self { VersionSnapshot(log_seq) }
        pub fn log_seq(&self) -> u64 { self.0 }
    }
}
pub use signers::VersionSnapshot;
EOS
USER_TOML='[package]\nname = "user"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nbox-records = { path = "../box-records" }\npb-formats = { path = "../pb-formats" }\nmac = { path = "../mac" }\npm = { path = "../pm" }\n'
# shellcheck disable=SC2059 # USER_TOML is our own format string
printf "$USER_TOML" > "$W/ws/user/Cargo.toml"
: > "$W/ws/user/src/lib.rs"
(cd "$W/ws" && cargo generate-lockfile --offline -q)

# The diagnostic itself (never the echoed source of an `#[allow(clippy::disallowed_methods)]` line), and the config
# warnings clippy emits without failing: an unresolvable path, a wrong kind of item, an unreadable/ignored config.
REFUSED='use of a disallowed method `'
CONFIG_WARN='does not refer to|expected an? [a-z ]+, found|configuration file|will be ignored'

# verdict <out> <rc>: refused | allowed | config-warning | error(rc=N)
verdict() {
  if grep -qE "$CONFIG_WARN" "$1"; then echo config-warning
  elif [ "$2" = 0 ]; then echo allowed
  elif grep -qF "$REFUSED" "$1"; then echo refused
  else echo "error(rc=$2)"; fi
}

# case <name> <expect: refused|allowed> <user lib.rs> [--all-targets]
case_() {
  local name="$1" expect="$2" code="$3" all="${4:-}" rc=0
  printf '%s\n' "$code" > "$W/ws/user/src/lib.rs"
  (cd "$W/ws" && cargo clippy --offline -q -p user ${all:+--all-targets} -- -D warnings) >"$W/out.txt" 2>&1 || rc=$?
  local got; got="$(verdict "$W/out.txt" "$rc")"
  if [ "$got" = "$expect" ]; then ok "$name ($expect)"; else bad "$name: expected $expect, got $got"; sed 's/^/     | /' "$W/out.txt" | head -20; fi
}

case_ no-call                       allowed 'pub fn f(s: &box_records::VersionSnapshot) -> u64 { s.log_seq() }'
case_ snapshot-via-reexport         refused 'pub fn f() -> box_records::VersionSnapshot { box_records::VersionSnapshot::new(1) }'
case_ snapshot-full-path            refused 'pub fn f() -> box_records::VersionSnapshot { box_records::signers::VersionSnapshot::new(1) }'
case_ snapshot-renamed-import       refused 'use box_records::VersionSnapshot as V;
pub fn f() -> V { V::new(1) }'
case_ snapshot-type-alias           refused 'type V = box_records::VersionSnapshot;
pub fn f() -> V { V::new(1) }'
case_ snapshot-via-macro            refused 'macro_rules! mk { ($t:path) => { <$t>::new(1) } }
pub fn f() -> box_records::VersionSnapshot { mk!(box_records::VersionSnapshot) }'
case_ snapshot-self-in-trait-impl   refused 'pub trait Mk { fn mk() -> Self; }
impl Mk for box_records::VersionSnapshot { fn mk() -> Self { Self::new(1) } }'
case_ snapshot-fn-reference         refused 'pub fn f() -> fn(u64) -> box_records::VersionSnapshot { box_records::VersionSnapshot::new }'
case_ trusted-now-call              refused 'pub fn f() -> pb_formats::TrustedNow { pb_formats::TrustedNow::from_trusted_clock(1) }'
case_ trusted-now-const-context     refused 'pub const T: pb_formats::time::TrustedNow = pb_formats::time::TrustedNow::from_trusted_clock(1);'
case_ trusted-now-static            refused 'pub static T: pb_formats::time::TrustedNow = pb_formats::time::TrustedNow::from_trusted_clock(1);'
case_ item-level-allow              allowed '#[allow(clippy::disallowed_methods)] // §71.13: a listed file
pub fn f() -> box_records::VersionSnapshot { box_records::VersionSnapshot::new(1) }'
case_ allow-covers-only-its-item    refused '#[allow(clippy::disallowed_methods)]
pub fn f() -> box_records::VersionSnapshot { box_records::VersionSnapshot::new(1) }
pub fn g() -> box_records::VersionSnapshot { box_records::VersionSnapshot::new(2) }'
case_ test-module-is-linted         refused 'pub fn f() {}
#[cfg(test)]
mod tests { #[test] fn t() { let _ = box_records::VersionSnapshot::new(1); } }' --all-targets
case_ test-module-with-allow        allowed 'pub fn f() {}
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests { #[test] fn t() { let _ = box_records::VersionSnapshot::new(1); } }' --all-targets
# Expansions of another crate's macros (many clippy lints skip external macros; this one must not).
case_ snapshot-via-external-macro   refused 'pub fn f() -> box_records::VersionSnapshot { mac::mk!() }'
case_ snapshot-via-proc-macro       refused 'pub fn f() -> box_records::VersionSnapshot { pm::mk!() }'
# Targets other than lib/tests that `--all-targets` (the CI lint job) also lints.
mkdir -p "$W/ws/user/examples"
printf 'fn main() { let _ = box_records::VersionSnapshot::new(1); }\n' > "$W/ws/user/examples/e.rs"
case_ snapshot-in-example           refused 'pub fn f() {}' --all-targets
rm -r "$W/ws/user/examples"
printf 'fn main() { let _ = box_records::VersionSnapshot::new(1); }\n' > "$W/ws/user/build.rs"
# shellcheck disable=SC2059
printf "$USER_TOML"'[build-dependencies]\nbox-records = { path = "../box-records" }\n' > "$W/ws/user/Cargo.toml"
case_ snapshot-in-build-script      refused 'pub fn f() {}'
rm "$W/ws/user/build.rs"
# shellcheck disable=SC2059
printf "$USER_TOML" > "$W/ws/user/Cargo.toml"

# The config-warning detector works: a misspelled path makes clippy warn and PASS (rc 0, the silent-dead-gate
# hazard), which every case above would report as config-warning rather than allowed.
cp "$W/ws/clippy.toml" "$W/clippy.toml.real"
sed 's/signers::VersionSnapshot::new/signers::VersionSnaphot::new/' "$W/clippy.toml.real" > "$W/ws/clippy.toml"
grep -q VersionSnaphot "$W/ws/clippy.toml" || bad "misspelling sentinel: sed did not apply"
case_ misspelled-config-path-detected config-warning 'pub fn f() {}'
cp "$W/clippy.toml.real" "$W/ws/clippy.toml"

# The defining crate is linted too: box-records' own helpers need the item-level allow (§71.13 owner list).
cat > "$W/ws/box-records/src/lib.rs" <<'EOS'
pub mod signers {
    #[derive(Debug)]
    pub struct VersionSnapshot(u64);
    impl VersionSnapshot {
        pub fn new(log_seq: u64) -> Self { VersionSnapshot(log_seq) }
    }
}
pub use signers::VersionSnapshot;
pub fn helper() -> VersionSnapshot { VersionSnapshot::new(1) }
EOS
rc=0; (cd "$W/ws" && cargo clippy --offline -q -p box-records -- -D warnings) >"$W/out.txt" 2>&1 || rc=$?
[ "$(verdict "$W/out.txt" "$rc")" = refused ] && ok "a call inside the defining crate is refused too" || bad "defining crate call: rc=$rc"

# The real crates: the clippy.toml paths must resolve against crates/box-records and crates/pb-formats themselves
# (the stand-ins above only mirror today's paths). Both calls refused, each by name, and no config warning.
mkdir -p "$W/real/user/src"
cp "$SRC/clippy.toml" "$W/real/clippy.toml"; cp "$SRC/Cargo.lock" "$W/real/Cargo.lock"
printf '[workspace]\nresolver = "2"\nmembers = ["user"]\n' > "$W/real/Cargo.toml"
printf '[package]\nname = "user"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nbox-records = { path = "%s" }\npb-formats = { path = "%s" }\nkeys-passkeys = { path = "%s" }\n' \
  "$SRC/crates/box-records" "$SRC/crates/pb-formats" "$SRC/crates/keys-passkeys" > "$W/real/user/Cargo.toml"
cat > "$W/real/user/src/lib.rs" <<'EOS'
pub fn f() -> (box_records::signers::VersionSnapshot, pb_formats::time::TrustedNow) {
    (box_records::signers::VersionSnapshot::new(1, Vec::<String>::new()), pb_formats::time::TrustedNow::from_trusted_clock(1))
}
// FORMATS §71.42: the docs gate's related-origin check, refused to every box crate (a fn reference suffices).
pub fn g() { let _ = keys_passkeys::statement::verify_related_origin_assertion; }
EOS
rc=0; (cd "$W/real" && cargo clippy --offline -q -p user -- -D warnings) >"$W/out.txt" 2>&1 || rc=$?
if [ "$(verdict "$W/out.txt" "$rc")" = refused ] \
  && grep -qF "${REFUSED}box_records::signers::VersionSnapshot::new\`" "$W/out.txt" \
  && grep -qF "${REFUSED}pb_formats::time::TrustedNow::from_trusted_clock\`" "$W/out.txt" \
  && grep -qF "${REFUSED}keys_passkeys::statement::verify_related_origin_assertion\`" "$W/out.txt"; then
  ok "the real crates: all three clippy.toml paths resolve and refuse"
else
  bad "real crates: rc=$rc, verdict $(verdict "$W/out.txt" "$rc")"; sed 's/^/     | /' "$W/out.txt" | head -20
fi

echo "clippy-gate tests: $pass passed, $failed failed"
[ "$failed" = 0 ] && [ "$pass" -gt 0 ]
