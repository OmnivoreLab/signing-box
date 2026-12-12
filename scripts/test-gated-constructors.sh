#!/usr/bin/env bash
# Regression tests for scripts/check-gated-constructors.sh on throwaway git repos. Rule: FORMATS §67.15 and the
# (from_trusted_clock and VersionSnapshot::new only in their allowed files; test
# code exempt; renaming imports refused).
# Usage: scripts/test-gated-constructors.sh
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
pass=0; failed=0
ok()  { pass=$((pass+1)); echo "ok   $1"; }
bad() { failed=$((failed+1)); echo "FAIL $1"; }

# fresh: a repo with the checker, the real list's three allowed files and nothing else.
fresh() {
  R="$W/r$((pass+failed))"; mkdir -p "$R/scripts" "$R/crates/box-records/src" "$R/crates/box-main/src"
  cp "$SRC/scripts/check-gated-constructors.sh" "$R/scripts/"; cp "$SRC/clippy.toml" "$R/clippy.toml"; mkdir -p "$R/.github/workflows"; cp "$SRC/.github/workflows/ci.yml" "$R/.github/workflows/"; printf '[workspace]\nmembers = ["crates/box-records"]\n[workspace.lints.rust]\nunsafe_code = "deny"\n' > "$R/Cargo.toml"; printf '[package]\nname = "box-records"\n[lints]\nworkspace = true\n' > "$R/crates/box-records/Cargo.toml"
  cat > "$R/scripts/gated-constructors.list" <<'EOF'
# test list
VersionSnapshot::new crates/box-records/src/signers.rs
VersionSnapshot::new crates/box-records/src/testing.rs
from_trusted_clock crates/box-main/src/trusted_time.rs
EOF
  echo 'pub fn mk() -> VersionSnapshot { VersionSnapshot::new(1, []) }' > "$R/crates/box-records/src/signers.rs"
  echo 'pub fn mem() -> crate::VersionSnapshot { crate::VersionSnapshot::new(1, []) }' > "$R/crates/box-records/src/testing.rs"
  echo 'pub fn now() -> TrustedNow { TrustedNow::from_trusted_clock(t) }' > "$R/crates/box-main/src/trusted_time.rs"
}
# put <path> <content>: adds a file; check: runs the checker, prints its exit code.
put() { mkdir -p "$R/$(dirname "$1")"; printf '%s\n' "$2" > "$R/$1"; }
check() { git -C "$R" init -q 2>/dev/null; git -C "$R" add -A; local rc=0; (cd "$R" && scripts/check-gated-constructors.sh) >"$W/out.txt" 2>&1 || rc=$?; echo "$rc"; }
said() { grep -q -- "$1" "$W/out.txt"; }

fresh; [ "$(check)" = 0 ] && ok "allowed files only: passes" || { bad "clean"; cat "$W/out.txt"; }
fresh; put crates/box-ex-x/src/lib.rs 'fn f() { let s = box_records::VersionSnapshot::new(9, []); }'
[ "$(check)" = 1 ] && said "VersionSnapshot::new outside" && ok "stray VersionSnapshot::new in another crate refused" || bad "stray VersionSnapshot::new"
fresh; put crates/box-main/src/orders.rs 'let now = TrustedNow::from_trusted_clock(clock);'
[ "$(check)" = 1 ] && said "from_trusted_clock outside" && ok "from_trusted_clock outside the trusted-clock module refused" || bad "stray from_trusted_clock"
fresh; put crates/box-main/src/x.rs 'let s = VersionSnapshot :: new(1, []);'
[ "$(check)" = 1 ] && ok "spaced 'VersionSnapshot :: new' refused" || bad "spacing"
fresh; put crates/box-main/src/x.rs 'use box_records::VersionSnapshot as Snap;'
[ "$(check)" = 1 ] && said "alias" && ok "renaming import refused" || bad "alias import"
fresh; put crates/box-records/src/testing.rs 'use crate::VersionSnapshot as V;'
[ "$(check)" = 1 ] && ok "renaming import refused even in an allowed file" || bad "alias in allowed file"
fresh; put crates/box-main/tests/t.rs 'let s = VersionSnapshot::new(1, []); let n = TrustedNow::from_trusted_clock(c);'
[ "$(check)" = 0 ] && ok "tests/ directory exempt" || bad "tests dir"
fresh; put crates/box-main/src/x.rs '// VersionSnapshot::new is box-records'"'"'s; never call from_trusted_clock here
/// Doc: see VersionSnapshot::new
fn f() {}'
[ "$(check)" = 0 ] && ok "comments and doc comments exempt" || bad "comments"
fresh; put crates/box-main/src/x.rs 'fn f() {}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() {
        let s = VersionSnapshot::new(1, []);
        let n = TrustedNow::from_trusted_clock(c);
    }
}'
[ "$(check)" = 0 ] && ok "#[cfg(test)] module exempt" || { bad "cfg(test) module"; cat "$W/out.txt"; }
fresh; put crates/box-main/src/x.rs '#[cfg(test)]
mod tests {
    fn t() { let s = VersionSnapshot::new(1, []); }
}
fn after() { let s = VersionSnapshot::new(2, []); }'
[ "$(check)" = 1 ] && said ":5:" && ok "a call after the cfg(test) module closes is refused (line 5)" || { bad "after cfg(test)"; cat "$W/out.txt"; }
fresh; put crates/box-main/src/x.rs '#[cfg(test)]
use box_records::VersionSnapshot as V;
fn after() { let s = VersionSnapshot::new(2, []); }'
[ "$(check)" = 1 ] && said ":3:" && ok "a cfg(test) use item ends at its ';' (next line still checked)" || { bad "cfg(test) use"; cat "$W/out.txt"; }
fresh; put crates/box-main/src/x.rs '#[cfg(all(test, feature = "x"))]
#[allow(dead_code)]
fn helper() {
    let s = VersionSnapshot::new(1, []);
}'
[ "$(check)" = 0 ] && ok "#[cfg(all(test, ...))] item with more attributes exempt" || { bad "cfg(all(test))"; cat "$W/out.txt"; }
fresh; put crates/box-main/src/x.rs '#[cfg(not(test))]
fn f() { let s = VersionSnapshot::new(1, []); }'
[ "$(check)" = 1 ] && ok "#[cfg(not(test))] is not exempt" || bad "cfg(not(test))"
fresh; put crates/box-main/src/x.rs '#[cfg(feature = "testing")]
fn f() { let s = VersionSnapshot::new(1, []); }'
[ "$(check)" = 1 ] && ok "a feature-gated helper is exempt only by being listed" || bad "feature testing"
fresh; put crates/box-main/src/x.rs 'fn f() { let s = MyVersionSnapshot::new(1, []); let t = not_from_trusted_clock_x(); }'
[ "$(check)" = 0 ] && ok "longer identifiers containing the names are not matches" || { bad "word boundaries"; cat "$W/out.txt"; }
fresh; rm "$R/crates/box-main/src/trusted_time.rs"
[ "$(check)" = 1 ] && said "does not exist" && ok "a listed file that does not exist is refused (stale permission)" || bad "stale entry"
fresh; echo 'Box::new crates/x.rs' >> "$R/scripts/gated-constructors.list"
[ "$(check)" = 1 ] && said "unknown symbol" && ok "unknown symbol in the list refused" || bad "unknown symbol"
fresh; put crates/box-main/src/x.rs 'let s = VersionSnapshot::new(1, []);'; git -C "$R" init -q; git -C "$R" add -A; git -C "$R" rm -q --cached crates/box-main/src/x.rs
rc=0; (cd "$R" && scripts/check-gated-constructors.sh) >/dev/null 2>&1 || rc=$?
[ "$rc" = 0 ] && ok "untracked files are not scanned (git-tracked .rs only)" || bad "untracked"
# Probes: each must be refused for the right reason, at the right line.
# refused_at <line> <name>: the checker refused crates/box-main/src/x.rs:<line> as a gated call or alias.
refused_at() { [ "$(check)" = 1 ] && said "crates/box-main/src/x.rs:$1:" && ! said "cannot scan" && ok "$2" || { bad "$2"; cat "$W/out.txt"; }; }
fresh; put crates/box-main/src/x.rs '#[cfg(test)] use foo::bar;
pub fn prod() {
    let s = VersionSnapshot::new(1, []);
}'
refused_at 3 "same-line #[cfg(test)] item ends at its ';' (the next item is checked)"
fresh; put crates/box-main/src/x.rs '#[cfg(testing)]
pub fn prod() { let s = VersionSnapshot::new(1, []); }'
refused_at 2 "#[cfg(testing)] is not #[cfg(test)]"
fresh; put crates/box-main/src/x.rs '#[cfg(test)]
mod tests {
    fn t() { assert_eq!(s, "{"); let c = '"'"'{'"'"'; let e = '"'"'\'"'"''"'"'; let q = "\"{"; }
    const J: &str = r#"{"a":1"#;
    const K: &[u8] = b"{"; const L: &str = r"{";
    fn u() { let u = "http://x/{"; /* { /* nested { */ } */ }
    fn v() { let s = VersionSnapshot::new(1, []); }
}
pub fn prod() { let s = VersionSnapshot::new(1, []); }'
refused_at 9 "braces and // inside literals and comments of a test module do not hide the rest of the file"
grep -q 'x.rs:7:' "$W/out.txt" && bad "the call inside the test module was reported" || ok "the call inside that test module stays exempt"
fresh; put crates/box-main/src/x.rs 'fn f<'"'"'a>(x: &'"'"'a str) -> &'"'"'a str { x }
pub fn prod() { let c = '"'"'€'"'"'; let s = VersionSnapshot::new(1, []); }'
refused_at 2 "lifetimes and a multi-byte char literal are lexed correctly"
fresh; put crates/box-main/src/x.rs 'pub fn prod() { let s = "VersionSnapshot::new"; let t = r#"from_trusted_clock"#; }'
[ "$(check)" = 0 ] && ok "names inside string literals are not calls" || { bad "names in strings"; cat "$W/out.txt"; }
fresh; put crates/box-main/src/x.rs 'type VS = VersionSnapshot;
pub fn prod() { let s = VS::new(1, []); }'
refused_at 1 "type alias of VersionSnapshot refused"
fresh; put crates/box-main/src/x.rs 'type Snap = Option<VersionSnapshot>;'
[ "$(check)" = 0 ] && ok "a type that merely contains VersionSnapshot is not an alias" || { bad "Option alias"; cat "$W/out.txt"; }
fresh; put crates/box-main/src/x.rs 'pub fn prod() { let s = <VersionSnapshot>::new(1, []); }'
refused_at 1 "<VersionSnapshot>::new refused"
fresh; put crates/box-main/src/tests/helpers.rs 'pub fn prod() { VersionSnapshot::new(1, []) }'
[ "$(check)" = 1 ] && said "src/tests/helpers.rs:1:" && ok "a src/tests/ module directory is not test code" || bad "src/tests dir"
fresh; put tests/spec/src/sut.rs 'pub fn f() { VersionSnapshot::new(1, []) }'
[ "$(check)" = 0 ] && ok "the workspace test crates under tests/ are test code" || bad "tests/ crate"
fresh; put crates/box-main/src/x.rs '/* x */ let s = VersionSnapshot::new(1, []);'
refused_at 1 "a call after a block comment on the same line"
fresh; put crates/box-main/src/x.rs 'pub fn prod() {
    #[cfg(test)] let _x = VersionSnapshot::new(0, []);
    let s = VersionSnapshot::new(1, []);
}'
refused_at 3 "a #[cfg(test)] statement exempts only itself"
grep -q 'x.rs:2:' "$W/out.txt" && bad "the cfg(test) statement was reported" || ok "the #[cfg(test)] statement itself stays exempt"
fresh; put crates/box-main/src/x.rs '#[cfg(test)]
impl Foo {
    fn t() { VersionSnapshot::new(1, []); }
}
pub fn prod() { let s = VersionSnapshot::new(1, []); }'
refused_at 5 "#[cfg(test)] impl block exempt, the next item checked"
fresh; put crates/box-main/src/x.rs 'pub fn prod() { let s = "unterminated; }'
[ "$(check)" = 1 ] && said "cannot scan" && ok "a file ending inside a string fails closed" || bad "unterminated string"
fresh; put crates/box-main/src/x.rs '#[cfg(test)]
mod tests {
    fn t() {}'
[ "$(check)" = 1 ] && said "cannot scan" && ok "a #[cfg(test)] item that never ends fails closed" || bad "unclosed cfg(test)"
# security-auditor (2026-12-08) and §71.13 duties.
fresh; put crates/box-main/src/x.rs 'pub fn prod() { let s = cr"\"; let _ = VersionSnapshot::new(1, []); // "; }'
refused_at 1 "a C raw string (cr\"..\") ends at its first quote: the call after it is seen"
fresh; put crates/box-main/src/trusted_time.rs 'pub fn now() -> TrustedNow { let _s = VersionSnapshot::new(1, []); TrustedNow::from_trusted_clock(t) }'
[ "$(check)" = 1 ] && said "VersionSnapshot::new outside" && ! said "from_trusted_clock outside" \
  && ok "each symbol checked on its own (a listed file for one is not a permission for the other)" || { bad "per-symbol"; cat "$W/out.txt"; }
fresh; put crates/box-main/src/x.rs 'include!("gen.inc");'
refused_at 1 "include! in non-test code refused (unscanned source)"
fresh; put crates/box-main/src/x.rs '#[path = "other.txt"]
mod m;'
refused_at 1 "#[path = ...] module in non-test code refused"
fresh; put crates/box-main/src/x.rs 'fn f() { let b = include_bytes!("x.bin"); let s = include_str!("y.txt"); }'
[ "$(check)" = 0 ] && ok "include_bytes!/include_str! (data, not code) are fine" || { bad "include_bytes"; cat "$W/out.txt"; }
fresh; put crates/box-main/src/x.rs '#[allow(clippy::disallowed_methods)]
fn sneaky() {}'
refused_at 1 "allowing clippy::disallowed_methods outside a listed file refused"
fresh; put crates/box-records/src/testing.rs '#![allow(clippy::disallowed_methods)]
pub fn mem() -> crate::VersionSnapshot { crate::VersionSnapshot::new(1, []) }'
[ "$(check)" = 1 ] && said "crate/module-level allow" && ok "a crate-level #![allow] is refused even in a listed file" || { bad "crate-level allow"; cat "$W/out.txt"; }
fresh; put crates/box-records/src/testing.rs '#[allow(clippy::disallowed_methods)] // §71.13: test-util in-memory ledger
pub fn mem() -> crate::VersionSnapshot { crate::VersionSnapshot::new(1, []) }'
[ "$(check)" = 0 ] && ok "an item-level allow in a listed file is fine" || { bad "item-level allow"; cat "$W/out.txt"; }
fresh; put crates/box-main/src/x.rs 'fn f() {}
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests { fn t() { let s = VersionSnapshot::new(1, []); } }'
[ "$(check)" = 0 ] && ok "an allow on a #[cfg(test)] module is test code" || { bad "cfg(test) allow"; cat "$W/out.txt"; }
fresh; put crates/box-main/tests/t.rs '#![allow(clippy::disallowed_methods)]
fn t() { let s = VersionSnapshot::new(1, []); }'
[ "$(check)" = 0 ] && ok "a test crate root under tests/ may allow it (§71.13)" || bad "tests/ root allow"
fresh; rm "$R/clippy.toml"
[ "$(check)" = 1 ] && said "clippy.toml must list" && ok "without clippy.toml (the primary gate) the check fails" || bad "missing clippy.toml"
fresh; grep -v 'TrustedNow::from_trusted_clock' "$SRC/clippy.toml" > "$R/clippy.toml"
[ "$(check)" = 1 ] && said "clippy.toml must list pb_formats::time::TrustedNow::from_trusted_clock" && ! said "must list box_records" \
  && ok "clippy.toml missing one constructor fails for that one" || bad "partial clippy.toml"
# Nothing outside the root clippy.toml may switch the lint off.
fresh; put crates/box-main/clippy.toml 'disallowed-methods = []'
[ "$(check)" = 1 ] && said "the only clippy config is the root clippy.toml" && ok "a crate-level clippy.toml is refused" || bad "crate clippy.toml"
fresh; put .clippy.toml 'disallowed-methods = []'
[ "$(check)" = 1 ] && said ".clippy.toml" && ok "a root .clippy.toml (takes precedence) is refused" || bad ".clippy.toml"
fresh; put crates/box-main/Cargo.toml '[package]
name = "box-main"
[lints.clippy]
disallowed_methods = "allow"'
[ "$(check)" = 1 ] && said "sets a lint level that covers" && ok "[lints.clippy] disallowed_methods in a Cargo.toml is refused" || bad "Cargo.toml lints"
fresh; put Cargo.toml '[workspace]
[workspace.lints.clippy]
disallowed-methods = "allow"'
[ "$(check)" = 1 ] && said "sets a lint level that covers" && ok "[workspace.lints] disallowed-methods is refused" || bad "workspace lints"
fresh; mkdir -p "$R/.cargo"; printf '[build]\nrustflags = ["-A", "clippy::disallowed_methods"]\n' > "$R/.cargo/config.toml"
[ "$(check)" = 1 ] && said "sets rustflags / cap-lints" && ok ".cargo/config.toml rustflags -A disallowed_methods is refused (even untracked)" || bad ".cargo/config"
fresh; put crates/box-main/Cargo.toml '[package]
name = "box-main"
[lints.clippy]
pedantic = "warn"'
[ "$(check)" = 0 ] && ok "other lint settings in a Cargo.toml are fine" || { bad "other lints"; cat "$W/out.txt"; }
# security-auditor (clippy branch): lint groups, allow scope, config and workflow overrides.
for a in '#[allow(clippy::all)]' '#[allow(clippy::style)]' '#![allow(warnings)]' '#[expect(clippy::style)]' '#[cfg_attr(feature = "x", allow(clippy::all))]' '#[allow(unused, clippy :: style)]'; do
  fresh; put crates/box-main/src/x.rs "$a
fn f() {}"
  [ "$(check)" = 1 ] && said "group that contains clippy::disallowed_methods" && ok "group lint attribute refused: $a" || bad "group attr $a"
done
fresh; put crates/box-main/src/x.rs '#[allow(clippy::too_many_arguments)]
fn f() {}'
[ "$(check)" = 0 ] && ok "an unrelated clippy allow is fine" || { bad "unrelated allow"; cat "$W/out.txt"; }
fresh; put crates/box-records/src/testing.rs '#[allow(clippy::disallowed_methods)]
pub mod sidecar;'
[ "$(check)" = 1 ] && said "must sit directly on a fn item" && ok "an allow on a mod (covers another file) is refused even in a listed file" || bad "allow on mod"
fresh; put crates/box-records/src/testing.rs '#[allow(clippy::disallowed_methods)]
impl Versions { pub fn snap(&self) -> crate::VersionSnapshot { crate::VersionSnapshot::new(1, []) } }'
[ "$(check)" = 1 ] && said "must sit directly on a fn item" && ok "an allow on an impl block is refused" || bad "allow on impl"
fresh; put crates/box-records/src/testing.rs '    // §71.13: helper
    #[allow(clippy::disallowed_methods)]
    #[inline]

    pub(crate) const fn snap() -> crate::VersionSnapshot { crate::VersionSnapshot::new(1, []) }'
[ "$(check)" = 0 ] && ok "an allow on a fn (other attributes and blank lines between) is fine" || { bad "allow on fn"; cat "$W/out.txt"; }
fresh; put crates/box-main/Cargo.toml '[package]
name = "box-main"
[lints.clippy]
style = "allow"'
[ "$(check)" = 1 ] && said "covers clippy::disallowed_methods" && ok "[lints.clippy] style = allow refused" || bad "lints style"
fresh; put crates/box-main/Cargo.toml '[package]
name = "box-main"
[lints.rust]
warnings = "allow"'
[ "$(check)" = 1 ] && ok "[lints.rust] warnings = allow refused" || bad "lints warnings"
fresh; mkdir -p "$R/.cargo"; printf '[build]\nrustflags = ["-Aclippy::style"]\n' > "$R/.cargo/config.toml"
[ "$(check)" = 1 ] && said "rustflags / cap-lints" && ok ".cargo/config rustflags refused" || bad "config rustflags"
for w in 'env:
  RUSTFLAGS: "-Aclippy::style"' '    continue-on-error: true' 'env:
  CLIPPY_CONF_DIR: /tmp'; do
  fresh; mkdir -p "$R/.github/workflows"; printf 'name: ci\njobs:\n  lint:\n    steps:\n      - run: cargo clippy --workspace --all-targets --locked -- -D warnings\n      - run: scripts/test-clippy-gates.sh\n%s\n' "$w" > "$R/.github/workflows/ci.yml"
  [ "$(check)" = 1 ] && said "overrides rustflags" && ok "workflow override refused: ${w//$'\n'/ }" || bad "workflow $w"
done
fresh; mkdir -p "$R/.github/workflows"; printf 'name: ci\njobs:\n  lint:\n    steps:\n      - run: cargo clippy --workspace --locked\n' > "$R/.github/workflows/ci.yml"
[ "$(check)" = 1 ] && said "lost the gate" && ok "ci.yml without the exact clippy and self-test steps fails" || bad "ci.yml steps"
# unsafe_code denied workspace-wide.
for a in '#[allow(unsafe_code)]' '#![allow(unsafe_code)]' '#[cfg_attr(test, allow(unsafe_code))]' '#[warn(unused, unsafe_code)]'; do
  fresh; put crates/box-main/src/x.rs "$a
fn f() {}"
  [ "$(check)" = 1 ] && said "naming unsafe_code" && ok "unsafe_code lowered in non-test code refused: $a" || bad "unsafe attr $a"
done
fresh; put crates/box-main/tests/t.rs '#![allow(unsafe_code)]
fn t() {}'
[ "$(check)" = 0 ] && ok "a test crate under tests/ may allow unsafe_code" || { bad "tests unsafe allow"; cat "$W/out.txt"; }
fresh; printf '[workspace]\nmembers = ["crates/box-records"]\n' > "$R/Cargo.toml"
[ "$(check)" = 1 ] && said 'must set \[workspace.lints.rust\] unsafe_code' && ok "root Cargo.toml without unsafe_code = deny fails" || { bad "root deny"; cat "$W/out.txt"; }
fresh; printf '[workspace]\nmembers = ["crates/box-records"]\n[workspace.lints.rust]\nunsafe_code = "warn"\n' > "$R/Cargo.toml"
[ "$(check)" = 1 ] && ok "unsafe_code = warn at the root fails" || bad "root warn"
fresh; printf '[package]\nname = "box-records"\n' > "$R/crates/box-records/Cargo.toml"
[ "$(check)" = 1 ] && said "must have \[lints\] workspace = true" && ok "a member without [lints] workspace = true fails" || { bad "member lints"; cat "$W/out.txt"; }
N="$W/nogit"; mkdir -p "$N/scripts" "$N/.github/workflows"; cp "$SRC/Cargo.toml" "$N/"; cp "$SRC/scripts/check-gated-constructors.sh" "$SRC/scripts/gated-constructors.list" "$N/scripts/"; cp "$SRC/clippy.toml" "$N/"; cp "$SRC/.github/workflows/ci.yml" "$N/.github/workflows/"
rc=0; (cd "$N" && GIT_CEILING_DIRECTORIES="$W" scripts/check-gated-constructors.sh) >"$W/out.txt" 2>&1 || rc=$?
[ "$rc" != 0 ] && ! said "^OK" && ok "outside a git repository: fails (never 'OK' over an empty file list)" || bad "no-git run passed: $(cat "$W/out.txt")"
# FORMATS §71.198: the ONE allowed unsafe item, pinned by path, name and text hash.
ITEM="$(awk '/^#\[allow\(unsafe_code\)\]$/{p=1} p{print} p&&/^}$/{exit}' "$SRC/crates/box-attest-seal/src/nitro.rs")"
NITRO=crates/box-attest-seal/src/nitro.rs
fresh; put "$NITRO" "fn safe() {}
$ITEM"
[ "$(check)" = 0 ] && ok "the pinned nsm_ioctl item in nitro.rs is allowed" || { bad "pinned unsafe item"; cat "$W/out.txt"; }
fresh; put "$NITRO" "${ITEM/0xC020_0A00/0xC020_0A01}"
[ "$(check)" = 1 ] && said "naming unsafe_code" && ok "nsm_ioctl with a changed body fails" || bad "changed unsafe item passed"
fresh; put crates/box-main/src/x.rs "$ITEM"
[ "$(check)" = 1 ] && said "naming unsafe_code" && ok "the same item in another file fails" || bad "unsafe item elsewhere passed"
fresh; put "$NITRO" "$ITEM
fn g() { let _ = unsafe { 0 }; }"
[ "$(check)" = 1 ] && said "naming unsafe_code" && ok "a second unsafe in nitro.rs fails" || bad "second unsafe passed"
fresh; put "$NITRO" "$ITEM
#[allow(unsafe_code)]
fn h() {}"
[ "$(check)" = 1 ] && said "naming unsafe_code" && ok "a second allow(unsafe_code) in nitro.rs fails" || bad "second allow passed"
fresh; put "$NITRO" "${ITEM/fn nsm_ioctl(/fn other_ioctl(}"
[ "$(check)" = 1 ] && said "naming unsafe_code" && ok "the item under another fn name fails" || bad "renamed item passed"
echo "real repo:"; (cd "$SRC" && scripts/check-gated-constructors.sh) && ok "this repository passes" || bad "this repository"

echo "gated-constructors tests: $pass passed, $failed failed"
[ "$failed" = 0 ]
