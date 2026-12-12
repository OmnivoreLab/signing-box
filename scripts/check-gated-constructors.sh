#!/usr/bin/env bash
# Secondary gate for the gated constructors (FORMATS §67.15; §71.13):
#   from_trusted_clock     (pb_formats::time::TrustedNow: the only gate for trusted time)
#   VersionSnapshot::new   (box_records: the only gate for switched-off status)
# The PRIMARY gate is clippy's type-resolved `disallowed-methods` lint (clippy.toml; self-test
# scripts/test-clippy-gates.sh), which sees macros, `Self::new`, re-exports and included code. Rust cannot restrict
# a constructor across crates; lint + 2-of-3 review is the control (§71.13). This scan's duties: clippy.toml keeps
# both entries; the lint may be allowed only item-level in a listed file (never a crate- or module-level #![allow]);
# no direct call outside a listed file; no renaming VersionSnapshot (`as X`, `type X = VersionSnapshot;`); no
# include!/#[path] in non-test code (unscanned source).
# Allowed files: scripts/gated-constructors.list. Test code is exempt: the workspace test crates under tests/, a
# crate's own tests/, benches/, examples/ (crates/<crate>/tests/... only), and items under #[cfg(test)] or
# #[cfg(all(test, ...))] (put cfg(test) before other attributes). Comments and literals are never matched.
# The tests/ exemption is safe because scripts/check-no-standin.sh (CI, strict) refuses any crate whose manifest is
# under tests/ in box-main's release graph (normal and build dependencies): test code can never reach the box.
# Fails closed: a file ending inside a literal, a comment or a #[cfg(test)] item, a failing git or grep.
# Known blind spots of the text scan (the lint covers them): macros building the call, `Self::new` in a trait impl.
# Usage: scripts/check-gated-constructors.sh   (scans the git-tracked .rs files of the repo it lives in)
set -euo pipefail
# The one allowed unsafe item (FORMATS §71.198): path and sha256 of its text, `#[allow(unsafe_code)]` line to `}`.
UNSAFE_ITEM_PATH=crates/box-attest-seal/src/nitro.rs
UNSAFE_ITEM_SHA256=0d8ea555c0ea7a4a91b8ad33e6a73d623a65607cf09c480463b6e053cbebf68b
export LC_ALL=C # byte-wise awk everywhere (mawk, gawk): the lexer reasons about bytes
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LIST="$ROOT/scripts/gated-constructors.list"
cd "$ROOT"
[ -f "$LIST" ] || { echo "FAIL: $LIST missing" >&2; exit 1; }

declare -A allowed=()
while read -r sym path rest; do
  case "$sym" in ''|'#'*) continue ;; esac
  case "$sym" in from_trusted_clock|VersionSnapshot::new) ;; *) echo "FAIL: unknown symbol in $LIST: $sym" >&2; exit 1 ;; esac
  [ -z "$rest" ] || { echo "FAIL: trailing text in $LIST: $sym $path $rest" >&2; exit 1; }
  allowed["$sym $path"]=1
done < "$LIST"

# Pass 1: blank out comments (line, nested block) and the contents of string, raw-string and char literals, keeping
# the line structure. Prints LEXERROR at the end if the file ends inside a literal or a comment.
LEX='
function ident(c) { return c ~ /[A-Za-z0-9_]/ }
{
  s = $0; out = ""; n = length(s); i = 1
  while (i <= n) {
    c = substr(s, i, 1)
    if (st == "block") {
      if (substr(s, i, 2) == "*/") { bd--; i += 2; if (bd == 0) st = ""; out = out "  "; continue }
      if (substr(s, i, 2) == "/*") { bd++; i += 2; out = out "  "; continue }
      out = out " "; i++; continue
    }
    if (st == "str") {
      if (c == "\\") { out = out "  "; i += 2; continue }
      if (c == "\"") { st = ""; out = out c; i++; continue }
      out = out " "; i++; continue
    }
    if (st == "raw") {
      if (c == "\"" && substr(s, i + 1, hashes) == substr("################", 1, hashes)) {
        st = ""; out = out "\"" substr(s, i + 1, hashes); i += 1 + hashes; continue
      }
      out = out " "; i++; continue
    }
    if (substr(s, i, 2) == "//") break
    if (substr(s, i, 2) == "/*") { st = "block"; bd = 1; i += 2; out = out "  "; continue }
    if (c == "\"") { st = "str"; out = out c; i++; continue }
    if ((c == "r" || ((c == "b" || c == "c") && substr(s, i + 1, 1) == "r")) && (i == 1 || !ident(substr(s, i - 1, 1)))) {
      j = i + (c == "r" ? 1 : 2); h = 0
      while (substr(s, j, 1) == "#") { h++; j++ }
      if (substr(s, j, 1) == "\"") { st = "raw"; hashes = h; out = out substr(s, i, j - i + 1); i = j + 1; continue }
    }
    if (c == "\x27") {
      d = substr(s, i + 1, 1)
      if (d == "\\") {                                   # escaped char literal: up to the closing quote
        k = index(substr(s, i + 2), "\x27"); if (k == 0) { print "LEXERROR"; exit }
        out = out "\x27" sprintf("%*s", k, "") ; i += k + 2; continue
      }
      if (substr(s, i + 2, 1) == "\x27") { out = out "\x27 \x27"; i += 3; continue }   # one-byte char literal
      if (d > "\177") {                                  # multi-byte char literal (or a non-ASCII lifetime)
        k = index(substr(s, i + 1, 5), "\x27"); if (k > 0) { out = out "\x27" sprintf("%*s", k, ""); i += k + 1; continue }
      }
      out = out c; i++; continue                         # a lifetime or label
    }
    out = out c; i++
  }
  print out
}
END { if (st != "") print "LEXERROR" }'

# Pass 2: drop the items under #[cfg(test)] / #[cfg(all(test, ...))] (attributes on their own line or in front of
# the item on the same line); prints "<file>:<line>:<code>" for the rest, CFGERROR if an item never ends.
CFG='
BEGIN { ATTR = "#\\[[[:space:]]*cfg[[:space:]]*\\([[:space:]]*(test[[:space:]]*\\)|all[[:space:]]*\\([[:space:]]*test[[:space:]]*[,)])"; mode = "n" }
function attr_end(s,   i, d, c) {   # index of the "]" closing the attribute that starts s, 0 if not on this line
  d = 0
  for (i = 1; i <= length(s); i++) { c = substr(s, i, 1); if (c == "[") d++; else if (c == "]") { d--; if (d == 0) return i } }
  return 0
}
$0 == "LEXERROR" { print "LEXERROR"; next }
{
  s = $0; out = ""
  while (length(s) > 0) {
    if (mode == "n") {
      if (match(s, ATTR)) {
        out = out substr(s, 1, RSTART - 1); s = substr(s, RSTART)
        j = attr_end(s); if (j == 0) { print "CFGERROR"; exit }
        s = substr(s, j + 1); mode = "a"; continue
      }
      out = out s; s = ""
    } else if (mode == "a") {                            # after the attribute: more attributes, then the item
      sub(/^[[:space:]]+/, "", s); if (s == "") break
      if (substr(s, 1, 2) == "#[") { j = attr_end(s); if (j == 0) { print "CFGERROR"; exit }; s = substr(s, j + 1); continue }
      mode = "s"; depth = 0; bdepth = 0; opened = 0
    } else {                                              # inside the test item
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "{") { depth++; opened = 1 }
        else if (c == "}") { depth--; if (opened && depth == 0) { mode = "n"; break } }
        else if (c == "(" || c == "[") bdepth++
        else if (c == ")" || c == "]") bdepth--
        else if (c == ";" && !opened && depth == 0 && bdepth == 0) { mode = "n"; break }
      }
      s = (mode == "n") ? substr(s, i + 1) : ""
    }
  }
  print file ":" NR ":" out
}
END { if (mode != "n") print "CFGERROR" }'

# Test code by path: the workspace test crates (tests/...) and a crate's own tests/, benches/, examples/.
is_test_path() {
  case "$1" in tests/*) return 0 ;; esac
  [[ "$1" =~ ^crates/[^/]+/(tests|benches|examples)/ ]]
}

NOT_ID='([^A-Za-z0-9_]|$)'
TRUSTED="(^|[^A-Za-z0-9_])from_trusted_clock$NOT_ID"
SNAPSHOT="(^|[^A-Za-z0-9_])VersionSnapshot[[:space:]]*(>[[:space:]]*)?::[[:space:]]*new$NOT_ID"
ALIAS="(^|[^A-Za-z0-9_])VersionSnapshot[[:space:]]+as[[:space:]]|(^|[^A-Za-z0-9_])type[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=[[:space:]]*([A-Za-z_][A-Za-z0-9_]*[[:space:]]*::[[:space:]]*)*VersionSnapshot[[:space:]]*;"
# Code from outside the scanned .rs files (include!, #[path = ...] modules) is never seen: refused in non-test code.
OUTSIDE="(^|[^A-Za-z0-9_])include[[:space:]]*!|#\[[[:space:]]*path[[:space:]]*="
# match <regex> <text>: grep -E that distinguishes "no match" (1) from an error (>1, which stops the check).
match() { local rc=0; grep -E "$1" <<<"$2" || rc=$?; [ "$rc" -le 1 ] || { echo "FAIL: grep error $rc" >&2; exit 2; }; }
# The file list is taken first, so a failing git (not a repository, ...) stops the check instead of scanning nothing.
FILES="$(mktemp)"; trap 'rm -f "$FILES"' EXIT
git ls-files -z -- '*.rs' > "$FILES"
fail=0
while IFS= read -r -d '' f; do
  is_test_path "$f" && continue
  code="$(awk "$LEX" "$f" | awk -v file="$f" "$CFG")"
  if [ -n "$(match '^(LEXERROR|CFGERROR)$' "$code")" ]; then
    echo "FAIL: $f: cannot scan (file ends inside a literal, a comment or a #[cfg(test)] item)" >&2; fail=1; continue
  fi
  while IFS= read -r h; do
    [ -n "$h" ] && { echo "FAIL: renaming VersionSnapshot (alias; hides later calls): $h" >&2; fail=1; }
  done <<<"$(match "$ALIAS" "$code")"
  while IFS= read -r h; do
    [ -n "$h" ] && { echo "FAIL: include!/#[path] in non-test code (unscanned source): $h" >&2; fail=1; }
  done <<<"$(match "$OUTSIDE" "$code")"
  # No unsafe code (a transmute or ptr::read builds a gated type without its constructor). The
  # workspace denies unsafe_code (checked below); here no non-test code may lower that level. ONE item is allowed
  # (FORMATS §71.198): `#[allow(unsafe_code)] fn nsm_ioctl` in crates/box-attest-seal/src/nitro.rs,
  # pinned by path, name and the sha256 of its text (attribute line to closing brace), the only `unsafe` there.
  uhits="$(match '#!?\[[[:space:]]*(allow|expect|warn|cfg_attr)[[:space:]]*\((.*[^A-Za-z0-9_:])?[[:space:]]*unsafe_code([^A-Za-z0-9_]|$)' "$code")"
  ctext="$(sed -E 's/^[^:]*:[0-9]+://' <<<"$code")"
  if [ "$f" = "$UNSAFE_ITEM_PATH" ] && [ "$(sed -E 's/^[^:]*:[0-9]+://' <<<"$uhits")" = '#[allow(unsafe_code)]' ] \
     && [ "$(grep -A1 -x '#\[allow(unsafe_code)\]' <<<"$ctext" | tail -n 1 | grep -c '^fn nsm_ioctl(')" = 1 ] \
     && [ "$(grep -oE '(^|[^A-Za-z0-9_])unsafe([^A-Za-z0-9_]|$)' <<<"$ctext" | wc -l)" = 1 ] \
     && [ "$(awk '/^#\[allow\(unsafe_code\)\]$/{p=1} p{print} p&&/^}$/{exit}' "$f" | sha256sum | cut -d' ' -f1)" = "$UNSAFE_ITEM_SHA256" ]; then
    uhits=""
  fi
  while IFS= read -r h; do
    [ -n "$h" ] && { echo "FAIL: lint attribute naming unsafe_code in non-test code (the workspace denies it): $h" >&2; fail=1; }
  done <<<"$uhits"
  # §71.13: clippy's disallowed-methods lint is the primary gate. Lint levels that switch it off are refused in
  # non-test code: any lint attribute naming the groups that contain it (warnings, clippy::all, clippy::style),
  # and an allow/expect of disallowed_methods except directly on a fn item in a listed file
  # (an allow on a mod, impl or trait would cover far more: a whole other file, or every method).
  while IFS= read -r h; do
    [ -n "$h" ] && { echo "FAIL: lint attribute naming a group that contains clippy::disallowed_methods: $h" >&2; fail=1; }
  done <<<"$(match '#!?\[[[:space:]]*(allow|expect|warn|cfg_attr)[[:space:]]*\((.*[^A-Za-z0-9_:])?[[:space:]]*(warnings|clippy[[:space:]]*::[[:space:]]*(all|style))([^A-Za-z0-9_]|$)' "$code")"
  while IFS= read -r h; do
    [ -n "$h" ] || continue
    if [ -n "$(match '#![[:space:]]*\[' "$h")" ]; then
      echo "FAIL: crate/module-level allow of clippy::disallowed_methods (fn items only, in a listed file): $h" >&2; fail=1
    elif [ -z "${allowed["VersionSnapshot::new $f"]:-}${allowed["from_trusted_clock $f"]:-}" ]; then
      echo "FAIL: clippy::disallowed_methods allowed outside the files in $LIST: $h" >&2; fail=1
    else
      # The next code line after the attribute (other attributes and blank lines skipped) must start a fn item.
      n="${h#*:}"; n="${n%%:*}"
      item="$(awk -F: -v n="$n" '{ line = $2 + 0; t = $0; sub(/^[^:]*:[^:]*:/, "", t) }
        line > n && t !~ /^[[:space:]]*$/ && t !~ /^[[:space:]]*#\[/ { print t; exit }' <<<"$code")"
      if [ -z "$(match '^[[:space:]]*(pub([[:space:]]*\([^)]*\))?[[:space:]]+)?((const|async|unsafe|extern([[:space:]]+"[^"]*")?)[[:space:]]+)*fn[[:space:]]' "$item")" ]; then
        echo "FAIL: allow of clippy::disallowed_methods must sit directly on a fn item (found: ${item:-end of file}): $h" >&2; fail=1
      fi
    fi
  done <<<"$(match '(^|[^A-Za-z0-9_])disallowed_methods([^A-Za-z0-9_]|$)' "$code")"
  # Each symbol on its own: a line with both is checked against both permissions.
  for sym in from_trusted_clock VersionSnapshot::new; do
    re="$TRUSTED"; [ "$sym" = VersionSnapshot::new ] && re="$SNAPSHOT"
    [ -n "${allowed["$sym $f"]:-}" ] && continue
    while IFS= read -r h; do
      [ -n "$h" ] && { echo "FAIL: $sym outside its allowed files ($LIST): $h" >&2; fail=1; }
    done <<<"$(match "$re" "$code")"
  done
done < "$FILES"


# The primary gate must stay in place: clippy.toml lists both constructors under disallowed-methods (§71.13).
# Without this, deleting or weakening clippy.toml would make clippy pass silently.
for p in 'box_records::signers::VersionSnapshot::new' 'pb_formats::time::TrustedNow::from_trusted_clock'; do
  if [ ! -f clippy.toml ] || ! grep -qE "^[[:space:]]*\{[[:space:]]*path[[:space:]]*=[[:space:]]*\"$p\"" clippy.toml; then
    echo "FAIL: clippy.toml must list $p under disallowed-methods (FORMATS §71.13, the primary gate)" >&2; fail=1
  fi
done
# ...and nothing outside clippy.toml may switch it off. Each list is taken into a
# file first, so a failing git or find stops the check instead of scanning nothing.
LISTS="$(mktemp -d)"; trap 'rm -f "$FILES"; rm -rf "$LISTS"' EXIT
git ls-files -z -- 'clippy.toml' '*/clippy.toml' '.clippy.toml' '*/.clippy.toml' > "$LISTS/clippy"
git ls-files -z -- 'Cargo.toml' '*/Cargo.toml' > "$LISTS/cargo"
find . -path ./target -prune -o \( -path '*/.cargo/config' -o -path '*/.cargo/config.toml' \) -print0 > "$LISTS/config"
git ls-files -z -- '.github/workflows/*.yml' '.github/workflows/*.yaml' > "$LISTS/workflows"
# Only the root clippy.toml (a crate-level one replaces it for that crate; .clippy.toml takes precedence).
while IFS= read -r -d '' c; do
  [ "$c" = clippy.toml ] && continue
  echo "FAIL: $c: the only clippy config is the root clippy.toml (another one can disable the primary gate)" >&2; fail=1
done < "$LISTS/clippy"
# Cargo.toml [lints] / [workspace.lints]: no level for disallowed_methods or a group that contains it.
while IFS= read -r -d '' c; do
  bad="$(awk '/^[[:space:]]*\[/ { sec = $0; next }
    sec ~ /^[[:space:]]*\[(workspace\.)?lints/ && /^[[:space:]]*"?(warnings|all|style|disallowed[-_]methods)"?[[:space:]]*=/ { print FILENAME ":" FNR ": " $0 }
    /(workspace\.)?lints[^=]*=.*(warnings|all|style|disallowed[-_]methods)/ { print FILENAME ":" FNR ": " $0 }' "$c")"
  [ -z "$bad" ] || { echo "$bad" >&2; echo "FAIL: $c sets a lint level that covers clippy::disallowed_methods" >&2; fail=1; }
done < "$LISTS/cargo"
# .cargo/config: no rustflags or cap-lints at all (lint levels come from the source and clippy.toml only).
while IFS= read -r -d '' c; do
  if grep -nE 'rustflags|cap-lints|disallowed[-_]methods' "$c" >&2; then
    echo "FAIL: $c sets rustflags / cap-lints (could switch off clippy::disallowed_methods)" >&2; fail=1
  fi
done < "$LISTS/config"
# Workflows: no rustflags or clippy-config overrides, no continue-on-error; ci.yml keeps the gate's own lines.
while IFS= read -r -d '' c; do
  if grep -nE '(RUSTFLAGS|CLIPPY_CONF_DIR|continue-on-error|cap-lints)' "$c" >&2; then
    echo "FAIL: $c overrides rustflags / clippy config or lets a step fail (the lint must stay blocking)" >&2; fail=1
  fi
done < "$LISTS/workflows"
for line in 'run: cargo clippy --workspace --all-targets --locked -- -D warnings' 'run: scripts/test-clippy-gates.sh'; do
  grep -qF -- "$line" .github/workflows/ci.yml 2>/dev/null \
    || { echo "FAIL: .github/workflows/ci.yml lost the gate's step: $line" >&2; fail=1; }
done

# unsafe_code: denied for the whole workspace, and every member opts into the workspace lints.
if ! awk '/^[[:space:]]*\[/ { sec = $0; next } sec ~ /^\[workspace\.lints\.rust\]/ && /^[[:space:]]*unsafe_code[[:space:]]*=[[:space:]]*"(deny|forbid)"/ { ok = 1 } END { exit !ok }' Cargo.toml; then
  echo "FAIL: Cargo.toml must set [workspace.lints.rust] unsafe_code = \"deny\" (or forbid)" >&2; fail=1
fi
members="$(awk '/^\[workspace\]/ { w = 1; next } /^\[/ { w = 0 } w && /members/ { m = 1 } m { print } m && /\]/ { exit }' Cargo.toml | grep -oE '"[^"]+"' | tr -d '"')"
[ -n "$members" ] || { echo "FAIL: no workspace members found in Cargo.toml" >&2; fail=1; }
for m in $members; do
  awk '/^[[:space:]]*\[/ { sec = $0; next } sec ~ /^\[lints\][[:space:]]*$/ && /^[[:space:]]*workspace[[:space:]]*=[[:space:]]*true/ { ok = 1 } END { exit !ok }' "$m/Cargo.toml" 2>/dev/null \
    || { echo "FAIL: $m/Cargo.toml must have [lints] workspace = true (the workspace denies unsafe_code)" >&2; fail=1; }
done
# A listed file that no longer exists is a stale permission: refuse it so the list stays exact.
for k in "${!allowed[@]}"; do
  p="${k#* }"; [ -f "$p" ] || { echo "FAIL: $LIST allows a file that does not exist: $k" >&2; fail=1; }
done
[ "$fail" = 0 ] || exit 1
echo "OK: gated constructors only in their allowed files"
