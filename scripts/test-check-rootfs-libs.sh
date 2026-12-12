#!/usr/bin/env bash
# Negative tests for scripts/check-rootfs-libs.sh (FORMATS §71.192): the LD_PRELOAD test shim, any other
# shared object and a preload hook are refused in an image's files; glibc's runtime is allowed. Directory and
# file-list inputs both. Plain bash + coreutils.  Usage: scripts/test-check-rootfs-libs.sh
set -euo pipefail
CHECK="$(cd "$(dirname "$0")" && pwd)/check-rootfs-libs.sh"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
pass=0; failed=0
BASE=(usr/local/bin/caphub-box etc/caphub-box/config.json etc/caphub/trust-root.sha256)

# case_ <name> <expect: pass|fail> <extra paths...>: once as a directory tree, once as a file list.
case_() {
  local name="$1" expect="$2"; shift 2
  local d="$WORK/$name" p mode rc got
  mkdir -p "$d/root"
  for p in "${BASE[@]}" "$@"; do mkdir -p "$d/root/$(dirname "$p")"; : > "$d/root/$p"; done
  printf '%s\n' "${BASE[@]}" "$@" > "$d/list"
  for mode in root list; do
    rc=0; got=pass
    "$CHECK" "$d/$mode" >"$d.$mode.log" 2>&1 || rc=$?
    if [ "$rc" != 0 ]; then
      if [ "$rc" = 1 ] && grep -q '^FAIL: ' "$d.$mode.log"; then got=fail; else got="error(rc=$rc)"; fi
    fi
    if [ "$got" = "$expect" ]; then pass=$((pass+1)); echo "ok   $name [$mode] ($expect)"
    else failed=$((failed+1)); echo "FAIL $name [$mode]: expected $expect, got $got"; sed 's/^/     | /' "$d.$mode.log"; fi
  done
}

case_ box-files-only-is-ok    pass
case_ glibc-runtime-is-ok     pass lib/aarch64-linux-gnu/libc.so.6 lib/aarch64-linux-gnu/libm.so.6 \
  lib/aarch64-linux-gnu/libgcc_s.so.1 lib/ld-linux-aarch64.so.1 lib64/ld-linux-x86-64.so.2
case_ dev-shim                fail usr/local/lib/libdev_shim.so
case_ shim-renamed            fail opt/x/libnsm.so
case_ versioned-so            fail usr/lib/libssl.so.3
case_ so-with-minor           fail usr/lib/libfoo.so.1.2.3
case_ preload-hook            fail etc/ld.so.preload
case_ libc-lookalike          fail usr/lib/libc.so.6.shim
case_ so-in-name-only-is-ok   pass usr/share/doc/notes.so.txt

rc=0; "$CHECK" "$WORK/missing" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then pass=$((pass+1)); echo "ok   missing-input (fail)"; else failed=$((failed+1)); echo "FAIL missing-input: rc=$rc"; fi

echo "rootfs library check tests: $pass passed, $failed failed"
[ "$failed" = 0 ]
