#!/usr/bin/env bash
# FORMATS §71.192: the LD_PRELOAD test shim (a stand-in tool outside the box crates) is never in an image. The box image's own files may
# hold no shared object but glibc's runtime (libc.so.6, libm.so.6, libgcc_s.so.1, ld-linux*), and no preload hook.
# Usage: scripts/check-rootfs-libs.sh <rootfs dir | file list>
#   <rootfs dir>  a directory tree (e.g. the EIF build's /rootfs, the files the box image adds);
#   <file list>   a regular file with one path per line (e.g. `tar -t` of an exported image).
# FAIL on: any *.so / *.so.N... file other than the glibc set; any name mentioning a shim or preload
# (*shim*.so*, *preload*.so*); /etc/ld.so.preload. Plain bash + coreutils. Negative tests:
# scripts/test-check-rootfs-libs.sh.
set -euo pipefail
[ "$#" = 1 ] || { echo "usage: scripts/check-rootfs-libs.sh <rootfs dir | file list>" >&2; exit 2; }
src="$1"
if [ -d "$src" ]; then
  list="$(cd "$src" && find . -mindepth 1 \( -type f -o -type l \) -print | sed 's|^\./|/|')"
elif [ -f "$src" ] && [ -r "$src" ]; then
  list="$(sed 's|^\./|/|; s|^\([^/]\)|/\1|' "$src")"
else
  echo "FAIL: $src is neither a directory nor a readable file list; refusing (fail-closed)" >&2; exit 1
fi

bad=""
while IFS= read -r p; do
  [ -n "$p" ] || continue
  base="${p##*/}"
  if [ "$p" = /etc/ld.so.preload ]; then bad="$bad$p (preload hook)"$'\n'; continue; fi
  case "$base" in
    *.so|*.so.[0-9]*) ;;
    *) continue ;;
  esac
  case "$base" in
    libc.so.6|libm.so.6|libgcc_s.so.1|ld-linux*.so*) ;;
    *) bad="$bad$p"$'\n' ;;
  esac
done <<<"$list"

if [ -n "$bad" ]; then
  printf '%s' "$bad"
  echo "FAIL: $src holds shared objects beyond glibc's runtime (libc.so.6, libm.so.6, libgcc_s.so.1, ld-linux*) or a preload hook (FORMATS §71.192: the dev shim is never in an image)" >&2
  exit 1
fi
echo "OK: $src holds no shared object beyond glibc's runtime and no preload hook"
