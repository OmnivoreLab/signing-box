#!/usr/bin/env bash
# Lists every shared object under <root> (FORMATS §71.192, the EIF shared-object rule), one line each, sorted (C):
#   <absolute path> <sha256>          a regular file named *.so or *.so.*
#   <absolute path> link:<target>     a symlink named so (its target as stored, not followed)
# `/proc`, `/sys` and `/dev` are skipped. The same listing is the committed manifest (ci/images/box-eif/gen-base-so-manifest.sh
# runs this script inside the pinned base image) and what scripts/check-eif-so-manifest.sh compares it against.
# Usage: scripts/list-so.sh <root>
set -euo pipefail
root="${1:-}"
[ "$#" = 1 ] && [ -d "$root" ] || { echo "usage: scripts/list-so.sh <root-dir>" >&2; exit 2; }
cd "$root"
list="$(LC_ALL=C find . \( -path ./proc -o -path ./sys -o -path ./dev \) -prune \
  -o \( -name '*.so' -o -name '*.so.*' \) \( -type f -o -type l \) -print)"
[ -n "$list" ] || exit 0
while IFS= read -r p; do
  case "$p" in *' '*) echo "FAIL: shared object path with a space: $p" >&2; exit 1 ;; esac
  if [ -L "$p" ]; then
    printf '%s link:%s\n' "/${p#./}" "$(readlink -- "$p")"
  else
    printf '%s %s\n' "/${p#./}" "$(sha256sum -- "$p" | cut -d' ' -f1)"
  fi
done <<<"$list" | LC_ALL=C sort
