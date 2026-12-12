#!/usr/bin/env bash
# The EIF shared-object rule (FORMATS §71.192), on the EIF's full root filesystem:
#   1. our own files carry no .so: scripts/check-rootfs-libs.sh on /rootfs (the EIF Dockerfile runs it separately);
#   2. /etc/ld.so.preload is absent;
#   3. no LD_PRELOAD in the EIF's init/env: the rootfs's /etc/environment, /etc/profile, /etc/profile.d/*,
#      /etc/default/* and /etc/ld.so.conf*, and every non-comment line of the extra files given (the Dockerfile:
#      ENV, CMD, ENTRYPOINT);
#   4. the full .so set (scripts/list-so.sh: path + sha256, symlinks by target) EQUALS the committed manifest, which
#      ci/images/box-eif/gen-base-so-manifest.sh generates from the pinned runtime base. Any added, removed or changed
#      .so fails. A manifest with no entries (the placeholder) fails: fail-closed until it is generated.
# The manifests are per arch (ci/images/box-eif/base-so.<amd64|arm64>.manifest); each carries a "# arch: <arch>"
# header line. With SO_ARCH set (the EIF Dockerfile passes TARGETARCH), the manifest must say exactly that arch.
# Usage: [SO_ARCH=amd64|arm64] scripts/check-eif-so-manifest.sh <rootfs-dir> <manifest> [file-to-scan-for-LD_PRELOAD...]
# Negative tests: scripts/test-check-eif-so-manifest.sh.
set -euo pipefail
[ "$#" -ge 2 ] || { echo "usage: scripts/check-eif-so-manifest.sh <rootfs-dir> <manifest> [file...]" >&2; exit 2; }
root="$1"; manifest="$2"; shift 2
here="$(cd "$(dirname "$0")" && pwd)"
[ -d "$root" ] || { echo "FAIL: $root is not a directory; refusing (fail-closed)" >&2; exit 1; }
[ -f "$manifest" ] && [ -r "$manifest" ] || { echo "FAIL: manifest $manifest missing or unreadable" >&2; exit 1; }
bad=0

# The manifest is the one for this arch.
if [ -n "${SO_ARCH:-}" ]; then
  case "$SO_ARCH" in amd64|arm64) ;; *) echo "FAIL: SO_ARCH=$SO_ARCH (amd64 or arm64)" >&2; exit 1 ;; esac
  march="$(sed -n 's/^# arch: \([a-z0-9]*\)$/\1/p' "$manifest")"
  [ "$march" = "$SO_ARCH" ] \
    || { echo "FAIL: $manifest is for arch '$march', the EIF is $SO_ARCH (wrong-arch manifest)" >&2; exit 1; }
fi

# 2. No preload file.
if [ -e "$root/etc/ld.so.preload" ] || [ -L "$root/etc/ld.so.preload" ]; then
  echo "FAIL: $root/etc/ld.so.preload exists (no preload hook in the EIF)" >&2; bad=1
fi

# 3. No LD_PRELOAD in init/env files of the rootfs, nor in the non-comment lines of the extra files.
envfiles=()
for f in "$root/etc/environment" "$root/etc/profile" "$root"/etc/profile.d/* "$root"/etc/default/* \
         "$root"/etc/ld.so.conf "$root"/etc/ld.so.conf.d/*; do
  [ -f "$f" ] && envfiles+=("$f")
done
for f in "${envfiles[@]}"; do
  if LC_ALL=C grep -a -q -F 'LD_PRELOAD' -- "$f"; then echo "FAIL: LD_PRELOAD in $f" >&2; bad=1; fi
done
for f in "$@"; do
  [ -f "$f" ] && [ -r "$f" ] || { echo "FAIL: $f missing or unreadable; refusing (fail-closed)" >&2; exit 1; }
  if LC_ALL=C grep -v -E '^[[:space:]]*#' -- "$f" | LC_ALL=C grep -q -F 'LD_PRELOAD'; then
    echo "FAIL: LD_PRELOAD in $f (ENV / init of the EIF)" >&2; bad=1
  fi
done

# 4. The .so set equals the manifest.
want="$(LC_ALL=C grep -v -E '^[[:space:]]*(#|$)' -- "$manifest" | LC_ALL=C sort || true)"
if [ -z "$want" ]; then
  echo "FAIL: $manifest has no entries (placeholder): generate it with ci/images/box-eif/gen-base-so-manifest.sh" >&2
  exit 1
fi
if LC_ALL=C grep -v -q -E '^/[^ ]+ ([0-9a-f]{64}|link:[^ ]+)$' <<<"$want"; then
  echo "FAIL: $manifest has a malformed line:" >&2
  LC_ALL=C grep -v -E '^/[^ ]+ ([0-9a-f]{64}|link:[^ ]+)$' <<<"$want" | head -5 >&2; exit 1
fi
have="$("$here/list-so.sh" "$root")"
if [ "$have" != "$want" ]; then
  echo "FAIL: the EIF's shared objects differ from $manifest (< manifest, > rootfs):" >&2
  diff <(printf '%s\n' "$want") <(printf '%s\n' "$have") | grep -E '^[<>]' | head -40 >&2 || true
  bad=1
fi

[ "$bad" = 0 ] || exit 1
echo "OK: $(wc -l <<<"$have") shared objects equal $manifest; no ld.so.preload, no LD_PRELOAD"
