#!/usr/bin/env bash
# Build the aarch64 Nitro Enclaves blobs (ci/images/nitro-blobs/blobs.nix) in the pinned Nix image and
# write their sha256 manifest. Cross-compiled from x86_64 like upstream's CI, so it runs on x86 CI runners
# and on any x86_64 machine with Docker.
# Usage: ci/images/nitro-blobs/build.sh <out-dir> [--from-source]
#   --from-source  no BUILT output from any binary cache (README "What from source means"):
#                  fetch-sources.sh substitutes only fixed-output derivations (sources, bootstrap seeds), each
#                  re-hashed against its pin, then every other derivation is built with --option substitute
#                  false. Also writes <out-dir>/prefetched.txt and <out-dir>/from-source.txt.
#                  REQUIRED once per pin change: its manifest must equal the pins before they are accepted;
#                  record the run (machine) in inputs.list.
# Writes <out-dir>/aarch64/{Image,Image.config,cmdline,init,linuxkit,nsm.ko} (exactly these) and
# <out-dir>/blobs.sha256.
set -euo pipefail
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || { echo "usage: build.sh <out-dir> [--from-source]" >&2; exit 2; }
out="$1"; mode="${2:-}"
case "$mode" in ""|--from-source) ;; *) echo "usage: build.sh <out-dir> [--from-source]" >&2; exit 2;; esac
case "$out" in *:*|*,*) echo "out-dir must not contain ':' or ','" >&2; exit 2;; esac
NIX_IMAGE=nixos/nix@sha256:746280551ddc1c72177d1a597c05eacac86dfaa18d5d649bf86411278bcd5470 # nix 2.36.0
BLOBS=(Image Image.config cmdline init linuxkit nsm.ko)
here="$(cd "$(dirname "$0")" && pwd)"
# Docker talks to the host daemon: PB_WORK_ROOT paths must be translated (PB_HOST_ROOT). Resolve before any
# side effect so a missing mapping stops the script.
WORK_ROOT="${PB_WORK_ROOT:-/work}" # the workspace folder in here; PB_HOST_ROOT is the same folder on the host
to_host() {
  case "$1" in
    "$WORK_ROOT"/*) [ -n "${PB_HOST_ROOT:-}" ] || { echo "set PB_HOST_ROOT for PB_WORK_ROOT paths" >&2; return 1; }
                  echo "$PB_HOST_ROOT${1#"$WORK_ROOT"}" ;;
    *) echo "$1" ;;
  esac
}
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
recipe_host="$(to_host "$here")" || exit 2
out_host="$(to_host "$out")" || exit 2
mkdir -p "$out"
[ -z "$(ls -A "$out")" ] || { echo "FAIL: $out is not empty" >&2; exit 1; }
subst=(); [ "$mode" = --from-source ] && subst=(--option substitute false)
# --from-source: fetch-sources.sh first substitutes only fixed-output derivations (hash-checked), then the
# build runs with substitution off (no BUILT output from any cache).
prefetch=""; [ "$mode" = --from-source ] && prefetch="sh /recipe/fetch-sources.sh"
# The container is the isolation boundary: unprivileged, no Docker socket, recipe read-only. nix's own
# sandbox would need privileges (do not add --privileged or seccomp=unconfined to get it).
docker run --rm --label pb.purpose=nitro-blobs \
  --mount "type=bind,src=$recipe_host,dst=/recipe,readonly" --mount "type=bind,src=$out_host,dst=/out" \
  "$NIX_IMAGE" sh -euc '
    uid="$1"; gid="$2"; prefetch="$3"; shift 3
    [ -z "$(ls -A /out)" ] || { echo "FAIL: /out is not empty inside the container (host path mapping?)" >&2; exit 1; }
    if [ -n "$prefetch" ]; then $prefetch; chown "$uid:$gid" /out/prefetched.txt /out/from-source.txt; fi
    nix-build /recipe/blobs.nix --option allow-import-from-derivation false --option sandbox false --option filter-syscalls false "$@" -o /tmp/result
    mkdir /out/aarch64 && cp -L /tmp/result/* /out/aarch64/ && chmod -R u+w /out/aarch64
    chown -R "$uid:$gid" /out/aarch64' sh "$(id -u)" "$(id -g)" "$prefetch" "${subst[@]+"${subst[@]}"}"
if [ "$mode" = --from-source ]; then
  for f in prefetched.txt from-source.txt; do [ -f "$out/$f" ] || { echo "FAIL: from-source record $f missing" >&2; exit 1; }; done
  [ -s "$out/from-source.txt" ] || { echo "FAIL: from-source.txt is empty" >&2; exit 1; }
fi
got="$(cd "$out/aarch64" && ls -A | LC_ALL=C sort | tr '\n' ' ')"
want="$(printf '%s\n' "${BLOBS[@]}" | LC_ALL=C sort | tr '\n' ' ')"
[ "$got" = "$want" ] || { echo "FAIL: output files are [$got], expected exactly [$want]" >&2; exit 1; }
for f in "${BLOBS[@]}"; do
  [ -f "$out/aarch64/$f" ] && [ ! -L "$out/aarch64/$f" ] && [ -s "$out/aarch64/$f" ] || { echo "FAIL: bad output $f" >&2; exit 1; }
done
(cd "$out/aarch64" && sha256sum "${BLOBS[@]}") > "$out/blobs.sha256"
echo "nitro blobs (aarch64) built$( [ "$mode" = --from-source ] && echo ' without binary cache'):"
cat "$out/blobs.sha256"
