#!/usr/bin/env bash
# List the images whose pinned-input fingerprint differs between two git refs (SPEC "Release flow":
# only images whose inputs changed are rebuilt; the release reuses unchanged fingerprints).
# Usage: scripts/changed-images.sh [--json] <base-ref> [head-ref]   -> images changed since <base-ref>
#        scripts/changed-images.sh [--json] --all [head-ref]        -> every image (manual / first builds)
# --json prints ["img",...] for a CI matrix. An image that is new at head counts as changed; a removed
# image is not listed. Any error (bad ref, bad flag, bad inputs.list) exits non-zero, never "[]".
set -euo pipefail
usage() { echo "usage: changed-images.sh [--json] (<base-ref> | --all) [head-ref]" >&2; exit 2; }
json=0; all=0; args=()
for a in "$@"; do
  case "$a" in
    --json) json=1 ;;
    --all) all=1 ;;
    -*) usage ;;
    *) args+=("$a") ;;
  esac
done
if [ "$all" = 1 ]; then [ "${#args[@]}" -le 1 ] || usage; base=""; head="${args[0]:-HEAD}"
else [ "${#args[@]}" -ge 1 ] && [ "${#args[@]}" -le 2 ] || usage; base="${args[0]}"; head="${args[1]:-HEAD}"; fi
here="$(cd "$(dirname "$0")" && pwd)"
cd "$(git rev-parse --show-toplevel)"
head_c="$(git rev-parse --verify -q --end-of-options "$head^{commit}")" || { echo "unknown head ref: $head" >&2; exit 2; }
if [ "$all" = 0 ]; then
  base_c="$(git rev-parse --verify -q --end-of-options "$base^{commit}")" || { echo "unknown base ref: $base" >&2; exit 2; }
fi
images="$(git ls-tree -d --name-only "$head_c" ci/images/)"
changed=()
while IFS= read -r dir; do
  [ -n "$dir" ] || continue
  img="${dir#ci/images/}"
  h="$("$here/image-inputs.sh" --fingerprint "$img" "$head_c")"
  if [ "$all" = 1 ]; then changed+=("$img"); continue; fi
  if git cat-file -e "$base_c:ci/images/$img/inputs.list" 2>/dev/null; then
    # A list that is malformed at the base counts as changed (the head list is valid).
    b="$("$here/image-inputs.sh" --fingerprint "$img" "$base_c" 2>/dev/null || echo invalid)"
  else
    b=none
  fi
  [ "$h" = "$b" ] || changed+=("$img")
done <<<"$images"
if [ "$json" = 1 ]; then
  printf '['; sep=""; for i in "${changed[@]+"${changed[@]}"}"; do printf '%s"%s"' "$sep" "$i"; sep=","; done; printf ']\n'
else
  for i in "${changed[@]+"${changed[@]}"}"; do echo "$i"; done
fi
