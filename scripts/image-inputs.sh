#!/usr/bin/env bash
# Print the pinned-input manifest and fingerprint of one image at a git ref.
# Usage: scripts/image-inputs.sh <image> [ref]                 (ref default HEAD; list: ci/images/<image>/inputs.list)
#        scripts/image-inputs.sh --fingerprint <image> [ref]   (prints only the fingerprint)
# The manifest is built from COMMITTED content only (git ls-tree at <ref>), so CI and every signer's
# machine get the same fingerprint for the same commit; uncommitted edits never count.
#
# inputs.list line kinds (one per line, `#` comments, LF line endings):
#   path <repo-relative path>       must exist at <ref>; every tracked file under it, by the SHA-256
#                                   of its bytes (FORMATS §46: not git's SHA-1 blob id)
#   optional <repo-relative path>   same, but may be absent (recorded as "absent"), for inputs that
#                                   land later (e.g. the FORMATS §16 trust roots); adding one changes
#                                   the fingerprint
#   pin <name> <exact value>        base images by digest, tool versions, out-of-band hashes; a name
#                                   may appear once
# Paths are single tokens (no spaces). Symlinks and submodules inside listed paths are refused: their
# content would not be covered by the file hash. An empty list is refused.
# The fingerprint is ImageRef.inputs_sha256 / BuildManifest.input_fingerprint (FORMATS §46): SHA-256 over
# exactly the bytes printed before the final "fingerprint" line.
set -euo pipefail
only_fp=0; [ "${1:-}" = "--fingerprint" ] && { only_fp=1; shift; }
img="${1:?usage: image-inputs.sh [--fingerprint] <image> [ref]}"; ref="${2:-HEAD}"
[ "$#" -le 2 ] || { echo "usage: image-inputs.sh [--fingerprint] <image> [ref]" >&2; exit 2; }
case "$img" in *[!a-z0-9-]*|""|-*) echo "bad image name: $img" >&2; exit 2;; esac
cd "$(git rev-parse --show-toplevel)"
commit="$(git rev-parse --verify -q --end-of-options "$ref^{commit}")" || { echo "unknown ref: $ref" >&2; exit 2; }
list="ci/images/$img/inputs.list"
spec="$(git show "$commit:$list" 2>/dev/null)" || { echo "no $list at $ref" >&2; exit 2; }
case "$spec" in *$'\r'*) echo "$list: CRLF line endings are not allowed" >&2; exit 2;; esac

die() { echo "$list: $*" >&2; exit 2; }
# SHA-256 of a blob's bytes, cached per git object id.
declare -A sha=()
blob_sha256() { [ -n "${sha[$1]:-}" ] || sha[$1]="$(git cat-file blob "$1" | sha256sum | cut -d' ' -f1)"; printf '%s' "${sha[$1]}"; }
entries=0; pins=" "; lines=()
while read -r kind a b; do
  case "$kind" in
    ""|\#*) continue ;;
    path|optional)
      [ -n "$a" ] || die "$kind without a path"
      [ -z "$b" ] || die "path must be a single token (no spaces): $a $b"
      case "$a" in /*|..|../*|*/..|*/../*|-*) die "path must be repo-relative: $a";; esac
      rows="$(git ls-tree -r --full-tree "$commit" -- "$a")"
      if [ -z "$rows" ]; then
        [ "$kind" = optional ] || die "required path absent at $ref: $a (use 'optional' if intended)"
        lines+=("absent $a")
      else
        while IFS=$'\t' read -r meta file; do
          read -r mode type hash <<<"$meta"
          [ "$type" = blob ] || die "submodule/non-blob inside $a: $file"
          [ "$mode" != 120000 ] || die "symlink inside $a: $file"
          blob_sha256 "$hash" >/dev/null; lines+=("file ${sha[$hash]} $mode $file")
        done <<<"$rows"
      fi ;;
    pin)
      [ -n "$b" ] || die "pin without value: $a"
      case "$pins" in *" $a "*) die "pin '$a' appears more than once";; esac
      pins+="$a "; lines+=("pin $a $b") ;;
    *) die "unknown line kind: $kind" ;;
  esac
  entries=$((entries+1))
done <<<"$spec"
[ "$entries" -gt 0 ] || die "no entries"

manifest="$(printf 'image %s\n' "$img"; printf '%s\n' "${lines[@]}" | LC_ALL=C sort -u)"
fp="$(printf '%s\n' "$manifest" | sha256sum | cut -d' ' -f1)"
if [ "$only_fp" = 1 ]; then echo "$fp"; else printf '%s\nfingerprint %s\n' "$manifest" "$fp"; fi
