#!/usr/bin/env bash
# Build the box EIF from the committed tree at HEAD and print PCR0-2.
# Native aarch64 only: CI (ubuntu-24.04-arm), a signer's arm64 machine (Apple Silicon or Graviton), or the
# door instance. Never on x86: no emulated EIF builds.
#
# Usage: ci/images/box-eif/build.sh <prod|dev> <out-dir>
#   needs docker with buildx, jq, NITRO_CLI (ci/images/box-eif/nitro-cli.sh) and NITRO_CLI_BLOBS: a directory
#   with the aarch64 platform blobs from ci/images/nitro-blobs/build.sh, checked here against the pins.
#   BUILD_NO_CACHE=1 rebuilds without the build cache (used for the reproducibility check).
# Writes to <out-dir>:
#   box-<log>.eif           the enclave image (its metadata section holds a build time, so the FILE hash is
#                           not reproducible; PCR0-2 are what is compared)
#   measurements-<log>.json nitro-cli's measurements
#   build-<log>.json        releaselog::BuildManifest (FORMATS §46, §71.18): {v, image, log, commit,
#                           trust_root_sha256, box_config_sha256, rulebook_mode_a_kms_arns,
#                           input_fingerprint, docker_image_id, pcrs, tools}
#   inputs-<log>.txt        the pinned-input manifest (scripts/image-inputs.sh)
# Exit 0 with "SKIP:" when crates/box-main does not exist yet; any other problem is a non-zero exit.
#
# ACCEPTANCE (SPEC "Release flow", required before any release uses this pipeline): two clean builds of the
# same commit, each with BUILD_NO_CACHE=1 into an empty <out-dir>, must give identical pcrs (PCR0-2)
# and docker_image_id in build-<log>.json. CI enforces this on every build (.github/workflows/box-eif.yml);
# signers repeat it on their own arm64 machine and compare against the released build-<log>.json.
set -euo pipefail
log="${1:-}"; out="${2:-}"
[ "$#" = 2 ] && [ -n "$out" ] || { echo "usage: build.sh <prod|dev> <out-dir>" >&2; exit 2; }
case "$log" in prod) root=release/trust-root.sha256;; dev) root=release/trust-root.dev.sha256;;
  *) echo "log must be prod or dev" >&2; exit 2;; esac
[ "$(uname -m)" = aarch64 ] || { echo "FAIL: box EIF builds only on native aarch64 (got $(uname -m))" >&2; exit 1; }
cd "$(git rev-parse --show-toplevel)"
if ! git cat-file -e HEAD:crates/box-main/Cargo.toml 2>/dev/null; then echo "SKIP: crates/box-main does not exist yet"; exit 0; fi
content="$(git show "HEAD:$root" 2>/dev/null)" && [[ "$content" =~ ^[0-9a-f]{64}$ ]] \
  && [ "$(git cat-file -s "HEAD:$root")" = 65 ] \
  || { echo "FAIL: $root must be exactly 64 lowercase hex + newline at HEAD (FORMATS §16)" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "FAIL: working tree not clean; the build uses HEAD only" >&2; exit 1; }
: "${NITRO_CLI:?set NITRO_CLI (ci/images/box-eif/nitro-cli.sh)}" "${NITRO_CLI_BLOBS:?set NITRO_CLI_BLOBS (ci/images/nitro-blobs/build.sh)}"
export NITRO_CLI_BLOBS
# `dev` log only (§71.69): with `dev-blob-*` pins at HEAD, a `dev` build uses AWS's published blobs
# pinned there instead of the from-source ones, and needs no blobs-accepted pin. Prod is never affected.
prefix=blob-aarch64; devblobs=0
if [ "$log" = dev ] && grep -q '^pin dev-blob-aarch64-' <<<"$(git show "HEAD:ci/images/box-eif/inputs.list")"; then
  prefix=dev-blob-aarch64; devblobs=1
  echo "WARNING: dev build with AWS-published blobs, NOT source-accepted (§71.69): $(git show "HEAD:ci/images/box-eif/inputs.list" | awk '$1=="pin" && $2=="dev-blobs-source" {print $3}')" >&2
fi
for f in Image Image.config cmdline init linuxkit nsm.ko; do
  want="$(git show "HEAD:ci/images/box-eif/inputs.list" | awk -v n="$prefix-$f" '$1=="pin" && $2==n {print $3}')"
  got="$(sha256sum "$NITRO_CLI_BLOBS/$f" 2>/dev/null | cut -d' ' -f1)" || got=""
  [ -n "$want" ] && [ "$got" = "$want" ] || { echo "FAIL: blob $f sha256 ${got:-missing} != pinned ${want:-none}" >&2; exit 1; }
done
# The blob pins must have passed the from-source acceptance rebuild: inputs.list carries
# "pin blobs-accepted <run-url> <sha256 of the manifest>", and that hash must equal the manifest the pins
# describe (the blobs.sha256 format of ci/images/nitro-blobs/build.sh).
list="$(git show "HEAD:ci/images/box-eif/inputs.list")"
acc="$(awk '$1=="pin" && $2=="blobs-accepted" {print $4}' <<<"$list")"
manifest="$(for f in Image Image.config cmdline init linuxkit nsm.ko; do
  printf '%s  %s\n' "$(awk -v n="blob-aarch64-$f" '$1=="pin" && $2==n {print $3}' <<<"$list")" "$f"
done | sha256sum | cut -d' ' -f1)"
if [ "$devblobs" = 0 ] && { ! [[ "$acc" =~ ^[0-9a-f]{64}$ ]] || [ "$acc" != "$manifest" ]; }; then
  echo "FAIL: blob pins not accepted: inputs.list needs 'pin blobs-accepted <from-source run URL> $manifest'" >&2; exit 1
fi
command -v jq >/dev/null || { echo "FAIL: jq is required" >&2; exit 1; }
# The box configuration baked into the image (FORMATS §71.18): release/box-config.<log>.json at HEAD, written only by
# the release CLI, public values only. The manifest carries its sha256 (binding every field) and its
# rulebook_mode_a_kms_arns (§71.17: introduction order, the last is the encrypt key; non-empty, no duplicates,
# KMS key ARNs, never an alias, which could be repointed).
cfgpath="release/box-config.$log.json"
git cat-file -e "HEAD:$cfgpath" 2>/dev/null || { echo "FAIL: $cfgpath missing at HEAD (FORMATS §71.18)" >&2; exit 1; }
# FORMATS §71.192: every staging/prod config is AWS-only (attestation.root_pem = the AWS Nitro root, aws.roots_pem =
# exactly Amazon Root CA 1-4, *.amazonaws.com hosts, vsock only, no standin key), checked on HEAD's committed files.
chk="$(mktemp -d)"; trap 'rm -rf "$chk"' EXIT
mkdir -p "$chk/release" "$chk/roots"
git show "HEAD:$cfgpath" > "$chk/$cfgpath"
git show HEAD:crates/box-attest-seal/roots/aws-nitro-enclaves-root-g1.der > "$chk/roots/nitro.der"
git show HEAD:tests/fixtures/amazon-root-ca-1-4.pem > "$chk/roots/amazon.pem"
AWS_NITRO_ROOT_DER="$chk/roots/nitro.der" AMAZON_ROOTS_PEM="$chk/roots/amazon.pem" \
  scripts/check-release-configs.sh "$chk/release"
cfg_sha="$(git show "HEAD:$cfgpath" | sha256sum | cut -d' ' -f1)"
ARN_RE='^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[a-z0-9-]+$' # = pb_formats::is_kms_key_arn: commercial partition, lowercase id only
arns="$(git show "HEAD:$cfgpath" | jq -ce --arg re "$ARN_RE" '.rulebook_mode_a_kms_arns
  | select(type == "array" and length > 0 and (unique | length) == length and all(.[]; type == "string" and test($re)))')" \
  || { echo "FAIL: $cfgpath: rulebook_mode_a_kms_arns must be a non-empty list of distinct KMS key ARNs (§71.17)" >&2; exit 1; }
mkdir -p "$out"; [ -z "$(ls -A "$out")" ] || { echo "FAIL: $out is not empty" >&2; exit 1; }
commit="$(git rev-parse HEAD)"; tag="caphub-box:$commit-$log"
nocache=(); [ "${BUILD_NO_CACHE:-0}" = 1 ] && nocache=(--no-cache)
meta="$out/.buildx-metadata.json"
git archive --format=tar "$commit" | docker buildx build --builder default --platform linux/arm64 \
  "${nocache[@]+"${nocache[@]}"}" --provenance=false --sbom=false --metadata-file "$meta" \
  --build-arg SOURCE_DATE_EPOCH=0 --build-arg LOG="$log" \
  --output "type=docker,name=$tag,rewrite-timestamp=true" -f ci/images/box-eif/Dockerfile -
# ImageRef.digest / BuildManifest.docker_image_id: the OCI image config digest (FORMATS §46).
image_id="$(jq -er '."containerimage.config.digest"' "$meta")"; rm -f "$meta"
[[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "FAIL: no image config digest from buildx: $image_id" >&2; exit 1; }
"$NITRO_CLI" build-enclave --docker-uri "$tag" --output-file "$out/box-$log.eif" > "$out/measurements-$log.json"
scripts/image-inputs.sh box-eif "$commit" > "$out/inputs-$log.txt"
pcr() { jq -er --arg k "$1" '.Measurements[$k]' "$out/measurements-$log.json"; }
p0="$(pcr PCR0)"; p1="$(pcr PCR1)"; p2="$(pcr PCR2)"
for p in "$p0" "$p1" "$p2"; do [[ "$p" =~ ^[0-9a-f]{96}$ ]] || { echo "FAIL: bad PCR value: $p" >&2; exit 1; }; done
[[ "$p0$p1$p2" =~ [1-9a-f] ]] || { echo "FAIL: all-zero PCRs" >&2; exit 1; }
# Build tools (BuildManifest.tools, sorted by name): pinned images by digest, nitro-cli by its binary,
# the platform blobs by their accepted manifest hash.
pinv() { awk -v n="$1" '$1=="pin" && $2==n {$1=$2=""; sub(/^  /,""); print}' <<<"$list"; }
digest() { local d="${1##*@sha256:}"; [[ "$d" =~ ^[0-9a-f]{64}$ ]] || { echo "FAIL: pin without sha256 digest: $1" >&2; exit 1; }; printf '%s' "$d"; }
# Plain assignments, so set -e stops on any failure (a $(...) inside an argument would not).
rust_img="$(pinv rust-image)"; runtime_img="$(pinv runtime-image)"; nix_img="$(pinv nix-image)"
rust_v="$(pinv rust-toolchain)"; ncli_v="$(pinv nitro-cli)"; kernel_v="$(pinv kernel | cut -d' ' -f1)"
rust_d="$(digest "$rust_img")"; rt_d="$(digest "$runtime_img")"; nix_d="$(digest "$nix_img")"
ncli_d="$(sha256sum < "$NITRO_CLI" | cut -d' ' -f1)"
for v in "$rust_v" "$ncli_v" "$kernel_v"; do [ -n "$v" ] || { echo "FAIL: missing tool pin in inputs.list" >&2; exit 1; }; done
tools="$(jq -n \
  --arg rust_v "$rust_v" --arg rust_d "$rust_d" \
  --arg rt_v "${runtime_img%%@*}" --arg rt_d "$rt_d" \
  --arg nix_v "${nix_img%%@*}" --arg nix_d "$nix_d" \
  --arg ncli_v "$ncli_v" --arg ncli_d "$ncli_d" \
  --arg blobs_v "linux $kernel_v" --arg blobs_d "$manifest" \
  '[{name:"rust-image", version:$rust_v, sha256:$rust_d},
    {name:"runtime-image", version:$rt_v, sha256:$rt_d},
    {name:"nix-image", version:$nix_v, sha256:$nix_d},
    {name:"nitro-cli", version:$ncli_v, sha256:$ncli_d},
    {name:"nitro-blobs-aarch64", version:$blobs_v, sha256:$blobs_d}] | sort_by(.name)')"
# releaselog::BuildManifest (FORMATS §46).
# The image is named "box": a Release that carries PCRs must hold exactly one image of that name (pb-releaselog's
# BOX_IMAGE_NAME), so any other name could never be signed into a box Release.
jq -n --arg log "$log" --arg commit "$commit" --arg root "$(git show "HEAD:$root" | sha256sum | cut -d' ' -f1)" \
  --arg fp "$(tail -1 "$out/inputs-$log.txt" | cut -d' ' -f2)" --arg id "$image_id" \
  --arg p0 "$p0" --arg p1 "$p1" --arg p2 "$p2" --argjson tools "$tools" \
  --arg cfg "$cfg_sha" --argjson arns "$arns" \
  '{v:1, image:"box", log:$log, commit:$commit, trust_root_sha256:$root, box_config_sha256:$cfg,
    rulebook_mode_a_kms_arns:$arns, input_fingerprint:$fp, docker_image_id:$id, pcrs:{pcr0:$p0, pcr1:$p1, pcr2:$p2},
    tools:$tools}' > "$out/build-$log.json"
for f in "box-$log.eif" "measurements-$log.json" "inputs-$log.txt" "build-$log.json"; do
  [ -s "$out/$f" ] || { echo "FAIL: $out/$f is empty" >&2; exit 1; }
done
echo "box EIF ($log) from $commit:"
jq -r '"PCR0 \(.pcrs.pcr0)\nPCR1 \(.pcrs.pcr1)\nPCR2 \(.pcrs.pcr2)\nimage \(.docker_image_id)\ninput fingerprint \(.input_fingerprint)"' "$out/build-$log.json"
