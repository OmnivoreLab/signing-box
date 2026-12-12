#!/usr/bin/env bash
# Cross-builds the aarch64 door binary (caphub-door) for the door AMI on x86 (no paid arm runners) and
# writes the artifact aws-infra's AMI build consumes (aws-door's spec).
# Usage: ci/door/build.sh <prod|dev|capdev> <out-dir>
#   The baked trust root is a declared per-log build input (FORMATS §71.24, §16): prod -> release/trust-root.sha256,
#   `dev` -> release/trust-root.dev.sha256 (staging continues it), capdev -> release/trust-root.capdev.sha256 (the
#   capdev door only, never a staging/prod door).
#   Runs inside the pinned rust image with the aarch64 cross toolchain installed (.github/workflows/door.yml):
#   rustup target aarch64-unknown-linux-gnu, Debian gcc-aarch64-linux-gnu / binutils-aarch64-linux-gnu.
# Writes to <out-dir>: caphub-door, caphub-door.service, caphub-door-nftables.service, caphub-door-nftables,
#   SHA256SUMS (sha256sum format, for provision.sh's `sha256sum -c`; covers COMMIT too), COMMIT (40 hex),
#   door-<log>.sha256.json ({commit, log, files: {name: sha256}}).
# Fails, building nothing, when the trust root for <log> is missing or malformed (FORMATS §16), when a systemd file
# is missing, when the tree is dirty, when a `prod`/`dev` door would carry the capdev root, when any crate declares a
# stand-in feature or the release set carries a test-only feature, when the binary holds stand-in, shim or capdev-root
# material (scripts/check-binary-no-standin.sh), or when the binary needs a glibc newer than 2.34
# (the AMI is Amazon Linux 2023).
set -euo pipefail
log="${1:-}"; out="${2:-}"
[ "$#" = 2 ] && [ -n "$out" ] || { echo "usage: ci/door/build.sh <prod|dev|capdev> <out-dir>" >&2; exit 2; }
case "$log" in prod) root=release/trust-root.sha256 ;; dev) root=release/trust-root.dev.sha256 ;;
  capdev) root=release/trust-root.capdev.sha256 ;;
  *) echo "log must be prod, dev or capdev" >&2; exit 2 ;; esac
cd "$(git rev-parse --show-toplevel)"
[ -z "$(git status --porcelain)" ] || { echo "FAIL: working tree not clean; the door builds from HEAD only" >&2; exit 1; }
# The trust root baked in via option_env!: exactly 64 lowercase hex + newline at HEAD; passed without the newline.
content="$(git show "HEAD:$root" 2>/dev/null)" && [[ "$content" =~ ^[0-9a-f]{64}$ ]] \
  && [ "$(git cat-file -s "HEAD:$root")" = 65 ] \
  || { echo "FAIL: $root must exist at HEAD as exactly 64 lowercase hex + newline (FORMATS §16); nothing built" >&2; exit 1; }
# FORMATS §71.192: a staging/prod door never carries the capdev root. The refusal is keyed on LOG: only
# LOG=capdev bakes it. The door has no stand-in mode: what it follows is exactly the baked root, which
# DOOR_EXPECT_TRUST_ROOT must equal.
capdev="$(git show HEAD:release/trust-root.capdev.sha256 2>/dev/null || true)"
[[ "$capdev" =~ ^[0-9a-f]{64}$ ]] \
  || { echo "FAIL: release/trust-root.capdev.sha256 must exist at HEAD (64 lowercase hex); nothing built" >&2; exit 1; }
if [ "$log" != capdev ] && [ "$content" = "$capdev" ]; then
  echo "FAIL: $root (LOG=$log) is the capdev log's trust root; a staging/prod door never carries it (§71.192)" >&2; exit 1
fi
UNITS=(door/systemd/caphub-door.service door/systemd/caphub-door-nftables.service door/systemd/caphub-door-nftables)
for u in "${UNITS[@]}"; do
  git cat-file -e "HEAD:$u" 2>/dev/null || { echo "FAIL: $u missing at HEAD; nothing built" >&2; exit 1; }
done
mkdir -p "$out"; [ -z "$(ls -A "$out")" ] || { echo "FAIL: $out is not empty" >&2; exit 1; }

# The release set: no stand-in feature or module anywhere (FORMATS §71.192), no test-only
# crate or feature in the door's own subtree; release profile checks.
# FORMATS §71.197/§71.205: only the capdev door is a `dev-log` build (pb-releaselog reads the capdev log, with its
# box-fields ceiling, only under that feature; its root is the build input CAPHUB_BOX_DEV_LOG_ROOT). A staging/prod
# door has no `dev-log`, no such input in its environment, and the release-set check refuses the feature.
feats=(); devallow=0
if [ "$log" = capdev ]; then feats=(--features dev-log); devallow=1; fi
scripts/check-no-standin.sh
ALLOW_DEV_LOG=$devallow scripts/check-no-standin.sh -p caphub-door "${feats[@]}"

T=aarch64-unknown-linux-gnu
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
if [ "$log" = capdev ]; then
  CAPHUB_DOOR_TRUST_ROOT="$content" CAPHUB_BOX_DEV_LOG_ROOT="$capdev" \
    cargo build --release --locked -p caphub-door --bin caphub-door --target "$T" "${feats[@]}"
else
  CAPHUB_DOOR_TRUST_ROOT="$content" env -u CAPHUB_BOX_DEV_LOG_ROOT \
    cargo build --release --locked -p caphub-door --bin caphub-door --target "$T"
fi
bin="${CARGO_TARGET_DIR:-target}/$T/release/caphub-door"
grep -q 'architecture: aarch64' <<<"$(aarch64-linux-gnu-objdump -f "$bin")" \
  || { echo "FAIL: $bin is not an aarch64 binary" >&2; exit 1; }
# The capdev door (LOG=capdev) carries the capdev trust root; every other marker still applies.
if [ "$log" = capdev ]; then ALLOW_CAPDEV_TRUST_ROOT=1 scripts/check-binary-no-standin.sh "$bin"
else scripts/check-binary-no-standin.sh "$bin"; fi
# Amazon Linux 2023 has glibc 2.34: no versioned glibc symbol newer than that.
newest="$(aarch64-linux-gnu-objdump -T "$bin" | grep -oE 'GLIBC_[0-9]+(\.[0-9]+)*' | sed 's/GLIBC_//' | sort -V | tail -n 1)"
[ -n "$newest" ] || { echo "FAIL: no GLIBC symbol versions found in $bin (not dynamically linked against glibc?)" >&2; exit 1; }
[ "$(printf '%s\n2.34\n' "$newest" | sort -V | tail -n 1)" = 2.34 ] \
  || { echo "FAIL: $bin needs GLIBC_$newest; the AMI (Amazon Linux 2023) has glibc 2.34" >&2; exit 1; }

install -m 0555 "$bin" "$out/caphub-door"
for u in "${UNITS[@]}"; do git show "HEAD:$u" > "$out/$(basename "$u")"; done
chmod 0555 "$out/caphub-door-nftables"
names=(caphub-door caphub-door.service caphub-door-nftables.service caphub-door-nftables COMMIT)
commit="$(git rev-parse HEAD)"
printf '%s\n' "$commit" > "$out/COMMIT"
(cd "$out" && sha256sum "${names[@]}") > "$out/SHA256SUMS"
{
  printf '{"commit":"%s","log":"%s","files":{' "$commit" "$log"
  sep=""; while read -r sum name; do printf '%s"%s":"%s"' "$sep" "$name" "$sum"; sep=","; done < "$out/SHA256SUMS"
  printf '}}\n'
} > "$out/door-$log.sha256.json"
sums_sha="$(sha256sum < "$out/SHA256SUMS" | cut -d' ' -f1)"
echo "door ($log) from $commit, newest glibc symbol GLIBC_$newest:"; cat "$out/SHA256SUMS"
echo "sha256 of SHA256SUMS (aws-infra ARTIFACT_SUMS_SHA256): $sums_sha"
# The digest aws-infra pins for the AMI build, in the run summary.
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo "### door ($log) from $commit"; echo '```'; cat "$out/SHA256SUMS"; echo '```'
    echo "ARTIFACT_SUMS_SHA256 = \`$sums_sha\`"; } >> "$GITHUB_STEP_SUMMARY"
fi
