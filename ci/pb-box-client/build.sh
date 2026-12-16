#!/usr/bin/env bash
# Builds the pb-box-client sidecar image for one release log (FORMATS §71.197): the log's trust root is a declared
# per-log build input, baked in at build time (CAPHUB_PBBC_TRUST_ROOT), like the door's (ci/door/build.sh):
#   prod   -> release/trust-root.sha256        (production log)
#   `dev`  -> release/trust-root.dev.sha256    (the `dev` log; staging continues it)
#   capdev -> release/trust-root.capdev.sha256 (the `dev-log` sidecar build only; never a staging/prod sidecar)
#             + release/standin-attestation-root.capdev.sha256 (the one attestation root it accepts, DER SHA-256)
# The BUILD decides the attestation root (crates/pb-box-client/src/root.rs): `prod`/`dev` builds (no `dev-log` feature, no
# capdev constant) trust the compiled AWS Nitro root only, and PBBC_ATTESTATION_ROOT_PEM set is a boot error there;
# capdev builds with the `dev-log` feature (the image build enables it for LOG=capdev only), which requires that file.
# Usage: ci/pb-box-client/build.sh <prod|dev|capdev> <image-tag>
# Fails, building nothing, when the tree is dirty, when the root for <log> is missing or malformed (FORMATS §16), or
# when a `prod`/`dev` sidecar would carry the capdev root; the image build repeats those checks and scans the binary
# (scripts/check-binary-no-standin.sh; ALLOW_CAPDEV_TRUST_ROOT=1 for LOG=capdev only). Build context: `git archive
# HEAD` (committed files only), crates/pb-box-client/Dockerfile.
set -euo pipefail
log="${1:-}"; tag="${2:-}"
[ "$#" = 2 ] && [ -n "$tag" ] || { echo "usage: ci/pb-box-client/build.sh <prod|dev|capdev> <image-tag>" >&2; exit 2; }
case "$log" in prod) root=release/trust-root.sha256 ;; dev) root=release/trust-root.dev.sha256 ;;
  capdev) root=release/trust-root.capdev.sha256 ;;
  *) echo "log must be prod, dev or capdev" >&2; exit 2 ;; esac
cd "$(git rev-parse --show-toplevel)"
[ -z "$(git status --porcelain)" ] || { echo "FAIL: working tree not clean; the sidecar builds from HEAD only" >&2; exit 1; }
content="$(git show "HEAD:$root" 2>/dev/null)" && [[ "$content" =~ ^[0-9a-f]{64}$ ]] \
  && [ "$(git cat-file -s "HEAD:$root")" = 65 ] \
  || { echo "FAIL: $root must exist at HEAD as exactly 64 lowercase hex + newline (FORMATS §16); nothing built" >&2; exit 1; }
capdev="$(git show HEAD:release/trust-root.capdev.sha256 2>/dev/null || true)"
[[ "$capdev" =~ ^[0-9a-f]{64}$ ]] \
  || { echo "FAIL: release/trust-root.capdev.sha256 must exist at HEAD (64 lowercase hex); nothing built" >&2; exit 1; }
if [ "$log" != capdev ] && [ "$content" = "$capdev" ]; then
  echo "FAIL: $root (LOG=$log) is the capdev log's trust root; a staging/prod sidecar never carries it (§71.197)" >&2; exit 1
fi
# FORMATS §71.197: a capdev sidecar bakes in the one attestation root it accepts (its DER SHA-256).
att=release/standin-attestation-root.capdev.sha256
if [ "$log" = capdev ]; then
  a="$(git show "HEAD:$att" 2>/dev/null || true)"
  [[ "$a" =~ ^[0-9a-f]{64}$ ]] && [ "$(git cat-file -s "HEAD:$att")" = 65 ] \
    || { echo "FAIL: $att must exist at HEAD as exactly 64 lowercase hex + newline; nothing built" >&2; exit 1; }
fi
git archive --format=tar HEAD | docker build -f crates/pb-box-client/Dockerfile --build-arg "LOG=$log" -t "$tag" -
echo "pb-box-client ($log, trust root $content) from $(git rev-parse HEAD): $tag"
