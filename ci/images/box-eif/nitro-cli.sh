#!/usr/bin/env bash
# Build nitro-cli from its pinned source (aws/aws-nitro-enclaves-cli, commit pinned in inputs.list) inside
# the pinned Rust image, natively on arm64. Only the nitro-cli BINARY comes from here: its bundled blobs
# are not used (they carry an end-of-life 4.14 kernel); the platform blobs come from
# ci/images/nitro-blobs (sdk-bootstrap build) and build.sh checks them against the pins in inputs.list.
# Prints a NITRO_CLI=... line for $GITHUB_ENV; for a shell use
#   set -a; eval "$(ci/images/box-eif/nitro-cli.sh <dir>)"; set +a
# Usage: ci/images/box-eif/nitro-cli.sh <work-dir>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
pin() { awk -v n="$1" '$1=="pin" && $2==n {print $3}' "$here/inputs.list"; }
ref="$(pin nitro-cli)"; repo="https://github.com/${ref%@*}"; commit="${ref#*@}"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "FAIL: nitro-cli pin is not a commit: $ref" >&2; exit 1; }
image="$(pin rust-image)"
work="$(cd "${1:?usage: nitro-cli.sh <work-dir>}" && pwd)"
src="$work/src"
git init -q "$src"
git -C "$src" fetch -q --depth 1 "$repo" "$commit"
git -C "$src" checkout -q FETCH_HEAD
[ "$(git -C "$src" rev-parse HEAD)" = "$commit" ] || { echo "FAIL: nitro-cli commit mismatch" >&2; exit 1; }
docker run --rm --user "$(id -u):$(id -g)" -v "$src":/src -w /src -e CARGO_HOME=/src/.cargo-home -e HOME=/tmp \
  "$image" cargo build --release --locked --bin nitro-cli >&2
echo "NITRO_CLI=$src/target/release/nitro-cli"
