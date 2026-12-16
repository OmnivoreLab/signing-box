#!/usr/bin/env bash
# Build cargo-deny for CI from its crates.io source (pin.txt: version + the index's sha256 of the .crate) with
# OUR lockfile (Cargo.lock here): upstream's, with only serde, serde_core and serde_derive moved off the yanked
# 1.0.229. `cargo install --locked` would use upstream's lock, which holds the yanked release.
# Usage: ci/tools/cargo-deny/build.sh <bin-dir>   (installs <bin-dir>/cargo-deny)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; dest="${1:?usage: build.sh <bin-dir>}"
read -r kind name ver sum < "$here/pin.txt"
[ "$kind $name" = "crate cargo-deny" ] && [[ "$sum" =~ ^[0-9a-f]{64}$ ]] || { echo "FAIL: bad pin.txt" >&2; exit 1; }
[ -z "${CARGO_DENY_VERSION:-}" ] || [ "$CARGO_DENY_VERSION" = "$ver" ] \
  || { echo "FAIL: CARGO_DENY_VERSION $CARGO_DENY_VERSION != pin.txt $ver" >&2; exit 1; }
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/c.crate" "https://static.crates.io/crates/$name/$name-$ver.crate"
got="$(sha256sum "$work/c.crate" | cut -d' ' -f1)"
[ "$got" = "$sum" ] || { echo "FAIL: $name-$ver.crate sha256 $got != pinned $sum" >&2; exit 1; }
tar -xzf "$work/c.crate" -C "$work"; src="$work/$name-$ver"
python3 -I "$here/lockcheck.py" only-serde "$src/Cargo.lock" "$here/Cargo.lock"
cp "$here/Cargo.lock" "$src/Cargo.lock"
cargo build --locked --release --manifest-path "$src/Cargo.toml" --target-dir "$work/target"
install -D -m 0755 "$work/target/release/cargo-deny" "$dest/cargo-deny"
echo "cargo-deny $ver built with ci/tools/cargo-deny/Cargo.lock: $(sha256sum < "$dest/cargo-deny" | cut -d' ' -f1)"
