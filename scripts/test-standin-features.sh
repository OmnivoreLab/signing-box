#!/usr/bin/env bash
# Explicit feature-set tests for the transport stand-in (request from caphub-box-transport).
# `cargo test --workspace` enables box-transport/local-standin only implicitly, through box-main's
# dev-dependency (feature unification). These runs make both sides explicit:
#   (a) the local stand-in build: box-transport + box-main with local-standin on
#   (b) box-transport alone with no features (the release feature set)
#   (c) box-main's release feature set still builds (no local-standin)
#   (d) box-attest-seal with local-standin: its stand-in tests (standin.rs and the cfg(feature) tests in
#       verify.rs, seal.rs, attest.rs) are otherwise compiled out everywhere (audit; FORMATS
#       §68.11: a test that only runs locally is not coverage)
#   (e) box-attest-seal with nitro (nitro.rs, e.g. pcr_mapping_requires_lock); separate from (d), the two
#       features together are a compile_error!
#   (f) pb-box-client with local-standin: its flow tests (stand-in attestations) are `required-features`, so
#       `cargo test --workspace` skips them
# Release-graph protection is separate: scripts/check-no-standin.sh (dev-dependency enablement is ignored
# there, and `-p box-main --features box-main/local-standin` is refused).
# Until both crates are in the workspace this prints a NOTE and exits 0; set REQUIRE_TRANSPORT=1 in CI
# once they have landed so a missing crate fails.
set -euo pipefail
meta="$(cargo metadata --locked --no-deps --format-version 1)"
has() { grep -q "\"name\":\"$1\"" <<<"$meta"; }
if ! has box-transport || ! has box-main; then
  if [ "${REQUIRE_TRANSPORT:-0}" = 1 ]; then echo "FAIL: box-transport/box-main missing but REQUIRE_TRANSPORT=1" >&2; exit 1; fi
  echo "FAIL: box-transport and box-main are not both in the workspace; the explicit stand-in tests cannot run" >&2
  exit 1
fi
echo "== (a) local stand-in feature set"
cargo test --locked -p box-transport -p box-main --features box-transport/local-standin,box-main/local-standin
echo "== (b) box-transport, no features"
cargo test --locked -p box-transport
echo "== (c) box-main release feature set builds"
cargo build --locked -p box-main
echo "== (d) box-attest-seal, local-standin"
cargo test --locked -p box-attest-seal --features local-standin
echo "== (e) box-attest-seal, nitro"
cargo test --locked -p box-attest-seal --features nitro
echo "== (f) pb-box-client, local-standin (flow tests)"
cargo test --locked -p pb-box-client --features local-standin
