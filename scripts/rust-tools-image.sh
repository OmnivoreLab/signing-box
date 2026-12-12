#!/usr/bin/env bash
# Build the local Rust tools image (ci/rust-tools/Dockerfile: pinned base + clippy + rustfmt) and print
# its image ID (sha256:...). The build is reproducible: SOURCE_DATE_EPOCH=0 + rewrite-timestamp fix every
# timestamp, and provenance/SBOM attestations (which embed build times) are off, so the same Dockerfile
# gives the same ID on every build and every host with the same base digest. Always builds (cached when
# unchanged), so the printed ID is what this Dockerfile produces, never a pre-existing tag.
# Lint-only: nothing that feeds an EIF or PCR may depend on this image.
# Usage: PB_RUST_IMAGE="$(scripts/rust-tools-image.sh)" scripts/cargo.sh clippy --workspace --all-targets --locked
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# Tag per Dockerfile content: an older or different definition (or an older copy of this script, which
# used the bare tag) can never move this tag, so the printed ID cannot be dropped from under a caller.
TAG="pb-rust-tools:1.94.1-$(sha256sum < "$REPO/ci/rust-tools/Dockerfile" | cut -c1-16)"
# Context is stdin (the Dockerfile copies nothing in), so no host-path mapping is needed.
# Not --iidfile: with the containerd image store that file holds the config digest, which `docker run`
# cannot resolve. The tag is read right after the build; because the build is reproducible, a concurrent
# rebuild by another session yields the same ID, so the race is harmless.
docker buildx build --builder default -q --provenance=false --sbom=false \
  --build-arg SOURCE_DATE_EPOCH=0 --label pb.purpose=rust-tools --label pb.session=caphub-ci-repro \
  --output "type=image,name=$TAG,rewrite-timestamp=true" - < "$REPO/ci/rust-tools/Dockerfile" >/dev/null
docker image inspect --format '{{.Id}}' "$TAG"
