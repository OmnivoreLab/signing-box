# Pinned Rust toolchain + clippy + rustfmt for local lint runs (scripts/cargo.sh clippy / fmt).
# Base = the same digest-pinned image as scripts/cargo.sh and CI. The components come from the
# immutable 1.94.1 dist channel, checked by rustup against the channel manifest's SHA-256 hashes.
# CI runs the same `rustup component add` line in its lint job (GitHub can't pull this local image).
FROM rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55
RUN rustup component add --toolchain 1.94.1 clippy rustfmt \
 && cargo clippy --version && cargo fmt --version \
 && chmod -R a+rX "$RUSTUP_HOME"
LABEL pb.purpose="rust-tools" pb.toolchain="1.94.1"
