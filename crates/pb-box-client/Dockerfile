# pb-box-client: PB's sidecar for the PB → box order API. Build context = the signing-box repo root:
#   docker build -f crates/pb-box-client/Dockerfile --target release .        (the image PB pins by digest)
#   docker build -f crates/pb-box-client/Dockerfile --target local-standin .  (local stack only; never released)
# Pinned bases; no `# syntax` line (it would pull an
# unpinned frontend).
FROM rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS src
WORKDIR /src
# The whole workspace, so every member in Cargo.toml `members` (crates/, tests/, door/, and any added later) is
# present. Dockerfile.dockerignore next to this file keeps out .git, build output and secret-shaped files.
COPY . .
# Fail fast, with cargo's own message, if a workspace member or the lock file is missing from the context.
# CI builds this stage alone (`--target src`) on every change.
RUN cargo metadata --locked --no-deps --format-version 1 >/dev/null
# The socket directory, owned by the image's nonroot user (65532). A named volume mounted here starts as a copy of it,
# so the sidecar can create its socket and PB's backend (sharing the volume) can reach it.
RUN mkdir -p /out/run/pb-box-client && chown 65532:65532 /out/run/pb-box-client && chmod 0750 /out/run/pb-box-client

FROM src AS build-release
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=pb-local-cargo-registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=pb-box-client-release-target,sharing=locked \
    touch crates/pb-box-client/src/main.rs && \
    cargo build --release --locked -p pb-box-client && cp target/release/pb-box-client /pb-box-client

FROM src AS build-local
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=pb-local-cargo-registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=pb-box-client-local-target,sharing=locked \
    touch crates/pb-box-client/src/main.rs && \
    cargo build --release --locked -p pb-box-client --features local-standin && cp target/release/pb-box-client /pb-box-client

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS local-standin
COPY --from=build-local /pb-box-client /pb-box-client
COPY --from=src --chown=65532:65532 /out/run/pb-box-client /run/pb-box-client
USER nonroot
ENTRYPOINT ["/pb-box-client"]

# Last stage = the default target: a plain `docker build` gives the release image, never the stand-in one.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS release
COPY --from=build-release /pb-box-client /pb-box-client
COPY --from=src --chown=65532:65532 /out/run/pb-box-client /run/pb-box-client
USER nonroot
ENTRYPOINT ["/pb-box-client"]
