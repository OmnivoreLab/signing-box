# pb-box-client: PB's sidecar for the PB → box order API. Build context = the signing-box repo root:
#   ci/pb-box-client/build.sh <prod|dev|capdev> <tag>   (docker build --build-arg LOG=...; the image PB pins by digest)
# One image per release log (FORMATS §71.197): the log's trust root is baked in, and the build decides the attestation
# root (`prod`/`dev` builds: the compiled AWS Nitro root only; capdev: `dev-log`, PBBC_ATTESTATION_ROOT_PEM required), src/root.rs.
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
# FORMATS §71.197: the release-log trust root is baked in at build time (CAPHUB_PBBC_TRUST_ROOT, option_env!), a
# declared per-log input like the door's: LOG=prod -> release/trust-root.sha256, `dev` -> release/trust-root.dev.sha256
# (staging), capdev -> release/trust-root.capdev.sha256 (the capdev sidecar only). A `prod`/`dev` build carrying the capdev
# root is refused. A binary built without a root refuses to start. The `dev-log` feature (PBBC_ATTESTATION_ROOT_PEM
# required and pinned) is enabled for LOG=capdev only and never for `prod`/`dev`: a staging/prod sidecar holds no `dev-log`
# code path and no capdev constant. Only LOG=capdev passes ALLOW_DEV_LOG=1 (`dev-log` in the release set and the binary's
# `dev-log` marker) and ALLOW_CAPDEV_TRUST_ROOT=1 to the checks; `prod`/`dev` get neither. Build with ci/pb-box-client/build.sh.
# The log's class is baked in the same step (CAPHUB_PBBC_LOG_CLASS: prod, staging or capdev); /v1/health reports it.
ARG LOG
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=pb-tests-cargo-registry,sharing=locked \
    --mount=type=cache,target=/src/target,id=pb-box-client-release-target,sharing=locked \
    features=; allow=; case "$LOG" in prod) class=prod; f=release/trust-root.sha256 ;; \
      dev) class=staging; f=release/trust-root.dev.sha256 ;; \
      capdev) class=capdev; f=release/trust-root.capdev.sha256; features="--features dev-log"; \
        allow="ALLOW_DEV_LOG=1 ALLOW_CAPDEV_TRUST_ROOT=1 ALLOW_CAPDEV_ATTESTATION_ROOT=1" ;; \
      *) echo "FAIL: --build-arg LOG=`prod|dev|capdev` is required (got '$LOG')" >&2; exit 1 ;; esac && \
    grep -qxE '[0-9a-f]{64}' "$f" && [ "$(wc -c < "$f")" = 65 ] && root="$(cat "$f")" && \
    capdev="$(cat release/trust-root.capdev.sha256)" && \
    if [ "$LOG" != capdev ] && [ "$root" = "$capdev" ]; then \
      echo "FAIL: $f (LOG=$LOG) is the capdev log's trust root; a staging/prod sidecar never carries it (§71.197)" >&2; \
      exit 1; fi && \
    att=; if [ "$LOG" = capdev ]; then a=release/standin-attestation-root.capdev.sha256; \
      grep -qxE '[0-9a-f]{64}' "$a" && [ "$(wc -c < "$a")" = 65 ] && att="$(cat "$a")" \
        || { echo "FAIL: $a must be exactly 64 lowercase hex + newline (FORMATS §71.197)" >&2; exit 1; }; fi && \
    env $allow scripts/check-no-standin.sh -p pb-box-client $features && \
    touch crates/pb-box-client/src/main.rs && \
    env CAPHUB_PBBC_LOG_CLASS="$class" CAPHUB_PBBC_TRUST_ROOT="$root" ${att:+CAPHUB_PBBC_CAPDEV_ATTESTATION_ROOT="$att"} cargo build --release --locked -p pb-box-client $features && \
    cp target/release/pb-box-client /pb-box-client && \
    env $allow scripts/check-binary-no-standin.sh /pb-box-client

# Last stage = the default target. `--target release` still names it.
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f AS release
COPY --from=build-release /pb-box-client /pb-box-client
COPY --from=src --chown=65532:65532 /out/run/pb-box-client /run/pb-box-client
USER nonroot
ENTRYPOINT ["/pb-box-client"]
