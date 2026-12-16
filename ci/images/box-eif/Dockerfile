# Box enclave image (input to `nitro-cli build-enclave`). aarch64 only: the door is c7g (Graviton) in every
# environment. Built natively on arm64 (CI ubuntu-24.04-arm, signers on arm64); never on
# x86 (no emulation). Build context = `git archive HEAD` (committed files only; see build.sh).
# Reproducible: pinned bases by digest, --locked, SOURCE_DATE_EPOCH, path remapping, buildx
# --provenance=false --sbom=false + rewrite-timestamp. Pinned inputs: ci/images/box-eif/inputs.list.
# LOG (required) selects which committed box configuration is baked (release/box-config.$LOG.json, FORMATS §71.18) and
# which trust-root file is laid out beside it (FORMATS §16):
#   prod -> release/trust-root.sha256 (production log)   `dev` -> release/trust-root.dev.sha256 (the `dev` log; staging continues it)
#   capdev -> release/trust-root.capdev.sha256 (an x86_64 build with --platform linux/amd64 only; build.sh accepts
#   only `prod|dev` and arm64, so no aarch64 or CI build bakes the capdev config)
# §71.197: every `prod`/`dev` (staging) binary is the same, built with `--features nitro` only: it trusts the compiled
# Amazon Root CA 1-4 and AWS Nitro root, and the baked config may only repeat them. Only LOG=capdev builds box-main
# with the `dev-log` feature (the capdev log root as a build input), as the `box-dev` image (`ci/images/box-dev`)
# does with the same RUN.
FROM rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS build
ARG SOURCE_DATE_EPOCH=0
ARG LOG
# Determinism (two clean builds must give the same binary, hence PCR0/PCR2; images run 48162374169 differed):
# Rust paths remapped, symbols stripped, one codegen unit, no linker build-id, a fixed target dir; the C parts
# (aws-lc and other cc builds) get the same path maps; SOURCE_DATE_EPOCH reaches cargo and every build script.
# Build flags only: the program's behaviour is unchanged.
ENV SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH \
    CARGO_INCREMENTAL=0 \
    CARGO_TARGET_DIR=/src/target \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    RUSTFLAGS="--remap-path-prefix=/src=/build --remap-path-prefix=/usr/local/cargo=/cargo -C strip=symbols -C link-arg=-Wl,--build-id=none" \
    CFLAGS="-ffile-prefix-map=/src=/build -ffile-prefix-map=/usr/local/cargo=/cargo" \
    CXXFLAGS="-ffile-prefix-map=/src=/build -ffile-prefix-map=/usr/local/cargo=/cargo"
WORKDIR /src
COPY . .
RUN case "$LOG" in prod) f=trust-root.sha256;; dev) f=trust-root.dev.sha256;; \
      capdev) f=trust-root.capdev.sha256;; \
      *) echo "LOG must be prod, dev or capdev" >&2; exit 1;; esac \
 && grep -qxE '[0-9a-f]{64}' "release/$f" && [ "$(wc -c < "release/$f")" = 65 ] \
 && install -D -m 0444 "release/$f" /out/trust-root.sha256
# The box configuration (FORMATS §71.18), byte for byte as committed: it is what /etc/caphub-box/config.json holds.
RUN cfg="release/box-config.$LOG.json" \
 && [ -f "$cfg" ] && install -D -m 0444 "$cfg" /out/config.json && cmp "$cfg" /out/config.json
# The box-main build, keyed on LOG (FORMATS §71.192, §71.197). LOG=`prod|dev` (every staging/prod image): box-main's
# `nitro` feature only (= box-attest-seal's real Nitro backend), so the binary has no `dev-log` code path and no capdev
# constant; the release set must not contain `dev-log` (scripts/check-no-standin.sh with REQUIRE_EIF=1) and the binary
# scan is strict (scripts/check-binary-no-standin.sh: no stand-in, shim or capdev material, the capdev trust-root hash
# and the `dev-log` marker included); CAPHUB_BOX_DEV_LOG_ROOT is removed from the build environment. LOG=capdev:
# `nitro,dev-log` with the build input CAPHUB_BOX_DEV_LOG_ROOT = release/trust-root.capdev.sha256, and the scans
# allow exactly that (ALLOW_DEV_LOG=1, ALLOW_CAPDEV_TRUST_ROOT=1). This RUN is repeated byte for byte in
# `ci/images/box-dev/Dockerfile` (which builds LOG=capdev only).
RUN case "$LOG" in prod|dev) feats=nitro dev=0;; capdev) feats=nitro,dev-log dev=1;; \
      *) echo "LOG must be prod, dev or capdev" >&2; exit 1;; esac \
 && devroot="$(cat release/trust-root.capdev.sha256)" \
 && printf '%s\n' "$devroot" | grep -qxE '[0-9a-f]{64}' \
 && EIF_PACKAGE=box-main EIF_FEATURES="$feats" ALLOW_DEV_LOG="$dev" REQUIRE_EIF=1 scripts/check-no-standin.sh \
 && if [ "$dev" = 1 ]; then \
      CAPHUB_BOX_DEV_LOG_ROOT="$devroot" cargo build --release --locked -p box-main --features nitro,dev-log \
      && ALLOW_CAPDEV_TRUST_ROOT=1 ALLOW_DEV_LOG=1 scripts/check-binary-no-standin.sh target/release/caphub-box; \
    else \
      env -u CAPHUB_BOX_DEV_LOG_ROOT cargo build --release --locked -p box-main --features nitro \
      && scripts/check-binary-no-standin.sh target/release/caphub-box; \
    fi \
 && install -D -m 0555 target/release/caphub-box /out/caphub-box
# The files the box image adds, laid out as they land (same paths and modes as before), every file and directory
# time set to SOURCE_DATE_EPOCH. buildx's rewrite-timestamp is ignored by the docker driver (build.sh's `default`
# builder), so the layer times are fixed here: two clean builds then give the same layer and image digest. The added
# files hold no shared object and no preload hook (scripts/check-rootfs-libs.sh).
RUN install -D -m 0555 /out/caphub-box /rootfs/usr/local/bin/caphub-box \
 && install -D -m 0444 /out/trust-root.sha256 /rootfs/etc/caphub/trust-root.sha256 \
 && install -D -m 0444 /out/config.json /rootfs/etc/caphub-box/config.json \
 && scripts/check-rootfs-libs.sh /rootfs \
 && find /rootfs -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
# The EIF shared-object rule (FORMATS §71.192) on the EIF's FULL root filesystem (the pinned runtime base below plus
# /rootfs): no /etc/ld.so.preload, no LD_PRELOAD in its init/env or in this Dockerfile, and its .so set (path +
# sha256) equal to the committed manifest of the target arch, ci/images/box-eif/base-so.$TARGETARCH.manifest
# (amd64 or arm64, buildx's TARGETARCH; ci/images/box-eif/gen-base-so-manifest.sh).
# Any added, removed or changed .so fails the build. Keep this digest equal to the final FROM.
ARG TARGETARCH
COPY --from=debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e / /eifroot/
RUN case "$TARGETARCH" in amd64|arm64) ;; *) echo "FAIL: TARGETARCH=$TARGETARCH (amd64 or arm64)" >&2; exit 1 ;; esac \
 && cp -a /rootfs/. /eifroot/ \
 && SO_ARCH="$TARGETARCH" scripts/check-eif-so-manifest.sh /eifroot "ci/images/box-eif/base-so.$TARGETARCH.manifest" \
      ci/images/box-eif/Dockerfile \
 && rm -rf /eifroot

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=build /rootfs/ /
CMD ["/usr/local/bin/caphub-box"]
