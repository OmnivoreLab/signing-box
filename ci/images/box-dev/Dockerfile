# Box image for the capdev log (FORMATS §13.8, §71.192, §71.197); never a staging or prod image.
# The same box-main build as the capdev EIF: the build stage repeats ci/images/box-eif/Dockerfile's build RUN and
# determinism settings byte for byte with LOG=capdev (`-p box-main --features nitro,dev-log` with the build input
# CAPHUB_BOX_DEV_LOG_ROOT = release/trust-root.capdev.sha256, FORMATS §71.197; --locked, same RUSTFLAGS/CFLAGS, one
# codegen unit, fixed target dir, SOURCE_DATE_EPOCH, the same check-no-standin / check-binary-no-standin gates). A
# staging/prod image never has `dev-log`. Beyond that, two things differ:
#   - the target is the build host's own, not aarch64;
#   - the config is not in this tree: the build takes box-config.json from the named build context `capdev-config`
#     (`--build-context capdev-config=<dir>`), checks it is a `dev` config pinning release/trust-root.capdev.sha256,
#     and bakes it byte for byte (install + cmp) at /etc/caphub-box/config.json.
# No stand-in code and no shared object is added: box-main talks only to /dev/nsm and vsock here too
# (scripts/check-rootfs-libs.sh on the added files). Build context = `git archive <commit>` (committed files only), buildx --provenance=false
# --sbom=false + rewrite-timestamp, as for the EIF. Pinned inputs: `ci/images/box-dev/inputs.list`.
FROM rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS build
ARG SOURCE_DATE_EPOCH=0
# This image is the capdev log's only (the build RUN below is keyed on it, as in the EIF).
ARG LOG=capdev
# Determinism: identical to ci/images/box-eif/Dockerfile (keep the two in step).
ENV SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH \
    CARGO_INCREMENTAL=0 \
    CARGO_TARGET_DIR=/src/target \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    RUSTFLAGS="--remap-path-prefix=/src=/build --remap-path-prefix=/usr/local/cargo=/cargo -C strip=symbols -C link-arg=-Wl,--build-id=none" \
    CFLAGS="-ffile-prefix-map=/src=/build -ffile-prefix-map=/usr/local/cargo=/cargo" \
    CXXFLAGS="-ffile-prefix-map=/src=/build -ffile-prefix-map=/usr/local/cargo=/cargo"
WORKDIR /src
COPY . .
# The capdev log's trust root (FORMATS §16), laid out where the EIF has its log's root.
RUN [ "$LOG" = capdev ] || { echo "the dev box image is LOG=capdev only" >&2; exit 1; } \
 && f=release/trust-root.capdev.sha256 \
 && grep -qxE '[0-9a-f]{64}' "$f" && [ "$(wc -c < "$f")" = 65 ] \
 && install -D -m 0444 "$f" /out/trust-root.sha256
# The capdev box configuration from the `capdev-config` build context, byte for byte: it is what
# /etc/caphub-box/config.json holds. A shape check only (log `dev`, the capdev release-log trust root); box-main's
# config load is the authority.
COPY --from=capdev-config box-config.json /in/box-config.json
RUN cfg=/in/box-config.json root="$(cat release/trust-root.capdev.sha256)" \
 && [ -f "$cfg" ] \
 && grep -qE '"log"[[:space:]]*:[[:space:]]*"dev"' "$cfg" \
 && grep -qE "\"release_log_trust_root_sha256\"[[:space:]]*:[[:space:]]*\"$root\"" "$cfg" \
 && install -D -m 0444 "$cfg" /out/config.json && cmp "$cfg" /out/config.json
# The box-main build: the same RUN as ci/images/box-eif/Dockerfile, byte for byte, here always with LOG=capdev (a
# `dev-log` build, FORMATS §71.197: `nitro,dev-log` with CAPHUB_BOX_DEV_LOG_ROOT = release/trust-root.capdev.sha256; the
# `dev-log` release-set rule and the binary scan allow exactly the `dev-log` feature, its marker and the capdev root).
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
# The same layout as the EIF rootfs, every file and directory time set to SOURCE_DATE_EPOCH; no shared object added.
RUN install -D -m 0555 /out/caphub-box /rootfs/usr/local/bin/caphub-box \
 && install -D -m 0444 /out/trust-root.sha256 /rootfs/etc/caphub/trust-root.sha256 \
 && install -D -m 0444 /out/config.json /rootfs/etc/caphub-box/config.json \
 && scripts/check-rootfs-libs.sh /rootfs \
 && find /rootfs -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

# The EIF's runtime base (same digest). Runs as an unprivileged user.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=build /rootfs/ /
USER 65532:65532
CMD ["/usr/local/bin/caphub-box"]
