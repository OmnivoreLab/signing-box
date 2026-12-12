# Box enclave image (input to `nitro-cli build-enclave`). aarch64 only: the door is c7g (Graviton) in every
# environment. Built natively on arm64 (CI ubuntu-24.04-arm, signers on arm64); never on
# x86 (no emulation). Build context = `git archive HEAD` (committed files only; see build.sh).
# Reproducible: pinned bases by digest, --locked, SOURCE_DATE_EPOCH, path remapping, buildx
# --provenance=false --sbom=false + rewrite-timestamp. Pinned inputs: ci/images/box-eif/inputs.list.
# LOG (required) selects the release-log trust root (FORMATS §16):
#   `prod` -> `release/trust-root.sha256` (staging + production log)   `dev` -> `release/trust-root.dev.sha256`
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
      *) echo "LOG must be prod or dev" >&2; exit 1;; esac \
 && grep -qxE '[0-9a-f]{64}' "release/$f" && [ "$(wc -c < "release/$f")" = 65 ] \
 && install -D -m 0444 "release/$f" /out/trust-root.sha256
# The box configuration (FORMATS §71.18), byte for byte as committed: it is what /etc/caphub-box/config.json holds.
RUN cfg="release/box-config.$LOG.json" \
 && [ -f "$cfg" ] && install -D -m 0444 "$cfg" /out/config.json && cmp "$cfg" /out/config.json
# The EIF set: box-main's own `nitro` feature (= box-attest-seal's real Nitro backend); local-standin must not be
# in it (scripts/check-no-standin.sh with REQUIRE_EIF=1, plus box-attest-seal's compile_error!). CAPHUB_BOX_LOG picks
# the trust root box-main's build.rs compiles in (§71.39; it refuses without it).
RUN EIF_PACKAGE=box-main EIF_FEATURES=nitro REQUIRE_EIF=1 scripts/check-no-standin.sh \
 && CAPHUB_BOX_LOG="$LOG" cargo build --release --locked -p box-main --features nitro \
 && install -D -m 0555 target/release/caphub-box /out/caphub-box
# The files the box image adds, laid out as they land (same paths and modes as before), every file and directory
# time set to SOURCE_DATE_EPOCH. buildx's rewrite-timestamp is ignored by the docker driver (build.sh's `default`
# builder), so the layer times are fixed here: two clean builds then give the same layer and image digest.
RUN install -D -m 0555 /out/caphub-box /rootfs/usr/local/bin/caphub-box \
 && install -D -m 0444 /out/trust-root.sha256 /rootfs/etc/caphub/trust-root.sha256 \
 && install -D -m 0444 /out/config.json /rootfs/etc/caphub-box/config.json \
 && find /rootfs -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=build /rootfs/ /
CMD ["/usr/local/bin/caphub-box"]
