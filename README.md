# caphub-signing-box

The sealed signing box, the keys page and the shared contracts of Caphub PB.
It is a Rust workspace. The box runs as an AWS Nitro Enclave and signs on behalf of tenants.
Everything here is public so that anyone can rebuild the box and check what it is.

## Role in the trust model

What the box guarantees:

- It runs only code that is measured. Its measurements (PCR0-2) are published in the release log, and the
  release log is the record of which box versions are active.
- Anyone can rebuild the image from this repository and compare the measurements.
- Its keys are created and sealed inside the enclave, per version. They are never logged and never leave it.
- It holds no exchange key material. Every signature it obtains shows in the tenant's own key-use log or in
  AWS's key-use log.

## Quick start

Builds and tests run in a pinned Docker toolchain (the Rust image is pinned by digest). Use the wrapper,
not a local `cargo`:

```sh
scripts/cargo.sh test -p pb-formats
scripts/cargo.sh test --workspace
```

The wrapper needs Docker and a host path for the workspace mount (`PB_HOST_ROOT`). Read the header of
`scripts/cargo.sh` for the options. Inside a GitHub Actions job that already runs in the pinned image,
`PB_CARGO_DIRECT=1` runs cargo directly.

The spec test suite and the end-to-end tests have their own runners:

```sh
tests/spec/spec-test.sh
tests/e2e/run.sh
```

See `tests/spec/README.md`, `tests/e2e/README.md` and `local/README.md` (the local stack the tests use).

## Verify it yourself

Check the release log, the live box and the certificate logs with `caphub verify`
(caphub-verify v0.12.x, from the `verify` repository). With no subcommand it runs the full check against
the public release log built into the tool:

```sh
caphub verify
```

Then rebuild the box image and compare the measurements. The EIF is aarch64 only, so use an arm64
machine (Apple Silicon or Graviton) with Docker buildx and `jq`. Full details are in
`ci/images/box-eif/README.md`.

```sh
# 1. Build the platform blobs (any x86_64 machine with Docker), then point NITRO_CLI_BLOBS at the result.
ci/images/nitro-blobs/build.sh <blobs-dir>
# 2. Build nitro-cli from its pinned commit; this sets NITRO_CLI.
set -a; eval "$(ci/images/box-eif/nitro-cli.sh <work-dir>)"; set +a
# 3. Build the box image from the committed tree at HEAD (prod or dev). It prints PCR0-2.
BUILD_NO_CACHE=1 ci/images/box-eif/build.sh prod <out-dir>
```

Compare `pcrs` (PCR0, PCR1, PCR2) and `docker_image_id` in `<out-dir>/build-prod.json` with the build the
release log names. The `.eif` file is not byte-identical between builds (it holds a build time), so the
PCRs are what you compare. `caphub verify rebuild --mirror <dir> --trust-root <hash> --log prod
--manifest <out-dir>/build-prod.json` makes that comparison against the verified release log for you.
Two clean builds of the same commit must give the same PCR0-2. CI checks this on every build.

`scripts/image-inputs.sh box-eif` prints the pinned inputs and their fingerprint.

## Layout

- `crates/`: the box and the keys page, one crate per part.
  - `pb-formats`: the shared contracts (types, schemas, test vectors).
  - `pb-releaselog`: release-log validation, shared with `caphub verify`.
  - `box-main`, `box-transport`, `box-records`, `box-rulebook`, `box-limits`, `box-freshness`: the box.
  - `box-aws`, `box-awsrules`, `box-attest-seal`: AWS access, key and role rules, attestation and sealing.
  - `box-ex-core` and `box-ex-*`: exchange adapters (Bybit, Binance, OKX, Deribit, Coinbase).
  - `keys-ui`, `keys-intake`, `keys-passkeys`: the keys page.
  - `pb-box-client`, `pb-enroll`: client sidecar and enrolment.
- `door/`: the door server the box runs on.
- `tests/`: `spec` (rule-by-rule spec tests), `e2e` (black-box tests), `pb-test-client`, `enroll`.
- `aws-templates/`: the AWS policy templates the box image carries.
- `release/`: trust roots, ledger root keys and the box config.
- `ci/`, `scripts/`, `.github/`: image builds, checks and CI.

## Licence

Apache-2.0. See [LICENSE](LICENSE).

Except the Linux kernel patches in `ci/images/nitro-blobs/patches/`: they come from AWS's Nitro Enclaves kernel build, adjusted to apply to Linux 6.6, and keep the kernel's GPL-2.0 licence.

The JetBrains Mono font files in `crates/keys-ui/assets/fonts/` keep their SIL Open Font License 1.1.

## Security

Report vulnerabilities privately via this repository's Security tab, then "Report a vulnerability".
See `SECURITY.md`.
