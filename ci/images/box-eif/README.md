# Box enclave image (EIF)

The box runs as an AWS Nitro Enclave on the door, a c7g.large (Graviton). The EIF is **aarch64 only**.

| File | Role |
| --- | --- |
| `inputs.list` | Pinned inputs: sources, lockfile, base images by digest, toolchain, nitro-cli commit, sha256 of each nitro-cli blob, and the FORMATS §16 trust roots. `scripts/image-inputs.sh box-eif` prints the manifest and fingerprint. |
| `Dockerfile` | Builds `box-main` with its own `nitro` feature and `CAPHUB_BOX_LOG=<log>` (the `local-standin` guard runs with `REQUIRE_EIF=1`) and bakes in the trust root for `LOG=prod` or `LOG=dev`. |
| `build.sh` | Builds from `git archive HEAD` (committed files only), runs `nitro-cli build-enclave`, and writes `build-<log>.json`, a `releaselog::BuildManifest` (FORMATS §46): log, commit, trust-root hash, input fingerprint, container image config digest, PCR0–2 and pinned tools. |
| `nitro-cli.sh` | Builds the nitro-cli binary from its pinned commit in the pinned Rust image (its bundled blobs are not used). |

## Where it is built

- **CI**: `.github/workflows/images.yml` calls `box-eif.yml` on `ubuntu-24.04-arm`, from master only, when no build exists yet for the current input fingerprint. This is skipped (not failed) while the repo is private, because free arm64 runners are public-only.
- **Signers**: rebuild on their own arm64 machine (Apple Silicon or Graviton, Docker `linux/arm64`) and compare.
- **Door instance**: native build with nitro-cli.
- **Never on x86.** No emulation is used, and none may be installed.
- **`LOG=capdev`, x86_64**: the `capdev` arm of the Dockerfile's `LOG` case builds the same Dockerfile natively for `linux/amd64`. `build.sh` accepts only `prod`/`dev` on aarch64.

## Acceptance check (required)

Before any release uses this pipeline, and on every build:

1. Two clean builds of the same commit (`BUILD_NO_CACHE=1`, each into an empty output directory) must give **identical `pcrs` (PCR0–2) and `docker_image_id`** in `build-<log>.json`.
2. CI enforces this in `box-eif.yml`: it builds twice and compares, and fails without signing anything if they differ.
3. Each signer repeats it on their own arm64 machine and compares their `build-<log>.json` with the released one.

The EIF *file* is not byte-identical between builds: its metadata section holds a build time. That section is not measured, so PCR0–2 are what is compared.

## Build record

The provenance of a box build is the release log, not a GitHub attestation: GitHub build-provenance attestations are not on the organisation's plan for this private repository, so CI writes none. The `record` job in `box-eif.yml` runs no build code. It checks the uploaded files against the build job's digests, then uploads a `box-eif-<log>-<fingerprint>-built` marker holding those digests. `images.yml` counts a fingerprint as built only when such a marker exists from a master run of this repository.

To verify a release, compare `pcrs` (PCR0–2) and `docker_image_id` in the `build-<log>.json` the release log names with the `build-<log>.json` from your own arm64 rebuild of the same commit. The `.eif` itself is not distributed, and a rebuilt `.eif` never matches CI's digest anyway, because its metadata holds a build time. That digest identifies what CI built; the PCRs are what you compare.

## Licences of the platform blobs

The enclave kernel (`Image`) and `nsm.ko` are GPL-2.0. They are allowed as **separate platform components**: `box-main` is a userspace program that reaches them only through syscalls and the `/dev/nsm` ioctl. The permissive-only rule, and `deny.toml`, cover our code and everything it links or vendors. This exception lives only here, in the EIF inputs.

Conditions:

1. The blobs are never committed to any repo. They are fetched at build time, checked against the sha256 pins in `inputs.list`, and never modified.
2. The exact upstream source of each blob is recorded in `inputs.list` and the release docs.
3. We **do not distribute EIF files**: we publish the recipe plus PCR0–2, and rebuilders fetch the blobs from AWS themselves. CI therefore uploads only the measurements, `build-<log>.json` and the input manifest, and the build record covers the `.eif` by digest. If an EIF file is ever published, its GPL corresponding source (kernel tarball, config, nsm driver source, all sha256-pinned) must be published next to it, in the same place.
4. Running the EIF on our EC2 doors is internal use.

## Platform blobs

The kernel, nsm.ko, init and linuxkit are **not** nitro-cli's bundled blobs (those carry an end-of-life Linux 4.14 kernel from 2022). They are built from aws-nitro-enclaves-sdk-bootstrap at a pinned commit with its own Nix recipe, with the kernel point release set to the newest 6.6.y longterm and AWS's config and patches unchanged. See `ci/images/nitro-blobs/README.md`. `inputs.list` pins the bootstrap commit, the kernel version and source hash, the Nix image, and the sha256 of every blob; `build.sh` refuses blobs that differ.

In CI, the x86 `blobs` job of `images.yml` builds them once per run and hands them to both arm64 EIF builds through a per-run Actions cache entry. The job must create that entry itself (a pre-planted entry fails the run), the arm64 job restores it before checkout, and a final job deletes it. Once the repo is public, a fork PR run that guesses the key could read the entry during the run. That is accepted (the blobs are rebuildable from public pinned source). Poisoning is what matters, and `build.sh` closes it by checking every blob against the pins before use. The pins themselves are usable only with a `pin blobs-accepted <run-url> <manifest sha256>` from the from-source acceptance run. Signers build the blobs with `ci/images/nitro-blobs/build.sh` (any x86_64 machine with Docker) and pass the directory as `NITRO_CLI_BLOBS`.

## Other tools

`scripts/changed-images.sh <base> [head]` lists the images whose input fingerprint changed between two commits. CI does not use it: CI decides from the signed-build markers. It is for signers and release tooling, for example to see which images a release must rebuild and compare.
