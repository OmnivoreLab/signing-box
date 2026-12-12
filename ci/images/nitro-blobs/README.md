# Nitro Enclaves platform blobs (aarch64)

`blobs.nix` builds the enclave kernel `Image` (with its config and cmdline), `nsm.ko`, `init` and `linuxkit` from
**aws-nitro-enclaves-sdk-bootstrap** at a pinned commit, using upstream's own Nix recipe. Like upstream's CI, it
cross-compiles from x86_64 (`pkgsCross.aarch64-multiplatform`), so it builds on ordinary x86 machines.

| Pin | Value |
| --- | --- |
| sdk-bootstrap | `f718dea60a9d9bb8b8682fd852ad793912f3c5db` (tarball `sha256-DmNnH6lqweRz1u8nza6FvgJFvDGPactpHruyq0SYkp8=`) |
| nixpkgs | 24.05 tag tarball, sha256-pinned by sdk-bootstrap's `nixpkgs.nix` |
| kernel | **6.6.164**, `gregkh/linux` tag `v6.6.164`, `sha256-CN+MP+lcGGxEoIIFROhOt5bMrGc2b64AlfQ9V/kn0p4=` |
| kernel config and patches | sdk-bootstrap's `microvm-kernel-config-aarch64`, `nsm.patch`, vsock patch, unchanged |
| Nix | `nixos/nix@sha256:746280551ddc1c72177d1a597c05eacac86dfaa18d5d649bf86411278bcd5470` (2.36.0) |
| blob sha256s | `ci/images/box-eif/inputs.list` (`pin blob-aarch64-*`) |

## Deliberate changes

Upstream's recipe at `f718dea` builds 6.6.79. We override the kernel **point release** (version and source hash) to
the newest 6.6.y on kernel.org. AWS's config and `nsm.patch` are used unchanged. AWS's vsock patch is replaced by
an in-repo copy rebased for 6.6.y; the code is identical and only the context lines differ (see `patches/README.md`). All patches apply with `-F0`, so any
context drift fails the build. The kernel source matches kernel.org's PGP-signed `sha256sums.asc` for 6.6.164
(checked 2026-12-07). Take the newest 6.6.y at each box release. A point bump changes PCRs, so it ships as a normal release,
or through the fast lane for a security fix.

6.6's projected end of life is December 2027 (kernel.org, checked 2026-12-07). Moving to a newer longterm series
(6.12 or 6.18) needs the config ported as a reviewed patch, and is a Phase 2 roadmap item.

## Build

```
ci/images/nitro-blobs/build.sh <out-dir>                  # with cache.nixos.org substitutes
ci/images/nitro-blobs/build.sh <out-dir> --from-source    # no BUILT output from a cache (see "What from source means")
```

Output: `<out-dir>/aarch64/*` and `<out-dir>/blobs.sha256`.

## What "from source" means

No BUILT output comes from any binary cache: every derivation that is not fixed-output is built locally with
`--option substitute false`. Fixed-output derivations (FODs: source tarballs and the bootstrap seeds, each with
an `outputHash` in the pinned nixpkgs) may be fetched from any host, cache.nixos.org included, because each one
is checked against its pinned hash, so the bytes are the same whoever serves them. The trust anchor is the pinned
nixpkgs that defines those hashes: sdk-bootstrap's `nixpkgs.nix`, the nixpkgs `24.05` tag tarball
(sha256 `1lr1h35prqkd1mkmzriwlpvxcb34kmhc9dnr48gkm8hh089hifmx`; the tag is commit
`63dacb46bf939521bdc93981b4cbb7ecb58427a0`).

`build.sh --from-source` does this in one container (`fetch-sources.sh`, then `nix-build`):

1. `nix-instantiate` the recipe and list the closure's derivations that have an `outputHash`.
2. Substitute only those, with `max-jobs 0` (nothing can be built in this step). FODs the cache lacks are
   downloaded from their upstream URLs in step 4 instead.
3. Fail if the step added any store path that is not an FOD output; re-hash every substituted FOD here against
   its pinned hash. Record them in `prefetched.txt` and the counts in `from-source.txt`.
4. `nix-build --option substitute false`.

Why: with substitution fully off, every source had to come from its original host, and one unavailable GNU host
(git.savannah.gnu.org, HTTP 502) failed the first acceptance run. Signers' own from-source rebuilds use the same
rule (`build.sh --from-source`).

## Acceptance check for a pin change (required)

When the bootstrap commit, the kernel version or the Nix image changes:

1. Build with substitutes, then update the `pin blob-aarch64-*` lines in `ci/images/box-eif/inputs.list`.
2. On the pb/* branch that changes the pins, before it merges, dispatch `nitro-blobs.yml` with `from_source: true`
   (GitHub x86 runner). Its `blobs.sha256` must have exactly the six entries, each equal to its pin; the workflow
   fails otherwise. The run uploads `blobs-from-source.sha256`, `blobs-from-source-prefetched.txt` and
   `blobs-from-source-record.txt`; download the manifest and check it against the pins before step 3.
3. Add `pin blobs-accepted <run URL> <sha256 of blobs.sha256>` to `ci/images/box-eif/inputs.list`. Without it,
   `ci/images/box-eif/build.sh` refuses the pins. The run URL names the machine.

Record of the current pins:

- First build (with substitutes): 2026-12-07, 52 minutes.
- From-source acceptance build: **pending**. First attempt, run 47948501218 (2026-12-07), failed at minute 3: git.savannah.gnu.org returned HTTP 502 for gnu-config, which led to the FOD rule above.

## Licence

`Image` and `nsm.ko` are GPL-2.0 platform components (see `ci/images/box-eif/README.md`). They are never committed,
uploaded as artifacts or published. CI passes them between jobs only through a per-run Actions cache entry that is deleted after use. Possible exposure to a fork run during that window is accepted.
