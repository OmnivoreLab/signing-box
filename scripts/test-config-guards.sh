#!/usr/bin/env bash
# Negative tests for box-main's run-time config guards (FORMATS §71.192), one named
# group per guard so CI shows each as its own step. There are no stand-in guards any more: no component holds
# stand-in code, and every environment runs the same box-main. What keeps staging/prod safe at run time is the config
# load refusing anything but one AWS-shaped, vsock-only config:
#   attestation  `attestation` is exactly {root_pem}: one PEM certificate (the root documents must chain to)
#   tcp          TCP listeners and TCP routes are refused (vsock only)
#   aws-hosts    AWS hosts outside *.amazonaws.com are refused
#   aws-roots    `aws.roots_pem` is absent or the compiled Amazon bundle (default build); required and valid on the
#                `capdev` log in a `dev-log` build
#   trust-71-197 FORMATS §71.197: no `dev-log` config can change what staging/prod trust. Only a config whose release log
#                trust root is in the compiled DEV_LOG_TRUST_ROOTS (exactly capdev's) supplies its own AWS and
#                attestation roots; every other config (staging, prod, unknown: fail closed) trusts exactly the
#                compiled Amazon Root CA 1-4 and AWS Nitro root, and naming any other root refuses the config.
#                The `dev-log` path exists only in a box-main `dev-log` build (with the build input
#                CAPHUB_BOX_DEV_LOG_ROOT); the default build (= staging/prod, --features nitro) has none, so these
#                run twice: the negatives in the default build, the `dev-log` positives under `--features dev-log`
#   reasons      every config rule refuses with its own named reason
#   nitro        box-attest-seal's Nitro backend tests (nitro.rs), compiled only with its `nitro` feature
# The static guards (no stand-in feature or module, the staging/prod configs AWS-only, the built binary free of
# stand-in material) are scripts/check-no-standin.sh, scripts/check-release-configs.sh and
# scripts/check-binary-no-standin.sh, each with its own negative tests.
#
# Each test is run by its exact path and must run AND pass exactly once: a renamed or removed test fails here
# (fail-closed), never "0 tests run". Renaming one of these tests means updating this list in the same commit.
# Usage: scripts/test-config-guards.sh [group...]   (no group: all of them)
set -euo pipefail

# exact <package> <cargo target selector> <test path>
exact() {
  local pkg="$1" sel="$2" t="$3" out rc=0
  # shellcheck disable=SC2086 # sel is words (--lib | --bin NAME | --test NAME, optionally --features F)
  out="$(cargo test --locked -p "$pkg" $sel -- --exact "$t" 2>&1)" || rc=$?
  if [ "$rc" = 0 ] && grep -qE "^test $t \.\.\. ok$" <<<"$out" && grep -qE '^test result: ok\. 1 passed;' <<<"$out"; then
    echo "ok   $pkg $sel $t"
    return 0
  fi
  echo "$out" | tail -40
  echo "FAIL: $pkg $sel $t did not run and pass exactly once (renamed or removed? update scripts/test-config-guards.sh)" >&2
  exit 1
}

# exact_dev <test path>: one box-main lib test in a `dev-log` build (FORMATS §71.197): `--features dev-log` with the build
# input CAPHUB_BOX_DEV_LOG_ROOT = release/trust-root.capdev.sha256 (64 lowercase hex, else refused).
exact_dev() {
  local root
  root="$(cat release/trust-root.capdev.sha256)"
  grep -qxE "[0-9a-f]{64}" <<<"$root" || { echo "FAIL: release/trust-root.capdev.sha256 is not 64 lowercase hex" >&2; exit 1; }
  CAPHUB_BOX_DEV_LOG_ROOT="$root" exact box-main "--lib --features dev-log" "$1"
}

group() {
  case "$1" in
    attestation) exact box-main --lib config::tests::attestation_root_from_config ;;
    tcp)         exact box-main --lib config::tests::tcp_is_refused ;;
    aws-hosts)   exact box-main --lib config::tests::aws_hosts_are_aws ;;
    aws-roots)   exact box-main --lib config::tests::aws_roots_pem_is_required_and_checked ;;
    reasons)     exact box-main --lib config::table_tests::each_rule_refuses_with_a_named_reason ;;
    trust-71-197)
      exact box-main --lib config::tests::formats_71_197_staging_refuses_non_amazon_aws_roots
      exact box-main --lib config::tests::formats_71_197_staging_refuses_non_nitro_attestation_root
      exact box-main --lib config::tests::formats_71_197_unknown_log_refuses_config_roots
      exact box-main --lib config::tests::formats_71_197_staging_without_roots_uses_compiled
      exact box-main --lib config::tests::formats_71_197_capdev_root_refused_without_dev_log
      exact box-main --lib roots::tests::aws_roots_are_amazon_root_ca_1_to_4
      exact box-main --lib roots::tests::aws_roots_compiled_off_dev_config_on_dev
      # box-main `dev-log` build (+ the capdev root as build input): the `dev-log` path, and the negatives still hold.
      exact_dev config::tests::formats_71_197_capdev_uses_config_roots
      exact_dev config::tests::formats_71_197_capdev_without_roots_is_refused
      exact_dev config::tests::committed_capdev_box_config_loads_in_a_dev_log_build
      exact_dev roots::tests::dev_log_trust_roots_are_exactly_capdev
      exact_dev roots::tests::aws_roots_compiled_off_dev_config_on_dev
      exact_dev config::tests::attestation_root_from_config
      exact_dev config::tests::aws_roots_pem_is_required_and_checked
      exact_dev config::tests::formats_71_197_staging_refuses_non_amazon_aws_roots
      exact_dev config::tests::formats_71_197_staging_refuses_non_nitro_attestation_root
      exact_dev config::tests::formats_71_197_unknown_log_refuses_config_roots
      # pb-box-client: the build decides the attestation root. Default (staging/prod) build: Nitro only, env root
      # refused; the `dev-log` (capdev) build: env root required and pinned, run with --features `dev-log`.
      exact pb-box-client --lib root::tests::formats_71_197_baked_trust_root_is_required
      exact pb-box-client --lib root::tests::formats_71_197_release_build_with_env_root_refuses_to_start
      exact pb-box-client --lib root::tests::formats_71_197_release_build_uses_aws_nitro_only
      exact pb-box-client "--test flow" formats_71_197_release_build_refuses_document_from_non_nitro_root
      exact pb-box-client "--lib --features dev-log" root::tests::formats_71_197_dev_log_build_with_the_pinned_root_is_pinned
      exact pb-box-client "--lib --features dev-log" \
        root::tests::formats_71_197_dev_log_build_without_env_root_refuses_to_start ;;
    nitro)
      echo "== box-attest-seal, nitro"
      cargo test --locked -p box-attest-seal --features nitro ;;
    *) echo "unknown group: $1 (attestation tcp aws-hosts aws-roots reasons trust-71-197 nitro)" >&2; exit 2 ;;
  esac
}

if [ "$#" = 0 ]; then set -- attestation tcp aws-hosts aws-roots reasons trust-71-197 nitro; fi
for g in "$@"; do echo "== $g"; group "$g"; done
