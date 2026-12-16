#!/usr/bin/env bash
# Run cargo inside a pinned Rust container (the server has no C linker; builds run in Docker by policy).
# Usage: scripts/cargo.sh <cargo args...>   e.g. scripts/cargo.sh test -p pb-formats
# Docker talks to the HOST daemon, so mounts use host paths (PB_WORK_ROOT = $HOST_ROOT on the host).
set -euo pipefail
# PB_CARGO_DIRECT=1: run cargo directly, for callers that already run inside the pinned rust container (the CI
# job container; scripts such as tests/spec/spec-test.sh call this wrapper). Only in a GitHub Actions job
# (GITHUB_ACTIONS=true and CI=true) with no DOCKER_HOST: /.dockerenv is not enough, the agent container has it too
# and running build scripts there would give them the host Docker daemon. Every docker-mode
# option is an error here instead of being silently ignored.
if [ "${PB_CARGO_DIRECT:-}" = 1 ]; then
  if [ "${GITHUB_ACTIONS:-}" != true ] || [ "${CI:-}" != true ] || [ -n "${DOCKER_HOST:-}" ]; then
    echo "cargo.sh: PB_CARGO_DIRECT=1 only in a GitHub Actions job (GITHUB_ACTIONS=true, CI=true, no DOCKER_HOST)" >&2
    exit 2
  fi
  for v in PB_DOCKER_NETWORK PB_DOCKER_ENV PB_STANDIN_ROOT PB_RUST_IMAGE PB_TARGET_DIR PB_HOST_ROOT; do
    if [ -n "${!v:-}" ]; then echo "cargo.sh: $v is a docker-mode option, not allowed with PB_CARGO_DIRECT=1" >&2; exit 2; fi
  done
  exec cargo "$@"
elif [ -n "${PB_CARGO_DIRECT:-}" ]; then
  echo "cargo.sh: PB_CARGO_DIRECT must be 1 or unset" >&2; exit 2
fi
# Every container is labelled pb.session (environment rule): PB_SESSION, else "cargo". Checked before anything else
# in docker mode, so a bad name never reaches docker.
SESSION_LABEL="${PB_SESSION:-cargo}"
[[ "$SESSION_LABEL" =~ ^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$ ]] || { echo "cargo.sh: PB_SESSION must match ^[a-z0-9][a-z0-9-]{0,38}[a-z0-9]$" >&2; exit 2; }
# Host path of PB_WORK_ROOT: PB_HOST_ROOT, required (no machine-specific default, no runtime lookup).
HOST_ROOT="${PB_HOST_ROOT:-}"
WORK_ROOT="${PB_WORK_ROOT:-/work}" # the workspace folder in here; PB_HOST_ROOT is the same folder on the host
if [ -z "$HOST_ROOT" ]; then echo "cargo.sh: set PB_HOST_ROOT to the host path of PB_WORK_ROOT" >&2; exit 2; fi
REPO="$(cd "$(dirname "$0")/.." && pwd)"
to_host() { case "$1" in "$WORK_ROOT"/*) echo "$HOST_ROOT${1#"$WORK_ROOT"}";; *) echo "$1";; esac; }
IMAGE="${PB_RUST_IMAGE:-rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55}"
# One target dir per checkout (key = its path under PB_WORK_ROOT). A shared target dir is unsafe: workspace
# crates hash the same in every worktree, so cargo reused other worktrees' builds by mtime (stale
# pb-formats; contracts-v0 test binaries run on v0.2 sources) and concurrent builds clobbered rlibs.
KEY="$(echo "${REPO#"$WORK_ROOT"/}" | tr '/' '_')"
TARGET="${PB_TARGET_DIR:-$WORK_ROOT/pb-target/signing-box/$KEY}"
mkdir -p "$TARGET" $WORK_ROOT/pb-target/cargo-home $WORK_ROOT/pb-target/ci-tools/bin
# Optional, for tests against the shared local stack (deliberately not a free-form docker passthrough):
#   PB_DOCKER_NETWORK  a pb-* Docker network to join, e.g. a local test network
#   PB_DOCKER_ENV      space-separated variable NAMES passed through with their current values (-e NAME),
#                      so values (e.g. per-session credentials) never appear on the command line
EXTRA=()
if [ -n "${PB_DOCKER_NETWORK:-}" ]; then
  [[ "$PB_DOCKER_NETWORK" =~ ^pb-[a-z0-9-]+$ ]] || { echo "cargo.sh: PB_DOCKER_NETWORK must be a pb-* network" >&2; exit 2; }
  EXTRA+=(--network "$PB_DOCKER_NETWORK")
fi
# PB_STANDIN_ROOT (local stand-in attestation root directory): mounted read-only at the same path and passed
# through, so key material never travels in environment variables. Only paths under PB_WORK_ROOT.
if [ -n "${PB_STANDIN_ROOT:-}" ]; then
  case "$PB_STANDIN_ROOT" in "$WORK_ROOT"/*) ;; *) echo "cargo.sh: PB_STANDIN_ROOT must be under PB_WORK_ROOT" >&2; exit 2;; esac
  [ -d "$PB_STANDIN_ROOT" ] || { echo "cargo.sh: PB_STANDIN_ROOT is not a directory" >&2; exit 2; }
  EXTRA+=(-v "$(to_host "$PB_STANDIN_ROOT")":"$PB_STANDIN_ROOT":ro -e PB_STANDIN_ROOT)
fi
for name in ${PB_DOCKER_ENV:-}; do
  [[ "$name" =~ ^[A-Z_][A-Z0-9_]*$ ]] || { echo "cargo.sh: PB_DOCKER_ENV takes variable names only: $name" >&2; exit 2; }
  EXTRA+=(-e "$name")
done
exec docker run --rm --label "pb.session=$SESSION_LABEL" --user "$(id -u):$(id -g)" ${EXTRA[@]+"${EXTRA[@]}"} \
  -v "$(to_host "$REPO")":/src -v "$(to_host "$TARGET")":/target -v "$(to_host $WORK_ROOT/pb-target/cargo-home)":/cargo-home \
  -v "$(to_host $WORK_ROOT/pb-target/ci-tools/bin)":/opt/ci-tools/bin:ro -e PATH=/opt/ci-tools/bin:/cargo-home/bin:/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  -e CARGO_TARGET_DIR=/target -e CARGO_HOME=/cargo-home -e HOME=/tmp \
  -e CARGO_INCREMENTAL=0 -e CARGO_PROFILE_DEV_DEBUG=line-tables-only -e CARGO_PROFILE_TEST_DEBUG=line-tables-only \
  -w /src "$IMAGE" cargo "$@"
