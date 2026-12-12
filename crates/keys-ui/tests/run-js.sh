#!/usr/bin/env bash
# Runs keys-ui's core.js tests (node --test) in a Node container, against pb-formats' vectors.
# Same host-path rule as scripts/cargo.sh: Docker talks to the host daemon.
set -euo pipefail
HOST_ROOT="${PB_HOST_ROOT:-}"   # required; never read from the runtime (no docker inspect)
[ -n "$HOST_ROOT" ] || { echo "run-js.sh: PB_HOST_ROOT is required: the host path of /workspace" >&2; exit 2; }
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
case "$REPO" in /workspace/*) SRC="$HOST_ROOT${REPO#/workspace}";; *) SRC="$REPO";; esac
exec docker run --rm --network none --user "$(id -u):$(id -g)" -v "$SRC":/src:ro -w /src \
  "${PB_NODE_IMAGE:-node@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498}" sh -c 'for f in crates/keys-ui/assets/*.js; do node --check "$f" || exit 1; done; exec node --test "crates/keys-ui/tests/js/*.test.mjs"'
