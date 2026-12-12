#!/usr/bin/env bash
# Runs keys-ui's core.js tests (node --test) in a Node container, against pb-formats' vectors.
# Same host-path rule as scripts/cargo.sh: Docker talks to the host daemon.
set -euo pipefail
HOST_ROOT="${PB_HOST_ROOT:-$(docker inspect "$(hostname)" --format '{{range .Mounts}}{{if eq .Destination "/workspace"}}{{.Source}}{{end}}{{end}}' 2>/dev/null || true)}"
[ -n "$HOST_ROOT" ] || { echo "run-js.sh: set PB_HOST_ROOT to the host path of /workspace" >&2; exit 2; }
REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
case "$REPO" in /workspace/*) SRC="$HOST_ROOT${REPO#/workspace}";; *) SRC="$REPO";; esac
exec docker run --rm --network none --user "$(id -u):$(id -g)" -v "$SRC":/src:ro -w /src \
  "${PB_NODE_IMAGE:-node:22-alpine}" sh -c 'for f in crates/keys-ui/assets/*.js; do node --check "$f" || exit 1; done; exec node --test "crates/keys-ui/tests/js/*.test.mjs"'
