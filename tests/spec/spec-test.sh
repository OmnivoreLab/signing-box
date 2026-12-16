#!/usr/bin/env bash
# PB spec gate (the server has no `make`; tests/spec/Makefile calls this script).
#
#   spec-test.sh             every test (contract + component + stack + aws: --include-ignored) → out/results.txt,
#                            then COVERAGE.md (rule → tests → status). Exit 1 on any FAIL or NOT RUN, or a test
#                            citing an unknown rule. PENDING and UNCOVERED are reported, not fatal.
#   spec-test.sh --strict    exit 1 unless every non-process rule is PASS (the final gate).
#   spec-test.sh --stack     run inside the test network (PB_TEST_NETWORK, default pb-testnet) with stack tests enabled
#                            (needs PB_SPEC_BOX_URL and PB_SPEC_KEYS_HOST; see README.md).
#   spec-test.sh --contract  only the always-on tests (what workspace `cargo test` runs).
#   spec-test.sh --vectors   write the release-log scenarios to vectors/releaselog/ (for readers in other repos).
#
set -uo pipefail
SPEC="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$SPEC/../.." && pwd)"
CARGO="$REPO/scripts/cargo.sh"
OUT="$SPEC/out"
mkdir -p "$OUT"
COMMIT="$(git -C "$REPO" rev-parse --short HEAD 2>/dev/null || echo unknown)"
# Dirty = staged or unstaged changes to tracked files, ignoring the generated COVERAGE.md.
[ -z "$(git -C "$REPO" status --porcelain --untracked-files=no -- . ':!tests/spec/COVERAGE.md' 2>/dev/null)" ] || COMMIT="$COMMIT-dirty"

STRICT=""
RUN_NETWORK=""
RUN_ENV=""
case "${1:-}" in
  --contract) exec "$CARGO" test -p pb-spec-tests --locked ;;
  --vectors)
    rm -rf "$SPEC/vectors/releaselog"
    # Path inside the cargo container (the repo is mounted at /src).
    PB_SPEC_WRITE_VECTORS=/src/tests/spec/vectors/releaselog PB_DOCKER_ENV="PB_SPEC_WRITE_VECTORS" \
      "$CARGO" test -p pb-spec-tests --locked --test release_log -- --include-ignored >"$OUT/vectors.txt" 2>&1
    n=$(ls "$SPEC/vectors/releaselog" 2>/dev/null | wc -l)
    echo "release-log vectors written: $n (vectors/releaselog/)"
    [ "$n" -gt 0 ] || { tail -20 "$OUT/vectors.txt"; exit 1; }
    exit 0 ;;
  --strict) STRICT="--strict" ;;
  --stack)
    # Stack tests join the test network. Only variable NAMES go to cargo.sh (values stay off the command line),
    # and only to the test run, never to the build (build scripts and proc macros never see them).
    # The credentials must be this session's local-stack ones: refuse an endpoint outside it so a
    # forgotten `eval` can never forward real cloud credentials. PB_SPEC_BOX_URL / PB_SPEC_KEYS_HOST are
    # optional: without them the box tests stay PENDING(box-main).
    case "${AWS_ENDPOINT_URL:-}" in
      http://aws:4566 | http://aws-gate:4566 | http://localstack:4566) ;;
      *) echo "spec-test.sh --stack: run  eval \"\$(local/stack.sh env spec-tests)\"  first (AWS_ENDPOINT_URL must be the local stand-in)" >&2; exit 2 ;;
    esac
    export PB_SPEC_STACK=1
    # Client cert/key files (tests/e2e/run.sh --spec-env tests/spec/out/e2e): host paths inside this worktree are
    # seen at /src in cargo.sh's container. Key material is never in an environment variable.
    ROOT=$(cd "$(dirname "$0")/../.." && pwd)
    for v in PB_SPEC_CLIENT_CERT_FILE PB_SPEC_CLIENT_KEY_FILE PB_SPEC_CA_FILE; do
      p=${!v:-}
      [ -z "$p" ] && continue
      case "$p" in
        "$ROOT"/*) export "$v=/src/${p#"$ROOT"/}" ;;
        *) echo "spec-test.sh: $v must be inside $ROOT" >&2; exit 2 ;;
      esac
    done
    RUN_NETWORK="${PB_TEST_NETWORK:-pb-testnet}"
    RUN_ENV="PB_SPEC_STACK PB_SPEC_BOX_URL PB_SPEC_KEYS_HOST AWS_ENDPOINT_URL AWS_REGION AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY PB_STANDIN_PCRS PB_S3_SIGNING_BUCKET PB_S3_UNGUARDED_BUCKET PB_S3_OPS_BUCKET PB_DNS_SUFFIX MOCK_ADMIN_TOKEN PB_SPEC_CLIENT_CERT_FILE PB_SPEC_CLIENT_KEY_FILE PB_SPEC_CA_FILE PB_SPEC_ORDERS_URL PB_SPEC_FOREIGN_KEY_REF"
    ;;
  "") ;;
  *) sed -n '2,14p' "$0"; exit 2 ;;
esac

# Build first with no environment passed through, then run with it.
"$CARGO" test -p pb-spec-tests --locked --no-run >"$OUT/build.txt" 2>&1 || { echo "build failed:"; grep -E "^error" -A5 "$OUT/build.txt" | head -40; exit 1; }
PB_DOCKER_NETWORK="$RUN_NETWORK" PB_DOCKER_ENV="$RUN_ENV" \
  "$CARGO" test -p pb-spec-tests --locked --no-fail-fast -- --include-ignored >"$OUT/results.txt" 2>>"$OUT/build.txt"
grep -q "^test result" "$OUT/results.txt" || { echo "build failed:"; grep -E "^error" -A5 "$OUT/build.txt" | head -40; exit 1; }

"$CARGO" run -q -p pb-spec-tests --locked --bin spec-report -- \
  tests/spec/RULES.md tests/spec/tests tests/spec/out/results.txt "$COMMIT" $STRICT >"$OUT/COVERAGE.md"
rc=$?
cp "$OUT/COVERAGE.md" "$SPEC/COVERAGE.md"
sed -n '/^| Rule state/,/^$/p;/^| Test status/,/^$/p' "$SPEC/COVERAGE.md"
echo "COVERAGE.md written (exit $rc)"
exit $rc
