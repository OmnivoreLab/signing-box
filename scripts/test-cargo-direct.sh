#!/usr/bin/env bash
# Tests for scripts/cargo.sh with a fake cargo and a fake docker on PATH. Rules: direct mode (PB_CARGO_DIRECT=1)
# only in a GitHub Actions job (GITHUB_ACTIONS=true, CI=true, no DOCKER_HOST),
# docker-mode options are errors there, never ignored; every container is labelled pb.session.
# Usage: scripts/test-cargo-direct.sh
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
pass=0; failed=0
ok()  { pass=$((pass+1)); echo "ok   $1"; }
bad() { failed=$((failed+1)); echo "FAIL $1"; }
mkdir -p "$W/bin"
cat > "$W/bin/cargo" <<'EOS'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$FAKE_LOG"; exit "${FAKE_RC:-0}"
EOS
chmod +x "$W/bin/cargo"
export FAKE_LOG="$W/cargo.log"
# run <env...> -- <cargo args>: cargo.sh with the fake cargo, in a clean environment that looks like a GitHub
# Actions job (GITHUB_ACTIONS=true CI=true, no DOCKER_HOST) unless the case overrides it; prints the exit code.
run() {
  local envs=() rc=0
  while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
  rm -f "$FAKE_LOG"
  env -u PB_DOCKER_NETWORK -u PB_DOCKER_ENV -u PB_STANDIN_ROOT -u PB_RUST_IMAGE -u PB_TARGET_DIR -u PB_HOST_ROOT \
    -u DOCKER_HOST GITHUB_ACTIONS=true CI=true PATH="$W/bin:$PATH" "${envs[@]}" "$SRC/scripts/cargo.sh" "$@" >"$W/out.txt" 2>&1 || rc=$?
  echo "$rc"
}
called() { [ -f "$FAKE_LOG" ]; }

echo "# direct mode in a GitHub Actions job"
[ "$(run PB_CARGO_DIRECT=1 -- test -p x --locked)" = 0 ] && [ "$(tr '\n' ' ' < "$FAKE_LOG")" = "test -p x --locked " ] \
  && ok "execs cargo with the arguments unchanged" || bad "direct exec"
[ "$(run PB_CARGO_DIRECT=1 FAKE_RC=3 -- build)" = 3 ] && ok "cargo's exit code is passed through" || bad "exit code"
for v in PB_DOCKER_NETWORK=pb-local PB_DOCKER_ENV=X PB_STANDIN_ROOT=/workspace/x PB_RUST_IMAGE=img PB_TARGET_DIR=/t PB_HOST_ROOT=/h; do
  [ "$(run PB_CARGO_DIRECT=1 "$v" -- build)" = 2 ] && ! called && grep -q "${v%%=*} is a docker-mode option" "$W/out.txt" \
    && ok "${v%%=*} refused in direct mode" || bad "${v%%=*} accepted in direct mode"
done
[ "$(run PB_CARGO_DIRECT=1 PB_DOCKER_NETWORK= PB_DOCKER_ENV= -- build)" = 0 ] && called \
  && ok "empty docker options (spec-test.sh passes them empty) are fine" || bad "empty options"
for v in 0 yes true; do
  [ "$(run PB_CARGO_DIRECT="$v" -- build)" = 2 ] && ! called && ok "PB_CARGO_DIRECT=$v refused" || bad "PB_CARGO_DIRECT=$v"
done

echo "# direct mode outside a GitHub Actions job (/.dockerenv alone is not enough)"
for c in "GITHUB_ACTIONS=" "GITHUB_ACTIONS=false" "CI=" "CI=1" "DOCKER_HOST=unix:///var/run/docker-host.sock"; do
  [ "$(run PB_CARGO_DIRECT=1 "$c" -- build)" = 2 ] && ! called && grep -q 'only in a GitHub Actions job' "$W/out.txt" \
    && ok "refused with $c" || bad "accepted with $c"
done

echo "# docker mode: every container labelled pb.session (PB_SESSION, else cargo)"
cat > "$W/bin/docker" <<'EOS2'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$FAKE_DOCKER_LOG"
EOS2
chmod +x "$W/bin/docker"
export FAKE_DOCKER_LOG="$W/docker.log"
# dock <env...>: cargo.sh in docker mode with the fake docker; prints the exit code.
dock() { rm -f "$FAKE_DOCKER_LOG"; local rc=0
  env -u PB_CARGO_DIRECT -u PB_SESSION PATH="$W/bin:$PATH" PB_HOST_ROOT=/host-root-for-test "$@" "$SRC/scripts/cargo.sh" --version >"$W/out.txt" 2>&1 || rc=$?
  echo "$rc"; }
for bad_name in Bad_Name -x a "$(printf 'a%.0s' $(seq 41))" "x y"; do
  [ "$(dock PB_SESSION="$bad_name")" = 2 ] && [ ! -f "$FAKE_DOCKER_LOG" ] && grep -q 'PB_SESSION must match' "$W/out.txt" \
    && ok "PB_SESSION '${bad_name:0:12}' refused before docker" || bad "PB_SESSION '$bad_name' accepted"
done

echo "cargo-direct tests: $pass passed, $failed failed"
[ "$failed" = 0 ] && [ "$pass" -gt 0 ]   # zero cases run (no container, no docker) is not a pass
