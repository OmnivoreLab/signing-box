#!/usr/bin/env bash
# Tests for keys-ui's two Docker scripts (tests/run-js.sh, verify/build.sh) with a fake docker on PATH. Rule: the
# host path of PB_WORK_ROOT comes only from PB_HOST_ROOT; when it is unset or empty the script exits 2 before any
# docker call, and no case ever asks the runtime for it (no `docker inspect`: it returns the container's env).
# Usage: crates/keys-ui/tests/test-host-root.sh
set -euo pipefail
UI="$(cd "$(dirname "$0")/.." && pwd)"
W="$(mktemp -d)"
pass=0; failed=0
ok()  { pass=$((pass+1)); echo "ok   $1"; }
bad() { failed=$((failed+1)); echo "FAIL $1"; }
mkdir -p "$W/bin"
cat > "$W/bin/docker" <<'EOS'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_LOG"; exit 0
EOS
chmod +x "$W/bin/docker"
export FAKE_LOG="$W/docker.log"
# run <script> <env...>: the script with the fake docker and without PB_HOST_ROOT unless the case sets it; prints
# the exit code. Every docker call is logged one line per call.
run() {
  local s="$1" rc=0; shift
  : > "$FAKE_LOG"
  env -u PB_HOST_ROOT PATH="$W/bin:$PATH" "$@" "$s" >"$W/out.txt" 2>&1 || rc=$?
  echo "$rc"
}
no_docker()  { [ ! -s "$FAKE_LOG" ]; }
no_inspect() { ! grep -q '^inspect' "$FAKE_LOG"; }

for s in tests/run-js.sh verify/build.sh; do
  echo "# $s"
  [ "$(run "$UI/$s")" = 2 ] && no_docker && grep -q 'PB_HOST_ROOT is required' "$W/out.txt" \
    && ok "unset PB_HOST_ROOT: exit 2, no docker call" || bad "unset PB_HOST_ROOT accepted or docker called"
  [ "$(run "$UI/$s" PB_HOST_ROOT=)" = 2 ] && no_docker \
    && ok "empty PB_HOST_ROOT: exit 2, no docker call" || bad "empty PB_HOST_ROOT accepted or docker called"
  run "$UI/$s" PB_HOST_ROOT=/host-root >/dev/null
  [ "$(cut -d' ' -f1 "$FAKE_LOG" | sort -u)" = run ] && no_inspect \
    && ok "PB_HOST_ROOT set: only \`docker run\`, never inspect" || bad "unexpected docker call: $(head -c 200 "$FAKE_LOG")"
done
echo "# $pass passed, $failed failed"
[ "$failed" = 0 ] && [ "$pass" = 6 ]
