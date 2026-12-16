#!/usr/bin/env bash
# Self-tests for lockcheck.py. Negatives must fail: a lock holding the yanked serde 1.0.229, an unreadable index,
# a package the index does not know, and a lock that differs from upstream outside the three serde entries.
# Positives: our lock passes both checks. Needs network (index.crates.io).
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; chk() { python3 -I "$here/lockcheck.py" "$@"; }
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT; pass=0; fail=0
expect() { local want="$1" n="$2"; shift 2; out="$("$@" 2>&1)"; rc=$?
  if { [ "$want" = ok ] && [ $rc = 0 ]; } || { [ "$want" = fail ] && [ $rc = 1 ]; }; then pass=$((pass+1)); echo "ok   $n"
  else fail=$((fail+1)); echo "FAIL $n (exit $rc, want $want): $out"; fi; }
# Upstream's lock = ours with the three serde entries back at 1.0.229 (the published versions and checksums).
sed -e 's/^version = "1.0.230"$/version = "1.0.229"/' \
    -e 's/^checksum = "8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9"$/checksum = "4148590afebada386688f18773da617792bf2ef03ffc1e4cbd2b1d45b023e0ba"/' \
    -e 's/^checksum = "10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28"$/checksum = "67dca2c9c51e58a4791a4b1ed58308b39c64224d349a935ab5039aa360942a48"/' \
    -e 's/^checksum = "b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e"$/checksum = "e7a5d71263a5a7d47b41f6b3f06ba276f10cc18b0931f1799f710578e2309348"/' \
    "$here/Cargo.lock" > "$t/upstream.lock"
grep -q 'version = "1.0.229"' "$t/upstream.lock" || { echo "FAIL fixture: no 1.0.229 in the derived lock"; exit 1; }
expect ok   "our lock has no yanked crate"                chk yanked "$here/Cargo.lock"
expect fail "a lock with serde 1.0.229 is refused"         chk yanked "$t/upstream.lock"
expect fail "an unreadable index is a failure"             env INDEX_URL=https://127.0.0.1:9 INDEX_RETRY_SLEEP=0 python3 -I "$here/lockcheck.py" yanked "$here/Cargo.lock"
printf '[[package]]\nname = "pb-no-such-crate-x7"\nversion = "9.9.9"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' > "$t/unknown.lock"
expect fail "a package the index does not know is refused" chk yanked "$t/unknown.lock"
printf 'version = 4\n' > "$t/empty.lock"
expect fail "a lock with no crates.io package is refused" chk yanked "$t/empty.lock"
# Retry: a local index that answers 503 to its first <n> requests, then a valid unyanked record.
printf '[[package]]\nname = "pb-retry-probe"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' > "$t/one.lock"
cat > "$t/flaky.py" <<'PY'
import http.server, sys
left = int(sys.argv[1])
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global left
        if left > 0:
            left -= 1; self.send_response(503); self.end_headers(); return
        b = b'{"name":"pb-retry-probe","vers":"1.0.0","yanked":false}\n'
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H); print(s.server_address[1], flush=True); s.serve_forever()
PY
flaky() { local fails="$1"; shift; python3 -I "$t/flaky.py" "$fails" > "$t/port" & local pid=$!
  for _ in $(seq 50); do [ -s "$t/port" ] && break; sleep 0.1; done
  INDEX_URL="http://127.0.0.1:$(cat "$t/port")" INDEX_RETRY_SLEEP=0 python3 -I "$here/lockcheck.py" yanked "$t/one.lock"; local rc=$?
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; : > "$t/port"; return $rc; }
expect ok   "2 index failures then an answer passes (retry)" flaky 2
expect fail "3 index failures fail (retries exhausted)"     flaky 3
expect ok   "ours differs from upstream only in serde"     chk only-serde "$t/upstream.lock" "$here/Cargo.lock"
sed '0,/^version = "[0-9.]*"$/s//version = "0.0.0"/' "$here/Cargo.lock" > "$t/extra.lock"
expect fail "any other change is refused"                  chk only-serde "$t/upstream.lock" "$t/extra.lock"
echo "lockcheck tests: $pass passed, $fail failed"; [ "$fail" = 0 ]
