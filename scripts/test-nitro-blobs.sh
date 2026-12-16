#!/usr/bin/env bash
# Regression tests for ci/images/nitro-blobs/{build,fetch-sources}.sh and scripts/check-blob-pins.sh, with a fake docker/nix
# (no Nix, no network). Rules covered: the platform blobs (pinned recipe, -F0 patches,
# from-source acceptance build, exactly the six blobs; from source = no BUILT output from a cache, only hash-checked
# fixed-output derivations substituted), the conditions on the pre-fetch, and SPEC "Release flow" (pinned inputs).
# Usage: scripts/test-nitro-blobs.sh
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
pass=0; failed=0
ok()  { pass=$((pass+1)); echo "ok   $1"; }
bad() { failed=$((failed+1)); echo "FAIL $1"; }
BUILD="$SRC/ci/images/nitro-blobs/build.sh"

# Fake docker: logs its args (one per line) and writes FAKE_FILES into the --mount dst=/out source dir.
FB="$W/bin"; mkdir -p "$FB"
cat > "$FB/docker" <<'EOS'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$FAKE_LOG"
out=""; for a in "$@"; do case "$a" in type=bind,src=*,dst=/out) out="${a#type=bind,src=}"; out="${out%,dst=/out}";; esac; done
[ -n "$out" ] || { echo "fake docker: no /out mount" >&2; exit 9; }
[ "${FAKE_FAIL:-0}" = 1 ] && exit 7
mkdir -p "$out/aarch64"
for f in ${FAKE_FILES:-Image Image.config cmdline init linuxkit nsm.ko}; do echo "blob $f" > "$out/aarch64/$f"; done
case "${FAKE_MODE:-}" in
  empty)   : > "$out/aarch64/Image" ;;
  symlink) rm "$out/aarch64/Image"; ln -s cmdline "$out/aarch64/Image" ;;
esac
# --from-source: the container runs fetch-sources.sh, which writes the from-source record files.
if printf '%s\n' "$@" | grep -qx 'sh /recipe/fetch-sources.sh' && [ "${FAKE_RECORD:-1}" = 1 ]; then
  echo "/nix/store/a.drv /nix/store/a sha256-x" > "$out/prefetched.txt"
  echo "fixed-output derivations in the closure: 1" > "$out/from-source.txt"
fi
EOS
chmod +x "$FB/docker"
export PATH="$FB:$PATH" FAKE_LOG="$W/docker.log"
# PB_HOST_ROOT: this checkout may live under PB_WORK_ROOT; the fake docker ignores the mapping.
run() { rm -f "$FAKE_LOG"; local rc=0; PB_HOST_ROOT=/host-root-for-test "$BUILD" "$@" >"$W/out.txt" 2>&1 || rc=$?; echo "$rc"; }
said() { grep -q -- "$1" "$W/out.txt"; }
called() { [ -f "$FAKE_LOG" ]; }

echo "# build.sh arguments"
[ "$(run)" = 2 ] && ! called && ok "no args: exit 2, docker not called" || bad "no args"
[ "$(run "$W/a" --from-source extra)" = 2 ] && ! called && ok "third arg refused" || bad "third arg"
[ "$(run "$W/a" --bogus)" = 2 ] && ! called && ok "bad mode refused" || bad "bad mode"
[ "$(run "$W/a:b")" = 2 ] && ok "':' in out-dir refused" || bad "colon"
mkdir -p "$W/full" && touch "$W/full/.x"; [ "$(run "$W/full")" != 0 ] && ! called && ok "non-empty out (dotfile) refused before docker" || bad "non-empty"
rc="$(env -u PB_HOST_ROOT -u PB_WORK_ROOT "$BUILD" /work/pb-target/blobs-test-nonexistent >/dev/null 2>&1; echo $?)" || true
[ "$rc" = 2 ] && [ ! -e /work/pb-target/blobs-test-nonexistent ] && ok "PB_WORK_ROOT path without PB_HOST_ROOT: exit 2, nothing created" || bad "PB_HOST_ROOT guard (rc=$rc)"

echo "# build.sh docker wiring"
[ "$(run "$W/c1")" = 0 ] && ok "cached build succeeds" || { bad "cached build"; cat "$W/out.txt"; }
! grep -qx substitute "$FAKE_LOG" && ! grep -q 'substitute' "$FAKE_LOG" && ok "cached: no substitute option passed" || bad "cached passes substitute"
grep -qx -- '--label' "$FAKE_LOG" && grep -qx 'pb.purpose=nitro-blobs' "$FAKE_LOG" && ok "container labelled" || bad "label"
grep -q '^type=bind,src=.*nitro-blobs,dst=/recipe,readonly$' "$FAKE_LOG" && ok "recipe mounted read-only" || bad "recipe mount"
grep -q '^nixos/nix@sha256:[0-9a-f]\{64\}$' "$FAKE_LOG" && ok "nix image pinned by digest" || bad "nix image pin"
[ "$(run "$W/c2" --from-source)" = 0 ] && ok "from-source build succeeds" || bad "from-source build"
grep -q -- '--option substitute false ' <<<"$(tail -3 "$FAKE_LOG" | tr '\n' ' ')" && ok "from-source: '--option substitute false' passed as separate args" || bad "from-source args: $(tail -3 "$FAKE_LOG" | tr '\n' ' ')"
grep -qx 'sh /recipe/fetch-sources.sh' "$FAKE_LOG" && ok "from-source: fixed-output pre-fetch step runs" || bad "from-source pre-fetch not passed"
[ -s "$W/c2/prefetched.txt" ] && [ -s "$W/c2/from-source.txt" ] && ok "from-source: record files written" || bad "from-source records"
run "$W/c1b" >/dev/null; ! grep -q 'fetch-sources' "$FAKE_LOG" && [ ! -e "$W/c1b/prefetched.txt" ] && ok "cached: no pre-fetch step" || bad "cached runs pre-fetch"
[ "$(FAKE_RECORD=0 run "$W/c4" --from-source)" != 0 ] && said "from-source record prefetched.txt missing" && ok "from-source without its record fails" || bad "missing record accepted"
[ "$(FAKE_FAIL=1 run "$W/c3")" = 7 ] && [ ! -e "$W/c3/blobs.sha256" ] && ok "docker failure propagates, no manifest" || bad "docker failure"

echo "# build.sh outputs"
[ "$(FAKE_FILES='Image Image.config cmdline init linuxkit' run "$W/m1")" != 0 ] && said "expected exactly" && [ ! -e "$W/m1/blobs.sha256" ] && ok "missing nsm.ko refused" || bad "missing output"
[ "$(FAKE_FILES='Image Image.config cmdline init linuxkit nsm.ko System.map' run "$W/m2")" != 0 ] && said "expected exactly" && ok "extra output refused" || bad "extra output"
[ "$(FAKE_MODE=empty run "$W/m3")" != 0 ] && said "bad output Image" && ok "empty output refused" || bad "empty output"
[ "$(FAKE_MODE=symlink run "$W/m4")" != 0 ] && said "bad output Image" && ok "symlinked output refused" || bad "symlink output"
[ "$(run "$W/ok")" = 0 ] && [ "$(wc -l < "$W/ok/blobs.sha256")" = 6 ] && ok "manifest has 6 lines" || bad "manifest lines"
grep -qvE '^[0-9a-f]{64}  (Image|Image\.config|cmdline|init|linuxkit|nsm\.ko)$' "$W/ok/blobs.sha256" && bad "manifest format" || ok "manifest format '<sha256>  <name>'"
(cd "$W/ok/aarch64" && sha256sum -c --quiet ../blobs.sha256) && ok "manifest verifies" || bad "manifest verify"

echo "# fetch-sources.sh (fake nix; rule: from source = no BUILT output from a cache, only hash-checked FODs"
echo "#   may be substituted; conditions: the pre-fetch adds only FOD outputs (else FAIL), re-hashes each, records them)"
# Runs a copy of fetch-sources.sh with /recipe, /out and /tmp rewritten into a temp dir, against fake nix tools whose
# store/cache/closure/hashes are files under $FAKE_NIX.
FN="$W/nixbin"; mkdir -p "$FN"; T="$W/fs"; FS="$W/fetch-sources.sh"; export FAKE_NIX="$W/fakenix"
cat > "$FN/nix-instantiate" <<'EOS'
#!/usr/bin/env bash
case " $* " in *" --eval "*) echo 'import (fetchTarball { url = "pin"; })' ;; *) echo /nix/store/top.drv ;; esac
EOS
cat > "$FN/nix-store" <<'EOS'
#!/usr/bin/env bash
D="$FAKE_NIX/drv"
case "$1" in
  -qR) cat "$FAKE_NIX/closure" ;;
  -q) case "$2" in
        --binding) f="$D/$(basename "$4").$3"; [ -f "$f" ] || { echo "no binding $3" >&2; exit 1; }; cat "$f" ;;
        --outputs) cat "$D/$(basename "$3").outputs" ;;
      esac ;;
  --realise) echo "$*" > "$FAKE_NIX/realise-args"; shift 5; rc=0   # --realise --option max-jobs 0 --keep-going
    for p in "$@"; do if grep -qxF "$p" "$FAKE_NIX/cache"; then echo "$p" >> "$FAKE_NIX/store"; else rc=1; fi; done
    cat "$FAKE_NIX/extra" >> "$FAKE_NIX/store"; exit "$rc" ;;
  *) echo "fake nix-store: unexpected $*" >&2; exit 9 ;;
esac
EOS
cat > "$FN/nix" <<'EOS'
#!/usr/bin/env bash
[ "$1" = --extra-experimental-features ] && shift 2
case "$1 $2" in
  "path-info --all") cat "$FAKE_NIX/store" ;;
  "hash convert") echo "$4-$7" ;;                         # hash convert --hash-algo A --to sri H
  "hash file"|"hash path") awk -v p="$6" -v m="$2" '$1==p && $2==m {print $3}' "$FAKE_NIX/hashes" ;;
  *) echo "fake nix: unexpected $*" >&2; exit 9 ;;
esac
EOS
chmod +x "$FN"/*
sed -e "s#/tmp/#$T/tmp/#g" -e "s#/out/#$T/out/#g" -e "s#/recipe/#$T/recipe/#g" "$SRC/ci/images/nitro-blobs/fetch-sources.sh" > "$FS"
n_orig="$(grep -o '/tmp/\|/out/\|/recipe/' "$SRC/ci/images/nitro-blobs/fetch-sources.sh" | wc -l)"
[ "$n_orig" -gt 0 ] && [ "$(grep -oF "$T/" "$FS" | wc -l)" = "$n_orig" ] && ok "fetch-sources.sh: hardcoded paths rewritten for the test" || bad "path rewrite"
# Base closure: top + a non-FOD (cc) + FODs src1 (flat, base32 hash), src1dup (same output as src1), src2 (recursive,
# SRI), src3 (not in the cache: left for the build). The cache also holds cc's BUILT output, which must not be fetched.
fod_scenario() {
  rm -rf "$FAKE_NIX" "$T"; mkdir -p "$FAKE_NIX/drv" "$T/tmp" "$T/out" "$T/recipe"; local D="$FAKE_NIX/drv"
  printf '%s\n' /nix/store/top.drv /nix/store/cc.drv /nix/store/src1.drv /nix/store/src1dup.drv /nix/store/src2.drv \
    /nix/store/src3.drv /nix/store/x-patch > "$FAKE_NIX/closure"
  echo /nix/store/top-out > "$D/top.drv.outputs"; echo /nix/store/cc-out > "$D/cc.drv.outputs"
  for s in src1 src1dup; do echo AAA > "$D/$s.drv.outputHash"; echo sha256 > "$D/$s.drv.outputHashAlgo"; echo /nix/store/s1 > "$D/$s.drv.outputs"; done
  echo sha256-BBB > "$D/src2.drv.outputHash"; echo recursive > "$D/src2.drv.outputHashMode"; echo /nix/store/s2 > "$D/src2.drv.outputs"
  echo sha256-CCC > "$D/src3.drv.outputHash"; echo /nix/store/s3 > "$D/src3.drv.outputs"
  printf '%s\n' https://a.example/s3.tar.gz https://b.example/s3.tar.gz > "$D/src3.drv.urls"
  echo /nix/store/nix-itself > "$FAKE_NIX/store"; : > "$FAKE_NIX/extra"
  printf '%s\n' /nix/store/s1 /nix/store/s2 /nix/store/cc-out > "$FAKE_NIX/cache"
  printf '%s\n' '/nix/store/s1 file sha256-AAA' '/nix/store/s2 path sha256-BBB' > "$FAKE_NIX/hashes"
}
fetch() { local rc=0; PATH="$FN:$PATH" sh "$FS" > "$W/out.txt" 2>&1 || rc=$?; echo "$rc"; }
norec() { [ ! -e "$T/out/from-source.txt" ]; }

fod_scenario
[ "$(fetch)" = 0 ] && ok "pre-fetch: FOD-only closure substitution passes" || { bad "pre-fetch happy path"; cat "$W/out.txt"; }
[ "$(wc -l < "$T/out/prefetched.txt")" = 2 ] && grep -qx '/nix/store/src1.drv /nix/store/s1 sha256-AAA' "$T/out/prefetched.txt" \
  && grep -qx '/nix/store/src2.drv /nix/store/s2 sha256-BBB' "$T/out/prefetched.txt" \
  && ok "prefetched.txt: one '<drv> <output> <sri>' per substituted FOD; shared output counted once" || bad "prefetched.txt: $(cat "$T/out/prefetched.txt")"
grep -q 'closure: 4 (distinct output paths: 3)' "$T/out/from-source.txt" && grep -q 're-hashed against their pins: 2' "$T/out/from-source.txt" \
  && grep -q 'upstream URLs by nix-build, hash-checked by Nix: 1$' "$T/out/from-source.txt" && ok "from-source.txt: FOD count and substituted/upstream split" || bad "from-source.txt: $(cat "$T/out/from-source.txt")"
a="$(cat "$FAKE_NIX/realise-args")"
case " $a " in *" --option max-jobs 0 "*) ok "realise runs with max-jobs 0 (nothing built in the pre-fetch)" ;; *) bad "max-jobs 0: $a" ;; esac
case " $a " in *.drv\ *|*cc-out*|*top-out*) bad "realise asked for a .drv or a non-FOD output: $a" ;; *) ok "realise asks only for FOD output paths, never .drv files" ;; esac
grep -qx '    /nix/store/src3.drv /nix/store/s3 sha256-CCC https://a.example/s3.tar.gz https://b.example/s3.tar.gz' "$T/out/from-source.txt" \
  && ok "from-source.txt names each upstream-fetched FOD: '<drv> <output> <pinned hash> <urls>'" || bad "upstream line: $(cat "$T/out/from-source.txt")"
fod_scenario; mv "$FAKE_NIX/drv/src3.drv.urls" "$FAKE_NIX/drv/src3.drv.url"; echo /nix/store/fetchgit-builder > "$FAKE_NIX/drv/src3.drv.builder"
[ "$(fetch)" = 0 ] && grep -q '/nix/store/s3 sha256-CCC https://a.example/s3.tar.gz https://b.example/s3.tar.gz$' "$T/out/from-source.txt" && ok "upstream FOD with a 'url' binding (not 'urls') named" || bad "url binding fallback"
fod_scenario; rm "$FAKE_NIX/drv/src3.drv.urls"; echo /nix/store/bootstrap-builder > "$FAKE_NIX/drv/src3.drv.builder"
[ "$(fetch)" = 0 ] && grep -q '/nix/store/s3 sha256-CCC (no url binding; builder /nix/store/bootstrap-builder)$' "$T/out/from-source.txt" && ok "upstream FOD without url binding: named with its builder" || bad "no-url fallback"
fod_scenario; echo /nix/store/s3 >> "$FAKE_NIX/store"
[ "$(fetch)" != 0 ] && said "FOD output /nix/store/s3 was already in the store before the pre-fetch" && norec && ok "FOD output already in the store (neither substituted nor fetched): FAIL" || bad "pre-present FOD accepted"

fod_scenario; echo /nix/store/cc-out > "$FAKE_NIX/extra"
[ "$(fetch)" != 0 ] && said "not fixed-output outputs" && said /nix/store/cc-out && norec && ok "non-FOD path added by the pre-fetch: FAIL, no record" || bad "non-FOD added accepted"
fod_scenario; echo '/nix/store/s2 path sha256-WRONG' > "$FAKE_NIX/hashes.new"; grep -v s2 "$FAKE_NIX/hashes" >> "$FAKE_NIX/hashes.new"; mv "$FAKE_NIX/hashes.new" "$FAKE_NIX/hashes"
[ "$(fetch)" != 0 ] && said "hashes to sha256-WRONG, pinned sha256-BBB" && norec && ok "substituted FOD with a wrong hash: FAIL, no record" || bad "hash mismatch accepted"
fod_scenario; sed -i 's/ file / path /' "$FAKE_NIX/hashes"
[ "$(fetch)" != 0 ] && said "hashes to" && ok "flat FOD hashed as a file, not as a NAR" || bad "flat FOD hash mode"
fod_scenario; printf '%s\n' /nix/store/top.drv /nix/store/cc.drv > "$FAKE_NIX/closure"
[ "$(fetch)" != 0 ] && said "no fixed-output derivations" && norec && ok "closure without FODs: FAIL" || bad "no FODs accepted"
fod_scenario; echo /nix/store/s2-dev >> "$FAKE_NIX/drv/src2.drv.outputs"
[ "$(fetch)" != 0 ] && said "more than one output" && norec && ok "multi-output FOD: FAIL" || bad "multi-output FOD accepted"
fod_scenario; echo text > "$FAKE_NIX/drv/src2.drv.outputHashMode"
[ "$(fetch)" != 0 ] && said "unsupported outputHashMode text" && norec && ok "unknown outputHashMode: FAIL" || bad "unknown hash mode accepted"

echo "# check-blob-pins.sh"
R="$W/repo"; mkdir -p "$R/ci/images/box-eif" "$R/ci/images/nitro-blobs" "$R/scripts"
cp "$SRC/ci/images/box-eif/inputs.list" "$R/ci/images/box-eif/"; cp "$SRC/ci/images/nitro-blobs/blobs.nix" "$SRC/ci/images/nitro-blobs/build.sh" "$R/ci/images/nitro-blobs/"
cp "$SRC/scripts/check-blob-pins.sh" "$R/scripts/"; git -C "$R" init -q
(cd "$R" && scripts/check-blob-pins.sh >/dev/null) && ok "pins consistent with the recipe" || bad "consistency on real files"
sed -i 's/kernelVersion = "6\.6\.[0-9]*"/kernelVersion = "6.6.1"/' "$R/ci/images/nitro-blobs/blobs.nix"
(cd "$R" && ! scripts/check-blob-pins.sh >/dev/null) && ok "kernel drift detected" || bad "kernel drift"
cp "$SRC/ci/images/nitro-blobs/blobs.nix" "$R/ci/images/nitro-blobs/"; sed -i 's/"-F0"/"-F2"/' "$R/ci/images/nitro-blobs/blobs.nix"
(cd "$R" && ! scripts/check-blob-pins.sh >/dev/null) && ok "missing -F0 detected" || bad "-F0 check"
cp "$SRC/ci/images/nitro-blobs/blobs.nix" "$R/ci/images/nitro-blobs/"; sed -i 's/^NIX_IMAGE=nixos\/nix@sha256:./NIX_IMAGE=nixos\/nix@sha256:0/' "$R/ci/images/nitro-blobs/build.sh"
(cd "$R" && ! scripts/check-blob-pins.sh >/dev/null) && ok "nix image drift detected" || bad "nix image drift"

# The pinned nixos/nix image has no sed or awk (fod-prefetch-test4 died on "sed: command not found"); the fake
# runs above use the host's tools, so guard the script text itself.
! grep -qwE 'sed|awk' <<<"$(grep -v '^[[:space:]]*#' "$SRC/ci/images/nitro-blobs/fetch-sources.sh")" && ok "fetch-sources.sh uses no sed/awk (absent from the nix image)" || bad "fetch-sources.sh calls sed or awk"
echo "nitro-blobs tests: $pass passed, $failed failed"
[ "$failed" = 0 ]
