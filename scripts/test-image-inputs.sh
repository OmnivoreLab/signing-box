#!/usr/bin/env bash
# Regression tests for scripts/image-inputs.sh, scripts/changed-images.sh and ci/images/box-eif/build.sh.
# Rule covered: SPEC "Release flow": each image lists its pinned inputs; only images whose inputs changed
# are rebuilt; builds use committed content only; FORMATS §16 trust-root file format.
# Pure git + bash in a throwaway repo; build.sh runs against fake uname/docker/nitro-cli (no arm64, no
# Docker). The build.sh happy path also needs jq; without jq the suite FAILS (never skips).
# Usage: scripts/test-image-inputs.sh
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
pass=0; failed=0; skipped=0
ok()   { pass=$((pass+1)); echo "ok   $1"; }
bad()  { failed=$((failed+1)); echo "FAIL $1"; }
# expect <name> <want-rc: 0|nonzero> <cmd...>
expect() { local n="$1" want="$2"; shift 2; local rc=0; "$@" >"$W/out" 2>&1 || rc=$?
  if { [ "$want" = 0 ] && [ "$rc" = 0 ]; } || { [ "$want" = nonzero ] && [ "$rc" != 0 ]; }; then ok "$n"
  else bad "$n (rc=$rc)"; sed 's/^/     | /' "$W/out"; fi; }
same() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: '$2' != '$3'"; fi; }
diff_() { if [ "$2" != "$3" ]; then ok "$1"; else bad "$1: both '$2'"; fi; }

R="$W/repo"; mkdir -p "$R/scripts" "$R/ci/images/img/" "$R/src" "$R/ci/images/box-eif"
cp "$SRC/scripts/image-inputs.sh" "$SRC/scripts/changed-images.sh" "$R/scripts/"
cp "$SRC/ci/images/box-eif/build.sh" "$R/ci/images/box-eif/"
cd "$R"; export GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
git init -q -b master .
commit() { git add -A && git commit -qm "$1"; }
echo a > src/a; echo r > README.md
printf 'path src\noptional late\npin base img@sha256:1\n' > ci/images/img/inputs.list
printf 'path src\n' > ci/images/box-eif/inputs.list
commit base; B0="$(git rev-parse HEAD)"
fp() { scripts/image-inputs.sh --fingerprint img "${1:-HEAD}"; }

echo "# image-inputs.sh"
f0="$(fp)"; same "same commit, same fingerprint" "$f0" "$(fp HEAD)"
echo dirty >> src/a; same "uncommitted edit ignored" "$f0" "$(fp)"; git checkout -q -- src/a
echo r2 >> README.md; commit readme; same "file outside listed paths ignored" "$f0" "$(fp)"
echo a2 >> src/a; commit src; f1="$(fp)"; diff_ "listed file change moves fingerprint" "$f0" "$f1"
echo late > late; commit late; diff_ "optional absent -> present moves fingerprint" "$f1" "$(fp)"
same "same result from a subdirectory" "$(fp)" "$(cd src && ../scripts/image-inputs.sh --fingerprint img)"
for n in '../x' 'Box' '-x'; do expect "bad image name '$n' refused" nonzero scripts/image-inputs.sh "$n"; done
expect "unknown ref refused" nonzero scripts/image-inputs.sh img nosuchref
expect "option-like ref refused" nonzero scripts/image-inputs.sh img --all
lst() { printf "$1" > ci/images/img/inputs.list; commit "list $2"; }
cp ci/images/img/inputs.list "$W/good.list"
lst 'path src extra\n' space;          expect "path with a space refused" nonzero fp
lst 'path /etc\n' abs;                 expect "absolute path refused" nonzero fp
lst 'path ../x\n' dotdot;              expect "'..' path refused" nonzero fp
lst 'path nothere\n' missing;          expect "required path absent refused" nonzero fp
lst 'optional nothere\n' opt;          expect "optional path absent accepted" 0 fp
lst 'bogus x\n' kind;                  expect "unknown line kind refused" nonzero fp
lst 'pin a\n' nopin;                   expect "pin without value refused" nonzero fp
lst 'pin a 1\npin a 2\n' duppin;       expect "conflicting pins refused" nonzero fp
lst '# only a comment\n' empty;        expect "empty list refused" nonzero fp
lst 'path src\r\n' crlf;               expect "CRLF list refused" nonzero fp
lst 'path src\npath src\n' dup;        d1="$(fp)"; lst 'path src\n' single; same "duplicate path merged" "$d1" "$(fp)"
lst 'pin p a  b\n' sp2;                p2="$(fp)"; lst 'pin p a b\n' sp1; diff_ "pin value kept exactly" "$p2" "$(fp)"
ln -s ../README.md src/link; lst 'path src\n' symlink; expect "symlink inside a listed path refused" nonzero fp
git rm -q src/link; cp "$W/good.list" ci/images/img/inputs.list; commit restore

echo "# changed-images.sh"
ci() { scripts/changed-images.sh "$@"; }
same "--all lists every image" '["box-eif","img"]' "$(ci --json --all)"
same "flags in any order" '["box-eif","img"]' "$(ci --all --json)"
same "against itself: nothing" '[]' "$(ci --json HEAD)"
H0="$(git rev-parse HEAD)"; echo r3 >> README.md; commit readme2
same "README-only change: nothing" '[]' "$(ci --json "$H0")"
echo a3 >> src/a; commit src2; same "shared input change: both" '["box-eif","img"]' "$(ci --json HEAD~1)"
mkdir -p ci/images/new && printf 'path src\n' > ci/images/new/inputs.list; commit new
same "new image listed" '["new"]' "$(ci --json HEAD~1)"
git mv ci/images/new ci/images/renamed; commit rename; same "renamed image listed under new name" '["renamed"]' "$(ci --json HEAD~1)"
git rm -rq ci/images/renamed; commit remove; same "removed image not listed" '[]' "$(ci --json HEAD~1)"
printf 'bogus\n' > ci/images/img/inputs.list; commit badlist; cp "$W/good.list" ci/images/img/inputs.list; commit fixlist
same "list malformed at base: listed" '["img"]' "$(ci --json HEAD~1)"
same "same result from a subdirectory" "$(ci --json "$B0")" "$(cd src && ../scripts/changed-images.sh --json "$B0")"
expect "bad base ref refused" nonzero ci --json nosuchref
expect "bad head ref refused" nonzero ci --json HEAD nosuchref
expect "--all with bad head refused" nonzero ci --all nosuchref
expect "unknown flag refused" nonzero ci --bogus HEAD
expect "missing base refused" nonzero ci --json
mkdir -p ci/images/helper && echo x > ci/images/helper/README; commit helper
expect "image dir without inputs.list refused" nonzero ci --json HEAD
git rm -rq ci/images/helper; commit nohelper

echo "# box-eif/build.sh (fake uname/docker/nitro-cli)"
FB="$W/fakebin"; mkdir -p "$FB"
printf '#!/bin/sh\n[ "$1" = -m ] && echo "${FAKE_ARCH:-aarch64}" || /bin/uname "$@"\n' > "$FB/uname"
cat > "$FB/docker" <<'EOS'
#!/bin/sh
# fake docker: consume stdin; write buildx metadata (image config digest) when --metadata-file is given
while [ $# -gt 0 ]; do [ "$1" = --metadata-file ] && printf '{"containerimage.config.digest":"sha256:%s"}' "${FAKE_IMAGE_ID:-$(printf 'd%.0s' $(seq 64))}" > "$2"; shift; done
cat >/dev/null 2>&1 || true
EOS
cat > "$FB/nitro-cli" <<'EOS'
#!/bin/sh
out=""; while [ $# -gt 0 ]; do [ "$1" = --output-file ] && out="$2"; shift; done
echo eif > "$out"
p0=$(printf 'a%.0s' $(seq 96)); p1=$(printf 'b%.0s' $(seq 96)); p2=$(printf 'c%.0s' $(seq 96))
printf '{"Measurements":{"HashAlgorithm":"Sha384 { ... }","PCR0":"%s","PCR1":"%s","PCR2":"%s"}}\n' "${FAKE_PCR0:-$p0}" "$p1" "$p2"
EOS
chmod +x "$FB"/*
BL="$W/blobs"; mkdir -p "$BL"
for f in Image Image.config cmdline init linuxkit nsm.ko; do echo "fake $f" > "$BL/$f"
  printf 'pin blob-aarch64-%s %s\n' "$f" "$(sha256sum < "$BL/$f" | cut -d' ' -f1)" >> ci/images/box-eif/inputs.list; done
d64() { printf "$1%.0s" $(seq 64); }
{ echo "pin rust-image rust:1.94-bookworm@sha256:$(d64 1)"; echo "pin runtime-image debian:bookworm-slim@sha256:$(d64 2)"
  echo "pin nix-image nixos/nix@sha256:$(d64 3)"; echo "pin rust-toolchain 1.94.1"
  echo "pin nitro-cli aws/aws-nitro-enclaves-cli@$(printf '4%.0s' $(seq 40))"; echo "pin kernel 6.6.164 sha256-x"; } >> ci/images/box-eif/inputs.list
commit blob-pins
bs() { PATH="$FB:$PATH" NITRO_CLI="$FB/nitro-cli" NITRO_CLI_BLOBS="$BL" ci/images/box-eif/build.sh "$@"; }
expect "no args refused" nonzero bs
expect "bad log refused" nonzero bs PROD "$W/o"
expect "x86 refused" nonzero env FAKE_ARCH=x86_64 PATH="$FB:$PATH" ci/images/box-eif/build.sh prod "$W/o"
out="$(bs prod "$W/o")"; case "$out" in SKIP:*) ok "box-main missing: SKIP, exit 0";; *) bad "box-main missing: got '$out'";; esac
[ ! -e "$W/o" ] && ok "SKIP creates no output dir" || bad "SKIP created output dir"
mkdir -p crates/box-main release; echo '[package]' > crates/box-main/Cargo.toml; commit box-main
hex=$(printf '0123456789abcdef%.0s' 1 2 3 4)
expect "trust root missing refused" nonzero bs prod "$W/o1"
printf 'garbage\n%s\nmore\n' "$hex" > release/trust-root.sha256; commit tr-extra
expect "trust root with extra lines refused" nonzero bs prod "$W/o2"
printf '%s\n' "$hex" | tr a-f A-F > release/trust-root.sha256; commit tr-upper
expect "uppercase trust root refused" nonzero bs prod "$W/o3"
printf '%s\n' "$hex" > release/trust-root.sha256; commit tr-ok
expect "dev log needs its own trust root" nonzero bs dev "$W/o4"
echo x > untracked; expect "dirty tree refused" nonzero bs prod "$W/o5"; rm untracked
expect "NITRO_CLI unset refused" nonzero env -u NITRO_CLI PATH="$FB:$PATH" NITRO_CLI_BLOBS="$BL" ci/images/box-eif/build.sh prod "$W/o6"
mkdir -p "$W/full" && echo x > "$W/full/f"; expect "non-empty out dir refused" nonzero bs prod "$W/full"
cp -r "$BL" "$W/blobs-bad"; echo tampered >> "$W/blobs-bad/Image"
expect "blob differing from its pin refused" nonzero env PATH="$FB:$PATH" NITRO_CLI="$FB/nitro-cli" NITRO_CLI_BLOBS="$W/blobs-bad" ci/images/box-eif/build.sh prod "$W/o7"
rm "$W/blobs-bad/Image"; out="$(env PATH="$FB:$PATH" NITRO_CLI="$FB/nitro-cli" NITRO_CLI_BLOBS="$W/blobs-bad" ci/images/box-eif/build.sh prod "$W/o8" 2>&1)" && bad "missing blob accepted" || case "$out" in *"FAIL: blob Image"*) ok "missing blob refused with a message";; *) bad "missing blob: no message: $out";; esac
# Acceptance gate: blob pins are usable only with a matching "pin blobs-accepted <url> <manifest sha256>".
out="$(bs prod "$W/o9" 2>&1)" && bad "unaccepted blob pins used" || case "$out" in *"blob pins not accepted"*) ok "unaccepted blob pins refused";; *) bad "unaccepted pins: wrong message: $out";; esac
man="$(cd "$BL" && sha256sum Image Image.config cmdline init linuxkit nsm.ko | sha256sum | cut -d' ' -f1)"
printf 'pin blobs-accepted https://example.invalid/run/1 %s\n' "$(printf '0%.0s' $(seq 64))" >> ci/images/box-eif/inputs.list; commit acc-wrong
expect "acceptance for other pins refused" nonzero bs prod "$W/o10"
sed -i '/^pin blobs-accepted /d' ci/images/box-eif/inputs.list
printf 'pin blobs-accepted https://example.invalid/run/1 %s\n' "$man" >> ci/images/box-eif/inputs.list; commit acc-ok
if command -v jq >/dev/null; then
  # FORMATS §71.18 / §71.17: release/box-config.<log>.json at HEAD; its rulebook_mode_a_kms_arns non-empty, distinct
  # KMS key ARNs (never an alias). Each bad config is committed (the build uses HEAD only) and must be refused.
  A1=arn:aws:kms:eu-central-1:111122223333:key/0b6a1f6e-1111-4222-8333-444455556666
  A2=arn:aws:kms:eu-central-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab
  # FORMATS §71.192: build.sh also runs scripts/check-release-configs.sh on the config at HEAD, so every config below
  # is AWS-only (AWS Nitro root, Amazon Root CA 1-4, vsock) unless the case is about that; the ARN cases stay ARN cases.
  mkdir -p crates/box-attest-seal/roots tests/fixtures
  cp "$SRC/scripts/check-release-configs.sh" scripts/
  cp "$SRC/crates/box-attest-seal/roots/aws-nitro-enclaves-root-g1.der" crates/box-attest-seal/roots/
  cp "$SRC/tests/fixtures/amazon-root-ca-1-4.pem" tests/fixtures/
  commit release-config-check
  NITRO_PEM="$(printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' \
    "$(base64 -w64 < crates/box-attest-seal/roots/aws-nitro-enclaves-root-g1.der)")"
  AWSOK="$(jq -cn --arg r "$NITRO_PEM" --rawfile a tests/fixtures/amazon-root-ca-1-4.pem \
    '{attestation: {root_pem: $r}, aws: {roots_pem: $a, kms_host: "kms.eu-central-1.amazonaws.com"},
      listeners: {keys_page: {kind: "vsock", port: 5000}, orders: {kind: "vsock", port: 5001}}}')"
  # An AWS-only config with the given JSON object's fields on top; anything that is not a JSON object stays as is.
  awsok() { jq -ce --argjson base "$AWSOK" 'select(type == "object") | $base * .' <<<"$1" 2>/dev/null || printf '%s' "$1"; }
  cfgbad() { printf '%s\n' "$(awsok "$2")" > release/box-config.prod.json; commit "cfg-$1"
    out="$(bs prod "$W/c-$1" 2>&1)" && bad "box config $1 accepted" || case "$out" in
      *"box-config.prod.json"*) ok "box config $1 refused";; *) bad "box config $1: wrong message: $out";; esac; }
  out="$(bs prod "$W/c-missing" 2>&1)" && bad "missing box config accepted" || case "$out" in
    *"box-config.prod.json missing"*) ok "missing box config refused";; *) bad "missing box config: $out";; esac
  cfgbad not-json 'not json'
  cfgbad no-field '{"served_keys_host":"keys.example"}'
  cfgbad empty-list '{"rulebook_mode_a_kms_arns":[]}'
  cfgbad duplicate "{\"rulebook_mode_a_kms_arns\":[\"$A1\",\"$A1\"]}"
  cfgbad alias '{"rulebook_mode_a_kms_arns":["arn:aws:kms:eu-central-1:111122223333:alias/rulebooks"]}'
  cfgbad other-partition "{\"rulebook_mode_a_kms_arns\":[\"${A1/arn:aws:/arn:aws-cn:}\"]}"
  cfgbad uppercase-id "{\"rulebook_mode_a_kms_arns\":[\"${A1/0b6a1f6e/0B6A1F6E}\"]}"
  cfgbad short-account "{\"rulebook_mode_a_kms_arns\":[\"${A1/111122223333/1111}\"]}"
  cfgbad not-a-string '{"rulebook_mode_a_kms_arns":[42]}'
  cfgbad gate-roots "$(jq -cn --arg r "$NITRO_PEM" --arg a "$A1" '{aws: {roots_pem: $r}, rulebook_mode_a_kms_arns: [$a]}')"
  cfgbad tcp-listener "{\"listeners\":{\"orders\":{\"kind\":\"tcp\",\"addr\":\"0.0.0.0:1\"}},\"rulebook_mode_a_kms_arns\":[\"$A1\"]}"
  printf '%s\n' "$(awsok "{\"served_keys_host\":\"keys.example\",\"rulebook_mode_a_kms_arns\":[\"$A1\",\"$A2\"]}")" > release/box-config.prod.json
  commit cfg-ok
  expect "happy path builds" 0 bs prod "$W/ok"
  same "manifest box_config_sha256 is the committed file's sha256" "$(sha256sum < release/box-config.prod.json | cut -d' ' -f1)" "$(jq -r .box_config_sha256 "$W/ok/build-prod.json")"
  same "manifest ARNs are the config's, in order" "[\"$A1\",\"$A2\"]" "$(jq -c .rulebook_mode_a_kms_arns "$W/ok/build-prod.json")"
  for f in box-prod.eif measurements-prod.json inputs-prod.txt build-prod.json; do
    [ -s "$W/ok/$f" ] && ok "writes $f" || bad "missing $f"; done
  # The release reader accepts PCRs only with exactly one image of this name; the two must never drift apart.
  reader="$(sed -n 's/^pub const BOX_IMAGE_NAME: &str = "\([a-z-]*\)";$/\1/p' "$SRC/crates/pb-releaselog/src/lib.rs")"
  same "the release reader's box image name is found" box "$reader"
  same "manifest names the image as the release reader does" "$reader" "$(jq -r .image "$W/ok/build-prod.json")"
  same "build json records the log" prod "$(jq -r .log "$W/ok/build-prod.json")"
  same "build json records the trust-root hash" "$(sha256sum < release/trust-root.sha256 | cut -d' ' -f1)" "$(jq -r .trust_root_sha256 "$W/ok/build-prod.json")"
  # releaselog::BuildManifest shape (FORMATS §46)
  same "manifest keys are BuildManifest's" "box_config_sha256,commit,docker_image_id,image,input_fingerprint,log,pcrs,rulebook_mode_a_kms_arns,tools,trust_root_sha256,v" \
    "$(jq -r 'keys | join(",")' "$W/ok/build-prod.json")"
  same "pcrs nested with pcr0-2" "pcr0,pcr1,pcr2" "$(jq -r '.pcrs | keys | join(",")' "$W/ok/build-prod.json")"
  same "docker_image_id is the buildx config digest" "sha256:$(d64 d)" "$(jq -r .docker_image_id "$W/ok/build-prod.json")"
  same "tools sorted by name" "nitro-blobs-aarch64,nitro-cli,nix-image,runtime-image,rust-image" "$(jq -r '[.tools[].name] | join(",")' "$W/ok/build-prod.json")"
  same "rust-image tool carries the pinned digest" "1.94.1 $(d64 1)" "$(jq -r '.tools[] | select(.name=="rust-image") | "\(.version) \(.sha256)"' "$W/ok/build-prod.json")"
  same "blobs tool carries the accepted manifest hash" "$man" "$(jq -r '.tools[] | select(.name=="nitro-blobs-aarch64") | .sha256' "$W/ok/build-prod.json")"
  same "input_fingerprint equals inputs manifest" "$(tail -1 "$W/ok/inputs-prod.txt" | cut -d' ' -f2)" "$(jq -r .input_fingerprint "$W/ok/build-prod.json")"
  # The committed fixture ci/testdata/box-eif-build-prod.json (parsed as releaselog::BuildManifest through
  # pb_formats::canonical::from_slice_checked by spec-tests' tests/spec/tests/ci.rs; FORMATS §46.3) must keep the
  # shape build.sh writes: every field path, fixed strings verbatim, hashes and digests by their form (the commit
  # and hashes of this throwaway repo differ per run). Regenerate: UPDATE_FIXTURE=1 scripts/test-image-inputs.sh
  fixture="$SRC/ci/testdata/box-eif-build-prod.json"
  # Numbers, booleans and null verbatim (a "v" bump is a format change); empty arrays/objects keep their path.
  shape() { jq -c '[paths(type != "array" and type != "object" or length == 0) as $p
    | [($p | map(tostring) | join(".")), (getpath($p)
    | if type == "array" or type == "object" then type elif type != "string" then "json:" + tojson
      elif test("^[0-9a-f]{40}$") then "hex40" elif test("^[0-9a-f]{64}$") then "hex64"
      elif test("^[0-9a-f]{96}$") then "hex96" elif test("^sha256:[0-9a-f]{64}$") then "oci-digest"
      else "=" + . end)]]' "$1"; }
  if [ "${UPDATE_FIXTURE:-0}" = 1 ]; then
    mkdir -p "$(dirname "$fixture")"; jq . "$W/ok/build-prod.json" > "$fixture"; echo "fixture written: $fixture"
  fi
  [ -f "$fixture" ] && same "ci/testdata/box-eif-build-prod.json has build.sh's current shape (UPDATE_FIXTURE=1 to regenerate)" \
    "$(shape "$W/ok/build-prod.json")" "$(shape "$fixture")" || bad "fixture $fixture missing"
  # The comparison itself must catch a dropped field, a renamed one and a value in the wrong form: f5 a format
  # version bump, f6 a 64-hex hash shortened to 40 hex, f7 an added empty object, f8 an emptied array.
  jq 'del(.tools)' "$fixture" > "$W/f1.json"; jq '.pcrs.pcr3 = .pcrs.pcr2' "$fixture" > "$W/f2.json"
  jq '.docker_image_id = "sha256:XYZ"' "$fixture" > "$W/f3.json"; jq '.log = "staging"' "$fixture" > "$W/f4.json"
  jq '.v = 2' "$fixture" > "$W/f5.json"; jq '.trust_root_sha256 |= .[0:40]' "$fixture" > "$W/f6.json"
  jq '.extra = {}' "$fixture" > "$W/f7.json"; jq '.tools = []' "$fixture" > "$W/f8.json"
  for f in f1 f2 f3 f4 f5 f6 f7 f8; do
    [ "$(shape "$W/ok/build-prod.json")" != "$(shape "$W/$f.json")" ] && ok "shape check catches $f" || bad "shape check misses $f"
  done
  expect "bad image config digest refused" nonzero env FAKE_IMAGE_ID=xyz PATH="$FB:$PATH" NITRO_CLI="$FB/nitro-cli" NITRO_CLI_BLOBS="$BL" ci/images/box-eif/build.sh prod "$W/bad2"
  expect "malformed PCR refused" nonzero env FAKE_PCR0=xyz PATH="$FB:$PATH" NITRO_CLI="$FB/nitro-cli" NITRO_CLI_BLOBS="$BL" ci/images/box-eif/build.sh prod "$W/bad1"
  z=$(printf '0%.0s' $(seq 96))
  expect "all-zero PCR0 alone is not all-zero overall" 0 env FAKE_PCR0="$z" PATH="$FB:$PATH" NITRO_CLI="$FB/nitro-cli" NITRO_CLI_BLOBS="$BL" ci/images/box-eif/build.sh prod "$W/z1"
else
  bad "jq is required (the build.sh happy path and the BuildManifest fixture check need it)"
fi


echo "# box-eif Dockerfile installs box-main's own binary (no real build runs here)"
binname="$(awk '/^\[\[bin\]\]/ {b = 1; next} /^\[/ {b = 0} b && $1 == "name" {gsub(/[" ]/, "", $3); print $3; exit}' "$SRC/crates/box-main/Cargo.toml")"
[ -n "$binname" ] || binname="$(awk '/^\[package\]/ {p = 1; next} /^\[/ {p = 0} p && $1 == "name" {gsub(/[" ]/, "", $3); print $3; exit}' "$SRC/crates/box-main/Cargo.toml")"
installed="$(grep -oE 'target/release/[A-Za-z0-9_-]+' "$SRC/ci/images/box-eif/Dockerfile" | head -1)"
same "Dockerfile installs target/release/<box-main's [[bin]] name>" "target/release/$binname" "$installed"
grep -qE "^CMD \[\"/usr/local/bin/$binname\"\]" "$SRC/ci/images/box-eif/Dockerfile" && ok "Dockerfile runs /usr/local/bin/$binname" || bad "Dockerfile CMD is not /usr/local/bin/$binname"
echo "image-inputs tests: $pass passed, $failed failed, $skipped skipped"
[ "$failed" = 0 ]
