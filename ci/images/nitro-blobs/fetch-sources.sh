#!/bin/sh
# Runs INSIDE the pinned nix container, for build.sh --from-source only, before the no-substitute build.
#
# Definition of "from source": no BUILT output comes from any binary
# cache; every non-fixed-output derivation is built locally with --option substitute false. Fixed-output
# derivations (FODs: sources and the bootstrap seeds, each with an outputHash in the pinned nixpkgs) may be
# fetched from any host, cache.nixos.org included, because each is checked against its pinned hash.
#
# Step 1 (this script): substitute ONLY the FODs of the closure of /recipe/blobs.nix, with max-jobs 0 so
#   nothing can be built here. FODs the cache lacks are left for step 2, which downloads them upstream.
# Proofs: every store path this step added must be the output of an FOD (else FAIL),
#   and every substituted FOD is re-hashed here against its pinned outputHash.
# Writes /out/prefetched.txt (one "<drv> <output> <sri hash>" per substituted FOD) and /out/from-source.txt
# (nixpkgs pin, FOD count and substitution split).
set -eu
nixc() { nix --extra-experimental-features nix-command "$@"; }
# The pinned hash of FOD $1 in SRI form (outputHash may be written as SRI, base16 or base32).
pinned_sri() {
  _h="$(nix-store -q --binding outputHash "$1")"
  case "$_h" in
    *-*) printf '%s\n' "$_h" ;;
    *) _algo="$(nix-store -q --binding outputHashAlgo "$1" 2>/dev/null || true)"
       nixc hash convert --hash-algo "${_algo#r:}" --to sri "$_h" ;;
  esac
}
# Evaluation must not substitute or build either (security review): no import-from-derivation, no
# substitutes. The only eval-time downloads are the two sha256-pinned fetchTarball calls.
ev() { nix-instantiate --option allow-import-from-derivation false --option substitute false "$@"; }
drv="$(ev /recipe/blobs.nix)"
pin="$(ev --eval --raw -A nixpkgsPin /recipe/blobs.nix)"
: > /tmp/fods
for d in $(nix-store -qR "$drv" | grep '\.drv$'); do
  h="$(nix-store -q --binding outputHash "$d" 2>/dev/null)" || continue
  [ -n "$h" ] && echo "$d" >> /tmp/fods
done
n="$(wc -l < /tmp/fods)"
[ "$n" -gt 0 ] || { echo "FAIL: no fixed-output derivations found in the closure" >&2; exit 1; }
: > /tmp/fod-outs
while read -r d; do nix-store -q --outputs "$d" >> /tmp/fod-outs; done < /tmp/fods
sort -u -o /tmp/fod-outs /tmp/fod-outs
o="$(wc -l < /tmp/fod-outs)"
nixc path-info --all | sort -u > /tmp/before
# Realise the FOD OUTPUT PATHS, not the .drv files: for a .drv the cache lacks, Nix would first substitute
# its build inputs (curl, stdenv, ...), which are not fixed-output (seen in testing; the check below caught
# it). An output path can only be substituted. max-jobs 0 as a second guard. --keep-going: outputs missing
# from the cache fail here and are fetched from upstream by step 2; that is expected and counted below.
# shellcheck disable=SC2046
nix-store --realise --option max-jobs 0 --keep-going $(cat /tmp/fod-outs) > /dev/null 2> /tmp/realise.err || true
nixc path-info --all | sort -u > /tmp/after
comm -13 /tmp/before /tmp/after > /tmp/added
bad="$(comm -23 /tmp/added /tmp/fod-outs)"
[ -z "$bad" ] || { echo "FAIL: the pre-fetch added store paths that are not fixed-output outputs:" >&2; echo "$bad" >&2; exit 1; }
: > /out/prefetched.txt; : > /tmp/seen
s=0
while read -r d; do
  p="$(nix-store -q --outputs "$d")"
  [ "$(printf '%s\n' "$p" | wc -l)" = 1 ] || { echo "FAIL: FOD $d has more than one output" >&2; exit 1; }
  grep -qxF "$p" /tmp/added || continue
  # Several FOD derivations can share one output path (same name and hash): check and count it once.
  grep -qxF "$p" /tmp/seen && continue
  echo "$p" >> /tmp/seen
  want="$(pinned_sri "$d")"
  hmode="$(nix-store -q --binding outputHashMode "$d" 2>/dev/null || true)"
  a="${want%%-*}"
  case "${hmode:-flat}" in
    flat) got="$(nixc hash file --type "$a" --sri "$p")" ;;
    recursive|nar) got="$(nixc hash path --type "$a" --sri "$p")" ;;
    *) echo "FAIL: FOD $d: unsupported outputHashMode $hmode" >&2; exit 1 ;;
  esac
  [ "$got" = "$want" ] || { echo "FAIL: substituted $p hashes to $got, pinned $want" >&2; exit 1; }
  echo "$d $p $got" >> /out/prefetched.txt; s=$((s+1))
done < /tmp/fods
[ "$s" = "$(wc -l < /tmp/added)" ] || { echo "FAIL: $(wc -l < /tmp/added) paths added, $s accounted for" >&2; exit 1; }
# Name every FOD NOT substituted here: nix-build fetches it from its upstream URL and checks it
# against the pinned hash itself. One line per distinct output: "<drv> <output> <pinned hash> <url(s)>".
: > /tmp/upstream; : > /tmp/seen-up; u=0
while read -r d; do
  p="$(nix-store -q --outputs "$d")"
  grep -qxF "$p" /tmp/seen || grep -qxF "$p" /tmp/seen-up && continue
  echo "$p" >> /tmp/seen-up
  grep -qxF "$p" /tmp/before && { echo "FAIL: FOD output $p was already in the store before the pre-fetch" >&2; exit 1; }
  url="$(nix-store -q --binding urls "$d" 2>/dev/null || nix-store -q --binding url "$d" 2>/dev/null || true)"
  [ -n "$url" ] || url="(no url binding; builder $(nix-store -q --binding builder "$d" 2>/dev/null || echo unknown))"
  echo "$d $p $(pinned_sri "$d") $(printf '%s' "$url" | tr -s ' \n' ' ')" >> /tmp/upstream
  u=$((u+1))
done < /tmp/fods
[ "$((s + u))" = "$o" ] || { echo "FAIL: $o distinct FOD outputs, $s substituted + $u upstream" >&2; exit 1; }
# Why the cache lacked them (e.g. the cache itself unreachable, which would put every FOD upstream). Each line
# is indented so server-supplied text can never start a "::" workflow command in the CI log.
if [ "$u" -gt 0 ]; then echo "pre-fetch: $u FOD output(s) not substituted; nix-store --realise errors (or its last lines):" >&2; { grep -i -m 5 error /tmp/realise.err || tail -n 5 /tmp/realise.err || true; } | while read -r l; do echo "  | $l" >&2; done; fi
{
  echo "nixpkgs pin (sdk-bootstrap nixpkgs.nix): $(printf '%s' "$pin" | tr -s ' \n' ' ')"
  echo "fixed-output derivations in the closure: $n (distinct output paths: $o)"
  echo "  substituted from the binary cache and re-hashed against their pins: $s (listed in prefetched.txt)"
  echo "  fetched from their upstream URLs by nix-build, hash-checked by Nix: $u"
  while read -r l; do echo "    $l"; done < /tmp/upstream
  echo "every other derivation: built locally with --option substitute false"
} > /out/from-source.txt
cat /out/from-source.txt
