#!/usr/bin/env bash
# Negative tests for scripts/check-eif-so-manifest.sh and scripts/list-so.sh (FORMATS §71.192):
# a fake EIF rootfs with a manifest generated from it passes; one injected .so, one changed byte, a removed
# .so, a retargeted symlink, /etc/ld.so.preload, LD_PRELOAD in an env file or in the Dockerfile, and the placeholder
# manifest each fail. Plain bash + coreutils.  Usage: scripts/test-check-eif-so-manifest.sh
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"; CHECK="$S/check-eif-so-manifest.sh"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
pass=0; failed=0

# A fresh fake rootfs (arch $2, default arm64) + its manifest + a clean Dockerfile in $W/<name>.
mk() {
  local d="$W/$1" a="${2:-arm64}" t=aarch64-linux-gnu ld=ld-linux-aarch64.so.1
  [ "$a" = amd64 ] && t=x86_64-linux-gnu ld=ld-linux-x86-64.so.2
  mkdir -p "$d/root/lib/$t" "$d/root/usr/local/bin" "$d/root/etc/profile.d" "$d/root/proc"
  printf 'libc' > "$d/root/lib/$t/libc.so.6"
  printf 'libm' > "$d/root/lib/$t/libm.so.6"
  printf 'ld' > "$d/root/lib/$t/$ld"
  ln -s libgcc_s.so.1 "$d/root/lib/$t/libgcc_s.so"; printf 'gcc' > "$d/root/lib/$t/libgcc_s.so.1"
  printf 'proc' > "$d/root/proc/fake.so"   # /proc is skipped
  printf 'ELF' > "$d/root/usr/local/bin/caphub-box"
  printf 'PATH=/usr/bin\n' > "$d/root/etc/environment"
  { echo "# generated for the test"; echo "# arch: $a"; "$S/list-so.sh" "$d/root"; } > "$d/manifest"
  printf 'FROM x\n# no preload hook here: LD_PRELOAD is never set\nCMD ["/usr/local/bin/caphub-box"]\n' > "$d/Dockerfile"
}
# t <name> <want: pass|fail> <setup command run in $W/<name>>
t() {
  local n="$1" want="$2" setup="$3" rc=0 got=pass
  mk "$n"; (cd "$W/$n" && eval "$setup")
  "$CHECK" "$W/$n/root" "$W/$n/manifest" "$W/$n/Dockerfile" >"$W/$n.log" 2>&1 || rc=$?
  if [ "$rc" != 0 ]; then if [ "$rc" = 1 ] && grep -q '^FAIL: ' "$W/$n.log"; then got=fail; else got="error(rc=$rc)"; fi; fi
  if [ "$got" = "$want" ]; then pass=$((pass+1)); echo "ok   $n ($want)"
  else failed=$((failed+1)); echo "FAIL $n: expected $want, got $got"; sed 's/^/     | /' "$W/$n.log"; fi
}

t clean                pass ':'
t inject-one-so        fail 'printf x > root/usr/local/lib.so'
t inject-versioned-so  fail 'printf x > root/lib/aarch64-linux-gnu/libdev_shim.so.0'
t change-one-byte      fail 'printf libC > root/lib/aarch64-linux-gnu/libc.so.6'
t remove-one-so        fail 'rm root/lib/aarch64-linux-gnu/libm.so.6'
t retarget-symlink     fail 'ln -sfn /tmp/evil.so root/lib/aarch64-linux-gnu/libgcc_s.so'
t file-becomes-symlink fail 'rm root/lib/aarch64-linux-gnu/libm.so.6; ln -s libc.so.6 root/lib/aarch64-linux-gnu/libm.so.6'
t ld-so-preload        fail ': > root/etc/ld.so.preload'
t ld-so-preload-link   fail 'ln -s /nonexistent root/etc/ld.so.preload'
t env-ld-preload       fail 'echo LD_PRELOAD=/x.so >> root/etc/environment'
t profile-ld-preload   fail 'echo "export LD_PRELOAD=/x.so" > root/etc/profile.d/x.sh'
t dockerfile-env       fail 'echo "ENV LD_PRELOAD=/x.so" >> Dockerfile'
t dockerfile-cmd       fail 'echo "CMD [\"env\", \"LD_PRELOAD=/x.so\", \"/usr/local/bin/caphub-box\"]" >> Dockerfile'
t placeholder-manifest fail 'printf "# placeholder: generate in the build slot\n\n" > manifest'
t malformed-manifest   fail 'echo "/lib/x.so nothex" >> manifest'
t non-so-file-is-ok    pass 'printf x > root/usr/local/bin/sonic; printf x > root/etc/also.sol'
t proc-is-skipped      pass 'printf y > root/proc/other.so'

# Per-arch manifests (dev.13: the EIF is built for linux/amd64 and linux/arm64 from one Dockerfile).
# r <name> <want> <SO_ARCH or -> <rootfs dir> <manifest>
r() {
  local n="$1" want="$2" arch="$3" rc=0
  if [ "$arch" = - ]; then "$CHECK" "$4" "$5" >"$W/$n.log" 2>&1 || rc=$?
  else SO_ARCH="$arch" "$CHECK" "$4" "$5" >"$W/$n.log" 2>&1 || rc=$?; fi
  if { [ "$want" = pass ] && [ "$rc" = 0 ]; } || { [ "$want" = fail ] && [ "$rc" = 1 ] && grep -q '^FAIL: ' "$W/$n.log"; }
  then pass=$((pass+1)); echo "ok   $n ($want)"
  else failed=$((failed+1)); echo "FAIL $n: expected $want, rc=$rc"; sed 's/^/     | /' "$W/$n.log"; fi
}
mk x86 amd64; mk arm arm64
r amd64-rootfs-amd64-manifest   pass amd64 "$W/x86/root" "$W/x86/manifest"
r arm64-rootfs-arm64-manifest   pass arm64 "$W/arm/root" "$W/arm/manifest"
r amd64-rootfs-arm64-manifest   fail -     "$W/x86/root" "$W/arm/manifest"
r arm64-rootfs-amd64-manifest   fail -     "$W/arm/root" "$W/x86/manifest"
r so-arch-amd64-arm64-manifest  fail amd64 "$W/x86/root" "$W/arm/manifest"
r so-arch-bad-value             fail i386  "$W/x86/root" "$W/x86/manifest"
sed '/^# arch: /d' "$W/x86/manifest" > "$W/x86/noarch"
r so-arch-manifest-without-arch fail amd64 "$W/x86/root" "$W/x86/noarch"
{ cat "$W/x86/manifest"; echo "# arch: arm64"; } > "$W/x86/twoarch"
r so-arch-manifest-two-arches   fail amd64 "$W/x86/root" "$W/x86/twoarch"
for a in amd64 arm64; do
  # The committed manifests (placeholder now, generated later) never match a fake rootfs.
  r "committed-$a-manifest-vs-fake-rootfs" fail "$a" "$W/arm/root" "$S/../ci/images/box-eif/base-so.$a.manifest"
done

# Usage and fail-closed cases.
rc=0; "$CHECK" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 2 ]; then pass=$((pass+1)); echo "ok   no-argument (usage)"; else failed=$((failed+1)); echo "FAIL no-argument: rc=$rc"; fi
mk m; rc=0; "$CHECK" "$W/m/root" "$W/m/none" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then pass=$((pass+1)); echo "ok   missing-manifest (fail)"; else failed=$((failed+1)); echo "FAIL missing-manifest: rc=$rc"; fi
rc=0; "$CHECK" "$W/nope" "$W/m/manifest" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then pass=$((pass+1)); echo "ok   missing-rootfs (fail)"; else failed=$((failed+1)); echo "FAIL missing-rootfs: rc=$rc"; fi
rc=0; "$CHECK" "$W/m/root" "$W/m/manifest" "$W/m/nodockerfile" >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then pass=$((pass+1)); echo "ok   missing-extra-file (fail)"; else failed=$((failed+1)); echo "FAIL missing-extra-file: rc=$rc"; fi

echo "EIF shared-object manifest tests: $pass passed, $failed failed"
[ "$failed" = 0 ]
