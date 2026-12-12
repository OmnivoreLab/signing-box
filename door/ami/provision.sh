#!/usr/bin/env bash
# Provision a door AMI (FORMATS §71.24). Runs as root on a fresh Amazon Linux 2023 arm64 builder
# instance; aws-infra then stops it and runs build-ami.sh. The door changes only by redeploying from a new AMI.
#
# Usage: provision.sh <artifact dir> <ami dir>
#   <artifact dir>: the ci-repro door artifact: caphub-door, caphub-door.service, caphub-door-nftables.service,
#                   caphub-door-nftables, SHA256SUMS (sha256sum format), COMMIT (40 hex)
#   <ami dir>:      this directory (amazon-roots.pem)
# Env: NITRO_CLI_VERSION (required, exact aws-nitro-enclaves-cli rpm version, e.g. 1.4.2-0.amzn2023)
#      ENCLAVE_CPUS / ENCLAVE_MEMORY_MIB (defaults 1 / 2048; the door's DOOR_ENCLAVE_* defaults match)
#      ARTIFACT_SUMS_SHA256 (required): sha256 of the artifact's SHA256SUMS, pinned by aws-infra from the CI run.
#        SHA256SUMS ships beside the files it lists, so only this pinned digest makes it a trust anchor.
#      PROVISION_TEST=1 (x86 test container only: skips the arch check and the nitro package; refused on arm64)
#
# Resulting layout (checked by aws-infra's user data):
#   /usr/local/bin/{caphub-door,caphub-door-nftables}        root:root 0755
#   /usr/local/bin/{nitro-cli,vsock-proxy}                   root-owned links into the package
#   /etc/systemd/system/caphub-door{,-nftables}.service      root:root 0644
#   /usr/local/share/caphub-door/amazon-roots.pem            root:root 0644
#   /usr/local/share/caphub-door/manifest.json               commit + sha256 of every installed file
#   /etc/caphub-door                                         root:root 0755 (user data writes door.env)
#   user caphub-door (system, no login, no home), in group ne
#   no sshd, no SSM agent, no EC2 Instance Connect
set -euo pipefail
umask 022

ART="${1:?artifact dir}"
AMI="${2:?ami dir}"
TEST="${PROVISION_TEST:-0}"
ROOTS_SHA256=36dba8e4b8041cd14b9d60158893963301bcbb92e1c456847784de2acb5bd550
CPUS="${ENCLAVE_CPUS:-1}"
MEM="${ENCLAVE_MEMORY_MIB:-2048}"

# Results also go to the serial console: the builder has no shell path, and the end of this script wipes
# cloud-init's logs, so `ec2 get-console-output` is the one place a result always survives.
say() { echo "$*" >&2; echo "$*" >/dev/console 2>/dev/null || true; }
die() { say "CAPHUB_PROVISION_FAILED provision: $*"; exit 1; }
# shellcheck disable=SC2154 # rc is assigned inside the trap string
trap 'rc=$?; [ $rc = 0 ] || say "CAPHUB_PROVISION_FAILED provision: exit $rc (set -e)"' EXIT
[ "$(id -u)" = 0 ] || die "must run as root"
[[ "$CPUS" =~ ^[1-9][0-9]*$ && "$MEM" =~ ^[1-9][0-9]*$ ]] || die "bad ENCLAVE_CPUS/ENCLAVE_MEMORY_MIB"
if [ "$TEST" = 1 ]; then
  # Never on a real builder: an AMI without nitro-cli would only fail later, at the door.
  { [ "$(uname -m)" != aarch64 ] && [ ! -e /dev/nitro_enclaves ]; } || die "PROVISION_TEST is for the x86 test container only"
  NITRO_CLI_VERSION="test"
else
  [ "$(uname -m)" = aarch64 ] || die "door AMIs are arm64 (c7g)"
fi
[ -n "${NITRO_CLI_VERSION:-}" ] || die "NITRO_CLI_VERSION is required (pinned)"
[[ "$NITRO_CLI_VERSION" =~ ^[0-9A-Za-z._-]+$ ]] || die "bad NITRO_CLI_VERSION"
[[ "${ARTIFACT_SUMS_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || die "ARTIFACT_SUMS_SHA256 (pinned, 64 hex) is required"
{ grep -q '^ID="amzn"' /etc/os-release && grep -q '^VERSION_ID="2023"' /etc/os-release; } || die "Amazon Linux 2023 only"

# 1. The CI artifact, checked against its own checksums before anything is installed.
FILES=(caphub-door caphub-door.service caphub-door-nftables.service caphub-door-nftables)
for f in "${FILES[@]}" SHA256SUMS COMMIT; do [ -f "$ART/$f" ] && [ ! -L "$ART/$f" ] || die "missing $ART/$f"; done
[ "$(sha256sum "$ART/SHA256SUMS" | cut -c1-64)" = "$ARTIFACT_SUMS_SHA256" ] || die "SHA256SUMS is not the pinned artifact"
for f in "${FILES[@]}" COMMIT; do grep -Eq "^[0-9a-f]{64}  $f\$" "$ART/SHA256SUMS" || die "SHA256SUMS lacks $f"; done
(cd "$ART" && sha256sum --strict -c SHA256SUMS >/dev/null) || die "artifact checksum mismatch"
COMMIT="$(cat "$ART/COMMIT")"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "COMMIT is not 40 hex"
[ "$(sha256sum "$AMI/amazon-roots.pem" | cut -c1-64)" = "$ROOTS_SHA256" ] || die "amazon-roots.pem is not the pinned Amazon Root CA 1-4 bundle"

# 2. Packages: Nitro Enclaves CLI at the pinned version; no remote access of any kind.
if [ "$TEST" != 1 ]; then
  dnf install -y "aws-nitro-enclaves-cli-${NITRO_CLI_VERSION}" nftables
  command -v nft >/dev/null || die "nft missing (caphub-door-nftables needs it)"
fi
for p in openssh-server amazon-ssm-agent ec2-instance-connect ec2-instance-connect-selinux; do
  if rpm -q "$p" >/dev/null 2>&1; then dnf remove -y "$p"; fi
done
rm -rf /etc/ssh/ssh_host_* /root/.ssh /home/*/.ssh
# No console login either: every serial and virtual-terminal getty is masked (the templates), root is locked, and cloud-init creates no default
# user (ec2-user would otherwise get passwordless sudo). Keep the EC2 serial console disabled for the account too.
systemctl mask serial-getty@.service getty@.service >/dev/null 2>&1 || [ "$TEST" = 1 ] || die "cannot mask gettys"
usermod -L root
if id ec2-user >/dev/null 2>&1; then userdel -r ec2-user 2>/dev/null || userdel ec2-user; fi
install -d -o root -g root -m 0755 /etc/cloud/cloud.cfg.d
printf '%s\n' '# caphub door: no default user, no SSH, no passwords (FORMATS 71.24).' 'users: []' 'disable_root: true' \
  'ssh_pwauth: false' > /etc/cloud/cloud.cfg.d/99-caphub-door.cfg
chmod 0644 /etc/cloud/cloud.cfg.d/99-caphub-door.cfg
getent group ne >/dev/null || { [ "$TEST" = 1 ] && groupadd --system ne; } || die "group ne missing (nitro package)"

# 3. The door user: system, no login shell, no home, in group ne (nitro-cli needs only that).
id caphub-door >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent \
  --shell /sbin/nologin --user-group caphub-door
usermod -aG ne caphub-door

# 4. Files, root-owned and not writable by anyone else.
install -o root -g root -m 0755 "$ART/caphub-door" "$ART/caphub-door-nftables" /usr/local/bin/
install -d -o root -g root -m 0755 /etc/systemd/system
install -o root -g root -m 0644 "$ART/caphub-door.service" "$ART/caphub-door-nftables.service" /etc/systemd/system/
install -d -o root -g root -m 0755 /usr/local/share/caphub-door /etc/caphub-door
# nitro-cli's runtime and log dirs, recreated at every boot (/run is tmpfs); the door unit makes them writable.
install -d -o root -g root -m 0755 /etc/tmpfiles.d
printf '%s\n' '# caphub door: nitro-cli sockets and logs, group ne (door/ami/provision.sh)' \
  'd /run/nitro_enclaves 0775 root ne -' 'd /var/log/nitro_enclaves 0775 root ne -' \
  > /etc/tmpfiles.d/caphub-door.conf
chmod 0644 /etc/tmpfiles.d/caphub-door.conf
install -o root -g root -m 0644 "$AMI/amazon-roots.pem" /usr/local/share/caphub-door/amazon-roots.pem
if [ "$TEST" != 1 ]; then
  for b in nitro-cli vsock-proxy; do
    src="/usr/bin/$b"
    { [ -x "$src" ] && [ ! -L "$src" ]; } || die "$b not installed by the package at $src"
    ln -sfn "$src" "/usr/local/bin/$b"
  done
  # The enclave's CPUs and memory are reserved at boot by the allocator; the door asks for the same.
  printf -- '---\nmemory_mib: %s\ncpu_count: %s\n' "$MEM" "$CPUS" > /etc/nitro_enclaves/allocator.yaml
  chmod 0644 /etc/nitro_enclaves/allocator.yaml
fi

# 5. Manifest of what this AMI holds (aws-infra copies the sha256s into the AMI tags).
sum() { sha256sum "$1" | cut -c1-64; }
{
  printf '{"artifact_sums_sha256":"%s",' "$ARTIFACT_SUMS_SHA256"
  printf '"commit":"%s","nitro_cli_version":"%s","enclave_cpus":%s,"enclave_memory_mib":%s,"files":{' \
    "$COMMIT" "${NITRO_CLI_VERSION:-test}" "$CPUS" "$MEM"
  sep=""
  for p in /usr/local/bin/caphub-door /usr/local/bin/caphub-door-nftables \
           /etc/systemd/system/caphub-door.service /etc/systemd/system/caphub-door-nftables.service \
           /usr/local/share/caphub-door/amazon-roots.pem; do
    printf '%s"%s":"%s"' "$sep" "$p" "$(sum "$p")"; sep=","
  done
  printf '}}\n'
} > /usr/local/share/caphub-door/manifest.json
chmod 0644 /usr/local/share/caphub-door/manifest.json

# 6. Leave nothing machine-specific behind (cloud-init re-runs on the door with its own user data).
dnf clean all >/dev/null 2>&1 || true
rm -rf /var/lib/cloud/instances/* /var/lib/cloud/instance /root/.bash_history /tmp/* /var/tmp/*
# Every door gets its own machine id, random seed and journal.
: > /etc/machine-id
rm -rf /var/lib/systemd/random-seed /var/log/journal/*
command -v cloud-init >/dev/null 2>&1 && cloud-init clean --logs >/dev/null 2>&1 || true
say "CAPHUB_NITRO_CLI_VERSION=$NITRO_CLI_VERSION"
say "CAPHUB_PROVISION_OK provision: ok ($COMMIT)"
