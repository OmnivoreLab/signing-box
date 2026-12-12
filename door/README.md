# caphub-door — the door server

The AWS server the box runs on (SPEC "The door", FORMATS §71.24). It holds no keys, takes no commands, and has no
shell path (no sshd, no SSM agent). Everything it does follows the release log.

- **Inbound relay:** TCP 443 → the keys page's vsock port, TCP 8443 → the order API's vsock port (mTLS ends in the
  box). Per-IP limits in the relay plus `caphub-door nftables` rules (a cost guard, not a security boundary).
- **Outbound:** AWS `vsock-proxy`, one process per route, with an allow-list holding exactly the box's outbound
  routes. Both maps come from the released `BoxConfig`.
- **Installer:** every 60 s it reads the release log (box-freshness → pb-releaselog) and runs the newest activation
  visible before the last 00:00 UTC that has no off switch. Before it starts a version, it checks:
  1. `eif/<pcr0>.build.json` (BuildManifest): PCR0–2 equal the activation's, and the trust root is the door's own;
  2. `eif/<pcr0>.box-config.json`: SHA-256 equals the `box_config_sha256` the activated release SIGNS (FORMATS §71.205; the unsigned manifest must agree);
  3. `eif/<pcr0>.eif`: `nitro-cli describe-eif` PCR0–2 equal the activation's.

  `eif/` is readable only by the door role (§71.30): those reads are SigV4-signed with the instance role's IMDSv2
  credentials. The release log stays an anonymous public read.

  It stops the old box before starting the new one. A box counts as healthy when it is RUNNING (not debug mode) and
  its attestation endpoint answers within 120 s. Otherwise the previous version comes back, and the failed version
  is skipped until the next midnight. An off switch for the running version takes effect at once. Alarms go to the
  journal (`ALARM caphub-door: …`).

## Settings (set by caphub-aws-infra)

| Variable | Meaning |
| --- | --- |
| `CAPHUB_DOOR_TRUST_ROOT` (build time) | release-log trust root, baked in |
| `DOOR_EXPECT_TRUST_ROOT` | the same hash from user-data; a mismatch means the door won't start |
| `DOOR_OPS_HOST`, `DOOR_OPS_ACCOUNT` | ops bucket host (virtual-hosted) and its 12-digit owner account |
| `DOOR_OPS_PATH_STYLE_BUCKET` | path-style bucket name (local stack only) |
| `DOOR_PB_HOST_CIDRS` | PB's pinned host CIDRs (comma-separated), exempt from the :443 per-IP meter; aws-infra renders it from the same `pbHostCidrs` as the :8443 security group. Missing or bad: nobody exempt, plus an ALARM |
| `DOOR_SERVER_ID` | this door's server id in the release log; break-glass entries naming it become journal alarms (§71.24). Must not be empty. After a restart, past entries alarm again: loud, never missed. |
| `DOOR_ROLE_NAME` | the door instance role; its IMDS credentials sign `eif/` reads (§71.30) |
| `DOOR_IMDS_ADDR`, `DOOR_BOX_CONFIG`, `DOOR_AWS_PLAIN_ADDR` | Retired (FORMATS §71.192): a door with any of them set refuses to start. IMDS is always `169.254.169.254:80`; S3 is always TLS 1.3 with `DOOR_ROOTS_PEM`. |
| `DOOR_ROOTS_PEM` | Amazon root CAs (PEM) for the S3 TLS connection |
| `DOOR_ENCLAVE_CID` / `_CPUS` / `_MEMORY_MIB` | defaults 16 / 1 / 2048 (c7g.large: 2 vCPUs, 4 GiB; must match the allocator) |
| `DOOR_EIF_DIR`, `DOOR_ALLOWLIST` | `/var/lib/caphub-door`, `/var/lib/caphub-door/vsock-proxy.yaml` |
| `DOOR_NITRO_CLI`, `DOOR_VSOCK_PROXY` | binary names |

aws-infra: the security group allows 443 from anywhere and 8443 only from PB host IPs, with no port 22.
`OnlyThePublisherWrites` (§71.16) covers the ops bucket's `eif/` prefix.

## Install (caphub-aws-infra user data)

- `systemd/caphub-door.service`: runs `caphub-door run` as user `caphub-door` (group `ne`), with
  `EnvironmentFile=/etc/caphub-door/door.env`. It binds 443/8443 through `CAP_NET_BIND_SERVICE` only.
- `systemd/caphub-door-nftables.service` + `caphub-door-nftables`: loads the per-IP limits as root first.
- Binaries go in `/usr/local/bin`: `caphub-door`, `caphub-door-nftables`, plus AWS's `nitro-cli` and `vsock-proxy`.
- Ownership (user data/AMI): `/usr/local/bin/*` and the units are root-owned, 0755/0644. `/etc/caphub-door` and
  `door.env` are root-owned and not writable by `caphub-door`.
- A door restart also restarts the box: the enclave lives in the door unit's cgroup.
- Door output (alarms, swaps, refusals) goes to the journal and the serial console. Read it with `aws ec2
  get-console-output --latest`. The enclave itself has no console: that exists only in debug mode, which KMS refuses.
- To check the sandbox on AWS, run one `run-enclave` and one `describe-enclaves`.

## The door AMI

The door runs from a release-baked AMI that aws-infra pins as `doorAmiId`. User data writes only `door.env`.

1. ci-repro cross-compiles `caphub-door` for aarch64 on tags and workflow_dispatch, with the trust root baked in.
   The artifact holds `caphub-door`, the units, `caphub-door-nftables`, `SHA256SUMS` and `COMMIT`.
2. aws-infra launches an Amazon Linux 2023 arm64 builder (base AMI pinned) in the signing account. Its
   **cloud-init user data** runs `ami/provision.sh <artifact> <ami dir>` as root, then powers off. It runs with
   `NITRO_CLI_VERSION` pinned and with `ARTIFACT_SUMS_SHA256`, the sha256 of the CI artifact's SHA256SUMS. aws-infra pins
   that digest from the CI run. It is the artifact's trust anchor, since SHA256SUMS ships beside the files it lists.
   Do not run provision.sh over SSM or SSH: it removes the SSM agent and deletes ec2-user mid-run.
3. `ami/build-ami.sh <instance> <artifact> <dev|prod> <sums sha256>` creates the AMI. It is tagged with the commit and every
   artifact sha256; `/usr/local/share/caphub-door/manifest.json` inside the AMI lists the same.

`ami/amazon-roots.pem` holds Amazon Root CA 1–4. They were downloaded from amazontrust.com and cross-checked against
the Debian CA bundle. SHA-256 fingerprints:
CA1 8ECDE6884F3D87B1125BA31AC3FCB13D7016DE7F57CC904FE1CB97C6AE98196E,
CA2 1BA5B2AA8C65401A82960118F80BEC4F62304D83CEC4713A19C39C011EA46DB4,
CA3 18CE6CFE7BF14E60B2E347B8DFE868CB31D02EBB3ADA271569F50343B46DB3A4,
CA4 E35D28419ED02025CFA69038CD623962458DA5C695FBDEA3C22B0BFB25897092.

At boot the door's own user data writes `door.env`, then runs `systemctl enable --now nitro-enclaves-allocator
caphub-door-nftables caphub-door`. The AMI leaves the units disabled until that point.

No login of any kind: sshd, SSM and EC2 Instance Connect are removed, the serial and tty gettys are masked, root is
locked, ec2-user is deleted, and cloud-init creates no users. aws-infra keeps the EC2 serial console disabled for the
account. cloud-init runs the door instance's user data as root, which is how `door.env` is written. That user
data changes only through the CloudFormation stack or ec2:ModifyInstanceAttribute on a stopped instance, and aws-infra
restricts both to the deploy role.

The enclave gets 1 vCPU and 2048 MiB (a c7g.large has 2 vCPUs and 4 GiB). The allocator and the door defaults match.
