#!/usr/bin/env bash
# Create the door AMI from a builder instance that ran provision.sh and has stopped, tagged with the source commit and
# every artifact's sha256 (aws-infra pins the resulting id as doorAmiId). Run by caphub-aws-infra in the signing
# account with its own AWS credentials; nothing here holds or prints secrets.
#
# Usage: build-ami.sh <instance id> <artifact dir> <dev|prod> <artifact sums sha256>
#   The last argument is the same pinned digest of SHA256SUMS given to provision.sh (ARTIFACT_SUMS_SHA256), so the
#   tags describe exactly the artifact the builder installed (it refused any other).
set -euo pipefail
INSTANCE="${1:?instance id}"
ART="${2:?artifact dir}"
LOG="${3:?dev|prod}"
SUMS="${4:?artifact sums sha256}"
die() { echo "build-ami: $*" >&2; exit 1; }
[[ "$INSTANCE" =~ ^i-[0-9a-f]{8,17}$ ]] || die "bad instance id"
[[ "$LOG" =~ ^(dev|prod)$ ]] || die "log must be dev or prod"
[[ "$SUMS" =~ ^[0-9a-f]{64}$ ]] || die "artifact sums sha256 must be 64 hex"
[ "$(sha256sum "$ART/SHA256SUMS" | cut -c1-64)" = "$SUMS" ] || die "SHA256SUMS is not the pinned artifact"
COMMIT="$(cat "$ART/COMMIT")"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "COMMIT is not 40 hex"
(cd "$ART" && sha256sum --strict -c SHA256SUMS >/dev/null) || die "artifact checksum mismatch"

state="$(aws ec2 describe-instances --instance-ids "$INSTANCE" --query 'Reservations[0].Instances[0].State.Name' --output text)"
[ "$state" = stopped ] || die "builder instance must be stopped (the builder powers off after provision.sh), is $state"

# One tag per artifact file: caphub:sha256:<file> = <hex>; plus the commit and log.
tags="Key=caphub:component,Value=door Key=caphub:commit,Value=$COMMIT Key=caphub:log,Value=$LOG Key=caphub:artifact-sums,Value=$SUMS"
while read -r hex name; do
  [[ "$hex" =~ ^[0-9a-f]{64}$ && "$name" =~ ^[A-Za-z0-9._-]+$ ]] || die "bad SHA256SUMS line"
  tags+=" Key=caphub:sha256:$name,Value=$hex"
done < "$ART/SHA256SUMS"

name="caphub-door-$LOG-${COMMIT:0:12}-$(date -u +%Y%m%dT%H%M%SZ)"
# shellcheck disable=SC2086 # tags are space-separated Key=,Value= pairs built above from checked values
ami="$(aws ec2 create-image --instance-id "$INSTANCE" --name "$name" \
  --description "caphub door $LOG $COMMIT" \
  --tag-specifications "ResourceType=image,Tags=[$(echo $tags | sed 's/ Key=/},{Key=/g; s/^Key=/{Key=/; s/$/}/')]" \
  --query ImageId --output text)"
# Print the id first: create-image can outlast one waiter (40 x 15 s), and the id must never be lost.
echo "$ami"
for _ in 1 2 3 4 5 6; do
  if aws ec2 wait image-available --image-ids "$ami"; then exit 0; fi
  st="$(aws ec2 describe-images --image-ids "$ami" --query 'Images[0].State' --output text)"
  [ "$st" = pending ] || die "AMI $ami is $st"
done
die "AMI $ami still pending after 60 minutes (check it in the console)"
