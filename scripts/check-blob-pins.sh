#!/usr/bin/env bash
# The provenance pins in ci/images/box-eif/inputs.list must equal what the blob recipe actually uses
# (ci/images/nitro-blobs/blobs.nix, build.sh), so the recorded provenance cannot drift from the build.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
list=ci/images/box-eif/inputs.list; nix=ci/images/nitro-blobs/blobs.nix; sh=ci/images/nitro-blobs/build.sh
pin() { awk -v n="$1" '$1=="pin" && $2==n {$1=$2=""; sub(/^  /,""); print}' "$list"; }
val() { sed -n "s/^ *$1 = \"\\([^\"]*\\)\";.*/\\1/p" "$nix" | head -1; }
fail=0
chk() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: inputs.list '$2' != recipe '$3'"; fail=1; fi; }
chk sdk-bootstrap "$(pin sdk-bootstrap)" "aws/aws-nitro-enclaves-sdk-bootstrap@$(val bootstrapRev)"
chk kernel "$(pin kernel)" "$(val kernelVersion) $(val hash)"
chk nix-image "$(pin nix-image)" "$(sed -n 's/^NIX_IMAGE=\([^ ]*\).*/\1/p' "$sh")"
grep -q '"-F0"' "$nix" && echo "ok   patches applied with -F0" || { echo "FAIL blobs.nix must set patchFlags with -F0"; fail=1; }
exit "$fail"
