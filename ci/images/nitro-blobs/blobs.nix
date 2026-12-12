# Nitro Enclaves platform blobs for aarch64 (kernel Image + config + cmdline, nsm.ko, init, linuxkit),
# built from aws-nitro-enclaves-sdk-bootstrap at a pinned commit with its own Nix recipe, exactly as
# upstream does in its CI (cross-compiled from x86_64 via pkgsCross.aarch64-multiplatform).
# Deliberate changes: the kernel POINT RELEASE is overridden to the newest
# 6.6.y longterm; AWS's microvm config and nsm.patch are used unchanged; AWS's vsock patch is replaced by
# an in-repo copy rebased for 6.6.y (patches/README.md: context only, code identical). All patches apply
# with -F0 (no fuzz), so context drift fails the build. Pins: ci/images/box-eif/inputs.list.
let
  bootstrapRev = "f718dea60a9d9bb8b8682fd852ad793912f3c5db";
  bootstrap = builtins.fetchTarball {
    url = "https://github.com/aws/aws-nitro-enclaves-sdk-bootstrap/archive/${bootstrapRev}.tar.gz";
    sha256 = "sha256-DmNnH6lqweRz1u8nza6FvgJFvDGPactpHruyq0SYkp8=";
  };
  # nixpkgs is pinned by bootstrap's nixpkgs.nix (24.05 tag tarball, sha256-pinned).
  pkgs = (import "${bootstrap}/nixpkgs.nix" { }).pkgsCross.aarch64-multiplatform;
  upstream = import "${bootstrap}/default.nix" { inherit pkgs; };

  kernelVersion = "6.6.164";
  kernel = upstream.kernel.overrideAttrs (old: {
    version = kernelVersion;
    src = pkgs.fetchFromGitHub {
      owner = "gregkh";
      repo = "linux";
      rev = "v${kernelVersion}";
      hash = "sha256-CN+MP+lcGGxEoIIFROhOt5bMrGc2b64AlfQ9V/kn0p4=";
    };
    patches = [
      "${bootstrap}/kernel/nsm.patch"
      ./patches/0001-vsock-virtio-Remove-queued_replies-pushback-logic-6.6.y.patch
    ];
    patchFlags = [ "-p1" "-F0" ];
  });
in
(pkgs.runCommandNoCC "caphub-nitro-blobs-aarch64-${kernelVersion}" { } ''
  mkdir -p $out
  cp -r ${upstream.init}/* $out/
  cp -r ${kernel}/* $out/
  cp -r ${upstream.linuxkit}/bin/* $out/
'')
# Evaluation-only attribute for the from-source record (fetch-sources.sh); merged outside the derivation,
# so the derivation and the blobs are unchanged by it.
// { nixpkgsPin = builtins.readFile "${bootstrap}/nixpkgs.nix"; }
