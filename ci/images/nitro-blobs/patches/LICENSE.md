# Licence of the files in this directory

SPDX-License-Identifier: GPL-2.0-only

The `*.patch` and `*.diff` files here are patches to the Linux kernel (`net/vmw_vsock/virtio_transport.c`). They are
upstream third-party files, kept byte-exact, and keep their own licence: GPL-2.0-only, the licence of the Linux kernel
they modify. They are NOT covered by this repository's Apache-2.0 licence.

Upstream source: https://github.com/aws/aws-nitro-enclaves-sdk-bootstrap (`kernel/`, commit `f718dea`), author
Alexander Graf (Amazon). They are applied only when building the Nitro Enclaves kernel image; they are not linked into
any binary built from this repository's Rust code.
