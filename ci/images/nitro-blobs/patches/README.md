# Kernel patches

| File | Origin |
| --- | --- |
| `nsm.patch` | Not copied here. Used straight from sdk-bootstrap `f718dea` (`kernel/nsm.patch`). It applies to 6.6.164 at zero fuzz. |
| `0001-vsock-virtio-Remove-queued_replies-pushback-logic-6.6.y.patch` | AWS's `kernel/0001-vsock-virtio-Remove-queued_replies-pushback-logic.patch` from sdk-bootstrap `f718dea`, **rebased** for Linux 6.6.y. |
| `0001-vsock-6.6.y-vs-aws-original.diff` | Diff of the rebased patch against AWS's original, kept for review. |

The rebase changes **context lines only**: the added and removed code lines equal AWS's original, apart from the trailing `-- ` mail-signature line. 6.6.y changed the local declarations in `virtio_transport_rx_work`, so AWS's file applies only with fuzz 2 at offset −79. That placement was checked by hand: the `more_replies` early exit is removed, and no `queued_replies` or `more_replies` references remain.

Both patches apply with **`-F0`** (`patchFlags` in `../blobs.nix`), so any context drift fails the build. On each 6.6.y point bump the rebased patch must still apply at `-F0`. If it doesn't, rebase it again from AWS's original, check the code lines are unchanged, update the diff file, and have it reviewed.

Recorded for 6.6.164 (2026-12-07):

- The rebased patch applied at `-F0` to the pristine `virtio_transport.c` from the kernel.org-signed `linux-6.6.164.tar.xz` gives a file byte-identical to AWS's original applied with fuzz.
- AWS's original is refused at `-F0`.
- sha256 of the rebased patch: `93260ed6ddd414c447587c93cafe412ee5c554f8768580f4fe0ecb4775237c3c`.
