Pinned roots for the keys host's public certificate (POST /.well-known/keys-cert, SPEC-TLS-11 option 1-lite).

Fetched 2026-12-09 from the CAs' published files; each SPKI SHA-256 is pinned in `keys_cert.rs` (PINNED_ROOTS) and
checked by a test and at use.

| file | source | cert SHA-256 |
|---|---|---|
| isrg-root-x1.der | https://letsencrypt.org/certs/isrgrootx1.der | 96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6 |
| isrg-root-x2.der | https://letsencrypt.org/certs/isrg-root-x2.der | 69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470 |
| gts-root-r1.der | https://i.pki.goog/r1.crt | d947432abde7b7fa90fc2e6b59101b1280e0e1c7e4e40fa3c6887fff57a7f4cf |
| gts-root-r2.der | https://i.pki.goog/r2.crt | 8d25cd97229dbf70356bda4eb3cc734031e24cf00fafcfd32dc76eb5841c7ea8 |
| gts-root-r3.der | https://i.pki.goog/r3.crt | 34d8a73ee208d9bcdb0d956520934b4e40e69482596e8b6f73c8426b010a6f48 |
| gts-root-r4.der | https://i.pki.goog/r4.crt | 349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d |
