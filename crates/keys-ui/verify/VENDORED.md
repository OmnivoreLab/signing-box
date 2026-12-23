# Vendored for keys-ui's My events verifier

- `vendor/ledger-core/*.ts`: pb-ledger `ts/packages/core/src/` at commit dca8b86; code unchanged, comments edited to drop references to documents outside this repository (the rebuilt bundle is byte-identical).
- `vendor/ledger-verify/root.ts`: pb-ledger `ts/packages/verify/src/root.ts` at commit dca8b86; code unchanged, comments edited the same way.
- npm dependencies: exact versions in `package.json`, integrity in `package-lock.json` (`npm ci`).

`build.sh` rebuilds `../assets/verify.js` reproducibly (pinned Node image, `npm ci`, pinned esbuild, no minify);
`build.sh --check` fails when the committed bundle differs from a rebuild.
