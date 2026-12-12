// What vendor/ledger-verify/root.ts imports from "@omnivorelab/ledger-core", without the chain/ECDSA modules
// the page doesn't use (esbuild alias in ../build.sh).
export { type Bytes, concat, fromB64u, utf8 } from "./ledger-core/bytes.ts";
export { canonicalize } from "./ledger-core/jcs.ts";
export { parseStrictCanonical } from "./ledger-core/json.ts";
