# PB spec test suite

Every rule in `SPEC.md`, refined by `crates/pb-formats/FORMATS.md`, has an ID in
[`RULES.md`](RULES.md) and at least one test that names it. [`COVERAGE.md`](COVERAGE.md) is the generated
rule → test → status table. Owner: caphub-spec-tests.

## Run

| Command | What it does |
| --- | --- |
| `tests/spec/spec-test.sh` (`make -C tests/spec spec-test`) | Runs every test, including component and stack tests (`--include-ignored`), then writes `COVERAGE.md`. Exit 1 on any FAIL or NOT RUN, or a test citing an unknown rule. PENDING and UNCOVERED are reported, not fatal. |
| `tests/spec/spec-test.sh --strict` | The final gate: exit 1 unless every non-process rule is PASS. |
| `tests/spec/spec-test.sh --stack` | The same run on the `pb-local` network with stack tests on (scripts/cargo.sh `PB_DOCKER_NETWORK` / `PB_DOCKER_ENV`). First run `eval "$(local/stack.sh env caphub-spec-tests)"` and set `PB_SPEC_BOX_URL` and `PB_SPEC_KEYS_HOST`. |
| `tests/spec/spec-test.sh --contract` | Only the always-on tests (what workspace `cargo test` runs). |
| `tests/spec/spec-test.sh --vectors` | Rewrites `vectors/releaselog/*.json` from the release-log scenarios. |

The Makefile only calls the script, which also runs without `make`.

## Statuses

- **PASS**: every test for the rule passes.
- **PENDING(blocker)**: a test exists but waits for a component, the stack or AWS. The test calls `sut::pending(blocker, …)` and the report names the blocker.
- **FAIL**: a real failure. This goes to the owner in RULES.md.
- **NOT RUN**: a test is in the source but missing from the results (it didn't compile or didn't run).
- **UNCOVERED**: no test yet. That is the suite's own backlog.
- **PROCESS**: not automatable; RULES.md names the procedure.

## Layout

- `src/fixtures/`: deterministic test material built only from pb-formats types: a software WebAuthn passkey (ES256 or EdDSA; registrations with possession proofs, assertions, co-signatures, bendable for negatives), ML-DSA-65 key rings and a release-log builder that writes the way the `caphub` tool does (F§24.6), rule-book chains, and recovery codes. RustCrypto `ml-dsa`, `p256` and `ed25519-dalek` are deliberately different implementations from the box's, so the suite cross-checks it.
- `src/sut/`: ports to the system under test. `boxapi` is the box's HTTP API (pb-formats `api.rs`). `release_log` covers every release-log reader. `limits` is box-limits.
- `tests/contract.rs`, `tests/suite.rs`: always on and always green.
- `tests/*.rs` (others): `#[ignore = "spec gate"]`, run by `spec-test.sh`.
- `vectors/`: cross-language and cross-repo vectors (see below).

## Wiring a component

When a crate lands on `integration`, add it as a dependency of `pb-spec-tests` and fill in its port:
- `sut::release_log::readers()`: push `("box-freshness", adapter_fn)`.
- `sut::limits::check`: call box-limits.
- `sut::boxapi::BoxClient::connect`: the HTTPS transport to box-main in the stack.

Tests don't change. Ask caphub-spec-tests, or follow the existing port signatures.

## Vectors for other repos

- `vectors/releaselog/*.json`: release-log scenarios (FORMATS §24). Each holds the pinned `trust_root`, the S3 listing (`key`, `versions_b64u` oldest first, `delete_marker`, `s3_stored_at`, `fetchable`), and the expected reading: per key `applied` or `no_op`, plus `paused_at`. Every release-log reader (`caphub verify`, `caphub watch`, the door installer) must reproduce `expected` exactly.
- `vectors/recovery_code.json`: recovery-code normalisation and hash (FORMATS §13.3) for keys-ui and keys-passkeys.

## Writing a test

```rust
// covers: SPEC-PK-16, SPEC-GEN-6
#[test]
#[ignore = "spec gate"]
fn statement_origin_must_be_exactly_the_keys_host() { … }
```

Test names must be unique across `tests/*.rs`. A test with no `// covers:` line, or one citing an
unknown rule ID, fails `suite::every_test_names_known_rules`.
