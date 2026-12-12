//! The release-log trust root the box follows (FORMATS §9, §16, §71.39): the canonical hash of the log's entry 1.
//!
//! An enclave image (`nitro` feature) carries the committed root of the one log it was built for (see `build.rs`), and
//! refuses a config naming another log. Every other build uses a test fixture root for the `dev` log only, so a host
//! or test build can never present itself as following the production log.

use pb_formats::Hash32;

use crate::config::ReleaseLog;

// §71.39: an enclave image built with box-attest-seal's `nitro` but
// not box-main's would carry the TEST trust root below. Refuse to compile it: the EIF is built with
// `-p box-main --features nitro` only.
const _: () = assert!(
    !box_attest_seal::NITRO_BUILD || cfg!(feature = "nitro"),
    "a Nitro (box-attest-seal/nitro) build of box-main needs box-main's own `nitro` feature (§71.39)"
);

#[cfg(feature = "nitro")]
const COMPILED: (&str, &str) = (env!("CAPHUB_BOX_LOG"), env!("CAPHUB_TRUST_ROOT"));

/// Test fixture only: not any real log's root.
#[cfg(not(feature = "nitro"))]
const COMPILED: (&str, &str) = (
    "dev",
    include_str!("../tests/fixtures/trust-root.test.sha256"),
);

/// The local stack's release-log trust root (64 hex), read at run time by local-standin builds only.
pub const ENV_STANDIN_TRUST_ROOT: &str = "PB_STANDIN_TRUST_ROOT";

/// The trust root for `log`, or why this build can't follow it. A local-standin build takes
/// `$PB_STANDIN_TRUST_ROOT` (the local release log's entry 1) when set, for the `dev` log only; no other build reads it.
pub fn trust_root(log: ReleaseLog) -> Result<Hash32, String> {
    #[cfg(feature = "local-standin")]
    if let Ok(hex) = std::env::var(ENV_STANDIN_TRUST_ROOT) {
        if log != ReleaseLog::Dev {
            return Err("a local-standin build follows only the dev log".into());
        }
        return parse(&hex);
    }
    compiled(log)
}

fn compiled(log: ReleaseLog) -> Result<Hash32, String> {
    let want = match log {
        ReleaseLog::Prod => "prod",
        ReleaseLog::Dev => "dev",
    };
    let (built_for, hex) = COMPILED;
    if built_for != want {
        return Err(format!(
            "this build carries the {built_for} release log's trust root; the config names {want} (§71.39)"
        ));
    }
    parse(hex)
}

fn parse(hex: &str) -> Result<Hash32, String> {
    let hex = hex.trim();
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("the trust root is not 64 lowercase hex".into());
    }
    Ok(Hash32(hex.to_string()))
}

#[cfg(all(test, not(feature = "nitro")))]
mod tests {
    use super::*;

    // §71.39: a non-image build follows only the `dev` log with its fixture root; a config naming prod is refused.
    #[test]
    fn host_builds_follow_only_dev_with_the_fixture() {
        assert_eq!(compiled(ReleaseLog::Dev).unwrap().0.len(), 64);
        assert!(compiled(ReleaseLog::Prod).is_err());
    }

    // §71.39: a run-time trust root must be 64 lowercase hex.
    #[test]
    fn trust_roots_are_64_lowercase_hex() {
        assert!(parse(&"a".repeat(64)).is_ok());
        for bad in ["A".repeat(64), "a".repeat(63), "g".repeat(64)] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }
}
