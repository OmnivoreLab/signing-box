//! The release-log trust root the box follows (FORMATS §9, §16, §71.39, §71.192): the canonical hash of the log's
//! entry 1. It is the baked config's `release_log_trust_root_sha256` (measured via PCR0 with the rest of the config);
//! nothing is compiled into the binary, so one box-main serves every log and the config decides.

use pb_formats::Hash32;

use crate::config::BoxConfig;

/// The trust root this config follows.
pub fn trust_root(cfg: &BoxConfig) -> Result<Hash32, String> {
    parse(&cfg.release_log_trust_root_sha256)
        .map_err(|e| format!("release_log_trust_root_sha256: {e}"))
}

fn parse(hex: &str) -> Result<Hash32, String> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("the trust root is not 64 lowercase hex".into());
    }
    Ok(Hash32(hex.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // §71.39: a trust root must be exactly 64 lowercase hex (no trimming, no uppercase).
    #[test]
    fn trust_roots_are_64_lowercase_hex() {
        assert!(parse(&"a".repeat(64)).is_ok());
        for bad in [
            "A".repeat(64),
            "a".repeat(63),
            "g".repeat(64),
            format!("{}\n", "a".repeat(64)),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    // The committed configs name their log's root: `dev` and `capdev`.
    #[test]
    fn committed_configs_name_their_roots() {
        let root = |bytes: &[u8]| trust_root(&BoxConfig::from_json(bytes).unwrap()).unwrap().0;
        assert_eq!(
            root(include_bytes!("../../../release/box-config.dev.json")),
            "f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9"
        );
        // The capdev config loads only in a `dev-log` build (FORMATS §71.197); its field is read as plain JSON here.
        let capdev: serde_json::Value =
            serde_json::from_slice(include_bytes!("../tests/fixtures/box-config.capdev.json"))
                .unwrap();
        assert_eq!(
            capdev["release_log_trust_root_sha256"],
            "37e1b1189c3215b0998eb602cee768b504b2ab6572a97c748b556d7b4f77a3b4"
        );
    }
}
