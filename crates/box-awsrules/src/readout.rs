//! Attested read-out of the box's AWS settings for the watcher (FORMATS §43.6).
//!
//! `GET /.well-known/aws-settings?nonce=` returns an `AwsSettingsReadout` built from the last
//! passing [`Report`]. The attestation document's `user_data` is
//! SHA-256(`AWS_SETTINGS_PREFIX` ‖ canonical `AwsSettingsBody`). The watcher reads the same AWS
//! settings itself, computes each item's digest the same way (see the `KIND_*` constants in
//! [`crate::check`]) and compares.

use crate::check::Report;
use box_attest_seal::attest::{parse_nonce, startup_check, AttestError, AttestRequest, Attester};
use pb_formats::attestation::{
    AwsSettingsBody, AwsSettingsItem, AwsSettingsReadout, AWS_SETTINGS_PREFIX,
};
use pb_formats::canonical::canonical_bytes;
use pb_formats::{B64u, Hash32, UnixMillis, FORMAT_VERSION};
use sha2::{Digest, Sha256};

/// The read-out body for a report: items sorted by (kind, arn).
pub fn body(report: &Report, read_at: UnixMillis) -> AwsSettingsBody {
    let mut items: Vec<AwsSettingsItem> = report
        .items
        .iter()
        .map(|i| AwsSettingsItem {
            kind: i.kind.to_string(),
            arn: i.arn.clone(),
            document_sha256: Hash32(i.document_sha256.clone()),
        })
        .collect();
    items.sort_by(|a, b| (&a.kind, &a.arn).cmp(&(&b.kind, &b.arn)));
    AwsSettingsBody { read_at, items }
}

/// `user_data` = SHA-256(`AWS_SETTINGS_PREFIX` ‖ canonical body), 32 bytes. Verifiers recompute it.
pub fn user_data(body: &AwsSettingsBody) -> Result<[u8; 32], AttestError> {
    let canon = canonical_bytes(body)
        .map_err(|_| AttestError::Module("canonical AwsSettingsBody".into()))?;
    let mut h = Sha256::new();
    h.update(AWS_SETTINGS_PREFIX);
    h.update(&canon);
    Ok(h.finalize().into())
}

/// Build the attested read-out of the last passing check. `read_at` is when that check ran.
pub fn aws_settings_readout(
    attester: &dyn Attester,
    nonce_param: &str,
    report: &Report,
    read_at: UnixMillis,
) -> Result<AwsSettingsReadout, AttestError> {
    let nonce = parse_nonce(nonce_param)?;
    startup_check(attester)?;
    let body = body(report, read_at);
    let ud = user_data(&body)?;
    let document = attester.attest(&AttestRequest {
        user_data: &ud,
        nonce,
        public_key: None,
    })?;
    Ok(AwsSettingsReadout {
        v: FORMAT_VERSION,
        nonce: B64u::encode(&nonce),
        body,
        document: B64u::encode(&document),
        local_standin: attester.is_local_standin(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{Item, KIND_GRANTS, KIND_KEY_POLICY, KIND_PROFILE};
    use box_attest_seal::attest::PcrSet;
    use std::cell::RefCell;

    struct Rec {
        pcr: u8,
        seen: RefCell<Vec<(Vec<u8>, [u8; 32])>>,
    }

    impl Attester for Rec {
        fn attest(&self, r: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
            self.seen.borrow_mut().push((r.user_data.to_vec(), r.nonce));
            assert!(r.public_key.is_none());
            Ok(b"doc".to_vec())
        }
        fn pcrs(&self) -> Result<PcrSet, AttestError> {
            Ok(PcrSet((0..3).map(|i| (i, vec![self.pcr; 48])).collect()))
        }
        fn is_local_standin(&self) -> bool {
            box_attest_seal::LOCAL_STANDIN_BUILD
        }
    }

    fn report() -> Report {
        Report {
            items: vec![
                Item {
                    kind: KIND_PROFILE,
                    arn: "arn:p".into(),
                    document_sha256: "11".repeat(32),
                },
                Item {
                    kind: KIND_KEY_POLICY,
                    arn: "arn:k2".into(),
                    document_sha256: "22".repeat(32),
                },
                Item {
                    kind: KIND_KEY_POLICY,
                    arn: "arn:k1".into(),
                    document_sha256: "33".repeat(32),
                },
                Item {
                    kind: KIND_GRANTS,
                    arn: "arn:k1".into(),
                    document_sha256: "44".repeat(32),
                },
            ],
            alarms: vec![],
        }
    }

    fn nonce() -> String {
        B64u::encode(&[9u8; 32]).0
    }

    // FORMATS §43.6: body sorted by (kind, arn); user_data binds prefix + canonical body; nonce echoed.
    #[test]
    fn readout_binds_body_and_nonce() {
        let a = Rec {
            pcr: 5,
            seen: RefCell::new(vec![]),
        };
        let r = aws_settings_readout(&a, &nonce(), &report(), 1_796_600_000_000).unwrap();
        let order: Vec<(&str, &str)> = r
            .body
            .items
            .iter()
            .map(|i| (i.kind.as_str(), i.arn.as_str()))
            .collect();
        assert_eq!(
            order,
            [
                (KIND_GRANTS, "arn:k1"),
                (KIND_KEY_POLICY, "arn:k1"),
                (KIND_KEY_POLICY, "arn:k2"),
                (KIND_PROFILE, "arn:p")
            ]
        );
        assert_eq!(r.body.read_at, 1_796_600_000_000);
        assert_eq!(r.nonce.0, nonce());
        assert_eq!(r.document.decode().unwrap(), b"doc");
        assert_eq!(r.v, FORMAT_VERSION);
        assert_eq!(r.local_standin, box_attest_seal::LOCAL_STANDIN_BUILD);
        let seen = a.seen.borrow();
        let mut expect = Sha256::new();
        expect.update(b"caphub-aws-settings-v1\n");
        expect.update(canonical_bytes(&r.body).unwrap());
        assert_eq!(seen[0].0, expect.finalize().to_vec());
        assert_eq!(seen[0].1, [9u8; 32]);
    }

    // Any change to any item, the time, or the order of input changes (or doesn't change) user_data as it should.
    #[test]
    fn user_data_sensitivity() {
        let base = user_data(&body(&report(), 1)).unwrap();
        let mut shuffled = report();
        shuffled.items.reverse();
        assert_eq!(
            user_data(&body(&shuffled, 1)).unwrap(),
            base,
            "input order is irrelevant"
        );
        assert_ne!(
            user_data(&body(&report(), 2)).unwrap(),
            base,
            "read_at is bound"
        );
        let mut edited = report();
        edited.items[0].document_sha256 = "12".repeat(32);
        assert_ne!(
            user_data(&body(&edited, 1)).unwrap(),
            base,
            "a digest is bound"
        );
        let mut dropped = report();
        dropped.items.pop();
        assert_ne!(
            user_data(&body(&dropped, 1)).unwrap(),
            base,
            "an item is bound"
        );
        // Domain separation from the login-authority proof (§37.3), which is also 32 bytes.
        let canon = canonical_bytes(&body(&report(), 1)).unwrap();
        assert_ne!(
            box_attest_seal::attest::login_authority_user_data(&canon),
            base
        );
    }

    #[test]
    fn readout_refusals() {
        let a = Rec {
            pcr: 5,
            seen: RefCell::new(vec![]),
        };
        assert_eq!(
            aws_settings_readout(&a, "short", &report(), 1),
            Err(AttestError::BadNonce)
        );
        let z = Rec {
            pcr: 0,
            seen: RefCell::new(vec![]),
        };
        assert_eq!(
            aws_settings_readout(&z, &nonce(), &report(), 1),
            Err(AttestError::ZeroPcr(0))
        );
        assert!(
            a.seen.borrow().is_empty() && z.seen.borrow().is_empty(),
            "nothing attested on refusal"
        );
    }
}
