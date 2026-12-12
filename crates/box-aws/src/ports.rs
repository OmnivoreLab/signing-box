//! box-aws behind the box's ports: box-attest-seal's [`KmsRecipientPort`] (seal/unseal).
//!
//! Error mapping (FORMATS §53.8 skip/stop, §61.1 reach):
//! - AWS answered with an error → `code` = AWS's bare code, `reach` = Answered (MaybeReached if
//!   the answer had no request id);
//! - a 2xx whose body is unusable → `code` = `MalformedReply` (never a skip code, so
//!   `unseal_first` stops);
//! - nothing written ([`TransportError::NotSent`], signing failure) → NotReached;
//! - writing began, answer lost ([`TransportError::MaybeSent`], `TooLarge`) → MaybeReached.

use crate::client::Session;
use crate::http::{AwsHttp, CallError, TransportError};
use crate::kms::{self, Kms};
use box_attest_seal::seal::{
    DataKeyReply, DecryptReply, KmsFailure, KmsReach, KmsRecipientPort, Recipient,
};
use std::collections::BTreeMap;

/// The code given to a 2xx reply that could not be used.
pub const MALFORMED_REPLY: &str = "MalformedReply";

/// Map a failed call to box-attest-seal's [`KmsFailure`].
pub fn kms_failure(e: CallError) -> KmsFailure {
    let answered = |rid: &Option<String>| {
        if rid.is_some() {
            KmsReach::Answered
        } else {
            KmsReach::MaybeReached
        }
    };
    match e {
        CallError::Aws(a) => KmsFailure {
            reach: answered(&a.request_id),
            request_id: a.request_id,
            code: Some(a.code),
            message: a.message,
        },
        CallError::Malformed { request_id, what } => KmsFailure {
            reach: answered(&request_id),
            request_id,
            code: Some(MALFORMED_REPLY.into()),
            message: what,
        },
        CallError::Transport(TransportError::NotSent(m)) => KmsFailure {
            request_id: None,
            code: None,
            message: m,
            reach: KmsReach::NotReached,
        },
        CallError::Transport(
            t @ (TransportError::MaybeSent(_) | TransportError::TooLarge { .. }),
        ) => KmsFailure {
            request_id: None,
            code: None,
            message: t.to_string(),
            reach: KmsReach::MaybeReached,
        },
        CallError::Sign(s) => KmsFailure {
            request_id: None,
            code: None,
            message: s.to_string(),
            reach: KmsReach::NotReached,
        },
    }
}

impl<H: AwsHttp, S: Session> KmsRecipientPort for Kms<'_, H, S> {
    async fn generate_data_key(
        &self,
        key_id: &str,
        encryption_context: &BTreeMap<String, String>,
        recipient: Recipient<'_>,
        client_nonce: &str,
    ) -> Result<DataKeyReply, KmsFailure> {
        let r = self
            .generate_data_key_for_recipient(
                key_id,
                encryption_context,
                kms::Recipient {
                    attestation_document: recipient.attestation_document,
                },
                client_nonce,
            )
            .await
            .map_err(kms_failure)?;
        Ok(DataKeyReply {
            key_id: r.key_id,
            ciphertext_blob: r.ciphertext_blob,
            ciphertext_for_recipient: r.ciphertext_for_recipient,
            server_time_ms: r.meta.server_time_ms,
            request_id: r.meta.request_id,
        })
    }

    async fn decrypt(
        &self,
        key_id: &str,
        ciphertext_blob: &[u8],
        encryption_context: &BTreeMap<String, String>,
        recipient: Recipient<'_>,
        client_nonce: &str,
    ) -> Result<DecryptReply, KmsFailure> {
        let r = self
            .decrypt_for_recipient(
                key_id,
                ciphertext_blob,
                encryption_context,
                kms::Recipient {
                    attestation_document: recipient.attestation_document,
                },
                client_nonce,
            )
            .await
            .map_err(kms_failure)?;
        Ok(DecryptReply {
            key_id: r.key_id,
            ciphertext_for_recipient: r.ciphertext_for_recipient,
            request_id: r.meta.request_id,
        })
    }
}

// ---- box-ex-core's KmsSigner (FORMATS §57.2, §61.1, §61.10) ----

/// Map a failed Sign/GenerateMac to box-ex-core's error, with the receipt the caller records.
/// FORMATS §61.1: an AWS error answer with a request id is `Failed` (one without is `MaybeReached`,
/// "" plus the nonce); an unusable 2xx is `Failed { code: MalformedReply }` when AWS gave a request id, else
/// `MaybeReached`; nothing written is `NotReached`; writing began but no answer is `MaybeReached`.
pub fn signer_error(
    op: pb_formats::record::KmsOp,
    client_nonce: &str,
    e: CallError,
) -> box_ex_core::ports::KmsError {
    use box_ex_core::ports::{KmsError, KmsReceipt};
    let receipt = |rid: Option<String>| KmsReceipt {
        op,
        aws_request_id: rid.unwrap_or_default(),
        client_nonce: client_nonce.to_string(),
    };
    match e {
        // FORMATS §61.1 (v0.28): Failed always carries AWS's request id; an error answer
        // without one may still mean KMS ran the call, so it is MaybeReached.
        CallError::Aws(a) if a.request_id.is_some() => KmsError::Failed {
            receipt: receipt(a.request_id),
            code: a.code,
        },
        CallError::Aws(a) => KmsError::MaybeReached {
            receipt: receipt(None),
            reason: format!("AWS error {} {} without a request id", a.status, a.code),
        },
        CallError::Malformed {
            request_id: Some(rid),
            ..
        } => KmsError::Failed {
            receipt: receipt(Some(rid)),
            code: MALFORMED_REPLY.into(),
        },
        CallError::Malformed {
            request_id: None,
            what,
        } => KmsError::MaybeReached {
            receipt: receipt(None),
            reason: what,
        },
        CallError::Transport(TransportError::NotSent(m)) => KmsError::NotReached(m),
        CallError::Sign(s) => KmsError::NotReached(s.to_string()),
        CallError::Transport(
            t @ (TransportError::MaybeSent(_) | TransportError::TooLarge { .. }),
        ) => KmsError::MaybeReached {
            receipt: receipt(None),
            reason: t.to_string(),
        },
    }
}

/// The signer takes only a full KMS key ARN, so the reply's key echo check always applies (security
/// review NOTE-1; an alias or bare key id would let any reply key through `check_key`).
fn require_key_arn(key_arn: &str) -> Result<(), box_ex_core::ports::KmsError> {
    let parts: Vec<&str> = key_arn.split(':').collect();
    let ok = parts.len() == 6
        && parts[0] == "arn"
        && parts[1].starts_with("aws")
        && parts[2] == "kms"
        && !parts[3].is_empty()
        && parts[4].len() == 12
        && parts[4].bytes().all(|b| b.is_ascii_digit())
        && parts[5]
            .strip_prefix("key/")
            .is_some_and(|id| !id.is_empty());
    if ok {
        Ok(())
    } else {
        Err(box_ex_core::ports::KmsError::NotReached(format!(
            "signing key must be a KMS key ARN, not {key_arn:?}"
        )))
    }
}

impl<H: AwsHttp, S: Session> box_ex_core::ports::KmsSigner for Kms<'_, H, S> {
    /// One fresh nonce per call (FORMATS §61.10): this adapter never retries.
    async fn generate_mac(
        &self,
        key_arn: &str,
        alg: box_ex_core::ports::MacAlg,
        message: &[u8],
    ) -> Result<(Vec<u8>, box_ex_core::ports::KmsReceipt), box_ex_core::ports::KmsError> {
        use pb_formats::record::KmsOp;
        require_key_arn(key_arn)?;
        let nonce = box_ex_core::ports::new_client_nonce();
        let kms_alg = match alg {
            box_ex_core::ports::MacAlg::HmacSha256 => kms::MacAlgorithm::HmacSha256,
        };
        let r = Kms::generate_mac(self, key_arn, kms_alg, message, &nonce)
            .await
            .map_err(|e| signer_error(KmsOp::GenerateMac, &nonce, e))?;
        Ok((
            r.mac,
            box_ex_core::ports::KmsReceipt {
                op: KmsOp::GenerateMac,
                aws_request_id: r.meta.request_id,
                client_nonce: nonce,
            },
        ))
    }

    async fn sign(
        &self,
        key_arn: &str,
        alg: box_ex_core::ports::SignAlg,
        message: &[u8],
    ) -> Result<(Vec<u8>, box_ex_core::ports::KmsReceipt), box_ex_core::ports::KmsError> {
        use box_ex_core::ports::SignAlg;
        use pb_formats::record::KmsOp;
        require_key_arn(key_arn)?;
        let nonce = box_ex_core::ports::new_client_nonce();
        let kms_alg = match alg {
            SignAlg::EcdsaSha256 => kms::SigningAlgorithm::EcdsaSha256,
            SignAlg::Ed25519 => kms::SigningAlgorithm::Ed25519,
            SignAlg::RsaPkcs1Sha256 => kms::SigningAlgorithm::RsassaPkcs1V15Sha256,
        };
        let r = Kms::sign(self, key_arn, kms_alg, message, &nonce)
            .await
            .map_err(|e| signer_error(KmsOp::Sign, &nonce, e))?;
        Ok((
            r.signature,
            box_ex_core::ports::KmsReceipt {
                op: KmsOp::Sign,
                aws_request_id: r.meta.request_id,
                client_nonce: nonce,
            },
        ))
    }
}

/// Classify one sealed-file GET for `unseal_first` (FORMATS §67.7, amends §64.1).
///
/// Skipped (with an alarm), because a genuine box-written file can't cause them: S3 answered 400
/// (e.g. foreign or SSE-C encryption) or 404 (vanished while deletes are denied), a declared size
/// over the cap, or a body that doesn't parse. **Everything else stops** the step, which is retried
/// later and never seals anew: 403, any other 4xx, a 5xx, throttling, a timeout, a possibly-sent or
/// unsent request, a malformed 2xx, a body whose SHA-256 checksum disagrees, and an over-cap body
/// with no declared size. A key with several versions: the caller GETs its oldest version
/// (FORMATS §64.1) and alarms; that GET is classified here like any other.
pub fn classify_sealed_fetch(
    got: Result<crate::s3::Object, CallError>,
) -> box_attest_seal::boxkeys::CandidateFile {
    use box_attest_seal::boxkeys::CandidateFile as F;
    use pb_formats::envelope::SealedBoxKeys;
    match got {
        Ok(obj) => {
            // A genuine box file is one PUT with a full-object SHA-256 (§53.8, §69.4). Any other
            // checksum type (COMPOSITE: a multipart upload) can only be planted: a fault of the
            // object, skipped, never a reason to stop every boot.
            if let Some(t) = obj.checksum_type.as_deref().filter(|t| *t != "FULL_OBJECT") {
                return F::ObjectFault(format!("checksum type {t}, not a single-PUT box file"));
            }
            if let Some(sum) = &obj.checksum_sha256 {
                use base64::Engine as _;
                let ours = base64::engine::general_purpose::STANDARD.encode(
                    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &obj.body),
                );
                if *sum != ours {
                    return F::Transient("body does not match its SHA-256 checksum".into());
                }
            }
            match pb_formats::canonical::from_slice_checked::<SealedBoxKeys>(&obj.body) {
                Ok(f) => F::Parsed(f),
                Err(e) => F::ObjectFault(format!("unparseable: {e}")),
            }
        }
        // Only answers about THIS object: 400 InvalidRequest (SSE-C or foreign encryption) and 404
        // NoSuchKey/NoSuchVersion. Other 400s (ExpiredToken, InvalidToken,
        // AuthorizationHeaderMalformed, RequestTimeout, ...) and other 404s (NoSuchBucket) are about
        // the request or the bucket: they stop (box-main 3b-1 A-3).
        Err(CallError::Aws(e))
            if (e.status == 400 && e.code == "InvalidRequest")
                || (e.status == 404 && (e.code == "NoSuchKey" || e.code == "NoSuchVersion")) =>
        {
            F::ObjectFault(format!("S3 {} {}", e.status, e.code))
        }
        Err(CallError::Transport(TransportError::TooLarge { declared: Some(n) })) => {
            F::ObjectFault(format!("declared size {n} over the cap"))
        }
        Err(e) => F::Transient(e.to_string()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::AwsError;

    #[test]
    fn failure_mapping() {
        let aws = |rid: Option<&str>| {
            CallError::Aws(AwsError {
                status: 400,
                request_id: rid.map(Into::into),
                code: "InvalidCiphertextException".into(),
                message: "m".into(),
            })
        };
        let f = kms_failure(aws(Some("r1")));
        assert_eq!(
            (f.reach, f.request_id.as_deref(), f.code.as_deref()),
            (
                KmsReach::Answered,
                Some("r1"),
                Some("InvalidCiphertextException")
            )
        );
        assert_eq!(kms_failure(aws(None)).reach, KmsReach::MaybeReached);
        let m = kms_failure(CallError::Malformed {
            request_id: Some("r2".into()),
            what: "x".into(),
        });
        assert_eq!(
            (m.reach, m.code.as_deref()),
            (KmsReach::Answered, Some(MALFORMED_REPLY))
        );
        let reach = |t| kms_failure(CallError::Transport(t)).reach;
        assert_eq!(
            reach(TransportError::NotSent("x".into())),
            KmsReach::NotReached
        );
        assert_eq!(
            reach(TransportError::MaybeSent("x".into())),
            KmsReach::MaybeReached
        );
        assert_eq!(
            reach(TransportError::TooLarge { declared: Some(9) }),
            KmsReach::MaybeReached
        );
        assert_eq!(
            kms_failure(CallError::Sign(crate::sigv4::SignError::Clock)).reach,
            KmsReach::NotReached
        );
        // MalformedReply is never one of unseal_first's skip codes.
        assert!(!box_attest_seal::boxkeys::FILE_REFUSAL_CODES.contains(&MALFORMED_REPLY));
    }
}

#[cfg(test)]
mod audit {
    use super::*;
    use crate::audit_fake::*;
    use box_attest_seal::seal::Recipient as SR;

    const N: &str = "0123456789abcdef0123456789abcdef";
    const ARN: &str = "arn:aws:kms:eu-central-1:111122223333:key/k";

    #[test]
    fn gap_malformed_without_request_id_is_maybe_reached() {
        let f = kms_failure(CallError::Malformed {
            request_id: None,
            what: "x".into(),
        });
        assert_eq!(
            (f.reach, f.code.as_deref(), f.request_id),
            (KmsReach::MaybeReached, Some(MALFORMED_REPLY), None)
        );
    }

    #[test]
    fn gap_port_end_to_end() {
        let e = ep("kms");
        let ctx = BTreeMap::new();
        // Success: nonce in UA, request id carried.
        let q = Q::new(vec![Ok(resp(
            200,
            &[("x-amzn-requestid", "r-ok")],
            &format!(
                r#"{{"KeyId":"{ARN}","CiphertextBlob":"AQ==","CiphertextForRecipient":"Ag=="}}"#
            ),
        ))]);
        let k = Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        };
        let r = run(KmsRecipientPort::generate_data_key(
            &k,
            ARN,
            &ctx,
            SR {
                attestation_document: b"d",
            },
            N,
        ))
        .unwrap();
        assert_eq!(r.request_id, "r-ok");
        assert_eq!(
            hdr(&q.seen()[0], "user-agent"),
            Some(format!("{} nonce/{N}", crate::kms::USER_AGENT).as_str())
        );
        // AWS error → Answered with code.
        let q = Q::new(vec![Ok(resp(
            400,
            &[("x-amzn-requestid", "r-e")],
            r#"{"__type":"AccessDeniedException"}"#,
        ))]);
        let k = Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        };
        let f = run(KmsRecipientPort::decrypt(
            &k,
            ARN,
            b"c",
            &ctx,
            SR {
                attestation_document: b"d",
            },
            N,
        ))
        .unwrap_err();
        assert_eq!(
            (f.reach, f.code.as_deref(), f.request_id.as_deref()),
            (
                KmsReach::Answered,
                Some("AccessDeniedException"),
                Some("r-e")
            )
        );
        // 2xx with a Plaintext → MalformedReply, Answered (never a skip code).
        let q = Q::new(vec![Ok(resp(
            200,
            &[("x-amzn-requestid", "r-p")],
            &format!(r#"{{"KeyId":"{ARN}","Plaintext":"AQ==","CiphertextForRecipient":"Ag=="}}"#),
        ))]);
        let k = Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        };
        let f = run(KmsRecipientPort::decrypt(
            &k,
            ARN,
            b"c",
            &ctx,
            SR {
                attestation_document: b"d",
            },
            N,
        ))
        .unwrap_err();
        assert_eq!(
            (f.reach, f.code.as_deref()),
            (KmsReach::Answered, Some(MALFORMED_REPLY))
        );
        // No session → NotReached, nothing sent.
        let q = Q::bodies(&[]);
        let k = Kms {
            http: &q,
            session: &Sess(false),
            endpoint: &e,
        };
        let f = run(KmsRecipientPort::decrypt(
            &k,
            ARN,
            b"c",
            &ctx,
            SR {
                attestation_document: b"d",
            },
            N,
        ))
        .unwrap_err();
        assert_eq!(f.reach, KmsReach::NotReached);
        assert!(q.seen().is_empty());
        // Bad nonce → NotReached, nothing sent.
        let k = Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        };
        let f = run(KmsRecipientPort::decrypt(
            &k,
            ARN,
            b"c",
            &ctx,
            SR {
                attestation_document: b"d",
            },
            "x",
        ))
        .unwrap_err();
        assert_eq!(f.reach, KmsReach::NotReached);
        assert!(q.seen().is_empty());
        // 200 without a request id → MaybeReached.
        let q = Q::new(vec![Ok(resp(200, &[], "{}"))]);
        let k = Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        };
        let f = run(KmsRecipientPort::decrypt(
            &k,
            ARN,
            b"c",
            &ctx,
            SR {
                attestation_document: b"d",
            },
            N,
        ))
        .unwrap_err();
        assert_eq!((f.reach, f.request_id), (KmsReach::MaybeReached, None));
    }
}

#[cfg(test)]
mod kms_signer_tests {
    use super::*;
    use crate::audit_fake::*;
    use box_ex_core::ports::{KmsError, KmsSigner, MacAlg, SignAlg};
    use pb_formats::record::KmsOp;
    use serde_json::json;

    const ARN: &str = "arn:aws:kms:eu-central-1:111122223333:key/ex1";

    fn signed(alg: &str) -> String {
        json!({"KeyId": ARN, "Signature": "AQID", "SigningAlgorithm": alg}).to_string()
    }

    // Sign/GenerateMac: the receipt names the op, AWS's request id and the very nonce sent in the
    // User-Agent; every call draws a fresh nonce (FORMATS §61.1, §61.10).
    #[test]
    fn receipts_carry_request_id_and_sent_nonce() {
        let q = Q::new(vec![
            Ok(resp(
                200,
                &[("x-amzn-requestid", "rid-1")],
                &signed("ED25519_SHA_512"),
            )),
            Ok(resp(
                200,
                &[("x-amzn-requestid", "rid-2")],
                &signed("ED25519_SHA_512"),
            )),
            Ok(resp(
                200,
                &[("x-amzn-requestid", "rid-3")],
                &json!({"KeyId": ARN, "Mac": base64_32(), "MacAlgorithm": "HMAC_SHA_256"})
                    .to_string(),
            )),
        ]);
        let e = ep("kms");
        let k = Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        };
        let (sig, r1) = run(KmsSigner::sign(&k, ARN, SignAlg::Ed25519, b"m")).unwrap();
        let (_, r2) = run(KmsSigner::sign(&k, ARN, SignAlg::Ed25519, b"m")).unwrap();
        let (mac, r3) = run(KmsSigner::generate_mac(&k, ARN, MacAlg::HmacSha256, b"m")).unwrap();
        assert_eq!((sig, mac.len()), (vec![1, 2, 3], 32));
        assert_eq!((r1.op, r1.aws_request_id.as_str()), (KmsOp::Sign, "rid-1"));
        assert_eq!(
            (r3.op, r3.aws_request_id.as_str()),
            (KmsOp::GenerateMac, "rid-3")
        );
        assert_ne!(r1.client_nonce, r2.client_nonce, "fresh nonce per call");
        let seen = q.seen();
        for (req, r) in seen.iter().zip([&r1, &r2, &r3]) {
            assert_eq!(
                hdr(req, "user-agent"),
                Some(format!("caphub-box-aws/0.1 nonce/{}", r.client_nonce).as_str())
            );
        }
        let body: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
        assert_eq!(
            (
                body["SigningAlgorithm"].as_str(),
                body["MessageType"].as_str()
            ),
            (Some("ED25519_SHA_512"), Some("RAW"))
        );
    }

    fn base64_32() -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode([7u8; 32])
    }

    // The agreed error mapping, with the sent nonce in every receipt.
    #[test]
    fn error_mapping() {
        let e = ep("kms");
        let one = |r: Result<crate::http::AwsResponse, TransportError>| {
            let q = Q::new(vec![r]);
            let k = Kms {
                http: &q,
                session: &Sess(true),
                endpoint: &e,
            };
            let out = run(KmsSigner::sign(&k, ARN, SignAlg::EcdsaSha256, b"m"));
            let ua = q
                .seen()
                .first()
                .and_then(|s| hdr(s, "user-agent").map(str::to_string));
            (out, ua)
        };
        let nonce_of = |ua: &Option<String>| {
            ua.as_deref()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_string()
        };

        let (r, ua) = one(Ok(resp(
            400,
            &[("x-amzn-requestid", "rid-e")],
            r#"{"__type":"KMSInvalidStateException","message":"x"}"#,
        )));
        match r {
            Err(KmsError::Failed { receipt, code }) => {
                assert_eq!(
                    (code.as_str(), receipt.aws_request_id.as_str()),
                    ("KMSInvalidStateException", "rid-e")
                );
                assert_eq!(receipt.client_nonce, nonce_of(&ua));
            }
            other => panic!("{other:?}"),
        }
        let (r, _) = one(Ok(resp(
            200,
            &[("x-amzn-requestid", "rid-m")],
            r#"{"KeyId":"x"}"#,
        )));
        assert!(
            matches!(r, Err(KmsError::Failed { ref code, .. }) if code == MALFORMED_REPLY),
            "{r:?}"
        );
        let (r, ua) = one(Ok(resp(200, &[], &signed("ECDSA_SHA_256"))));
        match r {
            Err(KmsError::MaybeReached { receipt, .. }) => {
                assert_eq!(
                    (receipt.aws_request_id.as_str(), receipt.client_nonce),
                    ("", nonce_of(&ua))
                );
            }
            other => panic!("no request id: {other:?}"),
        }
        let (r, _) = one(Err(TransportError::MaybeSent("reset".into())));
        assert!(matches!(r, Err(KmsError::MaybeReached { .. })), "{r:?}");
        let (r, _) = one(Err(TransportError::TooLarge { declared: None }));
        assert!(matches!(r, Err(KmsError::MaybeReached { .. })), "{r:?}");
        let (r, _) = one(Err(TransportError::NotSent("refused".into())));
        assert!(matches!(r, Err(KmsError::NotReached(_))), "{r:?}");
        // FORMATS §61.1: an AWS error without a request id is MaybeReached ("" plus the nonce).
        let (r, ua) = one(Ok(resp(504, &[], "")));
        match r {
            Err(KmsError::MaybeReached { receipt, reason }) => {
                assert_eq!(receipt.aws_request_id, "");
                assert!(reason.contains("Http504"), "{reason}");
                assert_eq!(receipt.client_nonce, nonce_of(&ua));
            }
            other => panic!("{other:?}"),
        }
        // GenerateMac maps through the same function.
        let q = Q::new(vec![Err(TransportError::MaybeSent("reset".into()))]);
        let k = Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        };
        let r = run(KmsSigner::generate_mac(&k, ARN, MacAlg::HmacSha256, b"m"));
        assert!(
            matches!(r, Err(KmsError::MaybeReached { ref receipt, .. }) if receipt.op == KmsOp::GenerateMac),
            "{r:?}"
        );
        // NOTE-1: only a full KMS key ARN is accepted; nothing is sent otherwise.
        for bad in [
            "alias/ex",
            "1234abcd-12ab",
            "arn:aws:kms:eu-central-1:111122223333:alias/x",
            "arn:aws:s3:::b/k",
            "",
        ] {
            let q = Q::new(vec![]);
            let k = Kms {
                http: &q,
                session: &Sess(true),
                endpoint: &e,
            };
            assert!(
                matches!(
                    run(KmsSigner::sign(&k, bad, SignAlg::Ed25519, b"m")),
                    Err(KmsError::NotReached(_))
                ),
                "{bad}"
            );
            assert!(
                matches!(
                    run(KmsSigner::generate_mac(&k, bad, MacAlg::HmacSha256, b"m")),
                    Err(KmsError::NotReached(_))
                ),
                "{bad}"
            );
            assert!(q.seen().is_empty());
        }
        // Over KMS's RAW limit: refused before anything is sent.
        let q = Q::new(vec![]);
        let k = Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        };
        let r = run(KmsSigner::sign(
            &k,
            ARN,
            SignAlg::RsaPkcs1Sha256,
            &[0u8; 4097],
        ));
        assert!(matches!(r, Err(KmsError::NotReached(_))));
        assert!(q.seen().is_empty());
    }
}

#[cfg(test)]
mod sealed_fetch_tests {
    use super::*;
    use crate::client::ReplyMeta;
    use crate::http::AwsError;
    use crate::s3::Object;
    use aws_lc_rs::digest::{digest, SHA256};
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use box_attest_seal::boxkeys::CandidateFile as F;
    use pb_formats::envelope::{SealContext, SealedBoxKeys};
    use pb_formats::B64u;

    fn obj(body: Vec<u8>, sum: Option<String>) -> Result<Object, CallError> {
        Ok(Object {
            body,
            version_id: Some("v1".into()),
            etag: None,
            checksum_sha256: sum,
            checksum_type: Some("FULL_OBJECT".into()),
            meta: ReplyMeta {
                request_id: "r".into(),
                server_time_ms: Some(1),
            },
        })
    }

    fn aws(status: u16, code: &str) -> Result<Object, CallError> {
        Err(CallError::Aws(AwsError {
            status,
            request_id: Some("r".into()),
            code: code.into(),
            message: String::new(),
        }))
    }

    fn kind(f: &F) -> &'static str {
        match f {
            F::Parsed(_) => "parsed",
            F::ObjectFault(_) => "skip",
            F::Transient(_) => "stop",
        }
    }

    // FORMATS §67.7: one case per row of the skip/stop table.
    #[test]
    fn download_status_classifies_skip_vs_stop() {
        let good = serde_json::to_vec(&SealedBoxKeys {
            v: 1,
            alg: "AES-256-GCM".into(),
            kms_key_arn: "arn:aws:kms:eu-central-1:111122223333:key/k".into(),
            encrypted_data_key: B64u::encode(b"blob"),
            nonce: B64u::encode(&[0u8; 12]),
            context: SealContext {
                kind: "box-seal".into(),
                pcr0: "05".repeat(48),
            },
            ciphertext: B64u::encode(&[1u8; 32]),
        })
        .unwrap();
        let sum = |b: &[u8]| Some(B64.encode(digest(&SHA256, b).as_ref()));
        let cases: Vec<(&str, Result<Object, CallError>, &str)> = vec![
            ("parsed", obj(good.clone(), None), "parsed"),
            (
                "parsed with checksum",
                obj(good.clone(), sum(&good)),
                "parsed",
            ),
            (
                "checksum mismatch",
                obj(good.clone(), sum(b"other")),
                "stop",
            ),
            (
                "composite checksum (planted multipart)",
                obj(good.clone(), sum(&good)).map(|mut o| {
                    o.checksum_type = Some("COMPOSITE".into());
                    o
                }),
                "skip",
            ),
            (
                "no checksum type",
                obj(good.clone(), sum(&good)).map(|mut o| {
                    o.checksum_type = None;
                    o
                }),
                "parsed",
            ),
            ("unparseable", obj(b"{not json".to_vec(), None), "skip"),
            (
                "duplicate key",
                obj(br#"{"v":1,"v":1}"#.to_vec(), None),
                "skip",
            ),
            ("400 SSE-C", aws(400, "InvalidRequest"), "skip"),
            ("400 ExpiredToken", aws(400, "ExpiredToken"), "stop"),
            ("400 InvalidToken", aws(400, "InvalidToken"), "stop"),
            (
                "400 AuthorizationHeaderMalformed",
                aws(400, "AuthorizationHeaderMalformed"),
                "stop",
            ),
            ("400 RequestTimeout", aws(400, "RequestTimeout"), "stop"),
            ("404 NoSuchVersion", aws(404, "NoSuchVersion"), "skip"),
            ("404 NoSuchBucket", aws(404, "NoSuchBucket"), "stop"),
            ("404", aws(404, "NoSuchKey"), "skip"),
            ("403", aws(403, "AccessDenied"), "stop"),
            ("409", aws(409, "Conflict"), "stop"),
            ("412", aws(412, "PreconditionFailed"), "stop"),
            ("500", aws(500, "InternalError"), "stop"),
            ("503 throttled", aws(503, "SlowDown"), "stop"),
            (
                "timeout",
                Err(CallError::Transport(TransportError::MaybeSent(
                    "timeout".into(),
                ))),
                "stop",
            ),
            (
                "not sent",
                Err(CallError::Transport(TransportError::NotSent("dns".into()))),
                "stop",
            ),
            (
                "declared over cap",
                Err(CallError::Transport(TransportError::TooLarge {
                    declared: Some(1 << 20),
                })),
                "skip",
            ),
            (
                "undeclared over cap",
                Err(CallError::Transport(TransportError::TooLarge {
                    declared: None,
                })),
                "stop",
            ),
            (
                "malformed 2xx",
                Err(CallError::Malformed {
                    request_id: Some("r".into()),
                    what: "x".into(),
                }),
                "stop",
            ),
        ];
        for (name, got, want) in cases {
            assert_eq!(kind(&classify_sealed_fetch(got)), want, "{name}");
        }
    }
}
