//! box-aws KMS and S3 for box-attest-seal and the signer.
//!
//! Owner: caphub-box-attestation-seal-9a. See [`super`] for the rules.
//!
//! Duties (box-main acceptance list, STATUS.md):
//! - box-attest-seal's KmsRecipientPort is box-aws `Kms` over [`super::BoxDeps::aws`], so §64.5's Date is a TLS reply.
//! - The sealing key's ARN comes from `find_sealing_key` (§71.32), never an alias.
//! - The KmsSigner gets key ARNs only and is driven to completion. A KMS error with no request id is MaybeReached.
//! - S3 has `expected_bucket_owner` = `config.aws.account_id` (§71.16).
//!
//! What this file provides: [`KmsS3`], built once per session from [`super::BoxDeps`] and the session that signs
//! (the box's `BoxSession`, or the door's `BootstrapSession` for the sealed-keys step). It hands out:
//! - [`KmsS3::kms`]: box-aws `Kms` over `BoxDeps::aws`. box-aws already implements box-attest-seal's
//!   `KmsRecipientPort` and box-ex's `KmsSigner` on it, with exactly the rules above: one attempt per call with a
//!   fresh client nonce, never retried, full key ARNs only, an AWS error without a request id mapped to
//!   `MaybeReached`. Callers await those futures to completion (no timeout or `select!`; [`super`]).
//! - [`KmsS3::sealed_s3`]: box-aws `S3` for the sealed-files bucket, virtual-hosted, with the account as expected
//!   bucket owner on every request.
//! - [`KmsS3::reads`]: box-aws `AwsReads` (KMS, IAM, Roles Anywhere) for box-awsrules' checks and §71.32's
//!   `find_sealing_key`.
//!
//! Endpoints are built once from the image config and checked here, so a bad host fails at construction rather
//! than at first use. This file reads no clock: everything time-dependent happens inside box-aws and box-attest-seal
//! from AWS replies.

use box_aws::client::{Endpoint, Session};
use box_aws::kms::Kms;
use box_aws::reads::AwsReads;
use box_aws::s3::S3;
use box_aws::sigv4::Scope;

use super::BoxDeps;
use crate::aws_http::BoxAwsHttp;
use crate::config::AwsConfig;

/// IAM is a global service: SigV4 scope `us-east-1` in the commercial partition (box-aws `reads`).
const IAM_REGION: &str = "us-east-1";

/// Why the AWS endpoints couldn't be built from the image config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointError(pub String);

impl std::fmt::Display for EndpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AWS endpoint config: {}", self.0)
    }
}

impl std::error::Error for EndpointError {}

/// The box's AWS endpoints, from the measured image config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub kms: Endpoint,
    pub iam: Endpoint,
    pub roles_anywhere: Endpoint,
    /// The sealed-files (signing) bucket: virtual-hosted on AWS; path-style on the local stand-in's one host.
    pub sealed_bucket: Endpoint,
    pub sealed_path_style_bucket: Option<String>,
    /// The box's own account (12 digits): the sealed bucket's expected owner (§71.16).
    pub account_id: String,
}

/// A lowercase DNS name (also used for a path-style bucket name).
fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && !h.starts_with('.')
        && !h.ends_with('.')
        && !h.contains("..")
}

/// The local stand-in's single AWS host (aws-gate), allowed only in `local-standin` builds (§64.9).
fn standin_host(h: &str) -> bool {
    cfg!(feature = "local-standin") && h == crate::config::STANDIN_AWS_HOST
}

impl Endpoints {
    /// From the image config: KMS, IAM and Roles Anywhere hosts, and the signing bucket as box-main's config builds
    /// it ([`AwsConfig::signing_bucket`]).
    pub fn from_config(aws: &AwsConfig) -> Result<Self, EndpointError> {
        let b = aws.signing_bucket();
        Self::from_parts(
            &aws.region,
            &aws.account_id,
            &aws.kms_host,
            &aws.iam_host,
            &aws.roles_anywhere_host,
            &b.endpoint.host,
            b.path_style_bucket.as_deref(),
        )
    }

    /// Checked construction. On AWS the hosts are pinned exactly: `kms.<region>.amazonaws.com`,
    /// `iam.amazonaws.com`, `rolesanywhere.<region>.amazonaws.com`, and a virtual-hosted
    /// `<bucket>.s3.<region>.amazonaws.com` with no path-style bucket. In `local-standin` builds the stand-in host
    /// `aws` is accepted for each, and the bucket is then path-style and must be named. The account is 12 digits.
    pub fn from_parts(
        region: &str,
        account_id: &str,
        kms_host: &str,
        iam_host: &str,
        roles_anywhere_host: &str,
        sealed_host: &str,
        sealed_path_style_bucket: Option<&str>,
    ) -> Result<Self, EndpointError> {
        if region.is_empty()
            || !region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(EndpointError(format!("region {region:?}")));
        }
        if account_id.len() != 12 || !account_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(EndpointError("account_id is not 12 digits".into()));
        }
        for (name, h, want) in [
            ("kms_host", kms_host, format!("kms.{region}.amazonaws.com")),
            ("iam_host", iam_host, "iam.amazonaws.com".to_string()),
            (
                "roles_anywhere_host",
                roles_anywhere_host,
                format!("rolesanywhere.{region}.amazonaws.com"),
            ),
        ] {
            if h != want && !standin_host(h) {
                return Err(EndpointError(format!("{name} {h:?} is not {want}")));
            }
        }
        let path_bucket = match sealed_path_style_bucket {
            Some(b) if standin_host(sealed_host) && !b.is_empty() && host_ok(b) => Some(b.to_string()),
            None if !standin_host(sealed_host) => {
                let suffix = format!(".s3.{region}.amazonaws.com");
                let label = sealed_host.strip_suffix(&suffix).unwrap_or("");
                if label.is_empty() || !host_ok(sealed_host) {
                    return Err(EndpointError(format!(
                        "sealed bucket host {sealed_host:?} is not <bucket>{suffix}"
                    )));
                }
                None
            }
            _ => {
                return Err(EndpointError(format!(
                    "sealed bucket: host {sealed_host:?} with path-style bucket {sealed_path_style_bucket:?}"
                )))
            }
        };
        let ep = |host: &str, region: &str, service: &str| Endpoint {
            host: host.to_string(),
            scope: Scope {
                region: region.to_string(),
                service: service.to_string(),
            },
        };
        Ok(Endpoints {
            kms: ep(kms_host, region, "kms"),
            iam: ep(iam_host, IAM_REGION, "iam"),
            roles_anywhere: ep(roles_anywhere_host, region, "rolesanywhere"),
            sealed_bucket: ep(sealed_host, region, "s3"),
            sealed_path_style_bucket: path_bucket,
            account_id: account_id.to_string(),
        })
    }
}

/// KMS and S3 over the box's shared AWS client, signed by `session`.
pub struct KmsS3<'a, S, H = BoxAwsHttp> {
    http: &'a H,
    session: &'a S,
    endpoints: Endpoints,
    /// Makes the Recipient attestation for `IntakeKms::passphrase_data_key` (box-attest-seal). Set with
    /// [`KmsS3::with_attester`]; without it that call is refused unsent.
    attester: Option<&'a (dyn box_attest_seal::attest::Attester + Sync)>,
}

impl<'a, S: Session> KmsS3<'a, S, BoxAwsHttp> {
    /// One per session. `session` is the box's `BoxSession`, or the door's `BootstrapSession` for the sealed-keys
    /// step (§63).
    pub fn new(deps: &'a BoxDeps, session: &'a S) -> Result<Self, EndpointError> {
        Ok(KmsS3 {
            http: &deps.aws,
            session,
            endpoints: Endpoints::from_config(&deps.config.aws)?,
            attester: None,
        })
    }
}

impl<'a, S: Session, H: box_aws::http::AwsHttp> KmsS3<'a, S, H> {
    /// Over any box-aws `AwsHttp` (tests; the box uses [`KmsS3::new`] / [`KmsS3::boxed`]).
    pub fn from_parts(http: &'a H, session: &'a S, endpoints: Endpoints) -> Self {
        KmsS3 {
            http,
            session,
            endpoints,
            attester: None,
        }
    }

    /// The attester for Recipient requests made through this adapter (keys-intake's passphrase data key).
    pub fn with_attester(
        mut self,
        attester: &'a (dyn box_attest_seal::attest::Attester + Sync),
    ) -> Self {
        self.attester = Some(attester);
        self
    }

    /// box-aws `Kms`: box-attest-seal's `KmsRecipientPort` and box-ex's `KmsSigner`. Only call it with key ARNs:
    /// the sealing key's from §71.32's `find_sealing_key`, exchange keys from their KeyRecords.
    pub fn kms(&self) -> Kms<'_, H, S> {
        Kms {
            http: self.http,
            session: self.session,
            endpoint: &self.endpoints.kms,
        }
    }

    /// box-aws `S3` for the sealed-files bucket (virtual-hosted), expected owner = the box's account (§71.16).
    pub fn sealed_s3(&self) -> S3<'_, H, S> {
        S3 {
            http: self.http,
            session: self.session,
            endpoint: &self.endpoints.sealed_bucket,
            path_style_bucket: self.endpoints.sealed_path_style_bucket.as_deref(),
            expected_bucket_owner: &self.endpoints.account_id,
        }
    }

    /// box-aws `AwsReads` for box-awsrules (settings checks, §71.32's `find_sealing_key`).
    pub fn reads(&self) -> AwsReads<'_, H, S> {
        AwsReads {
            http: self.http,
            session: self.session,
            kms: &self.endpoints.kms,
            iam: &self.endpoints.iam,
            ra: &self.endpoints.roles_anywhere,
        }
    }

    pub fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }
}

impl<'a> KmsS3<'a, crate::session::BoxSession> {
    /// The box role's calls, signed by [`BoxDeps::session`].
    pub fn boxed(deps: &'a BoxDeps) -> Result<Self, EndpointError> {
        Ok(Self::new(deps, &deps.session)?.with_attester(&*deps.attester))
    }
}

impl<S: Session, H: box_aws::http::AwsHttp> KmsS3<'_, S, H> {
    /// §71.32: resolve `alias/pb/sealing/<own_pcr0>` and check the key (origin, spec, region and account, exact
    /// policy for exactly this PCR0) with DescribeKey and GetKeyPolicy only, which the door role may call. Use the
    /// returned ARN for GenerateDataKey/Decrypt and as `Expectations::sealing_key_arn`, never the alias.
    pub async fn find_sealing_key(
        &self,
        exp: &box_awsrules::check::Expectations,
        own_pcr0: &str,
    ) -> Result<String, box_awsrules::check::Refusal> {
        box_awsrules::check::find_sealing_key(&self.reads(), exp, own_pcr0).await
    }
}

// ---- keys-intake's IntakeKms over box-aws Kms (keys-passkeys-d3's trait in adapters/intake.rs) ----
// Every call is one box-aws attempt with the caller's fresh nonce; errors pass through unchanged (intake.rs maps
// CallError to KmsError). A local failure before sending is Transport(NotSent); one after KMS answered is Malformed
// with the request id kept.

fn not_sent(what: &str) -> box_aws::http::CallError {
    box_aws::http::CallError::Transport(box_aws::http::TransportError::NotSent(what.into()))
}

impl<S: Session + Sync, H: box_aws::http::AwsHttp> super::intake::IntakeKms for KmsS3<'_, S, H> {
    async fn create_key(
        &self,
        key_spec: &str,
        key_usage: &str,
        origin_external: bool,
        policy: &str,
        tags: &[(String, String)],
        client_nonce: &str,
    ) -> Result<(String, String), box_aws::http::CallError> {
        let (arn, meta) = self
            .kms()
            .create_key(
                key_spec,
                key_usage,
                origin_external,
                policy,
                tags,
                client_nonce,
            )
            .await?;
        Ok((arn, meta.request_id))
    }

    async fn get_public_key(
        &self,
        arn: &str,
        client_nonce: &str,
    ) -> Result<(Vec<u8>, String), box_aws::http::CallError> {
        let (spki, meta) = self.kms().get_public_key(arn, client_nonce).await?;
        Ok((spki, meta.request_id))
    }

    async fn get_parameters_for_import(
        &self,
        arn: &str,
        wrapping_algorithm: &str,
        client_nonce: &str,
    ) -> Result<(Vec<u8>, Vec<u8>, String), box_aws::http::CallError> {
        let (pk, token, meta) = self
            .kms()
            .get_parameters_for_import(arn, wrapping_algorithm, client_nonce)
            .await?;
        Ok((pk, token, meta.request_id))
    }

    async fn import_key_material(
        &self,
        arn: &str,
        import_token: &[u8],
        encrypted_key_material: &[u8],
        client_nonce: &str,
    ) -> Result<String, box_aws::http::CallError> {
        let meta = self
            .kms()
            .import_key_material(arn, import_token, encrypted_key_material, client_nonce)
            .await?;
        Ok(meta.request_id)
    }

    async fn schedule_key_deletion(
        &self,
        arn: &str,
        client_nonce: &str,
    ) -> Result<String, box_aws::http::CallError> {
        Ok(self
            .kms()
            .schedule_key_deletion(arn, client_nonce)
            .await?
            .request_id)
    }

    async fn generate_mac(
        &self,
        arn: &str,
        mac_algorithm: &str,
        message: &[u8],
        client_nonce: &str,
    ) -> Result<(Vec<u8>, String), box_aws::http::CallError> {
        let alg = match mac_algorithm {
            "HMAC_SHA_256" => box_aws::kms::MacAlgorithm::HmacSha256,
            "HMAC_SHA_512" => box_aws::kms::MacAlgorithm::HmacSha512,
            _ => return Err(not_sent("unsupported MAC algorithm")),
        };
        let m = self
            .kms()
            .generate_mac(arn, alg, message, client_nonce)
            .await?;
        Ok((m.mac, m.meta.request_id))
    }

    async fn passphrase_data_key(
        &self,
        arn: &str,
        context: &[(String, String)],
        client_nonce: &str,
    ) -> Result<(keys_intake::ports::PassphraseDataKey, String), box_aws::http::CallError> {
        let attester = self
            .attester
            .ok_or_else(|| not_sent("no attester for the Recipient"))?;
        let ctx: std::collections::BTreeMap<String, String> = context.iter().cloned().collect();
        if ctx.len() != context.len() {
            return Err(not_sent("duplicate encryption-context key"));
        }
        // A one-time RSA key, attested; KMS returns the data key only inside CiphertextForRecipient.
        let rk = box_attest_seal::seal::RecipientKey::generate()
            .map_err(|_| not_sent("recipient key"))?;
        let doc = rk
            .attestation_document(attester)
            .map_err(|_| not_sent("attestation document"))?;
        let r = self
            .kms()
            .generate_data_key_for_recipient(
                arn,
                &ctx,
                box_aws::kms::Recipient {
                    attestation_document: &doc,
                },
                client_nonce,
            )
            .await?;
        let answered = |what: &str| box_aws::http::CallError::Malformed {
            request_id: Some(r.meta.request_id.clone()),
            what: what.into(),
        };
        let plaintext =
            box_attest_seal::cms::open_ciphertext_for_recipient(&rk, &r.ciphertext_for_recipient)
                .map_err(|_| answered("CiphertextForRecipient did not open"))?;
        if plaintext.len() != 32 {
            return Err(answered("data key is not 32 bytes"));
        }
        Ok((
            keys_intake::ports::PassphraseDataKey {
                plaintext,
                encrypted_data_key: r.ciphertext_blob,
                kms_key_arn: arn.to_string(),
            },
            r.meta.request_id,
        ))
    }

    /// Decrypt (Recipient) of a stored passphrase data key under `arn` and `context`, opened with a one-time
    /// attested RecipientKey. Same refusal and error rules as [`Self::passphrase_data_key`].
    async fn decrypt_passphrase_data_key(
        &self,
        arn: &str,
        encrypted_data_key: &[u8],
        context: &[(String, String)],
        client_nonce: &str,
    ) -> Result<(keys_intake::ports::PassphraseDataKey, String), box_aws::http::CallError> {
        let attester = self
            .attester
            .ok_or_else(|| not_sent("no attester for the Recipient"))?;
        let ctx: std::collections::BTreeMap<String, String> = context.iter().cloned().collect();
        if ctx.len() != context.len() {
            return Err(not_sent("duplicate encryption-context key"));
        }
        if encrypted_data_key.is_empty() {
            return Err(not_sent("empty encrypted data key"));
        }
        let rk = box_attest_seal::seal::RecipientKey::generate()
            .map_err(|_| not_sent("recipient key"))?;
        let doc = rk
            .attestation_document(attester)
            .map_err(|_| not_sent("attestation document"))?;
        let r = self
            .kms()
            .decrypt_for_recipient(
                arn,
                encrypted_data_key,
                &ctx,
                box_aws::kms::Recipient {
                    attestation_document: &doc,
                },
                client_nonce,
            )
            .await?;
        let answered = |what: &str| box_aws::http::CallError::Malformed {
            request_id: Some(r.meta.request_id.clone()),
            what: what.into(),
        };
        let plaintext =
            box_attest_seal::cms::open_ciphertext_for_recipient(&rk, &r.ciphertext_for_recipient)
                .map_err(|_| answered("CiphertextForRecipient did not open"))?;
        if plaintext.len() != 32 {
            return Err(answered("data key is not 32 bytes"));
        }
        Ok((
            keys_intake::ports::PassphraseDataKey {
                plaintext,
                encrypted_data_key: encrypted_data_key.to_vec(),
                kms_key_arn: arn.to_string(),
            },
            r.meta.request_id,
        ))
    }

    async fn describe_key_state(
        &self,
        arn: &str,
        client_nonce: &str,
    ) -> Result<String, box_aws::http::CallError> {
        Ok(self.kms().describe_key_state(arn, client_nonce).await?.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KMS: &str = "kms.eu-central-1.amazonaws.com";
    const IAM: &str = "iam.amazonaws.com";
    const RA: &str = "rolesanywhere.eu-central-1.amazonaws.com";
    const SEALED: &str = "pb-signing.s3.eu-central-1.amazonaws.com";

    fn parts(
        region: &str,
        account: &str,
        kms: &str,
        iam: &str,
        ra: &str,
        sealed: &str,
    ) -> Result<Endpoints, EndpointError> {
        Endpoints::from_parts(region, account, kms, iam, ra, sealed, None)
    }

    #[test]
    fn endpoints_from_parts() {
        let e = parts("eu-central-1", "111122223333", KMS, IAM, RA, SEALED).unwrap();
        assert_eq!(
            (
                e.kms.host.as_str(),
                e.kms.scope.region.as_str(),
                e.kms.scope.service.as_str()
            ),
            (KMS, "eu-central-1", "kms")
        );
        assert_eq!(
            (e.iam.scope.region.as_str(), e.iam.scope.service.as_str()),
            ("us-east-1", "iam")
        );
        assert_eq!(e.roles_anywhere.scope.service, "rolesanywhere");
        assert_eq!(
            (
                e.sealed_bucket.host.as_str(),
                e.sealed_bucket.scope.service.as_str()
            ),
            (SEALED, "s3")
        );
        assert_eq!(e.account_id, "111122223333");
    }

    // kms() is box-attest-seal's KMS port (box-aws implements it on Kms): checked at compile time.
    #[allow(dead_code)]
    fn kms_is_the_recipient_port<S: Session>(k: &KmsS3<'_, S>) {
        fn port<T: box_attest_seal::seal::KmsRecipientPort>(_: &T) {}
        port(&k.kms());
    }

    // Hosts are pinned exactly on AWS; the stand-in host and a path-style bucket only in
    // local-standin builds, and then the bucket must be named.
    #[test]
    fn hosts_pinned_and_standin_only_in_standin_builds() {
        let p = |kms: &str, sealed: &str, bucket: Option<&str>| {
            Endpoints::from_parts("eu-central-1", "111122223333", kms, IAM, RA, sealed, bucket)
        };
        assert!(
            p("kms.us-east-1.amazonaws.com", SEALED, None).is_err(),
            "other region"
        );
        assert!(p("kms.eu-central-1.amazonaws.com.evil.example", SEALED, None).is_err());
        assert!(
            p(KMS, SEALED, Some("pb-signing")).is_err(),
            "path-style on AWS"
        );
        let standin = p("aws", "aws", Some("box-ex-signing"));
        assert_eq!(standin.is_ok(), cfg!(feature = "local-standin"));
        if let Ok(e) = standin {
            assert_eq!(
                e.sealed_path_style_bucket.as_deref(),
                Some("box-ex-signing")
            );
        }
        assert!(
            p("aws", "aws", None).is_err(),
            "stand-in bucket must be named"
        );
    }

    #[test]
    fn bad_config_refused() {
        for (why, r) in [
            (
                "account",
                parts("eu-central-1", "1234", KMS, IAM, RA, SEALED),
            ),
            ("region", parts("EU", "111122223333", KMS, IAM, RA, SEALED)),
            (
                "kms host case",
                parts(
                    "eu-central-1",
                    "111122223333",
                    "KMS.example",
                    IAM,
                    RA,
                    SEALED,
                ),
            ),
            (
                "empty iam",
                parts("eu-central-1", "111122223333", KMS, "", RA, SEALED),
            ),
            (
                "dots",
                parts("eu-central-1", "111122223333", KMS, IAM, "a..b", SEALED),
            ),
            (
                "path-style bucket",
                parts(
                    "eu-central-1",
                    "111122223333",
                    KMS,
                    IAM,
                    RA,
                    "s3.eu-central-1.amazonaws.com",
                ),
            ),
            (
                "other region",
                parts(
                    "eu-central-1",
                    "111122223333",
                    KMS,
                    IAM,
                    RA,
                    "b.s3.us-east-1.amazonaws.com",
                ),
            ),
            (
                "no bucket label",
                parts(
                    "eu-central-1",
                    "111122223333",
                    KMS,
                    IAM,
                    RA,
                    ".s3.eu-central-1.amazonaws.com",
                ),
            ),
        ] {
            assert!(r.is_err(), "{why}");
        }
    }

    // ---- IntakeKms over a scripted AwsHttp ----

    use super::super::intake::IntakeKms;
    use box_aws::http::{AwsHttp, AwsResponse, CallError, TransportError};
    use box_aws::sigv4::{Credentials, SignedRequest};
    use std::sync::Mutex;

    struct Http {
        reply: Mutex<Option<AwsResponse>>,
        seen: Mutex<Vec<SignedRequest>>,
    }
    impl AwsHttp for Http {
        async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
            self.seen.lock().unwrap().push(req);
            Ok(self.reply.lock().unwrap().take().expect("one call"))
        }
    }
    fn http(body: serde_json::Value) -> Http {
        Http {
            reply: Mutex::new(Some(AwsResponse {
                status: 200,
                headers: vec![
                    ("x-amzn-requestid".into(), "rid-1".into()),
                    ("date".into(), "Sun, 30 Aug 2015 12:36:00 GMT".into()),
                ],
                body: body.to_string().into_bytes(),
            })),
            seen: Mutex::new(vec![]),
        }
    }
    struct Sess;
    impl Session for Sess {
        fn credentials(&self) -> Option<Credentials> {
            Some(Credentials {
                access_key_id: "ASIA".into(),
                secret_access_key: "s".to_string().into(),
                session_token: None,
            })
        }
        fn signing_time_ms(&self) -> i64 {
            1_440_938_160_000
        }
    }
    struct FixedAttester;
    impl box_attest_seal::attest::Attester for FixedAttester {
        fn attest(
            &self,
            _: &box_attest_seal::attest::AttestRequest<'_>,
        ) -> Result<Vec<u8>, box_attest_seal::attest::AttestError> {
            Ok(b"attestation".to_vec())
        }
        fn pcrs(
            &self,
        ) -> Result<box_attest_seal::attest::PcrSet, box_attest_seal::attest::AttestError> {
            Ok(box_attest_seal::attest::PcrSet(
                (0u16..3).map(|i| (i, vec![5u8; 48])).collect(),
            ))
        }
        fn is_local_standin(&self) -> bool {
            false
        }
    }

    fn block<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        match f
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("pended"),
        }
    }
    const N: &str = "0123456789abcdef0123456789abcdef";
    const ARN: &str = "arn:aws:kms:eu-central-1:111122223333:key/k";
    fn eps() -> Endpoints {
        parts("eu-central-1", "111122223333", KMS, IAM, RA, SEALED).unwrap()
    }

    // Request ids pass through; the MAC name maps to box-aws's algorithm; anything else is refused unsent.
    #[test]
    fn intake_kms_passes_through() {
        let h = http(serde_json::json!({"KeyMetadata": {"Arn": ARN}}));
        let k = KmsS3::from_parts(&h, &Sess, eps());
        assert_eq!(
            block(k.create_key("HMAC_512", "GENERATE_VERIFY_MAC", false, "{}", &[], N)).unwrap(),
            (ARN.to_string(), "rid-1".to_string())
        );
        let h = http(
            serde_json::json!({"KeyId": ARN, "Mac": "A".repeat(86) + "==", "MacAlgorithm": "HMAC_SHA_512"}),
        );
        let k = KmsS3::from_parts(&h, &Sess, eps());
        let (mac, rid) = block(k.generate_mac(ARN, "HMAC_SHA_512", b"m", N)).unwrap();
        assert_eq!((mac.len(), rid.as_str()), (64, "rid-1"));
        let h = http(serde_json::json!({}));
        let k = KmsS3::from_parts(&h, &Sess, eps());
        assert!(matches!(
            block(k.generate_mac(ARN, "HMAC_SHA_384", b"m", N)),
            Err(CallError::Transport(TransportError::NotSent(_)))
        ));
        assert!(h.seen.lock().unwrap().is_empty());
    }

    // passphrase_data_key: no attester -> refused unsent; a CiphertextForRecipient that doesn't open -> Malformed
    // with KMS's request id (KMS answered).
    #[test]
    fn passphrase_data_key_paths() {
        let h = http(serde_json::json!({}));
        let k = KmsS3::from_parts(&h, &Sess, eps());
        assert!(matches!(
            block(k.passphrase_data_key(ARN, &[("pb:kind".into(), "x".into())], N)),
            Err(CallError::Transport(TransportError::NotSent(_)))
        ));
        assert!(h.seen.lock().unwrap().is_empty());
        let h = http(
            serde_json::json!({"KeyId": ARN, "CiphertextBlob": "AAAA", "CiphertextForRecipient": "AAAA"}),
        );
        let a = FixedAttester;
        let k = KmsS3::from_parts(&h, &Sess, eps()).with_attester(&a);
        match block(k.passphrase_data_key(ARN, &[("pb:kind".into(), "x".into())], N)) {
            Err(CallError::Malformed { request_id, .. }) => {
                assert_eq!(request_id.as_deref(), Some("rid-1"))
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(h.seen.lock().unwrap().len(), 1);
        // Duplicate context keys are refused unsent.
        let h = http(serde_json::json!({}));
        let k = KmsS3::from_parts(&h, &Sess, eps()).with_attester(&a);
        let dup = [
            ("a".to_string(), "1".to_string()),
            ("a".to_string(), "2".to_string()),
        ];
        assert!(matches!(
            block(k.passphrase_data_key(ARN, &dup, N)),
            Err(CallError::Transport(TransportError::NotSent(_)))
        ));
        assert!(h.seen.lock().unwrap().is_empty());
        // decrypt_passphrase_data_key: the same refusals unsent; an unopenable reply is Malformed with the id.
        let h = http(serde_json::json!({}));
        let k = KmsS3::from_parts(&h, &Sess, eps());
        assert!(matches!(
            block(k.decrypt_passphrase_data_key(ARN, b"blob", &[], N)),
            Err(CallError::Transport(TransportError::NotSent(_)))
        ));
        let k = KmsS3::from_parts(&h, &Sess, eps()).with_attester(&a);
        assert!(matches!(
            block(k.decrypt_passphrase_data_key(ARN, b"", &[], N)),
            Err(CallError::Transport(TransportError::NotSent(_)))
        ));
        assert!(h.seen.lock().unwrap().is_empty());
        let h = http(serde_json::json!({"KeyId": ARN, "CiphertextForRecipient": "AAAA"}));
        let k = KmsS3::from_parts(&h, &Sess, eps()).with_attester(&a);
        match block(k.decrypt_passphrase_data_key(
            ARN,
            b"blob",
            &[("pb:kind".into(), "x".into())],
            N,
        )) {
            Err(CallError::Malformed { request_id, .. }) => {
                assert_eq!(request_id.as_deref(), Some("rid-1"))
            }
            other => panic!("{other:?}"),
        }
    }

    // qa advisory: an AWS error passes through unchanged, including one with no request id (keys-intake maps that to
    // MaybeReached).
    #[test]
    fn aws_errors_pass_through() {
        let h = Http {
            reply: Mutex::new(Some(AwsResponse {
                status: 400,
                headers: vec![],
                body: br#"{"__type":"com.amazonaws.kms#KMSInvalidStateException","message":"pending"}"#.to_vec(),
            })),
            seen: Mutex::new(vec![]),
        };
        let k = KmsS3::from_parts(&h, &Sess, eps());
        match block(k.schedule_key_deletion(ARN, N)) {
            Err(CallError::Aws(a)) => {
                assert_eq!(
                    (a.code.as_str(), a.request_id.as_deref()),
                    ("KMSInvalidStateException", None)
                )
            }
            other => panic!("{other:?}"),
        }
    }
}
