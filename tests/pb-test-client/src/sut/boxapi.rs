//! The box seen through its HTTP API (pb-formats `api.rs`), plus scenario helpers.
//!
//! Wiring: set `PB_SPEC_STACK=1`, `PB_SPEC_BOX_URL` (e.g. `https://box.<suffix>:8443`) and
//! `PB_SPEC_KEYS_HOST` (the keys host the box is configured with). The HTTPS transport (TLS 1.3,
//! X25519MLKEM768 only) is `sut::box_https`; without those variables every stack test is PENDING(box-main).
//! The keys page answers only a browser PB has sent, and registration challenges come only from the PB listener: every
//! test but those on `/.well-known/` also needs `PB_SPEC_ORDERS_URL` and a client certificate that listener admits
//! (`PB_SPEC_CLIENT_CERT_FILE`, `PB_SPEC_CLIENT_KEY_FILE`; see `box_https`).

use super::pending;
use crate::fixtures::passkey::{RegOpts, SoftPasskey};
use crate::fixtures::recovery::{recovery_code, recovery_code_hash};
use crate::fixtures::unique;
use pb_formats::api::*;
use pb_formats::identity::{IdentityRegistration, RecoveryRequest};
use pb_formats::keys::KeyRecord;
use pb_formats::record::BoxRecord;
use pb_formats::rulebook::RuleBookFile;
use pb_formats::statement::{SignedStatement, WebAuthnAssertion};
use pb_formats::{B64u, IdentityId, KeyRef, TenantId, FORMAT_VERSION};
use serde::de::DeserializeOwned;
use serde::Serialize;

/// A raw HTTP reply.
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Reply {
    /// Asserts 200 and parses the decided outcome.
    #[track_caller]
    pub fn decided<T: DeserializeOwned>(&self) -> T {
        assert_eq!(
            self.status,
            200,
            "expected 200, got {}: {}",
            self.status,
            String::from_utf8_lossy(&self.body)
        );
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "200 body is not the expected type: {e}: {}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    /// Asserts `status` and parses the `ApiError` body.
    #[track_caller]
    pub fn api_error(&self, status: u16) -> ApiError {
        assert_eq!(
            self.status,
            status,
            "expected {status}, got {}: {}",
            self.status,
            String::from_utf8_lossy(&self.body)
        );
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "{status} body is not an ApiError: {e}: {}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

pub trait Transport: Send + Sync {
    fn send(&self, method: &str, path: &str, body: Option<&[u8]>) -> Reply;

    /// Enters the keys page as a browser PB has sent, with a ticket asked for over `pb`.
    fn begin_visit(&self, _pb: &dyn Transport) {}
}

pub struct BoxClient {
    transport: Box<dyn Transport>,
    /// The PB mTLS listener (`PB_SPEC_ORDERS_URL`): challenges and orders live only there.
    pb: Option<Box<dyn Transport>>,
    /// Set once this client has entered the keys page.
    visit: std::sync::OnceLock<()>,
    pub keys_host: String,
}

/// A registered identity and the recovery code shown to its user.
pub struct Registered {
    pub identity: IdentityId,
    pub recovery_code: String,
    pub registration: IdentityRegistration,
}

impl BoxClient {
    /// Connects to the box in the shared local stack, or marks the test PENDING.
    #[track_caller]
    pub fn connect() -> Self {
        if !super::stack_enabled() {
            pending("box-main", "stack tests need the box in the local stack (PB_SPEC_STACK=1, PB_SPEC_BOX_URL, PB_SPEC_KEYS_HOST)");
        }
        let (Ok(url), Ok(host)) = (
            std::env::var("PB_SPEC_BOX_URL"),
            std::env::var("PB_SPEC_KEYS_HOST"),
        ) else {
            pending("box-main", "PB_SPEC_BOX_URL / PB_SPEC_KEYS_HOST not set");
        };
        let https = super::box_https::BoxHttps::new(&url)
            .unwrap_or_else(|e| panic!("box HTTPS client: {e}"));
        let mut c = Self::with_transport(Box::new(https), &host);
        if let Ok(orders) = std::env::var("PB_SPEC_ORDERS_URL") {
            let pb = super::box_https::BoxHttps::with_name(&orders, None)
                .unwrap_or_else(|e| panic!("box PB-listener client: {e}"));
            c.pb = Some(Box::new(pb));
        }
        c
    }

    /// Paths served only on the PB mTLS listener.
    fn on_pb_listener(path: &str) -> bool {
        path == "/v1/orders" || path.ends_with("/challenge") || path.ends_with("/challenge/status")
    }

    fn send(&self, method: &str, path: &str, body: Option<&[u8]>) -> Reply {
        match (&self.pb, Self::on_pb_listener(path)) {
            (Some(pb), true) => pb.send(method, path, body),
            (Some(pb), false) if !path.starts_with("/.well-known/") => {
                self.visit
                    .get_or_init(|| self.transport.begin_visit(pb.as_ref()));
                self.transport.send(method, path, body)
            }
            _ => self.transport.send(method, path, body),
        }
    }

    pub fn with_transport(transport: Box<dyn Transport>, keys_host: &str) -> Self {
        BoxClient {
            transport,
            pb: None,
            visit: std::sync::OnceLock::new(),
            keys_host: keys_host.into(),
        }
    }

    pub fn get(&self, path: &str) -> Reply {
        self.send("GET", path, None)
    }

    pub fn post_raw(&self, path: &str, body: &[u8]) -> Reply {
        self.send("POST", path, Some(body))
    }

    pub fn post<T: Serialize>(&self, path: &str, body: &T) -> Reply {
        self.post_raw(path, &serde_json::to_vec(body).expect("serialise"))
    }

    pub fn challenge_reply(&self, keys_host: &str) -> Reply {
        self.post(
            "/v1/registration/challenge",
            &RegistrationChallengeRequest {
                v: FORMAT_VERSION,
                keys_host: keys_host.into(),
                pb_user: "pb-user-1".into(),
            },
        )
    }

    /// A fresh registration challenge for the box's keys host.
    pub fn challenge(&self) -> RegistrationChallenge {
        self.challenge_reply(&self.keys_host).decided()
    }

    /// A recovery challenge for `identity` (PB mTLS listener).
    pub fn recovery_challenge(&self, identity: &IdentityId) -> RegistrationChallenge {
        self.post(
            "/v1/recovery/challenge",
            &RecoveryChallengeRequest {
                v: FORMAT_VERSION,
                keys_host: self.keys_host.clone(),
                identity: identity.clone(),
            },
        )
        .decided()
    }

    pub fn register(&self, reg: &IdentityRegistration) -> RegistrationOutcome {
        self.post("/v1/registration", reg).decided()
    }

    /// Submits a statement that needs no co-signature (every kind but `AddPasskey`).
    pub fn submit(&self, signed: &SignedStatement) -> StatementOutcome {
        self.submit_co(signed, None)
    }

    /// Submits a statement with the new credential's co-signature (`AddPasskey`).
    pub fn submit_co(
        &self,
        signed: &SignedStatement,
        co_signature: Option<WebAuthnAssertion>,
    ) -> StatementOutcome {
        self.submit_full(&SubmitStatement {
            v: FORMAT_VERSION,
            signed: signed.clone(),
            pasted: None,
            co_signature,
            rulebook: None,
        })
        .decided()
    }

    pub fn submit_full(&self, s: &SubmitStatement) -> Reply {
        self.post("/v1/statements", s)
    }

    pub fn submit_rulebook(&self, f: &RuleBookFile) -> RuleBookOutcome {
        self.post("/v1/rulebooks", f).decided()
    }

    pub fn recover(&self, r: &RecoveryRequest) -> RegistrationOutcome {
        self.post("/v1/recovery", r).decided()
    }

    /// A GET on the PB mutual-TLS listener only (`PB_SPEC_ORDERS_URL`), never the keys host. PB's own reads live
    /// there: the whole key record (the keys host shows a key only to a visit of its owner) and the enforced rule book
    /// (no keys-host route). There is no identity-record route on either listener.
    #[track_caller]
    pub fn pb_get(&self, path: &str) -> Reply {
        match &self.pb {
            Some(pb) => pb.send("GET", path, None),
            None => pending(
                "box-main",
                "PB_SPEC_ORDERS_URL not set (PB's key and enforced reads are on the PB listener)",
            ),
        }
    }

    /// PB's read of a key record (newest), over the PB listener.
    #[track_caller]
    pub fn key(&self, key_ref: &KeyRef) -> KeyRecord {
        self.pb_get(&format!("/v1/keys/{}", key_ref.0)).decided()
    }

    /// PB's read of a tenant's enforced rule book (signed `BoxRecord`), over the PB listener.
    #[track_caller]
    pub fn enforced(&self, tenant: &TenantId) -> BoxRecord {
        self.pb_get(&format!("/v1/tenants/{}/enforced", tenant.0))
            .decided()
    }

    /// `GET /.well-known/attestation?nonce=<b64u>`.
    pub fn attestation(&self, nonce: &B64u) -> pb_formats::attestation::AttestationResponse {
        self.get(&format!("/.well-known/attestation?nonce={}", nonce.0))
            .decided()
    }

    pub fn well_known_webauthn(&self) -> WellKnownWebauthn {
        self.get("/.well-known/webauthn").decided()
    }

    /// Registration with a fresh challenge and default (correct) options, plus a new recovery code.
    pub fn registration_for(
        &self,
        pk: &SoftPasskey,
        opts: &RegOpts,
    ) -> (IdentityRegistration, String) {
        // A first registration answers a PB-issued registration challenge, even when its
        // `recovers` field is set (the box then refuses it for its purpose).
        let ch = self.challenge();
        self.registration_with(pk, opts, &ch)
    }

    /// A registration recovering `identity`: it answers a recovery challenge issued on the PB listener for
    /// that identity, whatever `opts.recovers` says (mismatches are refused by the box).
    pub fn recovery_registration_for(
        &self,
        pk: &SoftPasskey,
        opts: &RegOpts,
        identity: &IdentityId,
    ) -> (IdentityRegistration, String) {
        let ch = self.recovery_challenge(identity);
        self.registration_with(pk, opts, &ch)
    }

    fn registration_with(
        &self,
        pk: &SoftPasskey,
        opts: &RegOpts,
        ch: &RegistrationChallenge,
    ) -> (IdentityRegistration, String) {
        let code = recovery_code(&unique("code"));
        let reg = pk.registration(
            &self.keys_host,
            &ch.challenge.decode().expect("b64u challenge"),
            recovery_code_hash(&code),
            opts,
        );
        (reg, code)
    }

    /// Registers `pk` as a new identity and asserts acceptance.
    #[track_caller]
    pub fn register_new(&self, pk: &SoftPasskey) -> Registered {
        let (reg, code) = self.registration_for(pk, &RegOpts::new(&self.keys_host));
        match self.register(&reg) {
            RegistrationOutcome::Accepted { identity, .. } => Registered {
                identity,
                recovery_code: code,
                registration: reg,
            },
            other => panic!("registration of a fresh passkey refused: {other:?}"),
        }
    }
}

/// B64u of `n` bytes derived from a fresh unique label.
pub fn fresh_bytes(n: usize) -> B64u {
    let mut out = Vec::new();
    while out.len() < n {
        out.extend(crate::fixtures::seed32(&unique("bytes")));
    }
    out.truncate(n);
    B64u::encode(&out)
}
