//! The box's AWS session: IAM Roles Anywhere credentials for box-aws (`Session`; FORMATS §37, §47).
//!
//! - [`BoxSession::refresh`]: a fresh 1-hour session certificate from the unsealed login authority, `CreateSession`
//!   through box-aws (whose reply `Date` our `AwsHttp` already fed into trusted time), then the new credentials replace
//!   the old ones. The session certificate's key is dropped once the session exists; only its expiry is kept. A
//!   failed refresh keeps the current credentials until they expire.
//! - `credentials()` answers `None` once the credentials or the certificate they came from have expired: then nothing
//!   is signed or sent.
//! - Signing time (box-aws's rule): the enclave clock until the trusted clock has a value, then trusted time. It only
//!   feeds AWS's ±5 min signature check and the expiry checks here, never a security decision; a skewed signature is
//!   re-signed once by the caller with the Date of AWS's refusal.

use std::sync::{Arc, RwLock};

use box_attest_seal::login::{LoginAuthority, RolesAnywhereConfig, REFRESH_MARGIN_MS};
use box_aws::client::Session;
use box_aws::http::AwsHttp;
use box_aws::session::{create_session, SessionError};
use box_aws::sigv4::Credentials;

use crate::trusted_time::TrustedClock;

struct Active {
    credentials: box_attest_seal::login::Credentials,
    /// The session certificate's expiry (its key is gone).
    cert_not_after_ms: i64,
}

impl Active {
    fn expires_ms(&self) -> i64 {
        self.credentials.expiration_ms.min(self.cert_not_after_ms)
    }
}

pub struct BoxSession {
    clock: Arc<TrustedClock>,
    current: RwLock<Option<Active>>,
}

fn enclave_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

impl BoxSession {
    pub fn new(clock: Arc<TrustedClock>) -> Self {
        BoxSession {
            clock,
            current: RwLock::new(None),
        }
    }

    /// Trusted time once there is any, else the enclave clock (see the module docs).
    pub fn now_ms(&self) -> i64 {
        self.clock.now_ms().unwrap_or_else(enclave_now_ms)
    }

    /// No session yet, or less than box-attest-seal's refresh margin left.
    pub fn refresh_due(&self) -> bool {
        let now = self.now_ms();
        match &*self.current.read().unwrap_or_else(|p| p.into_inner()) {
            None => true,
            Some(a) => now >= a.expires_ms().saturating_sub(REFRESH_MARGIN_MS),
        }
    }

    /// One login (see the module docs). On failure the current credentials stay until they expire.
    pub async fn refresh<H: AwsHttp>(
        &self,
        http: &H,
        cfg: &RolesAnywhereConfig,
        authority: &LoginAuthority,
        pcr0_hex: &str,
    ) -> Result<(), SessionError> {
        let now = self.now_ms();
        let cert = authority
            .issue_session_cert(pcr0_hex, now)
            .map_err(SessionError::Login)?;
        let session = create_session(http, cfg, &cert, now).await?;
        let active = Active {
            credentials: session.credentials,
            cert_not_after_ms: cert.not_after_ms,
        };
        drop(cert);
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = Some(active);
        Ok(())
    }
}

impl Session for BoxSession {
    fn credentials(&self) -> Option<Credentials> {
        let now = self.now_ms();
        let guard = self.current.read().unwrap_or_else(|p| p.into_inner());
        let a = guard.as_ref()?;
        if now >= a.expires_ms() {
            return None;
        }
        Some((&a.credentials).into())
    }

    fn signing_time_ms(&self) -> i64 {
        self.now_ms()
    }
}
