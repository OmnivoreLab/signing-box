//! The door role's own credentials (FORMATS §71.30): `eif/` in the ops bucket is readable only by the door role,
//! so its reads are SigV4-signed with the instance role's IMDSv2 credentials (box-aws `fetch_door_credentials`,
//! which also insists the instance's role is exactly the door role).
//!
//! The release log stays an anonymous public read. These credentials are only used for `eif/` GETs; the door
//! role's IAM (§63, §71.3, §71.30) allows nothing else useful to the door.

use std::future::Future;
use std::sync::Mutex;

use box_aws::client::Session;
use box_aws::imds::{fetch_door_credentials, ImdsError, ImdsHttp};
use box_aws::sigv4::Credentials;

/// Refresh this long before IMDS's stated expiry (IMDS rotates role credentials well before they expire).
pub const REFRESH_MARGIN_MS: i64 = 5 * 60 * 1000;

/// Where credentials come from (IMDS on the door; a fake in tests).
pub trait CredentialSource: Send + Sync {
    fn fetch(
        &self,
        now_ms: i64,
    ) -> impl Future<Output = Result<(Credentials, i64), ImdsError>> + Send;
}

pub struct Imds<H> {
    pub http: H,
    /// `169.254.169.254`.
    pub host: String,
    pub door_role_name: String,
}

impl<H: ImdsHttp> CredentialSource for Imds<H> {
    async fn fetch(&self, now_ms: i64) -> Result<(Credentials, i64), ImdsError> {
        fetch_door_credentials(&self.http, &self.host, &self.door_role_name, now_ms).await
    }
}

/// Cached door-role credentials. [`DoorCredentials::session`] gives a box-aws [`Session`] valid for one call.
pub struct DoorCredentials<S> {
    source: S,
    cached: Mutex<Option<(Credentials, i64)>>,
}

/// A snapshot for signing one request: credentials and the signing time.
pub struct Snapshot {
    creds: Credentials,
    now_ms: i64,
}

impl Session for Snapshot {
    fn credentials(&self) -> Option<Credentials> {
        Some(self.creds.clone())
    }
    fn signing_time_ms(&self) -> i64 {
        self.now_ms
    }
}

impl<S: CredentialSource> DoorCredentials<S> {
    pub fn new(source: S) -> Self {
        DoorCredentials {
            source,
            cached: Mutex::new(None),
        }
    }

    /// Credentials valid for at least [`REFRESH_MARGIN_MS`] at `now_ms`, from the cache or a fresh IMDS read.
    pub async fn session(&self, now_ms: i64) -> Result<Snapshot, ImdsError> {
        let usable = |c: &Option<(Credentials, i64)>| match c {
            Some((creds, exp)) if now_ms + REFRESH_MARGIN_MS < *exp => Some(creds.clone()),
            _ => None,
        };
        if let Some(creds) = usable(&self.cached.lock().unwrap_or_else(|p| p.into_inner())) {
            return Ok(Snapshot { creds, now_ms });
        }
        let (creds, exp) = self.source.fetch(now_ms).await?;
        if now_ms >= exp {
            return Err(ImdsError::Malformed("credentials already expired".into()));
        }
        *self.cached.lock().unwrap_or_else(|p| p.into_inner()) = Some((creds.clone(), exp));
        Ok(Snapshot { creds, now_ms })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use zeroize::Zeroizing;

    struct Counting {
        calls: AtomicU32,
        lifetime_ms: i64,
    }

    impl CredentialSource for Counting {
        async fn fetch(&self, now_ms: i64) -> Result<(Credentials, i64), ImdsError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok((
                Credentials {
                    access_key_id: format!("ASIA{n}"),
                    secret_access_key: Zeroizing::new("s".into()),
                    session_token: Some(Zeroizing::new("t".into())),
                },
                now_ms + self.lifetime_ms,
            ))
        }
    }

    #[tokio::test]
    async fn s71_30_credentials_cached_then_refreshed_before_expiry() {
        let c = DoorCredentials::new(Counting {
            calls: AtomicU32::new(0),
            lifetime_ms: 3_600_000,
        });
        let a = c.session(0).await.unwrap();
        let b = c.session(60_000).await.unwrap();
        assert_eq!(a.credentials().unwrap().access_key_id, "ASIA0");
        assert_eq!(b.credentials().unwrap().access_key_id, "ASIA0");
        assert_eq!(b.signing_time_ms(), 60_000);
        // Within the margin of expiry: fetched again.
        let late = c.session(3_600_000 - REFRESH_MARGIN_MS).await.unwrap();
        assert_eq!(late.credentials().unwrap().access_key_id, "ASIA1");
    }

    #[tokio::test]
    async fn s71_30_expired_credentials_refused() {
        let c = DoorCredentials::new(Counting {
            calls: AtomicU32::new(0),
            lifetime_ms: 0,
        });
        assert!(c.session(10).await.is_err());
    }

    struct Failing;
    impl CredentialSource for Failing {
        async fn fetch(&self, _: i64) -> Result<(Credentials, i64), ImdsError> {
            Err(ImdsError::WrongRole(
                "instance roles [\"other\"], expected door".into(),
            ))
        }
    }

    #[tokio::test]
    async fn s71_30_imds_failure_is_an_error_not_anonymous() {
        assert!(DoorCredentials::new(Failing).session(0).await.is_err());
    }

    /// Succeeds while `up` is set, fails otherwise.
    struct Flaky {
        up: std::sync::atomic::AtomicBool,
        calls: AtomicU32,
    }
    impl CredentialSource for Flaky {
        async fn fetch(&self, now_ms: i64) -> Result<(Credentials, i64), ImdsError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if !self.up.load(Ordering::SeqCst) {
                return Err(ImdsError::Malformed("imds down".into()));
            }
            Ok((
                Credentials {
                    access_key_id: format!("ASIA{n}"),
                    secret_access_key: Zeroizing::new("s".into()),
                    session_token: Some(Zeroizing::new("t".into())),
                },
                now_ms + 3_600_000,
            ))
        }
    }

    #[tokio::test]
    async fn s71_30_stale_cache_never_outlives_a_failed_refresh() {
        let c = DoorCredentials::new(Flaky {
            up: true.into(),
            calls: AtomicU32::new(0),
        });
        assert_eq!(
            c.session(0)
                .await
                .unwrap()
                .credentials()
                .unwrap()
                .access_key_id,
            "ASIA0"
        );
        c.source.up.store(false, Ordering::SeqCst);
        // Inside the refresh margin and past expiry: a failed refresh is an error, not the old credentials.
        assert!(c.session(3_600_000 - REFRESH_MARGIN_MS).await.is_err());
        assert!(c.session(3_600_000).await.is_err());
        // IMDS back: the next call recovers.
        c.source.up.store(true, Ordering::SeqCst);
        let s = c.session(3_600_000).await.unwrap();
        assert_eq!(s.credentials().unwrap().access_key_id, "ASIA3");
    }

    #[tokio::test]
    async fn s71_30_failure_is_not_cached() {
        let c = DoorCredentials::new(Flaky {
            up: false.into(),
            calls: AtomicU32::new(0),
        });
        assert!(c.session(0).await.is_err());
        c.source.up.store(true, Ordering::SeqCst);
        assert!(c.session(1).await.is_ok());
        assert_eq!(c.source.calls.load(Ordering::SeqCst), 2);
    }
}
