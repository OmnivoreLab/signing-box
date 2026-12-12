//! The box's AWS session (box-main `session.rs`): IAM Roles Anywhere login through box-aws with a real login authority
//! (FORMATS §37), expiry and refresh (box-attest-seal's margin), signing time (§47; box-aws's rule).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use box_attest_seal::boxkeys::BoxKeys;
use box_attest_seal::login::{LoginAuthority, RolesAnywhereConfig, REFRESH_MARGIN_MS};
use box_aws::client::Session;
use box_aws::http::{AwsHttp, AwsResponse, TransportError};
use box_aws::sigv4::SignedRequest;
use box_main::session::BoxSession;
use box_main::trusted_time::TrustedClock;

const NOW: i64 = 1_796_671_172_000;
const ROLE: &str = "arn:aws:iam::111122223333:role/pb-box";

fn pcr0() -> String {
    hex::encode([1u8; 48])
}

fn cfg() -> RolesAnywhereConfig {
    RolesAnywhereConfig {
        region: "eu-central-1".into(),
        host: "rolesanywhere.eu-central-1.amazonaws.com".into(),
        trust_anchor_arn: "arn:aws:rolesanywhere:eu-central-1:111122223333:trust-anchor/ta".into(),
        profile_arn: "arn:aws:rolesanywhere:eu-central-1:111122223333:profile/p".into(),
        role_arn: ROLE.into(),
        duration_seconds: 3600,
    }
}

fn authority() -> LoginAuthority {
    let k = BoxKeys::generate(&pcr0(), NOW).unwrap();
    LoginAuthority::new(&k.login_authority_pkcs8, &k.login_ca_cert_der).unwrap()
}

fn rfc3339(ms: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ms / 1000)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// Scripted CreateSession replies: `Some(expiration_ms)` → 201 with one credential set; `None` → 403.
struct RolesAnywhere {
    replies: Mutex<VecDeque<Option<i64>>>,
    seen: Mutex<Vec<(String, String, String)>>,
}

impl RolesAnywhere {
    fn new(replies: Vec<Option<i64>>) -> Self {
        RolesAnywhere {
            replies: Mutex::new(replies.into()),
            seen: Mutex::new(vec![]),
        }
    }
}

impl AwsHttp for RolesAnywhere {
    async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
        self.seen.lock().unwrap().push((
            req.method.to_string(),
            req.host.clone(),
            req.path_and_query.clone(),
        ));
        let (status, body) = match self.replies.lock().unwrap().pop_front().unwrap() {
            Some(exp) => (
                201,
                format!(
                    r#"{{"credentialSet":[{{"roleArn":"{ROLE}","credentials":{{"accessKeyId":"ASIAX","secretAccessKey":"sk","sessionToken":"tok","expiration":"{}"}}}}]}}"#,
                    rfc3339(exp)
                ),
            ),
            None => (
                403,
                r#"{"__type":"AccessDeniedException","message":"no"}"#.to_string(),
            ),
        };
        Ok(AwsResponse {
            status,
            headers: vec![("x-amzn-requestid".into(), "R1".into())],
            body: body.into_bytes(),
        })
    }
}

fn session_at(now: i64) -> (BoxSession, Arc<TrustedClock>) {
    let clock = TrustedClock::new();
    clock.observe_ms(now);
    (BoxSession::new(clock.clone()), clock)
}

// box-aws: no session → no credentials (nothing is signed or sent) and a refresh is due.
#[test]
fn no_credentials_before_login() {
    let (s, _) = session_at(NOW);
    assert!(s.credentials().is_none());
    assert!(s.refresh_due());
}

// §37: the login posts CreateSession to the configured Roles Anywhere host and installs the credentials (with the
// session token); no refresh is due right after.
#[tokio::test]
async fn login_installs_credentials() {
    let (s, _) = session_at(NOW);
    let ra = RolesAnywhere::new(vec![Some(NOW + 3_600_000)]);
    s.refresh(&ra, &cfg(), &authority(), &pcr0()).await.unwrap();
    let c = s.credentials().expect("credentials");
    assert_eq!(c.access_key_id, "ASIAX");
    assert_eq!(c.session_token.as_deref().map(|t| t.as_str()), Some("tok"));
    assert!(!s.refresh_due());
    let seen = ra.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "POST");
    assert_eq!(seen[0].1, cfg().host);
    assert!(seen[0].2.starts_with("/sessions"), "{}", seen[0].2);
}

// box-attest-seal's margin: a refresh is due once less than REFRESH_MARGIN_MS remains of the credentials or the
// session certificate; at expiry the credentials are gone (in trusted time).
#[tokio::test]
async fn refresh_margin_and_expiry() {
    let (s, clock) = session_at(NOW);
    let exp = NOW + 3_000_000; // before the certificate's hour ends
    s.refresh(
        &RolesAnywhere::new(vec![Some(exp)]),
        &cfg(),
        &authority(),
        &pcr0(),
    )
    .await
    .unwrap();
    clock.observe_ms(exp - REFRESH_MARGIN_MS - 1_000);
    assert!(!s.refresh_due());
    clock.observe_ms(exp - REFRESH_MARGIN_MS);
    assert!(s.refresh_due());
    assert!(s.credentials().is_some(), "still valid inside the margin");
    clock.observe_ms(exp);
    assert!(s.credentials().is_none(), "expired: nothing is sent");
}

// A failed refresh (Roles Anywhere refuses) keeps the current credentials until they expire.
#[tokio::test]
async fn failed_refresh_keeps_the_current_session() {
    let (s, _) = session_at(NOW);
    let ra = RolesAnywhere::new(vec![Some(NOW + 3_600_000), None]);
    s.refresh(&ra, &cfg(), &authority(), &pcr0()).await.unwrap();
    assert!(s.refresh(&ra, &cfg(), &authority(), &pcr0()).await.is_err());
    assert_eq!(s.credentials().unwrap().access_key_id, "ASIAX");
}

// box-aws's rule (§47): sign with the enclave clock until the trusted clock has a value, then with trusted time.
#[test]
fn signing_time_follows_trusted_time() {
    let clock = TrustedClock::new();
    let s = BoxSession::new(clock.clone());
    let enclave = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    assert!((s.signing_time_ms() - enclave).abs() < 5_000);
    clock.observe_ms(NOW);
    assert_eq!(s.signing_time_ms(), NOW);
}

// ---- proposed (audit 3b-1) ----

// The session ends with the certificate it came from, even when the credentials outlive it (box-attest-seal allows
// up to 60 s past the requested duration).
#[tokio::test]
async fn certificate_expiry_ends_the_session() {
    let (s, clock) = session_at(NOW);
    s.refresh(
        &RolesAnywhere::new(vec![Some(NOW + 3_660_000)]),
        &cfg(),
        &authority(),
        &pcr0(),
    )
    .await
    .unwrap();
    let cert_end = NOW + 3_600_000;
    clock.observe_ms(cert_end - REFRESH_MARGIN_MS - 1_000);
    assert!(!s.refresh_due());
    clock.observe_ms(cert_end - REFRESH_MARGIN_MS);
    assert!(
        s.refresh_due(),
        "the margin counts from the certificate's end"
    );
    clock.observe_ms(cert_end);
    assert!(
        s.credentials().is_none(),
        "nothing is signed past the certificate"
    );
}

#[derive(Default)]
struct Alarms(Mutex<Vec<(&'static str, String)>>);
impl box_main::adapters::AlarmSink for Alarms {
    fn alarm(&self, source: &'static str, detail: &str) {
        self.0.lock().unwrap().push((source, detail.to_string()));
    }
}

// FORMATS §37.4 (without it, registration answers 503 for everyone ~1 h after boot): the refresh task logs in again
// once the refresh margin is reached, BEFORE the credentials and the 1-hour session certificate expire, so a signed
// call 61 minutes after boot still has credentials. Not due earlier: no extra CreateSession.
#[tokio::test]
async fn formats_37_4_the_session_is_renewed_before_it_expires() {
    use box_main::session_refresh::refresh_if_due;
    let (s, clock) = session_at(NOW);
    // The renewal happens at T2, inside the margin; AWS grants duration_seconds from then.
    let t2 = NOW + 3_600_000 - REFRESH_MARGIN_MS + 1_000;
    let ra = RolesAnywhere::new(vec![Some(NOW + 3_600_000), Some(t2 + 3_600_000)]);
    let alarms = Alarms::default();
    let a = authority();
    assert!(
        (refresh_if_due(&s, &ra, &cfg(), &a, &pcr0(), &alarms).await
            == box_main::session_refresh::Refresh::Refreshed),
        "first login"
    );
    clock.observe_ms(NOW + 30 * 60_000);
    assert!(
        !(refresh_if_due(&s, &ra, &cfg(), &a, &pcr0(), &alarms).await
            == box_main::session_refresh::Refresh::Refreshed),
        "not due yet"
    );
    assert_eq!(ra.seen.lock().unwrap().len(), 1);
    clock.observe_ms(NOW + 3_600_000 - REFRESH_MARGIN_MS + 1_000);
    assert!(
        (refresh_if_due(&s, &ra, &cfg(), &a, &pcr0(), &alarms).await
            == box_main::session_refresh::Refresh::Refreshed),
        "renewed within the margin"
    );
    assert_eq!(ra.seen.lock().unwrap().len(), 2);
    clock.observe_ms(NOW + 61 * 60_000);
    assert!(
        s.credentials().is_some(),
        "a signed call 61 min after boot still has credentials"
    );
    assert!(alarms.0.lock().unwrap().is_empty());
}

// A failed refresh keeps the current credentials until they expire and raises the refresh alarm.
#[tokio::test]
async fn formats_37_4_a_failed_refresh_keeps_the_credentials_and_alarms() {
    use box_main::session_refresh::{refresh_if_due, REFRESH_ALARM};
    let (s, clock) = session_at(NOW);
    let ra = RolesAnywhere::new(vec![Some(NOW + 3_600_000), None]);
    let alarms = Alarms::default();
    let a = authority();
    assert!(
        (refresh_if_due(&s, &ra, &cfg(), &a, &pcr0(), &alarms).await
            == box_main::session_refresh::Refresh::Refreshed)
    );
    clock.observe_ms(NOW + 3_600_000 - REFRESH_MARGIN_MS + 1_000);
    assert!(
        !(refresh_if_due(&s, &ra, &cfg(), &a, &pcr0(), &alarms).await
            == box_main::session_refresh::Refresh::Refreshed)
    );
    assert!(s.credentials().is_some(), "kept until expiry");
    let got = alarms.0.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, REFRESH_ALARM);
}

// §71.86: once the credentials have actually expired and the login still fails, signed calls have no credentials (the
// API answers 503, "temporarily unavailable; retry") and the HIGH expiry alarm fires after the refresh alarm.
#[tokio::test]
async fn formats_71_86_an_expired_session_has_no_credentials_and_alarms_high() {
    use box_main::session_refresh::{refresh_if_due, Refresh, EXPIRED_ALARM, REFRESH_ALARM};
    let (s, clock) = session_at(NOW);
    let ra = RolesAnywhere::new(vec![Some(NOW + 3_600_000), None]);
    let alarms = Alarms::default();
    let a = authority();
    assert_eq!(
        refresh_if_due(&s, &ra, &cfg(), &a, &pcr0(), &alarms).await,
        Refresh::Refreshed
    );
    clock.observe_ms(NOW + 3_600_000 + 1_000);
    assert_eq!(
        refresh_if_due(&s, &ra, &cfg(), &a, &pcr0(), &alarms).await,
        Refresh::Failed
    );
    assert!(
        s.credentials().is_none(),
        "no credentials: every signed call is refused"
    );
    let got = alarms.0.lock().unwrap().clone();
    let sources: Vec<&str> = got.iter().map(|(s, _)| *s).collect();
    assert_eq!(sources, [REFRESH_ALARM, EXPIRED_ALARM]);
    assert!(got[1].1.starts_with("HIGH"));
}

// §71.86: a failed refresh is retried after a jittered 30..90 s; the normal cadence is the flat 60 s.
#[test]
fn formats_71_86_retries_are_jittered() {
    use box_main::session_refresh::{next_wait, Refresh, SESSION_REFRESH_EVERY};
    let waits: std::collections::BTreeSet<_> =
        (0..50).map(|_| next_wait(Refresh::Failed)).collect();
    assert!(waits.iter().all(
        |w| *w >= std::time::Duration::from_secs(30) && *w < std::time::Duration::from_secs(90)
    ));
    assert!(waits.len() > 1, "jittered, not a fixed value");
    assert_eq!(next_wait(Refresh::NotDue), SESSION_REFRESH_EVERY);
    assert_eq!(next_wait(Refresh::Refreshed), SESSION_REFRESH_EVERY);
}
