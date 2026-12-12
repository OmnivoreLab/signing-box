//! Keeps the box's AWS session alive (FORMATS §37.4: hourly session certificates). The boot logs in once (install,
//! §63.6); without this task the Roles Anywhere credentials expire after `duration_seconds` and every signed AWS call
//! (S3 writes, KMS) is never sent, so registration answers 503 for everyone ~1 h after boot.
//!
//! Every [`SESSION_REFRESH_EVERY`] the task asks the session whether a refresh is due (box-attest-seal's margin before
//! the credentials or the session certificate expire) and, if so, logs in again with the unsealed login authority. A
//! failed refresh keeps the current credentials until they expire (the session's own rule) and raises a throttled
//! alarm, so operators see it long before the credentials run out.

use std::sync::Arc;
use std::time::Duration;

use box_attest_seal::login::{LoginAuthority, RolesAnywhereConfig};
use box_aws::http::AwsHttp;

use crate::adapters::AlarmSink;
use crate::session::BoxSession;

/// How often the task checks whether a refresh is due.
pub const SESSION_REFRESH_EVERY: Duration = Duration::from_secs(60);
/// The alarm source for a failed refresh.
pub const REFRESH_ALARM: &str = "aws session refresh";
/// The alarm source once the session has actually expired (§71.86: HIGH).
pub const EXPIRED_ALARM: &str = "aws session expired";

/// What one round did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refresh {
    /// Not inside the margin yet (box-attest-seal REFRESH_MARGIN_MS = 10 min before the earlier of the credential
    /// expiry and the session certificate's notAfter): nothing sent. So the session renews once per hour.
    NotDue,
    /// A new session was installed (one atomic swap of the whole credential set, BoxSession::refresh).
    Refreshed,
    /// The login failed: the current credentials stay until they expire; retried after a jittered wait.
    Failed,
}

/// One round: log in again if a refresh is due. A failure raises the refresh alarm; a failure once the credentials
/// have actually expired (signed AWS calls now fail, the API answers 503) also raises the HIGH expiry alarm.
pub async fn refresh_if_due<H: AwsHttp>(
    session: &BoxSession,
    http: &H,
    cfg: &RolesAnywhereConfig,
    authority: &LoginAuthority,
    pcr0_hex: &str,
    alarms: &dyn AlarmSink,
) -> Refresh {
    use box_aws::client::Session as _;
    if !session.refresh_due() {
        return Refresh::NotDue;
    }
    match session.refresh(http, cfg, authority, pcr0_hex).await {
        Ok(()) => Refresh::Refreshed,
        Err(e) => {
            alarms.alarm(
                REFRESH_ALARM,
                &format!("Roles Anywhere login failed; current credentials kept until they expire: {e:?}"),
            );
            if session.credentials().is_none() {
                alarms.alarm(
                    EXPIRED_ALARM,
                    "HIGH: the box's AWS session has EXPIRED; every signed AWS call (S3 writes, KMS) fails and the API \
                     answers 503 until a refresh succeeds",
                );
            }
            Refresh::Failed
        }
    }
}

/// The wait before the next round: [`SESSION_REFRESH_EVERY`] normally; after a failure a jittered 30..90 s, so retries
/// don't hit Roles Anywhere in lockstep.
pub fn next_wait(last: Refresh) -> Duration {
    match last {
        Refresh::Failed => {
            let mut b = [0u8; 2];
            let r = aws_lc_rs::rand::fill(&mut b).map_or(0, |()| u16::from_le_bytes(b));
            Duration::from_millis(30_000 + u64::from(r) % 60_000)
        }
        _ => SESSION_REFRESH_EVERY,
    }
}

/// Runs [`refresh_if_due`] for the life of the box, waiting [`next_wait`] between rounds.
pub fn spawn<H: AwsHttp + 'static>(
    session: Arc<BoxSession>,
    http: Arc<H>,
    cfg: RolesAnywhereConfig,
    authority: LoginAuthority,
    pcr0_hex: String,
    alarms: Arc<dyn AlarmSink>,
) -> tokio::task::JoinHandle<()>
where
    LoginAuthority: Send + Sync + 'static,
{
    tokio::spawn(async move {
        let mut last = Refresh::NotDue;
        loop {
            tokio::time::sleep(next_wait(last)).await;
            last = refresh_if_due(&session, &*http, &cfg, &authority, &pcr0_hex, &*alarms).await;
        }
    })
}
