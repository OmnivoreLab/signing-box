//! The box's AWS settings, checked again for the life of the box.
//!
//! - **One check.** [`judge_settings`] is the full box-awsrules `check_box_settings` (own keys, Roles Anywhere, box and
//!   door roles, signing bucket). The boot runs it once ([`check_once`]) and decides with it whether the box starts at
//!   all (`BootPorts::check_settings`); the loop here runs the SAME function again after a random wait of 3 to
//!   5 min ([`SETTINGS_RECHECK_MIN`] + up to [`SETTINGS_RECHECK_SPAN`], from the box's own random source), so the
//!   public `read_at` doesn't tell when the next round comes. Worst normal detection is ~7 min, not 5: a change
//!   made just after its read in one round is seen at the end of the next (≤ 60 s + 5 min + 60 s).
//! - **The check's alarms** (e.g. a switched-off PCR0 still named in a key policy) are raised through the alarm
//!   sink, each event once, through the release-log alarms' dedup record. An alarm, never a stop.
//! - **Never in the order path.** An order reads one atomic ([`CheckedSettings::settings_ok_now`]); no AWS call is
//!   added to it. The loop has its own AWS client (`main.rs`), never the order path's.
//! - **Its own release log.** Every try first reads the release log to its end ITSELF, with its own follower
//!   ([`LoopFollower`], built by the same [`crate::release_store::new_follower`] as the order path's) over its own
//!   bucket client ([`LogBucket`]). Nothing else refreshes the log on a quiet or stopped box (an order's gate refuses
//!   before its own log read), so without this a stop would last until a restart. Never the order path's follower: a
//!   hung or dropped read there holds its refresh lock and clears its "fresh", which would delay or refuse orders.
//! - **A round** is up to [`SETTINGS_TRIES`] tries with a short jitter, inside one [`SETTINGS_ROUND_DEADLINE`]. A
//!   mismatch or an AccessDenied read is never tried again: the round stops at once. Any other failed read (or a
//!   release log that isn't fresh at that moment) is tried again within the round. A round that fails stops orders.
//! - **Stop** = orders refused `AwsRulesMismatch` at once, plus one alarm. After a stop, rounds come every 15–30 s;
//!   the first passing round resumes orders and alarms "ok again" exactly once. 0.15.3: alarm only, no record.
//! - **The dead-loop net.** The order path reads the AGE of the last pass on the monotonic clock (never the wall
//!   clock): a pass older than [`SETTINGS_MAX_AGE`] refuses orders too, so a loop that has died or hangs stops them.

use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_aws::client::Session;
use box_aws::http::AwsHttp;
use box_awsrules::check::{Refusal, ReleaseView, Report};
use box_freshness::follower::{RefreshState, ReleaseLogFollower};
use box_freshness::store::{Bucket, Fetched, KeyListing, ObjectStore, StoreError};
use pb_formats::order::RefusalReason;
use tokio::time::Instant;

use crate::adapters::kms_s3::{Endpoints, KmsS3};
use crate::adapters::order_ports::AwsSettings;
use crate::adapters::AlarmSink;
use crate::config::BoxConfig;
use crate::session::BoxSession;
use crate::trusted_time::TrustedClock;

/// While the settings pass, the wait before the next round is `SETTINGS_RECHECK_MIN + rand % SETTINGS_RECHECK_SPAN`:
/// 3 to 5 min, random (a fixed wait plus the public `read_at` would tell an attacker when it comes).
pub const SETTINGS_RECHECK_MIN: Duration = Duration::from_secs(3 * 60);
pub const SETTINGS_RECHECK_SPAN: Duration = Duration::from_secs(2 * 60);
/// The longest wait between two passing rounds (`SETTINGS_RECHECK_MIN + SETTINGS_RECHECK_SPAN`, never reached).
pub const SETTINGS_RECHECK_EVERY: Duration = Duration::from_secs(5 * 60);
/// One round's deadline, all tries and waits included.
pub const SETTINGS_ROUND_DEADLINE: Duration = Duration::from_secs(60);
/// Tries per round.
pub const SETTINGS_TRIES: u32 = 3;
/// The short jitter between two tries of one round: `TRY_JITTER_MIN + rand % TRY_JITTER_SPAN`.
pub const TRY_JITTER_MIN: Duration = Duration::from_millis(1_000);
pub const TRY_JITTER_SPAN: Duration = Duration::from_millis(3_000);
/// After a stop, the next round comes after 15..30 s.
pub const AFTER_STOP_MIN: Duration = Duration::from_secs(15);
pub const AFTER_STOP_SPAN: Duration = Duration::from_secs(15);
/// The dead-loop net: a last pass older than this refuses orders. A live loop's pass is at most
/// [`SETTINGS_RECHECK_EVERY`] + one [`SETTINGS_ROUND_DEADLINE`] (6 min) old when the next round passes; 12 min =
/// two of those.
pub const SETTINGS_MAX_AGE: Duration = Duration::from_secs(12 * 60);

/// HIGH: a setting differs from what the image expects.
pub const MISMATCH_ALARM: &str = "aws settings mismatch";
/// HIGH: the settings could not be read (AccessDenied, or every try of a round failed).
pub const UNREADABLE_ALARM: &str = "aws settings unreadable";
/// The first passing round after a stop.
pub const OK_AGAIN_ALARM: &str = "aws settings ok again";
/// A passing check's own alarm (box-awsrules `Report::alarms`, e.g. a switched-off PCR0 still named in a key policy).
pub const REPORT_ALARM: &str = "aws settings alarm";

/// A passing check's alarms to `sink`, each event once across the boot and every round: deduplicated through
/// the record the release-log alarms use (an event is its whole content). An alarm only, never a stop.
pub fn report_alarms_once(
    sink: &dyn AlarmSink,
    record: &crate::boot_ports::LogAlarmRecord,
    report: &Report,
) {
    for a in &report.alarms {
        let event = format!("{REPORT_ALARM}: {a:?}");
        if record.raised(&event) {
            continue;
        }
        sink.alarm(REPORT_ALARM, &format!("{a:?}"));
        record.mark(event);
    }
}

/// The box's AWS settings as the newest check found them: the switch the order gate reads, and the last passing report
/// that `/.well-known/aws-settings` signs. Until the boot's check passes, after a failed round, or once the last
/// pass is older than [`SETTINGS_MAX_AGE`], orders are refused `AwsRulesMismatch` (an AWS fault, never a tenant stop)
/// and the read-out answers 503.
#[derive(Debug)]
pub struct CheckedSettings {
    /// Set once; every time below is monotonic milliseconds since it.
    epoch: Instant,
    /// When the newest round passed (ms since `epoch`, at least 1); 0 = no pass, or the newest round failed.
    last_pass_ms: AtomicU64,
    last: Mutex<Option<(Report, i64)>>,
}

impl Default for CheckedSettings {
    fn default() -> Self {
        CheckedSettings {
            epoch: Instant::now(),
            last_pass_ms: AtomicU64::new(0),
            last: Mutex::new(None),
        }
    }
}

impl CheckedSettings {
    fn now_ms(&self) -> u64 {
        u64::try_from(
            Instant::now()
                .saturating_duration_since(self.epoch)
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }

    /// A check's outcome: `Some((report, read_at))` when it passed (orders run, the read-out signs it), `None` when it
    /// failed (orders refused and the read-out answers 503 at once, until the next passing check).
    pub fn record(&self, passed: Option<(Report, i64)>) {
        // Stored as now + 1 so that 0 stays "no pass", and the age is exact (no ms lost at the epoch).
        let pass_at = if passed.is_some() {
            self.now_ms().saturating_add(1)
        } else {
            0
        };
        *self.last.lock().unwrap_or_else(|p| p.into_inner()) = passed;
        self.last_pass_ms.store(pass_at, Ordering::SeqCst);
    }

    /// How long ago the newest round passed (monotonic); `None` when it didn't.
    pub fn last_pass_age(&self) -> Option<Duration> {
        match self.last_pass_ms.load(Ordering::SeqCst) {
            0 => None,
            t => Some(Duration::from_millis(
                self.now_ms().saturating_add(1).saturating_sub(t),
            )),
        }
    }

    /// True only while the newest round passed, less than [`SETTINGS_MAX_AGE`] ago. One atomic load and a monotonic
    /// clock read: the order path's whole cost.
    pub fn settings_ok_now(&self) -> bool {
        self.last_pass_age()
            .is_some_and(|age| age <= SETTINGS_MAX_AGE)
    }

    /// The last passing report and its read time, while [`Self::settings_ok_now`].
    pub fn last_passing(&self) -> Option<(Report, i64)> {
        if !self.settings_ok_now() {
            return None;
        }
        self.last.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl AwsSettings for CheckedSettings {
    fn usable(&self) -> Result<(), RefusalReason> {
        if self.settings_ok_now() {
            Ok(())
        } else {
            Err(RefusalReason::AwsRulesMismatch)
        }
    }
}

/// Why one check didn't pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckError {
    /// box-awsrules refused: a mismatch, or `Refusal::Read` for a read that failed.
    Refused(Refusal),
    /// Before or after the AWS reads: release log not fresh, keys not installed, endpoints, no trusted time.
    Other(String),
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // As the boot has always reported it.
            CheckError::Refused(r) => write!(f, "{r:?}"),
            CheckError::Other(s) => f.write_str(s),
        }
    }
}

/// What a failed try means for its round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A setting differs: stop at once, no second try.
    Mismatch,
    /// The box's read right is gone (AccessDenied): stop at once, no second try.
    Denied,
    /// Possibly transient (throttling, a timeout, the release log mid-refresh): try again within the round.
    Retry,
}

/// The read's text carries AWS's error code (box-aws: `"<what>: AWS <status> <code> (request ..)"`, or
/// `"S3 <what>: <status> <code>"`): KMS, IAM and Roles Anywhere say `AccessDeniedException`/`AccessDenied`, S3 says
/// `AccessDenied`.
fn is_access_denied(r: &box_awsrules::check::ReadError) -> bool {
    r.what.contains("AccessDenied")
}

pub fn classify(e: &CheckError) -> Class {
    match e {
        CheckError::Refused(Refusal::Read(r)) if is_access_denied(r) => Class::Denied,
        CheckError::Refused(Refusal::Read(_)) | CheckError::Other(_) => Class::Retry,
        CheckError::Refused(_) => Class::Mismatch,
    }
}

/// The full settings check, once. Boot and loop both run this.
pub trait SettingsCheck: Send + Sync + 'static {
    fn check(&self) -> impl Future<Output = Result<(Report, i64), CheckError>> + Send;
    /// Once, before the first round, in the loop's own task (never blocks an order).
    fn prepare(&self) -> impl Future<Output = ()> + Send {
        async {}
    }
}

/// The one full check against a release-log view: box-awsrules `check_box_settings` over `http`/`session`, then
/// `read_at` = the trusted time once it has finished (no trusted time → a failure). Shared by the boot step
/// ([`check_once`]) and the loop ([`AwsJudge`]).
#[allow(clippy::too_many_arguments)]
pub async fn judge_settings<H: AwsHttp, S: Session>(
    cfg: &BoxConfig,
    sealing_key_arn: &str,
    view: &ReleaseView,
    login_ca_der: Option<&[u8]>,
    http: &H,
    session: &S,
    clock: &TrustedClock,
) -> Result<(Report, i64), CheckError> {
    let exp = crate::awsrules::expectations(cfg, sealing_key_arn);
    let ca = login_ca_der.ok_or_else(|| CheckError::Other("keys not installed".into()))?;
    let endpoints = Endpoints::from_config(&cfg.aws).map_err(|e| CheckError::Other(e.0))?;
    let k = KmsS3::from_parts(http, session, endpoints);
    let report =
        box_awsrules::check::check_box_settings(&k.reads(), &k.sealed_s3(), &exp, view, ca)
            .await
            .map_err(CheckError::Refused)?;
    let read_at = clock
        .trusted_now()
        .map(|t| t.ms() as i64)
        .ok_or_else(|| CheckError::Other("no trusted time after the settings check".into()))?;
    Ok((report, read_at))
}

/// The boot's check: [`judge_settings`] against the view of the release log the boot has just read to its end.
#[allow(clippy::too_many_arguments)]
pub async fn check_once<H: AwsHttp, S: Session>(
    cfg: &BoxConfig,
    sealing_key_arn: &str,
    release_log: &ReleaseLogFollower,
    pcr0: &str,
    login_ca_der: Option<&[u8]>,
    http: &H,
    session: &S,
    clock: &TrustedClock,
) -> Result<(Report, i64), CheckError> {
    let view = crate::awsrules::release_view(release_log, pcr0)
        .ok_or_else(|| CheckError::Other("release log not fresh".into()))?;
    judge_settings(
        cfg,
        sealing_key_arn,
        &view,
        login_ca_der,
        http,
        session,
        clock,
    )
    .await
}

/// The AWS half of the loop's check: judges a release-log view.
pub trait SettingsJudge: Send + Sync + 'static {
    fn judge(
        &self,
        view: ReleaseView,
    ) -> impl Future<Output = Result<(Report, i64), CheckError>> + Send;
}

/// [`judge_settings`] over the loop's OWN AWS client (`http`), never the order path's (`BoxDeps::aws`).
pub struct AwsJudge<H> {
    pub cfg: Arc<BoxConfig>,
    pub sealing_key_arn: String,
    pub login_ca_der: Vec<u8>,
    pub http: Arc<H>,
    pub session: Arc<BoxSession>,
    pub clock: Arc<TrustedClock>,
}

impl<H: AwsHttp + 'static> SettingsJudge for AwsJudge<H> {
    async fn judge(&self, view: ReleaseView) -> Result<(Report, i64), CheckError> {
        judge_settings(
            &self.cfg,
            &self.sealing_key_arn,
            &view,
            Some(&self.login_ca_der),
            &*self.http,
            &*self.session,
            &self.clock,
        )
        .await
    }
}

/// The loop's own release-log follower. A separate instance, built by the box's one follower constructor
/// ([`crate::release_store::new_follower`], as the order path's is), so both apply the same rules; it is not a
/// `ReleaseLogFollower` and gives none out, so no order-path code can take it, and its reads never touch the order
/// path's follower (its refresh lock, its "fresh", its view).
pub struct LoopFollower(ReleaseLogFollower);

impl LoopFollower {
    pub fn new(trust_root: pb_formats::Hash32) -> Self {
        LoopFollower(crate::release_store::new_follower(trust_root))
    }

    /// The view of box versions while this follower is fresh.
    pub fn view(&self, own_pcr0: &str) -> Option<ReleaseView> {
        crate::awsrules::release_view(&self.0, own_pcr0)
    }

    #[cfg(test)]
    pub(crate) fn inner(&self) -> &ReleaseLogFollower {
        &self.0
    }
}

/// The public release-log bucket over the loop's own AWS client (box-freshness `ObjectStore`), as the order path's
/// `LiveLog` reads it but without its follower.
pub struct LogBucket<H> {
    pub http: Arc<H>,
    pub endpoint: box_aws::client::Endpoint,
    pub path_style_bucket: Option<String>,
    pub expected_bucket_owner: String,
}

impl<H: AwsHttp> LogBucket<H> {
    /// The release-log bucket from the image config, owned by the operations account.
    pub fn from_config(cfg: &BoxConfig, http: Arc<H>) -> Self {
        let b = cfg.aws.release_log_bucket();
        LogBucket {
            http,
            endpoint: b.endpoint,
            path_style_bucket: b.path_style_bucket,
            expected_bucket_owner: cfg.aws.operations_account_id.clone(),
        }
    }

    fn store(&self) -> crate::release_store::ReleaseLogStore<'_, H> {
        crate::release_store::ReleaseLogStore {
            s3: box_aws::s3::PublicS3 {
                http: &*self.http,
                endpoint: &self.endpoint,
                path_style_bucket: self.path_style_bucket.as_deref(),
                expected_bucket_owner: &self.expected_bucket_owner,
            },
        }
    }
}

impl<H: AwsHttp> ObjectStore for LogBucket<H> {
    async fn list_key(&self, bucket: Bucket, key: &str) -> Result<KeyListing, StoreError> {
        self.store().list_key(bucket, key).await
    }
    async fn get_version(
        &self,
        bucket: Bucket,
        key: &str,
        version_id: &str,
        max_bytes: u64,
    ) -> Result<Fetched, StoreError> {
        self.store()
            .get_version(bucket, key, version_id, max_bytes)
            .await
    }
}

/// Where the loop's follower's log alarms go: the order path's alarm sink, deduplicated through the record the
/// boot's drain of the order path's follower uses too.
type LogAlarmPath = (Arc<dyn AlarmSink>, Arc<crate::boot_ports::LogAlarmRecord>);

/// The loop's follower and the store it reads.
pub struct LoopLog<St> {
    follower: LoopFollower,
    store: St,
    alarms: Option<LogAlarmPath>,
}

impl<St: ObjectStore> LoopLog<St> {
    pub fn new(follower: LoopFollower, store: St) -> Self {
        LoopLog {
            follower,
            store,
            alarms: None,
        }
    }

    /// Forward the follower's log alarms (equivocation, junk, …) to `sink`, each event once across every follower
    /// drained through `record`. Without this they are dropped.
    pub fn with_alarms(
        mut self,
        sink: Arc<dyn AlarmSink>,
        record: Arc<crate::boot_ports::LogAlarmRecord>,
    ) -> Self {
        self.alarms = Some((sink, record));
        self
    }

    /// The follower's alarms since the last drain, to the sink, deduplicated. Its pauses stay out: a read the loop
    /// can't make is its own "unreadable" alarm.
    fn drain(&self) {
        use box_freshness::follower::FollowerAlarm;
        let mut d = self.follower.0.drain_alarms();
        let Some((sink, record)) = &self.alarms else {
            return;
        };
        let before = d.ordinary.len();
        d.ordinary
            .retain(|a| !matches!(a, FollowerAlarm::Paused { .. }));
        d.total = d.total.saturating_sub((before - d.ordinary.len()) as u64);
        crate::boot_ports::release_log_alarms_once(&**sink, record, d);
    }

    /// One read from the next unread key to the end of the log; a pause is `Err`. The follower's own log alarms go
    /// to the order path's sink, each event once whichever follower saw it first (on a quiet or stopped box no order
    /// refreshes the order path's follower, so this may be the only box that sees an event).
    pub async fn read(&self) -> Result<(), String> {
        let state = self.follower.0.refresh(&self.store).await;
        self.drain();
        match state {
            RefreshState::Fresh { .. } => Ok(()),
            RefreshState::Paused(e) => Err(e),
        }
    }

    /// The first read after boot, from entry 1 (as the boot's own walk, with its limits). Whatever it leaves unread,
    /// each try's [`Self::read`] goes on from.
    ///
    /// This first read opens one connection per request (LogBucket over the loop's own client; the boot's kept
    /// connection is tied to the boot's client). Worst case after the loop is spawned: catch_up ≤ 600 s (BOOT_WALK) +
    /// one 60 s round = 11 min. Counted from the boot's pass, the rest of the boot before the spawn (the recorder's
    /// start and the ledger, `RealBoot::start`) comes on top, so the first round can end up to ~12 min after that
    /// pass: inside SETTINGS_MAX_AGE (12 min) only just, and past it orders are refused until that round passes.
    pub async fn catch_up(&self) {
        let _ = crate::release_store::read_to_end(
            &self.follower.0,
            &self.store,
            crate::release_store::BOOT_WALK,
            tokio::time::sleep,
        )
        .await;
        self.drain();
    }

    pub fn view(&self, own_pcr0: &str) -> Option<ReleaseView> {
        self.follower.view(own_pcr0)
    }
}

/// The loop's check: every try reads its own release log to its end, then judges the AWS settings against that view.
/// A read that fails, pauses or doesn't finish is a failed try (`Other`, retried within the round).
pub struct LoopCheck<St, J> {
    pub log: LoopLog<St>,
    pub pcr0: String,
    pub judge: J,
}

/// What `main.rs` runs: the loop's own follower over its own bucket client, judged over its own AWS client.
pub type BoxSettingsCheck<H> = LoopCheck<LogBucket<H>, AwsJudge<H>>;

impl<St: ObjectStore + 'static, J: SettingsJudge> SettingsCheck for LoopCheck<St, J> {
    async fn check(&self) -> Result<(Report, i64), CheckError> {
        self.log
            .read()
            .await
            .map_err(|e| CheckError::Other(format!("release log not read to its end: {e}")))?;
        let view = self
            .log
            .view(&self.pcr0)
            .ok_or_else(|| CheckError::Other("release log not fresh".into()))?;
        self.judge.judge(view).await
    }
    fn prepare(&self) -> impl Future<Output = ()> + Send {
        self.log.catch_up()
    }
}

/// What one round found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoundOutcome {
    Passed {
        tries: u32,
    },
    /// A setting differs (no second try).
    Mismatch {
        why: String,
    },
    /// AccessDenied (no second try), or every try failed, or the deadline passed.
    Unreadable {
        tries: u32,
        why: String,
    },
}

fn rand_below(span: Duration) -> Duration {
    let mut b = [0u8; 4];
    let r = aws_lc_rs::rand::fill(&mut b).map_or(0, |()| u32::from_le_bytes(b));
    let span_ms = u64::try_from(span.as_millis()).unwrap_or(u64::MAX).max(1);
    Duration::from_millis(u64::from(r) % span_ms)
}

/// One round: up to [`SETTINGS_TRIES`] tries with a short jitter, all inside `deadline` (a try still running at the
/// deadline fails, and so does its round).
pub async fn round<C: SettingsCheck>(
    check: &C,
    deadline: Duration,
) -> (RoundOutcome, Option<(Report, i64)>) {
    let end = Instant::now() + deadline;
    let mut why = String::new();
    let mut tries = 0;
    while tries < SETTINGS_TRIES {
        tries += 1;
        match tokio::time::timeout_at(end, check.check()).await {
            Ok(Ok(passed)) => return (RoundOutcome::Passed { tries }, Some(passed)),
            Ok(Err(e)) => match classify(&e) {
                Class::Mismatch => return (RoundOutcome::Mismatch { why: e.to_string() }, None),
                Class::Denied => {
                    let why = e.to_string();
                    return (RoundOutcome::Unreadable { tries, why }, None);
                }
                Class::Retry => why = e.to_string(),
            },
            Err(_) => {
                why = format!("the round's {}s deadline passed", deadline.as_secs());
                break;
            }
        }
        if tries < SETTINGS_TRIES {
            let wait = TRY_JITTER_MIN + rand_below(TRY_JITTER_SPAN);
            if Instant::now() + wait >= end {
                why = format!("{why}; no time left in the round");
                break;
            }
            tokio::time::sleep(wait).await;
        }
    }
    (RoundOutcome::Unreadable { tries, why }, None)
}

/// Not stopped / stopped on an unreadable round / stopped on a mismatch (ordered: a stop only ever moves up).
const RUNNING: u8 = 0;
const STOPPED_UNREADABLE: u8 = 1;
const STOPPED_MISMATCH: u8 = 2;

/// The background loop's state: the check, the switch it sets, and whether (and why) it has stopped orders.
pub struct SettingsWatch<C> {
    check: C,
    settings: Arc<CheckedSettings>,
    alarms: Arc<dyn AlarmSink>,
    /// The events already alarmed (the release-log alarms' record, shared with the boot).
    alarm_record: Arc<crate::boot_ports::LogAlarmRecord>,
    stopped: AtomicU8,
}

impl<C: SettingsCheck> SettingsWatch<C> {
    /// After the boot's check has passed: `settings` already holds the boot's pass.
    pub fn new(check: C, settings: Arc<CheckedSettings>, alarms: Arc<dyn AlarmSink>) -> Self {
        SettingsWatch {
            check,
            settings,
            alarms,
            alarm_record: Arc::default(),
            stopped: AtomicU8::new(RUNNING),
        }
    }

    /// Deduplicate the passing checks' alarms through `record` (the boot's `RealBoot::log_alarms`), so an event
    /// the boot or an earlier round raised is not raised again.
    pub fn with_alarm_record(mut self, record: Arc<crate::boot_ports::LogAlarmRecord>) -> Self {
        self.alarm_record = record;
        self
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst) != RUNNING
    }

    /// One round, then the switch: a pass stores its time (orders resume at once; after a stop, or a pass that had
    /// gone stale, one "ok again" alarm); a failure clears it at once. One alarm per stop, not per round, except that
    /// a stop that began as "unreadable" and turns into a mismatch alarms the mismatch too (once).
    pub async fn run_round(&self) -> RoundOutcome {
        self.run_round_within(SETTINGS_ROUND_DEADLINE).await
    }

    async fn run_round_within(&self, deadline: Duration) -> RoundOutcome {
        let (outcome, passed) = round(&self.check, deadline).await;
        match passed {
            Some(p) => {
                // The check's own alarms: raised, once per event; the round still passes.
                report_alarms_once(&*self.alarms, &self.alarm_record, &p.0);
                let was_refusing = !self.settings.settings_ok_now();
                self.settings.record(Some(p));
                if self.stopped.swap(RUNNING, Ordering::SeqCst) != RUNNING || was_refusing {
                    self.alarms.alarm(
                        OK_AGAIN_ALARM,
                        "the AWS settings check passed again; orders are accepted",
                    );
                }
            }
            None => {
                self.settings.record(None);
                let (kind, source, why) = match &outcome {
                    RoundOutcome::Mismatch { why } => (STOPPED_MISMATCH, MISMATCH_ALARM, why),
                    RoundOutcome::Unreadable { why, .. } => {
                        (STOPPED_UNREADABLE, UNREADABLE_ALARM, why)
                    }
                    RoundOutcome::Passed { .. } => unreachable!("a pass has a report"),
                };
                if self.stopped.fetch_max(kind, Ordering::SeqCst) < kind {
                    let detail = format!(
                        "HIGH: orders refused AwsRulesMismatch until a settings round passes: {why}"
                    );
                    self.alarms.alarm(source, &detail);
                }
            }
        }
        outcome
    }

    /// 3..5 min, random, while the settings pass; 15..30 s after a stop. Both from the box's own random source
    /// (aws-lc-rs, as every other random value of the box).
    pub fn next_wait(&self) -> Duration {
        if self.is_stopped() {
            AFTER_STOP_MIN + rand_below(AFTER_STOP_SPAN)
        } else {
            SETTINGS_RECHECK_MIN + rand_below(SETTINGS_RECHECK_SPAN)
        }
    }
}

impl<C: SettingsCheck> SettingsWatch<C> {
    /// Runs rounds for the life of the box, one at a time, the first one a random 3..5 min after the boot's
    /// (the check's `prepare`, e.g. the loop's own first log read, runs inside that wait).
    pub fn spawn(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let start = Instant::now();
            let first = self.next_wait();
            self.check.prepare().await;
            tokio::time::sleep(first.saturating_sub(start.elapsed())).await;
            loop {
                self.run_round().await;
                tokio::time::sleep(self.next_wait()).await;
            }
        })
    }
}

/// Fakes shared with the order path's tests.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicI64;

    /// One scripted answer of the fake check.
    #[derive(Clone, Debug)]
    pub enum Answer {
        Pass,
        Refuse(Refusal),
        Other(String),
        /// Never answers.
        Hang,
    }

    /// Answers from `script` in turn, then `then` for ever. Counts its calls (its own "handle"); a pass's
    /// `read_at` is `wall`, a stand-in for the wall/trusted clock that tests may jump.
    pub struct Scripted {
        pub script: Mutex<VecDeque<Answer>>,
        pub then: Mutex<Answer>,
        pub calls: AtomicU64,
        pub wall: AtomicI64,
        /// When each call came (monotonic).
        pub times: Mutex<Vec<Instant>>,
        /// The alarms the next passing reports carry.
        pub alarms: Mutex<Vec<box_awsrules::check::Alarm>>,
    }

    impl Scripted {
        pub fn new(then: Answer) -> Arc<Self> {
            Arc::new(Scripted {
                script: Mutex::new(VecDeque::new()),
                then: Mutex::new(then),
                calls: AtomicU64::new(0),
                wall: AtomicI64::new(1_796_671_172_000),
                times: Mutex::new(Vec::new()),
                alarms: Mutex::new(Vec::new()),
            })
        }
        pub fn then(&self, a: Answer) {
            *self.then.lock().unwrap() = a;
        }
        pub fn push(&self, a: Answer) {
            self.script.lock().unwrap().push_back(a);
        }
        pub fn calls(&self) -> u64 {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl SettingsCheck for Arc<Scripted> {
        fn check(&self) -> impl Future<Output = Result<(Report, i64), CheckError>> + Send {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.times.lock().unwrap().push(Instant::now());
            let report = Report {
                alarms: self.alarms.lock().unwrap().clone(),
                ..Report::default()
            };
            let a = self
                .script
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| self.then.lock().unwrap().clone());
            let wall = self.wall.load(Ordering::SeqCst);
            async move {
                match a {
                    Answer::Pass => Ok((report, wall)),
                    Answer::Refuse(r) => Err(CheckError::Refused(r)),
                    Answer::Other(s) => Err(CheckError::Other(s)),
                    Answer::Hang => std::future::pending().await,
                }
            }
        }
    }

    #[derive(Default)]
    pub struct Alarms(pub Mutex<Vec<(&'static str, String)>>);

    impl AlarmSink for Alarms {
        fn alarm(&self, source: &'static str, detail: &str) {
            self.0.lock().unwrap().push((source, detail.to_string()));
        }
    }

    impl Alarms {
        pub fn count(&self, source: &str) -> usize {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|(s, _)| *s == source)
                .count()
        }
        pub fn total(&self) -> usize {
            self.0.lock().unwrap().len()
        }
    }

    /// The boot's pass, then a watch over `check`.
    pub fn started(
        check: Arc<Scripted>,
    ) -> (
        Arc<SettingsWatch<Arc<Scripted>>>,
        Arc<CheckedSettings>,
        Arc<Alarms>,
    ) {
        let settings = Arc::new(CheckedSettings::default());
        settings.record(Some((Report::default(), 1)));
        let alarms = Arc::new(Alarms::default());
        let w = started_with(check, settings.clone(), alarms.clone());
        (w, settings, alarms)
    }

    /// A watch over `check` on a switch the boot has already set.
    pub fn started_with(
        check: Arc<Scripted>,
        settings: Arc<CheckedSettings>,
        alarms: Arc<Alarms>,
    ) -> Arc<SettingsWatch<Arc<Scripted>>> {
        Arc::new(SettingsWatch::new(check, settings, alarms))
    }

    /// A trust policy that differs from the rendered template.
    pub fn trust_policy_changed() -> Refusal {
        Refusal::PolicyMismatch {
            kind: "role-trust",
            arn: "arn:aws:iam::111122223333:role/pb-box".into(),
            deployed_sha256: "a".repeat(64),
            expected_sha256: "b".repeat(64),
        }
    }

    /// An extra enabled Roles Anywhere trust anchor.
    pub fn anchor_added() -> Refusal {
        Refusal::TrustAnchor(
            "2 enabled trust anchors; only the box's own may be enabled, not [\"x\"]".into(),
        )
    }

    /// A grant on one of the box's own keys (the rule-book key).
    pub fn grant_on_own_key() -> Refusal {
        Refusal::Grants {
            arn: "arn:aws:kms:eu-central-1:111122223333:key/00000000-0000-4000-8000-0000000000b1"
                .into(),
            count: 1,
        }
    }

    /// The box role's ReadSettings statement removed: IAM answers AccessDenied.
    pub fn read_right_removed() -> Refusal {
        Refusal::Read(box_awsrules::check::ReadError {
            what: "IAM GetRolePolicy: AWS 403 AccessDenied (request r-1)".into(),
            request_id: Some("r-1".into()),
        })
    }

    /// A read that may be transient.
    pub fn throttled() -> Refusal {
        Refusal::Read(box_awsrules::check::ReadError {
            what: "KMS ListGrants: AWS 400 ThrottlingException (request r-2)".into(),
            request_id: Some("r-2".into()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    const REFUSED: Result<(), RefusalReason> = Err(RefusalReason::AwsRulesMismatch);

    /// A setting changed AFTER the box is serving → the next round refuses orders at once with one
    /// HIGH alarm, after ONE try; then restored → the next round passes, orders resume, "ok again" once.
    #[tokio::test(start_paused = true)]
    async fn a_setting_changed_after_start_stops_orders_and_comes_back_once() {
        for (name, r) in [
            ("1 role trust policy changed", trust_policy_changed()),
            ("2 trust anchor added", anchor_added()),
            ("3 grant on an own key", grant_on_own_key()),
        ] {
            let check = Scripted::new(Answer::Pass);
            let (w, s, alarms) = started(check.clone());
            assert_eq!(s.usable(), Ok(()), "{name}: serving after the boot's pass");
            assert_eq!(
                w.run_round().await,
                RoundOutcome::Passed { tries: 1 },
                "{name}"
            );
            check.then(Answer::Refuse(r.clone()));
            let out = w.run_round().await;
            assert!(
                matches!(out, RoundOutcome::Mismatch { .. }),
                "{name}: {out:?}"
            );
            assert_eq!(check.calls(), 2, "{name}: a mismatch is never tried again");
            assert_eq!(s.usable(), REFUSED, "{name}");
            assert!(
                s.last_passing().is_none(),
                "{name}: the read-out answers 503"
            );
            assert_eq!(alarms.count(MISMATCH_ALARM), 1, "{name}");
            // Still changed: refused, and no second alarm for the same stop.
            w.run_round().await;
            assert_eq!(s.usable(), REFUSED, "{name}");
            assert_eq!(
                alarms.count(MISMATCH_ALARM),
                1,
                "{name}: one alarm per stop"
            );
            let wait = w.next_wait();
            assert!(wait >= AFTER_STOP_MIN && wait < AFTER_STOP_MIN + AFTER_STOP_SPAN);
            // The way back.
            check.then(Answer::Pass);
            assert_eq!(
                w.run_round().await,
                RoundOutcome::Passed { tries: 1 },
                "{name}"
            );
            assert_eq!(s.usable(), Ok(()), "{name}");
            assert_eq!(alarms.count(OK_AGAIN_ALARM), 1, "{name}");
            let wait = w.next_wait();
            assert!(
                wait >= SETTINGS_RECHECK_MIN && wait < SETTINGS_RECHECK_EVERY,
                "{name}: {wait:?}"
            );
            assert_eq!(alarms.total(), 2, "{name}: {:?}", alarms.0.lock().unwrap());
        }
    }

    /// The read right removed → AccessDenied → stop at once, without a second try.
    #[tokio::test(start_paused = true)]
    async fn access_denied_stops_at_once_without_a_retry() {
        let check = Scripted::new(Answer::Refuse(read_right_removed()));
        let (w, s, alarms) = started(check.clone());
        let t0 = Instant::now();
        let out = w.run_round().await;
        assert!(
            matches!(out, RoundOutcome::Unreadable { tries: 1, .. }),
            "{out:?}"
        );
        assert_eq!(check.calls(), 1);
        assert_eq!(Instant::now(), t0, "no jitter wait: stopped at once");
        assert_eq!(s.usable(), REFUSED);
        assert_eq!(alarms.count(UNREADABLE_ALARM), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_transient_error_then_a_pass_within_the_round_never_stops_orders() {
        let check = Scripted::new(Answer::Pass);
        check.push(Answer::Refuse(throttled()));
        let (w, s, alarms) = started(check.clone());
        // Orders run during the retry too: the round has not failed yet.
        let probe = {
            let s = s.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(500)).await;
                s.usable()
            })
        };
        assert_eq!(w.run_round().await, RoundOutcome::Passed { tries: 2 });
        assert_eq!(probe.await.unwrap(), Ok(()));
        assert_eq!(check.calls(), 2);
        assert_eq!(s.usable(), Ok(()));
        assert_eq!(alarms.total(), 0, "no stop, no ok again");
        assert!(!w.is_stopped());
    }

    #[tokio::test(start_paused = true)]
    async fn three_failed_tries_fail_the_round_and_stop_orders() {
        let check = Scripted::new(Answer::Refuse(throttled()));
        let (w, s, alarms) = started(check.clone());
        let t0 = Instant::now();
        let out = w.run_round().await;
        assert!(
            matches!(out, RoundOutcome::Unreadable { tries: 3, .. }),
            "{out:?}"
        );
        assert_eq!(check.calls(), 3);
        assert!(
            Instant::now() - t0 < SETTINGS_ROUND_DEADLINE,
            "short jitter, inside the deadline"
        );
        assert_eq!(s.usable(), REFUSED);
        assert_eq!(alarms.count(UNREADABLE_ALARM), 1);
        // A release log mid-refresh or no trusted time counts as a failed try too.
        let check = Scripted::new(Answer::Other("release log not fresh".into()));
        let (w, s, _) = started(check.clone());
        w.run_round().await;
        assert_eq!((check.calls(), s.usable()), (3, REFUSED));
    }

    #[tokio::test(start_paused = true)]
    async fn a_check_hung_past_the_deadline_fails_its_try_and_the_round() {
        let check = Scripted::new(Answer::Hang);
        let (w, s, alarms) = started(check.clone());
        let t0 = Instant::now();
        let out = w.run_round().await;
        assert!(
            matches!(out, RoundOutcome::Unreadable { tries: 1, .. }),
            "{out:?}"
        );
        assert_eq!(Instant::now() - t0, SETTINGS_ROUND_DEADLINE);
        assert_eq!(
            s.usable(),
            REFUSED,
            "cleared at once, not after SETTINGS_MAX_AGE"
        );
        assert_eq!(alarms.count(UNREADABLE_ALARM), 1);
    }

    /// Every round moves last_pass on; a loop that is dead (aborted) or hangs leaves no
    /// newer pass, and orders are refused once the last one is older than SETTINGS_MAX_AGE, Ok before.
    #[tokio::test(start_paused = true)]
    async fn last_pass_advances_every_round_and_a_stale_one_refuses() {
        let check = Scripted::new(Answer::Pass);
        let (w, s, _) = started(check.clone());
        let task = w.clone().spawn();
        for round in 1..=4u64 {
            // Until the loop's next round (3..5 min, random), then just after it.
            while check.calls() < round {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert_eq!(check.calls(), round);
            assert!(
                s.last_pass_age().unwrap() < Duration::from_secs(1),
                "round {round}"
            );
            assert_eq!(s.usable(), Ok(()));
        }
        // The loop dies: nothing clears the switch, but its age does.
        task.abort();
        tokio::time::sleep(SETTINGS_MAX_AGE - Duration::from_secs(1)).await;
        assert_eq!(s.usable(), Ok(()), "inside SETTINGS_MAX_AGE");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(s.usable(), REFUSED, "past SETTINGS_MAX_AGE");
        assert!(s.last_passing().is_none());
        // A stale pass that comes back alarms "ok again" once.
        let alarms = Arc::new(Alarms::default());
        let w = SettingsWatch::new(check.clone(), s.clone(), alarms.clone());
        w.run_round().await;
        w.run_round().await;
        assert_eq!((s.usable(), alarms.count(OK_AGAIN_ALARM)), (Ok(()), 1));

        // A loop that hangs inside its check: the deadline clears the switch at once.
        let check = Scripted::new(Answer::Pass);
        let (w, s, _) = started(check.clone());
        check.then(Answer::Hang);
        let _task = w.clone().spawn();
        tokio::time::sleep(SETTINGS_RECHECK_EVERY + SETTINGS_ROUND_DEADLINE).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(s.usable(), REFUSED, "cleared at the round's deadline");
    }

    /// After a stop, a run of passing rounds alarms "ok again" exactly once; a second stop alarms again
    /// and its way back alarms once more.
    #[tokio::test(start_paused = true)]
    async fn ok_again_is_alarmed_exactly_once_per_stop() {
        let check = Scripted::new(Answer::Refuse(trust_policy_changed()));
        let (w, s, alarms) = started(check.clone());
        let task = w.clone().spawn();
        tokio::time::sleep(SETTINGS_RECHECK_EVERY + Duration::from_millis(1)).await;
        assert!(w.is_stopped());
        check.then(Answer::Pass);
        // After a stop rounds come every 15..30 s: within 31 s the first pass resumes orders.
        tokio::time::sleep(AFTER_STOP_MIN + AFTER_STOP_SPAN + Duration::from_secs(1)).await;
        assert_eq!(s.usable(), Ok(()));
        // Many more passing rounds: still one "ok again".
        tokio::time::sleep(SETTINGS_RECHECK_EVERY * 6).await;
        assert!(check.calls() >= 8, "{}", check.calls());
        assert_eq!(alarms.count(OK_AGAIN_ALARM), 1);
        assert_eq!(alarms.count(MISMATCH_ALARM), 1);
        // A second stop and its way back.
        check.then(Answer::Refuse(anchor_added()));
        tokio::time::sleep(SETTINGS_RECHECK_EVERY).await;
        assert_eq!(s.usable(), REFUSED);
        check.then(Answer::Pass);
        tokio::time::sleep(AFTER_STOP_MIN + AFTER_STOP_SPAN + Duration::from_secs(1)).await;
        assert_eq!(s.usable(), Ok(()));
        assert_eq!(alarms.count(MISMATCH_ALARM), 2);
        assert_eq!(alarms.count(OK_AGAIN_ALARM), 2);
        task.abort();
    }

    /// The gate reads monotonic time only. The pass's read_at (trusted/wall time) can jump a day back or a
    /// year forward: orders stay accepted inside SETTINGS_MAX_AGE and are refused after it, exactly as without a jump.
    #[tokio::test(start_paused = true)]
    async fn a_wall_clock_jump_changes_nothing() {
        let check = Scripted::new(Answer::Pass);
        let (w, s, _) = started(check.clone());
        let day = 24 * 3600 * 1000;
        for jump in [-day, 365 * day, 0, i64::MIN / 2] {
            check.wall.store(1_796_671_172_000 + jump, Ordering::SeqCst);
            w.run_round().await;
            assert_eq!(s.usable(), Ok(()), "jump {jump}");
            assert_eq!(
                s.last_passing().map(|l| l.1),
                Some(1_796_671_172_000 + jump)
            );
        }
        tokio::time::sleep(SETTINGS_MAX_AGE).await;
        assert_eq!(s.usable(), Ok(()), "exactly SETTINGS_MAX_AGE still counts");
        check.wall.store(1_796_671_172_000 - day, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(s.usable(), REFUSED, "only the monotonic age decides");
    }

    /// Passing rounds come a random 3..5 min apart (the first one too, after the boot's
    /// pass), never at a fixed time after the public `read_at`; after a stop the 15..30 s rounds stay. A pass is
    /// never older than SETTINGS_MAX_AGE on a live loop.
    #[tokio::test(start_paused = true)]
    async fn passing_rounds_come_3_to_5_minutes_apart_at_random() {
        assert_eq!(
            SETTINGS_RECHECK_MIN + SETTINGS_RECHECK_SPAN,
            SETTINGS_RECHECK_EVERY
        );
        assert!(SETTINGS_RECHECK_EVERY + SETTINGS_ROUND_DEADLINE <= SETTINGS_MAX_AGE / 2);
        let check = Scripted::new(Answer::Pass);
        let (w, s, _) = started(check.clone());
        let t0 = Instant::now();
        let task = w.clone().spawn();
        for _ in 0..(3 * 60) {
            tokio::time::sleep(Duration::from_secs(20)).await;
            assert_eq!(s.usable(), Ok(()));
        }
        task.abort();
        let times = check.times.lock().unwrap().clone();
        assert!(times.len() >= 12, "{} rounds in an hour", times.len());
        let mut gaps = vec![times[0] - t0];
        gaps.extend(times.windows(2).map(|p| p[1] - p[0]));
        for g in &gaps {
            assert!(
                *g >= SETTINGS_RECHECK_MIN && *g < SETTINGS_RECHECK_EVERY,
                "{g:?} in {gaps:?}"
            );
        }
        let distinct: std::collections::BTreeSet<Duration> = gaps.iter().copied().collect();
        assert!(distinct.len() > 1, "random, not fixed: {gaps:?}");
        // After a stop: 15..30 s.
        check.then(Answer::Refuse(trust_policy_changed()));
        w.run_round().await;
        for _ in 0..20 {
            let wait = w.next_wait();
            assert!(wait >= AFTER_STOP_MIN && wait < AFTER_STOP_MIN + AFTER_STOP_SPAN);
        }
    }

    /// A passing check's alarms (a switched-off PCR0 still named in a key policy) are raised through
    /// the sink, once per event, deduplicated through the release-log alarms' record (shared with the boot); the
    /// round still passes and orders run.
    #[tokio::test(start_paused = true)]
    async fn a_passing_rounds_alarms_are_raised_once_per_event() {
        use crate::boot_ports::LogAlarmRecord;
        use box_awsrules::check::Alarm;
        let off = |pcr0: &str| Alarm::SwitchedOffPcr0Listed {
            arn: "arn:aws:kms:eu-central-1:111122223333:key/pass".into(),
            pcr0: pcr0.into(),
        };
        let check = Scripted::new(Answer::Pass);
        let settings = Arc::new(CheckedSettings::default());
        settings.record(Some((Report::default(), 1)));
        let alarms = Arc::new(Alarms::default());
        let record = Arc::new(LogAlarmRecord::default());
        // The boot raised this one already.
        let boot = Report {
            alarms: vec![off(&"cc".repeat(48))],
            ..Report::default()
        };
        report_alarms_once(&*alarms, &record, &boot);
        assert_eq!(alarms.count(REPORT_ALARM), 1);
        let w = SettingsWatch::new(check.clone(), settings.clone(), alarms.clone())
            .with_alarm_record(record.clone());
        *check.alarms.lock().unwrap() = vec![off(&"cc".repeat(48))];
        assert_eq!(w.run_round().await, RoundOutcome::Passed { tries: 1 });
        assert_eq!(alarms.count(REPORT_ALARM), 1, "the boot's event, not again");
        // A new event: raised once, however many rounds still see it.
        *check.alarms.lock().unwrap() = vec![off(&"cc".repeat(48)), off(&"dd".repeat(48))];
        for _ in 0..3 {
            assert_eq!(w.run_round().await, RoundOutcome::Passed { tries: 1 });
        }
        assert_eq!(alarms.count(REPORT_ALARM), 2);
        let got = alarms.0.lock().unwrap().clone();
        assert!(got[1].1.contains(&"dd".repeat(48)), "{got:?}");
        // An alarm, not a stop.
        assert_eq!(settings.usable(), Ok(()));
        assert!(!w.is_stopped());
        assert_eq!(alarms.total(), 2, "no mismatch, no ok again: {got:?}");
    }

    // AccessDenied is recognised by the read's text, so the text is pinned as box-aws itself writes it (reads.rs
    // from_call = "<what>: <AwsError>", AwsError's Display = "AWS <status> <code> (request <id>)"; S3: "S3 <what>:
    // <status> <code>"), for KMS and IAM (and Roles Anywhere) and S3. A wording change in box-aws then fails here
    // instead of becoming a silent retry.
    #[test]
    fn access_denied_is_recognised_in_the_exact_text_box_aws_writes() {
        let aws = |status: u16, code: &str| box_aws::http::AwsError {
            status,
            request_id: Some("r-1".into()),
            code: code.into(),
            message: "denied".into(),
        };
        let read = |what: String| {
            Refusal::Read(box_awsrules::check::ReadError {
                what,
                request_id: None,
            })
        };
        let denied = [
            format!("KMS DescribeKey: {}", aws(400, "AccessDeniedException")),
            format!("KMS GetKeyPolicy: {}", aws(400, "AccessDeniedException")),
            format!("IAM GetRole: {}", aws(403, "AccessDenied")),
            format!(
                "Roles Anywhere ListTrustAnchors: {}",
                aws(403, "AccessDeniedException")
            ),
            format!("S3 GetBucketPolicy: {} {}", 403, "AccessDenied"),
        ];
        assert_eq!(
            denied[0],
            "KMS DescribeKey: AWS 400 AccessDeniedException (request r-1)"
        );
        for what in denied {
            assert_eq!(
                classify(&CheckError::Refused(read(what.clone()))),
                Class::Denied,
                "{what}"
            );
        }
        // Other AWS answers are retried within the round, never taken for a lost read right.
        for what in [
            format!("KMS DescribeKey: {}", aws(400, "ThrottlingException")),
            format!("IAM GetRole: {}", aws(500, "ServiceFailure")),
        ] {
            assert_eq!(
                classify(&CheckError::Refused(read(what.clone()))),
                Class::Retry,
                "{what}"
            );
        }
    }

    #[test]
    fn errors_are_classified_stop_now_or_retry() {
        let refused = |r| classify(&CheckError::Refused(r));
        assert_eq!(refused(trust_policy_changed()), Class::Mismatch);
        assert_eq!(refused(anchor_added()), Class::Mismatch);
        assert_eq!(refused(grant_on_own_key()), Class::Mismatch);
        assert_eq!(refused(Refusal::KeyDisabled("k".into())), Class::Mismatch);
        assert_eq!(refused(read_right_removed()), Class::Denied);
        let kms_denied = Refusal::Read(box_awsrules::check::ReadError {
            what: "KMS GetKeyPolicy: AWS 400 AccessDeniedException (request r)".into(),
            request_id: None,
        });
        assert_eq!(refused(kms_denied), Class::Denied);
        assert_eq!(refused(throttled()), Class::Retry);
        assert_eq!(
            classify(&CheckError::Other(
                "no trusted time after the settings check".into()
            )),
            Class::Retry
        );
        // The boot's error text is unchanged.
        assert_eq!(
            CheckError::Refused(Refusal::KeyDisabled("k".into())).to_string(),
            format!("{:?}", Refusal::KeyDisabled("k".into()))
        );
    }

    /// A stop that began as "unreadable" and turns into a mismatch alarms the mismatch too, once; it never goes back
    /// down to a second "unreadable".
    #[tokio::test(start_paused = true)]
    async fn an_unreadable_stop_that_becomes_a_mismatch_alarms_the_mismatch_once() {
        let check = Scripted::new(Answer::Refuse(throttled()));
        let (w, s, alarms) = started(check.clone());
        w.run_round().await;
        assert_eq!(
            (alarms.count(UNREADABLE_ALARM), alarms.count(MISMATCH_ALARM)),
            (1, 0)
        );
        check.then(Answer::Refuse(trust_policy_changed()));
        w.run_round().await;
        w.run_round().await;
        assert_eq!(
            (alarms.count(UNREADABLE_ALARM), alarms.count(MISMATCH_ALARM)),
            (1, 1)
        );
        check.then(Answer::Refuse(throttled()));
        w.run_round().await;
        assert_eq!(
            (alarms.count(UNREADABLE_ALARM), alarms.count(MISMATCH_ALARM)),
            (1, 1)
        );
        assert_eq!(s.usable(), REFUSED);
        check.then(Answer::Pass);
        w.run_round().await;
        assert_eq!((s.usable(), alarms.count(OK_AGAIN_ALARM)), (Ok(()), 1));
        assert_eq!(alarms.total(), 3);
    }

    // ---- the loop's own release log, over a REAL follower and a scenario store

    use box_freshness::store::Version;
    use pb_formats::Hash32;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    /// The running box's own PCR0 (activated before the scenario's entries; the fake judge always knows it).
    fn own() -> String {
        "ab".repeat(48)
    }

    /// A release log from a spec-tests scenario (pb-releaselog/tests/vectors/spec), as rulebook.rs' tests serve one:
    /// only the first `visible` entries exist yet; `down` fails every read; `hang` never answers.
    struct ScenarioStore {
        objects: BTreeMap<String, (Vec<u8>, bool, String, i64)>,
        visible: AtomicUsize,
        down: AtomicBool,
        hang: AtomicBool,
    }

    fn scenario(name: &str) -> (Arc<ScenarioStore>, Hash32) {
        let path = format!(
            "{}/../pb-releaselog/tests/vectors/spec/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let s: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut objects = BTreeMap::new();
        for o in s["objects"].as_array().unwrap() {
            let v0 = pb_formats::B64u(o["versions_b64u"][0].as_str().unwrap().into())
                .decode()
                .unwrap();
            objects.insert(
                o["key"].as_str().unwrap().to_owned(),
                (
                    v0,
                    o["fetchable"].as_bool().unwrap(),
                    o["checksum"].as_str().unwrap_or("ok").to_owned(),
                    o["s3_stored_at"].as_i64().unwrap(),
                ),
            );
        }
        let n = objects.len();
        let store = ScenarioStore {
            objects,
            visible: AtomicUsize::new(n),
            down: AtomicBool::new(false),
            hang: AtomicBool::new(false),
        };
        (
            Arc::new(store),
            Hash32(s["trust_root"].as_str().unwrap().into()),
        )
    }

    impl ScenarioStore {
        fn shown(&self, key: &str) -> Option<&(Vec<u8>, bool, String, i64)> {
            let i = self.objects.keys().position(|k| k == key)?;
            (i < self.visible.load(Ordering::SeqCst)).then(|| &self.objects[key])
        }
        async fn gate(&self) -> Result<(), StoreError> {
            if self.hang.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            if self.down.load(Ordering::SeqCst) {
                return Err(StoreError::Unavailable("test outage".into()));
            }
            Ok(())
        }
    }

    /// A handle the test keeps while the follower reads through it.
    #[derive(Clone)]
    struct Shared(Arc<ScenarioStore>);

    impl ObjectStore for Shared {
        async fn list_key(&self, _: Bucket, key: &str) -> Result<KeyListing, StoreError> {
            self.0.gate().await?;
            Ok(match self.0.shown(key) {
                None => KeyListing::default(),
                Some((_, _, _, at)) => {
                    let v = Version {
                        version_id: "v0".into(),
                        last_modified: *at,
                    };
                    KeyListing {
                        versions: vec![v.clone()],
                        oldest: Some(v),
                        total_versions: 1,
                        server_time: Some(*at),
                        ..Default::default()
                    }
                }
            })
        }
        async fn get_version(
            &self,
            _: Bucket,
            key: &str,
            _: &str,
            _: u64,
        ) -> Result<Fetched, StoreError> {
            self.0.gate().await?;
            let (bytes, fetchable, checksum, _) = self.0.shown(key).ok_or(StoreError::NotFound)?;
            if !fetchable {
                return Err(StoreError::Unavailable("not fetchable".into()));
            }
            if checksum == "mismatch" {
                return Err(StoreError::ChecksumMismatch);
            }
            Ok(Fetched::Body {
                bytes: bytes.clone(),
                full_object_checksum: checksum != "missing",
            })
        }
    }

    /// box-awsrules' PCR0 rule (check.rs, `UnknownPcr0`) over the view it is given: every PCR0 the key policies list
    /// must be live or switched off in the log (or the box's own).
    #[derive(Default)]
    struct PolicyJudge {
        listed: Mutex<Vec<String>>,
        calls: AtomicU64,
    }

    impl SettingsJudge for Arc<PolicyJudge> {
        fn judge(
            &self,
            view: ReleaseView,
        ) -> impl Future<Output = Result<(Report, i64), CheckError>> + Send {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let listed = self.listed.lock().unwrap().clone();
            async move {
                for p in listed {
                    let known = p == view.own_pcr0
                        || view.live_pcr0s.contains(&p)
                        || view.switched_off_pcr0s.contains(&p);
                    if !known {
                        return Err(CheckError::Refused(Refusal::UnknownPcr0 {
                            arn: "arn:aws:kms:eu-central-1:111122223333:key/rulebook".into(),
                            pcr0: p,
                        }));
                    }
                }
                Ok((Report::default(), 7))
            }
        }
    }

    type ScenarioWatch = SettingsWatch<LoopCheck<Shared, Arc<PolicyJudge>>>;

    /// The boot has passed; the loop has its OWN follower (the box's one constructor) over `store`.
    fn loop_over(
        store: &Arc<ScenarioStore>,
        root: Hash32,
    ) -> (
        Arc<ScenarioWatch>,
        Arc<PolicyJudge>,
        Arc<CheckedSettings>,
        Arc<Alarms>,
    ) {
        let judge = Arc::new(PolicyJudge::default());
        let check = LoopCheck {
            log: LoopLog::new(LoopFollower::new(root), Shared(store.clone())),
            pcr0: own(),
            judge: judge.clone(),
        };
        let settings = Arc::new(CheckedSettings::default());
        settings.record(Some((Report::default(), 1)));
        let alarms = Arc::new(Alarms::default());
        let w = Arc::new(SettingsWatch::new(check, settings.clone(), alarms.clone()));
        (w, judge, settings, alarms)
    }

    /// No orders at all (nothing else reads the log): one round finds the log unreadable and stops; the next round
    /// reads it ITSELF, passes and orders run again. No restart, no order needed.
    #[tokio::test(start_paused = true)]
    async fn no_orders_a_failed_log_read_then_a_good_one_resumes_without_restart() {
        let (store, root) = scenario("normal_release_to_activation.json");
        let (w, judge, s, alarms) = loop_over(&store, root);
        let task = w.clone().spawn();
        // The loop's first read (prepare) is done long before its first round (3..5 min after the start).
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            w.check.log.view(&own()).is_some(),
            "the loop has read the log itself"
        );
        assert_eq!(judge.calls.load(Ordering::SeqCst), 0, "no round yet");
        store.down.store(true, Ordering::SeqCst);
        tokio::time::sleep(
            SETTINGS_RECHECK_EVERY + SETTINGS_ROUND_DEADLINE + Duration::from_secs(2),
        )
        .await;
        assert_eq!(s.usable(), REFUSED, "every try's own log read failed");
        assert_eq!(alarms.count(UNREADABLE_ALARM), 1);
        assert_eq!(
            judge.calls.load(Ordering::SeqCst),
            0,
            "never judged on an unread log"
        );
        store.down.store(false, Ordering::SeqCst);
        tokio::time::sleep(AFTER_STOP_MIN + AFTER_STOP_SPAN + Duration::from_secs(1)).await;
        assert_eq!(s.usable(), Ok(()), "the next round read the log and passed");
        assert_eq!(alarms.count(OK_AGAIN_ALARM), 1);
        assert!(!w.is_stopped());
        task.abort();
    }

    /// No orders: a new version is activated, then the key policies list both PCR0s. The loop's own read sees the
    /// activation, so the round passes. Without that read (the view from before the activation) the same policies
    /// would be refused UnknownPcr0: the stop this fixes.
    #[tokio::test(start_paused = true)]
    async fn no_orders_an_activation_then_both_pcr0s_listed_passes() {
        let (store, root) = scenario("normal_release_to_activation.json");
        // The activation's PCR0, from a full read of the scenario.
        let full = crate::release_store::new_follower(root.clone());
        assert!(matches!(
            full.refresh(&Shared(store.clone())).await,
            RefreshState::Fresh { .. }
        ));
        let new = full
            .report()
            .unwrap()
            .activations
            .last()
            .unwrap()
            .pcr0
            .clone();
        assert_ne!(new, own());
        // The activation hasn't landed yet when the loop starts.
        let n = store.objects.len();
        store.visible.store(n - 1, Ordering::SeqCst);
        let (w, judge, s, alarms) = loop_over(&store, root);
        w.check.prepare().await;
        assert_eq!(w.run_round().await, RoundOutcome::Passed { tries: 1 });
        let before = w.check.log.view(&own()).unwrap();
        assert!(!before.live_pcr0s.contains(&new) && !before.switched_off_pcr0s.contains(&new));
        // The activation lands, and the policies list both PCR0s.
        store.visible.store(n, Ordering::SeqCst);
        *judge.listed.lock().unwrap() = vec![own(), new.clone()];
        let stale = judge.judge(before).await;
        assert!(matches!(
            stale,
            Err(CheckError::Refused(Refusal::UnknownPcr0 { .. }))
        ));
        assert_eq!(w.run_round().await, RoundOutcome::Passed { tries: 1 });
        let after = w.check.log.view(&own()).unwrap();
        assert!(after.live_pcr0s.contains(&new) || after.switched_off_pcr0s.contains(&new));
        assert_eq!(s.usable(), Ok(()));
        assert_eq!(alarms.total(), 0, "no stop");
    }

    /// The loop's log read hangs: an order at that moment is neither delayed nor refused. The order path's follower
    /// (its own instance) refreshes at once and stays fresh, its view unchanged by anything the loop read, and the
    /// switch still holds the last pass. The hung try fails at the round's deadline (the loop's own stop).
    #[tokio::test(start_paused = true)]
    async fn a_hung_log_read_of_the_loop_never_delays_or_refuses_an_order() {
        let (loop_store, root) = scenario("normal_release_to_activation.json");
        let (order_store, _) = scenario("normal_release_to_activation.json");
        let order_log = crate::release_store::new_follower(root.clone());
        let order_s3 = Shared(order_store);
        assert!(matches!(
            order_log.refresh(&order_s3).await,
            RefreshState::Fresh { .. }
        ));
        let order_view = crate::awsrules::release_view(&order_log, &own());
        let (w, _, s, alarms) = loop_over(&loop_store, root);
        w.check.prepare().await;
        loop_store.hang.store(true, Ordering::SeqCst);
        let round = {
            let w = w.clone();
            tokio::spawn(async move { w.run_round().await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        // An order now: the gate, then its own log read.
        let t = Instant::now();
        assert_eq!(s.usable(), Ok(()));
        assert!(matches!(
            order_log.refresh(&order_s3).await,
            RefreshState::Fresh { .. }
        ));
        assert_eq!(Instant::now(), t, "not delayed");
        assert!(order_log.is_fresh());
        let out = round.await.unwrap();
        assert!(
            matches!(out, RoundOutcome::Unreadable { tries: 1, .. }),
            "{out:?}"
        );
        assert_eq!(alarms.count(UNREADABLE_ALARM), 1);
        // The loop's dropped read cleared only its own follower.
        assert!(!w.check.log.follower.inner().is_fresh());
        assert!(order_log.is_fresh());
        assert_eq!(
            crate::awsrules::release_view(&order_log, &own()),
            order_view
        );
    }

    /// Both followers come from the box's one constructor and judge a log alike: a log that pauses (stale), one whose
    /// entry 1 is under-signed or matches no trust root (unsigned), and one with badly signed entries in between.
    #[tokio::test(start_paused = true)]
    async fn both_followers_refuse_the_same_stale_and_the_same_unsigned_log() {
        for (name, refused) in [
            ("unfetchable_pauses.json", true),
            ("under_signed_genesis.json", true),
            ("trust_root_matches_nothing.json", true),
            ("invalid_or_unknown_signature.json", false),
        ] {
            let (a, root) = scenario(name);
            let (b, _) = scenario(name);
            let order_log = crate::release_store::new_follower(root.clone());
            let _ = order_log.refresh(&Shared(a)).await;
            let loop_log = LoopLog::new(LoopFollower::new(root), Shared(b));
            let read = loop_log.read().await;
            let order_view = crate::awsrules::release_view(&order_log, &own());
            assert_eq!(order_view, loop_log.view(&own()), "{name}");
            assert_eq!(
                order_log.is_fresh(),
                loop_log.follower.inner().is_fresh(),
                "{name}"
            );
            assert_eq!(order_view.is_none(), refused, "{name}");
            if refused {
                let w = SettingsWatch::new(
                    LoopCheck {
                        log: loop_log,
                        pcr0: own(),
                        judge: Arc::new(PolicyJudge::default()),
                    },
                    Arc::new(CheckedSettings::default()),
                    Arc::new(Alarms::default()),
                );
                let out = w.run_round().await;
                assert!(
                    matches!(out, RoundOutcome::Unreadable { .. }),
                    "{name}: {out:?}"
                );
            } else {
                assert_eq!(read, Ok(()), "{name}");
            }
        }
    }

    // ---- the loop's log alarms, deduplicated with the order path's (boot_ports::release_log_alarms_once)

    use crate::boot_ports::{release_log_alarms_once, LogAlarmRecord, LOG_ALARM_RECORD_CAP};
    use box_freshness::follower::{DrainedAlarms, FollowerAlarm};

    const HIGH: &str = "release log (high)";

    /// A quiet box: no order, so nothing refreshes the order path's follower. The loop's own read finds the
    /// equivocation and it is alarmed once; later reads don't repeat it.
    #[tokio::test(start_paused = true)]
    async fn the_loops_log_alarm_is_raised_when_no_order_runs() {
        let (store, root) = scenario("equivocation_under_old_key_set.json");
        let sink = Arc::new(Alarms::default());
        let record = Arc::new(LogAlarmRecord::default());
        let log = LoopLog::new(LoopFollower::new(root), Shared(store))
            .with_alarms(sink.clone(), record.clone());
        log.catch_up().await;
        assert_eq!(sink.count(HIGH), 1, "{:?}", sink.0.lock().unwrap());
        let _ = log.read().await;
        let _ = log.read().await;
        assert_eq!(sink.count(HIGH), 1);
        assert!(!record.is_empty());
    }

    /// The boot's drain of the order path's follower and the loop's drain of its own share one record: the same log
    /// events, seen by both followers, are alarmed once in all.
    #[tokio::test(start_paused = true)]
    async fn the_same_log_event_seen_by_both_followers_is_alarmed_once() {
        let (a, root) = scenario("equivocation_under_old_key_set.json");
        let (b, _) = scenario("equivocation_under_old_key_set.json");
        let sink = Arc::new(Alarms::default());
        let record = Arc::new(LogAlarmRecord::default());
        let order_log = crate::release_store::new_follower(root.clone());
        let _ = order_log.refresh(&Shared(a)).await;
        release_log_alarms_once(&*sink, &record, order_log.drain_alarms());
        assert_eq!(sink.count(HIGH), 1);
        let after_boot = sink.total();
        let log = LoopLog::new(LoopFollower::new(root), Shared(b))
            .with_alarms(sink.clone(), record.clone());
        log.catch_up().await;
        assert_eq!(sink.count(HIGH), 1, "not twice");
        assert_eq!(sink.total(), after_boot, "{:?}", sink.0.lock().unwrap());
    }

    fn equivocation(key: u64, stored: &str) -> FollowerAlarm {
        FollowerAlarm::Log(pb_releaselog::Alarm {
            key,
            stored_hash: Some(Hash32::of(stored.as_bytes())),
            kind: pb_releaselog::AlarmKind::Equivocation {
                seq: key,
                what: "entry",
            },
        })
    }

    fn high(a: FollowerAlarm) -> DrainedAlarms {
        DrainedAlarms {
            high: vec![a],
            total: 1,
            high_total: 1,
            ..DrainedAlarms::default()
        }
    }

    /// The dedup suppresses only a repeat of the SAME event: at the same key, different content is a new alarm.
    #[test]
    fn the_same_key_with_different_content_is_a_new_alarm() {
        let sink = Alarms::default();
        let record = LogAlarmRecord::default();
        release_log_alarms_once(&sink, &record, high(equivocation(4, "first")));
        release_log_alarms_once(&sink, &record, high(equivocation(4, "other content")));
        assert_eq!(sink.count(HIGH), 2);
        release_log_alarms_once(&sink, &record, high(equivocation(4, "first")));
        release_log_alarms_once(&sink, &record, high(equivocation(4, "other content")));
        assert_eq!(sink.count(HIGH), 2, "repeats only");
    }

    /// Full: the oldest event is evicted and the new one is STILL alarmed; a repeat of the evicted one alarms again
    /// (once too often, never once too few); a repeat still on record does not.
    #[test]
    fn a_full_record_evicts_the_oldest_and_still_alarms_a_new_event() {
        let junk = |k: &str| FollowerAlarm::JunkUnderPrefix { key: k.into() };
        let one = |a: FollowerAlarm| DrainedAlarms {
            ordinary: vec![a],
            total: 1,
            ..DrainedAlarms::default()
        };
        let sink = Alarms::default();
        let record = LogAlarmRecord::default();
        let all: Vec<FollowerAlarm> = (0..LOG_ALARM_RECORD_CAP)
            .map(|i| junk(&format!("k{i}")))
            .collect();
        let n = all.len() as u64;
        release_log_alarms_once(
            &sink,
            &record,
            DrainedAlarms {
                ordinary: all,
                total: n,
                ..DrainedAlarms::default()
            },
        );
        assert_eq!(
            (sink.total(), record.len()),
            (LOG_ALARM_RECORD_CAP, LOG_ALARM_RECORD_CAP)
        );
        release_log_alarms_once(&sink, &record, one(junk("new")));
        assert_eq!(
            sink.total(),
            LOG_ALARM_RECORD_CAP + 1,
            "the new event is alarmed"
        );
        assert_eq!(record.len(), LOG_ALARM_RECORD_CAP, "bounded");
        release_log_alarms_once(&sink, &record, one(junk("k0")));
        assert_eq!(
            sink.total(),
            LOG_ALARM_RECORD_CAP + 2,
            "the evicted oldest alarms again"
        );
        release_log_alarms_once(&sink, &record, one(junk("k2")));
        release_log_alarms_once(&sink, &record, one(junk("new")));
        assert_eq!(
            sink.total(),
            LOG_ALARM_RECORD_CAP + 2,
            "still on record: not again"
        );
    }
}
