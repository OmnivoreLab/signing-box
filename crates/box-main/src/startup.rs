//! Box start, recorder part (FORMATS §16, §19.5, §30, §32.1; box-records' contract with box-main; the box's
//! acceptance list):
//!
//! unseal seed → `RecordKey::from_seed` → `Recorder::with_clock(.., RecorderClock)` (a `RecorderClock` exists only once
//! the unseal's KMS answers have set trusted time) → [`attest_to_ledger`] (§27.3, §64.11) → [`fetch_latest_boot`] →
//! [`start_recorder`] → seed the replay set →
//! open the API.
//!
//! - `GET /v1/box-boots/latest` never stops a start (§30.2, §32.1, §62.1, §64.3): a usable 200 is the previous boot, a
//!   404 is "no previous boot"; anything else (a malformed or out-of-range 200, any other status, a transport error)
//!   is tried [`LATEST_TRIES`] times, then counts as "no previous boot, unverified" and the box starts (alarm: the
//!   decision says `latest_unavailable`). A ledger that refuses this box refuses its Startup record next, and the
//!   recorder's answer decides.
//! - `Recorder::start` is the recorder's first call. `Queued` → flush until drained, then serve, unless the recorder
//!   halts meanwhile; `Failed`, `AlreadyStarted`, `BadUnsealCall` → never serve (restart the box).
//! - The unseal call list (§61.1, §61 rule 13): every unseal KMS call that reached or MAY have reached AWS, each with
//!   the nonce it sent in its User-Agent. Answered → its AWS request id; `MaybeReached` (answer lost) → an empty
//!   request id, never left out (the watcher halts on a CloudTrail call it cannot match); `NotReached` → not listed.

use std::future::Future;
use std::time::Duration;

use box_records::{Clock, LedgerWriter, PinVerifier, Recorder, StartError, StartInput, UnsealCall};
use pb_formats::api::BoxBootLatest;
use pb_formats::attestation::AttestationResponse;
use pb_formats::B64u;

use crate::ledger::MtlsLedger;

pub const BOX_BOOTS_LATEST: &str = "/v1/box-boots/latest";
pub const BOX_ATTEST: &str = "/v1/box-attest";

/// One request to the ledger's box listener, each on its own connection (MtlsLedger), so a box-attest is always its
/// connection's first request (§27.3).
pub trait LedgerClient: Send + Sync {
    fn get(&self, path: &str) -> impl Future<Output = Result<(u16, Vec<u8>), String>> + Send;
    fn post(
        &self,
        path: &str,
        body: &[u8],
    ) -> impl Future<Output = Result<(u16, Vec<u8>), String>> + Send;
}

impl LedgerClient for MtlsLedger {
    async fn get(&self, path: &str) -> Result<(u16, Vec<u8>), String> {
        MtlsLedger::get(self, path).await
    }
    async fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
        box_records::LedgerTransport::post(self, path, body).await
    }
}

/// §27.3 + §64.11: a fresh boot's first ledger request is `POST /v1/box-attest` with the box's attestation; until the
/// ledger has it, it accepts nothing else from this box. 2xx → attested; 408, 429, any 5xx or a transport error →
/// retried (a restart would repeat the unseal's KMS calls, whose Startup record is never written);
/// any other 4xx (e.g. the PCR0 not allow-listed, or a second SPKI for a pinned PCR0, §33.2) → `Err` (never serve).
pub async fn attest_to_ledger<L: LedgerClient>(
    ledger: &L,
    attestation: &AttestationResponse,
    retry: Duration,
) -> Result<(), String> {
    let body = serde_json::to_vec(attestation).map_err(|e| format!("encode: {e}"))?;
    loop {
        match ledger.post(BOX_ATTEST, &body).await {
            Ok((status, _)) if (200..300).contains(&status) => return Ok(()),
            Ok((408 | 429 | 500..=599, _)) | Err(_) => {}
            Ok((status, _)) => {
                return Err(format!("the ledger refused box-attest with HTTP {status}"))
            }
        }
        tokio::time::sleep(retry).await;
    }
}

/// Whether the box may serve after the recorder's start.
#[derive(Debug, PartialEq, Eq)]
pub enum StartDecision {
    Serve {
        boot_id: B64u,
        /// For operators: whether the previous boot's pin was verified from its attestation
        /// (authentic, not proof it was the latest). `None` when the start records were only queued at first:
        /// box-records returns no report then.
        prev_verified: Option<bool>,
        /// `box-boots/latest` gave no usable answer, so the box started as "no previous boot, unverified" (§64.3):
        /// raise an alarm.
        latest_unavailable: bool,
    },
    /// Never serve; raise an alarm and restart the box.
    NeverServe { reason: String },
}

fn never(reason: impl Into<String>) -> StartDecision {
    StartDecision::NeverServe {
        reason: reason.into(),
    }
}

/// Tries of `box-boots/latest` before the box starts without a previous boot (§64.3).
pub const LATEST_TRIES: u32 = 3;

/// What `box-boots/latest` said (§64.3).
#[derive(Debug)]
pub enum Latest {
    Found(Box<BoxBootLatest>),
    /// 404: there was no previous boot.
    NoPreviousBoot,
    /// No usable answer in [`LATEST_TRIES`] tries: started as "no previous boot, unverified" (alarm).
    Unavailable,
}

/// The previous boot as the ledger reports it (see the module docs). Never an error.
pub async fn fetch_latest_boot<L: LedgerClient>(ledger: &L, retry: Duration) -> Latest {
    for attempt in 0..LATEST_TRIES {
        match ledger.get(BOX_BOOTS_LATEST).await {
            // §1 / §62.1: a malformed or out-of-range answer is never used.
            Ok((200, body)) => {
                if let Ok(latest) =
                    pb_formats::canonical::from_slice_checked::<BoxBootLatest>(&body)
                {
                    return Latest::Found(Box::new(latest));
                }
            }
            Ok((404, _)) => return Latest::NoPreviousBoot,
            _ => {}
        }
        if attempt + 1 < LATEST_TRIES {
            tokio::time::sleep(retry).await;
        }
    }
    Latest::Unavailable
}

/// `Recorder::start`, then drain if the start records are only queued.
pub async fn start_recorder<W, C, L, P>(
    recorder: &Recorder<W, C>,
    ledger: &L,
    attestation: &AttestationResponse,
    activation_seq: u64,
    unseal_kms_calls: &[UnsealCall],
    pins: &P,
    retry: Duration,
) -> StartDecision
where
    W: LedgerWriter,
    C: Clock,
    L: LedgerClient,
    P: PinVerifier,
{
    // §27.3 + §64.11: attest first; nothing else reaches the ledger before it accepts this box.
    if let Err(e) = attest_to_ledger(ledger, attestation, retry).await {
        return never(e);
    }
    let (latest, latest_unavailable) = match fetch_latest_boot(ledger, retry).await {
        Latest::Found(l) => (Some(*l), false),
        Latest::NoPreviousBoot => (None, false),
        Latest::Unavailable => (None, true),
    };
    let input = StartInput {
        activation_seq,
        latest: latest.as_ref(),
        unseal_kms_calls,
    };
    match recorder.start(input, pins).await {
        Ok(report) => StartDecision::Serve {
            boot_id: report.boot_id,
            prev_verified: Some(report.prev_verified),
            latest_unavailable,
        },
        Err(StartError::Queued) => loop {
            let _ = recorder.flush_pending().await;
            let health = recorder.health();
            if health.halted {
                return never("the ledger refused a start record while draining (recorder halted)");
            }
            if health.drained {
                return StartDecision::Serve {
                    boot_id: recorder.boot_id().clone(),
                    prev_verified: None,
                    latest_unavailable,
                };
            }
            tokio::time::sleep(retry).await;
        },
        Err(StartError::Failed(reason)) => never(format!("start failed: {reason}")),
        Err(StartError::AlreadyStarted) => {
            never("recorder already started (start must be its first call)")
        }
        Err(StartError::BadUnsealCall) => never("an unseal call's AWS request id is malformed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use box_records::testing::{FixedClock, MemoryLedger};
    use box_records::{LedgerError, RecordKey};
    use pb_formats::record::{BoxRecord, PinnedRecordKey};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    fn pcr0() -> String {
        hex::encode([1u8; 48])
    }

    type Reply = Result<(u16, Vec<u8>), String>;

    /// Scripted ledger: box-boots/latest replies (404 once exhausted), box-attest replies (200 once exhausted), and the
    /// order of the requests.
    struct Script {
        gets: Mutex<VecDeque<Reply>>,
        posts: Mutex<VecDeque<Reply>>,
        order: Mutex<Vec<&'static str>>,
    }

    impl Script {
        fn new(replies: Vec<Reply>) -> Self {
            Script::attest(vec![], replies)
        }
        fn attest(posts: Vec<Reply>, gets: Vec<Reply>) -> Self {
            Script {
                gets: Mutex::new(gets.into()),
                posts: Mutex::new(posts.into()),
                order: Mutex::new(vec![]),
            }
        }
        /// box-boots/latest requests made.
        fn calls(&self) -> usize {
            self.order
                .lock()
                .unwrap()
                .iter()
                .filter(|o| **o == "latest")
                .count()
        }
        fn order(&self) -> Vec<&'static str> {
            self.order.lock().unwrap().clone()
        }
    }

    impl LedgerClient for Script {
        async fn get(&self, path: &str) -> Result<(u16, Vec<u8>), String> {
            assert_eq!(path, BOX_BOOTS_LATEST);
            self.order.lock().unwrap().push("latest");
            self.gets
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok((404, vec![])))
        }
        async fn post(&self, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
            assert_eq!(path, BOX_ATTEST);
            let _: AttestationResponse = serde_json::from_slice(body).expect("the attestation");
            self.order.lock().unwrap().push("attest");
            self.posts
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok((200, vec![])))
        }
    }

    fn attestation() -> AttestationResponse {
        AttestationResponse {
            v: pb_formats::FORMAT_VERSION,
            nonce: B64u::encode(&[9; 32]),
            document: B64u::encode(b"doc"),
            tls_spki_sha256: pb_formats::Hash32::of(b"spki"),
            record_key_id: pb_formats::Hash32::of(b"rk"),
            record_public_key: B64u::encode(b"rk"),
            attestation_root_sha256: pb_formats::Hash32("ab".repeat(32)),
        }
    }

    struct NoPins;
    impl PinVerifier for NoPins {
        fn pin_from_attestation(&self, _: &B64u, _: &B64u) -> Option<PinnedRecordKey> {
            None
        }
    }

    fn recorder(ledger: Arc<MemoryLedger>) -> Recorder<Arc<MemoryLedger>, FixedClock> {
        let key = RecordKey::from_seed(&[7; 32]).unwrap();
        Recorder::with_clock(key, pcr0(), ledger, FixedClock::at(1_796_671_172_000)).unwrap()
    }

    const R: Duration = Duration::from_millis(10);

    // §27.3 + §64.11: a fresh boot attests to the ledger first; box-boots/latest and the Startup record follow.
    #[tokio::test]
    async fn attests_first_then_starts() {
        let ledger = Arc::new(MemoryLedger::new());
        let script = Script::new(vec![Ok((404, vec![]))]);
        let d = start_recorder(
            &recorder(ledger.clone()),
            &script,
            &attestation(),
            7,
            &[],
            &NoPins,
            R,
        )
        .await;
        assert!(matches!(d, StartDecision::Serve { .. }), "{d:?}");
        assert_eq!(script.order(), ["attest", "latest"]);
        assert_eq!(ledger.seqs(), vec![1]);
    }

    // §27.3: an unavailable ledger (503, a reset) is asked again; nothing else is sent before it accepts.
    #[tokio::test]
    async fn box_attest_is_retried_until_accepted() {
        let transient = [503, 500, 502, 504, 408, 429];
        let mut posts: Vec<Reply> = transient.iter().map(|s| Ok((*s, vec![]))).collect();
        posts.push(Err("reset".into()));
        let script = Script::attest(posts, vec![]);
        let d = start_recorder(
            &recorder(Arc::new(MemoryLedger::new())),
            &script,
            &attestation(),
            7,
            &[],
            &NoPins,
            R,
        )
        .await;
        assert!(matches!(d, StartDecision::Serve { .. }), "{d:?}");
        let mut want = vec!["attest"; transient.len() + 2];
        want.push("latest");
        assert_eq!(script.order(), want);
    }

    // §27.3 + §33.2: a ledger that refuses the attestation (PCR0 not allow-listed, a second SPKI for a pinned PCR0)
    // means never serve; nothing is written and box-boots/latest is never asked.
    #[tokio::test]
    async fn refused_box_attest_never_serves() {
        // P3 (A-7 negative breadth): every 4xx other than 408/429 is a refusal, not only 409.
        for status in [400, 401, 403, 404, 409, 422] {
            let ledger = Arc::new(MemoryLedger::new());
            let script = Script::attest(vec![Ok((status, vec![]))], vec![]);
            let d = start_recorder(
                &recorder(ledger.clone()),
                &script,
                &attestation(),
                7,
                &[],
                &NoPins,
                R,
            )
            .await;
            assert!(
                matches!(d, StartDecision::NeverServe { .. }),
                "{status}: {d:?}"
            );
            assert_eq!(script.order(), ["attest"], "{status}");
            assert!(ledger.seqs().is_empty(), "{status}");
        }
    }

    // §30.3: a 404 is "no previous boot"; the start writes the Startup record (seq 1) and the box serves.
    #[tokio::test]
    async fn first_boot_serves() {
        let ledger = Arc::new(MemoryLedger::new());
        let rec = recorder(ledger.clone());
        let d = start_recorder(
            &rec,
            &Script::new(vec![Ok((404, vec![]))]),
            &attestation(),
            7,
            &[],
            &NoPins,
            R,
        )
        .await;
        assert!(
            matches!(
                d,
                StartDecision::Serve {
                    prev_verified: Some(false),
                    // §64.3 negative twin: a 404 is an answer, not "unavailable" (no alarm).
                    latest_unavailable: false,
                    ..
                }
            ),
            "{d:?}"
        );
        assert_eq!(ledger.seqs(), vec![1]);
    }

    struct Pins(PinnedRecordKey);
    impl PinVerifier for Pins {
        fn pin_from_attestation(&self, _: &B64u, _: &B64u) -> Option<PinnedRecordKey> {
            Some(self.0.clone())
        }
    }

    /// A previous boot that started (its Startup record is seq 1) and wrote three more records. §39.1: box-boots/latest
    /// reports that boot's Startup record, with the highest contiguous seq (4) as the ledger's unsigned claim. Also
    /// returns the pin its document yields and all of that boot's records.
    async fn prev_boot() -> (BoxBootLatest, PinnedRecordKey, Vec<BoxRecord>) {
        use pb_formats::record::{KmsOp, RecordBody};
        let prev_ledger = Arc::new(MemoryLedger::new());
        let prev = recorder(prev_ledger.clone());
        let d = start_recorder(
            &prev,
            &Script::new(vec![Ok((404, vec![]))]),
            &attestation(),
            7,
            &[],
            &NoPins,
            R,
        )
        .await;
        assert!(matches!(d, StartDecision::Serve { .. }), "{d:?}");
        for _ in 0..3 {
            prev.kms_call(
                KmsOp::Decrypt,
                None,
                "aaaaaaaa-2222-3333-4444-555555555555",
                &nonce(),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        }
        let doc = b"attestation document";
        let mut pin =
            box_records::testing::test_pin(&RecordKey::from_seed(&[7; 32]).unwrap(), &pcr0());
        pin.attestation_sha256 = pb_formats::Hash32::of(doc);
        let records = prev_ledger.records();
        assert!(matches!(records[0].0.body, RecordBody::Startup { .. }));
        let latest = BoxBootLatest {
            v: pb_formats::FORMAT_VERSION,
            boot_id: prev.boot_id().clone(),
            highest_contiguous_seq: records.len() as u64,
            record: records[0].0.clone(),
            pinned: pin.clone(),
            attestation_document: B64u::encode(doc),
        };
        let all = records.into_iter().map(|(r, _)| r).collect();
        (latest, pin, all)
    }

    // §1 / §62.1 (v0.27): an otherwise valid box-boots/latest carrying an integer beyond 2^53 − 1 is a malformed ledger
    // answer: retried, never used (here the retry finds no previous boot).
    #[tokio::test]
    async fn out_of_range_latest_is_retried_not_used() {
        use pb_formats::record::RecordBody;
        let (latest, pin, _) = prev_boot().await;
        let mut v = serde_json::to_value(&latest).unwrap();
        v["highest_contiguous_seq"] = serde_json::json!(1u64 << 53);
        // The out-of-range answer is the ONLY answer the ledger ever gives (review M-2): the box still starts.
        let bad = serde_json::to_vec(&v).unwrap();
        let script = Script::new(vec![Ok((200, bad.clone())); LATEST_TRIES as usize]);
        let ledger = Arc::new(MemoryLedger::new());
        let d = start_recorder(
            &recorder(ledger.clone()),
            &script,
            &attestation(),
            7,
            &[],
            &Pins(pin),
            R,
        )
        .await;
        assert!(
            matches!(
                d,
                StartDecision::Serve {
                    latest_unavailable: true,
                    ..
                }
            ),
            "{d:?}"
        );
        assert_eq!(script.calls(), LATEST_TRIES as usize);
        match &ledger.records()[0].0.body {
            RecordBody::Startup { prev_boot_id, .. } => assert_eq!(prev_boot_id, &None),
            other => panic!("{other:?}"),
        }
    }

    // §19.5 + §30: a valid 200 reaches Recorder::start. The Startup record chains to the reported
    // previous boot, and its pin, derived through the PinVerifier, makes it verified.
    #[tokio::test]
    async fn valid_latest_is_chained_and_verified() {
        use pb_formats::record::RecordBody;
        let (latest, pin, _) = prev_boot().await;
        let ledger = Arc::new(MemoryLedger::new());
        let script = Script::new(vec![Ok((200, serde_json::to_vec(&latest).unwrap()))]);
        let d = start_recorder(
            &recorder(ledger.clone()),
            &script,
            &attestation(),
            7,
            &[],
            &Pins(pin),
            R,
        )
        .await;
        assert!(
            matches!(
                d,
                StartDecision::Serve {
                    prev_verified: Some(true),
                    latest_unavailable: false,
                    ..
                }
            ),
            "{d:?}"
        );
        match &ledger.records()[0].0.body {
            RecordBody::Startup {
                prev_boot_id,
                prev_last_seq,
                prev_verified,
                ..
            } => {
                assert_eq!(prev_boot_id.as_ref(), Some(&latest.boot_id));
                // The ledger's highest contiguous seq (§30.3, §39.1), not the reported Startup record's seq 1.
                assert_eq!(*prev_last_seq, Some(4));
                assert!(*prev_verified);
            }
            other => panic!("{other:?}"),
        }
    }

    // §19.5 + §30 + §32.1 + §39.1: the negative twins of valid_latest_is_chained_and_verified. A box-boots/latest that
    // fails verification never stops the start: the box serves and its Startup record says prev_verified false. The
    // variants: a bad signature, a pin for another key, a record that is not the boot's Startup record (a later record
    // of that boot, as the pre-§39.1 fixture reported), a boot id that differs from the record's, a zero contiguous seq.
    #[tokio::test]
    async fn invalid_latest_is_recorded_unverified() {
        use pb_formats::record::RecordBody;
        let (latest, pin, records) = prev_boot().await;
        let mut cases: Vec<(&str, BoxBootLatest, PinnedRecordKey)> = vec![];
        let mut l = latest.clone();
        let mut sig = l.record.sig.decode().unwrap();
        sig[0] ^= 1;
        l.record.sig = B64u::encode(&sig);
        cases.push(("bad signature", l, pin.clone()));
        let other =
            box_records::testing::test_pin(&RecordKey::from_seed(&[8; 32]).unwrap(), &pcr0());
        cases.push((
            "pin for another key",
            latest.clone(),
            PinnedRecordKey {
                attestation_sha256: pin.attestation_sha256.clone(),
                ..other
            },
        ));
        let mut l = latest.clone();
        l.record = records[3].clone();
        assert_eq!(l.record.seq, 4);
        cases.push(("not the Startup record", l, pin.clone()));
        let mut l = latest.clone();
        l.boot_id = B64u::encode(&[0; 16]);
        cases.push(("boot id differs from the record's", l, pin.clone()));
        let mut l = latest.clone();
        l.highest_contiguous_seq = 0;
        cases.push(("zero contiguous seq", l, pin.clone()));
        for (case, l, p) in cases {
            let ledger = Arc::new(MemoryLedger::new());
            let script = Script::new(vec![Ok((200, serde_json::to_vec(&l).unwrap()))]);
            let d = start_recorder(
                &recorder(ledger.clone()),
                &script,
                &attestation(),
                7,
                &[],
                &Pins(p),
                R,
            )
            .await;
            assert!(
                matches!(
                    d,
                    StartDecision::Serve {
                        prev_verified: Some(false),
                        ..
                    }
                ),
                "{case}: {d:?}"
            );
            match &ledger.records()[0].0.body {
                RecordBody::Startup { prev_verified, .. } => assert!(!*prev_verified, "{case}"),
                other => panic!("{case}: {other:?}"),
            }
        }
    }

    // 429 at boot is retried like 503, never a refusal (a rate-limited ledger must not stop the box).
    #[tokio::test]
    async fn rate_limited_latest_is_retried() {
        let script = Script::new(vec![Ok((429, vec![])), Ok((404, vec![]))]);
        let d = start_recorder(
            &recorder(Arc::new(MemoryLedger::new())),
            &script,
            &attestation(),
            7,
            &[],
            &NoPins,
            R,
        )
        .await;
        assert!(
            matches!(
                d,
                StartDecision::Serve {
                    latest_unavailable: false,
                    ..
                }
            ),
            "{d:?}"
        );
        assert_eq!(script.calls(), 2);
    }

    // §64.3: the negative twin of unusable_latest_answers_start_without_a_previous_boot. A usable answer inside
    // LATEST_TRIES (here on the last try) is the previous boot: chained and verified, no latest-unavailable alarm.
    #[tokio::test]
    async fn latest_usable_on_the_last_try_is_used_without_alarm() {
        let (latest, pin, _) = prev_boot().await;
        let mut replies: Vec<Reply> = vec![Ok((503, vec![])); LATEST_TRIES as usize - 1];
        replies.push(Ok((200, serde_json::to_vec(&latest).unwrap())));
        let script = Script::new(replies);
        let d = start_recorder(
            &recorder(Arc::new(MemoryLedger::new())),
            &script,
            &attestation(),
            7,
            &[],
            &Pins(pin),
            R,
        )
        .await;
        assert!(
            matches!(
                d,
                StartDecision::Serve {
                    prev_verified: Some(true),
                    latest_unavailable: false,
                    ..
                }
            ),
            "{d:?}"
        );
        assert_eq!(script.calls(), LATEST_TRIES as usize);
    }

    // box-records: Queued, then a final refusal while draining halts the recorder → never serve.
    #[tokio::test]
    async fn queued_then_halted_never_serves() {
        let ledger = Arc::new(MemoryLedger::new());
        ledger.set_failing(true);
        let rec = recorder(ledger.clone());
        let l2 = ledger.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            l2.refuse_seq(1, LedgerError::Refused { status: 422 });
            l2.set_failing(false);
        });
        let d = start_recorder(
            &rec,
            &Script::new(vec![]),
            &attestation(),
            7,
            &[],
            &NoPins,
            R,
        )
        .await;
        assert!(matches!(d, StartDecision::NeverServe { .. }), "{d:?}");
        assert!(rec.health().halted);
        assert!(ledger.seqs().is_empty());
    }

    fn nonce() -> String {
        box_records::new_client_nonce().expect("system randomness")
    }

    // box-records: an unseal call with a malformed AWS request id or nonce → never serve, nothing
    // written.
    #[tokio::test]
    async fn bad_unseal_call_never_serves() {
        for (aws_request_id, client_nonce) in [
            ("not a request id".to_string(), nonce()),
            (
                "aaaaaaaa-2222-3333-4444-555555555555".to_string(),
                "short".to_string(),
            ),
        ] {
            let ledger = Arc::new(MemoryLedger::new());
            let calls = [UnsealCall {
                op: pb_formats::record::KmsOp::Decrypt,
                aws_request_id,
                client_nonce,
            }];
            let d = start_recorder(
                &recorder(ledger.clone()),
                &Script::new(vec![]),
                &attestation(),
                7,
                &calls,
                &NoPins,
                R,
            )
            .await;
            assert!(matches!(d, StartDecision::NeverServe { .. }), "{d:?}");
            assert!(ledger.seqs().is_empty());
        }
    }

    // §61 rule 13: an unseal call whose answer was lost (MaybeReached) is listed with an empty request id and its
    // nonce, recorded like an answered one, and the box serves.
    #[tokio::test]
    async fn lost_answer_unseal_call_is_recorded() {
        use pb_formats::record::{KmsOp, RecordBody};
        let ledger = Arc::new(MemoryLedger::new());
        let (answered, lost) = (nonce(), nonce());
        let calls = [
            UnsealCall {
                op: KmsOp::Decrypt,
                aws_request_id: "aaaaaaaa-2222-3333-4444-555555555555".into(),
                client_nonce: answered.clone(),
            },
            UnsealCall {
                op: KmsOp::Decrypt,
                aws_request_id: String::new(),
                client_nonce: lost.clone(),
            },
        ];
        let d = start_recorder(
            &recorder(ledger.clone()),
            &Script::new(vec![]),
            &attestation(),
            7,
            &calls,
            &NoPins,
            R,
        )
        .await;
        assert!(matches!(d, StartDecision::Serve { .. }), "{d:?}");
        let calls: Vec<(String, String)> = ledger
            .records()
            .iter()
            .filter_map(|(r, _)| match &r.body {
                RecordBody::KmsCall {
                    aws_request_id,
                    client_nonce,
                    ..
                } => Some((aws_request_id.clone(), client_nonce.clone())),
                _ => None,
            })
            .collect();
        assert_eq!(
            calls,
            [
                ("aaaaaaaa-2222-3333-4444-555555555555".to_string(), answered),
                (String::new(), lost)
            ]
        );
    }

    // §64.3: an unavailable ledger, a 503 or garbage are tried LATEST_TRIES times, then the box starts with no previous
    // boot, unverified, and says so for the alarm (the 404 after them is never asked for).
    #[tokio::test]
    async fn unusable_latest_answers_start_without_a_previous_boot() {
        let script = Script::new(vec![
            Err("reset".into()),
            Ok((503, vec![])),
            Ok((200, b"{not json".to_vec())),
            Ok((404, vec![])),
        ]);
        let ledger = Arc::new(MemoryLedger::new());
        let d = start_recorder(
            &recorder(ledger.clone()),
            &script,
            &attestation(),
            7,
            &[],
            &NoPins,
            R,
        )
        .await;
        assert!(
            matches!(
                d,
                StartDecision::Serve {
                    latest_unavailable: true,
                    prev_verified: Some(false),
                    ..
                }
            ),
            "{d:?}"
        );
        assert_eq!(script.calls(), 3);
        assert_eq!(ledger.seqs(), vec![1]);
    }

    // §64.3: whatever box-boots/latest answers (here 403 and 500 throughout) never stops a start; whether the ledger
    // accepts this box is decided by its answer to the Startup record.
    #[tokio::test]
    async fn ledger_refusal_never_stops_a_start() {
        let ledger = Arc::new(MemoryLedger::new());
        let d = start_recorder(
            &recorder(ledger.clone()),
            &Script::new(vec![
                Ok((403, vec![])),
                Ok((500, vec![])),
                Ok((403, vec![])),
            ]),
            &attestation(),
            7,
            &[],
            &NoPins,
            R,
        )
        .await;
        assert!(
            matches!(
                d,
                StartDecision::Serve {
                    latest_unavailable: true,
                    ..
                }
            ),
            "{d:?}"
        );
        assert_eq!(ledger.seqs(), vec![1]);
    }

    // box-records: Queued → flush until drained, then serve.
    #[tokio::test]
    async fn queued_start_drains_then_serves() {
        let ledger = Arc::new(MemoryLedger::new());
        ledger.set_failing(true);
        let rec = recorder(ledger.clone());
        let l2 = ledger.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            l2.set_failing(false);
        });
        let d = start_recorder(
            &rec,
            &Script::new(vec![]),
            &attestation(),
            7,
            &[],
            &NoPins,
            R,
        )
        .await;
        assert!(matches!(d, StartDecision::Serve { .. }), "{d:?}");
        assert!(rec.health().drained);
        assert_eq!(ledger.seqs(), vec![1]);
    }

    // box-records: a start record refused outright → Failed → never serve.
    #[tokio::test]
    async fn refused_start_record_never_serves() {
        let ledger = Arc::new(MemoryLedger::new());
        ledger.refuse_seq(1, LedgerError::Refused { status: 422 });
        let d = start_recorder(
            &recorder(ledger),
            &Script::new(vec![]),
            &attestation(),
            7,
            &[],
            &NoPins,
            R,
        )
        .await;
        assert!(matches!(d, StartDecision::NeverServe { .. }), "{d:?}");
    }

    // box-records: start is the recorder's first and only start; a second start never serves.
    #[tokio::test]
    async fn second_start_never_serves() {
        let ledger = Arc::new(MemoryLedger::new());
        let rec = recorder(ledger);
        assert!(matches!(
            start_recorder(
                &rec,
                &Script::new(vec![]),
                &attestation(),
                7,
                &[],
                &NoPins,
                R
            )
            .await,
            StartDecision::Serve { .. }
        ));
        assert!(matches!(
            start_recorder(
                &rec,
                &Script::new(vec![]),
                &attestation(),
                7,
                &[],
                &NoPins,
                R
            )
            .await,
            StartDecision::NeverServe { .. }
        ));
    }
}
