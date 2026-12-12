//! box-records — the sealed box's own records (SPEC "The sealed box", "Proof Ledger"; FORMATS.md
//! section 8).
//!
//! * [`RecordKey`]: the ML-DSA-65 record key, new for every box version, sealed by box-attest-seal.
//! * [`Recorder`]: signs a [`pb_formats::BoxRecord`] and writes it through a [`LedgerWriter`]. An action
//!   counts only once the write is confirmed; a failed write is refused with `LedgerUnavailable`.
//! * [`verify_record`]: the check every reader applies.
//!
//! Ordering rules for callers (the box's order path, FORMATS 14):
//! 1. Checks pass → [`Recorder::order_decision`] with `approved { notional_usd }`; failure → refuse
//!    `LedgerUnavailable`, nothing signed or sent (a compensating `refused` record is queued).
//! 2. KMS `Sign`/`GenerateMac` → [`Recorder::kms_call`] with AWS's request id; failure → do not send,
//!    refuse, record `refused`.
//! 3. Send with `request_id` as the exchange client order id.
//! 4. `sent` / `refused { exchange_rejected }` → [`Recorder::order_decision`]. If that write fails the
//!    order is live: answer PB `sent` with the approved record's hash; the record stays queued and
//!    [`Recorder::flush_pending`] retries it until it lands.
//! 5. Chain changes (identity, key, rule book; FORMATS 21): write the S3 object first, then
//!    [`Recorder::statement_accepted`] with its `head` / [`Recorder::enforcing_version`] (must-keep),
//!    and answer "accepted" only after both.
//! 6. KMS calls made while unsealing the record key itself are recorded right after the recorder
//!    exists and before the box serves anything.
//!
//! Every record carries `boot_id` + gap-free `seq`; [`check_sequences`] finds gaps and repeats.

pub mod driver;
pub mod files;
pub mod grant;
pub mod http_ledger;
pub mod key;
pub mod ledger;
pub mod recorder;
pub mod replay;
pub mod signers;
pub mod startup;
pub mod validate;
pub mod verify;

#[cfg(feature = "test-util")]
pub mod testing;

// Test doubles (an in-memory ledger that confirms anything) must never reach a release build.
#[cfg(all(feature = "test-util", not(debug_assertions)))]
compile_error!(
    "box-records feature `test-util` is for tests only and must not be enabled in a release build"
);

pub use driver::{
    run_flush_driver, DriverExit, FlushPolicy, StopSignal, Timer, MAX_DRAIN_BUDGET_MS,
    MAX_POLICY_MS,
};
pub use files::{unsigned_bytes, verify_box_file, verify_box_file_payload, BoxSignedFile};
pub use grant::verify_read_grant;
pub use http_ledger::{HttpLedgerWriter, LedgerTransport, INGEST_PATH, MAX_RECORD_BYTES};
pub use key::{
    verify_ml_dsa_65, KeyError, RecordKey, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
    RECORD_KEY_SEED_LEN,
};
pub use ledger::{Clock, LedgerError, LedgerWriter};
pub use pb_formats::B64u;
pub use recorder::{
    new_client_nonce, Committed, IntakeClaim, LogSeq, RecordError, Recorder, RecorderHealth,
    BOOT_ID_LEN, FLUSH_BACKOFF_MS, MAX_PENDING_OPTIONAL,
};
pub use replay::{
    ReplayUnavailable, CLOCK_STEP_BACK_TOLERANCE_MS, FRESHNESS_MS, MAX_REPLAY_CLAIMS,
    REPLAY_WINDOW_MS,
};
pub use signers::{
    verify_page, PageError, PageRecord, SignerCache, VerifiedRecord, VersionSnapshot,
    VersionStatus, DAY_MS, MAX_CACHED_SIGNERS,
};
pub use startup::{
    prev_boot_from_latest, PinVerifier, StartError, StartInput, StartReport, ThisBox, UnsealCall,
};
pub use verify::{
    check_sequences, verify_record, verify_record_signature, SeqProblem, VerifyError,
};
