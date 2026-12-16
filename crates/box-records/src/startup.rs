//! Box start (FORMATS 16, 19.5, 30, 32.1): chain this boot to the previous one as the ledger
//! reports it, then record the KMS calls made while unsealing the box's keys, before the box serves
//! anything. Boot chaining is evidence for watchers, never a gate: nothing the ledger returns can
//! stop a start. The box verifies what it can and records the result in `prev_verified`.
//!
//! box-main's sequence: unseal seed → `RecordKey::from_seed` →
//! `Recorder::with_clock(.., trusted clock)` → fetch `GET /v1/box-boots/latest` (only a 404 is `None`; transport errors are
//! retried) → [`Recorder::start`] → seed and ready the replay set → open the order API and spawn
//! the flush driver ([`crate::run_flush_driver`]).

use crate::ledger::{Clock, LedgerWriter};
use crate::recorder::Recorder;
use crate::validate;
use crate::verify::verify_record;
use pb_formats::api::BoxBootLatest;
use pb_formats::record::{KmsOp, PinnedRecordKey, RecordBody};
use pb_formats::{B64u, Hash32, FORMAT_VERSION};

/// Derives a record-key pin from an attestation document and a candidate record public key, or
/// refuses. box-main implements it with attest-seal's verifier (this crate never parses
/// attestation documents: signing-box CBOR rule). The document does not carry the 1952-byte
/// ML-DSA-65 key itself (the NSM caps `public_key` at 1024 bytes); it signs
/// `user_data = SHA-256(TLS SPKI) || SHA-256(record public key)`.
///
/// The implementation must, in this order, and return `None` (never panic) on any failure:
/// 1. verify the COSE_Sign1 signature and chain to the attestation root the box's measured config
///    pins (`attestation.root_pem`, FORMATS §71.192) at the document's own time (expired certificates
///    are fine for old boots);
/// 2. only then read the signed payload: require `user_data` present and exactly 64 bytes;
/// 3. take `pcr0` from the document's signed PCR map, and require it to be named by an activation
///    in **this deployment's** release log;
/// 4. decode the candidate (base64url → exactly 1952 bytes) and accept it only if
///    `SHA-256(decoded bytes) == user_data[32..64]`;
/// 5. return a pin whose `record_key_id` is `user_data[32..64]` as signed (never recomputed from the
///    candidate), whose `pcr0` is the document's, whose `record_public_key` is the verified
///    candidate, and whose `attestation_sha256` is SHA-256 of the document bytes.
///
/// The ledger's own pin is never trusted: [`Recorder::start`] compares it with the pin derived
/// here and with the hash of the document, and `verify_record` re-checks the key id against the
/// key.
pub trait PinVerifier: Send + Sync {
    fn pin_from_attestation(
        &self,
        attestation_document: &B64u,
        record_public_key: &B64u,
    ) -> Option<PinnedRecordKey>;
}

/// One KMS call made while unsealing the box's keys, before the recorder existed. box-main passes
/// every call attest-seal reports that reached, or may have reached, AWS (FORMATS 61.1): with
/// AWS's request id when the answer arrived, an empty one when it was lost (`MaybeReached`). A call
/// that certainly never reached AWS gets no record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsealCall {
    pub op: KmsOp,
    /// Empty when the answer was lost.
    pub aws_request_id: String,
    /// The nonce the call carried in its User-Agent (32 lowercase hex; [`crate::new_client_nonce`]).
    pub client_nonce: String,
}

/// What box-main passes to [`Recorder::start`].
#[derive(Clone, Debug)]
pub struct StartInput<'a> {
    /// The release-log activation this box runs under.
    pub activation_seq: u64,
    /// The ledger's `GET /v1/box-boots/latest` answer; `None` only on a 404. Watchers alarm on a
    /// 404 after a deployment's first boot (FORMATS 30.3).
    pub latest: Option<&'a BoxBootLatest>,
    pub unseal_kms_calls: &'a [UnsealCall],
}

/// What [`Recorder::start`] reports (logs, health).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartReport {
    pub boot_id: B64u,
    pub startup_record_hash: Hash32,
    /// The previous boot and its last seq as written into the Startup record (after FORMATS 32.1
    /// normalisation), and whether the box could verify them.
    pub prev_boot: Option<(B64u, u64)>,
    /// True means the reported previous boot is AUTHENTIC (its record verifies under a key pinned
    /// from a valid attestation, and the ledger's unsigned claims agree with it). It does NOT mean
    /// it was the LATEST boot: a ledger can report an older genuine boot. Only watchers reading the
    /// full stream can tell (FORMATS 30.1, 30.3).
    pub prev_verified: bool,
}

#[derive(Debug)]
pub enum StartError {
    /// `start` may be called once, as the recorder's first call (Startup is seq 1).
    AlreadyStarted,
    /// An unseal call's AWS request id is malformed; nothing was written, `start` may be retried.
    BadUnsealCall,
    /// Every start record is signed and queued in order, but the ledger has not confirmed them
    /// all yet (it was unreachable). box-main flushes until `health().drained`, then may serve,
    /// unless `health().halted` (a later flush met a final refusal): then never serve.
    /// Never call `start` again.
    Queued,
    /// The start failed for good: the ledger refused a start record outright, or signing failed.
    /// The recorder is halted. Never serve; restart the box.
    Failed(String),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartError::Failed(why) => write!(f, "box start failed: {why}"),
            other => write!(f, "box start: {other:?}"),
        }
    }
}
impl std::error::Error for StartError {}

/// Who is starting: the facts the ledger's answer is checked against.
#[derive(Clone, Copy, Debug)]
pub struct ThisBox<'a> {
    pub boot_id: &'a B64u,
    pub pcr0: &'a str,
    pub record_key_id: &'a Hash32,
}

/// What the Startup record says about the previous boot: the ledger's report and whether the box
/// verified it. Never an error (FORMATS 30.2, 32.1).
pub fn prev_boot_from_latest(
    latest: Option<&BoxBootLatest>,
    pins: &impl PinVerifier,
    this: ThisBox<'_>,
) -> (Option<(B64u, u64)>, bool) {
    let Some(latest) = latest else {
        return (None, false);
    };
    let reported = (latest.boot_id.clone(), latest.highest_contiguous_seq);
    (Some(reported), latest_verifies(latest, pins, this))
}

/// True only if the previous-boot record verifies under a pin derived from its attestation, and
/// the ledger's unsigned claims agree with that signed record.
fn latest_verifies(latest: &BoxBootLatest, pins: &impl PinVerifier, this: ThisBox<'_>) -> bool {
    if latest.v != FORMAT_VERSION {
        return false;
    }
    // The pin must be the one the attestation itself carries, for exactly this document.
    let Ok(doc) = latest.attestation_document.decode() else {
        return false;
    };
    let Some(derived) = pins.pin_from_attestation(
        &latest.attestation_document,
        &latest.pinned.record_public_key,
    ) else {
        return false;
    };
    let given = &latest.pinned;
    if derived.pcr0 != given.pcr0
        || derived.record_key_id != given.record_key_id
        || derived.record_public_key != given.record_public_key
        || given.attestation_sha256 != Hash32::of(&doc)
    {
        return false;
    }
    if verify_record(&latest.record, &derived).is_err() {
        return false;
    }
    // A previous boot of the same box version must have used our record key: the seed is sealed
    // once per version in this deployment's account (FORMATS 26.1).
    if latest.record.box_pcr0 == this.pcr0 && latest.record.record_key_id != *this.record_key_id {
        return false;
    }
    // The record is that boot's Startup record (FORMATS 39.1); anything else is not the answer
    // the ledger owes.
    if !matches!(latest.record.body, RecordBody::Startup { .. }) || latest.record.seq != 1 {
        return false;
    }
    // The unsigned claims must not contradict the signed record (FORMATS 32.1): same boot, and
    // the contiguous seq is not below the record's (seq 1), so a boot that went on to write seq
    // 4711 is consistent with it. The latest boot cannot be this one.
    latest.record.boot_id == latest.boot_id
        && latest.highest_contiguous_seq != 0
        && latest.record.seq <= latest.highest_contiguous_seq
        && latest.boot_id != *this.boot_id
}

impl<W: LedgerWriter, C: Clock> Recorder<W, C> {
    /// Write this boot's Startup record (seq 1, chained to the previous boot) and one `KmsCall`
    /// per unseal call (seq 2, 3, …). All are signed and queued in one step before anything is
    /// awaited, so a cancelled `start` loses nothing and the ledger receives them in order; then
    /// they are flushed. `Ok` means every start record is confirmed; only then may the box serve.
    pub async fn start(
        &self,
        input: StartInput<'_>,
        pins: &impl PinVerifier,
    ) -> Result<StartReport, StartError> {
        // Everything that can be checked is checked before anything is signed.
        // Each unseal call must make a valid KmsCall record (request id, and no op that needs a
        // client key): checked here so a bad call is retryable, never a halt.
        let unseal_bodies: Vec<RecordBody> = input
            .unseal_kms_calls
            .iter()
            .map(|c| RecordBody::KmsCall {
                op: c.op,
                key_ref: None,
                aws_request_id: c.aws_request_id.clone(),
                order_request_id: None,
                statement_hash: None,
                kms_key_arn: None,
                client_nonce: c.client_nonce.clone(),
            })
            .collect();
        if unseal_bodies.iter().any(|b| validate::body(b).is_err()) {
            return Err(StartError::BadUnsealCall);
        }
        let this = ThisBox {
            boot_id: self.boot_id(),
            pcr0: self.box_pcr0(),
            record_key_id: self.record_key_id(),
        };
        let (prev_boot, prev_verified) = prev_boot_from_latest(input.latest, pins, this);
        // What the Startup record will actually hold (FORMATS 32.1).
        let (prev_boot, prev_verified) = validate::normalize_prev_boot(prev_boot, prev_verified);
        let (prev_boot_id, prev_last_seq) = match prev_boot.clone() {
            Some((id, seq)) => (Some(id), Some(seq)),
            None => (None, None),
        };
        let mut bodies = vec![RecordBody::Startup {
            pcr0: self.box_pcr0().to_owned(),
            activation_seq: input.activation_seq,
            prev_boot_id,
            prev_last_seq,
            prev_verified,
        }];
        bodies.extend(unseal_bodies);

        let hashes = match self.queue_start_records(bodies) {
            Ok(Some(hashes)) => hashes,
            Ok(None) => return Err(StartError::AlreadyStarted),
            Err(e) => {
                self.halt();
                return Err(StartError::Failed(e.to_string()));
            }
        };
        let flushed = self.flush_pending().await;
        let health = self.health();
        if health.halted || health.dropped_stream_closed > 0 {
            // A start record was refused outright (or its stream is closed): never serve.
            self.halt();
            return Err(StartError::Failed(
                "the ledger refused a start record".into(),
            ));
        }
        if flushed.is_err() || !health.drained {
            return Err(StartError::Queued);
        }
        Ok(StartReport {
            boot_id: self.boot_id().clone(),
            startup_record_hash: hashes[0].clone(),
            prev_boot,
            prev_verified,
        })
    }
}
