//! The box's keys at boot: numbered sealed files (the sealed-file rules and
//! box-attest-seal's caller duties).
//!
//! 1. List `sealed/<pcr0>/box-keys-` (every page; no page cap; a listing that makes no progress fails).
//!    Names must be exactly `box-keys-<n:04>.json` with n ≥ 1 (`parse_sealed_object_key`); any other name is alarmed
//!    and never tried. Pages are folded as they arrive ([`Listing`]), so planted names cost a counter, not memory.
//! 2. A key with several S3 versions has **every** real version tried, oldest first, until one opens (first written
//!    wins among genuine ones: genuine writes are create-only; a planted version shown as older can't hide the genuine
//!    file). Delete markers are ignored. Both are alarmed. A key with no version at all is alarmed and not tried; its number is
//!    still used up.
//! 3. Candidates are read **lazily, in number order**, one at a time, and the step stops at the first that opens, so
//!    junk numbered above the genuine file is never read. Each read is classified by box-aws's `classify_sealed_fetch`,
//!    the one owner of the fetch-outcome table:
//!    - `ObjectFault` (S3 400 InvalidRequest, 404 NoSuchKey/NoSuchVersion, a declared size over the cap, an
//!      unparseable body) is skipped with an alarm by `unseal_first`; the number is used up;
//!    - `Transient` (anything else: 403, other 4xx, 5xx, a timeout, maybe-sent, a checksum mismatch) **stops** the
//!      step here, before any KMS call, to be retried later; it never seals anew, since skipping a genuine file there
//!      could seal a second key set.
//!      Each parsed candidate goes through box-attest-seal's `unseal_first` (skip versus stop for content and KMS).
//! 4. Only when nothing opened (every version of every number tried; alarmed [`SealedAlarm::SealedAnew`] when the
//!    listing had sealed files): `create_and_seal`, which dates the login-authority CA from its GenerateDataKey
//!    reply's `Date` (the host's clock never dates it), then a create-only write of the next free number. On a 412
//!    another first boot won the race: list again and unseal again, never another number.
//!
//! Every KMS call made on the way, across all rounds and on every path, is returned for the recorder's unseal call list
//! (lost answers included). box-attest-seal's calls are not cancel-safe: callers drive [`obtain_box_keys`] to completion.

use std::collections::BTreeMap;
use std::future::Future;

use box_attest_seal::boxkeys::{
    next_sealed_number, parse_sealed_object_key, sealed_object_key, BoxKeys, CandidateFile,
    SealFailure, SealedCandidate, SealedNumber, Skipped, UnsealFirstError, Unsealed,
};
use box_attest_seal::seal::KmsCallMade;
use pb_formats::envelope::SealedBoxKeys;

/// Largest sealed file read (box-attest-seal's size checks allow about 20 KiB).
pub const MAX_SEALED_FILE_BYTES: usize = 64 * 1024;
/// 412 races before the step stops (retried later). Only a writer racing every boot can cause more.
pub const MAX_RACES: usize = 8;

/// One entry of the `sealed/<pcr0>/box-keys-` listing, in S3's order (keys ascending, versions newest first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub key: String,
    pub version_id: String,
    pub delete_marker: bool,
}

/// Stray names kept as samples for the alarm; the rest are only counted.
pub const STRAY_SAMPLES: usize = 8;

/// A listing folded as its pages arrive (there is no page cap, so no row is kept): per well-formed
/// number, how many entries it has and its oldest real version; other names are counted, with a few samples.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pcr0_hex: String,
    numbers: BTreeMap<SealedNumber, Versions>,
    strays: usize,
    stray_samples: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Versions {
    entries: usize,
    /// Every real version (no delete marker), in listing order: newest first. Tried in reverse, oldest first.
    real: Vec<String>,
}

impl Listing {
    pub fn new(pcr0_hex: &str) -> Self {
        Listing {
            pcr0_hex: pcr0_hex.to_string(),
            ..Listing::default()
        }
    }

    /// The prefix to list.
    pub fn prefix(&self) -> String {
        format!("sealed/{}/box-keys-", self.pcr0_hex)
    }

    /// One entry, in S3's order (keys ascending, versions newest first).
    pub fn push(&mut self, e: Listed) {
        let Some(n) = parse_sealed_object_key(&self.pcr0_hex, &e.key) else {
            self.strays += 1;
            if self.stray_samples.len() < STRAY_SAMPLES {
                self.stray_samples.push(e.key);
            }
            return;
        };
        let v = self.numbers.entry(n).or_default();
        v.entries += 1;
        if !e.delete_marker {
            v.real.push(e.version_id);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutError {
    /// 412: the key exists.
    Exists,
    Failed(String),
}

/// The sealed-files bucket (box-aws S3, signed with the step's session).
pub trait SealedStore: Send + Sync {
    /// Every entry under `into.prefix()`, all pages, pushed in S3's order. A failed or incomplete listing is an `Err`,
    /// never a shorter listing.
    fn list(&self, into: &mut Listing) -> impl Future<Output = Result<(), String>> + Send;
    /// One version of one sealed file, classified for `unseal_first`.
    fn get(
        &self,
        key: &str,
        version_id: &str,
        max_bytes: usize,
    ) -> impl Future<Output = CandidateFile> + Send;
    /// Create-only (`If-None-Match: *`). `Ok` carries the new version's id (`x-amz-version-id`).
    fn put_if_absent(
        &self,
        key: &str,
        body: &[u8],
    ) -> impl Future<Output = Result<Option<String>, PutError>> + Send;
}

/// box-attest-seal's unseal and seal steps (a seam for tests; [`AttestSeal`] is the real one).
pub trait SealEngine: Send + Sync {
    fn unseal_first(
        &self,
        candidates: &[SealedCandidate],
    ) -> impl Future<Output = Result<Unsealed, UnsealFirstError>> + Send;
    fn create_and_seal(
        &self,
    ) -> impl Future<Output = Result<(SealedBoxKeys, BoxKeys, Vec<KmsCallMade>), SealFailure>> + Send;
}

/// The real engine: box-attest-seal over a KMS recipient port, the attester and the image's sealing key ARN.
pub struct AttestSeal<'a, P> {
    pub port: &'a P,
    pub attester: &'a (dyn box_attest_seal::Attester + Sync),
    pub sealing_key_arn: &'a str,
}

impl<P: box_attest_seal::seal::KmsRecipientPort> SealEngine for AttestSeal<'_, P> {
    async fn unseal_first(
        &self,
        candidates: &[SealedCandidate],
    ) -> Result<Unsealed, UnsealFirstError> {
        box_attest_seal::boxkeys::unseal_first(
            self.port,
            self.attester,
            self.sealing_key_arn,
            candidates,
        )
        .await
    }
    async fn create_and_seal(
        &self,
    ) -> Result<(SealedBoxKeys, BoxKeys, Vec<KmsCallMade>), SealFailure> {
        // box-attest-seal dates the login-authority CA from the GenerateDataKey reply's own `Date`.
        box_attest_seal::boxkeys::create_and_seal(self.port, self.attester, self.sealing_key_arn)
            .await
    }
}

/// Something to alarm on; the step goes on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealedAlarm {
    /// Entries under the prefix whose name is not `box-keys-<n:04>.json` (never tried): how many, and the first
    /// [`STRAY_SAMPLES`] names. The names are chosen by whoever planted them (up to 1 KiB each): alarm and log sinks
    /// print them escaped (`{:?}`), never raw.
    StrayNames {
        entries: usize,
        samples: Vec<String>,
    },
    /// A key with more than one S3 entry (extra versions or delete markers); its real versions are tried oldest
    /// first, until one opens.
    ExtraEntries { n: SealedNumber, entries: usize },
    /// A key with only delete markers: nothing to try; the number is used up.
    NoVersion(SealedNumber),
    /// The box sealed NEW keys at `n` although the listing already had sealed files for its PCR0 (`listed`, in
    /// number order): none of their versions opened. A genuine file that no longer opens loses its keys.
    SealedAnew {
        n: SealedNumber,
        listed: Vec<SealedNumber>,
    },
    /// A file that was skipped: box-attest-seal's reason, or a read fault a genuine file cannot have.
    Skipped(Skipped),
}

pub struct Obtained {
    pub n: SealedNumber,
    pub keys: BoxKeys,
    /// The S3 version of the sealed file opened or written, for its retention check: `None` only if S3 named
    /// none (an unversioned bucket, which box-awsrules refuses).
    pub version_id: Option<String>,
    /// This boot sealed the file (first boot of this version).
    pub created: bool,
    pub kms_calls: Vec<KmsCallMade>,
    pub alarms: Vec<SealedAlarm>,
}

#[derive(Debug)]
pub enum SealedStop {
    /// Listing, reading or writing the bucket failed (retry later).
    Store(String),
    /// box-attest-seal stopped (KMS, transport, box fault, or a genuine key that opened no file).
    Unseal(Box<SealFailure>),
    /// Sealing a new file failed.
    Seal(Box<SealFailure>),
    /// No sealed number is free.
    NoFreeNumber,
    /// More than [`MAX_RACES`] 412s in a row.
    TooManyRaces,
}

/// A stopped step, with everything already done that must still be recorded and alarmed.
#[derive(Debug)]
pub struct Stopped {
    pub why: SealedStop,
    pub kms_calls: Vec<KmsCallMade>,
    pub alarms: Vec<SealedAlarm>,
}

/// Steps 1–4 of the module docs. `pcr0_hex` is this box's own PCR0.
pub async fn obtain_box_keys<S: SealedStore, E: SealEngine>(
    store: &S,
    engine: &E,
    pcr0_hex: &str,
) -> Result<Obtained, Stopped> {
    let mut kms_calls = Vec::new();
    let mut alarms = Vec::new();
    macro_rules! stop {
        ($why:expr) => {
            return Err(Stopped {
                why: $why,
                kms_calls,
                alarms,
            })
        };
    }
    for _ in 0..=MAX_RACES {
        let mut listing = Listing::new(pcr0_hex);
        if let Err(e) = store.list(&mut listing).await {
            stop!(SealedStop::Store(e));
        }
        if listing.strays > 0 {
            alarms.push(SealedAlarm::StrayNames {
                entries: listing.strays,
                samples: std::mem::take(&mut listing.stray_samples),
            });
        }
        for (&n, v) in &listing.numbers {
            if v.entries > 1 {
                alarms.push(SealedAlarm::ExtraEntries {
                    n,
                    entries: v.entries,
                });
            }
            if v.real.is_empty() {
                alarms.push(SealedAlarm::NoVersion(n));
            }
        }
        // In number order (the map's order), and within a number EVERY real version, oldest first: the oldest
        // genuine one still wins, but a planted older version no longer hides the genuine file. Read lazily: two
        // plain loops, so no iterator closure lives across the awaits below (unseal's future must be Send).
        for (&n, v) in &listing.numbers {
            for id in v.real.iter().rev() {
                let version_id = id.as_str();
                let file = store
                    .get(
                        &sealed_object_key(pcr0_hex, n),
                        version_id,
                        MAX_SEALED_FILE_BYTES,
                    )
                    .await;
                // A transient fault stops the step here, before any KMS call (`unseal_first` would stop on it too).
                // An object fault goes on to `unseal_first`, which skips it with an alarm.
                if let CandidateFile::Transient(e) = &file {
                    stop!(SealedStop::Store(e.clone()));
                }
                match engine.unseal_first(&[SealedCandidate { n, file }]).await {
                    Ok(u) => {
                        kms_calls.extend(u.kms_calls);
                        alarms.extend(u.skipped.into_iter().map(SealedAlarm::Skipped));
                        return Ok(Obtained {
                            n: u.n,
                            keys: u.keys,
                            version_id: Some(version_id.to_string()),
                            created: false,
                            kms_calls,
                            alarms,
                        });
                    }
                    Err(UnsealFirstError::Stopped {
                        failure,
                        kms_calls: made,
                        skipped,
                    }) => {
                        kms_calls.extend(made);
                        alarms.extend(skipped.into_iter().map(SealedAlarm::Skipped));
                        stop!(SealedStop::Unseal(failure));
                    }
                    Err(UnsealFirstError::NoUsableFile {
                        kms_calls: made,
                        skipped,
                    }) => {
                        kms_calls.extend(made);
                        alarms.extend(skipped.into_iter().map(SealedAlarm::Skipped));
                    }
                }
            }
        }
        // Nothing opened: seal a new file (box-attest-seal dates its CA from the GenerateDataKey reply).
        let numbers: Vec<SealedNumber> = listing.numbers.keys().copied().collect();
        let Some(n) = next_sealed_number(&numbers) else {
            stop!(SealedStop::NoFreeNumber);
        };
        let (file, keys, made) = match engine.create_and_seal().await {
            Ok(r) => r,
            Err(f) => {
                kms_calls.extend(f.kms_calls.iter().cloned());
                stop!(SealedStop::Seal(Box::new(f)));
            }
        };
        kms_calls.extend(made);
        let body = match serde_json::to_vec(&file) {
            Ok(b) => b,
            Err(e) => stop!(SealedStop::Store(format!("encode: {e}"))),
        };
        match store
            .put_if_absent(&sealed_object_key(pcr0_hex, n), &body)
            .await
        {
            Ok(version_id) => {
                // Sealed anew over a listing that had files for this PCR0: say so, with their numbers.
                if !numbers.is_empty() {
                    alarms.push(SealedAlarm::SealedAnew { n, listed: numbers });
                }
                return Ok(Obtained {
                    n,
                    keys,
                    version_id,
                    created: true,
                    kms_calls,
                    alarms,
                });
            }
            // Another first boot wrote number n: list again and unseal its file; never another number.
            Err(PutError::Exists) => continue,
            Err(PutError::Failed(e)) => stop!(SealedStop::Store(e)),
        }
    }
    stop!(SealedStop::TooManyRaces)
}

/// The sealed bucket over box-aws S3 (signed with the step's session; sealed files are not public).
pub struct S3SealedStore<'a, H, S> {
    pub s3: box_aws::s3::S3<'a, H, S>,
}

impl<H: box_aws::http::AwsHttp, S: box_aws::client::Session> SealedStore
    for S3SealedStore<'_, H, S>
{
    async fn list(&self, into: &mut Listing) -> Result<(), String> {
        // The prefix is `sealed/<pcr0>/box-keys-`: box-aws lists it as a key prefix.
        let prefix = into.prefix();
        let mut progress = crate::s3list::Progress::default();
        let mut from = None;
        loop {
            let page = self
                .s3
                .list_key_versions_page(&prefix, from.as_ref())
                .await
                .map_err(|e| e.to_string())?;
            let entries = page.entries.len();
            for e in page.entries {
                into.push(Listed {
                    delete_marker: e.kind == box_aws::s3::EntryKind::DeleteMarker,
                    key: e.key,
                    version_id: e.version_id,
                });
            }
            match page.next {
                None => return Ok(()),
                // A repeated marker or an empty truncated page fails the listing (the step stops, never seals).
                Some(m) => {
                    progress
                        .next(entries, &m.key_marker, &m.version_id_marker)
                        .map_err(|e| e.to_string())?;
                    from = Some(m);
                }
            }
        }
    }

    async fn get(&self, key: &str, version_id: &str, max_bytes: usize) -> CandidateFile {
        // box-aws owns the skip/stop table (one classifier, so box-main and box-aws can't drift; A-3).
        box_aws::ports::classify_sealed_fetch(self.s3.get(key, Some(version_id), max_bytes).await)
    }

    async fn put_if_absent(&self, key: &str, body: &[u8]) -> Result<Option<String>, PutError> {
        match self.s3.put_if_absent(key, body, "application/json").await {
            Ok(put) => Ok(put.version_id),
            Err(box_aws::http::CallError::Aws(e))
                if e.status == 412 || e.code == "PreconditionFailed" =>
            {
                Err(PutError::Exists)
            }
            Err(e) => Err(PutError::Failed(e.to_string())),
        }
    }
}

/// The sealed-keys step's KMS calls as box-records' unseal call list, lost answers included: every call that
/// reached or may have reached KMS, in order, with its nonce. Answered → AWS's request id; `MaybeReached` → an empty
/// request id (the watcher matches it by nonce); `NotReached` never left the box and is not listed.
pub fn unseal_calls(made: &[KmsCallMade]) -> Vec<box_records::UnsealCall> {
    use box_attest_seal::seal::{KmsOp as SealOp, KmsReach};
    use pb_formats::record::KmsOp;
    made.iter()
        .filter(|c| c.reach != KmsReach::NotReached)
        .map(|c| box_records::UnsealCall {
            op: match c.op {
                SealOp::GenerateDataKey => KmsOp::GenerateDataKey,
                SealOp::Decrypt => KmsOp::Decrypt,
            },
            aws_request_id: match c.reach {
                KmsReach::Answered => c.request_id.clone().unwrap_or_default(),
                _ => String::new(),
            },
            client_nonce: c.client_nonce.clone(),
        })
        .collect()
}
