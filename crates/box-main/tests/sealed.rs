//! The box's keys at boot (box-main `sealed.rs`): the sealed-file rules and
//! box-attest-seal's caller duties, against an in-memory bucket and a scripted seal engine (box-attest-seal's own tests
//! cover the KMS and crypto layers).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use box_attest_seal::boxkeys::{
    BoxKeys, CandidateFile, SealFailure, SealedCandidate, Skipped, UnsealFirstError, Unsealed,
};
use box_attest_seal::seal::{KmsCallMade, KmsOp, KmsReach, SealError};
use box_main::sealed::*;
use pb_formats::envelope::{SealContext, SealedBoxKeys};
use pb_formats::B64u;

/// The listing's `Date` in these tests.
const NOW: i64 = 1_796_671_172_000;

fn pcr0() -> String {
    hex::encode([1u8; 48])
}

fn key(n: u32) -> String {
    format!("sealed/{}/box-keys-{n:04}.json", pcr0())
}

/// A sealed file; `genuine` files are the ones this box's engine can open.
fn file(genuine: bool) -> Vec<u8> {
    serde_json::to_vec(&SealedBoxKeys {
        v: pb_formats::FORMAT_VERSION,
        alg: "AES-256-GCM".into(),
        kms_key_arn: "arn:aws:kms:eu-central-1:111122223333:key/k".into(),
        encrypted_data_key: B64u::encode(b"blob"),
        nonce: B64u::encode(&[0; 12]),
        context: SealContext {
            kind: "box-seal".into(),
            pcr0: pcr0(),
        },
        ciphertext: B64u::encode(if genuine { b"genuine" } else { b"planted" }),
    })
    .unwrap()
}

fn call(op: KmsOp) -> KmsCallMade {
    KmsCallMade {
        op,
        key_id: "arn:aws:kms:eu-central-1:111122223333:key/k".into(),
        request_id: Some("aaaaaaaa-2222-3333-4444-555555555555".into()),
        ok: true,
        client_nonce: "0".repeat(32),
        reach: KmsReach::Answered,
    }
}

/// (version id, delete marker, bytes) per key, oldest first.
type Objects = BTreeMap<String, Vec<(String, bool, Vec<u8>)>>;

struct Bucket {
    objects: Mutex<Objects>,
    /// Scripted read failures per key.
    get_errors: Mutex<BTreeMap<String, CandidateFile>>,
    /// On a put, first store this competitor file at the key (a racing first boot), then answer 412.
    race_with: Mutex<Vec<Vec<u8>>>,
    list_fails: bool,
    put_fails: bool,
    lists: AtomicUsize,
    gets: Mutex<Vec<(String, String)>>,
    puts: Mutex<Vec<String>>,
}

impl Default for Bucket {
    fn default() -> Self {
        Bucket {
            objects: Mutex::new(BTreeMap::new()),
            get_errors: Mutex::new(BTreeMap::new()),
            race_with: Mutex::new(vec![]),
            list_fails: false,
            put_fails: false,
            lists: AtomicUsize::new(0),
            gets: Mutex::new(vec![]),
            puts: Mutex::new(vec![]),
        }
    }
}

impl Bucket {
    fn with(files: &[(String, Vec<u8>)]) -> Self {
        let b = Bucket::default();
        for (k, bytes) in files {
            b.add(k, false, bytes.clone());
        }
        b
    }
    fn add(&self, key: &str, delete_marker: bool, bytes: Vec<u8>) {
        let mut o = self.objects.lock().unwrap();
        let versions = o.entry(key.to_string()).or_default();
        let id = format!("v{}", versions.len() + 1);
        versions.push((id, delete_marker, bytes));
    }
    fn gets(&self) -> Vec<(String, String)> {
        self.gets.lock().unwrap().clone()
    }
    fn puts(&self) -> Vec<String> {
        self.puts.lock().unwrap().clone()
    }
}

impl SealedStore for Bucket {
    async fn list(&self, into: &mut Listing) -> Result<(), String> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        if self.list_fails {
            return Err("listing failed".into());
        }
        let prefix = into.prefix();
        let o = self.objects.lock().unwrap();
        // S3's order: keys ascending, versions newest first.
        for (k, vs) in o.iter().filter(|(k, _)| k.starts_with(&prefix)) {
            for (id, dm, _) in vs.iter().rev() {
                into.push(Listed {
                    key: k.clone(),
                    version_id: id.clone(),
                    delete_marker: *dm,
                });
            }
        }
        Ok(())
    }
    /// Like box-aws's classifier: scripted answers first, then a missing version is transient, an over-cap or
    /// unparseable body an object fault.
    async fn get(&self, key: &str, version_id: &str, max: usize) -> CandidateFile {
        self.gets
            .lock()
            .unwrap()
            .push((key.to_string(), version_id.to_string()));
        // Scripted per key, or per one version as "<key>#<version id>".
        let errors = self.get_errors.lock().unwrap();
        if let Some(f) = errors
            .get(key)
            .or_else(|| errors.get(&format!("{key}#{version_id}")))
        {
            return f.clone();
        }
        drop(errors);
        let o = self.objects.lock().unwrap();
        let Some((_, _, bytes)) = o
            .get(key)
            .and_then(|vs| vs.iter().find(|(id, _, _)| id == version_id))
        else {
            return CandidateFile::Transient("no such version".into());
        };
        if bytes.len() > max {
            return CandidateFile::ObjectFault("over the cap".into());
        }
        match pb_formats::canonical::from_slice_checked::<SealedBoxKeys>(bytes) {
            Ok(f) => CandidateFile::Parsed(f),
            Err(e) => CandidateFile::ObjectFault(format!("unparseable: {e}")),
        }
    }
    async fn put_if_absent(&self, key: &str, body: &[u8]) -> Result<Option<String>, PutError> {
        self.puts.lock().unwrap().push(key.to_string());
        if self.put_fails {
            return Err(PutError::Failed("write failed".into()));
        }
        if let Some(competitor) = self.race_with.lock().unwrap().pop() {
            self.add(key, false, competitor);
        }
        if self.objects.lock().unwrap().contains_key(key) {
            return Err(PutError::Exists);
        }
        let id = format!(
            "v{}",
            self.objects.lock().unwrap().get(key).map_or(0, Vec::len) + 1
        );
        self.add(key, false, body.to_vec());
        Ok(Some(id))
    }
}

/// Opens only files whose ciphertext says "genuine"; each parsed candidate costs one Decrypt call.
#[derive(Default)]
struct Engine {
    stop: bool,
    seal_fails: bool,
    /// The candidate numbers of each unseal_first call.
    tried: Mutex<Vec<Vec<u32>>>,
    /// create_and_seal calls.
    seals: AtomicUsize,
}

fn keys() -> BoxKeys {
    BoxKeys::generate(&pcr0(), NOW).unwrap()
}

impl SealEngine for Engine {
    async fn unseal_first(
        &self,
        candidates: &[SealedCandidate],
    ) -> Result<Unsealed, UnsealFirstError> {
        let mut order: Vec<&SealedCandidate> = candidates.iter().collect();
        order.sort_by_key(|c| c.n);
        self.tried
            .lock()
            .unwrap()
            .push(order.iter().map(|c| c.n).collect());
        let (mut kms_calls, mut skipped) = (vec![], vec![]);
        for c in order {
            let f = match &c.file {
                CandidateFile::Parsed(f) => f,
                CandidateFile::ObjectFault(why) => {
                    skipped.push(Skipped {
                        n: c.n,
                        reason: why.clone(),
                    });
                    continue;
                }
                // box-main stops on a transient fault before calling unseal_first.
                CandidateFile::Transient(e) => panic!("unseal_first got a transient fault: {e}"),
            };
            kms_calls.push(call(KmsOp::Decrypt));
            if self.stop {
                return Err(UnsealFirstError::Stopped {
                    failure: Box::new(SealFailure {
                        error: SealError::Kms {
                            op: KmsOp::Decrypt,
                            request_id: None,
                            code: Some("ThrottlingException".into()),
                            message: String::new(),
                        },
                        kms_calls: kms_calls.clone(),
                    }),
                    kms_calls,
                    skipped,
                });
            }
            if f.ciphertext == B64u::encode(b"genuine") {
                return Ok(Unsealed {
                    n: c.n,
                    keys: keys(),
                    kms_calls,
                    skipped,
                });
            }
            skipped.push(Skipped {
                n: c.n,
                reason: "IncorrectKeyException".into(),
            });
        }
        Err(UnsealFirstError::NoUsableFile { kms_calls, skipped })
    }
    async fn create_and_seal(
        &self,
    ) -> Result<(SealedBoxKeys, BoxKeys, Vec<KmsCallMade>), SealFailure> {
        self.seals.fetch_add(1, Ordering::SeqCst);
        if self.seal_fails {
            return Err(SealFailure {
                error: SealError::Kms {
                    op: KmsOp::GenerateDataKey,
                    request_id: None,
                    code: Some("AccessDeniedException".into()),
                    message: String::new(),
                },
                kms_calls: vec![call(KmsOp::GenerateDataKey)],
            });
        }
        let f: SealedBoxKeys = serde_json::from_slice(&file(true)).unwrap();
        Ok((f, keys(), vec![call(KmsOp::GenerateDataKey)]))
    }
}

async fn obtain<S: SealedStore>(store: &S, engine: &Engine) -> Result<Obtained, Stopped> {
    obtain_box_keys(store, engine, &pcr0()).await
}

fn ops(calls: &[KmsCallMade]) -> Vec<KmsOp> {
    calls.iter().map(|c| c.op).collect()
}

fn skipped(alarms: &[SealedAlarm]) -> Vec<u32> {
    alarms
        .iter()
        .filter_map(|a| match a {
            SealedAlarm::Skipped(s) => Some(s.n),
            _ => None,
        })
        .collect()
}

// A version's first boot: nothing to unseal, so it seals number 1 with a create-only write and keeps the KMS
// call. (The CA dated from the GenerateDataKey reply is box-attest-seal's: login_ca_dated_from_kms_reply.)
#[tokio::test]
async fn first_boot_writes_0001_create_only() {
    let (b, e) = (Bucket::default(), Engine::default());
    let o = obtain(&b, &e).await.unwrap();
    assert_eq!((o.n, o.created), (1, true));
    assert_eq!(
        o.version_id.as_deref(),
        Some("v1"),
        "the written version, for its retention check"
    );
    assert_eq!(ops(&o.kms_calls), [KmsOp::GenerateDataKey]);
    assert_eq!(b.puts(), [key(1)]);
    assert_eq!(e.seals.load(Ordering::SeqCst), 1);
    assert!(o.alarms.is_empty());
}

// A later boot unseals the existing file and writes nothing.
#[tokio::test]
async fn later_boot_unseals_the_existing_file() {
    let (b, e) = (Bucket::with(&[(key(1), file(true))]), Engine::default());
    let o = obtain(&b, &e).await.unwrap();
    assert_eq!((o.n, o.created), (1, false));
    assert_eq!(o.version_id.as_deref(), Some("v1"), "the opened version");
    assert_eq!(ops(&o.kms_calls), [KmsOp::Decrypt]);
    assert!(b.puts().is_empty());
}

// Planted files are skipped (alarm) and cost a number: the new file takes max + 1.
#[tokio::test]
async fn planted_files_are_skipped_and_cost_a_number() {
    let b = Bucket::with(&[(key(1), file(false)), (key(2), b"{not json".to_vec())]);
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (3, true));
    assert_eq!(b.puts(), [key(3)]);
    assert_eq!(skipped(&o.alarms), [1, 2]);
    assert_eq!(ops(&o.kms_calls), [KmsOp::Decrypt, KmsOp::GenerateDataKey]);
}

// Security review A-1: with no page cap, planted names are counted, not kept: one alarm with the count and the first
// STRAY_SAMPLES names, and the genuine file still opens.
#[tokio::test]
async fn planted_names_are_counted_not_kept() {
    let p = pcr0();
    let mut files: Vec<(String, Vec<u8>)> = (0..500)
        .map(|i| (format!("sealed/{p}/box-keys-x{i:04}"), file(false)))
        .collect();
    files.push((key(1), file(true)));
    let b = Bucket::with(&files);
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (1, false));
    let strays: Vec<(usize, usize)> = o
        .alarms
        .iter()
        .filter_map(|a| match a {
            SealedAlarm::StrayNames { entries, samples } => Some((*entries, samples.len())),
            _ => None,
        })
        .collect();
    assert_eq!(strays, [(500, STRAY_SAMPLES)]);
    assert_eq!(
        b.gets(),
        [(key(1), "v1".to_string())],
        "strays are never read"
    );
}

// The listing uses the box-keys- prefix; names are parsed strictly (others alarmed, never tried); files
// are tried one at a time in NUMBER order (box-keys-10000 after box-keys-9999, though it sorts first as text).
#[tokio::test]
async fn sealed_listing_tries_only_strict_names() {
    let p = pcr0();
    let stray = [
        format!("sealed/{p}/box-keys-1.json"),
        format!("sealed/{p}/box-keys-0000.json"),
    ];
    let mut files: Vec<(String, Vec<u8>)> = stray.iter().map(|k| (k.clone(), file(true))).collect();
    files.push((format!("sealed/{p}/notes.txt"), file(true)));
    files.push((key(10000), file(true)));
    files.push((key(9999), file(false)));
    let (b, e) = (Bucket::with(&files), Engine::default());
    let o = obtain(&b, &e).await.unwrap();
    assert_eq!((o.n, o.created), (10000, false));
    assert_eq!(*e.tried.lock().unwrap(), [vec![9999], vec![10000]]);
    let strays: Vec<(usize, Vec<String>)> = o
        .alarms
        .iter()
        .filter_map(|a| match a {
            SealedAlarm::StrayNames { entries, samples } => Some((*entries, samples.clone())),
            _ => None,
        })
        .collect();
    let mut want = stray.to_vec();
    want.sort();
    assert_eq!(
        strays,
        [(2, want)],
        "one alarm; notes.txt is outside the box-keys- prefix"
    );
    assert!(b
        .gets()
        .iter()
        .all(|(k, _)| k == &key(9999) || k == &key(10000)));
}

// This replaces the old "two versions stop the boot" rule: a key with several versions uses its OLDEST version (first written
// wins); delete markers are ignored; both are alarmed; no extra KMS call, nothing written.
#[tokio::test]
async fn sealed_key_with_two_versions_uses_the_oldest() {
    let b = Bucket::with(&[(key(1), file(true))]);
    b.add(&key(1), false, file(false));
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (1, false));
    assert_eq!(b.gets(), [(key(1), "v1".to_string())], "the oldest version");
    assert_eq!(
        o.version_id.as_deref(),
        Some("v1"),
        "the oldest version is the one checked"
    );
    assert_eq!(ops(&o.kms_calls), [KmsOp::Decrypt]);
    assert!(b.puts().is_empty());
    assert!(o
        .alarms
        .contains(&SealedAlarm::ExtraEntries { n: 1, entries: 2 }));

    let b = Bucket::with(&[(key(1), file(true))]);
    b.add(&key(1), true, vec![]);
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (1, false), "a delete marker is ignored");
    assert!(o
        .alarms
        .contains(&SealedAlarm::ExtraEntries { n: 1, entries: 2 }));

    let b = Bucket::default();
    b.add(&key(1), true, vec![]);
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!(
        (o.n, o.created),
        (2, true),
        "a lone marker uses its number up"
    );
    assert!(o.alarms.contains(&SealedAlarm::NoVersion(1)));
}

fn sealed_anew(alarms: &[SealedAlarm]) -> Vec<(u32, Vec<u32>)> {
    alarms
        .iter()
        .filter_map(|a| match a {
            SealedAlarm::SealedAnew { n, listed } => Some((*n, listed.clone())),
            _ => None,
        })
        .collect()
}

// A planted version that the listing shows as OLDER than the genuine file (e.g. by replication) no longer hides it:
// every real version of a number is tried, oldest first, until one opens. Nothing is sealed; the extra version is
// alarmed. (Before this fix only the oldest was tried, so this sealed new keys at number 2.)
#[tokio::test]
async fn a_planted_older_version_does_not_hide_the_genuine_file() {
    let b = Bucket::with(&[(key(1), file(false))]);
    b.add(&key(1), false, file(true));
    let e = Engine::default();
    let o = obtain(&b, &e).await.unwrap();
    assert_eq!((o.n, o.created), (1, false));
    assert_eq!(o.version_id.as_deref(), Some("v2"), "the genuine version");
    assert_eq!(
        b.gets(),
        [(key(1), "v1".to_string()), (key(1), "v2".to_string())],
        "oldest first"
    );
    assert!(b.puts().is_empty(), "nothing sealed");
    assert_eq!(e.seals.load(Ordering::SeqCst), 0);
    assert!(o
        .alarms
        .contains(&SealedAlarm::ExtraEntries { n: 1, entries: 2 }));
    assert_eq!(skipped(&o.alarms), [1]);
    assert!(sealed_anew(&o.alarms).is_empty());
}

// Several planted versions on several numbers, the genuine one written last: still found, nothing sealed.
// (Before this fix this sealed new keys at number 3.)
#[tokio::test]
async fn several_planted_versions_on_several_numbers_and_the_genuine_last() {
    let b = Bucket::with(&[(key(1), file(false))]);
    b.add(&key(1), false, file(false));
    b.add(&key(1), true, vec![]);
    b.add(&key(2), false, file(false));
    b.add(&key(2), false, b"{not json".to_vec());
    b.add(&key(2), false, file(true));
    let e = Engine::default();
    let o = obtain(&b, &e).await.unwrap();
    assert_eq!((o.n, o.created), (2, false));
    assert_eq!(o.version_id.as_deref(), Some("v3"));
    let v = |n: u32, id: &str| (key(n), id.to_string());
    assert_eq!(
        b.gets(),
        [v(1, "v1"), v(1, "v2"), v(2, "v1"), v(2, "v2"), v(2, "v3")]
    );
    assert!(b.puts().is_empty());
    assert_eq!(e.seals.load(Ordering::SeqCst), 0);
    for (n, entries) in [(1, 3), (2, 3)] {
        assert!(o.alarms.contains(&SealedAlarm::ExtraEntries { n, entries }));
    }
    assert_eq!(skipped(&o.alarms), [1, 1, 2, 2]);
    assert!(sealed_anew(&o.alarms).is_empty());
}

// Only planted files: after every version of every number, the box seals anew at the next number as before, and
// says so, naming the numbers the listing had.
#[tokio::test]
async fn only_planted_files_seal_anew_with_an_alarm_naming_them() {
    let b = Bucket::with(&[(key(1), file(false)), (key(4), file(false))]);
    b.add(&key(1), false, file(false));
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (5, true));
    assert_eq!(b.puts(), [key(5)]);
    assert_eq!(b.gets().len(), 3, "every version tried first");
    assert_eq!(sealed_anew(&o.alarms), [(5, vec![1, 4])]);
}

// A transient read on ANY version (here the second of number 1, the genuine one) stops the step: nothing sealed,
// no KMS call for it.
#[tokio::test]
async fn a_transient_read_on_any_version_stops_and_seals_nothing() {
    let b = Bucket::with(&[(key(1), file(false))]);
    b.add(&key(1), false, file(true));
    b.get_errors.lock().unwrap().insert(
        format!("{}#v2", key(1)),
        CandidateFile::Transient("503 SlowDown".into()),
    );
    let e = Engine::default();
    let s = match obtain(&b, &e).await {
        Err(s) => s,
        Ok(_) => panic!("must stop"),
    };
    assert!(
        matches!(s.why, SealedStop::Store(ref m) if m == "503 SlowDown"),
        "{:?}",
        s.why
    );
    assert!(b.puts().is_empty());
    assert_eq!(e.seals.load(Ordering::SeqCst), 0);
    assert_eq!(
        ops(&s.kms_calls),
        [KmsOp::Decrypt],
        "only the planted v1 was tried"
    );
    assert!(sealed_anew(&s.alarms).is_empty());
}

// Candidates are read lazily in number order; the step stops at the first that opens, so junk numbered above
// the genuine file is never read.
#[tokio::test]
async fn candidates_are_read_lazily() {
    let mut files = vec![(key(1), file(true))];
    files.extend((2..=5).map(|n| (key(n), file(false))));
    let b = Bucket::with(&files);
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!(o.n, 1);
    assert_eq!(b.gets(), [(key(1), "v1".to_string())]);
}

// An object fault (S3 400 InvalidRequest, 404 NoSuchVersion, declared size over the cap) is skipped with an
// alarm; a transient fault (403, 5xx, timeout, maybe-sent) stops the step before unseal_first and never seals anew.
#[tokio::test]
async fn read_faults_follow_67_7() {
    let b = Bucket::with(&[(key(1), file(false)), (key(2), file(true))]);
    b.get_errors.lock().unwrap().insert(
        key(1),
        CandidateFile::ObjectFault("S3 400 InvalidRequest".into()),
    );
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (2, false));
    assert_eq!(skipped(&o.alarms), [1]);

    let b = Bucket::with(&[(key(1), file(false)), (key(2), file(true))]);
    b.get_errors.lock().unwrap().insert(
        key(1),
        CandidateFile::Transient("S3 403 AccessDenied".into()),
    );
    let e = Engine::default();
    let s = obtain(&b, &e).await.err().unwrap();
    assert!(matches!(s.why, SealedStop::Store(_)), "{:?}", s.why);
    assert!(b.puts().is_empty(), "never sealed anew");
    assert_eq!(b.gets().len(), 1, "number 2 is never read");
    assert!(e.tried.lock().unwrap().is_empty(), "no KMS call for it");
    assert!(s.kms_calls.is_empty());

    let b = Bucket::with(&[(key(1), file(false))]);
    b.get_errors.lock().unwrap().insert(
        key(1),
        CandidateFile::ObjectFault("S3 404 NoSuchVersion".into()),
    );
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!(
        (o.n, o.created),
        (2, true),
        "first boot past a skipped plant"
    );
}

// A planted file larger than any genuine sealed file is skipped, never a stop.
#[tokio::test]
async fn oversized_planted_file_is_skipped() {
    let big = vec![b' '; MAX_SEALED_FILE_BYTES + 1];
    let b = Bucket::with(&[(key(1), big.clone()), (key(2), file(true))]);
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (2, false));
    assert_eq!(skipped(&o.alarms), [1]);

    let b = Bucket::with(&[(key(1), big)]);
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (2, true));
}

// A 412 means another first boot won: list again and unseal its file, never take another number. Both
// rounds' KMS calls are kept for the recorder.
#[tokio::test]
async fn put_412_relists_and_unseals_never_writes_next_number() {
    let b = Bucket::default();
    b.race_with.lock().unwrap().push(file(true));
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (1, false));
    assert_eq!(b.puts(), [key(1)], "one write, number 1 only");
    assert_eq!(b.lists.load(Ordering::SeqCst), 2);
    assert_eq!(ops(&o.kms_calls), [KmsOp::GenerateDataKey, KmsOp::Decrypt]);
}

// box-attest-seal Stopped (KMS throttling, a genuine key that opened no file, …) stops: nothing is sealed anew, and
// the KMS calls made so far are returned for the recorder.
#[tokio::test]
async fn stopped_unseal_never_seals() {
    let b = Bucket::with(&[(key(1), file(true))]);
    let e = Engine {
        stop: true,
        ..Engine::default()
    };
    let s = obtain(&b, &e).await.err().unwrap();
    assert!(matches!(s.why, SealedStop::Unseal(_)));
    assert_eq!(ops(&s.kms_calls), [KmsOp::Decrypt]);
    assert!(b.puts().is_empty());
    assert_eq!(e.seals.load(Ordering::SeqCst), 0);
}

// A new file takes max + 1, or the lowest unused number when max + 1 would overflow 32 bits.
#[tokio::test]
async fn planted_numbers_choose_lowest_unused_on_overflow() {
    let b = Bucket::with(&[(key(1), file(false)), (key(u32::MAX), file(false))]);
    let o = obtain(&b, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (2, true));
    assert_eq!(b.puts(), [key(2)]);
}

// Store and seal failures stop the step; KMS calls already made are kept.
#[tokio::test]
async fn failures_stop_and_keep_the_calls() {
    let b = Bucket {
        list_fails: true,
        ..Bucket::default()
    };
    let s = obtain(&b, &Engine::default()).await.err().unwrap();
    assert!(matches!(s.why, SealedStop::Store(_)));

    let b = Bucket {
        put_fails: true,
        ..Bucket::default()
    };
    let s = obtain(&b, &Engine::default()).await.err().unwrap();
    assert!(matches!(s.why, SealedStop::Store(_)));
    assert_eq!(ops(&s.kms_calls), [KmsOp::GenerateDataKey]);

    let e = Engine {
        seal_fails: true,
        ..Engine::default()
    };
    let s = obtain(&Bucket::default(), &e).await.err().unwrap();
    assert!(matches!(s.why, SealedStop::Seal(_)));
    assert_eq!(ops(&s.kms_calls), [KmsOp::GenerateDataKey]);
}

// Bounded races: a writer that keeps winning with files that do not unseal stops the step after MAX_RACES + 1 rounds
// (retried later); each round re-lists before taking the next number, and every KMS call of every round is kept
// (round r tries r planted files, so 0 + 1 + … + 8 = 36 Decrypt, plus 9 GenerateDataKey).
#[tokio::test]
async fn endless_races_stop_and_keep_every_kms_call() {
    let b = Bucket::default();
    *b.race_with.lock().unwrap() = vec![file(false); MAX_RACES + 1];
    let s = obtain(&b, &Engine::default()).await.err().unwrap();
    assert!(matches!(s.why, SealedStop::TooManyRaces), "{:?}", s.why);
    let puts = b.puts();
    assert_eq!(puts.len(), MAX_RACES + 1);
    assert_eq!(
        puts,
        (1..=MAX_RACES as u32 + 1).map(key).collect::<Vec<_>>()
    );
    assert_eq!(b.lists.load(Ordering::SeqCst), MAX_RACES + 1);
    let decrypts = s
        .kms_calls
        .iter()
        .filter(|c| c.op == KmsOp::Decrypt)
        .count();
    let seals = s
        .kms_calls
        .iter()
        .filter(|c| c.op == KmsOp::GenerateDataKey)
        .count();
    assert_eq!((seals, decrypts), (MAX_RACES + 1, 36));
}

// The step's KMS calls become the recorder's unseal list in order: answered calls with AWS's
// request id, lost answers with an empty one (nonce kept), calls that never left the box omitted.
#[test]
fn unseal_calls_keep_every_call_that_may_have_reached_kms() {
    let mk = |op, reach, rid: Option<&str>, nonce: &str| KmsCallMade {
        op,
        key_id: "k".into(),
        request_id: rid.map(str::to_owned),
        ok: reach == KmsReach::Answered,
        client_nonce: nonce.into(),
        reach,
    };
    let (a, b, c, d) = (
        "a".repeat(32),
        "b".repeat(32),
        "c".repeat(32),
        "d".repeat(32),
    );
    let made = [
        mk(
            KmsOp::GenerateDataKey,
            KmsReach::Answered,
            Some("rid-1"),
            &a,
        ),
        mk(KmsOp::Decrypt, KmsReach::MaybeReached, Some("junk"), &b),
        mk(KmsOp::Decrypt, KmsReach::NotReached, None, &c),
        mk(KmsOp::Decrypt, KmsReach::Answered, Some("rid-4"), &d),
    ];
    let calls = unseal_calls(&made);
    let got: Vec<(pb_formats::record::KmsOp, &str, &str)> = calls
        .iter()
        .map(|u| (u.op, u.aws_request_id.as_str(), u.client_nonce.as_str()))
        .collect();
    use pb_formats::record::KmsOp as R;
    assert_eq!(
        got,
        [
            (R::GenerateDataKey, "rid-1", a.as_str()),
            (R::Decrypt, "", b.as_str()),
            (R::Decrypt, "rid-4", d.as_str()),
        ]
    );
}

// ---- The real store adapter over box-aws S3 (signed requests, XML listing, paging, 412, read faults) ----

use box_aws::client::{Endpoint, Session};
use box_aws::http::{AwsHttp, AwsResponse, TransportError};
use box_aws::sigv4::{Credentials, Scope, SignedRequest};

struct Creds;

impl Session for Creds {
    fn credentials(&self) -> Option<Credentials> {
        Some(Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: String::from("test-secret").into(),
            session_token: None,
        })
    }
    fn signing_time_ms(&self) -> i64 {
        NOW
    }
}

/// One version ("v1") per key; listings in pages of `page_size`; per-key GET statuses.
/// A request the fake saw: (method, path, headers).
type Seen = (&'static str, String, Vec<(String, String)>);

struct FakeS3 {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
    /// Scripted GET answers per key: (status, S3 error code).
    get_status: Mutex<BTreeMap<String, (u16, &'static str)>>,
    page_size: usize,
    lists: AtomicUsize,
    signed: AtomicUsize,
    put_headers: Mutex<Vec<Vec<(String, String)>>>,
    /// Listing pages answered as given, before the computed ones (a misbehaving S3).
    raw_pages: Mutex<VecDeque<String>>,
    /// Extra headers on a key's 200 GET reply (e.g. a stored x-amz-checksum-sha256).
    get_headers: Mutex<BTreeMap<String, Vec<(&'static str, String)>>>,
    /// A key's GET fails in transport (lost answer, overrun).
    get_transport: Mutex<BTreeMap<String, TransportError>>,
    /// Every request: (method, path and query, headers).
    seen: Mutex<Vec<Seen>>,
}

fn fake_s3(objects: Vec<(String, Vec<u8>)>, page_size: usize) -> FakeS3 {
    FakeS3 {
        objects: Mutex::new(objects.into_iter().collect()),
        get_status: Mutex::new(BTreeMap::new()),
        page_size,
        lists: AtomicUsize::new(0),
        signed: AtomicUsize::new(0),
        put_headers: Mutex::new(vec![]),
        raw_pages: Mutex::new(VecDeque::new()),
        get_headers: Mutex::new(BTreeMap::new()),
        get_transport: Mutex::new(BTreeMap::new()),
        seen: Mutex::new(vec![]),
    }
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

impl AwsHttp for FakeS3 {
    async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
        if req.headers.iter().any(|(k, _)| k == "authorization") {
            self.signed.fetch_add(1, Ordering::SeqCst);
        }
        self.seen.lock().unwrap().push((
            req.method,
            req.path_and_query.clone(),
            req.headers.clone(),
        ));
        let reply = |status: u16, extra: Vec<(&str, &str)>, body: Vec<u8>| {
            let mut headers = vec![
                ("x-amz-request-id".to_string(), "R1".to_string()),
                (
                    "date".to_string(),
                    "Mon, 07 Dec 2026 19:19:32 GMT".to_string(),
                ),
            ];
            headers.extend(
                extra
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string())),
            );
            Ok(AwsResponse {
                status,
                headers,
                body,
            })
        };
        let (path, query) = req
            .path_and_query
            .split_once('?')
            .unwrap_or((req.path_and_query.as_str(), ""));
        let params: BTreeMap<String, String> = query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (decode(k), decode(v))
            })
            .collect();
        let key = path.trim_start_matches('/').to_string();
        match req.method {
            "GET" if params.contains_key("versions") => {
                self.lists.fetch_add(1, Ordering::SeqCst);
                if let Some(xml) = self.raw_pages.lock().unwrap().pop_front() {
                    return reply(200, vec![], xml.into_bytes());
                }
                let prefix = &params["prefix"];
                let after = params.get("key-marker").cloned().unwrap_or_default();
                let o = self.objects.lock().unwrap();
                let keys: Vec<&String> = o
                    .keys()
                    .filter(|k| k.starts_with(prefix.as_str()) && k.as_str() > after.as_str())
                    .collect();
                let page = &keys[..keys.len().min(self.page_size)];
                let more = keys.len() > page.len();
                let mut xml = format!(
                    "<ListVersionsResult><EncodingType>url</EncodingType><Name>b</Name><Prefix>{prefix}</Prefix><IsTruncated>{more}</IsTruncated>"
                );
                if more {
                    xml.push_str(&format!(
                        "<NextKeyMarker>{}</NextKeyMarker><NextVersionIdMarker>v1</NextVersionIdMarker>",
                        page.last().unwrap()
                    ));
                }
                for k in page {
                    xml.push_str(&format!(
                        "<Version><Key>{k}</Key><VersionId>v1</VersionId><IsLatest>true</IsLatest>\
                         <LastModified>2026-12-07T19:19:32.000Z</LastModified><ETag>\"e\"</ETag><Size>1</Size></Version>"
                    ));
                }
                xml.push_str("</ListVersionsResult>");
                reply(200, vec![], xml.into_bytes())
            }
            "GET" => {
                if let Some(e) = self.get_transport.lock().unwrap().get(&key) {
                    return Err(e.clone());
                }
                if let Some((status, code)) = self.get_status.lock().unwrap().get(&key) {
                    return reply(
                        *status,
                        vec![],
                        format!("<Error><Code>{code}</Code></Error>").into_bytes(),
                    );
                }
                match self.objects.lock().unwrap().get(&key) {
                    Some(body) if body.len() > req.max_response_bytes => {
                        Err(TransportError::TooLarge {
                            declared: Some(body.len() as u64),
                        })
                    }
                    Some(body) => {
                        let extra = self
                            .get_headers
                            .lock()
                            .unwrap()
                            .get(&key)
                            .cloned()
                            .unwrap_or_default();
                        let mut h = vec![("x-amz-version-id", "v1")];
                        h.extend(extra.iter().map(|(k, v)| (*k, v.as_str())));
                        reply(200, h, body.clone())
                    }
                    None => reply(
                        404,
                        vec![],
                        b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
                    ),
                }
            }
            "PUT" => {
                self.put_headers.lock().unwrap().push(req.headers.clone());
                let mut o = self.objects.lock().unwrap();
                if o.contains_key(&key) {
                    return reply(
                        412,
                        vec![],
                        b"<Error><Code>PreconditionFailed</Code><Message>exists</Message></Error>"
                            .to_vec(),
                    );
                }
                o.insert(key, req.body);
                reply(200, vec![("x-amz-version-id", "v1")], vec![])
            }
            other => panic!("unexpected {other}"),
        }
    }
}

/// One ListObjectVersions page with these keys (version v1 each) and, if given, a continuation marker.
fn versions_page(keys: &[String], next: Option<&str>) -> String {
    let mut xml = format!(
        "<ListVersionsResult><EncodingType>url</EncodingType><Name>b</Name><Prefix>sealed/{}/box-keys-</Prefix><IsTruncated>{}</IsTruncated>",
        pcr0(),
        next.is_some()
    );
    if let Some(k) = next {
        xml.push_str(&format!(
            "<NextKeyMarker>{k}</NextKeyMarker><NextVersionIdMarker>v1</NextVersionIdMarker>"
        ));
    }
    for k in keys {
        xml.push_str(&format!(
            "<Version><Key>{k}</Key><VersionId>v1</VersionId><IsLatest>true</IsLatest>\
             <LastModified>2026-12-07T19:19:32.000Z</LastModified><ETag>\"e\"</ETag><Size>1</Size></Version>"
        ));
    }
    xml + "</ListVersionsResult>"
}

// A continuation marker the listing already followed (a loop), or a truncated page that
// adds nothing, fails the listing: the step stops, nothing is read past it and nothing is sealed.
#[tokio::test]
async fn listing_without_progress_stops() {
    let looping = vec![
        versions_page(&[key(1)], Some(&key(1))),
        versions_page(&[key(2)], Some(&key(2))),
        versions_page(&[key(3)], Some(&key(1))),
    ];
    let empty = vec![versions_page(&[], Some(&key(1)))];
    for (case, pages) in [("loop", looping), ("empty page", empty)] {
        let http = fake_s3(vec![], 1000);
        let n = pages.len();
        *http.raw_pages.lock().unwrap() = pages.into();
        let ep = endpoint();
        let r = obtain(&store(&http, &ep), &Engine::default()).await;
        assert!(
            matches!(&r, Err(Stopped { why: SealedStop::Store(e), .. }) if e.contains("made no progress")),
            "{case}: {:?}",
            r.as_ref().map(|o| o.n).map_err(|s| &s.why)
        );
        assert_eq!(http.lists.load(Ordering::SeqCst), n, "{case}");
        assert!(
            http.put_headers.lock().unwrap().is_empty(),
            "{case}: never seals"
        );
    }
}

fn endpoint() -> Endpoint {
    Endpoint {
        host: "sealed-bucket.s3.eu-central-1.amazonaws.com".into(),
        scope: Scope {
            region: "eu-central-1".into(),
            service: "s3".into(),
        },
    }
}

/// The signing account that must own the sealed bucket.
const OWNER: &str = "111122223333";

fn store<'a>(http: &'a FakeS3, ep: &'a Endpoint) -> S3SealedStore<'a, FakeS3, Creds> {
    S3SealedStore {
        s3: box_aws::s3::S3 {
            http,
            session: &Creds,
            endpoint: ep,
            path_style_bucket: None,
            expected_bucket_owner: OWNER,
        },
    }
}

// Over the real adapter: a first boot seals number 1 through a signed PUT with If-None-Match: *; a
// later boot pages the box-keys- listing and unseals number 1 past a planted file; a second write is 412 → Exists;
// the listing reports its Date.
#[tokio::test]
async fn s3_store_over_box_aws() {
    let http = fake_s3(vec![], 1);
    let ep = endpoint();
    let s = store(&http, &ep);
    let o = obtain(&s, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (1, true));
    assert!(http.objects.lock().unwrap().contains_key(&key(1)));
    let put = http.put_headers.lock().unwrap()[0].clone();
    assert!(
        put.iter().any(|(k, v)| k == "if-none-match" && v == "*"),
        "{put:?}"
    );

    http.objects.lock().unwrap().insert(key(2), file(false));
    http.lists.store(0, Ordering::SeqCst);
    let o = obtain(&s, &Engine::default()).await.unwrap();
    assert_eq!((o.n, o.created), (1, false));
    assert_eq!(http.lists.load(Ordering::SeqCst), 2, "two pages of one");
    assert_eq!(s.put_if_absent(&key(1), b"{}").await, Err(PutError::Exists));
    // Every sealed-bucket request names the signing account as the bucket's owner.
    assert!(
        http.put_headers.lock().unwrap().iter().all(|h| h
            .iter()
            .any(|(k, v)| k == "x-amz-expected-bucket-owner" && v == OWNER)),
        "expected bucket owner on every PUT"
    );
    assert!(
        http.signed.load(Ordering::SeqCst) > 0,
        "sealed-bucket requests are signed"
    );
}

// Through the real adapter: S3 answers about the object (400 InvalidRequest for SSE-C, 404 NoSuchKey or
// NoSuchVersion) and a declared size over the cap are skips; 403, 5xx, and a 400 or 404 about the credentials, the
// request or the bucket stop (the door sets the IMDS Expiration, so it can hand over nearly
// expired credentials and make a genuine file answer ExpiredToken).
#[tokio::test]
async fn s3_store_read_faults() {
    let ep = endpoint();
    for (status, code, skip) in [
        (400, "InvalidRequest", true),
        (404, "NoSuchVersion", true),
        (404, "NoSuchKey", true),
        (404, "NoSuchBucket", false),
        (400, "ExpiredToken", false),
        (400, "InvalidToken", false),
        (400, "AuthorizationHeaderMalformed", false),
        (400, "RequestTimeout", false),
        (403, "AccessDenied", false),
        (500, "InternalError", false),
    ] {
        let http = fake_s3(vec![(key(1), file(false))], 10);
        http.get_status
            .lock()
            .unwrap()
            .insert(key(1), (status, code));
        let r = store(&http, &ep)
            .get(&key(1), "v1", MAX_SEALED_FILE_BYTES)
            .await;
        match (&r, skip) {
            (CandidateFile::ObjectFault(_), true) | (CandidateFile::Transient(_), false) => {}
            _ => panic!("{status} {code}: {r:?}"),
        }
    }
    let http = fake_s3(vec![(key(1), vec![b' '; MAX_SEALED_FILE_BYTES + 1])], 10);
    let r = store(&http, &ep)
        .get(&key(1), "v1", MAX_SEALED_FILE_BYTES)
        .await;
    assert!(matches!(r, CandidateFile::ObjectFault(_)), "{r:?}");
    // A genuine file parses; a planted body that doesn't is an object fault.
    for (body, parsed) in [(file(true), true), (b"not json".to_vec(), false)] {
        let http = fake_s3(vec![(key(1), body)], 10);
        let r = store(&http, &ep)
            .get(&key(1), "v1", MAX_SEALED_FILE_BYTES)
            .await;
        match (&r, parsed) {
            (CandidateFile::Parsed(_), true) | (CandidateFile::ObjectFault(_), false) => {}
            _ => panic!("{r:?}"),
        }
    }
}

/// The SHA-256 of `b` as S3 sends it in `x-amz-checksum-sha256`.
fn sha256_b64(b: &[u8]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(b))
}

/// Object GETs (not listings) of the sealed file numbered `n`.
fn object_gets(http: &FakeS3, n: u32) -> usize {
    let name = format!("box-keys-{n:04}.json");
    http.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, p, _)| *m == "GET" && !p.contains("versions") && p.contains(&name))
        .count()
}

// Through the real adapter and box-aws's classifier (29cdaac): a body that does not match its stored
// FULL_OBJECT SHA-256, a lost answer, and an overrun with no declared size are TRANSIENT. The step stops at that
// candidate: no KMS call, the genuine file numbered after it is never read, nothing is sealed anew. Without this, a
// local mapping that drops the checksum check (the pre-29cdaac shape) passes every box-main test.
#[tokio::test]
async fn s3_store_transient_reads_stop_the_step() {
    let ep = endpoint();
    for case in ["checksum mismatch", "lost answer", "undeclared overrun"] {
        let http = fake_s3(vec![(key(1), file(true)), (key(2), file(true))], 10);
        match case {
            "checksum mismatch" => {
                http.get_headers.lock().unwrap().insert(
                    key(1),
                    vec![
                        ("x-amz-checksum-sha256", sha256_b64(b"other bytes")),
                        ("x-amz-checksum-type", "FULL_OBJECT".into()),
                    ],
                );
            }
            "lost answer" => {
                http.get_transport
                    .lock()
                    .unwrap()
                    .insert(key(1), TransportError::MaybeSent("timeout".into()));
            }
            _ => {
                http.get_transport
                    .lock()
                    .unwrap()
                    .insert(key(1), TransportError::TooLarge { declared: None });
            }
        }
        let s = store(&http, &ep);
        let r = s.get(&key(1), "v1", MAX_SEALED_FILE_BYTES).await;
        assert!(matches!(r, CandidateFile::Transient(_)), "{case}: {r:?}");
        http.seen.lock().unwrap().clear();

        let e = Engine::default();
        let stopped = obtain(&s, &e).await.err().expect(case);
        assert!(
            matches!(stopped.why, SealedStop::Store(_)),
            "{case}: {:?}",
            stopped.why
        );
        assert!(e.tried.lock().unwrap().is_empty(), "{case}: no KMS call");
        assert!(stopped.kms_calls.is_empty(), "{case}");
        assert_eq!(object_gets(&http, 1), 1, "{case}");
        assert_eq!(object_gets(&http, 2), 0, "{case}: number 2 never read");
        assert!(
            http.put_headers.lock().unwrap().is_empty(),
            "{case}: never seals anew"
        );
    }
    // Positive twin: the same genuine file with its true checksum parses and opens.
    let http = fake_s3(vec![(key(1), file(true))], 10);
    http.get_headers.lock().unwrap().insert(
        key(1),
        vec![
            ("x-amz-checksum-sha256", sha256_b64(&file(true))),
            ("x-amz-checksum-type", "FULL_OBJECT".into()),
        ],
    );
    let o = obtain(&store(&http, &ep), &Engine::default())
        .await
        .unwrap();
    assert_eq!((o.n, o.created), (1, false));
}

// EVERY sealed-bucket request names the signing account as the expected bucket owner: the listing and the
// object GET as well as the PUT (s3_store_over_box_aws asserts only PUTs, though its comment says every request).
#[tokio::test]
async fn sealed_bucket_requests_name_the_owner() {
    let http = fake_s3(vec![(key(2), file(false))], 10);
    let ep = endpoint();
    let o = obtain(&store(&http, &ep), &Engine::default())
        .await
        .unwrap();
    assert_eq!((o.n, o.created), (3, true), "listed, read 2, wrote 3");
    let seen = http.seen.lock().unwrap().clone();
    let lists = seen
        .iter()
        .filter(|(m, p, _)| *m == "GET" && p.contains("versions"))
        .count();
    let gets = seen
        .iter()
        .filter(|(m, p, _)| *m == "GET" && !p.contains("versions"))
        .count();
    let puts = seen.iter().filter(|(m, _, _)| *m == "PUT").count();
    assert!(lists > 0 && gets > 0 && puts > 0, "{lists} {gets} {puts}");
    for (m, p, h) in &seen {
        assert!(
            h.iter()
                .any(|(k, v)| k == "x-amz-expected-bucket-owner" && v == OWNER),
            "{m} {p}"
        );
    }
}
