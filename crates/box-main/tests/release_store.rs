//! box-freshness's ObjectStore over box-aws PublicS3 (box-main `release_store.rs`): anonymous reads with the expected
//! bucket owner, exact-key listings to the oldest version (FORMATS §45.4), per-page server time (§47), checksum-mode
//! reads (§24.5, §34.1), and box-freshness's error kinds.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use aws_lc_rs::digest::{digest, SHA256};
use base64::Engine;
use box_aws::client::Endpoint;
use box_aws::http::{AwsHttp, AwsResponse, TransportError};
use box_aws::s3::PublicS3;
use box_aws::sigv4::{Scope, SignedRequest};
use box_freshness::store::{Bucket, Fetched, ObjectStore, StoreError};
use box_main::release_store::ReleaseLogStore;

const KEY: &str = "entries/000000000001.json";
const OWNER: &str = "444455556666";
const DATE: &str = "Mon, 07 Dec 2026 19:19:32 GMT";
const DATE_MS: i64 = 1_796_671_172_000;

/// One listed entry: (key, version id, delete marker, last-modified seconds).
type Listed = (String, String, bool, i64);
/// Extra reply headers.
type Headers = Vec<(&'static str, String)>;
/// A scripted GET reply: (status, extra headers, body).
type GetReply = (u16, Headers, Vec<u8>);

struct FakeS3 {
    /// In S3's order: keys ascending, versions newest first.
    entries: Vec<Listed>,
    page_size: usize,
    /// GET reply: (status, extra headers, body).
    get: Mutex<GetReply>,
    lists: AtomicUsize,
    seen: Mutex<Vec<SignedRequest>>,
    /// When set, a GET fails in transport with this error.
    get_transport: Mutex<Option<TransportError>>,
    /// When set, list page i answers with this Date (else DATE).
    page_dates: Vec<&'static str>,
    /// Listing pages answered as given, before the computed ones (a misbehaving S3).
    raw_pages: Mutex<std::collections::VecDeque<String>>,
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

fn iso(secs: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(secs)
        .unwrap()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
        .replace('Z', ".000Z")
}

impl AwsHttp for FakeS3 {
    async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
        self.seen.lock().unwrap().push(req.clone());
        let headers = |extra: Vec<(&str, String)>| {
            let mut h = vec![
                ("x-amz-request-id".to_string(), "R1".to_string()),
                ("date".to_string(), DATE.to_string()),
            ];
            h.extend(extra.into_iter().map(|(k, v)| (k.to_string(), v)));
            h
        };
        let (_, query) = req.path_and_query.split_once('?').unwrap_or(("", ""));
        let params: std::collections::BTreeMap<String, String> = query
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| {
                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                (decode(k), decode(v))
            })
            .collect();
        if params.contains_key("versions") {
            let page_no = self.lists.fetch_add(1, Ordering::SeqCst);
            if let Some(xml) = self.raw_pages.lock().unwrap().pop_front() {
                return Ok(AwsResponse {
                    status: 200,
                    headers: headers(vec![]),
                    body: xml.into_bytes(),
                });
            }
            let prefix = &params["prefix"];
            let start = match (params.get("key-marker"), params.get("version-id-marker")) {
                (Some(k), Some(v)) => {
                    self.entries
                        .iter()
                        .position(|(ek, ev, _, _)| ek == k && ev == v)
                        .unwrap()
                        + 1
                }
                _ => 0,
            };
            let mine: Vec<&Listed> = self.entries[start..]
                .iter()
                .filter(|(k, ..)| k.starts_with(prefix.as_str()))
                .collect();
            let page = &mine[..mine.len().min(self.page_size)];
            let more = mine.len() > page.len();
            let mut xml = format!(
                "<ListVersionsResult><EncodingType>url</EncodingType><Name>b</Name><Prefix>{prefix}</Prefix><IsTruncated>{more}</IsTruncated>"
            );
            if more {
                let (k, v, ..) = page.last().unwrap();
                xml.push_str(&format!(
                    "<NextKeyMarker>{k}</NextKeyMarker><NextVersionIdMarker>{v}</NextVersionIdMarker>"
                ));
            }
            for (k, v, marker, t) in page {
                let tag = if *marker { "DeleteMarker" } else { "Version" };
                let extra = if *marker {
                    String::new()
                } else {
                    "<ETag>\"e\"</ETag><Size>1</Size>".into()
                };
                xml.push_str(&format!(
                    "<{tag}><Key>{k}</Key><VersionId>{v}</VersionId><IsLatest>false</IsLatest>\
                     <LastModified>{}</LastModified>{extra}</{tag}>",
                    iso(*t)
                ));
            }
            xml.push_str("</ListVersionsResult>");
            return Ok(AwsResponse {
                status: 200,
                headers: match self.page_dates.get(page_no) {
                    Some(d) => headers(vec![])
                        .into_iter()
                        .map(|(k, v)| {
                            if k == "date" {
                                (k, d.to_string())
                            } else {
                                (k, v)
                            }
                        })
                        .collect(),
                    None => headers(vec![]),
                },
                body: xml.into_bytes(),
            });
        }
        if let Some(e) = self.get_transport.lock().unwrap().clone() {
            return Err(e);
        }
        let (status, extra, body) = self.get.lock().unwrap().clone();
        let mut extra = extra;
        if status == 200 {
            extra.push(("x-amz-version-id", params["versionId"].clone()));
        }
        Ok(AwsResponse {
            status,
            headers: headers(extra),
            body,
        })
    }
}

fn fake(entries: Vec<Listed>, page_size: usize) -> FakeS3 {
    FakeS3 {
        entries,
        page_size,
        get: Mutex::new((200, vec![], b"{}".to_vec())),
        lists: AtomicUsize::new(0),
        seen: Mutex::new(vec![]),
        get_transport: Mutex::new(None),
        page_dates: vec![],
        raw_pages: Mutex::new(Default::default()),
    }
}

/// One ListObjectVersions page for KEY with these entries and, if given, a continuation marker (key, version id).
fn versions_page(items: &[Listed], next: Option<(&str, &str)>) -> String {
    let mut xml = format!(
        "<ListVersionsResult><EncodingType>url</EncodingType><Name>b</Name><Prefix>{KEY}</Prefix><IsTruncated>{}</IsTruncated>",
        next.is_some()
    );
    if let Some((k, v)) = next {
        xml.push_str(&format!(
            "<NextKeyMarker>{k}</NextKeyMarker><NextVersionIdMarker>{v}</NextVersionIdMarker>"
        ));
    }
    for (k, v, _, t) in items {
        xml.push_str(&format!(
            "<Version><Key>{k}</Key><VersionId>{v}</VersionId><IsLatest>false</IsLatest>\
             <LastModified>{}</LastModified><ETag>\"e\"</ETag><Size>1</Size></Version>",
            iso(*t)
        ));
    }
    xml + "</ListVersionsResult>"
}

// §68.3: a continuation marker this listing already followed (a loop), or a truncated page that
// adds nothing, fails the listing as Unavailable (retried later); it never loops and never returns a partial listing.
#[tokio::test]
async fn listing_without_progress_is_unavailable() {
    let (a, b, c) = (
        v(KEY, "v3", 1_000_300),
        v(KEY, "v2", 1_000_200),
        v(KEY, "v1", 1_000_100),
    );
    let looping = vec![
        versions_page(std::slice::from_ref(&a), Some((KEY, "v3"))),
        versions_page(std::slice::from_ref(&b), Some((KEY, "v2"))),
        versions_page(std::slice::from_ref(&c), Some((KEY, "v3"))),
    ];
    let empty = vec![versions_page(&[], Some((KEY, "v3")))];
    for (case, pages) in [("loop", looping), ("empty page", empty)] {
        let http = fake(vec![a.clone(), b.clone(), c.clone()], 1000);
        let n = pages.len();
        *http.raw_pages.lock().unwrap() = pages.into();
        let ep = endpoint();
        let store = ReleaseLogStore {
            s3: PublicS3 {
                http: &http,
                endpoint: &ep,
                path_style_bucket: None,
                expected_bucket_owner: OWNER,
            },
        };
        match store.list_key(Bucket::ReleaseLog, KEY).await {
            Err(StoreError::Unavailable(e)) => assert!(e.contains("§68.3"), "{case}: {e}"),
            other => panic!("{case}: {other:?}"),
        }
        assert_eq!(http.lists.load(Ordering::SeqCst), n, "{case}");
    }
}

fn endpoint() -> Endpoint {
    Endpoint {
        host: "pb-release-log.s3.eu-central-1.amazonaws.com".into(),
        scope: Scope {
            region: "eu-central-1".into(),
            service: "s3".into(),
        },
    }
}

fn v(key: &str, id: &str, t: i64) -> Listed {
    (key.into(), id.into(), false, t)
}

fn sha_b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(digest(&SHA256, b))
}

// §45.4 + box-freshness: every page to the oldest version; exact counts; delete markers apart; the oldest is the
// last listed; junk under the prefix flagged; server time from the reply. Requests are anonymous and name the
// operations account as bucket owner.
#[tokio::test]
async fn listing_reads_every_page_and_counts_exactly() {
    let http = fake(
        vec![
            (KEY.into(), "dm".into(), true, 1_000_400),
            v(KEY, "v3", 1_000_300),
            v(KEY, "v2", 1_000_200),
            v(KEY, "v1", 1_000_100),
            v(&format!("{KEY}.junk"), "j", 1_000_500),
        ],
        2,
    );
    let ep = endpoint();
    let store = ReleaseLogStore {
        s3: PublicS3 {
            http: &http,
            endpoint: &ep,
            path_style_bucket: None,
            expected_bucket_owner: OWNER,
        },
    };
    let l = store.list_key(Bucket::ReleaseLog, KEY).await.unwrap();
    assert_eq!((l.total_versions, l.delete_markers), (3, 1));
    assert_eq!(l.versions.len(), 3);
    assert_eq!(l.versions[0].version_id, "v3");
    assert_eq!(l.oldest.as_ref().unwrap().version_id, "v1");
    assert_eq!(l.oldest.unwrap().last_modified, 1_000_100_000);
    assert!(l.junk_under_prefix && !l.truncated);
    assert_eq!(l.server_time, Some(DATE_MS));
    assert_eq!(http.lists.load(Ordering::SeqCst), 3, "pages of two");
    for r in http.seen.lock().unwrap().iter() {
        assert!(
            r.headers.iter().all(|(k, _)| k != "authorization"),
            "anonymous"
        );
        assert!(r
            .headers
            .iter()
            .any(|(k, v)| k == "x-amz-expected-bucket-owner" && v == OWNER));
    }
}

// §24.5 + §34.1 + §69.4: full_object_checksum only for a FULL_OBJECT SHA-256 that matches; a stored
// full-object SHA-256 that does not match is ChecksumMismatch (a pause); composite or untyped checksums do not count;
// two checksum headers are an error.
#[tokio::test]
async fn release_log_store_maps_checksum_states() {
    let body = b"{\"entry\":1}".to_vec();
    let good = sha_b64(&body);
    let cases: Vec<(Headers, Result<bool, StoreError>)> = vec![
        (
            vec![
                ("x-amz-checksum-sha256", good.clone()),
                ("x-amz-checksum-type", "FULL_OBJECT".into()),
            ],
            Ok(true),
        ),
        (
            vec![
                ("x-amz-checksum-sha256", sha_b64(b"other")),
                ("x-amz-checksum-type", "FULL_OBJECT".into()),
            ],
            Err(StoreError::ChecksumMismatch),
        ),
        (
            vec![
                ("x-amz-checksum-sha256", good.clone()),
                ("x-amz-checksum-type", "COMPOSITE".into()),
            ],
            Ok(false),
        ),
        (vec![("x-amz-checksum-sha256", good.clone())], Ok(false)),
        (vec![], Ok(false)),
        // Rank 15: two checksum headers are a reply anomaly (box-aws Malformed): a pause, never "absent".
        (
            vec![
                ("x-amz-checksum-sha256", good.clone()),
                ("x-amz-checksum-sha256", good.clone()),
                ("x-amz-checksum-type", "FULL_OBJECT".into()),
            ],
            Err(StoreError::Unavailable("malformed reply".into())),
        ),
    ];
    let ep = endpoint();
    for (extra, want) in cases {
        let http = fake(vec![], 10);
        *http.get.lock().unwrap() = (200, extra.clone(), body.clone());
        let store = ReleaseLogStore {
            s3: PublicS3 {
                http: &http,
                endpoint: &ep,
                path_style_bucket: None,
                expected_bucket_owner: OWNER,
            },
        };
        let got = store
            .get_version(Bucket::ReleaseLog, KEY, "v1", 1024)
            .await
            .map(|f| match f {
                Fetched::Body {
                    bytes,
                    full_object_checksum,
                } => {
                    assert_eq!(bytes, body);
                    full_object_checksum
                }
                other => panic!("{other:?}"),
            });
        assert_eq!(got, want, "{extra:?}");
        let get = http.seen.lock().unwrap()[0].clone();
        assert!(get
            .headers
            .iter()
            .any(|(k, v)| k == "x-amz-checksum-mode" && v == "ENABLED"));
    }
}

// box-freshness error kinds: 403 → Denied, 404 → NotFound, other answers → Unavailable.
#[tokio::test]
async fn read_errors() {
    let ep = endpoint();
    let run = |status: u16, body: &'static [u8], extra: Headers| {
        let http = fake(vec![], 10);
        *http.get.lock().unwrap() = (status, extra, body.to_vec());
        http
    };
    for (status, want) in [(403, "Denied"), (404, "NotFound"), (500, "Unavailable")] {
        let http = run(status, b"<Error><Code>X</Code></Error>", vec![]);
        let store = ReleaseLogStore {
            s3: PublicS3 {
                http: &http,
                endpoint: &ep,
                path_style_bucket: None,
                expected_bucket_owner: OWNER,
            },
        };
        let e = store
            .get_version(Bucket::ReleaseLog, KEY, "v1", 1024)
            .await
            .unwrap_err();
        assert!(format!("{e:?}").starts_with(want), "{status}: {e:?}");
    }
}

// box-freshness + box-aws review duty: a declared size over the cap is Fetched::TooLarge with that size; a body over
// the cap with no declared size is a pause (Unavailable), never TooLarge.
#[tokio::test]
async fn sizes_over_the_cap() {
    let ep = endpoint();
    for (err, want_size) in [
        (
            TransportError::TooLarge {
                declared: Some(5000),
            },
            Some(5000),
        ),
        (TransportError::TooLarge { declared: None }, None),
    ] {
        let http = fake(vec![], 10);
        *http.get_transport.lock().unwrap() = Some(err);
        let store = ReleaseLogStore {
            s3: PublicS3 {
                http: &http,
                endpoint: &ep,
                path_style_bucket: None,
                expected_bucket_owner: OWNER,
            },
        };
        let r = store.get_version(Bucket::ReleaseLog, KEY, "v1", 1024).await;
        match want_size {
            Some(n) => assert_eq!(r, Ok(Fetched::TooLarge { size: n })),
            None => assert!(matches!(r, Err(StoreError::Unavailable(_))), "{r:?}"),
        }
    }
}

// ---- proposed (audit 3b-1) ----

// §47 + box-freshness: a listing's server_time is the LAST page's Date (each page answers with its own).
#[tokio::test]
async fn server_time_is_the_last_pages_date() {
    let mut http = fake(
        vec![
            v(KEY, "v3", 1_000_300),
            v(KEY, "v2", 1_000_200),
            v(KEY, "v1", 1_000_100),
        ],
        1,
    );
    http.page_dates = vec![
        "Mon, 07 Dec 2026 19:19:32 GMT",
        "Mon, 07 Dec 2026 19:19:33 GMT",
        "Mon, 07 Dec 2026 19:19:34 GMT",
    ];
    let ep = endpoint();
    let store = ReleaseLogStore {
        s3: PublicS3 {
            http: &http,
            endpoint: &ep,
            path_style_bucket: None,
            expected_bucket_owner: OWNER,
        },
    };
    let l = store.list_key(Bucket::ReleaseLog, KEY).await.unwrap();
    assert_eq!(http.lists.load(Ordering::SeqCst), 3);
    assert_eq!(l.server_time, Some(DATE_MS + 2_000));
}

// §34.1: the checksum type must be exactly FULL_OBJECT; a composite checksum never counts and never mismatches.
#[tokio::test]
async fn checksum_type_is_exact_and_composite_never_mismatches() {
    let body = b"{\"entry\":1}".to_vec();
    let ep = endpoint();
    for (sum, kind) in [
        (sha_b64(&body), "full_object"),
        ("YWJj-3".to_string(), "COMPOSITE"),
    ] {
        let http = fake(vec![], 10);
        *http.get.lock().unwrap() = (
            200,
            vec![
                ("x-amz-checksum-sha256", sum.clone()),
                ("x-amz-checksum-type", kind.into()),
            ],
            body.clone(),
        );
        let store = ReleaseLogStore {
            s3: PublicS3 {
                http: &http,
                endpoint: &ep,
                path_style_bucket: None,
                expected_bucket_owner: OWNER,
            },
        };
        let got = store.get_version(Bucket::ReleaseLog, KEY, "v1", 1024).await;
        assert_eq!(
            got,
            Ok(Fetched::Body {
                bytes: body.clone(),
                full_object_checksum: false
            }),
            "{kind:?}"
        );
    }
}

// The boot's walk through the log.

use std::collections::BTreeMap;
use std::time::Duration;

use box_freshness::follower::{RefreshState, ReleaseLogFollower};
use box_freshness::store::{KeyListing, Version};
use box_main::release_store::{read_to_end, WalkLimits, BOOT_WALK};
use pb_formats::{B64u, Hash32};

/// A valid five-entry log with `junk` unreadable objects behind it.
struct LogBucket {
    objects: BTreeMap<String, (i64, Vec<u8>)>,
    calls: AtomicUsize,
    /// Every n-th call fails (0: none); asked again, it answers.
    fail_every: usize,
    /// Reads of this key always fail.
    broken: Option<String>,
    /// How long a call takes.
    delay: Duration,
}

fn log_bucket(junk: usize) -> (ReleaseLogFollower, LogBucket) {
    let s: serde_json::Value = serde_json::from_str(include_str!(
        "../../pb-releaselog/tests/vectors/spec/normal_release_to_activation.json"
    ))
    .unwrap();
    let mut objects = BTreeMap::new();
    for o in s["objects"].as_array().unwrap() {
        let bytes = B64u(o["versions_b64u"][0].as_str().unwrap().into());
        objects.insert(
            o["key"].as_str().unwrap().to_owned(),
            (o["s3_stored_at"].as_i64().unwrap(), bytes.decode().unwrap()),
        );
    }
    let entries = objects.len();
    let last = objects.values().map(|o| o.0).max().unwrap();
    for i in 1..=junk {
        objects.insert(
            format!("entries/{:012}.json", entries + i),
            (last, b"junk".to_vec()),
        );
    }
    let root = Hash32(s["trust_root"].as_str().unwrap().into());
    let bucket = LogBucket {
        objects,
        calls: AtomicUsize::new(0),
        fail_every: 0,
        broken: None,
        delay: Duration::ZERO,
    };
    (ReleaseLogFollower::new(root), bucket)
}

impl LogBucket {
    async fn call(&self, key: &str) -> Result<(), StoreError> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.broken.as_deref() == Some(key)
            || (self.fail_every > 0 && n.is_multiple_of(self.fail_every))
        {
            return Err(StoreError::Unavailable("no answer".into()));
        }
        Ok(())
    }
}

impl ObjectStore for LogBucket {
    async fn list_key(&self, _: Bucket, key: &str) -> Result<KeyListing, StoreError> {
        self.call(key).await?;
        let Some((stored_at, _)) = self.objects.get(key) else {
            return Ok(KeyListing::default());
        };
        let v = Version {
            version_id: "v0".into(),
            last_modified: *stored_at,
        };
        Ok(KeyListing {
            versions: vec![v.clone()],
            oldest: Some(v),
            total_versions: 1,
            ..KeyListing::default()
        })
    }
    async fn get_version(
        &self,
        _: Bucket,
        key: &str,
        _: &str,
        _: u64,
    ) -> Result<Fetched, StoreError> {
        self.call(key).await?;
        let (_, bytes) = self.objects.get(key).ok_or(StoreError::NotFound)?;
        Ok(Fetched::Body {
            bytes: bytes.clone(),
            full_object_checksum: true,
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_long_log_with_failing_reads_is_read_to_its_end() {
    let (log, mut s3) = log_bucket(2_000);
    s3.fail_every = 50;
    // One refresh alone stops at the first failure.
    assert!(matches!(log.refresh(&s3).await, RefreshState::Paused(_)));
    let state = read_to_end(&log, &s3, BOOT_WALK, tokio::time::sleep).await;
    assert_eq!(state, RefreshState::Fresh { head_seq: 5 });
    assert!(log.is_fresh());
    // 2,005 keys of two calls and the end's one. Each failure repeats at most its own key's two.
    let calls = s3.calls.load(Ordering::SeqCst);
    assert!(
        (4_011..=4_011 + 2 * (calls / 50)).contains(&calls),
        "{calls}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_key_that_never_answers_ends_the_walk_and_the_log_is_not_fresh() {
    let (log, mut s3) = log_bucket(10);
    s3.broken = Some("entries/000000000008.json".into());
    let mut waits = vec![];
    let state = read_to_end(&log, &s3, BOOT_WALK, |d| {
        waits.push(d.as_millis());
        std::future::ready(())
    })
    .await;
    assert!(matches!(state, RefreshState::Paused(_)), "{state:?}");
    assert!(!log.is_fresh());
    assert_eq!(waits, [200, 400, 800, 1_600, 3_200]);
    assert_eq!(log.next_key(), "entries/000000000008.json");
    // Seven keys of two calls, then only the broken one's listing.
    assert_eq!(s3.calls.load(Ordering::SeqCst), 14 + 6);
}

#[tokio::test(start_paused = true)]
async fn the_walk_has_an_upper_bound_in_total_time() {
    let (log, mut s3) = log_bucket(2_000);
    s3.delay = Duration::from_secs(1);
    let limits = WalkLimits {
        total: Duration::from_secs(60),
        ..BOOT_WALK
    };
    let started = tokio::time::Instant::now();
    let state = read_to_end(&log, &s3, limits, tokio::time::sleep).await;
    let RefreshState::Paused(why) = state else {
        panic!("{state:?}");
    };
    assert_eq!(why, "not read to its end within 60 s");
    assert!(started.elapsed() <= Duration::from_secs(61));
    assert!(!log.is_fresh());
}
