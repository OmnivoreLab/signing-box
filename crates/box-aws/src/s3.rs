//! S3 over REST (virtual-hosted: the endpoint host names the bucket, e.g.
//! `<bucket>.s3.<region>.amazonaws.com` through the gateway endpoint; box-main configures it).
//!
//! - [`S3::put_if_absent`]: `PutObject` with `If-None-Match: *` (create-only) and
//!   `x-amz-checksum-sha256`; an existing key is AWS's `PreconditionFailed` (412).
//! - [`S3::get`]: `GetObject`, optionally a given version.
//! - [`S3::list_versions_page`]: one `ListObjectVersions` page. Versions and delete markers come
//!   back as ONE sequence in document order; paging uses both `NextKeyMarker` and
//!   `NextVersionIdMarker`. The caller loops (and caps the page count); every page is a new
//!   request and carries its own `Date`.
//! - [`S3::list_key_versions_page`]: the same for ONE exact key (prefix = the key; release-log
//!   entries, rule-book keys).
//!
//! Object keys must be `[A-Za-z0-9-_.~/]`, not start with `/`, and contain no empty, `.` or `..`
//! segment (the box's keys, e.g. `sealed/<pcr0>/box-keys-0001.json`, all are).

use crate::client::{call, call_anonymous, Endpoint, ErrorFormat, ReplyMeta, Session};
use crate::http::{AwsHttp, CallError, TransportError};
use crate::sigv4::Request;
use crate::xml;
use aws_lc_rs::digest::{digest, SHA256};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

/// ListObjectVersions pages are at most 1000 entries (~400 KB of XML).
pub const MAX_LIST_RESPONSE: usize = 1024 * 1024;
pub const MAX_KEY_LEN: usize = 1024;
/// Versions per ListObjectVersions page (FORMATS §67, H1). The exact key's own versions sort first,
/// and box-main's fold stops at the first longer key, so a small page is enough and junk can't grow it.
pub const MAX_KEYS_PER_PAGE: u32 = 50;

/// S3's `encoding-type=url` decoding (application/x-www-form-urlencoded: `+` is a space, `%XX` a
/// byte); the result must be UTF-8. Anything malformed is `None`.
pub fn url_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = s.get(i + 1..i + 3)?;
                if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Put {
    /// `x-amz-version-id` (None on an unversioned bucket).
    pub version_id: Option<String>,
    pub meta: ReplyMeta,
}

/// An object version's retention (GetObjectRetention).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retention {
    /// `COMPLIANCE` or `GOVERNANCE`.
    pub mode: String,
    pub retain_until_ms: i64,
    pub meta: ReplyMeta,
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` for a Unix-ms time.
fn iso_millis(ms: i64) -> Option<String> {
    let t = time::OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000)).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        ms.rem_euclid(1000)
    ))
}

fn parse_retention(body: &[u8], meta: ReplyMeta) -> Result<Retention, CallError> {
    let x = |e: xml::XmlError| malformed(&meta, e.to_string());
    let root = xml::parse(body).map_err(x)?;
    if root.name != "Retention" {
        return Err(malformed(&meta, "not a Retention document"));
    }
    let mode = root.required("Mode").map_err(x)?;
    if mode != "COMPLIANCE" && mode != "GOVERNANCE" {
        return Err(malformed(&meta, "unknown retention mode"));
    }
    let until = root.required("RetainUntilDate").map_err(x)?;
    let retain_until_ms =
        parse_time(&until).ok_or_else(|| malformed(&meta, "bad RetainUntilDate"))?;
    Ok(Retention {
        mode,
        retain_until_ms,
        meta,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub body: Vec<u8>,
    pub version_id: Option<String>,
    pub etag: Option<String>,
    /// `x-amz-checksum-sha256` (base64), returned because the GET asks with checksum mode on.
    /// The caller compares it with SHA-256(body) and requires `checksum_type == FULL_OBJECT`.
    pub checksum_sha256: Option<String>,
    /// `x-amz-checksum-type` (`FULL_OBJECT` or `COMPOSITE`).
    pub checksum_type: Option<String>,
    pub meta: ReplyMeta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Version,
    DeleteMarker,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionEntry {
    pub kind: EntryKind,
    pub key: String,
    pub version_id: String,
    pub is_latest: bool,
    /// `LastModified` in Unix ms.
    pub last_modified_ms: i64,
    /// Versions only.
    pub size: Option<u64>,
    pub etag: Option<String>,
}

/// Where the next page starts (both markers, as S3 requires).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageMarker {
    pub key_marker: String,
    pub version_id_marker: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionsPage {
    pub entries: Vec<VersionEntry>,
    /// `Some` when the listing is truncated.
    pub next: Option<PageMarker>,
    pub meta: ReplyMeta,
}

pub struct S3<'a, H, S> {
    pub http: &'a H,
    pub session: &'a S,
    /// The S3 host and the `s3` scope. Virtual-hosted: the host names the bucket.
    pub endpoint: &'a Endpoint,
    /// `Some(bucket)` for path-style requests (`/<bucket>/<key>`; aws-gate only models these),
    /// `None` for virtual-hosted.
    pub path_style_bucket: Option<&'a str>,
    /// The account that must own the bucket (the signing account, from the image; 12 digits). Sent
    /// as `x-amz-expected-bucket-owner` on every request (FORMATS §71.16), so a bucket name freed and
    /// re-created by another account answers 403 instead of serving or accepting objects.
    pub expected_bucket_owner: &'a str,
}

fn check_key(key: &str) -> Result<(), CallError> {
    let ok = !key.is_empty()
        && key.len() <= MAX_KEY_LEN
        && !key.starts_with('/')
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/'))
        && key
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..");
    if ok {
        Ok(())
    } else {
        Err(CallError::Transport(TransportError::NotSent(format!(
            "object key not allowed: {key:?}"
        ))))
    }
}

fn malformed(meta: &ReplyMeta, what: impl Into<String>) -> CallError {
    CallError::Malformed {
        request_id: Some(meta.request_id.clone()),
        what: what.into(),
    }
}

/// `2009-10-12T17:50:30.000Z` → Unix ms.
fn parse_time(s: &str) -> Option<i64> {
    let t = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()?;
    i64::try_from(t.unix_timestamp_nanos() / 1_000_000).ok()
}

/// `/<bucket>` (path-style) or `` (virtual-hosted), checked.
fn base(path_style_bucket: Option<&str>) -> Result<String, CallError> {
    match path_style_bucket {
        None => Ok(String::new()),
        Some(b)
            if (3..=63).contains(&b.len())
                && b.bytes().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.'
                }) =>
        {
            Ok(format!("/{b}"))
        }
        Some(b) => Err(CallError::Transport(TransportError::NotSent(format!(
            "bucket name not allowed: {b:?}"
        )))),
    }
}

/// The GET request: checksum mode on, so S3 returns the stored object checksum (FORMATS §24.5, §34.1).
fn get_request(
    base: &str,
    key: &str,
    version_id: Option<&str>,
    max_bytes: usize,
) -> Result<Request, CallError> {
    check_key(key)?;
    Ok(Request {
        method: "GET",
        host: String::new(),
        path: format!("{base}/{key}"),
        query: version_id
            .map(|v| vec![("versionId".to_string(), v.to_string())])
            .unwrap_or_default(),
        headers: vec![("x-amz-checksum-mode".into(), "ENABLED".into())],
        body: vec![],
        max_response_bytes: max_bytes,
        user_agent: None,
    })
}

/// A header value the caller may compare: printable ASCII, at most 128 bytes. Present but not that
/// shape → the reply is malformed.
fn checked_header(
    resp: &crate::http::AwsResponse,
    meta: &ReplyMeta,
    name: &str,
) -> Result<Option<String>, CallError> {
    match single_header(resp, meta, name)? {
        None => Ok(None),
        Some(v) if !v.is_empty() && v.len() <= 128 && v.bytes().all(|b| b.is_ascii_graphic()) => {
            Ok(Some(v.to_string()))
        }
        Some(_) => Err(malformed(meta, format!("bad {name} header"))),
    }
}

/// A header that may appear at most once. Repeated → malformed (a reply anomaly, so the caller pauses;
/// it must never read as "absent", which FORMATS §34.1 turns into a permanent no-op).
fn single_header<'r>(
    resp: &'r crate::http::AwsResponse,
    meta: &ReplyMeta,
    name: &str,
) -> Result<Option<&'r str>, CallError> {
    let mut it = resp
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name));
    let first = it.next();
    if it.next().is_some() {
        return Err(malformed(meta, format!("repeated {name} header")));
    }
    Ok(first.map(|(_, v)| v.as_str()))
}

fn get_finish(
    resp: crate::http::AwsResponse,
    meta: ReplyMeta,
    version_id: Option<&str>,
) -> Result<Object, CallError> {
    let got_version = single_header(&resp, &meta, "x-amz-version-id")?.map(str::to_string);
    if let Some(asked) = version_id {
        if got_version.as_deref() != Some(asked) {
            return Err(malformed(&meta, "reply is not the version asked for"));
        }
    }
    if single_header(&resp, &meta, "x-amz-delete-marker")? == Some("true") {
        return Err(malformed(&meta, "GET returned a delete marker"));
    }
    let checksum_sha256 = checked_header(&resp, &meta, "x-amz-checksum-sha256")?;
    let checksum_type = checked_header(&resp, &meta, "x-amz-checksum-type")?;
    Ok(Object {
        etag: single_header(&resp, &meta, "etag")?.map(str::to_string),
        version_id: got_version,
        checksum_sha256,
        checksum_type,
        body: resp.body,
        meta,
    })
}

/// A directory prefix: exactly one trailing '/' ("sealed//" leaves "sealed/", whose empty segment is
/// refused).
fn check_dir_prefix(prefix: &str) -> Result<(), CallError> {
    if !prefix.ends_with('/') {
        return Err(CallError::Transport(TransportError::NotSent(
            "prefix must end with '/'".into(),
        )));
    }
    check_key(&prefix[..prefix.len() - 1])
}

/// The ListObjectVersions request; `prefix` is already validated.
fn versions_request(base: String, prefix: &str, from: Option<&PageMarker>) -> Request {
    let mut query = vec![
        ("versions".to_string(), String::new()),
        ("prefix".to_string(), prefix.to_string()),
        // FORMATS §67 (H1): a small page, and keys URL-encoded by S3, so junk keys planted under a
        // prefix can neither push a page past the size limit nor carry characters XML refuses.
        ("max-keys".to_string(), MAX_KEYS_PER_PAGE.to_string()),
        ("encoding-type".to_string(), "url".to_string()),
    ];
    if let Some(m) = from {
        query.push(("key-marker".into(), m.key_marker.clone()));
        query.push(("version-id-marker".into(), m.version_id_marker.clone()));
    }
    Request {
        method: "GET",
        host: String::new(),
        path: if base.is_empty() { "/".into() } else { base },
        query,
        headers: vec![],
        body: vec![],
        max_response_bytes: MAX_LIST_RESPONSE,
        user_agent: None,
    }
}

impl<H: AwsHttp, S: Session> S3<'_, H, S> {
    /// GetObjectRetention for one object version (FORMATS §51, §67.4): its mode and retain-until.
    pub async fn get_retention(&self, key: &str, version_id: &str) -> Result<Retention, CallError> {
        check_key(key)?;
        if version_id.is_empty() {
            return Err(CallError::Transport(TransportError::NotSent(
                "version id required".into(),
            )));
        }
        let req = Request {
            method: "GET",
            host: String::new(),
            path: format!("{}/{key}", base(self.path_style_bucket)?),
            query: vec![
                ("retention".into(), String::new()),
                ("versionId".into(), version_id.into()),
            ],
            headers: vec![],
            body: vec![],
            max_response_bytes: 4096,
            user_agent: None,
        };
        let (resp, meta) = self.send(req).await?;
        parse_retention(&resp.body, meta)
    }

    /// PutObjectRetention in COMPLIANCE mode until `until_ms` for one object version (FORMATS §51,
    /// §67.4). Never sends a governance bypass; S3 refuses to shorten a COMPLIANCE date, so this can
    /// only lengthen it. The body carries a SHA-256 checksum (S3 requires an integrity header).
    pub async fn put_retention_compliance(
        &self,
        key: &str,
        version_id: &str,
        until_ms: i64,
    ) -> Result<ReplyMeta, CallError> {
        check_key(key)?;
        if version_id.is_empty() {
            return Err(CallError::Transport(TransportError::NotSent(
                "version id required".into(),
            )));
        }
        let until = iso_millis(until_ms).ok_or_else(|| {
            CallError::Transport(TransportError::NotSent("retain-until out of range".into()))
        })?;
        let body = format!(
            "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>COMPLIANCE</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>"
        )
        .into_bytes();
        let req = Request {
            method: "PUT",
            host: String::new(),
            path: format!("{}/{key}", base(self.path_style_bucket)?),
            query: vec![
                ("retention".into(), String::new()),
                ("versionId".into(), version_id.into()),
            ],
            headers: vec![
                ("content-type".into(), "application/xml".into()),
                ("x-amz-sdk-checksum-algorithm".into(), "SHA256".into()),
                (
                    "x-amz-checksum-sha256".into(),
                    B64.encode(digest(&SHA256, &body).as_ref()),
                ),
            ],
            body,
            max_response_bytes: 4096,
            user_agent: None,
        };
        let (_, meta) = self.send(req).await?;
        Ok(meta)
    }

    async fn send(
        &self,
        mut req: Request,
    ) -> Result<(crate::http::AwsResponse, ReplyMeta), CallError> {
        let owner = self.expected_bucket_owner;
        if owner.len() != 12 || !owner.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CallError::Transport(TransportError::NotSent(
                "expected bucket owner is not a 12-digit account id".into(),
            )));
        }
        req.headers
            .push(("x-amz-expected-bucket-owner".into(), owner.into()));
        call(
            self.http,
            self.session,
            self.endpoint,
            ErrorFormat::Xml,
            req,
        )
        .await
    }

    /// Create-only PUT. `Err(CallError::Aws(e))` with `e.code == "PreconditionFailed"` means the
    /// key already exists.
    pub async fn put_if_absent(
        &self,
        key: &str,
        body: &[u8],
        content_type: &str,
    ) -> Result<Put, CallError> {
        check_key(key)?;
        let req = Request {
            method: "PUT",
            host: String::new(),
            path: format!("{}/{key}", base(self.path_style_bucket)?),
            query: vec![],
            headers: vec![
                ("content-type".into(), content_type.into()),
                ("if-none-match".into(), "*".into()),
                (
                    "x-amz-checksum-sha256".into(),
                    B64.encode(digest(&SHA256, body).as_ref()),
                ),
            ],
            body: body.to_vec(),
            max_response_bytes: 16 * 1024,
            user_agent: None,
        };
        let (resp, meta) = self.send(req).await?;
        Ok(Put {
            version_id: single_header(&resp, &meta, "x-amz-version-id")?.map(str::to_string),
            meta,
        })
    }

    /// GET an object (latest, or `version_id`), with the stored checksum. Bodies larger than
    /// `max_bytes` are refused by the transport before buffering.
    pub async fn get(
        &self,
        key: &str,
        version_id: Option<&str>,
        max_bytes: usize,
    ) -> Result<Object, CallError> {
        let req = get_request(&base(self.path_style_bucket)?, key, version_id, max_bytes)?;
        let (resp, meta) = self.send(req).await?;
        get_finish(resp, meta, version_id)
    }

    /// One ListObjectVersions page under `prefix` (which must be a valid key prefix ending in `/`).
    pub async fn list_versions_page(
        &self,
        prefix: &str,
        from: Option<&PageMarker>,
    ) -> Result<VersionsPage, CallError> {
        check_dir_prefix(prefix)?;
        let (resp, meta) = self
            .send(versions_request(
                base(self.path_style_bucket)?,
                prefix,
                from,
            ))
            .await?;
        parse_versions(&resp.body, prefix, meta)
    }

    /// One ListObjectVersions page for ONE exact key (prefix = `key`, e.g. a release-log entry
    /// `entries/000000000001.json` or a rule-book key, FORMATS §45.4). Same paging, order and per-page
    /// `Date` as [`Self::list_versions_page`]. Entries for longer keys that start with `key` come back
    /// as they are; the caller's fold decides what they mean.
    pub async fn list_key_versions_page(
        &self,
        key: &str,
        from: Option<&PageMarker>,
    ) -> Result<VersionsPage, CallError> {
        check_key(key)?;
        let (resp, meta) = self
            .send(versions_request(base(self.path_style_bucket)?, key, from))
            .await?;
        parse_versions(&resp.body, key, meta)
    }
}

/// Anonymous reads of a **public-read** bucket (the release log in the operations account, FORMATS
/// §24): no Authorization and no session token, so the box role needs no cross-account grant.
/// Read-only by construction: there is no `put` here.
pub struct PublicS3<'a, H> {
    pub http: &'a H,
    /// The S3 host. The scope is unused (nothing is signed).
    pub endpoint: &'a Endpoint,
    /// `Some(bucket)` for path-style requests, `None` for virtual-hosted.
    pub path_style_bucket: Option<&'a str>,
    /// The account that must own the bucket (the operations account; 12 digits). Sent as
    /// `x-amz-expected-bucket-owner`, so a bucket name freed and re-created by someone else as
    /// public-read answers 403 instead of serving an old or withheld log (S3
    /// enforces it on anonymous requests).
    pub expected_bucket_owner: &'a str,
}

impl<H: AwsHttp> PublicS3<'_, H> {
    async fn send(
        &self,
        mut req: Request,
    ) -> Result<(crate::http::AwsResponse, ReplyMeta), CallError> {
        let owner = self.expected_bucket_owner;
        if owner.len() != 12 || !owner.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CallError::Transport(TransportError::NotSent(
                "expected bucket owner must be a 12-digit account id".into(),
            )));
        }
        req.headers
            .push(("x-amz-expected-bucket-owner".into(), owner.into()));
        call_anonymous(self.http, self.endpoint, ErrorFormat::Xml, req).await
    }

    /// As [`S3::get`], unsigned.
    pub async fn get(
        &self,
        key: &str,
        version_id: Option<&str>,
        max_bytes: usize,
    ) -> Result<Object, CallError> {
        let req = get_request(&base(self.path_style_bucket)?, key, version_id, max_bytes)?;
        let (resp, meta) = self.send(req).await?;
        get_finish(resp, meta, version_id)
    }

    /// As [`S3::list_versions_page`], unsigned.
    pub async fn list_versions_page(
        &self,
        prefix: &str,
        from: Option<&PageMarker>,
    ) -> Result<VersionsPage, CallError> {
        check_dir_prefix(prefix)?;
        let (resp, meta) = self
            .send(versions_request(
                base(self.path_style_bucket)?,
                prefix,
                from,
            ))
            .await?;
        parse_versions(&resp.body, prefix, meta)
    }

    /// As [`S3::list_key_versions_page`], unsigned.
    pub async fn list_key_versions_page(
        &self,
        key: &str,
        from: Option<&PageMarker>,
    ) -> Result<VersionsPage, CallError> {
        check_key(key)?;
        let (resp, meta) = self
            .send(versions_request(base(self.path_style_bucket)?, key, from))
            .await?;
        parse_versions(&resp.body, key, meta)
    }
}

fn parse_versions(body: &[u8], prefix: &str, meta: ReplyMeta) -> Result<VersionsPage, CallError> {
    let x = |e: xml::XmlError| malformed(&meta, e.to_string());
    let root = xml::parse(body).map_err(x)?;
    if root.name != "ListVersionsResult" {
        return Err(malformed(&meta, "not a ListVersionsResult"));
    }
    // We always ask for encoding-type=url; a reply without it has unencoded keys we must not decode.
    if root.child_text("EncodingType").map_err(x)?.as_deref() != Some("url") {
        return Err(malformed(&meta, "keys are not URL-encoded"));
    }
    let dec = |s: String| url_decode(&s).ok_or_else(|| malformed(&meta, "bad URL encoding"));
    if root
        .child_text("Prefix")
        .map_err(x)?
        .map(dec)
        .transpose()?
        .as_deref()
        != Some(prefix)
    {
        return Err(malformed(&meta, "reply is for a different prefix"));
    }
    let mut entries = Vec::new();
    for e in root.elements() {
        let kind = match e.name.as_str() {
            "Version" => EntryKind::Version,
            "DeleteMarker" => EntryKind::DeleteMarker,
            _ => continue,
        };
        let key = dec(e.required("Key").map_err(x)?)?;
        if !key.starts_with(prefix) {
            return Err(malformed(&meta, "entry outside the prefix"));
        }
        let version_id = e.required("VersionId").map_err(x)?;
        if version_id.is_empty() {
            return Err(malformed(&meta, "empty VersionId"));
        }
        let is_latest = match e.required("IsLatest").map_err(x)?.as_str() {
            "true" => true,
            "false" => false,
            _ => return Err(malformed(&meta, "IsLatest is not a boolean")),
        };
        let lm = e.required("LastModified").map_err(x)?;
        let last_modified_ms =
            parse_time(&lm).ok_or_else(|| malformed(&meta, "bad LastModified"))?;
        let (size, etag) = match kind {
            EntryKind::Version => {
                let size = e.required("Size").map_err(x)?;
                if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(malformed(&meta, "bad Size"));
                }
                (
                    Some(size.parse().map_err(|_| malformed(&meta, "bad Size"))?),
                    e.child_text("ETag").map_err(x)?,
                )
            }
            EntryKind::DeleteMarker => (None, None),
        };
        entries.push(VersionEntry {
            kind,
            key,
            version_id,
            is_latest,
            last_modified_ms,
            size,
            etag,
        });
    }
    let next = match root.required("IsTruncated").map_err(x)?.as_str() {
        "false" => None,
        "true" => {
            let k = root
                .child_text("NextKeyMarker")
                .map_err(x)?
                .map(dec)
                .transpose()?
                .filter(|s| !s.is_empty());
            let v = root
                .child_text("NextVersionIdMarker")
                .map_err(x)?
                .filter(|s| !s.is_empty());
            match (k, v) {
                (Some(key_marker), Some(version_id_marker)) => Some(PageMarker {
                    key_marker,
                    version_id_marker,
                }),
                _ => {
                    return Err(malformed(
                        &meta,
                        "truncated listing without both next markers",
                    ))
                }
            }
        }
        _ => return Err(malformed(&meta, "IsTruncated is not a boolean")),
    };
    Ok(VersionsPage {
        entries,
        next,
        meta,
    })
}

// ---- Bucket settings (box-awsrules BucketReadPort; FORMATS §71.10, §71.12) ----

use box_awsrules::bucket::{
    BucketReadPort, BucketSettings, LifecycleRule, LockDefault, ObjectLock,
};
use box_awsrules::check::ReadError;

/// AWS's "this setting is not configured" answers, which become `None`.
const NOT_CONFIGURED: [&str; 5] = [
    "NoSuchBucketPolicy",
    "OwnershipControlsNotFoundError",
    "ServerSideEncryptionConfigurationNotFoundError",
    "NoSuchLifecycleConfiguration",
    "ObjectLockConfigurationNotFoundError",
];

fn x_err(what: &str, meta: &ReplyMeta, e: impl std::fmt::Display) -> ReadError {
    ReadError {
        what: format!("S3 {what}: {e}"),
        request_id: Some(meta.request_id.clone()),
    }
}

fn root_named<'a>(
    root: &'a xml::Element,
    name: &str,
    what: &str,
    meta: &ReplyMeta,
) -> Result<&'a xml::Element, ReadError> {
    if root.name == name {
        Ok(root)
    } else {
        Err(x_err(what, meta, format!("not a {name} document")))
    }
}

fn parse_ownership(body: &[u8], meta: &ReplyMeta) -> Result<Vec<String>, ReadError> {
    let w = "GetBucketOwnershipControls";
    let doc = xml::parse(body).map_err(|e| x_err(w, meta, e.0))?;
    let root = root_named(&doc, "OwnershipControls", w, meta)?;
    root.elements()
        .filter(|e| e.name == "Rule")
        .map(|r| {
            r.required("ObjectOwnership")
                .map_err(|e| x_err(w, meta, e.0))
        })
        .collect()
}

fn parse_encryption(body: &[u8], meta: &ReplyMeta) -> Result<Vec<String>, ReadError> {
    let w = "GetBucketEncryption";
    let doc = xml::parse(body).map_err(|e| x_err(w, meta, e.0))?;
    let root = root_named(&doc, "ServerSideEncryptionConfiguration", w, meta)?;
    root.elements()
        .filter(|e| e.name == "Rule")
        .map(|r| {
            // A rule without a default (bucket-key only) has no algorithm: judged as not AES256.
            match r.child("ApplyServerSideEncryptionByDefault") {
                Ok(Some(d)) => d.required("SSEAlgorithm").map_err(|e| x_err(w, meta, e.0)),
                Ok(None) => Ok(String::new()),
                Err(e) => Err(x_err(w, meta, e.0)),
            }
        })
        .collect()
}

fn parse_versioning(body: &[u8], meta: &ReplyMeta) -> Result<Option<String>, ReadError> {
    let w = "GetBucketVersioning";
    let doc = xml::parse(body).map_err(|e| x_err(w, meta, e.0))?;
    root_named(&doc, "VersioningConfiguration", w, meta)?
        .child_text("Status")
        .map_err(|e| x_err(w, meta, e.0))
}

fn parse_payer(body: &[u8], meta: &ReplyMeta) -> Result<String, ReadError> {
    let w = "GetBucketRequestPayment";
    let doc = xml::parse(body).map_err(|e| x_err(w, meta, e.0))?;
    root_named(&doc, "RequestPaymentConfiguration", w, meta)?
        .required("Payer")
        .map_err(|e| x_err(w, meta, e.0))
}

fn parse_object_lock(body: &[u8], meta: &ReplyMeta) -> Result<ObjectLock, ReadError> {
    let w = "GetObjectLockConfiguration";
    let e = |x: xml::XmlError| x_err(w, meta, x.0);
    let doc = xml::parse(body).map_err(e)?;
    let root = root_named(&doc, "ObjectLockConfiguration", w, meta)?;
    let enabled = match root.child_text("ObjectLockEnabled").map_err(e)?.as_deref() {
        Some("Enabled") => true,
        None => false,
        Some(_) => return Err(x_err(w, meta, "unknown ObjectLockEnabled")),
    };
    let num = |s: Option<String>| -> Result<Option<u32>, ReadError> {
        s.map(|v| {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err(x_err(w, meta, "bad retention period"));
            }
            v.parse::<u32>()
                .map_err(|_| x_err(w, meta, "bad retention period"))
        })
        .transpose()
    };
    let default_retention = match root.child("Rule").map_err(e)? {
        None => None,
        Some(rule) => match rule.child("DefaultRetention").map_err(e)? {
            None => None,
            Some(d) => Some(LockDefault {
                mode: d.required("Mode").map_err(e)?,
                days: num(d.child_text("Days").map_err(e)?)?,
                years: num(d.child_text("Years").map_err(e)?)?,
            }),
        },
    };
    Ok(ObjectLock {
        enabled,
        default_retention,
    })
}

fn parse_lifecycle(body: &[u8], meta: &ReplyMeta) -> Result<Vec<LifecycleRule>, ReadError> {
    let w = "GetBucketLifecycleConfiguration";
    let e = |x: xml::XmlError| x_err(w, meta, x.0);
    let doc = xml::parse(body).map_err(e)?;
    let root = root_named(&doc, "LifecycleConfiguration", w, meta)?;
    let mut out = vec![];
    for r in root.elements().filter(|x| x.name == "Rule") {
        let status = r.required("Status").map_err(e)?;
        let enabled = match status.as_str() {
            "Enabled" => true,
            "Disabled" => false,
            _ => return Err(x_err(w, meta, "unknown rule Status")),
        };
        // Prefix from <Filter><Prefix>, <Filter><And><Prefix>, or the legacy rule-level <Prefix>.
        // A filter on tags or size only has no prefix restriction (None: reaches every key).
        let prefix = match r.child("Filter").map_err(e)? {
            Some(f) => match f.child_text("Prefix").map_err(e)? {
                Some(p) => Some(p),
                None => match f.child("And").map_err(e)? {
                    Some(a) => a.child_text("Prefix").map_err(e)?,
                    None => None,
                },
            },
            None => r.child_text("Prefix").map_err(e)?,
        };
        let transitions = r
            .elements()
            .any(|c| c.name == "Transition" || c.name == "NoncurrentVersionTransition");
        let expirations = r
            .elements()
            .any(|c| c.name == "Expiration" || c.name == "NoncurrentVersionExpiration");
        out.push(LifecycleRule {
            id: r.child_text("ID").map_err(e)?.unwrap_or_default(),
            enabled,
            prefix,
            transitions,
            expirations,
        });
    }
    Ok(out)
}

impl<H: AwsHttp, S: Session> S3<'_, H, S> {
    /// GET `?<sub>` on the bucket: `Ok(None)` when AWS says the setting is not configured.
    async fn bucket_get(
        &self,
        sub: &str,
        what: &str,
    ) -> Result<Option<(Vec<u8>, ReplyMeta)>, ReadError> {
        let base = base(self.path_style_bucket).map_err(|e| ReadError {
            what: format!("S3 {what}: {e}"),
            request_id: None,
        })?;
        let req = Request {
            method: "GET",
            host: String::new(),
            path: if base.is_empty() { "/".into() } else { base },
            query: vec![(sub.to_string(), String::new())],
            headers: vec![],
            body: vec![],
            max_response_bytes: 64 * 1024,
            user_agent: None,
        };
        match self.send(req).await {
            Ok((resp, meta)) => Ok(Some((resp.body, meta))),
            Err(CallError::Aws(a))
                if a.status == 404 && NOT_CONFIGURED.contains(&a.code.as_str()) =>
            {
                Ok(None)
            }
            Err(CallError::Aws(a)) => Err(ReadError {
                what: format!("S3 {what}: {} {}", a.status, a.code),
                request_id: a.request_id,
            }),
            Err(e) => Err(ReadError {
                what: format!("S3 {what}: {e}"),
                request_id: None,
            }),
        }
    }
}

/// Bucket-settings reads for the bucket this client addresses (the virtual host, or
/// `path_style_bucket`); any other bucket name is refused unsent.
impl<H: AwsHttp, S: Session> BucketReadPort for S3<'_, H, S> {
    async fn s3_bucket_settings(
        &self,
        bucket: &str,
        request_payment: bool,
    ) -> Result<BucketSettings, ReadError> {
        let ours = match self.path_style_bucket {
            Some(b) => b == bucket,
            // Virtual-hosted: the host is <bucket>.s3.<region>... (dotted bucket names included);
            // a regional host without a bucket label never matches.
            None => !bucket.is_empty() && self.endpoint.host.starts_with(&format!("{bucket}.s3.")),
        };
        if !ours {
            return Err(ReadError {
                what: format!("S3 client does not address bucket {bucket:?}"),
                request_id: None,
            });
        }
        let policy = match self.bucket_get("policy", "GetBucketPolicy").await? {
            Some((b, m)) => {
                Some(String::from_utf8(b).map_err(|_| x_err("GetBucketPolicy", &m, "not UTF-8"))?)
            }
            None => None,
        };
        let object_ownership = match self
            .bucket_get("ownershipControls", "GetBucketOwnershipControls")
            .await?
        {
            Some((b, m)) => Some(parse_ownership(&b, &m)?),
            None => None,
        };
        let sse_algorithms = match self.bucket_get("encryption", "GetBucketEncryption").await? {
            Some((b, m)) => Some(parse_encryption(&b, &m)?),
            None => None,
        };
        let versioning = match self.bucket_get("versioning", "GetBucketVersioning").await? {
            Some((b, m)) => parse_versioning(&b, &m)?,
            None => None,
        };
        let request_payer = if request_payment {
            match self
                .bucket_get("requestPayment", "GetBucketRequestPayment")
                .await?
            {
                Some((b, m)) => Some(parse_payer(&b, &m)?),
                None => None,
            }
        } else {
            None
        };
        let lifecycle = match self
            .bucket_get("lifecycle", "GetBucketLifecycleConfiguration")
            .await?
        {
            Some((b, m)) => Some(parse_lifecycle(&b, &m)?),
            None => None,
        };
        let object_lock = match self
            .bucket_get("object-lock", "GetObjectLockConfiguration")
            .await?
        {
            Some((b, m)) => Some(parse_object_lock(&b, &m)?),
            None => None,
        };
        Ok(BucketSettings {
            policy,
            object_ownership,
            sse_algorithms,
            versioning,
            request_payer,
            lifecycle,
            object_lock,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::AwsResponse;
    use crate::sigv4::{Credentials, Scope, SignedRequest};
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    struct Fake {
        reply: Mutex<Option<AwsResponse>>,
        seen: Mutex<Vec<SignedRequest>>,
    }
    impl AwsHttp for Fake {
        async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
            self.seen.lock().unwrap().push(req);
            Ok(self.reply.lock().unwrap().take().expect("one call"))
        }
    }
    struct Sess;
    impl Session for Sess {
        fn credentials(&self) -> Option<Credentials> {
            Some(Credentials {
                access_key_id: "ASIA".into(),
                secret_access_key: Zeroizing::new("s".into()),
                session_token: None,
            })
        }
        fn signing_time_ms(&self) -> i64 {
            1_440_938_160_000
        }
    }
    fn run<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        match f
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("pended"),
        }
    }
    fn ep() -> Endpoint {
        Endpoint {
            host: "ops-bucket.s3.eu-central-1.amazonaws.com".into(),
            scope: Scope {
                region: "eu-central-1".into(),
                service: "s3".into(),
            },
        }
    }
    fn fake(status: u16, headers: &[(&str, &str)], body: &str) -> Fake {
        let mut h: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        h.push(("x-amz-request-id".into(), "s3-rid".into()));
        h.push(("date".into(), "Sun, 30 Aug 2015 12:36:00 GMT".into()));
        Fake {
            reply: Mutex::new(Some(AwsResponse {
                status,
                headers: h,
                body: body.as_bytes().to_vec(),
            })),
            seen: Mutex::new(vec![]),
        }
    }
    fn hd<'a>(r: &'a SignedRequest, k: &str) -> Option<&'a str> {
        r.headers
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
    // Test review (640048a) 3 and 4: every signed S3 call names the expected owner, in a SIGNED
    // header; a malformed owner refuses every call unsent.
    #[test]
    fn owner_header_on_every_signed_call() {
        let e = ep();
        type Call = Box<dyn Fn(&S3<'_, Fake, Sess>)>;
        let calls: Vec<(&str, Call)> = vec![
            (
                "put_if_absent",
                Box::new(|s| drop(run(s.put_if_absent("k", b"{}", "application/json")))),
            ),
            ("get", Box::new(|s| drop(run(s.get("k", None, 10))))),
            (
                "list_versions_page",
                Box::new(|s| drop(run(s.list_versions_page("p/", None)))),
            ),
            (
                "list_key_versions_page",
                Box::new(|s| drop(run(s.list_key_versions_page("p/k", None)))),
            ),
            (
                "get_retention",
                Box::new(|s| drop(run(s.get_retention("k", "v")))),
            ),
            (
                "put_retention_compliance",
                Box::new(|s| drop(run(s.put_retention_compliance("k", "v", 1)))),
            ),
        ];
        for (name, call) in &calls {
            let h = fake(200, &[], "");
            let s3 = S3 {
                http: &h,
                session: &Sess,
                endpoint: &e,
                path_style_bucket: None,
                expected_bucket_owner: "111122223333",
            };
            call(&s3);
            let seen = h.seen.lock().unwrap();
            assert_eq!(seen.len(), 1, "{name}");
            assert_eq!(
                hd(&seen[0], "x-amz-expected-bucket-owner"),
                Some("111122223333"),
                "{name}"
            );
            let auth = hd(&seen[0], "authorization").unwrap();
            assert!(
                auth.contains("x-amz-expected-bucket-owner"),
                "{name}: signed: {auth}"
            );
        }
        for owner in ["", "1111", "11112222333a", "1111222233334"] {
            for (name, call) in &calls {
                let h = fake(200, &[], "");
                let s3 = S3 {
                    http: &h,
                    session: &Sess,
                    endpoint: &e,
                    path_style_bucket: None,
                    expected_bucket_owner: owner,
                };
                call(&s3);
                assert!(
                    h.seen.lock().unwrap().is_empty(),
                    "{name} with owner {owner:?}: unsent"
                );
            }
        }
    }

    #[test]
    fn put_if_absent_request() {
        let h = fake(200, &[("x-amz-version-id", "v9")], "");
        let e = ep();
        let p = run(S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        }
        .put_if_absent("records/0001.json", b"{}", "application/json"))
        .unwrap();
        assert_eq!(p.version_id.as_deref(), Some("v9"));
        assert_eq!(p.meta.server_time_ms, Some(1_440_938_160_000));
        let seen = h.seen.lock().unwrap();
        let r = &seen[0];
        assert_eq!(
            (r.method, r.path_and_query.as_str()),
            ("PUT", "/records/0001.json")
        );
        assert_eq!(hd(r, "if-none-match"), Some("*"));
        assert_eq!(
            hd(r, "x-amz-checksum-sha256"),
            Some(B64.encode(digest(&SHA256, b"{}").as_ref()).as_str())
        );
        let auth = hd(r, "authorization").unwrap();
        assert!(
            auth.contains("if-none-match")
                && auth.contains("x-amz-checksum-sha256")
                && auth.contains("x-amz-content-sha256")
        );

        let h = fake(412, &[], "<Error><Code>PreconditionFailed</Code><Message>At least one of the pre-conditions you specified did not hold</Message></Error>");
        match run(S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        }
        .put_if_absent("records/0001.json", b"{}", "application/json"))
        {
            Err(CallError::Aws(a)) => assert_eq!(
                (a.status, a.code.as_str(), a.request_id.as_deref()),
                (412, "PreconditionFailed", Some("s3-rid"))
            ),
            other => panic!("{other:?}"),
        }
        for bad in ["/abs", "a//b", "a/../b", "a b", "a?x", "", "a/./b", "a%2F"] {
            let h = fake(200, &[], "");
            assert!(
                matches!(
                    run(S3 {
                        http: &h,
                        session: &Sess,
                        endpoint: &e,
                        path_style_bucket: None,
                        expected_bucket_owner: "111122223333"
                    }
                    .put_if_absent(bad, b"", "x")),
                    Err(CallError::Transport(TransportError::NotSent(_)))
                ),
                "{bad}"
            );
            assert!(h.seen.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn path_style() {
        let e = ep();
        let h = fake(200, &[], "");
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: Some("ops-bucket"),
            expected_bucket_owner: "111122223333",
        };
        run(s3.put_if_absent("records/0001.json", b"{}", "application/json")).unwrap();
        assert_eq!(
            h.seen.lock().unwrap()[0].path_and_query,
            "/ops-bucket/records/0001.json"
        );
        let h = fake(
            200,
            &[],
            &PAGE.replace("<IsTruncated>true", "<IsTruncated>false"),
        );
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: Some("ops-bucket"),
            expected_bucket_owner: "111122223333",
        };
        run(s3.list_versions_page("sealed/", None)).unwrap();
        assert_eq!(
            h.seen.lock().unwrap()[0].path_and_query,
            "/ops-bucket?encoding-type=url&max-keys=50&prefix=sealed%2F&versions="
        );
        for bad in ["Ops", "a", "b/c", "x?y", &"a".repeat(64)] {
            let h = fake(200, &[], "");
            let s3 = S3 {
                http: &h,
                session: &Sess,
                endpoint: &e,
                path_style_bucket: Some(bad),
                expected_bucket_owner: "111122223333",
            };
            assert!(run(s3.get("k", None, 10)).is_err(), "{bad}");
            assert!(h.seen.lock().unwrap().is_empty());
        }
    }

    // box-transport: versions of ONE exact key (release-log entry, rule-book key).
    #[test]
    fn list_key_versions() {
        let e = ep();
        let page = r#"<ListVersionsResult><EncodingType>url</EncodingType><Name>b</Name><Prefix>entries/000000000001.json</Prefix><IsTruncated>false</IsTruncated>
<Version><Key>entries/000000000001.json</Key><VersionId>v1</VersionId><IsLatest>true</IsLatest><LastModified>2015-08-30T12:36:00.000Z</LastModified><ETag>"e"</ETag><Size>3</Size></Version>
<Version><Key>entries/000000000001.json.junk</Key><VersionId>v2</VersionId><IsLatest>true</IsLatest><LastModified>2015-08-30T12:36:00.000Z</LastModified><ETag>"f"</ETag><Size>4</Size></Version>
</ListVersionsResult>"#;
        let h = fake(200, &[], page);
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        let p = run(s3.list_key_versions_page("entries/000000000001.json", None)).unwrap();
        assert_eq!(p.entries.len(), 2, "longer keys come back as they are");
        assert_eq!(p.meta.server_time_ms, Some(1_440_938_160_000));
        assert_eq!(
            h.seen.lock().unwrap()[0].path_and_query,
            "/?encoding-type=url&max-keys=50&prefix=entries%2F000000000001.json&versions="
        );
        for bad in ["entries/", "/entries/x", "entries//x", "a b", ""] {
            let h = fake(200, &[], page);
            let s3 = S3 {
                http: &h,
                session: &Sess,
                endpoint: &e,
                path_style_bucket: None,
                expected_bucket_owner: "111122223333",
            };
            assert!(
                run(s3.list_key_versions_page(bad, None)).is_err(),
                "{bad:?}"
            );
            assert!(h.seen.lock().unwrap().is_empty());
        }
    }

    // box-transport: anonymous reads of a public-read bucket carry no credentials at all, and the
    // GET asks for the stored checksum.
    #[test]
    fn public_reads_are_unsigned() {
        let e = ep();
        let h = fake(
            200,
            &[
                ("x-amz-version-id", "v1"),
                (
                    "x-amz-checksum-sha256",
                    "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
                ),
                ("x-amz-checksum-type", "FULL_OBJECT"),
            ],
            "",
        );
        let p = PublicS3 {
            http: &h,
            endpoint: &e,
            path_style_bucket: Some("release-log"),
            expected_bucket_owner: "111122223333",
        };
        let o = run(p.get("entries/000000000001.json", Some("v1"), 1 << 20)).unwrap();
        assert_eq!(
            (o.checksum_sha256.as_deref(), o.checksum_type.as_deref()),
            (
                Some("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="),
                Some("FULL_OBJECT")
            )
        );
        let seen = h.seen.lock().unwrap();
        let names: Vec<&str> = seen[0].headers.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            ["host", "x-amz-checksum-mode", "x-amz-expected-bucket-owner"]
        );
        assert_eq!(
            seen[0].path_and_query,
            "/release-log/entries/000000000001.json?versionId=v1"
        );
        drop(seen);
        let h = fake(
            200,
            &[],
            &PAGE.replace("<IsTruncated>true", "<IsTruncated>false"),
        );
        let p = PublicS3 {
            http: &h,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        run(p.list_versions_page("sealed/", None)).unwrap();
        assert!(h.seen.lock().unwrap()[0]
            .headers
            .iter()
            .all(|(k, _)| k == "host" || k == "x-amz-expected-bucket-owner"));
        // Bad keys never leave, signed or not.
        let p = PublicS3 {
            http: &h,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        assert!(run(p.list_key_versions_page("a//b", None)).is_err());
        assert!(run(p.get("../x", None, 10)).is_err());
        assert_eq!(h.seen.lock().unwrap().len(), 1);
    }

    // A repeated checksum or delete-marker header is malformed, never "absent".
    // The expected bucket owner is required, validated, and sent. Anonymous errors map as signed.
    #[test]
    fn public_reads_hardening() {
        let e = ep();
        let public = |h: &Fake, owner: &'static str| -> Result<Object, CallError> {
            run(PublicS3 {
                http: h,
                endpoint: &e,
                path_style_bucket: None,
                expected_bucket_owner: owner,
            }
            .get("k", None, 100))
        };
        for (name, value) in [
            ("x-amz-checksum-sha256", "AAAA"),
            ("x-amz-checksum-type", "FULL_OBJECT"),
            ("x-amz-delete-marker", "false"),
            ("x-amz-version-id", "v1"),
            ("etag", "\"e\""),
        ] {
            let h = fake(200, &[(name, value), (name, value)], "x");
            assert!(
                matches!(public(&h, "111122223333"), Err(CallError::Malformed { .. })),
                "repeated {name}"
            );
        }
        for v in ["", "has space", &"A".repeat(129)] {
            let h = fake(200, &[("x-amz-checksum-type", v)], "x");
            assert!(public(&h, "111122223333").is_err(), "{v:?}");
        }
        let h = fake(200, &[], "x");
        public(&h, "111122223333").unwrap();
        let sent = h.seen.lock().unwrap()[0].headers.clone();
        assert!(sent.contains(&("x-amz-expected-bucket-owner".into(), "111122223333".into())));
        for bad in ["", "12345678901", "1234567890123", "11112222333a"] {
            let h = fake(200, &[], "x");
            assert!(
                public(&h, Box::leak(bad.to_string().into_boxed_str())).is_err(),
                "{bad}"
            );
            assert!(h.seen.lock().unwrap().is_empty());
        }
        let h = fake(
            403,
            &[],
            "<Error><Code>AccessDenied</Code><Message>no</Message></Error>",
        );
        match public(&h, "111122223333") {
            Err(CallError::Aws(a)) => {
                assert_eq!(
                    (a.status, a.code.as_str(), a.request_id.as_deref()),
                    (403, "AccessDenied", Some("s3-rid"))
                )
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn signed_get_asks_for_checksum() {
        let e = ep();
        let h = fake(200, &[("x-amz-checksum-sha256", "bad value")], "x");
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        assert!(
            matches!(run(s3.get("k", None, 10)), Err(CallError::Malformed { .. })),
            "a checksum header that is not printable ASCII is malformed"
        );
        let seen = h.seen.lock().unwrap();
        let auth = seen[0]
            .headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .unwrap();
        assert!(
            auth.1.contains("x-amz-checksum-mode"),
            "checksum mode is signed"
        );
        drop(seen);
        let h = fake(200, &[], "x");
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        let o = run(s3.get("k", None, 10)).unwrap();
        assert_eq!(
            (o.checksum_sha256, o.checksum_type),
            (None, None),
            "absent is reported as absent"
        );
    }

    // FORMATS §67.4: retention read and COMPLIANCE extension for one version; no bypass header;
    // the body carries a SHA-256 checksum.
    #[test]
    fn retention_get_and_put() {
        let e = ep();
        let h = fake(200, &[], "<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>2015-08-30T12:36:00.000Z</RetainUntilDate></Retention>");
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        let r = run(s3.get_retention("keys/k/0001.json", "v1")).unwrap();
        assert_eq!(
            (r.mode.as_str(), r.retain_until_ms),
            ("COMPLIANCE", 1_440_938_160_000)
        );
        assert_eq!(
            h.seen.lock().unwrap()[0].path_and_query,
            "/keys/k/0001.json?retention=&versionId=v1"
        );
        for bad in [
            "<Retention><Mode>OFF</Mode><RetainUntilDate>2015-08-30T12:36:00.000Z</RetainUntilDate></Retention>",
            "<Retention><Mode>COMPLIANCE</Mode></Retention>",
            "<Other/>",
        ] {
            let h = fake(200, &[], bad);
            let s3 = S3 { http: &h, session: &Sess, endpoint: &e, path_style_bucket: None , expected_bucket_owner: "111122223333"};
            assert!(run(s3.get_retention("k", "v1")).is_err(), "{bad}");
        }
        let h = fake(200, &[], "");
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        run(s3.put_retention_compliance("keys/k/0001.json", "v1", 1_440_938_160_123)).unwrap();
        let seen = h.seen.lock().unwrap();
        let body = String::from_utf8(seen[0].body.clone()).unwrap();
        assert!(body.contains("<Mode>COMPLIANCE</Mode><RetainUntilDate>2015-08-30T12:36:00.123Z</RetainUntilDate>"), "{body}");
        let hd = |k: &str| {
            seen[0]
                .headers
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(
            hd("x-amz-checksum-sha256"),
            Some(B64.encode(digest(&SHA256, body.as_bytes()).as_ref()))
        );
        assert_eq!(
            hd("x-amz-sdk-checksum-algorithm").as_deref(),
            Some("SHA256")
        );
        assert!(hd("x-amz-bypass-governance-retention").is_none());
        drop(seen);
        let h = fake(200, &[], "");
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        assert!(
            run(s3.put_retention_compliance("k", "", 1)).is_err(),
            "version required"
        );
        assert!(run(s3.get_retention("../k", "v")).is_err());
        assert!(h.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn get_object() {
        let e = ep();
        let h = fake(
            200,
            &[("x-amz-version-id", "v1"), ("etag", "\"abc\"")],
            "data",
        );
        let o = run(S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        }
        .get("sealed/x/box-keys-0001.json", Some("v1"), 6144))
        .unwrap();
        assert_eq!(
            (o.body.as_slice(), o.etag.as_deref()),
            (&b"data"[..], Some("\"abc\""))
        );
        let seen = h.seen.lock().unwrap();
        assert_eq!(
            seen[0].path_and_query,
            "/sealed/x/box-keys-0001.json?versionId=v1"
        );
        assert_eq!(seen[0].max_response_bytes, 6144);
        drop(seen);
        let h = fake(200, &[("x-amz-version-id", "v2")], "data");
        assert!(matches!(
            run(S3 {
                http: &h,
                session: &Sess,
                endpoint: &e,
                path_style_bucket: None,
                expected_bucket_owner: "111122223333"
            }
            .get("k", Some("v1"), 10)),
            Err(CallError::Malformed { .. })
        ));
        let h = fake(200, &[("x-amz-delete-marker", "true")], "");
        assert!(run(S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333"
        }
        .get("k", None, 10))
        .is_err());
    }

    const PAGE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <EncodingType>url</EncodingType>
  <Name>ops-bucket</Name><Prefix>sealed/</Prefix><KeyMarker></KeyMarker><VersionIdMarker></VersionIdMarker>
  <NextKeyMarker>sealed/b</NextKeyMarker><NextVersionIdMarker>vb1</NextVersionIdMarker>
  <MaxKeys>1000</MaxKeys><IsTruncated>true</IsTruncated>
  <Version><Key>sealed/a</Key><VersionId>va2</VersionId><IsLatest>false</IsLatest><LastModified>2015-08-30T12:36:00.000Z</LastModified><ETag>"e"</ETag><Size>12</Size><StorageClass>STANDARD</StorageClass></Version>
  <DeleteMarker><Key>sealed/a</Key><VersionId>va3</VersionId><IsLatest>true</IsLatest><LastModified>2015-08-30T12:37:00.000Z</LastModified></DeleteMarker>
  <Version><Key>sealed/b</Key><VersionId>vb1</VersionId><IsLatest>true</IsLatest><LastModified>2015-08-30T12:38:00.500Z</LastModified><ETag>"f"</ETag><Size>0</Size></Version>
</ListVersionsResult>"#;

    #[test]
    fn list_versions_interleaved_and_paged() {
        let e = ep();
        let h = fake(200, &[], PAGE);
        let from = PageMarker {
            key_marker: "sealed/0".into(),
            version_id_marker: "v0".into(),
        };
        let p = run(S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        }
        .list_versions_page("sealed/", Some(&from)))
        .unwrap();
        let kinds: Vec<_> = p
            .entries
            .iter()
            .map(|v| (v.kind, v.key.as_str(), v.version_id.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                (EntryKind::Version, "sealed/a", "va2"),
                (EntryKind::DeleteMarker, "sealed/a", "va3"),
                (EntryKind::Version, "sealed/b", "vb1")
            ]
        );
        assert_eq!(p.entries[0].size, Some(12));
        assert_eq!(p.entries[0].last_modified_ms, 1_440_938_160_000);
        assert_eq!(p.entries[2].last_modified_ms, 1_440_938_280_500);
        assert!(p.entries[1].is_latest && p.entries[1].size.is_none());
        assert_eq!(
            p.next,
            Some(PageMarker {
                key_marker: "sealed/b".into(),
                version_id_marker: "vb1".into()
            })
        );
        assert_eq!(p.meta.server_time_ms, Some(1_440_938_160_000));
        assert_eq!(
            h.seen.lock().unwrap()[0].path_and_query,
            "/?encoding-type=url&key-marker=sealed%2F0&max-keys=50&prefix=sealed%2F&version-id-marker=v0&versions="
        );
    }

    #[test]
    fn list_versions_refusals() {
        let meta = || ReplyMeta {
            request_id: "r".into(),
            server_time_ms: None,
        };
        let cases = [
            (
                PAGE.replace("<NextVersionIdMarker>vb1</NextVersionIdMarker>", ""),
                "missing version marker",
            ),
            (
                PAGE.replace("<Key>sealed/b</Key>", "<Key>other/b</Key>"),
                "outside prefix",
            ),
            (
                PAGE.replace("<Prefix>sealed/</Prefix>", "<Prefix>x/</Prefix>"),
                "other prefix",
            ),
            (
                PAGE.replace("<IsLatest>true</IsLatest>", "<IsLatest>yes</IsLatest>"),
                "bool",
            ),
            (PAGE.replace("<Size>12</Size>", "<Size>-1</Size>"), "size"),
            (
                PAGE.replace("2015-08-30T12:36:00.000Z", "yesterday"),
                "time",
            ),
            (
                PAGE.replace(
                    "<IsTruncated>true</IsTruncated>",
                    "<IsTruncated>true</IsTruncated><IsTruncated>false</IsTruncated>",
                ),
                "repeated",
            ),
            (
                PAGE.replace("<EncodingType>url</EncodingType>", ""),
                "encoding",
            ),
            (
                PAGE.replace("<VersionId>va3</VersionId>", "<VersionId></VersionId>"),
                "empty version",
            ),
        ];
        for (doc, why) in cases {
            assert!(
                parse_versions(doc.as_bytes(), "sealed/", meta()).is_err(),
                "{why}"
            );
        }
        let last = PAGE.replace(
            "<IsTruncated>true</IsTruncated>",
            "<IsTruncated>false</IsTruncated>",
        );
        assert_eq!(
            parse_versions(last.as_bytes(), "sealed/", meta())
                .unwrap()
                .next,
            None
        );
    }
    // Test review (691) gap 1: the six bucket reads over HTTP: exact sub-resources, the payment
    // read only when asked, "not configured" 404s as None, other errors as ReadError with the
    // request id, and a bucket this client doesn't address refused unsent.
    struct Seq {
        replies: Mutex<std::collections::VecDeque<AwsResponse>>,
        seen: Mutex<Vec<SignedRequest>>,
    }
    impl AwsHttp for Seq {
        async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
            self.seen.lock().unwrap().push(req);
            Ok(self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted reply"))
        }
    }
    fn seq(rs: &[(u16, &str)]) -> Seq {
        Seq {
            replies: Mutex::new(
                rs.iter()
                    .map(|(st, body)| AwsResponse {
                        status: *st,
                        headers: vec![
                            ("x-amz-request-id".into(), "rid-b".into()),
                            ("date".into(), "Sun, 30 Aug 2015 12:36:00 GMT".into()),
                        ],
                        body: body.as_bytes().to_vec(),
                    })
                    .collect(),
            ),
            seen: Mutex::new(vec![]),
        }
    }
    fn s3_err(code: &str) -> String {
        format!(
            "<Error><Code>{code}</Code><Message>m</Message><RequestId>rid-b</RequestId></Error>"
        )
    }

    #[test]
    fn bucket_settings_reads_over_http() {
        use box_awsrules::bucket::BucketReadPort;
        let e = ep();
        let own = "<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>";
        let enc = "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>";
        let ver = "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
        let pay =
            "<RequestPaymentConfiguration><Payer>BucketOwner</Payer></RequestPaymentConfiguration>";
        let h = seq(&[
            (200, r#"{"Version":"2012-10-17","Statement":[]}"#),
            (200, own),
            (200, enc),
            (200, ver),
            (200, pay),
            (404, &s3_err("NoSuchLifecycleConfiguration")),
            (404, &s3_err("ObjectLockConfigurationNotFoundError")),
        ]);
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        let s = run(s3.s3_bucket_settings("ops-bucket", true)).unwrap();
        assert_eq!(
            s.object_ownership.as_deref(),
            Some(&["BucketOwnerEnforced".to_string()][..])
        );
        assert_eq!(
            s.sse_algorithms.as_deref(),
            Some(&["AES256".to_string()][..])
        );
        assert_eq!(s.versioning.as_deref(), Some("Enabled"));
        assert_eq!(s.request_payer.as_deref(), Some("BucketOwner"));
        assert!(s.policy.is_some() && s.lifecycle.is_none());
        let paths: Vec<_> = h
            .seen
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.path_and_query.clone())
            .collect();
        assert_eq!(
            paths,
            [
                "/?policy=",
                "/?ownershipControls=",
                "/?encryption=",
                "/?versioning=",
                "/?requestPayment=",
                "/?lifecycle=",
                "/?object-lock="
            ]
        );

        // Without request_payment: five reads; every "not configured" 404 is None.
        let h = seq(&[
            (404, &s3_err("NoSuchBucketPolicy")),
            (404, &s3_err("OwnershipControlsNotFoundError")),
            (
                404,
                &s3_err("ServerSideEncryptionConfigurationNotFoundError"),
            ),
            (200, "<VersioningConfiguration/>"),
            (404, &s3_err("NoSuchLifecycleConfiguration")),
            (404, &s3_err("ObjectLockConfigurationNotFoundError")),
        ]);
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        let s = run(s3.s3_bucket_settings("ops-bucket", false)).unwrap();
        assert_eq!(s, box_awsrules::bucket::BucketSettings::default());
        assert_eq!(h.seen.lock().unwrap().len(), 6, "no requestPayment read");

        // Any other error is a ReadError with AWS's request id, never "not configured".
        for (st, code) in [
            (404, "NoSuchBucket"),
            (403, "AccessDenied"),
            (500, "InternalError"),
            (404, "NoSuchKey"),
        ] {
            let h = seq(&[(st, &s3_err(code))]);
            let s3 = S3 {
                http: &h,
                session: &Sess,
                endpoint: &e,
                path_style_bucket: None,
                expected_bucket_owner: "111122223333",
            };
            let r = run(s3.s3_bucket_settings("ops-bucket", false)).unwrap_err();
            assert!(r.what.contains(code), "{code}: {r:?}");
            assert_eq!(r.request_id.as_deref(), Some("rid-b"), "{code}");
        }
        let h = seq(&[(200, "\u{fffd}")]);
        *h.replies.lock().unwrap().front_mut().unwrap() = AwsResponse {
            status: 200,
            headers: vec![("x-amz-request-id".into(), "rid-b".into())],
            body: vec![0xff, 0xfe],
        };
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        assert!(
            run(s3.s3_bucket_settings("ops-bucket", false)).is_err(),
            "policy not UTF-8"
        );

        // A bucket this client doesn't address is refused unsent: virtual-hosted and path-style,
        // including a dotted name and a regional host with no bucket label.
        let regional = Endpoint {
            host: "s3.eu-central-1.amazonaws.com".into(),
            scope: e.scope.clone(),
        };
        let dotted = Endpoint {
            host: "a.b.s3.eu-central-1.amazonaws.com".into(),
            scope: e.scope.clone(),
        };
        for (ep_, ps, bucket) in [
            (&e, None, "other"),
            (&e, None, "ops"),
            (&regional, None, "s3"),
            (&dotted, None, "a"),
            (&e, Some("pb-signing"), "ops-bucket"),
        ] {
            let h = seq(&[]);
            let s3 = S3 {
                http: &h,
                session: &Sess,
                endpoint: ep_,
                path_style_bucket: ps,
                expected_bucket_owner: "111122223333",
            };
            assert!(
                run(s3.s3_bucket_settings(bucket, false)).is_err(),
                "{bucket}"
            );
            assert!(h.seen.lock().unwrap().is_empty(), "{bucket}: unsent");
        }
        let h = seq(&[
            (404, &s3_err("NoSuchBucketPolicy")),
            (404, &s3_err("OwnershipControlsNotFoundError")),
            (
                404,
                &s3_err("ServerSideEncryptionConfigurationNotFoundError"),
            ),
            (200, "<VersioningConfiguration/>"),
            (404, &s3_err("NoSuchLifecycleConfiguration")),
            (404, &s3_err("ObjectLockConfigurationNotFoundError")),
        ]);
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &dotted,
            path_style_bucket: None,
            expected_bucket_owner: "111122223333",
        };
        run(s3.s3_bucket_settings("a.b", false)).unwrap();
        assert_eq!(
            h.seen.lock().unwrap().len(),
            6,
            "dotted bucket name addressed by its host"
        );
        // FORMATS §71.16: every request names the expected owner; a malformed owner is refused unsent.
        assert!(h
            .seen
            .lock()
            .unwrap()
            .iter()
            .all(|r| hd(r, "x-amz-expected-bucket-owner") == Some("111122223333")));
        let h = seq(&[]);
        let s3 = S3 {
            http: &h,
            session: &Sess,
            endpoint: &e,
            path_style_bucket: None,
            expected_bucket_owner: "1111",
        };
        assert!(run(s3.s3_bucket_settings("ops-bucket", false)).is_err());
        assert!(h.seen.lock().unwrap().is_empty(), "malformed owner: unsent");
    }
}

#[cfg(test)]
mod audit {
    use super::*;
    use crate::audit_fake::*;

    fn s3<'a>(q: &'a Q, e: &'a Endpoint, b: Option<&'a str>) -> S3<'a, Q, Sess> {
        S3 {
            http: q,
            session: &Sess(true),
            endpoint: e,
            path_style_bucket: b,
            expected_bucket_owner: "111122223333",
        }
    }
    fn ok(h: &[(&str, &str)], body: &str) -> Q {
        let mut hs = h.to_vec();
        hs.push(("x-amz-request-id", "rid"));
        Q::new(vec![Ok(resp(200, &hs, body))])
    }

    #[test]
    fn gap_key_length_and_charset() {
        let e = ep("s3");
        let max = "k".repeat(MAX_KEY_LEN);
        let over = "k".repeat(MAX_KEY_LEN + 1);
        assert!(run(s3(&ok(&[], ""), &e, None).get(&max, None, 1)).is_ok());
        for bad in [
            over.as_str(),
            "a/",
            "a\u{e9}",
            "a\nb",
            "..",
            ".",
            "a/..",
            "a\\b",
            "a+b",
            "a=b",
        ] {
            let q = ok(&[], "");
            assert!(
                matches!(
                    run(s3(&q, &e, None).get(bad, None, 1)),
                    Err(CallError::Transport(TransportError::NotSent(_)))
                ),
                "{bad:?}"
            );
            assert!(q.seen().is_empty());
        }
    }

    #[test]
    fn gap_bucket_rules() {
        let e = ep("s3");
        for good in ["abc", "a.b-c", &"a".repeat(63)] {
            assert!(
                run(s3(&ok(&[], ""), &e, Some(good)).get("k", None, 1)).is_ok(),
                "{good}"
            );
        }
        for bad in ["ab", "", "a_b", "a/../b", "A1c", "a b"] {
            let q = ok(&[], "");
            assert!(
                run(s3(&q, &e, Some(bad)).put_if_absent("k", b"", "x")).is_err(),
                "{bad:?}"
            );
            assert!(
                run(s3(&q, &e, Some(bad)).list_versions_page("p/", None)).is_err(),
                "{bad:?}"
            );
            assert!(q.seen().is_empty());
        }
    }

    #[test]
    fn gap_prefix_rules() {
        let e = ep("s3");
        for bad in ["sealed", "/", "", "/sealed/", "a/../", "a b/"] {
            let q = ok(&[], "");
            assert!(
                run(s3(&q, &e, None).list_versions_page(bad, None)).is_err(),
                "{bad:?}"
            );
            assert!(q.seen().is_empty(), "{bad:?}");
        }
    }

    // PROBE: "sealed//" passes (trim_end_matches strips every trailing '/').
    #[test]
    fn want_prefix_with_double_trailing_slash_refused() {
        let e = ep("s3");
        let q = ok(&[], "");
        let _ = run(s3(&q, &e, None).list_versions_page("sealed//", None));
        assert!(
            q.seen().is_empty(),
            "sent: {:?}",
            q.seen().first().map(|r| r.path_and_query.clone())
        );
    }

    // PROBE: GET of a named version is accepted when the reply carries no x-amz-version-id.
    #[test]
    fn want_versioned_get_requires_version_header() {
        let e = ep("s3");
        let q = ok(&[], "data");
        let r = run(s3(&q, &e, None).get("k", Some("v1"), 10));
        assert!(matches!(r, Err(CallError::Malformed { .. })), "{r:?}");
    }

    #[test]
    fn gap_put_content_type_crlf_and_412_mapping() {
        let e = ep("s3");
        let q = ok(&[], "");
        assert!(matches!(
            run(s3(&q, &e, None).put_if_absent("k", b"", "a\r\nx: y")),
            Err(CallError::Sign(_))
        ));
        assert!(q.seen().is_empty());
    }

    // FORMATS §71.16: the Object Lock configuration, strictly.
    #[test]
    fn object_lock_parser() {
        let m = meta();
        let l = parse_object_lock(b"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>10</Years></DefaultRetention></Rule></ObjectLockConfiguration>", &m).unwrap();
        assert_eq!(
            l,
            ObjectLock {
                enabled: true,
                default_retention: Some(LockDefault {
                    mode: "COMPLIANCE".into(),
                    days: None,
                    years: Some(10)
                }),
            }
        );
        let l = parse_object_lock(b"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>", &m).unwrap();
        assert!(
            l.enabled && l.default_retention.is_none(),
            "enabled, no default"
        );
        assert!(
            !parse_object_lock(b"<ObjectLockConfiguration/>", &m)
                .unwrap()
                .enabled
        );
        for bad in [
            &b"<Other/>"[..],
            b"<ObjectLockConfiguration><ObjectLockEnabled>Yes</ObjectLockEnabled></ObjectLockConfiguration>",
            b"<ObjectLockConfiguration><Rule><DefaultRetention><Years>10</Years></DefaultRetention></Rule></ObjectLockConfiguration>",
            b"<ObjectLockConfiguration><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>-1</Days></DefaultRetention></Rule></ObjectLockConfiguration>",
            b"<ObjectLockConfiguration><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>99999999999</Years></DefaultRetention></Rule></ObjectLockConfiguration>",
        ] {
            assert!(parse_object_lock(bad, &m).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    // FORMATS §71.10 / §71.12: the bucket-settings parsers read exactly what the judgement needs.
    #[test]
    fn bucket_settings_parsers() {
        let m = meta();
        assert_eq!(
            parse_ownership(b"<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>", &m).unwrap(),
            ["BucketOwnerEnforced"]
        );
        assert_eq!(
            parse_encryption(b"<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>false</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>", &m).unwrap(),
            ["AES256"]
        );
        assert_eq!(
            parse_encryption(b"<ServerSideEncryptionConfiguration><Rule><BucketKeyEnabled>true</BucketKeyEnabled></Rule></ServerSideEncryptionConfiguration>", &m).unwrap(),
            [""],
            "a rule without a default is judged as not AES256"
        );
        assert_eq!(
            parse_versioning(
                b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
                &m
            )
            .unwrap()
            .as_deref(),
            Some("Enabled")
        );
        assert_eq!(
            parse_versioning(b"<VersioningConfiguration/>", &m).unwrap(),
            None,
            "never enabled"
        );
        assert_eq!(parse_payer(b"<RequestPaymentConfiguration><Payer>BucketOwner</Payer></RequestPaymentConfiguration>", &m).unwrap(), "BucketOwner");
        let lc = parse_lifecycle(br#"<LifecycleConfiguration>
  <Rule><ID>a</ID><Filter><Prefix>entries/</Prefix></Filter><Status>Enabled</Status><Transition><Days>30</Days><StorageClass>GLACIER</StorageClass></Transition></Rule>
  <Rule><ID>b</ID><Filter><And><Prefix>logs/</Prefix><Tag><Key>k</Key><Value>v</Value></Tag></And></Filter><Status>Disabled</Status><Expiration><Days>1</Days></Expiration></Rule>
  <Rule><ID>c</ID><Filter><Tag><Key>k</Key><Value>v</Value></Tag></Filter><Status>Enabled</Status><NoncurrentVersionTransition><NoncurrentDays>1</NoncurrentDays><StorageClass>DEEP_ARCHIVE</StorageClass></NoncurrentVersionTransition></Rule>
  <Rule><ID>d</ID><Prefix>old/</Prefix><Status>Enabled</Status></Rule>
  <Rule><ID>e</ID><Filter></Filter><Status>Enabled</Status><Transition><Days>1</Days><StorageClass>GLACIER</StorageClass></Transition></Rule>
</LifecycleConfiguration>"#, &m).unwrap();
        assert_eq!(
            lc.iter().map(|r| r.expirations).collect::<Vec<_>>(),
            [false, true, false, false, false],
            "rule b has an Expiration"
        );
        let got: Vec<_> = lc
            .iter()
            .map(|r| (r.id.as_str(), r.enabled, r.prefix.as_deref(), r.transitions))
            .collect();
        assert_eq!(
            got,
            [
                ("a", true, Some("entries/"), true),
                ("b", false, Some("logs/"), false),
                ("c", true, None, true),
                ("d", true, Some("old/"), false),
                ("e", true, None, true),
            ]
        );
        for (bad, why) in [
            (&b"<Other/>"[..], "root"),
            (&b"<LifecycleConfiguration><Rule><ID>x</ID><Status>Maybe</Status></Rule></LifecycleConfiguration>"[..], "status"),
            (&b"<LifecycleConfiguration><Rule><ID>x</ID></Rule></LifecycleConfiguration>"[..], "no status"),
        ] {
            assert!(parse_lifecycle(bad, &m).is_err(), "{why}");
        }
        assert!(parse_ownership(b"<OwnershipControls><Rule/></OwnershipControls>", &m).is_err());
        assert!(parse_payer(b"<RequestPaymentConfiguration/>", &m).is_err());
    }

    fn page(body: &str) -> String {
        format!(
            r#"<ListVersionsResult><EncodingType>url</EncodingType><Prefix>p/</Prefix><IsTruncated>false</IsTruncated>{body}</ListVersionsResult>"#
        )
    }
    fn meta() -> ReplyMeta {
        ReplyMeta {
            request_id: "r".into(),
            server_time_ms: None,
        }
    }

    // FORMATS §67 H1: keys arrive URL-encoded, so junk with control characters or `&` is just a
    // key (the caller's fold ignores it), never a reason to refuse the page.
    #[test]
    fn encoded_junk_keys_decode() {
        let junk = page(
            "<Version><Key>p/a%0A%26junk+x</Key><VersionId>v</VersionId><IsLatest>true</IsLatest><LastModified>2015-08-30T12:36:00.000Z</LastModified><Size>1</Size></Version>",
        );
        let p = parse_versions(junk.as_bytes(), "p/", meta()).unwrap();
        assert_eq!(p.entries[0].key, "p/a\n&junk x");
        assert_eq!(url_decode("a%2Fb+c%41").as_deref(), Some("a/b cA"));
        for bad in ["%", "%2", "%zz", "%ff%fe"] {
            assert_eq!(url_decode(bad), None, "{bad}");
        }
        let bad_key = page("<Version><Key>p/%zz</Key><VersionId>v</VersionId><IsLatest>true</IsLatest><LastModified>2015-08-30T12:36:00.000Z</LastModified><Size>1</Size></Version>");
        assert!(parse_versions(bad_key.as_bytes(), "p/", meta()).is_err());
        // Test review gap 3: the continuation marker and the echoed prefix are decoded too, so
        // deleting either decode breaks this.
        let truncated = page("")
            .replace("<Prefix>p/</Prefix>", "<Prefix>p%2F</Prefix>")
            .replace(
                "<IsTruncated>false</IsTruncated>",
                "<IsTruncated>true</IsTruncated><NextKeyMarker>p/a%0Ajunk</NextKeyMarker><NextVersionIdMarker>v</NextVersionIdMarker>",
            );
        let p = parse_versions(truncated.as_bytes(), "p/", meta()).unwrap();
        assert_eq!(p.next.unwrap().key_marker, "p/a\njunk");
        let bad_marker = truncated.replace("p/a%0Ajunk", "p/%zz");
        assert!(parse_versions(bad_marker.as_bytes(), "p/", meta()).is_err());
        let unencoded = page("").replace("<EncodingType>url</EncodingType>", "");
        assert!(
            parse_versions(unencoded.as_bytes(), "p/", meta()).is_err(),
            "encoding must be url"
        );
    }

    // box-main 3b-1 N2: the worst page a planter can force. S3 keys are at most 1024 bytes; URL
    // encoding at most triples them. A full page of max-length keys of `&` and control characters
    // stays well under the list reply cap and parses (box-main alarms on the stray names): no stop.
    #[test]
    fn worst_case_junk_page_fits_and_parses() {
        let name = format!("p/{}{}", "%26".repeat(1000), "%01".repeat(22));
        let row = format!("<Version><Key>{name}</Key><VersionId>{}</VersionId><IsLatest>true</IsLatest><LastModified>2015-08-30T12:36:00.000Z</LastModified><ETag>\"{}\"</ETag><Size>1048576</Size><StorageClass>GLACIER</StorageClass></Version>", "v".repeat(32), "e".repeat(32));
        let rows = row.repeat(MAX_KEYS_PER_PAGE as usize);
        let doc = page(&rows).replace(
            "<IsTruncated>false</IsTruncated>",
            &format!("<IsTruncated>true</IsTruncated><NextKeyMarker>{name}</NextKeyMarker><NextVersionIdMarker>v</NextVersionIdMarker>"),
        );
        assert!(doc.len() < MAX_LIST_RESPONSE / 4, "{} bytes", doc.len());
        let p = parse_versions(doc.as_bytes(), "p/", meta()).unwrap();
        assert_eq!(p.entries.len(), MAX_KEYS_PER_PAGE as usize);
        assert!(p.entries[0].key.ends_with('\u{1}') && p.entries[0].key.contains("&&&"));
        assert_eq!(p.next.unwrap().key_marker, p.entries[0].key);
    }

    #[test]
    fn gap_more_list_refusals() {
        let v = |inner: &str| page(&format!("<Version>{inner}</Version>"));
        let full = "<Key>p/a</Key><VersionId>v</VersionId><IsLatest>true</IsLatest><LastModified>2015-08-30T12:36:00.000Z</LastModified><Size>1</Size>";
        assert!(parse_versions(v(full).as_bytes(), "p/", meta()).is_ok());
        for (doc, why) in [
            (v(&full.replace("<Size>1</Size>", "")), "size missing"),
            (v(&full.replace("<Size>1</Size>", "<Size></Size>")), "size empty"),
            (v(&full.replace("<Size>1</Size>", "<Size>+1</Size>")), "size sign"),
            (v(&full.replace("<Size>1</Size>", "<Size>99999999999999999999</Size>")), "size overflow"),
            (v(&full.replace("<IsLatest>true</IsLatest>", "")), "islatest missing"),
            (v(&full.replace("<VersionId>v</VersionId>", "")), "versionid missing"),
            (v(&full.replace("<Key>p/a</Key>", "<Key>p/a</Key><Key>p/b</Key>")), "repeated key"),
            (v(&full.replace("<Key>p/a</Key>", "<Key>q/a</Key>")), "outside prefix"),
            (page("").replace("<IsTruncated>false</IsTruncated>", ""), "istruncated missing"),
            (page("").replace("<IsTruncated>false</IsTruncated>", "<IsTruncated>TRUE</IsTruncated>"), "istruncated case"),
            (page("").replace("<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated><NextVersionIdMarker>v</NextVersionIdMarker>"), "no key marker"),
            (page("").replace("<IsTruncated>false</IsTruncated>", "<IsTruncated>true</IsTruncated><NextKeyMarker></NextKeyMarker><NextVersionIdMarker>v</NextVersionIdMarker>"), "empty key marker"),
            (page("").replace("<Prefix>p/</Prefix>", ""), "prefix missing"),
            (page("").replace("ListVersionsResult", "ListBucketResult"), "root"),
        ] {
            assert!(parse_versions(doc.as_bytes(), "p/", meta()).is_err(), "{why}");
        }
    }
}
