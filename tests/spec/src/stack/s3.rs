//! A minimal S3 client (path-style, SigV4, plain HTTP inside the `pb-local` network) for stack tests
//! that stage or inspect objects in this session's own buckets. Credentials come from the
//! environment set by `local/stack.sh env caphub-spec-tests`; nothing is logged.

use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

#[derive(Clone)]
pub struct S3 {
    host: String,
    port: u16,
    access_key: String,
    secret_key: String,
    region: String,
}

impl std::fmt::Debug for S3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "S3({}:{}, <credentials redacted>)", self.host, self.port)
    }
}

#[derive(Clone, Debug)]
pub struct S3Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl S3Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub(crate) fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    inner.update(msg);
    let mut outer = Sha256::new();
    outer.update(k.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// `YYYYMMDDTHHMMSSZ` for a Unix time (UTC).
pub fn amz_date(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs = unix_secs % 86_400;
    // Civil-from-days (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

fn uri_encode(s: &str, keep_slash: bool) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b'/' if keep_slash => "/".into(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl S3 {
    /// From `AWS_ENDPOINT_URL` (http://host:port), `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`.
    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("AWS_ENDPOINT_URL").ok()?;
        let hostport = endpoint.strip_prefix("http://")?.trim_end_matches('/');
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (hostport.to_string(), 80),
        };
        Some(S3 {
            host,
            port,
            access_key: std::env::var("AWS_ACCESS_KEY_ID").ok()?,
            secret_key: std::env::var("AWS_SECRET_ACCESS_KEY").ok()?,
            region: std::env::var("AWS_REGION").unwrap_or_else(|_| "eu-central-1".into()),
        })
    }

    /// One signed request. `query` is already canonical (`a=b&c=` sorted) or empty.
    pub fn request(
        &self,
        method: &str,
        bucket: &str,
        key: &str,
        query: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> S3Reply {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let date = amz_date(now);
        let day = &date[..8];
        let payload = hex::encode(Sha256::digest(body));
        let path = if key.is_empty() {
            format!("/{bucket}")
        } else {
            format!("/{bucket}/{}", uri_encode(key, true))
        };
        let host = format!("{}:{}", self.host, self.port);
        let mut headers: Vec<(String, String)> = vec![
            ("host".into(), host.clone()),
            ("x-amz-content-sha256".into(), payload.clone()),
            ("x-amz-date".into(), date.clone()),
        ];
        headers.extend(
            extra
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string())),
        );
        headers.sort();
        let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let signed: String = headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let creq = format!("{method}\n{path}\n{query}\n{canonical_headers}\n{signed}\n{payload}");
        let scope = format!("{day}/{}/s3/aws4_request", self.region);
        let sts = format!(
            "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
            hex::encode(Sha256::digest(creq.as_bytes()))
        );
        let k = hmac(
            format!("AWS4{}", self.secret_key).as_bytes(),
            day.as_bytes(),
        );
        let k = hmac(&k, self.region.as_bytes());
        let k = hmac(&k, b"s3");
        let k = hmac(&k, b"aws4_request");
        let sig = hex::encode(hmac(&k, sts.as_bytes()));
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
            self.access_key
        );
        let target = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        let mut req = format!("{method} {target} HTTP/1.1\r\nauthorization: {auth}\r\ncontent-length: {}\r\nconnection: close\r\n", body.len());
        for (k, v) in &headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let mut stream = TcpStream::connect((self.host.as_str(), self.port))
            .unwrap_or_else(|e| panic!("connect {host}: {e}"));
        stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
        stream.write_all(req.as_bytes()).expect("send");
        stream.write_all(body).expect("send body");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read");
        parse_http(&raw)
    }

    pub fn put(&self, bucket: &str, key: &str, body: &[u8], extra: &[(&str, &str)]) -> S3Reply {
        self.request("PUT", bucket, key, "", extra, body)
    }
    pub fn get(&self, bucket: &str, key: &str) -> S3Reply {
        self.request("GET", bucket, key, "", &[], b"")
    }
    pub fn head(&self, bucket: &str, key: &str) -> S3Reply {
        self.request("HEAD", bucket, key, "", &[], b"")
    }
    pub fn delete(&self, bucket: &str, key: &str) -> S3Reply {
        self.request("DELETE", bucket, key, "", &[], b"")
    }
    /// `ListObjectVersions` for an exact prefix.
    pub fn list_versions(&self, bucket: &str, prefix: &str) -> S3Reply {
        self.request(
            "GET",
            bucket,
            "",
            &format!("prefix={}&versions=", uri_encode(prefix, false)),
            &[],
            b"",
        )
    }
}

/// HTTP response parsing, shared with tests/e2e (`pb_test_client::http`).
pub(crate) fn parse_http(raw: &[u8]) -> S3Reply {
    let r = pb_test_client::http::parse_http(raw);
    S3Reply {
        status: r.status,
        headers: r.headers,
        body: r.body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc4231_case_2() {
        assert_eq!(
            hex::encode(hmac(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn dates_format_in_utc() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1_796_601_600), "20261207T000000Z");
        assert_eq!(amz_date(951_782_400 + 3_661), "20000229T010101Z");
    }

    #[test]
    fn chunked_bodies_decode() {
        let r = parse_http(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n");
        assert_eq!((r.status, r.body.as_slice()), (200, b"abcde".as_slice()));
    }

    #[test]
    fn credentials_never_print() {
        let s = S3 {
            host: "aws".into(),
            port: 4566,
            access_key: "AKIDEXAMPLE".into(),
            secret_key: "SECRET-VALUE".into(),
            region: "eu-central-1".into(),
        };
        let d = format!("{s:?}");
        assert!(!d.contains("SECRET-VALUE") && !d.contains("AKIDEXAMPLE"));
    }
}
