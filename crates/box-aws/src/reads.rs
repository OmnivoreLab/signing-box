//! box-awsrules' [`AwsReadPort`] over the production client: KMS (JSON 1.1), IAM (Query/XML) and
//! IAM Roles Anywhere (REST/JSON) reads.
//!
//! Fail closed: the settings check refuses on any read error, so every field it judges is required
//! (a missing `Grants` array is an error, never "no grants"), every listing follows its pages to
//! the end (at most [`MAX_PAGES`]), IAM policy documents are strictly percent-decoded, and trust
//! anchor bundles must be nothing but PEM `CERTIFICATE` blocks.
//!
//! KMS reads also carry a fresh client nonce in their User-Agent, so each one can
//! be told apart in CloudTrail; the port returns no receipt for them.

use crate::client::{call, Endpoint, ErrorFormat, ReplyMeta, Session};
use crate::http::{AwsHttp, CallError};
use crate::sigv4::{uri_encode, Request};
use crate::xml::{self, Element};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use box_awsrules::check::{
    AwsReadPort, KeyInfo, ProfileInfo, ReadError, RoleInfo, TrustAnchorInfo,
};
use serde_json::{json, Value};

/// Most pages any one listing may take before the read fails.
pub const MAX_PAGES: usize = 100;
const MAX_READ_RESPONSE: usize = 1024 * 1024;
const IAM_VERSION: &str = "2010-05-08";

/// The read clients. `iam` is IAM's global endpoint (scope `us-east-1`/`iam` in the commercial
/// partition); `ra` is `rolesanywhere.<region>.amazonaws.com` (scope `<region>`/`rolesanywhere`).
pub struct AwsReads<'a, H, S> {
    pub http: &'a H,
    pub session: &'a S,
    pub kms: &'a Endpoint,
    pub iam: &'a Endpoint,
    pub ra: &'a Endpoint,
}

fn read_err(what: impl Into<String>, request_id: Option<String>) -> ReadError {
    ReadError {
        what: what.into(),
        request_id,
    }
}

fn from_call(what: &str, e: CallError) -> ReadError {
    let rid = e.request_id().map(str::to_string);
    read_err(format!("{what}: {e}"), rid)
}

fn bad(what: &str, meta: &ReplyMeta, why: &str) -> ReadError {
    read_err(format!("{what}: {why}"), Some(meta.request_id.clone()))
}

fn client_nonce() -> Result<String, ReadError> {
    let mut n = [0u8; 16];
    aws_lc_rs::rand::fill(&mut n).map_err(|_| read_err("rng", None))?;
    Ok(hex::encode(n))
}

/// Strict RFC 3986 percent-decoding (IAM returns policy documents URL-encoded); the result must
/// be UTF-8. `+` stays `+`.
pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3)?;
            if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// A PEM bundle that holds only `CERTIFICATE` blocks → their DER bytes, in order.
pub fn pem_certificates(pem: &str) -> Option<Vec<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = pem.trim();
    while !rest.is_empty() {
        let body = rest.strip_prefix(BEGIN)?;
        let end = body.find(END)?;
        let b64: String = body[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = B64.decode(b64).ok()?;
        if der.is_empty() {
            return None;
        }
        out.push(der);
        rest = body[end + END.len()..].trim_start();
    }
    (!out.is_empty()).then_some(out)
}

fn str_field(v: &Value, k: &str) -> Option<String> {
    v.get(k)?.as_str().map(str::to_string)
}

fn bool_field(v: &Value, k: &str) -> Option<bool> {
    v.get(k)?.as_bool()
}

/// A JSON array of strings (absent → empty only where AWS omits empty lists: `allow_absent`).
fn str_array(v: &Value, k: &str, allow_absent: bool) -> Option<Vec<String>> {
    match v.get(k) {
        None | Some(Value::Null) if allow_absent => Some(vec![]),
        Some(Value::Array(a)) => a.iter().map(|x| x.as_str().map(str::to_string)).collect(),
        _ => None,
    }
}

fn profile_info(p: &Value) -> Option<ProfileInfo> {
    Some(ProfileInfo {
        arn: str_field(p, "profileArn")?,
        enabled: bool_field(p, "enabled")?,
        role_arns: str_array(p, "roleArns", false)?,
        managed_policy_arns: str_array(p, "managedPolicyArns", true)?,
        session_policy: match p.get("sessionPolicy") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => return None,
        },
        duration_seconds: u32::try_from(p.get("durationSeconds")?.as_u64()?).ok()?,
    })
}

impl<H: AwsHttp, S: Session> AwsReads<'_, H, S> {
    async fn kms(&self, op: &str, body: Value) -> Result<(Value, ReplyMeta), ReadError> {
        let req = Request {
            method: "POST",
            host: String::new(),
            path: "/".into(),
            query: vec![],
            headers: vec![
                ("content-type".into(), "application/x-amz-json-1.1".into()),
                ("x-amz-target".into(), format!("TrentService.{op}")),
            ],
            body: body.to_string().into_bytes(),
            max_response_bytes: MAX_READ_RESPONSE,
            user_agent: Some(format!(
                "{} nonce/{}",
                crate::kms::USER_AGENT,
                client_nonce()?
            )),
        };
        let what = format!("KMS {op}");
        let (resp, meta) = call(self.http, self.session, self.kms, ErrorFormat::Json, req)
            .await
            .map_err(|e| from_call(&what, e))?;
        let v: Value = serde_json::from_slice(&resp.body)
            .map_err(|_| bad(&what, &meta, "reply is not JSON"))?;
        if !v.is_object() {
            return Err(bad(&what, &meta, "reply is not an object"));
        }
        Ok((v, meta))
    }

    /// A paged KMS listing: `items` from each page, following `NextMarker` while `Truncated`.
    async fn kms_pages(
        &self,
        op: &str,
        key_arn: &str,
        items: &str,
        limit: u32,
    ) -> Result<Vec<(Value, ReplyMeta)>, ReadError> {
        let mut marker: Option<String> = None;
        let mut out = Vec::new();
        for _ in 0..MAX_PAGES {
            let mut body = json!({"KeyId": key_arn, "Limit": limit});
            if let Some(m) = &marker {
                body["Marker"] = json!(m);
            }
            let (v, meta) = self.kms(op, body).await?;
            let what = format!("KMS {op}");
            let list = v
                .get(items)
                .and_then(Value::as_array)
                .ok_or_else(|| bad(&what, &meta, &format!("{items} missing")))?;
            for it in list {
                out.push((it.clone(), meta.clone()));
            }
            let next = match v.get("NextMarker") {
                None | Some(Value::Null) => None,
                Some(Value::String(m)) if !m.is_empty() => Some(m.clone()),
                Some(_) => return Err(bad(&what, &meta, "bad NextMarker")),
            };
            // `Truncated`, when present, must be a boolean. It may be absent only on a page with
            // no `NextMarker`: AWS's own `list-grants` example omits it, and aws-gate (LocalStack)
            // omits it on ListGrants. A forged "absent" needs a forged AWS reply over the enclave's
            // TLS.
            let truncated = match v.get("Truncated") {
                None => None,
                Some(Value::Bool(b)) => Some(*b),
                Some(_) => return Err(bad(&what, &meta, "Truncated is not a boolean")),
            };
            match (truncated, next) {
                (Some(false) | None, None) => return Ok(out),
                (None, Some(_)) => return Err(bad(&what, &meta, "NextMarker without Truncated")),
                (Some(true), Some(m)) => marker = Some(m),
                (Some(true), None) => {
                    return Err(bad(&what, &meta, "Truncated without NextMarker"))
                }
                _ => return Err(bad(&what, &meta, "NextMarker on a last page")),
            }
        }
        Err(read_err(
            format!("KMS {op}: more than {MAX_PAGES} pages"),
            None,
        ))
    }

    async fn iam(
        &self,
        action: &str,
        params: &[(&str, &str)],
    ) -> Result<(Element, ReplyMeta), ReadError> {
        let mut body = format!("Action={action}&Version={IAM_VERSION}");
        for (k, v) in params {
            body.push_str(&format!("&{k}={}", uri_encode(v)));
        }
        let req = Request {
            method: "POST",
            host: String::new(),
            path: "/".into(),
            query: vec![],
            headers: vec![(
                "content-type".into(),
                "application/x-www-form-urlencoded; charset=utf-8".into(),
            )],
            body: body.into_bytes(),
            max_response_bytes: MAX_READ_RESPONSE,
            user_agent: None,
        };
        let what = format!("IAM {action}");
        let (resp, meta) = call(self.http, self.session, self.iam, ErrorFormat::Xml, req)
            .await
            .map_err(|e| from_call(&what, e))?;
        let root = xml::parse(&resp.body).map_err(|e| bad(&what, &meta, &e.to_string()))?;
        if root.name != format!("{action}Response") {
            return Err(bad(&what, &meta, "unexpected reply element"));
        }
        let result = root
            .child(&format!("{action}Result"))
            .map_err(|e| bad(&what, &meta, &e.to_string()))?
            .cloned()
            .ok_or_else(|| bad(&what, &meta, "result missing"))?;
        Ok((result, meta))
    }

    /// A paged IAM listing: the `member` elements of `list` on each page.
    async fn iam_pages(
        &self,
        action: &str,
        role: &str,
        list: &str,
    ) -> Result<Vec<(Element, ReplyMeta)>, ReadError> {
        let mut marker: Option<String> = None;
        let mut out = Vec::new();
        let what = format!("IAM {action}");
        for _ in 0..MAX_PAGES {
            let mut params = vec![("RoleName", role), ("MaxItems", "1000")];
            if let Some(m) = &marker {
                params.push(("Marker", m));
            }
            let (r, meta) = self.iam(action, &params).await?;
            let e = |x: xml::XmlError| bad(&what, &meta, &x.to_string());
            let members = r
                .child(list)
                .map_err(e)?
                .ok_or_else(|| bad(&what, &meta, &format!("{list} missing")))?;
            for m in members.elements() {
                if m.name != "member" {
                    return Err(bad(&what, &meta, "unexpected list element"));
                }
                out.push((m.clone(), meta.clone()));
            }
            match r.child_text("IsTruncated").map_err(e)?.as_deref() {
                Some("false") => return Ok(out),
                Some("true") => {
                    marker = Some(
                        r.child_text("Marker")
                            .map_err(e)?
                            .filter(|m| !m.is_empty())
                            .ok_or_else(|| bad(&what, &meta, "IsTruncated without Marker"))?,
                    );
                }
                _ => return Err(bad(&what, &meta, "IsTruncated missing")),
            }
        }
        Err(read_err(
            format!("{what}: more than {MAX_PAGES} pages"),
            None,
        ))
    }

    async fn ra(
        &self,
        path: &str,
        query: Vec<(String, String)>,
    ) -> Result<(Value, ReplyMeta), ReadError> {
        let req = Request {
            method: "GET",
            host: String::new(),
            path: path.into(),
            query,
            headers: vec![],
            body: vec![],
            max_response_bytes: MAX_READ_RESPONSE,
            user_agent: None,
        };
        let what = format!("Roles Anywhere GET {path}");
        let (resp, meta) = call(self.http, self.session, self.ra, ErrorFormat::Json, req)
            .await
            .map_err(|e| from_call(&what, e))?;
        let v: Value = serde_json::from_slice(&resp.body)
            .map_err(|_| bad(&what, &meta, "reply is not JSON"))?;
        Ok((v, meta))
    }

    /// A paged Roles Anywhere listing (`nextToken`).
    async fn ra_pages(
        &self,
        path: &str,
        items: &str,
    ) -> Result<Vec<(Value, ReplyMeta)>, ReadError> {
        let mut token: Option<String> = None;
        let mut out = Vec::new();
        let what = format!("Roles Anywhere GET {path}");
        for _ in 0..MAX_PAGES {
            let mut q = vec![("pageSize".to_string(), "50".to_string())];
            if let Some(t) = &token {
                q.push(("nextToken".into(), t.clone()));
            }
            let (v, meta) = self.ra(path, q).await?;
            let list = v
                .get(items)
                .and_then(Value::as_array)
                .ok_or_else(|| bad(&what, &meta, &format!("{items} missing")))?;
            for it in list {
                out.push((it.clone(), meta.clone()));
            }
            match v.get("nextToken") {
                None | Some(Value::Null) => return Ok(out),
                Some(Value::String(t)) if !t.is_empty() => token = Some(t.clone()),
                _ => return Err(bad(&what, &meta, "bad nextToken")),
            }
        }
        Err(read_err(
            format!("{what}: more than {MAX_PAGES} pages"),
            None,
        ))
    }
}

fn iam_document(
    what: &str,
    meta: &ReplyMeta,
    encoded: Option<String>,
) -> Result<String, ReadError> {
    let enc = encoded.ok_or_else(|| bad(what, meta, "policy document missing"))?;
    percent_decode(&enc).ok_or_else(|| bad(what, meta, "policy document not percent-encoded UTF-8"))
}

impl<H: AwsHttp, S: Session> AwsReadPort for AwsReads<'_, H, S> {
    async fn kms_describe_key(&self, key_arn: &str) -> Result<KeyInfo, ReadError> {
        let (v, meta) = self.kms("DescribeKey", json!({"KeyId": key_arn})).await?;
        let m = v
            .get("KeyMetadata")
            .ok_or_else(|| bad("KMS DescribeKey", &meta, "KeyMetadata missing"))?;
        let req = |k: &str| {
            str_field(m, k).ok_or_else(|| bad("KMS DescribeKey", &meta, &format!("{k} missing")))
        };
        Ok(KeyInfo {
            arn: req("Arn")?,
            enabled: bool_field(m, "Enabled")
                .ok_or_else(|| bad("KMS DescribeKey", &meta, "Enabled missing"))?,
            key_state: req("KeyState")?,
            key_manager: req("KeyManager")?,
            origin: req("Origin")?,
            key_spec: req("KeySpec")?,
            key_usage: req("KeyUsage")?,
            multi_region: bool_field(m, "MultiRegion")
                .ok_or_else(|| bad("KMS DescribeKey", &meta, "MultiRegion missing"))?,
            custom_key_store_id: match m.get("CustomKeyStoreId") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => return Err(bad("KMS DescribeKey", &meta, "bad CustomKeyStoreId")),
            },
        })
    }

    async fn kms_get_key_policy(&self, key_arn: &str) -> Result<String, ReadError> {
        let (v, meta) = self
            .kms(
                "GetKeyPolicy",
                json!({"KeyId": key_arn, "PolicyName": "default"}),
            )
            .await?;
        str_field(&v, "Policy").ok_or_else(|| bad("KMS GetKeyPolicy", &meta, "Policy missing"))
    }

    async fn kms_list_grants(&self, key_arn: &str) -> Result<Vec<String>, ReadError> {
        self.kms_pages("ListGrants", key_arn, "Grants", 100)
            .await?
            .into_iter()
            .map(|(g, meta)| {
                str_field(&g, "GrantId")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| bad("KMS ListGrants", &meta, "GrantId missing"))
            })
            .collect()
    }

    async fn kms_list_resource_tags(
        &self,
        key_arn: &str,
    ) -> Result<Vec<(String, String)>, ReadError> {
        self.kms_pages("ListResourceTags", key_arn, "Tags", 50)
            .await?
            .into_iter()
            .map(
                |(t, meta)| match (str_field(&t, "TagKey"), str_field(&t, "TagValue")) {
                    (Some(k), Some(v)) => Ok((k, v)),
                    _ => Err(bad(
                        "KMS ListResourceTags",
                        &meta,
                        "TagKey/TagValue missing",
                    )),
                },
            )
            .collect()
    }

    async fn iam_get_role(&self, role_name: &str) -> Result<RoleInfo, ReadError> {
        let (r, meta) = self.iam("GetRole", &[("RoleName", role_name)]).await?;
        let e = |x: xml::XmlError| bad("IAM GetRole", &meta, &x.to_string());
        let role = r
            .child("Role")
            .map_err(e)?
            .ok_or_else(|| bad("IAM GetRole", &meta, "Role missing"))?;
        if role.child_text("RoleName").map_err(e)?.as_deref() != Some(role_name) {
            return Err(bad("IAM GetRole", &meta, "reply is for another role"));
        }
        let trust_policy = iam_document(
            "IAM GetRole",
            &meta,
            role.child_text("AssumeRolePolicyDocument").map_err(e)?,
        )?;
        // Kept as AWS says it: absent stays None (the check refuses that for the box role); a value that is no
        // number fails the read.
        let max_session_duration = match role.child_text("MaxSessionDuration").map_err(e)? {
            None => None,
            Some(s) => Some(
                s.parse::<u32>()
                    .map_err(|_| bad("IAM GetRole", &meta, "MaxSessionDuration is not a number"))?,
            ),
        };
        Ok(RoleInfo {
            trust_policy,
            max_session_duration,
        })
    }

    async fn iam_list_role_policies(&self, role_name: &str) -> Result<Vec<String>, ReadError> {
        self.iam_pages("ListRolePolicies", role_name, "PolicyNames")
            .await?
            .into_iter()
            .map(|(m, meta)| {
                m.text()
                    .ok()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| bad("IAM ListRolePolicies", &meta, "bad policy name"))
            })
            .collect()
    }

    async fn iam_get_role_policy(
        &self,
        role_name: &str,
        policy_name: &str,
    ) -> Result<String, ReadError> {
        let (r, meta) = self
            .iam(
                "GetRolePolicy",
                &[("RoleName", role_name), ("PolicyName", policy_name)],
            )
            .await?;
        let e = |x: xml::XmlError| bad("IAM GetRolePolicy", &meta, &x.to_string());
        if r.child_text("RoleName").map_err(e)?.as_deref() != Some(role_name)
            || r.child_text("PolicyName").map_err(e)?.as_deref() != Some(policy_name)
        {
            return Err(bad(
                "IAM GetRolePolicy",
                &meta,
                "reply is for another policy",
            ));
        }
        iam_document(
            "IAM GetRolePolicy",
            &meta,
            r.child_text("PolicyDocument").map_err(e)?,
        )
    }

    async fn iam_list_attached_role_policies(
        &self,
        role_name: &str,
    ) -> Result<Vec<String>, ReadError> {
        self.iam_pages("ListAttachedRolePolicies", role_name, "AttachedPolicies")
            .await?
            .into_iter()
            .map(|(m, meta)| {
                m.child_text("PolicyArn")
                    .ok()
                    .flatten()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| bad("IAM ListAttachedRolePolicies", &meta, "PolicyArn missing"))
            })
            .collect()
    }

    async fn ra_list_trust_anchors(&self) -> Result<Vec<TrustAnchorInfo>, ReadError> {
        let what = "Roles Anywhere ListTrustAnchors";
        self.ra_pages("/trustanchors", "trustAnchors")
            .await?
            .into_iter()
            .map(|(a, meta)| {
                let source = a
                    .get("source")
                    .ok_or_else(|| bad(what, &meta, "source missing"))?;
                let source_type = str_field(source, "sourceType")
                    .ok_or_else(|| bad(what, &meta, "sourceType missing"))?;
                // Only CERTIFICATE_BUNDLE anchors carry a bundle; others are refused by the check
                // on their source type, so their (absent) bundle is empty here.
                let bundle_der = if source_type == "CERTIFICATE_BUNDLE" {
                    let pem = source
                        .get("sourceData")
                        .and_then(|d| str_field(d, "x509CertificateData"))
                        .ok_or_else(|| bad(what, &meta, "x509CertificateData missing"))?;
                    pem_certificates(&pem)
                        .ok_or_else(|| bad(what, &meta, "bundle is not PEM certificates only"))?
                } else {
                    vec![]
                };
                Ok(TrustAnchorInfo {
                    arn: str_field(&a, "trustAnchorArn")
                        .ok_or_else(|| bad(what, &meta, "trustAnchorArn missing"))?,
                    enabled: bool_field(&a, "enabled")
                        .ok_or_else(|| bad(what, &meta, "enabled missing"))?,
                    source_type,
                    bundle_der,
                })
            })
            .collect()
    }

    async fn ra_get_profile(&self, profile_arn: &str) -> Result<ProfileInfo, ReadError> {
        let id = profile_arn
            .rsplit_once(":profile/")
            .map(|(_, id)| id)
            .filter(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            .ok_or_else(|| read_err(format!("not a profile ARN: {profile_arn}"), None))?;
        let (v, meta) = self.ra(&format!("/profile/{id}"), vec![]).await?;
        let p = v
            .get("profile")
            .and_then(profile_info)
            .ok_or_else(|| bad("Roles Anywhere GetProfile", &meta, "profile incomplete"))?;
        if p.arn != profile_arn {
            return Err(bad(
                "Roles Anywhere GetProfile",
                &meta,
                "reply is for another profile",
            ));
        }
        Ok(p)
    }

    async fn ra_list_profiles(&self) -> Result<Vec<ProfileInfo>, ReadError> {
        self.ra_pages("/profiles", "profiles")
            .await?
            .into_iter()
            .map(|(p, meta)| {
                profile_info(&p)
                    .ok_or_else(|| bad("Roles Anywhere ListProfiles", &meta, "profile incomplete"))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{AwsResponse, TransportError};
    use crate::sigv4::{Credentials, Scope, SignedRequest};
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    /// Answers queued replies in order and records requests.
    struct Fake {
        replies: Mutex<Vec<AwsResponse>>,
        seen: Mutex<Vec<SignedRequest>>,
    }

    impl Fake {
        fn new(bodies: &[&str]) -> Self {
            Fake {
                replies: Mutex::new(
                    bodies
                        .iter()
                        .rev()
                        .map(|b| AwsResponse {
                            status: 200,
                            headers: vec![("x-amzn-requestid".into(), "rid".into())],
                            body: b.as_bytes().to_vec(),
                        })
                        .collect(),
                ),
                seen: Mutex::new(vec![]),
            }
        }
    }

    impl AwsHttp for Fake {
        async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
            self.seen.lock().unwrap().push(req);
            self.replies
                .lock()
                .unwrap()
                .pop()
                .ok_or(TransportError::NotSent("no more replies".into()))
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

    fn ep(service: &str) -> Endpoint {
        Endpoint {
            host: format!("{service}.example"),
            scope: Scope {
                region: "eu-central-1".into(),
                service: service.into(),
            },
        }
    }

    fn with<T>(
        bodies: &[&str],
        f: impl FnOnce(&AwsReads<'_, Fake, Sess>) -> T,
    ) -> (T, Vec<SignedRequest>) {
        let h = Fake::new(bodies);
        let (k, i, r) = (ep("kms"), ep("iam"), ep("rolesanywhere"));
        let reads = AwsReads {
            http: &h,
            session: &Sess,
            kms: &k,
            iam: &i,
            ra: &r,
        };
        let out = f(&reads);
        let seen = h.seen.lock().unwrap().clone();
        (out, seen)
    }

    const KEY: &str = "arn:aws:kms:eu-central-1:111122223333:key/k1";

    #[test]
    fn describe_key_strict() {
        let full = r#"{"KeyMetadata":{"Arn":"A","Enabled":true,"KeyState":"Enabled","KeyManager":"CUSTOMER","Origin":"AWS_KMS","KeySpec":"SYMMETRIC_DEFAULT","KeyUsage":"ENCRYPT_DECRYPT","MultiRegion":false}}"#;
        let (k, seen) = with(&[full], |r| run(r.kms_describe_key(KEY)));
        let k = k.unwrap();
        assert_eq!(
            (k.arn.as_str(), k.enabled, k.custom_key_store_id),
            ("A", true, None)
        );
        let ua = seen[0]
            .headers
            .iter()
            .find(|(n, _)| n == "user-agent")
            .unwrap()
            .1
            .clone();
        assert!(
            ua.starts_with("caphub-box-aws/0.1 nonce/") && ua.len() == 25 + 32,
            "{ua}"
        );
        for drop in ["Enabled", "KeyState", "MultiRegion", "Origin"] {
            let v: Value = serde_json::from_str(full).unwrap();
            let mut m = v["KeyMetadata"].as_object().unwrap().clone();
            m.remove(drop);
            let body = json!({"KeyMetadata": m}).to_string();
            let (r, _) = with(&[&body], |r| run(r.kms_describe_key(KEY)));
            assert!(r.is_err(), "missing {drop} must fail");
        }
    }

    #[test]
    fn grants_paged_and_fail_closed() {
        let (g, seen) = with(
            &[
                r#"{"Grants":[{"GrantId":"g1"}],"Truncated":true,"NextMarker":"m1"}"#,
                r#"{"Grants":[{"GrantId":"g2"}],"Truncated":false}"#,
            ],
            |r| run(r.kms_list_grants(KEY)),
        );
        assert_eq!(g.unwrap(), ["g1", "g2"]);
        let second: Value = serde_json::from_slice(&seen[1].body).unwrap();
        assert_eq!(second["Marker"], "m1");
        for bad in [
            r#"{}"#,
            r#"{"Grants":null}"#,
            r#"{"Grants":[{"GrantId":""}],"Truncated":false}"#,
            r#"{"Grants":[],"Truncated":true}"#,
            r#"{"Grants":[],"Truncated":false,"NextMarker":"x"}"#,
        ] {
            let (r, _) = with(&[bad], |r| run(r.kms_list_grants(KEY)));
            assert!(r.is_err(), "{bad}");
        }
        // A listing that never ends fails instead of spinning.
        let page = r#"{"Grants":[],"Truncated":true,"NextMarker":"again"}"#;
        let pages = vec![page; MAX_PAGES + 1];
        let (r, seen) = with(&pages, |r| run(r.kms_list_grants(KEY)));
        assert!(r.is_err());
        assert_eq!(seen.len(), MAX_PAGES);
    }

    #[test]
    fn iam_reads() {
        let get_role = r#"<GetRoleResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetRoleResult><Role><RoleName>pb-box</RoleName><AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%7D</AssumeRolePolicyDocument><MaxSessionDuration>3600</MaxSessionDuration></Role></GetRoleResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetRoleResponse>"#;
        let (t, seen) = with(&[get_role], |r| run(r.iam_get_role("pb-box")));
        assert_eq!(
            t.unwrap(),
            RoleInfo {
                trust_policy: r#"{"Version":"2012-10-17"}"#.into(),
                max_session_duration: Some(3600),
            }
        );
        assert_eq!(
            String::from_utf8(seen[0].body.clone()).unwrap(),
            "Action=GetRole&Version=2010-05-08&RoleName=pb-box"
        );
        let (t, _) = with(&[&get_role.replace("pb-box", "other")], |r| {
            run(r.iam_get_role("pb-box"))
        });
        assert!(t.is_err(), "reply for another role");
        // MaxSessionDuration as AWS says it: 43200 kept, absent = None (the check refuses both), junk = a failed
        // read.
        let twelve_h = get_role.replace(">3600<", ">43200<");
        let (t, _) = with(&[&twelve_h], |r| run(r.iam_get_role("pb-box")));
        assert_eq!(t.unwrap().max_session_duration, Some(43200));
        let absent = get_role.replace("<MaxSessionDuration>3600</MaxSessionDuration>", "");
        let (t, _) = with(&[&absent], |r| run(r.iam_get_role("pb-box")));
        assert_eq!(t.unwrap().max_session_duration, None);
        let junk = get_role.replace(">3600<", ">an hour<");
        let (t, _) = with(&[&junk], |r| run(r.iam_get_role("pb-box")));
        assert!(t.is_err(), "MaxSessionDuration not a number");

        let p1 = r#"<ListAttachedRolePoliciesResponse><ListAttachedRolePoliciesResult><AttachedPolicies><member><PolicyName>a</PolicyName><PolicyArn>arn:a</PolicyArn></member></AttachedPolicies><IsTruncated>true</IsTruncated><Marker>m</Marker></ListAttachedRolePoliciesResult></ListAttachedRolePoliciesResponse>"#;
        let p2 = r#"<ListAttachedRolePoliciesResponse><ListAttachedRolePoliciesResult><AttachedPolicies/><IsTruncated>false</IsTruncated></ListAttachedRolePoliciesResult></ListAttachedRolePoliciesResponse>"#;
        let (a, seen) = with(&[p1, p2], |r| {
            run(r.iam_list_attached_role_policies("pb-box"))
        });
        assert_eq!(a.unwrap(), ["arn:a"]);
        assert!(String::from_utf8(seen[1].body.clone())
            .unwrap()
            .ends_with("&Marker=m"));
        let no_trunc = p2.replace("<IsTruncated>false</IsTruncated>", "");
        let (a, _) = with(&[&no_trunc], |r| {
            run(r.iam_list_attached_role_policies("pb-box"))
        });
        assert!(a.is_err(), "IsTruncated required");
        let no_list = p2.replace("<AttachedPolicies/>", "");
        let (a, _) = with(&[&no_list], |r| {
            run(r.iam_list_attached_role_policies("pb-box"))
        });
        assert!(a.is_err(), "list element required");
    }

    #[test]
    fn decoding_helpers() {
        assert_eq!(percent_decode("a%20b+c%7B").as_deref(), Some("a b+c{"));
        for bad in ["%", "%2", "%zz", "%FF"] {
            assert_eq!(percent_decode(bad), None, "{bad}");
        }
        let pem = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBAU=\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_certificates(pem), Some(vec![vec![1, 2, 3], vec![4, 5]]));
        for bad in [
            "",
            "junk",
            "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----",
            "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\ntrailing",
            "-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----",
            "-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----",
        ] {
            assert_eq!(pem_certificates(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn roles_anywhere_reads() {
        let prof = r#"{"profileArn":"arn:aws:rolesanywhere:eu-central-1:111122223333:profile/p-1","enabled":true,"roleArns":["arn:role"],"durationSeconds":3600}"#;
        let (p, seen) = with(&[&format!(r#"{{"profile":{prof}}}"#)], |r| {
            run(r.ra_get_profile("arn:aws:rolesanywhere:eu-central-1:111122223333:profile/p-1"))
        });
        let p = p.unwrap();
        assert_eq!(
            (
                p.duration_seconds,
                p.managed_policy_arns.len(),
                p.session_policy
            ),
            (3600, 0, None)
        );
        assert_eq!(seen[0].path_and_query, "/profile/p-1");
        let (p, _) = with(&[&format!(r#"{{"profile":{prof}}}"#)], |r| {
            run(r.ra_get_profile("arn:aws:rolesanywhere:eu-central-1:111122223333:profile/p-2"))
        });
        assert!(p.is_err(), "reply for another profile");

        let a1 = r#"{"trustAnchors":[{"trustAnchorArn":"ta1","enabled":true,"source":{"sourceType":"CERTIFICATE_BUNDLE","sourceData":{"x509CertificateData":"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----"}}}],"nextToken":"t1"}"#;
        let a2 = r#"{"trustAnchors":[{"trustAnchorArn":"ta2","enabled":false,"source":{"sourceType":"AWS_ACM_PCA","sourceData":{"acmPcaArn":"x"}}}]}"#;
        let (a, seen) = with(&[a1, a2], |r| run(r.ra_list_trust_anchors()));
        let a = a.unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].bundle_der, vec![vec![1, 2, 3]]);
        assert_eq!(
            (a[1].source_type.as_str(), a[1].bundle_der.len()),
            ("AWS_ACM_PCA", 0)
        );
        assert_eq!(
            seen[1].path_and_query,
            "/trustanchors?nextToken=t1&pageSize=50"
        );
        let broken = a1.replace("AQID", "!!");
        let (a, _) = with(&[&broken], |r| run(r.ra_list_trust_anchors()));
        assert!(a.is_err(), "bad bundle fails the read");
        let (a, _) = with(&[r#"{"nextToken":null}"#], |r| run(r.ra_list_profiles()));
        assert!(a.is_err(), "profiles array required");
    }
}

#[cfg(test)]
mod audit {
    use super::*;
    use crate::audit_fake::*;

    const KEY: &str = "arn:aws:kms:eu-central-1:111122223333:key/k1";
    const PROF: &str = "arn:aws:rolesanywhere:eu-central-1:111122223333:profile/p-1";

    fn with<T>(
        bodies: &[&str],
        f: impl FnOnce(&AwsReads<'_, Q, Sess>) -> T,
    ) -> (T, Vec<crate::sigv4::SignedRequest>) {
        let q = Q::bodies(bodies);
        let (k, i, r) = (ep("kms"), ep("iam"), ep("rolesanywhere"));
        let s = Sess(true);
        let reads = AwsReads {
            http: &q,
            session: &s,
            kms: &k,
            iam: &i,
            ra: &r,
        };
        let out = f(&reads);
        (out, q.seen())
    }

    #[test]
    fn gap_kms_reads_fail_closed() {
        for b in ["[]", "\"x\"", "not json"] {
            assert!(
                with(&[b], |r| run(r.kms_describe_key(KEY))).0.is_err(),
                "{b}"
            );
        }
        assert!(with(&[r#"{}"#], |r| run(r.kms_describe_key(KEY)))
            .0
            .is_err());
        let full = r#"{"KeyMetadata":{"Arn":"A","Enabled":true,"KeyState":"Enabled","KeyManager":"CUSTOMER","Origin":"AWS_KMS","KeySpec":"S","KeyUsage":"U","MultiRegion":false,"CustomKeyStoreId":5}}"#;
        assert!(
            with(&[full], |r| run(r.kms_describe_key(KEY))).0.is_err(),
            "CustomKeyStoreId type"
        );
        let typed = full
            .replace(r#","CustomKeyStoreId":5"#, "")
            .replace(r#""Enabled":true"#, r#""Enabled":"true""#);
        assert!(
            with(&[&typed], |r| run(r.kms_describe_key(KEY))).0.is_err(),
            "Enabled as string"
        );
        for b in [r#"{}"#, r#"{"Policy":null}"#, r#"{"Policy":1}"#] {
            assert!(
                with(&[b], |r| run(r.kms_get_key_policy(KEY))).0.is_err(),
                "{b}"
            );
        }
        for b in [
            r#"{"Tags":[{"TagKey":"a"}],"Truncated":false}"#,
            r#"{"Tags":[{"TagValue":"a"}],"Truncated":false}"#,
            r#"{"Tags":[{"TagKey":"a","TagValue":1}],"Truncated":false}"#,
            r#"{"Tags":{},"Truncated":false}"#,
            r#"{"Grants":[],"Truncated":true,"NextMarker":""}"#,
            r#"{"Grants":[],"Truncated":true,"NextMarker":1}"#,
        ] {
            let r = if b.contains("Tags") {
                with(&[b], |r| run(r.kms_list_resource_tags(KEY)))
                    .0
                    .map(|_| ())
            } else {
                with(&[b], |r| run(r.kms_list_grants(KEY))).0.map(|_| ())
            };
            assert!(r.is_err(), "{b}");
        }
        let (t, seen) = with(
            &[r#"{"Tags":[{"TagKey":"a","TagValue":""}],"Truncated":false}"#],
            |r| run(r.kms_list_resource_tags(KEY)),
        );
        assert_eq!(t.unwrap(), [("a".to_string(), String::new())]);
        assert!(
            hdr(&seen[0], "user-agent").unwrap().contains(" nonce/"),
            "KMS reads carry a nonce"
        );
    }

    #[test]
    fn gap_kms_read_nonces_fresh() {
        let p = r#"{"Grants":[],"Truncated":true,"NextMarker":"m"}"#;
        let (_, seen) = with(&[p, r#"{"Grants":[],"Truncated":false}"#], |r| {
            run(r.kms_list_grants(KEY))
        });
        let ua: Vec<_> = seen
            .iter()
            .map(|s| hdr(s, "user-agent").unwrap().to_string())
            .collect();
        assert_eq!(ua.len(), 2);
        assert_ne!(ua[0], ua[1], "each page gets its own nonce");
    }

    fn iam(action: &str, result: &str) -> String {
        format!("<{action}Response><{action}Result>{result}</{action}Result></{action}Response>")
    }

    #[test]
    fn gap_iam_reads_fail_closed() {
        let ok = iam("GetRolePolicy", "<RoleName>pb-box</RoleName><PolicyName>p</PolicyName><PolicyDocument>%7B%7D</PolicyDocument>");
        assert_eq!(
            with(&[&ok], |r| run(r.iam_get_role_policy("pb-box", "p")))
                .0
                .unwrap(),
            "{}"
        );
        for (b, why) in [
            (
                ok.replace("<PolicyName>p</PolicyName>", "<PolicyName>q</PolicyName>"),
                "other policy",
            ),
            (
                ok.replace("<RoleName>pb-box</RoleName>", ""),
                "role missing",
            ),
            (
                ok.replace("<PolicyDocument>%7B%7D</PolicyDocument>", ""),
                "doc missing",
            ),
            (ok.replace("%7B%7D", "%7"), "bad encoding"),
            (ok.replace("%7B%7D", "%FF"), "not utf8"),
            (
                ok.replace("GetRolePolicyResponse", "GetRoleResponse"),
                "root",
            ),
            (
                ok.replace("GetRolePolicyResult", "OtherResult"),
                "result missing",
            ),
            (
                ok.replace(
                    "<RoleName>pb-box</RoleName>",
                    "<RoleName>pb-box</RoleName><RoleName>pb-box</RoleName>",
                ),
                "repeated",
            ),
        ] {
            assert!(
                with(&[&b], |r| run(r.iam_get_role_policy("pb-box", "p")))
                    .0
                    .is_err(),
                "{why}"
            );
        }
        let lp = |members: &str| {
            iam(
                "ListRolePolicies",
                &format!("<PolicyNames>{members}</PolicyNames><IsTruncated>false</IsTruncated>"),
            )
        };
        assert_eq!(
            with(&[&lp("<member>a</member><member>b</member>")], |r| run(
                r.iam_list_role_policies("pb-box")
            ))
            .0
            .unwrap(),
            ["a", "b"]
        );
        for (m, why) in [
            ("<member></member>", "empty"),
            ("<item>a</item>", "not member"),
            ("<member><x/></member>", "nested"),
        ] {
            assert!(
                with(&[&lp(m)], |r| run(r.iam_list_role_policies("pb-box")))
                    .0
                    .is_err(),
                "{why}"
            );
        }
        let trunc = iam(
            "ListRolePolicies",
            "<PolicyNames/><IsTruncated>true</IsTruncated>",
        );
        assert!(
            with(&[&trunc], |r| run(r.iam_list_role_policies("pb-box")))
                .0
                .is_err(),
            "truncated without marker"
        );
        let bad_flag = iam(
            "ListRolePolicies",
            "<PolicyNames/><IsTruncated>yes</IsTruncated>",
        );
        assert!(
            with(&[&bad_flag], |r| run(r.iam_list_role_policies("pb-box")))
                .0
                .is_err()
        );
        let attached_no_arn = iam("ListAttachedRolePolicies", "<AttachedPolicies><member><PolicyName>a</PolicyName></member></AttachedPolicies><IsTruncated>false</IsTruncated>");
        assert!(with(&[&attached_no_arn], |r| run(
            r.iam_list_attached_role_policies("pb-box")
        ))
        .0
        .is_err());
    }

    #[test]
    fn gap_iam_and_ra_paging_capped() {
        let p = iam(
            "ListRolePolicies",
            "<PolicyNames/><IsTruncated>true</IsTruncated><Marker>m</Marker>",
        );
        let pages = vec![p.as_str(); MAX_PAGES + 1];
        let (r, seen) = with(&pages, |r| run(r.iam_list_role_policies("pb-box")));
        assert!(r.is_err());
        assert_eq!(seen.len(), MAX_PAGES);
        let p = r#"{"profiles":[],"nextToken":"t"}"#;
        let pages = vec![p; MAX_PAGES + 1];
        let (r, seen) = with(&pages, |r| run(r.ra_list_profiles()));
        assert!(r.is_err());
        assert_eq!(seen.len(), MAX_PAGES);
    }

    #[test]
    fn gap_ra_reads_fail_closed() {
        for b in [
            r#"{"profiles":[],"nextToken":""}"#,
            r#"{"profiles":[],"nextToken":5}"#,
            r#"{"profiles":{}}"#,
            "[]",
        ] {
            assert!(with(&[b], |r| run(r.ra_list_profiles())).0.is_err(), "{b}");
        }
        let prof = r#"{"profileArn":"PA","enabled":true,"roleArns":["r"],"durationSeconds":3600}"#;
        for (bad, why) in [
            (prof.replace(r#","roleArns":["r"]"#, ""), "roleArns missing"),
            (prof.replace(r#"["r"]"#, "[1]"), "roleArns type"),
            (prof.replace("3600", "4294967296"), "duration overflow"),
            (prof.replace("3600", "-1"), "duration negative"),
            (
                prof.replace(r#""enabled":true"#, r#""enabled":1"#),
                "enabled type",
            ),
            (
                prof.replace("}", r#","sessionPolicy":{}}"#),
                "sessionPolicy type",
            ),
            (
                prof.replace("}", r#","managedPolicyArns":null}"#),
                "null managed ok?",
            ),
        ] {
            let r = with(&[&format!(r#"{{"profiles":[{bad}]}}"#)], |r| {
                run(r.ra_list_profiles())
            })
            .0;
            if why.ends_with("ok?") {
                assert!(r.is_ok(), "{why}");
            } else {
                assert!(r.is_err(), "{why}");
            }
        }
        // Profile ARN that would steer the path is refused before anything is sent.
        for arn in [
            "arn:x:profile/../trustanchors",
            "arn:x:profile/",
            "arn:x:profile/a%2Fb",
            "arn:x:profile/a?x=1",
            "no-profile",
        ] {
            let (r, seen) = with(&["{}"], |r| run(r.ra_get_profile(arn)));
            assert!(r.is_err() && seen.is_empty(), "{arn}");
        }
        let (r, _) = with(&[r#"{"profile":null}"#], |r| run(r.ra_get_profile(PROF)));
        assert!(r.is_err());
        // Trust anchors: CERTIFICATE_BUNDLE without data, missing source, wrong enabled type.
        for a in [
            r#"{"trustAnchorArn":"t","enabled":true,"source":{"sourceType":"CERTIFICATE_BUNDLE"}}"#,
            r#"{"trustAnchorArn":"t","enabled":true}"#,
            r#"{"trustAnchorArn":"t","enabled":"true","source":{"sourceType":"AWS_ACM_PCA"}}"#,
            r#"{"enabled":true,"source":{"sourceType":"AWS_ACM_PCA"}}"#,
        ] {
            assert!(
                with(&[&format!(r#"{{"trustAnchors":[{a}]}}"#)], |r| run(
                    r.ra_list_trust_anchors()
                ))
                .0
                .is_err(),
                "{a}"
            );
        }
    }

    #[test]
    fn gap_read_errors_carry_request_id() {
        let q = Q::new(vec![Ok(resp(
            403,
            &[("x-amzn-requestid", "rid-x")],
            r#"{"__type":"AccessDeniedException"}"#,
        ))]);
        let (k, i, r) = (ep("kms"), ep("iam"), ep("rolesanywhere"));
        let s = Sess(true);
        let reads = AwsReads {
            http: &q,
            session: &s,
            kms: &k,
            iam: &i,
            ra: &r,
        };
        let e = run(reads.kms_get_key_policy(KEY)).unwrap_err();
        assert_eq!(e.request_id.as_deref(), Some("rid-x"));
        assert!(e.what.contains("AccessDeniedException"));
    }

    #[test]
    fn gap_percent_decode_and_pem_edges() {
        assert_eq!(
            percent_decode("%e2%82%ac").as_deref(),
            Some("\u{20ac}"),
            "lowercase hex"
        );
        assert_eq!(percent_decode("%C3"), None, "truncated UTF-8");
        assert_eq!(percent_decode("%%41"), None);
        assert_eq!(percent_decode("%é"), None, "non-ASCII after %");
        assert_eq!(percent_decode("%0é"), None);
        assert_eq!(
            pem_certificates("-----BEGIN CERTIFICATE-----\nAQID\n"),
            None,
            "unterminated"
        );
        assert_eq!(
            pem_certificates("junk-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----"),
            None
        );
    }
}

#[cfg(test)]
mod audit_truncated {
    use super::*;
    use crate::audit_fake::*;

    // KMS paging: `Truncated` must be a boolean when present; absent counts as the last page
    // only when there is no NextMarker (AWS omits it on ListGrants); a marker needs Truncated.
    #[test]
    fn kms_truncated_boolean_and_consistent() {
        let q = Q::bodies(&[r#"{"Grants":[{"GrantId":"g"}]}"#]);
        let (k, i, r) = (ep("kms"), ep("iam"), ep("rolesanywhere"));
        let s = Sess(true);
        let reads = AwsReads {
            http: &q,
            session: &s,
            kms: &k,
            iam: &i,
            ra: &r,
        };
        assert_eq!(
            run(reads.kms_list_grants("arn:aws:kms:x:1:key/k")).unwrap(),
            ["g"]
        );
        for b in [
            r#"{"Grants":[{"GrantId":"g"}],"NextMarker":"m"}"#,
            r#"{"Grants":[{"GrantId":"g"}],"Truncated":"true"}"#,
            r#"{"Grants":[{"GrantId":"g"}],"Truncated":null}"#,
        ] {
            let q = Q::bodies(&[b]);
            let (k, i, r) = (ep("kms"), ep("iam"), ep("rolesanywhere"));
            let s = Sess(true);
            let reads = AwsReads {
                http: &q,
                session: &s,
                kms: &k,
                iam: &i,
                ra: &r,
            };
            let got = run(reads.kms_list_grants("arn:aws:kms:x:1:key/k"));
            assert!(got.is_err(), "{b} -> {got:?}");
        }
    }
}

#[cfg(test)]
mod audit_send {
    use super::*;
    use crate::audit_fake::*;
    #[test]
    fn audit_read_and_check_futures_are_send() {
        fn is_send<T: Send>(_: &T) {}
        let q = Q::bodies(&[]);
        let (k, i, r) = (ep("kms"), ep("iam"), ep("rolesanywhere"));
        let s = Sess(true);
        let reads = AwsReads {
            http: &q,
            session: &s,
            kms: &k,
            iam: &i,
            ra: &r,
        };
        is_send(&reads.kms_list_grants("k"));
        is_send(&reads.ra_list_trust_anchors());
        is_send(&reads.iam_list_role_policies("r"));
    }
}
