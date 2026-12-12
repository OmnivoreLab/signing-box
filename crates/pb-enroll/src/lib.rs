//! Server certificates from the release log (FORMATS §71.26).
//!
//! The release log's enrolled set (`server_enroll` minus `server_revoke`, folded by pb-releaselog)
//! is the only source of who may get a certificate. For each enrolled server this crate plans:
//!
//! - a CEL **sign** role `<server_id>.sign` in the PKI mount. It signs a CSR only if the CSR's
//!   SubjectPublicKeyInfo is byte-for-byte the enrolled key, and builds the whole certificate itself:
//!   CN = `server_id`, one DNS SAN `<server_id>.<dns_suffix>`, at most 1 hour, clientAuth and
//!   serverAuth, nothing taken from the CSR but the key;
//! - an AppRole role `<server_id>` (role_id = `server_id`, no secret id) whose login works only
//!   from the enrolled IP and carries only the sign policy. That policy is templated on the AppRole
//!   role name, so a server's token can sign on its own CEL role and nowhere else.
//!
//! Everything else in the mount's CEL roles and the AppRole mount is deleted: the reconciler owns
//! both. A log that cannot be read in full plans nothing (the caller alarms).

use std::collections::{BTreeMap, BTreeSet};

use pb_formats::common::{B64u, Hash32};
use pb_releaselog::{entry_key, verify_log, EnrolledServer, LogReport, StoredEntry};
use serde_json::{json, Value};

/// Where the plan writes, and the certificate shape.
#[derive(Clone, Debug)]
pub struct Config {
    /// PKI mount holding the CEL roles (prod: `pki_int`; local: `pki-enroll-<s>`).
    pub pki_mount: String,
    /// AppRole mount for the servers' logins (prod: `approle-pb`; local: `approle-<s>`).
    pub approle_mount: String,
    /// The templated policy a server login carries (prod: `pb-server-sign`; local: `<s>-server-sign`).
    pub sign_policy: String,
    /// DNS SAN suffix: `<server_id>.<dns_suffix>` (FORMATS §71.26: `pb.internal`).
    pub dns_suffix: String,
    /// Certificate lifetime cap in seconds (FORMATS §9 / SPEC: 1 hour).
    pub max_ttl_secs: u32,
}

impl Config {
    pub fn check(&self) -> Result<(), String> {
        let path_ok = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        };
        if !path_ok(&self.pki_mount) || !path_ok(&self.approle_mount) || !path_ok(&self.sign_policy)
        {
            return Err("mounts and policy must be [A-Za-z0-9_-]+".into());
        }
        let dns_ok = self.dns_suffix.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        });
        if !dns_ok {
            return Err("dns_suffix must be lowercase DNS labels".into());
        }
        if self.max_ttl_secs <= 60 || self.max_ttl_secs > 3600 {
            return Err(
                "max_ttl_secs must be 61..=3600 (a ttl must outlast the 30 s backdate)".into(),
            );
        }
        Ok(())
    }
}

/// One OpenBao write. `body` is sent as JSON.
#[derive(Clone, Debug, PartialEq)]
pub enum Op {
    Put { path: String, body: Value },
    Delete { path: String },
}

impl Op {
    /// One line for pb-enroll.sh: `delete <path>` or `put <path> <json>` (paths never hold spaces).
    pub fn line(&self) -> String {
        match self {
            Op::Delete { path } => format!("delete {path}"),
            Op::Put { path, body } => format!("put {path} {body}"),
        }
    }
}

/// The names OpenBao lists today (from `LIST` responses).
#[derive(Clone, Debug, Default)]
pub struct Current {
    pub cel_roles: BTreeSet<String>,
    pub approles: BTreeSet<String>,
}

/// Keys of an OpenBao `LIST` response body. A 404 body (`{"errors":[]}`, nothing there) is empty.
pub fn list_keys(body: &str) -> Result<BTreeSet<String>, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("LIST body: {e}"))?;
    if v.get("errors")
        .is_some_and(|e| e.as_array().is_some_and(|a| a.is_empty()))
    {
        return Ok(BTreeSet::new());
    }
    let keys = v["data"]["keys"]
        .as_array()
        .ok_or("LIST body has no data.keys")?;
    keys.iter()
        .map(|k| match k.as_str() {
            Some(n) if listed_name_ok(n) => Ok(n.to_owned()),
            _ => Err(format!("LIST returned a name pb-enroll won't touch: {k}")),
        })
        .collect()
}

/// A listed role name goes into a `delete <path>` line: one path segment, nothing that splits the
/// line or moves the URL (no space, `/`, `?`, `#`, `%`, dot-only names).
fn listed_name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && n.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && !n.bytes().all(|c| c == b'.')
}

pub fn cel_role_name(server_id: &str) -> String {
    format!("{server_id}.sign")
}

/// CEL string literal (JSON string escaping is valid CEL).
fn lit(s: &str) -> String {
    Value::String(s.to_owned()).to_string()
}

/// CEL bytes literal, every byte as `\xNN`.
fn bytes_lit(b: &[u8]) -> String {
    let mut s = String::from("b\"");
    for x in b {
        s.push_str(&format!("\\x{x:02x}"));
    }
    s.push('"');
    s
}

/// The CEL sign role for one enrolled server.
pub fn cel_role_body(cfg: &Config, server_id: &str, srv: &EnrolledServer) -> Value {
    let dns = format!("{server_id}.{}", cfg.dns_suffix);
    let max = format!("{}s", cfg.max_ttl_secs);
    let vars = [
        // Only these request fields; anything else (ip_sans, uri_sans, not_after, key_type, ...) is refused.
        ("allowed_keys", r#"["role", "csr", "common_name", "alt_names", "ttl", "format"]"#.to_string()),
        ("bad_keys", "request.filter(k, !(k in allowed_keys))".into()),
        ("keys_ok", "size(bad_keys) == 0".into()),
        // The certificate's names are fixed; a request may only repeat them.
        ("cn_ok", format!("!has(request.common_name) || request.common_name == {}", lit(server_id))),
        ("alt_in", "!has(request.alt_names) ? [] : type(request.alt_names) == string ? (request.alt_names == \"\" ? [] : request.alt_names.split(\",\").map(n, n.trim())) : request.alt_names".into()),
        ("dns_ok", format!("alt_in.all(n, n == {})", lit(&dns))),
        // ttl: seconds or a Go duration; default and cap max_ttl_secs. Anything unparsable is refused.
        ("ttl_raw", "has(request.ttl) ? string(request.ttl) : \"\"".into()),
        ("ttl_s", format!("ttl_raw == \"\" ? {} : ttl_raw.matches(\"^[0-9]+$\") ? ttl_raw + \"s\" : ttl_raw", lit(&max))),
        ("ttl_fmt", "ttl_s.matches(\"^([0-9]+[hms])+$\")".into()),
        ("ttl_d", "ttl_fmt ? duration(ttl_s) : duration(\"0s\")".into()),
        ("ttl_ok", format!("ttl_d > duration(\"60s\") && ttl_d <= duration({})", lit(&max))),
        // The enrolled key, exactly (FORMATS §71.26). The enrolment entry's seq is kept for operators.
        ("enrolled_seq", format!("{}u", srv.seq)),
        ("pin_ok", format!("parsed_csr.RawSubjectPublicKeyInfo == {}", bytes_lit(&srv.spki_der))),
        ("all_ok", "keys_ok && cn_ok && dns_ok && ttl_ok && pin_ok".into()),
        // Backdated 30 s for clock skew; the span notAfter - notBefore is exactly the ttl (<= max), never
        // more: peers refuse a span over 1 h (§71.33).
        ("nb", "now - duration(\"30s\")".into()),
        ("tmpl", format!(
            "CertTemplate{{Subject: PKIX.Name{{CommonName: {cn}}}, NotBefore: nb, NotAfter: nb + ttl_d, KeyUsage: 1, ExtKeyUsage: [1, 2], DNSNames: [{dns}]}}",
            cn = lit(server_id),
            dns = lit(&dns)
        )),
        ("out", "ValidationOutput{template: tmpl, issuer_ref: \"default\", generate_lease: false, no_store: false}".into()),
        ("why", format!(
            "\"pb-enroll \" + {id} + \": \" + (!keys_ok ? \"request field \" + string(bad_keys[0]) + \" not allowed\" : !cn_ok ? \"common name not allowed\" : !dns_ok ? \"alt_names not allowed\" : !ttl_ok ? \"ttl not allowed (at most \" + {max} + \")\" : \"key not enrolled\")",
            id = lit(server_id),
            max = lit(&max)
        )),
    ];
    let variables: Vec<Value> = vars
        .iter()
        .map(|(n, e)| json!({"name": n, "expression": e}))
        .collect();
    json!({"cel_program": {"variables": variables, "expression": "all_ok ? out : why"}})
}

/// The AppRole role for one enrolled server. Strings only: the local enrol policy's
/// `allowed_parameters` match values as strings (local/stack.sh).
pub fn approle_body(cfg: &Config, server_id: &str, srv: &EnrolledServer) -> Value {
    let cidr = match srv.ip {
        std::net::IpAddr::V4(ip) => format!("{ip}/32"),
        std::net::IpAddr::V6(ip) => format!("{ip}/128"),
    };
    json!({
        "role_id": server_id,
        "bind_secret_id": "false",
        // secret_id_bound_cidrs is what a role_id-only login is checked against (at login);
        // token_bound_cidrs limits where the token is then used. Both: the enrolled IP.
        "secret_id_bound_cidrs": [cidr],
        "token_bound_cidrs": [cidr],
        "token_policies": cfg.sign_policy,
        "token_no_default_policy": "true",
        "token_type": "service",
        "token_ttl": "300",
        "token_max_ttl": "300",
    })
}

/// Deletes first (a revoke takes effect before anything is added), then every enrolled server's
/// two roles (puts are idempotent, so drift is overwritten every run).
pub fn plan(cfg: &Config, enrolled: &BTreeMap<String, EnrolledServer>, cur: &Current) -> Vec<Op> {
    let want_cel: BTreeSet<String> = enrolled.keys().map(|id| cel_role_name(id)).collect();
    let mut ops = Vec::new();
    for name in cur.cel_roles.difference(&want_cel) {
        ops.push(Op::Delete {
            path: format!("{}/cel/roles/{}", cfg.pki_mount, name),
        });
    }
    for name in cur.approles.iter().filter(|n| !enrolled.contains_key(*n)) {
        ops.push(Op::Delete {
            path: format!("auth/{}/role/{}", cfg.approle_mount, name),
        });
    }
    for (id, srv) in enrolled {
        ops.push(Op::Put {
            path: format!("{}/cel/roles/{}", cfg.pki_mount, cel_role_name(id)),
            body: cel_role_body(cfg, id, srv),
        });
        ops.push(Op::Put {
            path: format!("auth/{}/role/{}", cfg.approle_mount, id),
            body: approle_body(cfg, id, srv),
        });
    }
    ops
}

/// How far ahead of our clock a listing's `fetched_at` may be (clock skew).
pub const FUTURE_SLACK_MS: i64 = 60_000;

/// Reads a full release-log listing in the spec-vector object form (one item per S3 key):
/// `{"fetched_at": <unix ms>, "objects": [{"key", "s3_stored_at", "versions_b64u": [...oldest first],
/// "delete_marker", "checksum": "ok"|"missing"|"mismatch", "fetchable"}]}` and replays it from the
/// pinned trust root. Every field is required.
///
/// Fail-closed: the log must be read to its end (any pause or a missing genesis is an error, never a
/// partial set), and the listing must have been fetched within `max_age_ms` of `now_ms`. A stale or
/// truncated listing could hide a `server_revoke`; the age bound limits how long that can hold, and the
/// listing's producer is a trust boundary.
pub fn report_from_listing(
    listing: &Value,
    trust_root: &Hash32,
    now_ms: i64,
    max_age_ms: i64,
) -> Result<LogReport, String> {
    let fetched_at = listing["fetched_at"]
        .as_i64()
        .ok_or("listing has no fetched_at (unix ms)")?;
    if fetched_at > now_ms + FUTURE_SLACK_MS {
        return Err("listing fetched_at is in the future".into());
    }
    if now_ms - fetched_at > max_age_ms {
        return Err(format!(
            "listing is {} s old (at most {} s)",
            (now_ms - fetched_at) / 1000,
            max_age_ms / 1000
        ));
    }
    let objects = listing["objects"]
        .as_array()
        .ok_or("listing has no objects array")?;
    let mut entries = Vec::with_capacity(objects.len());
    for o in objects {
        let key = o["key"].as_str().ok_or("object without key")?;
        let versions: Vec<Vec<u8>> = o["versions_b64u"]
            .as_array()
            .ok_or("object without versions_b64u")?
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or("version is not a string".to_string())
                    .and_then(|s| B64u(s.into()).decode().map_err(|e| e.to_string()))
            })
            .collect::<Result<_, _>>()?;
        let checksum = o["checksum"]
            .as_str()
            .ok_or_else(|| format!("{key}: no checksum"))?;
        if !matches!(checksum, "ok" | "missing" | "mismatch") {
            return Err(format!("{key}: unknown checksum state"));
        }
        let fetchable = o["fetchable"]
            .as_bool()
            .ok_or_else(|| format!("{key}: no fetchable"))?;
        let delete_marker = o["delete_marker"]
            .as_bool()
            .ok_or_else(|| format!("{key}: no delete_marker"))?;
        let bytes = if !fetchable || checksum == "mismatch" {
            Err("not fetchable or checksum mismatch".to_string())
        } else {
            versions.first().cloned().ok_or_else(|| "no version".into())
        };
        entries.push(StoredEntry {
            key: key.to_owned(),
            stored_at: o["s3_stored_at"]
                .as_i64()
                .ok_or("object without s3_stored_at")?,
            versions: versions.len() as u32,
            delete_markers: u32::from(delete_marker),
            bytes,
            full_object_checksum: checksum != "missing",
        });
    }
    let rep = verify_log(&entries, trust_root).map_err(|e| e.to_string())?;
    if !rep.fresh {
        return Err(format!(
            "log not read to its end (next key {})",
            entry_key(rep.keys_read + 1)
        ));
    }
    Ok(rep)
}

/// The trust root as given on the command line: 64 lowercase hex.
pub fn parse_trust_root(s: &str) -> Result<Hash32, String> {
    let ok = s.len() == 64 && hex::decode(s).is_ok() && s == s.to_ascii_lowercase();
    if !ok {
        return Err("trust root must be 64 lowercase hex".into());
    }
    Ok(Hash32(s.to_owned()))
}
