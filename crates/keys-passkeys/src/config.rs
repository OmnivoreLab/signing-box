//! Keys-host configuration and the `/.well-known/webauthn` document.
//!
//! The keys host is configuration and never hard-coded, for example `keys.caphub.app`;
//! a mode C tenant uses its own host.
//! Each passkey is bound to the exact keys host (the RP ID is the host itself, never its parent
//! domain). The docs site (`docs.example.org`) is a related origin of every keys host. Its passkey
//! sign-ins carry the docs origin, so the box refuses them for any key action.

use sha2::{Digest, Sha256};

/// A validated keys host: a lowercase DNS name with at least two labels and no scheme, port,
/// path, trailing dot or IP literal.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeysHost(String);

impl KeysHost {
    pub fn parse(host: &str) -> Result<Self, ConfigError> {
        if is_dns_name(host) {
            Ok(KeysHost(host.to_string()))
        } else {
            Err(ConfigError::BadHost(host.to_string()))
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// The only origin accepted for this host: `https://<host>`.
    pub fn origin(&self) -> String {
        format!("https://{}", self.0)
    }
    /// WebAuthn `rpIdHash` for this host: SHA-256 of the host bytes.
    pub fn rp_id_hash(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_bytes()).into()
    }
}

/// A related origin (FORMATS 71.42): `https://<host>` for a lowercase DNS host that is not one of the box's keys
/// hosts. Only the docs gate verifies assertions from it ([`crate::verify_related_origin_assertion`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelatedOrigin(String);

impl RelatedOrigin {
    /// Refuses anything but a lowercase DNS name (no scheme, port, path, trailing dot or IP literal), and any of
    /// `keys_hosts`.
    pub fn parse(host: &str, keys_hosts: &[KeysHost]) -> Result<Self, ConfigError> {
        if !is_dns_name(host) {
            return Err(ConfigError::BadRelatedOrigin(host.to_string()));
        }
        if keys_hosts.iter().any(|k| k.as_str() == host) {
            return Err(ConfigError::RelatedOriginIsKeysHost(host.to_string()));
        }
        Ok(RelatedOrigin(host.to_string()))
    }
    pub fn host(&self) -> &str {
        &self.0
    }
    /// The exact clientDataJSON origin: `https://<host>`.
    pub fn origin(&self) -> String {
        format!("https://{}", self.0)
    }
}

fn is_dns_name(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    // The last label must contain a letter, so IPv4 literals are refused.
    labels.iter().all(label_ok)
        && labels
            .last()
            .is_some_and(|l| l.bytes().any(|b| b.is_ascii_lowercase()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    BadHost(String),
    NoKeysHost,
    /// A related origin must be `https://<dns name>` with nothing else.
    BadRelatedOrigin(String),
    /// A related origin may never be a keys host, so a docs sign-in can never authorise a key action.
    RelatedOriginIsKeysHost(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ConfigError {}

/// What the passkey checks need to know about this box's deployment.
#[derive(Clone, Debug)]
pub struct PasskeyConfig {
    keys_hosts: Vec<KeysHost>,
    related_origins: Vec<String>,
}

impl PasskeyConfig {
    /// `keys_hosts`: the exact hosts this box serves keys pages for, for example
    /// `["keys.example.org"]`. `related_origins`: origins listed in `/.well-known/webauthn`, for
    /// example `["https://docs.example.org"]`. These may use the passkey; the box never accepts them.
    pub fn new<S: AsRef<str>>(
        keys_hosts: &[S],
        related_origins: &[S],
    ) -> Result<Self, ConfigError> {
        let keys_hosts: Vec<KeysHost> = keys_hosts
            .iter()
            .map(|h| KeysHost::parse(h.as_ref()))
            .collect::<Result<_, _>>()?;
        if keys_hosts.is_empty() {
            return Err(ConfigError::NoKeysHost);
        }
        let mut related = Vec::new();
        for o in related_origins {
            let o = o.as_ref();
            let host = o
                .strip_prefix("https://")
                .ok_or_else(|| ConfigError::BadRelatedOrigin(o.to_string()))?;
            if !is_dns_name(host) {
                return Err(ConfigError::BadRelatedOrigin(o.to_string()));
            }
            if keys_hosts.iter().any(|k| k.as_str() == host) {
                return Err(ConfigError::RelatedOriginIsKeysHost(o.to_string()));
            }
            related.push(o.to_string());
        }
        Ok(PasskeyConfig {
            keys_hosts,
            related_origins: related,
        })
    }

    /// The configured keys host equal to `host`, if this box serves it.
    pub fn served_host(&self, host: &str) -> Option<&KeysHost> {
        self.keys_hosts.iter().find(|k| k.as_str() == host)
    }

    pub fn keys_hosts(&self) -> &[KeysHost] {
        &self.keys_hosts
    }

    /// Body of `https://<keys_host>/.well-known/webauthn` (Related Origin Requests), served with
    /// `Content-Type: application/json`. It is the same for every keys host this box serves.
    pub fn well_known_webauthn(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "origins": self.related_origins }))
            .expect("serialising a list of strings cannot fail")
    }
}

/// Content type for [`PasskeyConfig::well_known_webauthn`].
pub const WELL_KNOWN_WEBAUTHN_CONTENT_TYPE: &str = "application/json";
/// Path of the related-origins document.
pub const WELL_KNOWN_WEBAUTHN_PATH: &str = "/.well-known/webauthn";
