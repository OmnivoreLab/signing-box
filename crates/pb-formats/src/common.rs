use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Format version carried as `v` in every top-level object.
pub const FORMAT_VERSION: u16 = 1;

/// SHA-256 digest as 64 lowercase hex characters.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct Hash32(pub String);

impl Hash32 {
    pub fn of(bytes: &[u8]) -> Self {
        Hash32(hex::encode(Sha256::digest(bytes)))
    }
    pub fn is_valid(&self) -> bool {
        self.0.len() == 64
            && self
                .0
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
    /// Short form for screens: first 16 hex chars in groups of 4, e.g. `ab12-cd34-ef56-7890`.
    pub fn short(&self) -> String {
        let s: String = self.0.chars().take(16).collect();
        s.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("-")
    }
}

/// Identity = SHA-256 of the passkey's COSE public key bytes. The passkey IS the identity.
pub type IdentityId = Hash32;
/// Tenant fingerprint = SHA-256 of the canonical bytes of the tenant's rule book version 1.
pub type TenantId = Hash32;
/// Opaque reference to one connected exchange key = SHA-256 of its KMS key ARN.
pub type KeyRef = Hash32;

/// Binary data as base64url without padding.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct B64u(pub String);

impl B64u {
    pub fn encode(bytes: &[u8]) -> Self {
        use base64::Engine;
        B64u(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
    }
    pub fn decode(&self) -> Result<Vec<u8>, base64::DecodeError> {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&self.0)
    }
}

/// Exact decimal as a string (`^-?[0-9]+(\.[0-9]+)?$`). Floats are never used in contracts.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct Decimal(pub String);

impl Decimal {
    pub fn is_valid(&self) -> bool {
        let s = self.0.strip_prefix('-').unwrap_or(&self.0);
        let mut parts = s.splitn(2, '.');
        let int_ok = parts
            .next()
            .map(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false);
        let frac_ok = parts
            .next()
            .map(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(true);
        int_ok && frac_ok
    }
}

/// Milliseconds since the Unix epoch, UTC.
pub type UnixMillis = i64;

/// Exchanges wired.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Exchange {
    Bybit,
    Okx,
    Binance,
    Deribit,
    Coinbase,
}

/// How the exchange authenticates requests with this key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeySpec {
    Ed25519,
    EcdsaP256,
    Rsa2048,
    Rsa4096,
    HmacSha256,
    HmacSha512,
}

/// An exchange server's name: lowercase LDH labels, at least two, no scheme, port, path or trailing dot, and nothing a
/// resolver could read as an IP address (an all-digit last label, or a `0x` hex label).
pub fn is_exchange_host(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let hex = |l: &str| {
        l.strip_prefix("0x")
            .is_some_and(|d| d.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    host.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !hex(l)
        })
        && !labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit())
}
