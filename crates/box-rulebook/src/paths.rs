//! S3 object names (FORMATS.md section 3). Numbers are zero-padded to 12 digits.

use pb_formats::{IdentityId, TenantId};

pub fn rulebook_prefix(tenant: &TenantId) -> String {
    format!("rulebooks/{}/", tenant.0)
}
pub fn rulebook_key(tenant: &TenantId, version: u64) -> String {
    format!("rulebooks/{}/{version:012}.json", tenant.0)
}
pub fn identity_prefix(identity: &IdentityId) -> String {
    format!("identities/{}/", identity.0)
}
pub fn identity_key(identity: &IdentityId, seq: u64) -> String {
    format!("identities/{}/{seq:012}.json", identity.0)
}

/// Parse the number out of `<prefix><number:012>.json`. Anything else under the prefix is `None`
/// (and is treated as an unreadable object by the chain readers).
pub fn parse_number(prefix: &str, key: &str) -> Option<u64> {
    let rest = key.strip_prefix(prefix)?.strip_suffix(".json")?;
    if rest.len() != 12 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok().filter(|n| *n > 0)
}
