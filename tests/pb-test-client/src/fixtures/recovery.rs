//! Recovery codes (F§13.3): 128 random bits as 26 lowercase Crockford base32 characters in groups of 5.
//! Normalise (drop spaces and `-`, ASCII-lowercase), then `recovery_code_hash` = SHA-256(UTF-8).

use super::seed32;
use pb_formats::Hash32;

const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// A deterministic code from a label, formatted `xxxxx-xxxxx-xxxxx-xxxxx-xxxxx-x`.
pub fn recovery_code(label: &str) -> String {
    let bits = &seed32(&format!("pb-spec recovery {label}"))[..16];
    let mut acc: u128 = u128::from_be_bytes(bits.try_into().expect("16 bytes"));
    // 26 chars × 5 bits = 130 bits: the first char carries the top 3 bits.
    let mut chars = [0u8; 26];
    for c in chars.iter_mut().rev() {
        *c = CROCKFORD[(acc & 0x1f) as usize];
        acc >>= 5;
    }
    chars
        .chunks(5)
        .map(|g| std::str::from_utf8(g).expect("ascii"))
        .collect::<Vec<_>>()
        .join("-")
}

pub fn normalise(code: &str) -> String {
    code.chars()
        .filter(|c| *c != ' ' && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn recovery_code_hash(code: &str) -> Hash32 {
    Hash32::of(normalise(code).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_and_normalisation() {
        let c = recovery_code("x");
        let n = normalise(&c);
        assert_eq!(n.len(), 26);
        assert!(n.bytes().all(|b| CROCKFORD.contains(&b)));
        assert_eq!(c.matches('-').count(), 5);
        assert_eq!(
            recovery_code_hash(&c.to_uppercase().replace('-', " ")),
            recovery_code_hash(&c)
        );
        assert_ne!(
            recovery_code_hash(&recovery_code("y")),
            recovery_code_hash(&c)
        );
    }
}
