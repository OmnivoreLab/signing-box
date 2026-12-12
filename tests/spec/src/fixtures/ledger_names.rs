//! pb-ledger's field-name rules, ported from pb-ledger `event/event.go` (`keyRe`, `secretWords`,
//! `secretPairs`, `SecretName`, `splitWords`; identical on pb-ledger master, integration and
//! a working branch on 2026-12-07). The ledger refuses any record with a field name that fails
//! these rules (F§41), so every field the box writes must pass them.
//! Keep this file in sync with event.go: a diff there changes what the ledger refuses.

const SECRET_WORDS: &[&str] = &[
    "password",
    "passwords",
    "passwd",
    "passphrase",
    "passphrases",
    "passcode",
    "passcodes",
    "secret",
    "secrets",
    "token",
    "tokens",
    "otp",
    "totp",
    "mnemonic",
    "mnemonics",
    "seed",
    "seeds",
    "cookie",
    "cookies",
    "credential",
    "credentials",
    "authorization",
    "pin",
    "apikey",
    "apikeys",
    "privkey",
    "privkeys",
    "privatekey",
    "privatekeys",
    "jwt",
    "jwts",
    "bearer",
];

const SECRET_PAIRS: &[(&str, &str)] = &[
    ("api", "key"),
    ("private", "key"),
    ("priv", "key"),
    ("secret", "key"),
    ("access", "key"),
    ("signing", "key"),
    ("master", "key"),
    ("encryption", "key"),
    ("auth", "code"),
    ("verification", "code"),
    ("recovery", "code"),
    ("reset", "code"),
    ("login", "code"),
    ("one", "time"),
    ("client", "secret"),
    ("session", "id"),
    ("api", "keys"),
    ("private", "keys"),
    ("secret", "keys"),
    ("access", "keys"),
    ("signing", "keys"),
    ("master", "keys"),
    ("encryption", "keys"),
    ("auth", "codes"),
    ("verification", "codes"),
    ("recovery", "codes"),
    ("reset", "codes"),
    ("login", "codes"),
    ("client", "secrets"),
    ("session", "ids"),
];

/// `splitWords`: split on `_ - . space` and on case changes (an upper-case letter starts a word
/// when the current word is non-empty and the previous letter is lower case, or the next one is).
fn split_words(s: &str) -> Vec<String> {
    let rs: Vec<char> = s.chars().collect();
    let mut words = Vec::new();
    let mut cur: Vec<char> = Vec::new();
    let flush = |cur: &mut Vec<char>, words: &mut Vec<String>| {
        if !cur.is_empty() {
            words.push(cur.iter().collect::<String>().to_lowercase());
            cur.clear();
        }
    };
    for (i, &r) in rs.iter().enumerate() {
        if matches!(r, '_' | '-' | '.' | ' ') {
            flush(&mut cur, &mut words);
        } else if r.is_uppercase()
            && !cur.is_empty()
            && (cur.last().is_some_and(|c| c.is_lowercase())
                || rs.get(i + 1).is_some_and(|c| c.is_lowercase()))
        {
            flush(&mut cur, &mut words);
            cur.push(r);
        } else {
            cur.push(r);
        }
    }
    flush(&mut cur, &mut words);
    words
}

/// pb-ledger `SecretName`: does the ledger read this field name as holding a secret?
pub fn secret_name(name: &str) -> bool {
    let words = split_words(name);
    words.iter().enumerate().any(|(i, w)| {
        SECRET_WORDS.contains(&w.as_str())
            || (i > 0 && SECRET_PAIRS.contains(&(words[i - 1].as_str(), w.as_str())))
    })
}

/// pb-ledger `keyRe`: `^[A-Za-z_][A-Za-z0-9_]{0,63}$`.
pub fn valid_key(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_go_filters_documented_examples() {
        for secret in [
            "apiKey",
            "api_key",
            "API-KEY",
            "api_key_id",
            "recovery_code_hash",
            "sessionId",
            "client_secret",
            "seed",
            "privateKey",
            "PIN",
        ] {
            assert!(secret_name(secret), "{secret}");
        }
        for fine in [
            "key_id",
            "footprint",
            "exchange_key_id",
            "record_key_id",
            "aws_request_id",
            "boot_id",
            "pinned",
            "statement_hash",
            "kms_key_arn",
        ] {
            assert!(!secret_name(fine), "{fine}");
        }
        assert_eq!(split_words("HTTPServerID"), vec!["http", "server", "id"]);
        assert!(
            valid_key("exchange_key_id")
                && valid_key("_x")
                && !valid_key("1x")
                && !valid_key("a-b")
                && !valid_key(&"a".repeat(65))
        );
    }
}
